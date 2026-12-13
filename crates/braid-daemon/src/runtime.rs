use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use braid_adapters::{
    LlmMeshRouter, LocalWorkloadExecutor, PolicyVerdict, evaluate_policy, execute_local_llm_request,
};
use braid_cas::CasStore;
use braid_crypto::{
    BraidPeerVerifier, NodeIdentity, PairingTicket, issue_revocation, verify_revocation,
};
use braid_proto::{
    BraidConfig, DagRunRecord, DagSpec, DevicePlatform, ExecutionSemantics, HitlApprovalRecord,
    HitlDecision, LinkQuality, LocalityTier, MemoryEntry, NodeId, NodeManifest, NodePolicy,
    NodeRole, NodeTelemetry, PeerRecord, PolitenessMode, TaskRecord, TaskSpec, TaskStatus,
    TrustTier, WireMessage,
};
use braid_scheduler::{
    AnchorElection, LeaderState, ScheduleDecision, Scheduler, detect_preemptions,
    evaluate_dag_status, ready_dag_nodes, validate_dag,
};
use braid_state::StateStore;
use braid_telemetry::TelemetryCollector;
use braid_transport::{
    IncomingMeshEvent, MeshRouter, PeerNetInfo, discover_public_addr, send_wake_on_lan,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};
use tracing::{debug, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatusEntry {
    pub telemetry: NodeTelemetry,
    pub link: LinkQuality,
    pub is_local: bool,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusSnapshot {
    pub local_node_id: NodeId,
    pub display_name: String,
    pub zone: String,
    pub quic_addr: String,
    pub http_addr: String,
    pub relay_url: Option<String>,
    pub public_wan_addr: Option<String>,
    pub politeness_mode: PolitenessMode,
    pub nodes: Vec<NodeStatusEntry>,
    pub active_tasks: usize,
    pub queued_tasks: usize,
    pub pending_approvals: usize,
    pub memory_merkle_root: String,
    pub leader: LeaderState,
    pub is_leader: bool,
}

/// Core multi-plane Braid runtime powering every desktop, server, and Android sentinel node.
#[derive(Clone)]
pub struct BraidDaemon {
    pub identity: NodeIdentity,
    pub config: BraidConfig,
    pub policy: NodePolicy,
    pub state: StateStore,
    pub cas: CasStore,
    pub mesh: MeshRouter,
    pub executor: LocalWorkloadExecutor,
    pub llm_router: LlmMeshRouter,
    pub telemetries: Arc<RwLock<HashMap<NodeId, NodeTelemetry>>>,
    pub politeness_mode: Arc<RwLock<PolitenessMode>>,
    pub public_wan_addr: Arc<RwLock<Option<String>>>,
    pub active_local_tasks: Arc<AtomicU32>,
    pub election: Arc<RwLock<AnchorElection>>,
    pub events_tx: broadcast::Sender<serde_json::Value>,
    pub http_addr: Arc<RwLock<String>>,
}

impl BraidDaemon {
    pub async fn start(
        data_dir: PathBuf,
        config: BraidConfig,
        policy: NodePolicy,
        strict_allowlist: bool,
    ) -> Result<Self> {
        std::fs::create_dir_all(&data_dir)?;
        let identity = NodeIdentity::load_or_generate(&data_dir.join("identity.json"))
            .context("load or generate node identity")?;
        let state = StateStore::open(&data_dir.join("braid.sqlite3"))
            .context("open sqlite state store")?;
        let cas = CasStore::open(&data_dir.join("cas")).context("open CAS store")?;

        let verifier = BraidPeerVerifier::new(strict_allowlist);
        verifier.allow_node(identity.node_id());

        // Restore persisted peers & revocations into verifier + peer directory
        let persisted_peers = state.list_peers().unwrap_or_default();
        for p in &persisted_peers {
            if p.revoked {
                verifier.revoke_node(p.node_id);
            } else {
                verifier.allow_node(p.node_id);
            }
        }

        let quic_bind: SocketAddr = config
            .quic_bind
            .parse()
            .context("parse quic_bind socket address")?;
        let http_port = config
            .http_bind
            .parse::<SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(7420);

        let (mesh, mesh_rx) = MeshRouter::start(
            quic_bind,
            identity.clone(),
            config.display_name.clone(),
            config.zone.clone(),
            DevicePlatform::current().as_str().to_string(),
            http_port,
            config.enable_mdns,
            config.relay_url.clone(),
            verifier,
        )
        .context("start adaptive multi-path mesh transport")?;

        for p in persisted_peers {
            if p.revoked {
                continue;
            }
            let mut info = PeerNetInfo::new(p.node_id, &p.display_name, &p.zone);
            info.x25519_public_hex = Some(p.x25519_public_hex);
            info.relay_url = p.relay_url;
            for ep in p.endpoints {
                if let Ok(sa) = ep.parse::<SocketAddr>() {
                    if braid_transport::directory::is_private_lan_ip(sa.ip()) {
                        info.lan_addrs.push(sa);
                    } else {
                        info.wan_addrs.push(sa);
                    }
                }
            }
            mesh.register_peer(info);
        }

        let executor = LocalWorkloadExecutor::new(identity.node_id(), policy.clone(), cas.clone());
        let llm_router = LlmMeshRouter::new();
        let (events_tx, _) = broadcast::channel(256);

        let daemon = Self {
            identity,
            politeness_mode: Arc::new(RwLock::new(config.politeness_mode)),
            http_addr: Arc::new(RwLock::new(config.http_bind.clone())),
            config,
            policy,
            state,
            cas,
            mesh,
            executor,
            llm_router,
            telemetries: Arc::new(RwLock::new(HashMap::new())),
            public_wan_addr: Arc::new(RwLock::new(None)),
            active_local_tasks: Arc::new(AtomicU32::new(0)),
            election: Arc::new(RwLock::new(AnchorElection::new(15))),
            events_tx,
        };

        // Sample initial local telemetry immediately so local node is schedulable right away
        daemon.sample_local_telemetry_once().await;

        // Spawn background loops
        daemon.spawn_mesh_event_loop(mesh_rx);
        daemon.spawn_telemetry_loop();
        daemon.spawn_scheduler_loop();
        daemon.spawn_stun_probe();

        // Dial configured static peers asynchronously
        daemon.dial_static_peers();

        info!(
            node_id = %daemon.identity.node_id().short(),
            name = %daemon.config.display_name,
            zone = %daemon.config.zone,
            quic = %daemon.mesh.local_quic_addr(),
            "Braid daemon initialized"
        );

        Ok(daemon)
    }

    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    pub fn local_manifest(&self) -> NodeManifest {
        let mut addr = self.mesh.local_quic_addr();
        if addr.ip().is_unspecified() {
            if let Some(ip) = detect_primary_lan_ip() {
                addr.set_ip(ip);
            }
        }
        let mut endpoints = if addr.ip().is_unspecified() { vec![] } else { vec![addr.to_string()] };
        if let Ok(guard) = self.public_wan_addr.try_read() {
            if let Some(wan) = guard.as_ref() {
                endpoints.push(wan.clone());
            }
        }
        let http_port = self
            .http_addr
            .try_read()
            .ok()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .map(|a| a.port())
            .unwrap_or(7420);

        NodeManifest {
            node_id: self.identity.node_id(),
            display_name: self.config.display_name.clone(),
            public_key_hex: self.identity.public_key_hex(),
            x25519_public_hex: self.identity.x25519_public_hex(),
            platform: DevicePlatform::current(),
            arch: std::env::consts::ARCH.to_string(),
            role: self.config.role,
            trust_tier: self.config.trust_tier,
            zone: self.config.zone.clone(),
            endpoints,
            relay_url: self.config.relay_url.clone(),
            mac_address: self.config.mac_address.clone(),
            quic_port: self.mesh.local_quic_addr().port(),
            http_port,
        }
    }

    async fn sample_local_telemetry_once(&self) {
        let mut collector = TelemetryCollector::new(self.config.local_llm_endpoints.clone());
        let mode = *self.politeness_mode.read().await;
        let http_port = self
            .http_addr
            .read()
            .await
            .parse::<SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(7420);
        let sample = collector
            .sample(
                self.identity.node_id(),
                &self.config.display_name,
                self.config.role,
                self.config.trust_tier,
                &self.config.zone,
                mode,
                self.active_local_tasks.load(Ordering::Relaxed),
                self.policy.max_concurrent_slots,
                self.config.mac_address.clone(),
                http_port,
                self.mesh.local_quic_addr().port(),
            )
            .await;
        self.telemetries
            .write()
            .await
            .insert(self.identity.node_id(), sample);
    }

    fn spawn_stun_probe(&self) {
        let servers = self.config.stun_servers.clone();
        let wan_slot = self.public_wan_addr.clone();
        tokio::spawn(async move {
            for srv in servers {
                if let Ok(addr) = discover_public_addr(&srv, None).await {
                    debug!(%srv, %addr, "STUN discovered reflexive WAN address");
                    *wan_slot.write().await = Some(addr.to_string());
                    break;
                }
            }
        });
    }

    fn dial_static_peers(&self) {
        let daemon = self.clone();
        let peers = self.config.static_peers.clone();
        tokio::spawn(async move {
            for addr_str in peers {
                if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                    let _ = daemon.handshake_addr(addr).await;
                }
            }
        });
    }

    pub async fn handshake_addr(&self, addr: SocketAddr) -> Result<NodeManifest> {
        let hello = WireMessage::Hello {
            manifest: self.local_manifest(),
            protocol_version: 1,
        };
        let (peer_id, reply, _rtt) = self.mesh.request_addr(addr, &hello).await?;
        let Some(WireMessage::HelloAck {
            manifest, accepted, ..
        }) = reply
        else {
            bail!("peer at {addr} did not reply with HelloAck");
        };
        if !accepted {
            bail!("peer at {addr} rejected handshake");
        }
        if manifest.node_id != peer_id {
            bail!("peer manifest does not match authenticated connection");
        }
        self.ingest_peer_manifest(manifest.clone(), Some(addr))?;
        // Push immediate telemetry and pull shared memory delta
        if let Some(local_t) = self.telemetries.read().await.get(&self.node_id()).cloned() {
            let _ = self
                .mesh
                .send_to_peer(peer_id, &WireMessage::TelemetryPush { telemetry: local_t })
                .await;
        }
        if manifest.trust_tier == TrustTier::Owner {
            let root = self.state.memory_merkle_root().unwrap_or_default();
            if let Ok(Some(WireMessage::MemorySyncResponse { delta })) = self
                .mesh
                .send_to_peer(
                    peer_id,
                    &WireMessage::MemorySyncRequest {
                        merkle_root: root,
                        since: None,
                    },
                )
                .await
            {
                let _ = self.state.apply_memory_delta(&delta);
            }
        }
        Ok(manifest)
    }

    fn ingest_peer_manifest(
        &self,
        manifest: NodeManifest,
        observed_addr: Option<SocketAddr>,
    ) -> Result<()> {
        let key = hex::decode(&manifest.public_key_hex)?;
        if key.len() != 32 || NodeId::from_public_key(&key) != manifest.node_id {
            bail!("invalid peer manifest identity");
        }
        let mut endpoints = manifest.endpoints.clone();
        if let Some(a) = observed_addr {
            let s = a.to_string();
            if !endpoints.contains(&s) {
                endpoints.insert(0, s);
            }
        }
        let rec = PeerRecord {
            node_id: manifest.node_id,
            display_name: manifest.display_name.clone(),
            public_key_hex: manifest.public_key_hex.clone(),
            x25519_public_hex: manifest.x25519_public_hex.clone(),
            trust_tier: manifest.trust_tier,
            role: manifest.role,
            platform: manifest.platform,
            zone: manifest.zone.clone(),
            endpoints: endpoints.clone(),
            relay_url: manifest.relay_url.clone(),
            mac_address: manifest.mac_address.clone(),
            last_seen: Utc::now(),
            revoked: false,
        };
        self.state.upsert_peer(&rec)?;

        let mut net_info = PeerNetInfo::new(manifest.node_id, &manifest.display_name, &manifest.zone);
        net_info.x25519_public_hex = Some(manifest.x25519_public_hex);
        net_info.relay_url = manifest.relay_url;
        for ep in endpoints {
            if let Ok(sa) = ep.parse::<SocketAddr>() {
                if braid_transport::directory::is_private_lan_ip(sa.ip()) {
                    net_info.lan_addrs.push(sa);
                } else {
                    net_info.wan_addrs.push(sa);
                }
            }
        }
        self.mesh.register_peer(net_info);
        Ok(())
    }

    fn spawn_telemetry_loop(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            let mut collector = TelemetryCollector::new(daemon.config.local_llm_endpoints.clone());
            let mut tick = tokio::time::interval(Duration::from_secs(3));
            loop {
                tick.tick().await;
                let mode = *daemon.politeness_mode.read().await;
                let http_port = daemon
                    .http_addr
                    .read()
                    .await
                    .parse::<SocketAddr>()
                    .map(|a| a.port())
                    .unwrap_or(7420);

                let sample = collector
                    .sample(
                        daemon.identity.node_id(),
                        &daemon.config.display_name,
                        daemon.config.role,
                        daemon.config.trust_tier,
                        &daemon.config.zone,
                        mode,
                        daemon.active_local_tasks.load(Ordering::Relaxed),
                        daemon.policy.max_concurrent_slots,
                        daemon.config.mac_address.clone(),
                        http_port,
                        daemon.mesh.local_quic_addr().port(),
                    )
                    .await;

                daemon
                    .telemetries
                    .write()
                    .await
                    .insert(daemon.identity.node_id(), sample.clone());

                let msg = WireMessage::TelemetryPush { telemetry: sample };
                for peer in daemon.mesh.directory().list() {
                    if peer.node_id == daemon.identity.node_id() {
                        continue;
                    }
                    let d = daemon.clone();
                    let m = msg.clone();
                    let pid = peer.node_id;
                    tokio::spawn(async move {
                        let _ = d.mesh.send_to_peer(pid, &m).await;
                    });
                }
            }
        });
    }

    fn spawn_mesh_event_loop(
        &self,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<IncomingMeshEvent>,
    ) {
        let daemon = self.clone();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let d = daemon.clone();
                tokio::spawn(async move {
                    let via_relay = ev.reply_tx.is_none();
                    let reply = d.handle_wire_message(ev.from, ev.message, via_relay).await;
                    if let Some(tx) = ev.reply_tx {
                        let _ = tx.send(reply);
                    }
                });
            }
        });
    }

    async fn handle_wire_message(
        &self,
        from: NodeId,
        msg: WireMessage,
        via_relay: bool,
    ) -> Option<WireMessage> {
        match msg {
            WireMessage::Hello { manifest, .. } => {
                let peer_id = manifest.node_id;
                if peer_id != from || self.ingest_peer_manifest(manifest, None).is_err() {
                    return None;
                }
                let ack = WireMessage::HelloAck {
                    manifest: self.local_manifest(),
                    accepted: true,
                    reason: None,
                };
                if via_relay {
                    let d = self.clone();
                    let ack_clone = ack.clone();
                    tokio::spawn(async move {
                        let _ = d.mesh.send_to_peer(peer_id, &ack_clone).await;
                        if let Some(t) = d.telemetries.read().await.get(&d.node_id()).cloned() {
                            let _ = d
                                .mesh
                                .send_to_peer(peer_id, &WireMessage::TelemetryPush { telemetry: t })
                                .await;
                        }
                    });
                }
                Some(ack)
            }

            WireMessage::HelloAck {
                manifest, accepted, ..
            } => {
                if accepted {
                    let peer_id = manifest.node_id;
                    if peer_id != from || self.ingest_peer_manifest(manifest, None).is_err() {
                        return None;
                    }
                    let d = self.clone();
                    tokio::spawn(async move {
                        if let Some(t) = d.telemetries.read().await.get(&d.node_id()).cloned() {
                            let _ = d
                                .mesh
                                .send_to_peer(peer_id, &WireMessage::TelemetryPush { telemetry: t })
                                .await;
                        }
                    });
                }
                None
            }

            WireMessage::TelemetryPush { telemetry } => {
                let node_id = telemetry.node_id;
                if node_id != from { return None; }
                self.telemetries.write().await.insert(node_id, telemetry.clone());
                self.emit_event("telemetry", serde_json::to_value(&telemetry).unwrap_or_default());
                None
            }

            WireMessage::TaskDispatch {
                spec,
                lease,
                memory_context,
            } => {
                if lease.issued_by != from || lease.owner_node != self.node_id()
                    || lease.task_id != spec.task_id || lease.lease_id.is_empty()
                    || lease.expires_at <= Utc::now()
                    || spec.constraints.target_node.is_some_and(|id| id != self.node_id())
                    || spec.require_hitl
                {
                    return Some(WireMessage::TaskAck {
                        task_id: spec.task_id,
                        lease_id: lease.lease_id,
                        accepted: false,
                        reason: Some("dispatch requires a valid assignment and approval".into()),
                    });
                }
                let rejected = match evaluate_policy(&self.policy, &spec) {
                    PolicyVerdict::Allow => None,
                    PolicyVerdict::Deny(reason) => Some(reason),
                    PolicyVerdict::RequireHitl(reason) => {
                        // A worker can have a stricter policy than the submitting node.
                        // A cleared flag alone is not proof of a matching decision.
                        let preview = serde_json::to_string_pretty(&spec.workload).ok();
                        let approved = preview.is_some() && self.state.list_approvals()
                            .is_ok_and(|records| records.iter().any(|a| {
                                a.requested_by == from
                                    && a.task_id.as_ref() == Some(&spec.task_id)
                                    && a.decision == HitlDecision::Approved
                                    && a.decided_by.is_some()
                                    && a.diff_preview == preview
                            }));
                        (!approved).then(|| format!("worker HITL approval required: {reason}"))
                    }
                };
                if let Some(reason) = rejected {
                    return Some(WireMessage::TaskAck {
                        task_id: spec.task_id,
                        lease_id: lease.lease_id,
                        accepted: false,
                        reason: Some(reason),
                    });
                }

                let ack = WireMessage::TaskAck {
                    task_id: spec.task_id.clone(),
                    lease_id: lease.lease_id.clone(),
                    accepted: true,
                    reason: None,
                };

                // Execute asynchronously on this worker and report back to coordinator (`from`)
                let d = self.clone();
                tokio::spawn(async move {
                    d.active_local_tasks.fetch_add(1, Ordering::SeqCst);
                    let local_models = d
                        .telemetries
                        .read()
                        .await
                        .get(&d.node_id())
                        .map(|t| t.warm_models.clone())
                        .unwrap_or_default();

                    let res = d.executor.execute(&spec, &memory_context, &local_models).await;
                    d.active_local_tasks.fetch_sub(1, Ordering::SeqCst);

                    let report = match res {
                        Ok(result) => WireMessage::TaskComplete {
                            result,
                            lease_id: Some(lease.lease_id),
                        },
                        Err(err) => WireMessage::TaskFailed {
                            task_id: spec.task_id.clone(),
                            node_id: d.node_id(),
                            lease_id: Some(lease.lease_id),
                            error: err.to_string(),
                            needs_attention: spec.semantics == ExecutionSemantics::SideEffect,
                        },
                    };
                    let _ = d.mesh.send_to_peer(from, &report).await;
                });

                Some(ack)
            }

            WireMessage::TaskComplete { result, lease_id } => {
                if result.executed_by != from { return None; }
                if let Ok(rec) = self.state.complete_task_for_lease(result, lease_id.as_deref()) {
                    self.emit_event("task_completed", serde_json::to_value(&rec).unwrap_or_default());
                }
                None
            }

            WireMessage::TaskFailed {
                task_id,
                error,
                needs_attention,
                node_id,
                lease_id,
            } => {
                if node_id != from { return None; }
                if let Ok(rec) = self.state.fail_task_for_lease(
                    &task_id, error, needs_attention, from, lease_id.as_deref(),
                ) {
                    self.emit_event("task_failed", serde_json::to_value(&rec).unwrap_or_default());
                }
                None
            }

            WireMessage::MemorySyncRequest { since, .. } => {
                // Only serve shared memory to Owner trust tier peers!
                let peer_is_owner = self
                    .state
                    .list_peers()
                    .ok()
                    .and_then(|ps| ps.into_iter().find(|p| p.node_id == from))
                    .map(|p| p.trust_tier == TrustTier::Owner)
                    .unwrap_or(true);
                if !peer_is_owner {
                    return None;
                }
                if let Ok(delta) = self.state.memory_delta_since(since) {
                    return Some(WireMessage::MemorySyncResponse { delta });
                }
                None
            }

            WireMessage::MemorySyncResponse { delta } => {
                let _ = self.state.apply_memory_delta(&delta);
                None
            }

            WireMessage::ArtifactFetchRequest { blake3_hex } => {
                if let Ok(compressed) = self.cas.get_compressed_blob(&blake3_hex) {
                    let b64 = base64_encode(&compressed);
                    return Some(WireMessage::ArtifactFetchResponse {
                        artifact: None,
                        compressed_bytes_b64: Some(b64),
                    });
                }
                Some(WireMessage::ArtifactFetchResponse {
                    artifact: None,
                    compressed_bytes_b64: None,
                })
            }

            WireMessage::WakePeerRequest {
                target_node_id,
                mac_address,
                broadcast_addr,
            } => {
                if !self.policy.allow_wake_on_lan {
                    return Some(WireMessage::WakePeerAck {
                        target_node_id,
                        sent: false,
                        detail: "local policy disables Wake-on-LAN".into(),
                    });
                }
                match send_wake_on_lan(&mac_address, broadcast_addr.as_deref()) {
                    Ok(detail) => Some(WireMessage::WakePeerAck {
                        target_node_id,
                        sent: true,
                        detail,
                    }),
                    Err(e) => Some(WireMessage::WakePeerAck {
                        target_node_id,
                        sent: false,
                        detail: e.to_string(),
                    }),
                }
            }

            WireMessage::HitlApprovalPush { record } => {
                if record.requested_by != from || record.decision != HitlDecision::Pending {
                    return None;
                }
                let _ = self.state.save_approval(&record);
                self.emit_event("approval_requested", serde_json::to_value(&record).unwrap_or_default());
                None
            }

            WireMessage::HitlApprovalReply {
                approval_id,
                decision,
                decided_by,
                comment,
            } => {
                if decided_by != from || !self.state.list_peers().is_ok_and(|peers| {
                    peers.iter().any(|p| p.node_id == from && !p.revoked && p.trust_tier == TrustTier::Owner)
                }) {
                    return None;
                }
                if let Ok(rec) = self
                    .state
                    .decide_approval_on_node(&approval_id, decision, decided_by, comment, self.node_id())
                {
                    self.emit_event("approval_decided", serde_json::to_value(&rec).unwrap_or_default());
                }
                None
            }

            WireMessage::RevocationBroadcast { cert } => {
                if verify_revocation(&cert).is_ok() {
                    self.mesh.verifier().revoke_node(cert.revoked_node_id);
                    let _ = self.state.revoke_peer(cert.revoked_node_id);
                    self.state.record_audit(
                        "node_revoked",
                        &cert.issuer.short(),
                        &format!("revoked {}: {}", cert.revoked_node_id.short(), cert.reason),
                    );
                }
                None
            }

            WireMessage::LlmProxyRequest {
                request_id,
                endpoint_kind,
                model,
                payload,
            } => {
                let local_models = self
                    .telemetries
                    .read()
                    .await
                    .get(&self.node_id())
                    .map(|t| t.warm_models.clone())
                    .unwrap_or_default();
                let http = reqwest_client();
                match execute_local_llm_request(&http, &local_models, &endpoint_kind, &model, &payload).await {
                    Ok((status, body)) => Some(WireMessage::LlmProxyResponse {
                        request_id,
                        status,
                        body,
                    }),
                    Err(e) => Some(WireMessage::LlmProxyResponse {
                        request_id,
                        status: 502,
                        body: serde_json::json!({ "error": e.to_string() }),
                    }),
                }
            }

            _ => None,
        }
    }

    fn spawn_scheduler_loop(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(600));
            loop {
                tick.tick().await;
                if let Err(e) = daemon.scheduler_tick().await {
                    warn!(error = %e, "scheduler tick error");
                }
            }
        });
    }

    async fn scheduler_tick(&self) -> Result<()> {
        let all_tasks = self.state.list_tasks(200)?;
        let telemetries_map = self.telemetries.read().await.clone();

        // 0. Evaluate Anchor Leader Failover state
        {
            let mut el = self.election.write().await;
            el.evaluate(&telemetries_map, self.node_id(), Utc::now());
        }

        // 1. Preemption & Work-Stealing check for P2 scavenger tasks
        let preemptions = detect_preemptions(&all_tasks, &telemetries_map);
        for p in preemptions {
            info!(task = %p.task_id, node = %p.node_id.short(), reason = %p.reason, "preempting P2 task for human politeness");
            if p.node_id != self.node_id() {
                let _ = self
                    .mesh
                    .send_to_peer(
                        p.node_id,
                        &WireMessage::PreemptSignal {
                            task_id: p.task_id.clone(),
                            lease_id: p.lease_id.clone(),
                            reason: p.reason.clone(),
                        },
                    )
                    .await;
            }
            let _ = self.state.preempt_and_requeue(&p.task_id, &p.reason);
        }

        // 2. Advance active DAG runs
        let dags = self.state.list_dag_runs(50)?;
        for mut dag in dags {
            if dag.status.is_terminal() {
                continue;
            }
            let mut node_statuses = HashMap::new();
            for (dag_node_id, task_id) in &dag.node_task_ids {
                if let Some(t) = self.state.get_task(task_id)? {
                    node_statuses.insert(dag_node_id.clone(), t.status);
                }
            }

            let ready = ready_dag_nodes(&dag.spec, &node_statuses);
            let added_nodes = !ready.is_empty();
            for ready_node in ready {
                let mut tspec = ready_node.task.clone();
                tspec.dag_id = Some(dag.dag_id.clone());
                // Already accepted DAGs can wait for a named node to return without
                // preventing unrelated tasks from being scheduled.
                let (rec, _) = self.enqueue_with_policy(tspec).await?;
                dag.node_task_ids
                    .insert(ready_node.id.clone(), rec.spec.task_id.clone());
                node_statuses.insert(ready_node.id.clone(), rec.status);
            }

            let new_status = evaluate_dag_status(&dag.spec, &node_statuses);
            if new_status != dag.status || added_nodes {
                dag.status = new_status;
                dag.updated_at = Utc::now();
                self.state.save_dag_run(&dag)?;
            }
        }

        // 3. Schedule Queued tasks
        let fresh_tasks = self.state.list_tasks(100)?;
        let now = Utc::now();
        let mut telemetries_vec: Vec<NodeTelemetry> = telemetries_map.values()
            .filter(|n| n.node_id == self.node_id() || (now - n.timestamp).num_seconds() < 30)
            .cloned().collect();
        let links = self.mesh.directory().link_qualities();

        // Count active tasks per node cleanly
        let mut active_counts: HashMap<NodeId, u32> = HashMap::new();
        for t in &fresh_tasks {
            if t.status.is_active() {
                if let Some(n) = t.assigned_node {
                    *active_counts.entry(n).or_default() += 1;
                }
            }
        }
        for nt in &mut telemetries_vec {
            nt.active_tasks = active_counts.get(&nt.node_id).copied().unwrap_or(0);
        }

        for task in fresh_tasks.into_iter().rev() {
            if task.status != TaskStatus::Queued {
                continue;
            }
            let decision = Scheduler::select_node(
                &task.spec,
                &telemetries_vec,
                &links,
                self.node_id(),
                &self.policy,
            );
            let Some(chosen) = decision.selected else {
                continue;
            };

            // Reserve slot immediately in local snapshot so parallel tasks fan out across nodes!
            if let Some(nt) = telemetries_vec.iter_mut().find(|x| x.node_id == chosen) {
                nt.active_tasks += 1;
            }

            let (_updated_rec, lease) = self.state.issue_fenced_lease(
                &task.spec.task_id,
                chosen,
                self.node_id(),
                task.spec.timeout_secs.max(60) as i64,
            )?;

            // Collect attached shared memory namespaces (only for Owner trust tier nodes!)
            let chosen_trust = telemetries_vec
                .iter()
                .find(|x| x.node_id == chosen)
                .map(|x| x.trust_tier)
                .unwrap_or(TrustTier::ComputeOnly);
            let mut mem_ctx: Vec<MemoryEntry> = Vec::new();
            if chosen_trust == TrustTier::Owner {
                for ns in &task.spec.attach_memory_namespaces {
                    if let Ok(entries) = self.state.memory_list(Some(ns)) {
                        mem_ctx.extend(entries);
                    }
                }
            }

            if chosen == self.node_id() {
                let d = self.clone();
                let spec = task.spec.clone();
                tokio::spawn(async move {
                    let Ok(running) = d.state.mark_task_running_for_lease(&spec.task_id, &lease.lease_id)
                        else { return };
                    if running.status != TaskStatus::Running { return; }
                    d.active_local_tasks.fetch_add(1, Ordering::SeqCst);
                    let local_models = d
                        .telemetries
                        .read()
                        .await
                        .get(&d.node_id())
                        .map(|t| t.warm_models.clone())
                        .unwrap_or_default();
                    let res = d.executor.execute(&spec, &mem_ctx, &local_models).await;
                    d.active_local_tasks.fetch_sub(1, Ordering::SeqCst);
                    match res {
                        Ok(result) => {
                            if let Ok(rec) = d.state.complete_task_for_lease(result, Some(&lease.lease_id)) {
                                d.emit_event(
                                    "task_completed",
                                    serde_json::to_value(&rec).unwrap_or_default(),
                                );
                            }
                        }
                        Err(err) => {
                            let needs_attn = spec.semantics == ExecutionSemantics::SideEffect;
                            if let Ok(rec) =
                                d.state.fail_task_for_lease(
                                    &spec.task_id, err.to_string(), needs_attn, chosen, Some(&lease.lease_id),
                                )
                            {
                                d.emit_event(
                                    "task_failed",
                                    serde_json::to_value(&rec).unwrap_or_default(),
                                );
                            }
                        }
                    }
                });
            } else {
                let d = self.clone();
                let spec = task.spec.clone();
                tokio::spawn(async move {
                    let sent_lease = lease.lease_id.clone();
                    let msg = WireMessage::TaskDispatch {
                        spec: spec.clone(),
                        lease,
                        memory_context: mem_ctx,
                    };
                    match d.mesh.send_to_peer(chosen, &msg).await {
                        Ok(Some(WireMessage::TaskAck { task_id, lease_id, accepted, reason }))
                            if task_id == spec.task_id && lease_id == sent_lease => {
                            if accepted {
                                let _ = d.state.mark_task_running_for_lease(&task_id, &sent_lease);
                            } else {
                                let _ = d.state.fail_task_for_lease(
                                    &task_id,
                                    reason.unwrap_or_else(|| "remote peer rejected task".into()),
                                    false, chosen, Some(&sent_lease),
                                );
                            }
                        }
                        Ok(None) => {
                            // A relay accepts the envelope without returning a synchronous ACK.
                            let _ = d.state.mark_task_running_for_lease(&spec.task_id, &sent_lease);
                        }
                        Ok(Some(_)) => {
                            warn!(task = %spec.task_id, "ignoring unrelated dispatch reply");
                        }
                        Err(e) => {
                            let needs_attn = spec.semantics == ExecutionSemantics::SideEffect;
                            let _ = d
                                .state
                                .fail_task_for_lease(
                                    &spec.task_id, format!("dispatch error: {e}"), needs_attn,
                                    chosen, Some(&sent_lease),
                                );
                        }
                    }
                });
            }
        }

        Ok(())
    }

    // ---- Public High-Level Operations ----

    async fn validate_target(&self, spec: &TaskSpec) -> Result<()> {
        if let Some(target) = spec.constraints.target_node {
            if target != self.node_id() && !self.telemetries.read().await.get(&target)
                .is_some_and(|t| (Utc::now() - t.timestamp).num_seconds() < 30)
            {
                bail!("target_node is unknown or offline");
            }
        }
        Ok(())
    }

    pub async fn submit_task(&self, spec: TaskSpec) -> Result<(TaskRecord, ScheduleDecision)> {
        self.validate_target(&spec).await?;
        self.enqueue_with_policy(spec).await
    }

    async fn enqueue_with_policy(&self, mut spec: TaskSpec) -> Result<(TaskRecord, ScheduleDecision)> {
        let verdict = evaluate_policy(&self.policy, &spec);
        match verdict {
            PolicyVerdict::Deny(reason) => bail!("blocked by local node policy: {reason}"),
            PolicyVerdict::RequireHitl(reason) => {
                spec.require_hitl = true;
                let rec = self.state.enqueue_task(spec.clone())?;
                let approval = HitlApprovalRecord {
                    approval_id: format!("apr_{}", Uuid::new_v4().simple()),
                    task_id: Some(rec.spec.task_id.clone()),
                    requested_by: self.node_id(),
                    title: format!("Approve: {}", spec.title),
                    summary: reason,
                    diff_preview: serde_json::to_string_pretty(&spec.workload).ok(),
                    risk_level: "high".to_string(),
                    decision: HitlDecision::Pending,
                    decided_by: None,
                    comment: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                };
                self.state.save_approval(&approval)?;
                self.broadcast_approval_push(approval).await;
                let telemetries: Vec<NodeTelemetry> =
                    self.telemetries.read().await.values().cloned().collect();
                let decision = Scheduler::select_node(
                    &spec,
                    &telemetries,
                    &self.mesh.directory().link_qualities(),
                    self.node_id(),
                    &self.policy,
                );
                return Ok((rec, decision));
            }
            PolicyVerdict::Allow => {}
        }

        let telemetries: Vec<NodeTelemetry> =
            self.telemetries.read().await.values().cloned().collect();
        let decision = Scheduler::select_node(
            &spec,
            &telemetries,
            &self.mesh.directory().link_qualities(),
            self.node_id(),
            &self.policy,
        );
        let rec = self.state.enqueue_task(spec)?;
        self.emit_event("task_queued", serde_json::to_value(&rec).unwrap_or_default());
        Ok((rec, decision))
    }

    pub async fn submit_dag(&self, dag: DagSpec) -> Result<DagRunRecord> {
        validate_dag(&dag).map_err(|e| anyhow::anyhow!(e))?;
        for node in &dag.nodes {
            self.validate_target(&node.task).await?;
        }
        let now = Utc::now();
        let run = DagRunRecord {
            dag_id: dag.dag_id.clone(),
            name: dag.name.clone(),
            status: TaskStatus::Running,
            node_task_ids: BTreeMap::new(),
            spec: dag,
            created_at: now,
            updated_at: now,
        };
        self.state.save_dag_run(&run)?;
        self.emit_event("dag_started", serde_json::to_value(&run).unwrap_or_default());
        Ok(run)
    }

    pub async fn create_standalone_approval(
        &self,
        title: String,
        summary: String,
        diff_preview: Option<String>,
        risk_level: String,
    ) -> Result<HitlApprovalRecord> {
        let rec = HitlApprovalRecord {
            approval_id: format!("apr_{}", Uuid::new_v4().simple()),
            task_id: None,
            requested_by: self.node_id(),
            title,
            summary,
            diff_preview,
            risk_level,
            decision: HitlDecision::Pending,
            decided_by: None,
            comment: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        self.state.save_approval(&rec)?;
        self.broadcast_approval_push(rec.clone()).await;
        Ok(rec)
    }

    async fn broadcast_approval_push(&self, record: HitlApprovalRecord) {
        self.emit_event("approval_requested", serde_json::to_value(&record).unwrap_or_default());
        let msg = WireMessage::HitlApprovalPush { record };
        for peer in self.mesh.directory().list() {
            if peer.node_id != self.node_id() {
                let _ = self.mesh.send_to_peer(peer.node_id, &msg).await;
            }
        }
    }

    pub async fn decide_approval(
        &self,
        approval_id: &str,
        decision: HitlDecision,
        comment: Option<String>,
    ) -> Result<HitlApprovalRecord> {
        // StateStore commits the decision and the linked task transition together.
        let updated =
            self.state
                .decide_approval_on_node(approval_id, decision, self.node_id(), comment.clone(), self.node_id())?;
        self.emit_event("approval_decided", serde_json::to_value(&updated).unwrap_or_default());
        let msg = WireMessage::HitlApprovalReply {
            approval_id: approval_id.to_string(),
            decision,
            decided_by: self.node_id(),
            comment,
        };
        for peer in self.mesh.directory().list() {
            if peer.node_id != self.node_id() {
                let _ = self.mesh.send_to_peer(peer.node_id, &msg).await;
            }
        }
        Ok(updated)
    }

    pub async fn issue_pairing_ticket(&self, ttl_secs: i64) -> Result<PairingTicket> {
        let mut endpoints = Vec::new();
        let local_quic = self.mesh.local_quic_addr();
        if local_quic.ip().is_loopback() {
            endpoints.push(local_quic.to_string());
        } else if let Some(lan_ip) = detect_primary_lan_ip() {
            endpoints.push(format!("{lan_ip}:{}", local_quic.port()));
        } else {
            endpoints.push(local_quic.to_string());
        }
        if let Some(wan) = self.public_wan_addr.read().await.clone() {
            if !endpoints.contains(&wan) {
                endpoints.push(wan);
            }
        }
        let ticket = PairingTicket::issue(
            &self.identity,
            &self.config.display_name,
            &self.config.zone,
            endpoints,
            self.config.relay_url.clone(),
            TrustTier::Owner,
            ttl_secs,
        )?;
        Ok(ticket)
    }

    pub async fn join_with_uri(&self, uri: &str) -> Result<PeerRecord> {
        let ticket = PairingTicket::from_uri(uri)?;
        let peer_rec = PeerRecord {
            node_id: ticket.issuer_node_id,
            display_name: ticket.issuer_name.clone(),
            public_key_hex: ticket.issuer_pubkey_hex.clone(),
            x25519_public_hex: ticket.issuer_x25519_hex.clone(),
            trust_tier: ticket.default_trust_tier,
            role: NodeRole::Anchor,
            platform: DevicePlatform::Linux,
            zone: ticket.zone.clone(),
            endpoints: ticket.endpoints.clone(),
            relay_url: ticket.relay_url.clone(),
            mac_address: None,
            last_seen: Utc::now(),
            revoked: false,
        };
        self.state.upsert_peer(&peer_rec)?;

        let mut net_info =
            PeerNetInfo::new(ticket.issuer_node_id, &ticket.issuer_name, &ticket.zone);
        net_info.x25519_public_hex = Some(ticket.issuer_x25519_hex);
        net_info.relay_url = ticket.relay_url;
        for ep in &ticket.endpoints {
            if let Ok(sa) = ep.parse::<SocketAddr>() {
                if braid_transport::directory::is_private_lan_ip(sa.ip()) {
                    net_info.lan_addrs.push(sa);
                } else {
                    net_info.wan_addrs.push(sa);
                }
            }
        }
        self.mesh.register_peer(net_info);

        // Try direct QUIC handshake over ticket endpoints; fall back seamlessly to E2EE Relay!
        let mut direct_ok = false;
        for ep in &ticket.endpoints {
            if let Ok(sa) = ep.parse::<SocketAddr>() {
                if self.handshake_addr(sa).await.is_ok() {
                    direct_ok = true;
                    break;
                }
            }
        }
        if !direct_ok {
            let hello = WireMessage::Hello {
                manifest: self.local_manifest(),
                protocol_version: 1,
            };
            let _ = self.mesh.send_to_peer(ticket.issuer_node_id, &hello).await;
        }

        Ok(peer_rec)
    }

    /// Sends Wake-on-LAN directly if target is in the same zone, or bridges the request
    /// through an online sentinel/node inside the target's zone (e.g. 5G phone -> Home Android -> Home Win).
    pub async fn wake_peer(&self, target_id_or_name: &str) -> Result<String> {
        let peers = self.state.list_peers()?;
        let target = peers
            .into_iter()
            .find(|p| {
                p.node_id.to_hex().starts_with(target_id_or_name)
                    || p.display_name.eq_ignore_ascii_case(target_id_or_name)
            })
            .ok_or_else(|| anyhow::anyhow!("unknown peer '{target_id_or_name}'"))?;

        let mac = target
            .mac_address
            .clone()
            .ok_or_else(|| anyhow::anyhow!("peer '{}' has no configured MAC address", target.display_name))?;

        if target.zone.eq_ignore_ascii_case(&self.config.zone) {
            return send_wake_on_lan(&mac, None);
        }

        // Cross-zone WoL bridge: find an online peer residing in `target.zone`
        let telemetries = self.telemetries.read().await.clone();
        let bridge_peer = telemetries
            .values()
            .find(|t| t.node_id != self.node_id() && t.zone.eq_ignore_ascii_case(&target.zone))
            .map(|t| t.node_id);

        if let Some(bridge_id) = bridge_peer {
            let reply = self
                .mesh
                .send_to_peer(
                    bridge_id,
                    &WireMessage::WakePeerRequest {
                        target_node_id: target.node_id,
                        mac_address: mac,
                        broadcast_addr: None,
                    },
                )
                .await?;
            if let Some(WireMessage::WakePeerAck { sent, detail, .. }) = reply {
                if sent {
                    return Ok(format!("bridged via {}: {detail}", bridge_id.short()));
                }
                bail!("bridge {} failed WoL: {detail}", bridge_id.short());
            }
            return Ok(format!("dispatched cross-zone WoL request via {}", bridge_id.short()));
        }

        // Fallback to local broadcast if no remote zone sentinel is online
        send_wake_on_lan(&mac, None)
    }

    pub async fn set_politeness_mode(&self, mode: PolitenessMode) {
        *self.politeness_mode.write().await = mode;
        if let Some(t) = self.telemetries.write().await.get_mut(&self.node_id()) {
            t.politeness_mode = mode;
        }
        self.emit_event("mode_changed", serde_json::json!({ "mode": mode }));
    }

    pub async fn revoke_node(&self, node_id: NodeId, reason: String) -> Result<()> {
        let cert = issue_revocation(&self.identity, node_id, reason)?;
        self.mesh.verifier().revoke_node(node_id);
        self.state.revoke_peer(node_id)?;
        let msg = WireMessage::RevocationBroadcast { cert };
        for peer in self.mesh.directory().list() {
            if peer.node_id != self.node_id() {
                let _ = self.mesh.send_to_peer(peer.node_id, &msg).await;
            }
        }
        Ok(())
    }

    pub async fn cluster_status_snapshot(&self) -> ClusterStatusSnapshot {
        let telemetries = self.telemetries.read().await.clone();
        let links = self.mesh.directory().link_qualities();
        let now = Utc::now();

        let mut nodes = Vec::new();
        for (nid, t) in telemetries {
            let is_local = nid == self.node_id();
            let online = is_local || (now - t.timestamp).num_seconds() < 30;
            let link = if is_local {
                LinkQuality {
                    path_type: LocalityTier::LanDirect,
                    rtt_ms: 0,
                    est_mbps: 10_000.0,
                    metered: false,
                    active_endpoint: Some("local".into()),
                    measured_at: now,
                }
            } else {
                links.get(&nid).cloned().unwrap_or_default()
            };
            nodes.push(NodeStatusEntry {
                telemetry: t,
                link,
                is_local,
                online,
            });
        }
        nodes.sort_by(|a, b| {
            b.is_local
                .cmp(&a.is_local)
                .then_with(|| a.telemetry.zone.cmp(&b.telemetry.zone))
                .then_with(|| a.telemetry.display_name.cmp(&b.telemetry.display_name))
        });

        let tasks = self.state.list_tasks(200).unwrap_or_default();
        let active_tasks = tasks.iter().filter(|t| t.status.is_active()).count();
        let queued_tasks = tasks
            .iter()
            .filter(|t| t.status == TaskStatus::Queued)
            .count();
        let pending_approvals = self
            .state
            .list_approvals()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.decision == HitlDecision::Pending)
            .count();

        let leader = {
            let mut el = self.election.write().await;
            let guard = self.telemetries.read().await;
            el.evaluate(&guard, self.node_id(), Utc::now()).clone()
        };
        let is_leader = leader.leader_id == Some(self.node_id());

        ClusterStatusSnapshot {
            local_node_id: self.node_id(),
            display_name: self.config.display_name.clone(),
            zone: self.config.zone.clone(),
            quic_addr: self.mesh.local_quic_addr().to_string(),
            http_addr: self.http_addr.read().await.clone(),
            relay_url: self.config.relay_url.clone(),
            public_wan_addr: self.public_wan_addr.read().await.clone(),
            politeness_mode: *self.politeness_mode.read().await,
            nodes,
            active_tasks,
            queued_tasks,
            pending_approvals,
            memory_merkle_root: self.state.memory_merkle_root().unwrap_or_default(),
            leader,
            is_leader,
        }
    }

    pub fn emit_event(&self, kind: &str, payload: serde_json::Value) {
        let _ = self.events_tx.send(serde_json::json!({
            "event": kind,
            "timestamp": Utc::now().to_rfc3339(),
            "data": payload,
        }));
    }

    pub fn memory_put_signed(
        &self,
        namespace: &str,
        key: &str,
        expected_rev: Option<u64>,
        value: &str,
    ) -> Result<MemoryEntry> {
        let sig = self
            .identity
            .sign_hex(format!("{namespace}:{key}:{value}").as_bytes());
        let entry = self
            .state
            .memory_put(namespace, key, expected_rev, value, self.node_id(), &sig)?;
        Ok(entry)
    }

    pub async fn sync_memory_to_owner_peers(&self) {
        let Ok(delta) = self.state.memory_delta_since(None) else {
            return;
        };
        let peers = self.state.list_peers().unwrap_or_default();
        for p in peers {
            if p.node_id != self.node_id() && !p.revoked && p.trust_tier == TrustTier::Owner {
                let _ = self
                    .mesh
                    .send_to_peer(
                        p.node_id,
                        &WireMessage::MemorySyncResponse {
                            delta: delta.clone(),
                        },
                    )
                    .await;
            }
        }
    }
}

fn reqwest_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn base64_encode(data: &[u8]) -> String {
    use std::fmt::Write;
    // Compact base64 via standard alphabet using braid_crypto / hex fallback? No, write clean RFC4648 base64:
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let _ = out.write_char(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        let _ = out.write_char(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            let _ = out.write_char(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            let _ = out.write_char(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn detect_primary_lan_ip() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip())
}
