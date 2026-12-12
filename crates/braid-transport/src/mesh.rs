use std::net::SocketAddr;
use std::sync::Arc;

use braid_crypto::{BraidPeerVerifier, NodeIdentity};
use braid_proto::{LinkQuality, LocalityTier, NodeId, WireMessage};
use chrono::Utc;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::directory::{PeerDirectory, PeerNetInfo, is_private_lan_ip};
use crate::mdns::LanDiscovery;
use crate::quic::{QuicMeshNode, TransportError};
use crate::relay_client::RelayClient;

pub struct IncomingMeshEvent {
    pub from: NodeId,
    pub path_type: LocalityTier,
    pub message: WireMessage,
    pub reply_tx: Option<oneshot::Sender<Option<WireMessage>>>,
}

/// Unified adaptive multi-path mesh router:
/// Tier 0 (`LanDirect` via mDNS/QUIC) -> Tier 1 (`WanDirect` via STUN/static QUIC)
/// -> Tier 2 (`Relayed` via zero-knowledge E2EE `braid-relay`).
#[derive(Clone)]
pub struct MeshRouter {
    identity: NodeIdentity,
    quic: QuicMeshNode,
    directory: PeerDirectory,
    relay: Option<RelayClient>,
    verifier: Arc<BraidPeerVerifier>,
}

impl MeshRouter {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        bind_addr: SocketAddr,
        identity: NodeIdentity,
        display_name: String,
        zone: String,
        platform: String,
        http_port: u16,
        enable_mdns: bool,
        relay_url: Option<String>,
        verifier: Arc<BraidPeerVerifier>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IncomingMeshEvent>), TransportError> {
        let (quic, mut quic_rx) = QuicMeshNode::bind(bind_addr, &identity, verifier.clone())?;
        let actual_quic_port = quic.local_addr().port();
        let directory = PeerDirectory::new();

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        // Forward incoming QUIC messages and record observed link quality
        let dir_quic = directory.clone();
        let ev_quic = event_tx.clone();
        let quic_verifier = verifier.clone();
        tokio::spawn(async move {
            while let Some(inc) = quic_rx.recv().await {
                if !quic_verifier.is_allowed(inc.from) {
                    continue;
                }
                let tier = if is_private_lan_ip(inc.remote_addr.ip()) {
                    LocalityTier::LanDirect
                } else {
                    LocalityTier::WanDirect
                };
                dir_quic.update_link_quality(
                    inc.from,
                    LinkQuality {
                        path_type: tier,
                        rtt_ms: if tier == LocalityTier::LanDirect { 1 } else { 25 },
                        est_mbps: if tier == LocalityTier::LanDirect {
                            1000.0
                        } else {
                            100.0
                        },
                        metered: false,
                        active_endpoint: Some(inc.remote_addr.to_string()),
                        measured_at: Utc::now(),
                    },
                );
                let _ = ev_quic.send(IncomingMeshEvent {
                    from: inc.from,
                    path_type: tier,
                    message: inc.message,
                    reply_tx: Some(inc.reply_tx),
                });
            }
        });

        // Optional Tier 0 mDNS discovery
        if enable_mdns {
            match LanDiscovery::start(
                identity.node_id(),
                &display_name,
                &zone,
                &platform,
                actual_quic_port,
                http_port,
            ) {
                Ok((_discovery, mut mdns_rx)) => {
                    let dir_mdns = directory.clone();
                    let mdns_verifier = verifier.clone();
                    tokio::spawn(async move {
                        let _keep_alive = _discovery;
                        while let Some(peer) = mdns_rx.recv().await {
                            if !mdns_verifier.is_allowed(peer.node_id) {
                                continue;
                            }
                            for addr in peer.addrs {
                                dir_mdns.record_lan_endpoint(
                                    peer.node_id,
                                    &peer.display_name,
                                    &peer.zone,
                                    addr,
                                );
                            }
                        }
                    });
                    info!(port = actual_quic_port, "mDNS LAN discovery active");
                }
                Err(e) => {
                    warn!(error = %e, "mDNS unavailable, continuing with static/WAN/relay paths");
                }
            }
        }

        // Optional Tier 2 E2EE Relay client
        let relay = relay_url.map(|url| {
            let (client, mut relay_rx) = RelayClient::spawn(identity.clone(), url.clone());
            let dir_relay = directory.clone();
            let ev_relay = event_tx.clone();
            let relay_verifier = verifier.clone();
            tokio::spawn(async move {
                while let Some((from, msg)) = relay_rx.recv().await {
                    if !relay_verifier.is_allowed(from) {
                        continue;
                    }
                    dir_relay.update_link_quality(
                        from,
                        LinkQuality {
                            path_type: LocalityTier::Relayed,
                            rtt_ms: 45,
                            est_mbps: 25.0,
                            metered: false,
                            active_endpoint: Some(url.clone()),
                            measured_at: Utc::now(),
                        },
                    );
                    let _ = ev_relay.send(IncomingMeshEvent {
                        from,
                        path_type: LocalityTier::Relayed,
                        message: msg,
                        reply_tx: None,
                    });
                }
            });
            client
        });

        Ok((
            Self {
                identity,
                quic,
                directory,
                relay,
                verifier,
            },
            event_rx,
        ))
    }

    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    pub fn local_quic_addr(&self) -> SocketAddr {
        self.quic.local_addr()
    }

    pub fn directory(&self) -> &PeerDirectory {
        &self.directory
    }

    pub fn verifier(&self) -> &Arc<BraidPeerVerifier> {
        &self.verifier
    }

    pub fn register_peer(&self, info: PeerNetInfo) {
        self.verifier.allow_node(info.node_id);
        self.directory.upsert_peer(info);
    }

    /// Sends a message to a peer using the best available path:
    /// 1. Direct LAN QUIC -> 2. Direct WAN QUIC -> 3. Zero-Knowledge E2EE Relay.
    /// If the peer is currently known to be `Relayed` (within the last 30s), uses the
    /// hot E2EE Relay path immediately without blocking on repeated NAT timeouts.
    pub async fn send_to_peer(
        &self,
        peer_id: NodeId,
        msg: &WireMessage,
    ) -> Result<Option<WireMessage>, TransportError> {
        if !self.verifier.is_allowed(peer_id) {
            return Err(TransportError::PeerUnreachable(peer_id.short()));
        }
        let Some(peer) = self.directory.get(&peer_id) else {
            return Err(TransportError::PeerUnreachable(peer_id.short()));
        };

        let relay_hot = peer.link_quality.path_type == LocalityTier::Relayed
            && (Utc::now() - peer.link_quality.measured_at).num_seconds() < 30;

        if relay_hot {
            if let (Some(relay), Some(x25519_hex)) = (&self.relay, peer.x25519_public_hex.as_deref()) {
                if relay.send_e2ee(peer_id, x25519_hex, msg).is_ok() {
                    return Ok(None);
                }
            }
        }

        // Try direct paths (LAN first, then WAN)
        for (addr, tier) in peer.ordered_direct_addrs() {
            match self.quic.request(Some(peer_id), addr, msg).await {
                Ok((_, reply, rtt_ms)) => {
                    self.directory.update_link_quality(
                        peer_id,
                        LinkQuality {
                            path_type: tier,
                            rtt_ms,
                            est_mbps: if tier == LocalityTier::LanDirect {
                                1000.0
                            } else {
                                100.0
                            },
                            metered: false,
                            active_endpoint: Some(addr.to_string()),
                            measured_at: Utc::now(),
                        },
                    );
                    return Ok(reply);
                }
                Err(e) => {
                    debug!(peer = %peer_id.short(), %addr, error = %e, "direct path failed, trying next");
                }
            }
        }

        // Fall back to Zero-Knowledge E2EE Relay
        if let (Some(relay), Some(x25519_hex)) = (&self.relay, peer.x25519_public_hex.as_deref()) {
            relay
                .send_e2ee(peer_id, x25519_hex, msg)
                .map_err(|e| TransportError::Quic(e.to_string()))?;
            self.directory.update_link_quality(
                peer_id,
                LinkQuality {
                    path_type: LocalityTier::Relayed,
                    rtt_ms: 50,
                    est_mbps: 25.0,
                    metered: false,
                    active_endpoint: Some(relay.relay_url().to_string()),
                    measured_at: Utc::now(),
                },
            );
            return Ok(None);
        }

        Err(TransportError::PeerUnreachable(peer_id.short()))
    }

    /// Direct dial to a known `SocketAddr` (e.g. during initial join/handshake).
    pub async fn request_addr(
        &self,
        addr: SocketAddr,
        msg: &WireMessage,
    ) -> Result<(NodeId, Option<WireMessage>, u32), TransportError> {
        self.quic.request(None, addr, msg).await
    }

    pub fn shutdown(&self) {
        self.quic.close();
    }
}
