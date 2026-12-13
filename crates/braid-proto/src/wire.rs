use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{NodeId, RevocationCertificate};
use crate::memory::{ArtifactRef, MemoryDelta};
use crate::telemetry::{NodeManifest, NodeTelemetry};
use crate::workload::{ExecutionLease, HitlApprovalRecord, HitlDecision, TaskResult, TaskSpec};

/// Framed control & data messages exchanged over QUIC streams or E2EE relay envelopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireMessage {
    Hello {
        manifest: NodeManifest,
        protocol_version: u16,
    },
    HelloAck {
        manifest: NodeManifest,
        accepted: bool,
        reason: Option<String>,
    },
    TelemetryPush {
        telemetry: NodeTelemetry,
    },
    Heartbeat {
        node_id: NodeId,
        epoch: u64,
        sent_at: DateTime<Utc>,
    },
    TaskDispatch {
        spec: TaskSpec,
        lease: ExecutionLease,
        memory_context: Vec<crate::memory::MemoryEntry>,
    },
    TaskAck {
        task_id: String,
        lease_id: String,
        accepted: bool,
        reason: Option<String>,
    },
    TaskProgress {
        task_id: String,
        node_id: NodeId,
        chunk: String,
        is_stderr: bool,
    },
    TaskComplete {
        result: TaskResult,
        // Older peers omit this. Only the first assignment may accept an untagged reply.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_id: Option<String>,
    },
    TaskFailed {
        task_id: String,
        node_id: NodeId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_id: Option<String>,
        error: String,
        needs_attention: bool,
    },
    PreemptSignal {
        task_id: String,
        lease_id: String,
        reason: String,
    },
    MemorySyncRequest {
        merkle_root: String,
        since: Option<DateTime<Utc>>,
    },
    MemorySyncResponse {
        delta: MemoryDelta,
    },
    ArtifactFetchRequest {
        blake3_hex: String,
    },
    ArtifactFetchResponse {
        artifact: Option<ArtifactRef>,
        compressed_bytes_b64: Option<String>,
    },
    WakePeerRequest {
        target_node_id: NodeId,
        mac_address: String,
        broadcast_addr: Option<String>,
    },
    WakePeerAck {
        target_node_id: NodeId,
        sent: bool,
        detail: String,
    },
    HitlApprovalPush {
        record: HitlApprovalRecord,
    },
    HitlApprovalReply {
        approval_id: String,
        decision: HitlDecision,
        decided_by: NodeId,
        comment: Option<String>,
    },
    RevocationBroadcast {
        cert: RevocationCertificate,
    },
    LlmProxyRequest {
        request_id: String,
        endpoint_kind: String,
        model: String,
        payload: serde_json::Value,
    },
    LlmProxyResponse {
        request_id: String,
        status: u16,
        body: serde_json::Value,
    },
}

/// End-to-end encrypted packet forwarded by `braid-relay`.
/// Routing and signature metadata are public. Only the recipient can read the payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayEnvelope {
    pub from: NodeId,
    pub to: NodeId,
    pub sender_ed25519_hex: String,
    pub ephemeral_x25519_hex: String,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
    pub sent_at: DateTime<Utc>,
    pub signature_hex: String,
}

/// WebSocket authentication handshake between a Braid node and `braid-relay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelayFrame {
    Challenge {
        nonce_hex: String,
    },
    Authenticate {
        node_id: NodeId,
        public_key_hex: String,
        signature_hex: String,
    },
    Authenticated {
        ok: bool,
        queued_messages: usize,
        error: Option<String>,
    },
    Forward {
        envelope: RelayEnvelope,
    },
    Ping,
    Pong,
}
