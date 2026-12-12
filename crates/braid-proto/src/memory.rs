use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{NodeId, NodeRole, TrustTier};
use crate::telemetry::PolitenessMode;

/// Content-addressed artifact descriptor backed by BLAKE3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub blake3_hex: String,
    pub size_bytes: u64,
    pub filename: String,
    pub media_type: String,
    /// Zones known to cache this blob locally for LanDirect peer fetching.
    pub zone_hints: Vec<String>,
}

/// Versioned shared memory entry supporting optimistic CAS updates and Merkle CRDT sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub namespace: String,
    pub key: String,
    pub rev: u64,
    pub value: String,
    pub updated_by: NodeId,
    pub updated_at: DateTime<Utc>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDelta {
    pub merkle_root: String,
    pub entries: Vec<MemoryEntry>,
}

/// Local sovereignty guardrails enforced independently on each device.
/// Remote coordinators can never escalate permissions beyond this file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePolicy {
    pub allow_shell: bool,
    pub allow_cli_agents: bool,
    pub allow_llm_proxy: bool,
    pub allow_wake_on_lan: bool,
    pub allowed_workdirs: Vec<String>,
    pub denied_command_patterns: Vec<String>,
    pub hitl_required_patterns: Vec<String>,
    pub max_concurrent_slots: u32,
    /// Minimum HID idle seconds before accepting P2 scavenger tasks in Auto mode.
    pub p2_min_idle_secs: u64,
    /// Maximum CPU usage % before pausing P2 acceptance.
    pub p2_max_cpu_pct: f32,
}

impl Default for NodePolicy {
    fn default() -> Self {
        Self {
            allow_shell: true,
            allow_cli_agents: true,
            allow_llm_proxy: true,
            allow_wake_on_lan: true,
            allowed_workdirs: vec![],
            denied_command_patterns: vec![
                "rm -rf /".to_string(),
                "mkfs".to_string(),
                "dd if=".to_string(),
                ":(){:|:&};:".to_string(),
            ],
            hitl_required_patterns: vec![
                "git push --force".to_string(),
                "git reset --hard".to_string(),
                "rm -rf".to_string(),
                "docker system prune".to_string(),
            ],
            max_concurrent_slots: 3,
            p2_min_idle_secs: 180,
            p2_max_cpu_pct: 55.0,
        }
    }
}

/// Node daemon runtime configuration persisted in `~/.braid/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BraidConfig {
    pub display_name: String,
    pub zone: String,
    pub role: NodeRole,
    pub trust_tier: TrustTier,
    pub politeness_mode: PolitenessMode,
    pub quic_bind: String,
    pub http_bind: String,
    pub enable_mdns: bool,
    pub stun_servers: Vec<String>,
    pub relay_url: Option<String>,
    pub static_peers: Vec<String>,
    pub local_llm_endpoints: Vec<String>,
    pub mac_address: Option<String>,
    pub data_dir: Option<String>,
}

impl Default for BraidConfig {
    fn default() -> Self {
        Self {
            display_name: default_hostname(),
            zone: "home".to_string(),
            role: NodeRole::Worker,
            trust_tier: TrustTier::Owner,
            politeness_mode: PolitenessMode::Auto,
            quic_bind: "0.0.0.0:7421".to_string(),
            http_bind: "127.0.0.1:7420".to_string(),
            enable_mdns: true,
            stun_servers: vec![
                "stun.l.google.com:19302".to_string(),
                "stun.cloudflare.com:3478".to_string(),
            ],
            relay_url: None,
            static_peers: vec![],
            local_llm_endpoints: vec![
                "http://127.0.0.1:11434".to_string(),
                "http://127.0.0.1:8080".to_string(),
                "http://127.0.0.1:1234".to_string(),
            ],
            mac_address: None,
            data_dir: None,
        }
    }
}

fn default_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "braid-node".to_string())
}
