use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{DevicePlatform, NodeId, NodeRole, TrustTier};

/// Adaptive multi-path locality tier reported per peer link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalityTier {
    /// Same physical LAN discovered via mDNS or local subnet (sub-ms, gigabit, free).
    LanDirect = 0,
    /// Direct P2P across WAN via UDP hole punching or Tailscale/WireGuard.
    WanDirect = 1,
    /// Zero-knowledge encrypted relay (`braid-relay` or serverless mailbox).
    Relayed = 2,
    /// Metered mobile cellular link (5G/LTE) — blocks bulk artifact transfers by default.
    CellularMetered = 3,
}

impl Default for LocalityTier {
    fn default() -> Self {
        Self::LanDirect
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkQuality {
    pub path_type: LocalityTier,
    pub rtt_ms: u32,
    pub est_mbps: f32,
    pub metered: bool,
    pub active_endpoint: Option<String>,
    pub measured_at: DateTime<Utc>,
}

impl Default for LinkQuality {
    fn default() -> Self {
        Self {
            path_type: LocalityTier::LanDirect,
            rtt_ms: 1,
            est_mbps: 1000.0,
            metered: false,
            active_endpoint: None,
            measured_at: Utc::now(),
        }
    }
}

/// User-controlled politeness policy for personal devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolitenessMode {
    /// Respect HID user idle, battery, and thermal signals; preempt P2 when user returns.
    Auto,
    /// Contribute maximum spare capacity (e.g. dedicated home machine or overnight shift).
    Harvest,
    /// Do Not Disturb: reject background tasks; keep control/telemetry online only.
    Dnd,
}

impl Default for PolitenessMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerState {
    Ac,
    Charging { battery_pct: u8 },
    Battery { battery_pct: u8 },
    Unknown,
}

impl Default for PowerState {
    fn default() -> Self {
        Self::Unknown
    }
}

impl PowerState {
    pub fn is_plugged_in(&self) -> bool {
        matches!(self, Self::Ac | Self::Charging { .. })
    }

    pub fn battery_pct(&self) -> Option<u8> {
        match self {
            Self::Charging { battery_pct } | Self::Battery { battery_pct } => Some(*battery_pct),
            Self::Ac => Some(100),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    Nominal = 0,
    Fair = 1,
    Serious = 2,
    Critical = 3,
}

impl Default for ThermalState {
    fn default() -> Self {
        Self::Nominal
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    /// e.g. "cuda", "metal", "directml", "vulkan", "apple_ane"
    pub backend: String,
    pub total_vram_mb: u64,
    pub free_vram_mb: u64,
    pub utilization_pct: f32,
    pub temp_celsius: Option<u32>,
    pub unified_memory: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmModelInfo {
    pub name: String,
    /// e.g. "ollama", "mlx", "llama_cpp", "vllm", "openai_compat"
    pub backend: String,
    pub endpoint: String,
    pub loaded_in_memory: bool,
    pub size_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCapability {
    /// e.g. "claude", "codex", "hermes", "opencode", "aider", "gemini"
    pub name: String,
    pub binary_path: String,
    /// Approximate cost tier (0 = free local, 1 = low, 2 = medium, 3 = frontier cloud API)
    pub cost_tier: u8,
    pub available: bool,
}

/// Real-time resource and human-presence telemetry frame emitted every few seconds
/// with zero LLM token overhead.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTelemetry {
    pub node_id: NodeId,
    pub display_name: String,
    pub platform: DevicePlatform,
    pub arch: String,
    pub role: NodeRole,
    pub trust_tier: TrustTier,
    pub zone: String,
    pub politeness_mode: PolitenessMode,
    pub cpu_cores: u32,
    pub cpu_usage_pct: f32,
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub gpus: Vec<GpuInfo>,
    pub power: PowerState,
    pub thermal: ThermalState,
    /// Seconds since last local keyboard/mouse interaction (0 = user actively typing).
    pub user_idle_secs: u64,
    pub active_tasks: u32,
    pub max_slots: u32,
    pub capabilities: Vec<String>,
    pub agents: Vec<AgentCapability>,
    pub warm_models: Vec<WarmModelInfo>,
    pub mac_address: Option<String>,
    pub http_port: u16,
    pub quic_port: u16,
    pub timestamp: DateTime<Utc>,
}

impl NodeTelemetry {
    pub fn max_free_vram_mb(&self) -> u64 {
        self.gpus
            .iter()
            .map(|g| g.free_vram_mb)
            .max()
            .unwrap_or(0)
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        let cap_lower = cap.to_ascii_lowercase();
        if self.platform.as_str() == cap_lower {
            return true;
        }
        if self.capabilities.iter().any(|c| c.eq_ignore_ascii_case(cap)) {
            return true;
        }
        if let Some(agent_name) = cap_lower.strip_prefix("agent:") {
            return self
                .agents
                .iter()
                .any(|a| a.available && a.name.eq_ignore_ascii_case(agent_name));
        }
        if let Some(gpu_backend) = cap_lower.strip_prefix("gpu:") {
            return self
                .gpus
                .iter()
                .any(|g| g.backend.eq_ignore_ascii_case(gpu_backend));
        }
        false
    }

    pub fn has_warm_model(&self, model: &str) -> Option<&WarmModelInfo> {
        self.warm_models.iter().find(|m| {
            m.name.eq_ignore_ascii_case(model)
                || m.name
                    .to_ascii_lowercase()
                    .starts_with(&model.to_ascii_lowercase())
        })
    }

    pub fn is_mobile_charging_ready(&self) -> bool {
        if !self.platform.is_mobile() {
            return true;
        }
        self.power.is_plugged_in()
            && self.power.battery_pct().unwrap_or(0) >= 80
            && self.thermal <= ThermalState::Fair
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeManifest {
    pub node_id: NodeId,
    pub display_name: String,
    pub public_key_hex: String,
    pub x25519_public_hex: String,
    pub platform: DevicePlatform,
    pub arch: String,
    pub role: NodeRole,
    pub trust_tier: TrustTier,
    pub zone: String,
    pub endpoints: Vec<String>,
    pub relay_url: Option<String>,
    pub mac_address: Option<String>,
    pub quic_port: u16,
    pub http_port: u16,
}
