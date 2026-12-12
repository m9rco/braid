use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Permanent cryptographic node identifier derived as `BLAKE3(ed25519_public_key)`.
/// Completely decoupled from IP addresses so nodes roam seamlessly across LAN, WAN, and 5G.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 32]);

#[derive(Debug, Error)]
pub enum NodeIdError {
    #[error("invalid node id hex: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid node id length: expected 32 bytes, got {0}")]
    InvalidLength(usize),
}

impl NodeId {
    pub fn from_public_key(public_key_bytes: &[u8]) -> Self {
        let hash = blake3::hash(public_key_bytes);
        Self(*hash.as_bytes())
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Human-friendly 12-char prefix for CLI/TUI display.
    pub fn short(&self) -> String {
        self.to_hex()[..12].to_string()
    }

    /// URI used in mutual TLS X.509 Subject Alternative Name.
    pub fn to_urn(&self) -> String {
        format!("urn:braid:node:{}", self.to_hex())
    }

    pub fn from_urn(urn: &str) -> Result<Self, NodeIdError> {
        let hex_part = urn.strip_prefix("urn:braid:node:").unwrap_or(urn);
        Self::from_str(hex_part)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.short())
    }
}

impl FromStr for NodeId {
    type Err = NodeIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s.trim())?;
        if bytes.len() != 32 {
            return Err(NodeIdError::InvalidLength(bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Three-tier zero-trust boundary enabling personal devices, rented cloud GPUs,
/// and federated collaborators to share one mesh without leaking private state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Highest trust: personal devices (2 Mac + 1 Win + 1 iOS + 1 Android).
    /// Full E2EE shared memory, personal repos, and HITL approval authority.
    Owner = 0,
    /// Semi-trusted compute (e.g. rented cloud GPU or VPS).
    /// Stateless inference and sandbox builds only; zero shared memory sync.
    ComputeOnly = 1,
    /// External collaborator machine governed strictly by scoped UCAN grants.
    Federated = 2,
}

impl Default for TrustTier {
    fn default() -> Self {
        Self::Owner
    }
}

impl TrustTier {
    /// Returns true if `self` satisfies a requirement of `required`.
    /// Note: lower numeric value = higher trust (`Owner` satisfies `ComputeOnly`).
    pub fn satisfies(&self, required: TrustTier) -> bool {
        (*self as u8) <= (required as u8)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    MacOS,
    Windows,
    Linux,
    Android,
    Ios,
}

impl DevicePlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOS
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(target_os = "ios")]
        {
            Self::Ios
        }
        #[cfg(all(
            not(target_os = "macos"),
            not(target_os = "windows"),
            not(target_os = "android"),
            not(target_os = "ios")
        ))]
        {
            Self::Linux
        }
    }

    pub fn is_mobile(&self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MacOS => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }
}

impl fmt::Display for DevicePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Stable coordinator anchor (e.g. always-on Mac/VPS) providing rendezvous & lease authority.
    Anchor,
    /// Desktop/server compute worker executing agents, LLMs, and builds.
    Worker,
    /// Low-power 24x7 sentinel (e.g. Android) providing WoL bridging, presence, and charging compute.
    Sentinel,
    /// Mobile/transient edge console (e.g. iOS) providing HITL approvals, voice dispatch, and Shortcuts.
    Edge,
}

impl Default for NodeRole {
    fn default() -> Self {
        Self::Worker
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub node_id: NodeId,
    pub display_name: String,
    pub public_key_hex: String,
    pub x25519_public_hex: String,
    pub trust_tier: TrustTier,
    pub role: NodeRole,
    pub platform: DevicePlatform,
    pub zone: String,
    pub endpoints: Vec<String>,
    pub relay_url: Option<String>,
    pub mac_address: Option<String>,
    pub last_seen: DateTime<Utc>,
    pub revoked: bool,
}

/// UCAN-inspired offline verifiable capability grant signed with Ed25519.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub grant_id: String,
    pub issuer: NodeId,
    pub issuer_pubkey_hex: String,
    pub audience: NodeId,
    pub trust_tier: TrustTier,
    /// Scoped capability strings such as `execute:inference`, `execute:shell`, `memory:read`, `*`.
    pub capabilities: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationCertificate {
    pub revoked_node_id: NodeId,
    pub issuer: NodeId,
    pub issuer_pubkey_hex: String,
    pub reason: String,
    pub revoked_at: DateTime<Utc>,
    pub signature_hex: String,
}
