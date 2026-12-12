use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use braid_proto::{LinkQuality, LocalityTier, NodeId};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct PeerNetInfo {
    pub node_id: NodeId,
    pub display_name: String,
    pub zone: String,
    pub x25519_public_hex: Option<String>,
    pub lan_addrs: Vec<SocketAddr>,
    pub wan_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
    pub link_quality: LinkQuality,
    pub last_seen: DateTime<Utc>,
}

impl PeerNetInfo {
    pub fn new(node_id: NodeId, display_name: impl Into<String>, zone: impl Into<String>) -> Self {
        Self {
            node_id,
            display_name: display_name.into(),
            zone: zone.into(),
            x25519_public_hex: None,
            lan_addrs: Vec::new(),
            wan_addrs: Vec::new(),
            relay_url: None,
            link_quality: LinkQuality::default(),
            last_seen: Utc::now(),
        }
    }

    /// Ordered candidate direct addresses: LAN addresses always tried before WAN addresses.
    pub fn ordered_direct_addrs(&self) -> Vec<(SocketAddr, LocalityTier)> {
        let mut out = Vec::new();
        for addr in &self.lan_addrs {
            out.push((*addr, LocalityTier::LanDirect));
        }
        for addr in &self.wan_addrs {
            if !self.lan_addrs.contains(addr) {
                out.push((*addr, LocalityTier::WanDirect));
            }
        }
        out
    }
}

/// Thread-safe address & path quality directory decoupling NodeId from dynamic IPs.
#[derive(Debug, Clone, Default)]
pub struct PeerDirectory {
    inner: Arc<RwLock<HashMap<NodeId, PeerNetInfo>>>,
}

impl PeerDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_peer(&self, info: PeerNetInfo) {
        if let Ok(mut map) = self.inner.write() {
            map.entry(info.node_id)
                .and_modify(|existing| {
                    if !info.display_name.is_empty() {
                        existing.display_name = info.display_name.clone();
                    }
                    if !info.zone.is_empty() {
                        existing.zone = info.zone.clone();
                    }
                    if info.x25519_public_hex.is_some() {
                        existing.x25519_public_hex = info.x25519_public_hex.clone();
                    }
                    if info.relay_url.is_some() {
                        existing.relay_url = info.relay_url.clone();
                    }
                    for a in &info.lan_addrs {
                        if !existing.lan_addrs.contains(a) {
                            existing.lan_addrs.push(*a);
                        }
                    }
                    for a in &info.wan_addrs {
                        if !existing.wan_addrs.contains(a) {
                            existing.wan_addrs.push(*a);
                        }
                    }
                    existing.last_seen = Utc::now();
                })
                .or_insert(info);
        }
    }

    pub fn record_lan_endpoint(&self, node_id: NodeId, name: &str, zone: &str, addr: SocketAddr) {
        let mut info = PeerNetInfo::new(node_id, name, zone);
        info.lan_addrs.push(addr);
        info.link_quality.path_type = LocalityTier::LanDirect;
        info.link_quality.active_endpoint = Some(addr.to_string());
        self.upsert_peer(info);
    }

    pub fn update_link_quality(&self, node_id: NodeId, quality: LinkQuality) {
        if let Ok(mut map) = self.inner.write() {
            if let Some(peer) = map.get_mut(&node_id) {
                peer.link_quality = quality;
                peer.last_seen = Utc::now();
            }
        }
    }

    // Telemetry arrives every three seconds. It proves liveness, but does not
    // reset the direct-path retry deadline established by the last fallback.
    pub(crate) fn record_relay_rx(&self, node_id: NodeId, url: &str) {
        if let Ok(mut map) = self.inner.write() {
            if let Some(peer) = map.get_mut(&node_id) {
                let now = Utc::now();
                peer.last_seen = now;
                if peer.link_quality.path_type != LocalityTier::Relayed {
                    peer.link_quality = LinkQuality {
                        path_type: LocalityTier::Relayed,
                        rtt_ms: 45,
                        est_mbps: 25.0,
                        metered: false,
                        active_endpoint: Some(url.to_owned()),
                        measured_at: now,
                    };
                }
            }
        }
    }

    pub fn get(&self, node_id: &NodeId) -> Option<PeerNetInfo> {
        self.inner.read().ok()?.get(node_id).cloned()
    }

    pub fn list(&self) -> Vec<PeerNetInfo> {
        self.inner
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn link_qualities(&self) -> HashMap<NodeId, LinkQuality> {
        self.inner
            .read()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (*k, v.link_quality.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub fn is_private_lan_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_traffic_keeps_peer_live_without_postponing_quic_retry() {
        let dir = PeerDirectory::new();
        let id = NodeId::from_bytes([3; 32]);
        let mut peer = PeerNetInfo::new(id, "peer", "home");
        let earlier = Utc::now() - chrono::Duration::seconds(35);
        peer.last_seen = earlier;
        peer.link_quality.path_type = LocalityTier::Relayed;
        peer.link_quality.measured_at = earlier;
        dir.upsert_peer(peer);
        dir.record_relay_rx(id, "wss://relay.example.com/ws");
        let observed = dir.get(&id).unwrap();
        assert!(observed.last_seen > earlier);
        assert_eq!(observed.link_quality.measured_at, earlier);
    }
}
