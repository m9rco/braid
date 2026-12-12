use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;
use braid_proto::{LocalityTier, NodeId, RelayEnvelope};

/// Pluggable async E2EE transport fallback (Tier 3) enabling serverless/zero-VPS WAN relays
/// such as private S3/R2/COS object dropboxes, Cloudflare Workers, or custom covert tunnels.
///
/// Every payload passed to a plugin is ALREADY end-to-end encrypted (`RelayEnvelope`), so
/// third-party storage or relay providers remain strictly zero-knowledge.
#[async_trait]
pub trait TransportPlugin: Send + Sync {
    fn name(&self) -> &str;

    fn locality_tier(&self) -> LocalityTier {
        LocalityTier::Relayed
    }

    async fn push_envelope(&self, envelope: &RelayEnvelope) -> Result<()>;

    async fn poll_envelopes(&self, recipient: NodeId) -> Result<Vec<RelayEnvelope>>;
}

/// In-memory mailbox plugin useful for deterministic offline / serverless relay testing.
#[derive(Default)]
pub struct InMemoryMailboxPlugin {
    boxes: Mutex<HashMap<NodeId, VecDeque<RelayEnvelope>>>,
}

#[async_trait]
impl TransportPlugin for InMemoryMailboxPlugin {
    fn name(&self) -> &str {
        "in-memory-mailbox"
    }

    async fn push_envelope(&self, envelope: &RelayEnvelope) -> Result<()> {
        let mut guard = self.boxes.lock().unwrap();
        guard
            .entry(envelope.to)
            .or_default()
            .push_back(envelope.clone());
        Ok(())
    }

    async fn poll_envelopes(&self, recipient: NodeId) -> Result<Vec<RelayEnvelope>> {
        let mut guard = self.boxes.lock().unwrap();
        let q = guard.remove(&recipient).unwrap_or_default();
        Ok(q.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_crypto::{NodeIdentity, open_relay_envelope, seal_relay_envelope};
    use braid_proto::WireMessage;
    use chrono::Utc;

    #[tokio::test]
    async fn serverless_mailbox_plugin_delivers_e2ee_envelope() {
        let plugin = InMemoryMailboxPlugin::default();
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let msg = WireMessage::Heartbeat {
            node_id: alice.node_id(),
            epoch: 42,
            sent_at: Utc::now(),
        };
        let env = seal_relay_envelope(&alice, bob.node_id(), &bob.x25519_public_hex(), &msg)
            .unwrap();
        plugin.push_envelope(&env).await.unwrap();

        let received = plugin.poll_envelopes(bob.node_id()).await.unwrap();
        assert_eq!(received.len(), 1);
        let opened = open_relay_envelope(&bob, &received[0]).unwrap();
        assert!(matches!(opened, WireMessage::Heartbeat { epoch: 42, .. }));
    }
}
