use std::collections::HashMap;

use braid_proto::{NodeId, NodeRole, NodeTelemetry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaderState {
    pub leader_id: Option<NodeId>,
    pub epoch: u64,
    pub elected_at: DateTime<Utc>,
    pub failover_count: u64,
}

/// Deterministic lease-based Anchor Leader Election & Hot-Standby Failover.
///
/// Prevents single-point-of-failure stalls when the primary laptop (e.g. Work Mac)
/// goes to sleep: any online `Anchor` (or fallback `Worker`/`Sentinel`) automatically
/// assumes scheduling leadership once the leader misses heartbeats beyond `lease_timeout_secs`.
#[derive(Debug, Clone)]
pub struct AnchorElection {
    lease_timeout_secs: i64,
    state: LeaderState,
}

impl AnchorElection {
    pub fn new(lease_timeout_secs: i64) -> Self {
        Self {
            lease_timeout_secs: lease_timeout_secs.max(5),
            state: LeaderState {
                leader_id: None,
                epoch: 0,
                elected_at: Utc::now(),
                failover_count: 0,
            },
        }
    }

    pub fn state(&self) -> &LeaderState {
        &self.state
    }

    pub fn is_leader(&self, node_id: NodeId) -> bool {
        self.state.leader_id == Some(node_id)
    }

    /// Re-evaluates leadership against live telemetry timestamps.
    /// Sticky to current healthy leader to avoid churn; deterministically fails over
    /// when the leader becomes stale (sleep / disconnect / power loss).
    pub fn evaluate(
        &mut self,
        telemetries: &HashMap<NodeId, NodeTelemetry>,
        local_node_id: NodeId,
        now: DateTime<Utc>,
    ) -> &LeaderState {
        let is_healthy = |t: &NodeTelemetry| -> bool {
            t.node_id == local_node_id
                || (now - t.timestamp).num_seconds() <= self.lease_timeout_secs
        };

        // Keep current leader if still healthy and eligible (not Edge)
        if let Some(cur) = self.state.leader_id {
            if let Some(t) = telemetries.get(&cur) {
                if is_healthy(t) && t.role != NodeRole::Edge {
                    return &self.state;
                }
            }
        }

        // Elect highest-priority healthy candidate:
        // Anchor > Worker > Sentinel; AC/plugged-in > Battery; deterministic NodeId tie-break
        let mut candidates: Vec<&NodeTelemetry> = telemetries
            .values()
            .filter(|t| is_healthy(t) && t.role != NodeRole::Edge)
            .collect();

        candidates.sort_by(|a, b| {
            role_rank(a.role)
                .cmp(&role_rank(b.role))
                .then_with(|| b.power.is_plugged_in().cmp(&a.power.is_plugged_in()))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let new_leader = candidates.first().map(|t| t.node_id).or(Some(local_node_id));
        if new_leader != self.state.leader_id {
            if self.state.leader_id.is_some() {
                self.state.failover_count += 1;
            }
            self.state.leader_id = new_leader;
            self.state.epoch += 1;
            self.state.elected_at = now;
        }
        &self.state
    }
}

fn role_rank(role: NodeRole) -> u8 {
    match role {
        NodeRole::Anchor => 0,
        NodeRole::Worker => 1,
        NodeRole::Sentinel => 2,
        NodeRole::Edge => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_proto::{DevicePlatform, PolitenessMode, PowerState, ThermalState, TrustTier};
    use chrono::Duration;

    fn node(seed: u8, role: NodeRole, ts: DateTime<Utc>) -> NodeTelemetry {
        NodeTelemetry {
            node_id: NodeId::from_bytes([seed; 32]),
            display_name: format!("node-{seed}"),
            platform: DevicePlatform::MacOS,
            arch: "aarch64".into(),
            role,
            trust_tier: TrustTier::Owner,
            zone: "home".into(),
            politeness_mode: PolitenessMode::Auto,
            cpu_cores: 8,
            cpu_usage_pct: 10.0,
            total_ram_mb: 32768,
            available_ram_mb: 24000,
            gpus: vec![],
            power: PowerState::Ac,
            thermal: ThermalState::Nominal,
            user_idle_secs: 300,
            active_tasks: 0,
            max_slots: 3,
            capabilities: vec![],
            agents: vec![],
            warm_models: vec![],
            mac_address: None,
            http_port: 7420,
            quic_port: 7421,
            timestamp: ts,
        }
    }

    #[test]
    fn anchor_failover_promotes_standby_when_primary_sleeps() {
        let now = Utc::now();
        let mut election = AnchorElection::new(12);
        let work_mac = node(1, NodeRole::Anchor, now);
        let home_mac = node(2, NodeRole::Anchor, now);
        let android = node(3, NodeRole::Sentinel, now);

        let mut map = HashMap::new();
        map.insert(work_mac.node_id, work_mac.clone());
        map.insert(home_mac.node_id, home_mac.clone());
        map.insert(android.node_id, android.clone());

        // Work Mac (lowest NodeId among Anchors) elected at epoch 1
        let st = election.evaluate(&map, home_mac.node_id, now);
        assert_eq!(st.leader_id, Some(work_mac.node_id));
        assert_eq!(st.epoch, 1);

        // Work Mac lid closes -> heartbeat goes stale by 20s -> Home Mac takes over automatically!
        map.get_mut(&work_mac.node_id).unwrap().timestamp = now - Duration::seconds(20);
        let st2 = election.evaluate(&map, home_mac.node_id, now);
        assert_eq!(st2.leader_id, Some(home_mac.node_id));
        assert_eq!(st2.epoch, 2);
        assert_eq!(st2.failover_count, 1);
    }
}
