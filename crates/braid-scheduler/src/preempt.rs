use std::collections::HashMap;

use braid_proto::{
    ExecutionSemantics, NodeId, NodeTelemetry, PolitenessMode, TaskPriority, TaskRecord,
    ThermalState,
};

#[derive(Debug, Clone)]
pub struct PreemptionCandidate {
    pub task_id: String,
    pub lease_id: String,
    pub node_id: NodeId,
    pub reason: String,
}

/// Inspects active tasks against live telemetry to gracefully preempt `P2Scavenger`
/// workloads when a human returns to the keyboard, a mobile phone unplugs, or thermals spike.
pub fn detect_preemptions(
    active_tasks: &[TaskRecord],
    telemetries: &HashMap<NodeId, NodeTelemetry>,
) -> Vec<PreemptionCandidate> {
    let mut out = Vec::new();
    for task in active_tasks {
        if !task.status.is_active()
            || task.spec.priority != TaskPriority::P2Scavenger
            || task.spec.semantics != ExecutionSemantics::Idempotent
        {
            continue;
        }
        let (Some(node_id), Some(lease)) = (task.assigned_node, &task.lease) else {
            continue;
        };
        let Some(t) = telemetries.get(&node_id) else {
            continue;
        };

        let reason = if t.politeness_mode == PolitenessMode::Dnd {
            Some("node switched to DND mode".to_string())
        } else if t.politeness_mode == PolitenessMode::Auto && t.user_idle_secs < 10 && !t.platform.is_mobile() {
            Some(format!("human returned to keyboard (idle={}s)", t.user_idle_secs))
        } else if t.platform.is_mobile() && !t.is_mobile_charging_ready() {
            Some("mobile device unplugged or battery/thermal threshold exceeded".to_string())
        } else if t.thermal >= ThermalState::Serious {
            Some(format!("thermal pressure {:?}", t.thermal))
        } else {
            None
        };

        if let Some(r) = reason {
            out.push(PreemptionCandidate {
                task_id: task.spec.task_id.clone(),
                lease_id: lease.lease_id.clone(),
                node_id,
                reason: r,
            });
        }
    }
    out
}
