use std::collections::HashMap;

use braid_proto::{
    LinkQuality, LocalityTier, NodeId, NodePolicy, NodeTelemetry, PolitenessMode, TaskPriority,
    TaskSpec, ThermalState, WorkloadSpec,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateScore {
    pub node_id: NodeId,
    pub display_name: String,
    pub zone: String,
    pub eligible: bool,
    pub score: f64,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleDecision {
    pub selected: Option<NodeId>,
    pub candidates: Vec<CandidateScore>,
}

/// Six-dimensional resource-, politeness-, data-gravity-, cost-, and trust-aware scheduler.
pub struct Scheduler;

impl Scheduler {
    pub fn select_node(
        spec: &TaskSpec,
        telemetries: &[NodeTelemetry],
        link_qualities: &HashMap<NodeId, LinkQuality>,
        local_node_id: NodeId,
        default_policy: &NodePolicy,
    ) -> ScheduleDecision {
        let input_bytes: u64 = spec
            .constraints
            .input_artifacts
            .iter()
            .map(|a| a.size_bytes)
            .sum();

        let mut evaluated = Vec::with_capacity(telemetries.len());

        for node in telemetries {
            let mut reasons = Vec::new();
            let mut eligible = true;

            let link = if node.node_id == local_node_id {
                LinkQuality {
                    path_type: LocalityTier::LanDirect,
                    rtt_ms: 0,
                    est_mbps: 10_000.0,
                    metered: false,
                    active_endpoint: Some("local".into()),
                    measured_at: node.timestamp,
                }
            } else {
                link_qualities.get(&node.node_id).cloned().unwrap_or_default()
            };

            // ---- Hard Constraints ----

            if let Some(target) = spec.constraints.target_node {
                if node.node_id != target {
                    eligible = false;
                    reasons.push("not target_node".into());
                }
            }

            if !node.trust_tier.satisfies(spec.constraints.required_trust_tier) {
                eligible = false;
                reasons.push(format!(
                    "trust_tier {:?} < required {:?}",
                    node.trust_tier, spec.constraints.required_trust_tier
                ));
            }

            if node.politeness_mode == PolitenessMode::Dnd && spec.constraints.target_node != Some(node.node_id) {
                eligible = false;
                reasons.push("node in DND mode".into());
            }

            if node.active_tasks >= node.max_slots {
                eligible = false;
                reasons.push(format!(
                    "slots full ({}/{})",
                    node.active_tasks, node.max_slots
                ));
            }

            if node.thermal >= ThermalState::Critical {
                eligible = false;
                reasons.push("thermal critical".into());
            }

            if let Some(req_os) = spec.constraints.required_platform {
                if node.platform != req_os {
                    eligible = false;
                    reasons.push(format!("platform {} != {}", node.platform, req_os));
                }
            }

            if let Some(min_ram) = spec.constraints.min_ram_mb {
                if node.available_ram_mb < min_ram {
                    eligible = false;
                    reasons.push(format!(
                        "available RAM {}MB < {}MB",
                        node.available_ram_mb, min_ram
                    ));
                }
            }

            if let Some(min_vram) = spec.constraints.min_vram_mb {
                if node.max_free_vram_mb() < min_vram {
                    eligible = false;
                    reasons.push(format!(
                        "free VRAM {}MB < {}MB",
                        node.max_free_vram_mb(),
                        min_vram
                    ));
                }
            }

            for cap in &spec.constraints.required_capabilities {
                if !node.has_capability(cap) {
                    eligible = false;
                    reasons.push(format!("missing capability '{cap}'"));
                }
            }

            // Workload-specific capability checks
            match &spec.workload {
                WorkloadSpec::ComputeJob { command, .. }
                    if matches!(command.as_str(), "uname" | "rustc") && !node.has_capability(command) =>
                {
                    eligible = false;
                    reasons.push(format!("missing executable '{command}'"));
                }
                WorkloadSpec::AgentTask { adapter, .. } => {
                    if !node.has_capability(&format!("agent:{adapter}")) {
                        eligible = false;
                        reasons.push(format!("CLI agent '{adapter}' not installed"));
                    }
                    if let Some(max_cost) = spec.constraints.max_cost_tier {
                        if let Some(ag) = node
                            .agents
                            .iter()
                            .find(|a| a.name.eq_ignore_ascii_case(adapter))
                        {
                            if ag.cost_tier > max_cost {
                                eligible = false;
                                reasons.push(format!(
                                    "agent cost tier {} > max {}",
                                    ag.cost_tier, max_cost
                                ));
                            }
                        }
                    }
                }
                WorkloadSpec::InferenceCall { model, .. } => {
                    if node.has_warm_model(model).is_none() && node.warm_models.is_empty() {
                        eligible = false;
                        reasons.push(format!("no local LLM runtime for '{model}'"));
                    }
                }
                _ => {}
            }

            // Metered network guard (protect 5G cellular links from heavy payload sync)
            if link.metered && !spec.constraints.allow_metered && input_bytes > 512 * 1024 {
                eligible = false;
                reasons.push("metered link blocked for >512KB payload".into());
            }

            // Politeness & Idle Scavenging guard for P2 background tasks
            if spec.priority == TaskPriority::P2Scavenger {
                if node.platform.is_mobile() && !node.is_mobile_charging_ready() {
                    eligible = false;
                    reasons.push("mobile not charging/cool/battery>=80% for P2".into());
                } else if node.politeness_mode == PolitenessMode::Auto {
                    let idle_ok = node.user_idle_secs >= default_policy.p2_min_idle_secs
                        || (node.power.is_plugged_in() && node.cpu_usage_pct < 25.0);
                    if !idle_ok {
                        eligible = false;
                        reasons.push(format!(
                            "human active (idle={}s, cpu={:.0}%) blocks P2",
                            node.user_idle_secs, node.cpu_usage_pct
                        ));
                    }
                }
                if node.cpu_usage_pct > default_policy.p2_max_cpu_pct {
                    eligible = false;
                    reasons.push(format!(
                        "cpu {:.0}% > P2 cap {:.0}%",
                        node.cpu_usage_pct, default_policy.p2_max_cpu_pct
                    ));
                }
            }

            // ---- 6-Dimensional Soft Scoring ----
            let mut score = 0.0f64;

            if eligible {
                // 1. Model Warmth & Accelerator Affinity
                let desired_model = spec.constraints.preferred_model.as_deref().or_else(|| {
                    if let WorkloadSpec::InferenceCall { model, .. } = &spec.workload {
                        Some(model.as_str())
                    } else {
                        None
                    }
                });
                if let Some(model) = desired_model {
                    if let Some(wm) = node.has_warm_model(model) {
                        if wm.loaded_in_memory {
                            score += 45.0;
                            reasons.push(format!("+45 warm model '{}' in RAM/VRAM", wm.name));
                        } else {
                            score += 20.0;
                            reasons.push(format!("+20 model '{}' installed locally", wm.name));
                        }
                    }
                }

                // 2. Resource Headroom (CPU + RAM + GPU)
                let cpu_free = (100.0 - node.cpu_usage_pct.clamp(0.0, 100.0)) as f64;
                let ram_ratio = if node.total_ram_mb > 0 {
                    node.available_ram_mb as f64 / node.total_ram_mb as f64
                } else {
                    0.5
                };
                let headroom = (cpu_free * 0.18) + (ram_ratio * 14.0);
                score += headroom;
                reasons.push(format!("+{headroom:.1} compute headroom"));

                if node.max_free_vram_mb() >= 8192 {
                    score += 10.0;
                    reasons.push("+10 high VRAM headroom".into());
                }

                // 3. Human-Politeness & Idle Harvesting Bonus
                if node.politeness_mode == PolitenessMode::Harvest {
                    score += 18.0;
                    reasons.push("+18 Harvest mode".into());
                } else if node.user_idle_secs >= 180 {
                    score += 15.0;
                    reasons.push(format!("+15 user idle ({}s)", node.user_idle_secs));
                } else if node.user_idle_secs < 15 && spec.priority != TaskPriority::P0Interactive {
                    score -= 12.0;
                    reasons.push("-12 human actively typing".into());
                }

                // 4. Data Gravity & Network Locality (LAN vs WAN vs Relay vs 5G)
                let locality_score = match link.path_type {
                    LocalityTier::LanDirect => 24.0,
                    LocalityTier::WanDirect => 12.0,
                    LocalityTier::Relayed => 2.0,
                    LocalityTier::CellularMetered => -25.0,
                };
                score += locality_score;
                reasons.push(format!(
                    "{locality_score:+.0} link {:?} ({}ms)",
                    link.path_type, link.rtt_ms
                ));

                if let Some(pref_zone) = &spec.constraints.preferred_zone {
                    if node.zone.eq_ignore_ascii_case(pref_zone) {
                        score += 14.0;
                        reasons.push(format!("+14 preferred zone '{pref_zone}'"));
                    }
                }

                // Zone data-gravity bonus when input artifacts are already cached in node's zone
                let cached_in_zone = spec
                    .constraints
                    .input_artifacts
                    .iter()
                    .any(|a| a.zone_hints.iter().any(|z| z.eq_ignore_ascii_case(&node.zone)));
                if cached_in_zone {
                    score += 15.0;
                    reasons.push("+15 input artifacts cached in zone".into());
                } else if input_bytes > 0 && link.est_mbps > 0.0 {
                    // Estimated transfer time penalty in seconds
                    let transfer_secs = (input_bytes as f64 * 8.0) / (link.est_mbps as f64 * 1_000_000.0);
                    let transfer_penalty = (transfer_secs * 2.0).min(30.0);
                    if transfer_penalty > 0.5 {
                        score -= transfer_penalty;
                        reasons.push(format!("-{transfer_penalty:.1} WAN transfer gravity"));
                    }
                }

                // 5. Slot Load Balancing Penalty
                let slot_penalty = (node.active_tasks as f64) * 10.0;
                if slot_penalty > 0.0 {
                    score -= slot_penalty;
                    reasons.push(format!("-{slot_penalty:.0} active tasks ({})", node.active_tasks));
                }

                // 6. Power & Thermal Penalty
                if !node.power.is_plugged_in() {
                    score -= 14.0;
                    reasons.push("-14 running on battery".into());
                }
                if node.thermal == ThermalState::Serious {
                    score -= 20.0;
                    reasons.push("-20 thermal throttling".into());
                }
            }

            evaluated.push(CandidateScore {
                node_id: node.node_id,
                display_name: node.display_name.clone(),
                zone: node.zone.clone(),
                eligible,
                score,
                reasons,
            });
        }

        evaluated.sort_by(|a, b| {
            b.eligible
                .cmp(&a.eligible)
                .then_with(|| b.score.total_cmp(&a.score))
        });

        let selected = evaluated.first().filter(|c| c.eligible).map(|c| c.node_id);
        ScheduleDecision {
            selected,
            candidates: evaluated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_proto::{
        DevicePlatform, GpuInfo, NodeRole, PowerState, TrustTier, WarmModelInfo,
    };
    use chrono::Utc;

    fn mock_node(
        seed: u8,
        name: &str,
        platform: DevicePlatform,
        zone: &str,
        idle_secs: u64,
        vram_mb: u64,
        warm_model: Option<&str>,
    ) -> NodeTelemetry {
        NodeTelemetry {
            node_id: NodeId::from_bytes([seed; 32]),
            display_name: name.into(),
            platform,
            arch: "aarch64".into(),
            role: NodeRole::Worker,
            trust_tier: TrustTier::Owner,
            zone: zone.into(),
            politeness_mode: PolitenessMode::Auto,
            cpu_cores: 12,
            cpu_usage_pct: 15.0,
            total_ram_mb: 65536,
            available_ram_mb: 48000,
            gpus: if vram_mb > 0 {
                vec![GpuInfo {
                    name: "GPU".into(),
                    backend: if platform == DevicePlatform::Windows {
                        "cuda".into()
                    } else {
                        "metal".into()
                    },
                    total_vram_mb: vram_mb,
                    free_vram_mb: vram_mb,
                    utilization_pct: 5.0,
                    temp_celsius: Some(50),
                    unified_memory: platform == DevicePlatform::MacOS,
                }]
            } else {
                vec![]
            },
            power: PowerState::Ac,
            thermal: ThermalState::Nominal,
            user_idle_secs: idle_secs,
            active_tasks: 0,
            max_slots: 3,
            capabilities: vec!["shell".into(), "cargo".into()],
            agents: vec![],
            warm_models: warm_model
                .map(|m| {
                    vec![WarmModelInfo {
                        name: m.into(),
                        backend: "mlx".into(),
                        endpoint: "http://127.0.0.1:8080".into(),
                        loaded_in_memory: true,
                        size_mb: 18000,
                    }]
                })
                .unwrap_or_default(),
            mac_address: None,
            http_port: 7420,
            quic_port: 7421,
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn prefers_idle_home_mac_with_warm_model_over_busy_work_mac() {
        let work_mac = mock_node(1, "work-mac", DevicePlatform::MacOS, "office", 2, 16000, None);
        let home_mac = mock_node(
            2,
            "home-mac",
            DevicePlatform::MacOS,
            "home",
            600,
            48000,
            Some("qwen2.5-coder:32b"),
        );
        let win_gpu = mock_node(3, "home-win", DevicePlatform::Windows, "home", 900, 24000, None);

        let mut task = TaskSpec::new(
            "code review",
            WorkloadSpec::InferenceCall {
                model: "qwen2.5-coder:32b".into(),
                endpoint_kind: "chat".into(),
                payload: serde_json::json!({}),
            },
        );
        task.priority = TaskPriority::P2Scavenger;

        let links = HashMap::new();
        let decision = Scheduler::select_node(
            &task,
            &[work_mac.clone(), home_mac.clone(), win_gpu],
            &links,
            work_mac.node_id,
            &NodePolicy::default(),
        );
        assert_eq!(decision.selected, Some(home_mac.node_id));
    }

    #[test]
    fn explicit_target_cannot_fall_back_to_an_idle_node_in_the_preferred_zone() {
        let local = mock_node(1, "local", DevicePlatform::MacOS, "home", 900, 16000, None);
        let mut remote = mock_node(2, "remote", DevicePlatform::MacOS, "office", 5, 16000, None);
        let mut task = TaskSpec::new(
            "read host name",
            WorkloadSpec::ComputeJob {
                command: "hostname".into(), args: vec![], workdir: None,
                git_bundle: None, base_commit: None, env: Default::default(),
            },
        );
        task.constraints.target_node = Some(remote.node_id);
        task.constraints.preferred_zone = Some("home".into());
        let select = |nodes: &[NodeTelemetry]| {
            Scheduler::select_node(&task, nodes, &HashMap::new(), local.node_id, &NodePolicy::default()).selected
        };
        assert_eq!(select(&[local.clone(), remote.clone()]), Some(remote.node_id));
        assert_eq!(select(std::slice::from_ref(&local)), None);
        remote.active_tasks = remote.max_slots;
        assert_eq!(select(&[local.clone(), remote]), None);
    }

    #[test]
    fn enforces_trust_tier_isolation_for_owner_tasks() {
        let mut cloud_gpu = mock_node(9, "rented-gpu", DevicePlatform::Linux, "cloud", 9999, 80000, None);
        cloud_gpu.trust_tier = TrustTier::ComputeOnly;

        let mut task = TaskSpec::new(
            "private repo sync",
            WorkloadSpec::ComputeJob {
                command: "echo".into(),
                args: vec!["hi".into()],
                workdir: None,
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        );
        task.constraints.required_trust_tier = TrustTier::Owner;

        let decision = Scheduler::select_node(
            &task,
            &[cloud_gpu],
            &HashMap::new(),
            NodeId::from_bytes([1; 32]),
            &NodePolicy::default(),
        );
        assert_eq!(decision.selected, None);
    }
}
