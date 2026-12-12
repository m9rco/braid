use std::path::Path;

use braid_proto::{NodePolicy, TaskSpec, WorkloadSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    RequireHitl(String),
    Deny(String),
}

/// Enforces local device sovereignty defined in `node-policy.toml`.
/// Remote coordinators can never bypass local denylists or HITL gates.
pub fn evaluate_policy(policy: &NodePolicy, spec: &TaskSpec) -> PolicyVerdict {
    let verdict = match &spec.workload {
        WorkloadSpec::ComputeJob {
            command,
            args,
            workdir,
            ..
        } => {
            if !policy.allow_shell {
                return PolicyVerdict::Deny("local node-policy disables shell execution".into());
            }
            if let Some(wd) = workdir {
                if !is_workdir_allowed(policy, wd) {
                    return PolicyVerdict::Deny(format!(
                        "workdir '{wd}' outside allowed_workdirs"
                    ));
                }
            }
            let full_cmd = format!("{command} {}", args.join(" "));
            for deny in &policy.denied_command_patterns {
                if !deny.is_empty() && full_cmd.contains(deny) {
                    return PolicyVerdict::Deny(format!(
                        "command matched local denylist pattern '{deny}'"
                    ));
                }
            }
            for hitl in &policy.hitl_required_patterns {
                if !hitl.is_empty() && full_cmd.contains(hitl) {
                    return PolicyVerdict::RequireHitl(format!(
                        "command matched HITL gate pattern '{hitl}'"
                    ));
                }
            }
            PolicyVerdict::Allow
        }
        WorkloadSpec::AgentTask {
            prompt, workdir, ..
        } => {
            if !policy.allow_cli_agents {
                return PolicyVerdict::Deny("local node-policy disables CLI agents".into());
            }
            if let Some(wd) = workdir {
                if !is_workdir_allowed(policy, wd) {
                    return PolicyVerdict::Deny(format!(
                        "workdir '{wd}' outside allowed_workdirs"
                    ));
                }
            }
            for hitl in &policy.hitl_required_patterns {
                if !hitl.is_empty() && prompt.contains(hitl) {
                    return PolicyVerdict::RequireHitl(format!(
                        "agent prompt mentions HITL-gated operation '{hitl}'"
                    ));
                }
            }
            PolicyVerdict::Allow
        }
        WorkloadSpec::InferenceCall { .. } => {
            if !policy.allow_llm_proxy {
                return PolicyVerdict::Deny("local node-policy disables LLM proxy".into());
            }
            PolicyVerdict::Allow
        }
        WorkloadSpec::EdgeAction { action, .. } => {
            if action == "wake_on_lan" && !policy.allow_wake_on_lan {
                return PolicyVerdict::Deny("local node-policy disables Wake-on-LAN".into());
            }
            PolicyVerdict::Allow
        }
    };
    if spec.require_hitl {
        return PolicyVerdict::RequireHitl("task explicitly requests HITL approval".into());
    }
    verdict
}

fn is_workdir_allowed(policy: &NodePolicy, workdir: &str) -> bool {
    if policy.allowed_workdirs.is_empty() {
        return true;
    }
    let candidate = Path::new(workdir);
    policy
        .allowed_workdirs
        .iter()
        .any(|allowed| candidate.starts_with(Path::new(allowed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_denylist_and_gates_hitl() {
        let policy = NodePolicy::default();

        let bad = TaskSpec::new(
            "bad",
            WorkloadSpec::ComputeJob {
                command: "rm".into(),
                args: vec!["-rf".into(), "/".into()],
                workdir: None,
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        );
        assert!(matches!(evaluate_policy(&policy, &bad), PolicyVerdict::Deny(_)));

        let mut explicit = bad;
        explicit.require_hitl = true;
        assert!(matches!(evaluate_policy(&policy, &explicit), PolicyVerdict::Deny(_)));

        let risky = TaskSpec::new(
            "force push",
            WorkloadSpec::ComputeJob {
                command: "git".into(),
                args: vec!["push".into(), "--force".into(), "origin".into(), "main".into()],
                workdir: None,
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        );
        assert!(matches!(
            evaluate_policy(&policy, &risky),
            PolicyVerdict::RequireHitl(_)
        ));
    }
}
