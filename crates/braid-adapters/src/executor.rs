use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use braid_cas::CasStore;
use braid_proto::{
    MemoryEntry, NodeId, NodePolicy, TaskResult, TaskSpec, WarmModelInfo, WorkloadSpec,
};
use braid_transport::send_wake_on_lan;
use chrono::Utc;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{debug, info};

use crate::llm_router::execute_local_llm_request;
use crate::policy::{PolicyVerdict, evaluate_policy};

/// Executes any of Braid's 4 first-class workload primitives locally while enforcing `NodePolicy`.
#[derive(Clone)]
pub struct LocalWorkloadExecutor {
    node_id: NodeId,
    policy: NodePolicy,
    cas: CasStore,
    http: reqwest::Client,
}

impl LocalWorkloadExecutor {
    pub fn new(node_id: NodeId, policy: NodePolicy, cas: CasStore) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            node_id,
            policy,
            cas,
            http,
        }
    }

    pub fn policy(&self) -> &NodePolicy {
        &self.policy
    }

    pub async fn execute(
        &self,
        spec: &TaskSpec,
        memory_context: &[MemoryEntry],
        local_models: &[WarmModelInfo],
    ) -> Result<TaskResult> {
        match evaluate_policy(&self.policy, spec) {
            PolicyVerdict::Allow => {}
            PolicyVerdict::Deny(reason) => bail!("policy denied: {reason}"),
            PolicyVerdict::RequireHitl(reason) => {
                // If task was explicitly approved upstream it enters execution with require_hitl cleared;
                // otherwise block execution until approved.
                if spec.require_hitl {
                    bail!("HITL approval required before execution: {reason}");
                }
            }
        }

        let start = Instant::now();
        let timeout_dur = Duration::from_secs(spec.timeout_secs.max(5));

        match &spec.workload {
            WorkloadSpec::ComputeJob {
                command,
                args,
                workdir,
                git_bundle,
                env,
                ..
            } => {
                // Windows has no echo.exe. Keep arguments literal, without a command shell.
                #[cfg(windows)]
                if command.eq_ignore_ascii_case("echo") && workdir.is_none() && git_bundle.is_none() {
                    return Ok(TaskResult {
                        task_id: spec.task_id.clone(),
                        executed_by: self.node_id,
                        exit_code: 0,
                        stdout: format!("{}\r\n", args.join(" ")),
                        stderr: String::new(),
                        structured_output: None,
                        artifacts: vec![],
                        duration_ms: start.elapsed().as_millis() as u64,
                        finished_at: Utc::now(),
                    });
                }
                let mut cmd = Command::new(command);
                cmd.args(args);
                if let Some(wd) = workdir {
                    let wd_path = PathBuf::from(wd);
                    if let Some(art) = git_bundle {
                        if self.cas.has_blob(&art.blake3_hex) {
                            let _ = self.cas.apply_git_diff(&wd_path, art);
                        }
                    }
                    cmd.current_dir(wd_path);
                }
                for (k, v) in env {
                    cmd.env(k, v);
                }

                info!(task = %spec.task_id, %command, "executing ComputeJob");
                let output = timeout(timeout_dur, cmd.output())
                    .await
                    .context("ComputeJob timed out")?
                    .with_context(|| format!("failed to spawn command '{command}'"))?;

                Ok(TaskResult {
                    task_id: spec.task_id.clone(),
                    executed_by: self.node_id,
                    exit_code: output.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                    structured_output: None,
                    artifacts: vec![],
                    duration_ms: start.elapsed().as_millis() as u64,
                    finished_at: Utc::now(),
                })
            }

            WorkloadSpec::AgentTask {
                adapter,
                prompt,
                workdir,
                max_turns,
                extra_args,
                ..
            } => {
                let enriched_prompt = inject_memory_context(prompt, memory_context);
                let (bin, args) =
                    build_cli_agent_invocation(adapter, &enriched_prompt, *max_turns, extra_args);

                let mut cmd = Command::new(&bin);
                cmd.args(&args);
                if let Some(wd) = workdir {
                    cmd.current_dir(wd);
                }

                info!(task = %spec.task_id, %adapter, %bin, "executing AgentTask");
                let output = timeout(timeout_dur, cmd.output())
                    .await
                    .context("AgentTask timed out")?
                    .with_context(|| format!("failed to launch CLI agent '{bin}'"))?;

                let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                let structured_output = serde_json::from_str::<serde_json::Value>(&stdout).ok();

                Ok(TaskResult {
                    task_id: spec.task_id.clone(),
                    executed_by: self.node_id,
                    exit_code: output.status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                    structured_output,
                    artifacts: vec![],
                    duration_ms: start.elapsed().as_millis() as u64,
                    finished_at: Utc::now(),
                })
            }

            WorkloadSpec::InferenceCall {
                model,
                endpoint_kind,
                payload,
            } => {
                let (status, body) = execute_local_llm_request(
                    &self.http,
                    local_models,
                    endpoint_kind,
                    model,
                    payload,
                )
                .await?;
                Ok(TaskResult {
                    task_id: spec.task_id.clone(),
                    executed_by: self.node_id,
                    exit_code: if (200..300).contains(&status) { 0 } else { status as i32 },
                    stdout: serde_json::to_string_pretty(&body)?,
                    stderr: String::new(),
                    structured_output: Some(body),
                    artifacts: vec![],
                    duration_ms: start.elapsed().as_millis() as u64,
                    finished_at: Utc::now(),
                })
            }

            WorkloadSpec::EdgeAction { action, payload } => {
                let output_val = match action.as_str() {
                    "wake_on_lan" => {
                        let mac = payload
                            .get("mac_address")
                            .and_then(|v| v.as_str())
                            .context("wake_on_lan requires payload.mac_address")?;
                        let bcast = payload.get("broadcast_addr").and_then(|v| v.as_str());
                        let detail = send_wake_on_lan(mac, bcast)?;
                        serde_json::json!({ "ok": true, "detail": detail })
                    }
                    "ios_shortcut" => {
                        let url = payload
                            .get("webhook_url")
                            .and_then(|v| v.as_str())
                            .context("ios_shortcut requires payload.webhook_url")?;
                        let resp = self.http.post(url).json(payload).send().await?;
                        let status = resp.status().as_u16();
                        let text = resp.text().await.unwrap_or_default();
                        serde_json::json!({ "status": status, "response": text })
                    }
                    "android_adb" => {
                        let adb_args: Vec<String> = payload
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_else(|| vec!["devices".into()]);
                        let out = timeout(timeout_dur, Command::new("adb").args(&adb_args).output())
                            .await
                            .context("adb timed out")?
                            .context("spawn adb")?;
                        serde_json::json!({
                            "exit_code": out.status.code().unwrap_or(-1),
                            "stdout": String::from_utf8_lossy(&out.stdout),
                            "stderr": String::from_utf8_lossy(&out.stderr),
                        })
                    }
                    "notify" => {
                        debug!(?payload, "edge notification delivered");
                        serde_json::json!({ "notified": true, "payload": payload })
                    }
                    other => bail!("unsupported EdgeAction '{other}'"),
                };

                Ok(TaskResult {
                    task_id: spec.task_id.clone(),
                    executed_by: self.node_id,
                    exit_code: 0,
                    stdout: serde_json::to_string_pretty(&output_val)?,
                    stderr: String::new(),
                    structured_output: Some(output_val),
                    artifacts: vec![],
                    duration_ms: start.elapsed().as_millis() as u64,
                    finished_at: Utc::now(),
                })
            }
        }
    }
}

fn inject_memory_context(prompt: &str, entries: &[MemoryEntry]) -> String {
    if entries.is_empty() {
        return prompt.to_string();
    }
    let mut ctx = String::from("[Braid Shared Memory Context]\n");
    for e in entries {
        ctx.push_str(&format!("- {}/{} (rev={}): {}\n", e.namespace, e.key, e.rev, e.value));
    }
    ctx.push_str("\n[Task Prompt]\n");
    ctx.push_str(prompt);
    ctx
}

fn build_cli_agent_invocation(
    adapter: &str,
    prompt: &str,
    max_turns: Option<u32>,
    extra_args: &[String],
) -> (String, Vec<String>) {
    let mut args = Vec::new();
    let bin = match adapter.to_ascii_lowercase().as_str() {
        "claude" => {
            args.push("-p".into());
            args.push(prompt.into());
            args.push("--output-format".into());
            args.push("text".into());
            if let Some(mt) = max_turns {
                args.push("--max-turns".into());
                args.push(mt.to_string());
            }
            "claude".to_string()
        }
        "codex" => {
            args.push("exec".into());
            args.push(prompt.into());
            "codex".to_string()
        }
        "hermes" => {
            args.push("run".into());
            args.push("--prompt".into());
            args.push(prompt.into());
            "hermes".to_string()
        }
        "opencode" => {
            args.push("run".into());
            args.push(prompt.into());
            "opencode".to_string()
        }
        "aider" => {
            args.push("--yes".into());
            args.push("--message".into());
            args.push(prompt.into());
            "aider".to_string()
        }
        "gemini" => {
            args.push("-p".into());
            args.push(prompt.into());
            "gemini".to_string()
        }
        other => {
            args.push(prompt.into());
            other.to_string()
        }
    };
    args.extend(extra_args.iter().cloned());
    (bin, args)
}
