mod tui;
#[cfg(test)]
mod mcp_tests;

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use braid_adapters::mcp::{McpAccess, McpBackend, ProbeRequest, run_mcp_stdio_with_access};
use braid_crypto::{NodeIdentity, PairingTicket, issue_capability_grant};
use braid_daemon::http_api::resolve_target_node;
use braid_daemon::{BraidDaemon, ClusterStatusSnapshot, build_http_router};
use braid_proto::{
    BraidConfig, DagSpec, DevicePlatform, ExecutionSemantics, HitlDecision, NodeId, NodePolicy,
    NodeRole, PolitenessMode, TaskPriority, TaskSpec, TrustTier, WorkloadSpec,
};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "braid",
    version,
    about = "Braid — LAN-fast, WAN-native zero-trust multi-agent & heterogeneous compute mesh"
)]
struct Cli {
    /// Local braidd HTTP endpoint
    #[arg(long, default_value = "http://127.0.0.1:7420", env = "BRAID_API")]
    api: String,

    /// Data directory (default: ~/.braid)
    #[arg(long, env = "BRAID_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize Ed25519 identity, config.toml, and local node-policy.toml
    Init {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "home")]
        zone: String,
        #[arg(long, default_value = "worker")]
        role: RoleArg,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        mac: Option<String>,
    },
    /// Run the Braid daemon (`braidd`) in the foreground
    Up {
        #[arg(long)]
        http_bind: Option<String>,
        #[arg(long)]
        quic_bind: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, default_value_t = false)]
        strict_allowlist: bool,
    },
    /// Show live cluster topology, link paths, GPUs, warm LLMs, and idle stats
    Status {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Open interactive ratatui multi-node monitor (like btop for your mesh)
    Top,
    /// Generate a signed QR code & pairing URI for adding Mac/Win/iOS/Android nodes
    Pair,
    /// Join an existing Braid cluster using a `braid://pair/...` URI
    Join { uri: String },
    /// Run a Shell/Build ComputeJob smartly across the best available node
    Run {
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        os: Option<PlatformArg>,
        /// Soft zone preference
        #[arg(long)]
        zone: Option<String>,
        /// Pin to an online node by full node ID or unique exact display name
        #[arg(long)]
        target_node: Option<String>,
        #[arg(long, default_value = "p1")]
        prio: PrioArg,
        #[arg(long)]
        workdir: Option<String>,
        #[arg(long, default_value_t = false)]
        hitl: bool,
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Command and arguments (after `--`)
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Dispatch an autonomous CLI Agent (`claude`, `codex`, `hermes`, `opencode`, `aider`, `gemini`)
    Agent {
        adapter: String,
        prompt: String,
        #[arg(long)]
        os: Option<PlatformArg>,
        /// Soft zone preference
        #[arg(long)]
        zone: Option<String>,
        /// Pin to an online node by full node ID or unique exact display name
        #[arg(long)]
        target_node: Option<String>,
        #[arg(long, default_value = "p1")]
        prio: PrioArg,
        #[arg(long)]
        workdir: Option<String>,
        #[arg(long, default_value_t = false)]
        wait: bool,
    },
    /// Submit a DAG workflow file (TOML or JSON) for parallel fan-out/fan-in execution
    Dag {
        #[command(subcommand)]
        sub: DagSub,
    },
    /// Inspect and decide Human-in-the-Loop (HITL) approval cards
    Approve {
        #[command(subcommand)]
        sub: ApproveSub,
    },
    /// Read/write CAS-versioned E2EE shared memory (with Secret Guard)
    Memory {
        #[command(subcommand)]
        sub: MemorySub,
    },
    /// Trigger local or cross-zone Wake-on-LAN to wake a sleeping desktop/GPU node
    Wake { target: String },
    /// Switch local politeness mode (`auto`, `harvest`, `dnd`)
    Mode { mode: ModeArg },
    /// Issue offline-verifiable UCAN capability grant tokens (e.g. for ComputeOnly cloud GPUs)
    Token {
        #[command(subcommand)]
        sub: TokenSub,
    },
    /// Broadcast a signed revocation certificate kicking a lost or decommissioned node
    Revoke {
        node_id: String,
        #[arg(long, default_value = "manual revocation")]
        reason: String,
    },
    /// Run MCP JSON-RPC 2.0 server over stdio (connects Antigravity / Claude Code / Cursor / Codex)
    Mcp {
        /// Allow only cluster status, task status and fixed read-only node probes
        #[arg(long)]
        read_only: bool,
    },
    /// Generate shell completions (bash, zsh, fish, powershell)
    Completions { shell: Shell },
}

#[derive(Subcommand, Debug)]
enum DagSub {
    Run { file: PathBuf },
    List,
}

#[derive(Subcommand, Debug)]
enum ApproveSub {
    List,
    Accept {
        approval_id: String,
        #[arg(long)]
        comment: Option<String>,
    },
    Reject {
        approval_id: String,
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum MemorySub {
    List {
        #[arg(long)]
        namespace: Option<String>,
    },
    Get {
        key: String,
        #[arg(long, default_value = "global")]
        namespace: String,
    },
    Put {
        key: String,
        value: String,
        #[arg(long, default_value = "global")]
        namespace: String,
        #[arg(long)]
        rev: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum TokenSub {
    Issue {
        #[arg(long)]
        audience: String,
        #[arg(long, default_value = "compute_only")]
        tier: TierArg,
        #[arg(long, value_delimiter = ',', default_value = "execute:inference")]
        caps: Vec<String>,
        #[arg(long, default_value_t = 86400)]
        ttl: i64,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RoleArg {
    Anchor,
    Worker,
    Sentinel,
    Edge,
}

impl From<RoleArg> for NodeRole {
    fn from(v: RoleArg) -> Self {
        match v {
            RoleArg::Anchor => NodeRole::Anchor,
            RoleArg::Worker => NodeRole::Worker,
            RoleArg::Sentinel => NodeRole::Sentinel,
            RoleArg::Edge => NodeRole::Edge,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PlatformArg {
    Macos,
    Windows,
    Linux,
    Android,
    Ios,
}

impl From<PlatformArg> for DevicePlatform {
    fn from(v: PlatformArg) -> Self {
        match v {
            PlatformArg::Macos => DevicePlatform::MacOS,
            PlatformArg::Windows => DevicePlatform::Windows,
            PlatformArg::Linux => DevicePlatform::Linux,
            PlatformArg::Android => DevicePlatform::Android,
            PlatformArg::Ios => DevicePlatform::Ios,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PrioArg {
    P0,
    P1,
    P2,
}

impl From<PrioArg> for TaskPriority {
    fn from(v: PrioArg) -> Self {
        match v {
            PrioArg::P0 => TaskPriority::P0Interactive,
            PrioArg::P1 => TaskPriority::P1Async,
            PrioArg::P2 => TaskPriority::P2Scavenger,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Auto,
    Harvest,
    Dnd,
}

impl From<ModeArg> for PolitenessMode {
    fn from(v: ModeArg) -> Self {
        match v {
            ModeArg::Auto => PolitenessMode::Auto,
            ModeArg::Harvest => PolitenessMode::Harvest,
            ModeArg::Dnd => PolitenessMode::Dnd,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TierArg {
    Owner,
    ComputeOnly,
    Federated,
}

impl From<TierArg> for TrustTier {
    fn from(v: TierArg) -> Self {
        match v {
            TierArg::Owner => TrustTier::Owner,
            TierArg::ComputeOnly => TrustTier::ComputeOnly,
            TierArg::Federated => TrustTier::Federated,
        }
    }
}

fn resolve_data_dir(arg: Option<PathBuf>) -> PathBuf {
    arg.unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".braid"))
}

struct HttpMcpBackend {
    api_base: String,
    http: reqwest::Client,
}

async fn pin_target(
    http: &reqwest::Client,
    api: &str,
    spec: &mut TaskSpec,
    target: Option<&str>,
) -> Result<()> {
    let Some(target) = target else { return Ok(()) };
    let snapshot: ClusterStatusSnapshot = http
        .get(format!("{api}/api/v1/status"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let node = &resolve_target_node(&snapshot.nodes, target)?.telemetry;
    if spec.constraints.required_platform.is_some_and(|os| os != node.platform) {
        bail!("target_node does not match --os");
    }
    spec.constraints.target_node = Some(node.node_id);
    Ok(())
}

impl HttpMcpBackend {
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let mut response: Value = self.http
            .post(format!("{}/mcp", self.api_base))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if let Some(message) = response["error"]["message"].as_str() {
            bail!("{message}");
        }
        Ok(response.get_mut("result").context("missing daemon MCP result")?.take())
    }

    async fn call_tool(&self, name: &str, args: Value) -> Result<Value> {
        let result = self.rpc("tools/call", json!({ "name": name, "arguments": args })).await?;
        // The stdio server adds the MCP content envelope once, after this call.
        let text = result["content"][0]["text"].as_str().context("missing daemon MCP text")?;
        if result["isError"] == true {
            bail!("{}", text.strip_prefix("error: ").unwrap_or(text));
        }
        serde_json::from_str(text).context("invalid daemon MCP JSON content")
    }
}

#[async_trait]
impl McpBackend for HttpMcpBackend {
    async fn cluster_status(&self) -> Result<Value> {
        Ok(self
            .http
            .get(format!("{}/api/v1/status", self.api_base))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn probe_node(&self, request: ProbeRequest) -> Result<Value> {
        self.call_tool("braid_probe_node", serde_json::to_value(request)?).await
    }

    async fn dispatch_task(&self, args: Value) -> Result<Value> {
        // Older daemons silently ignore unknown dispatch properties.
        if args.get("target_node").is_some() {
            let list = self.rpc("tools/list", json!({})).await?;
            let supported = list["tools"].as_array().is_some_and(|tools| {
                tools.iter().any(|tool| {
                    tool["name"] == "braid_dispatch_task"
                        && tool["inputSchema"]["properties"]["target_node"]["type"] == "string"
                })
            });
            if !supported {
                bail!("daemon does not support target_node, task was not submitted");
            }
        }
        self.call_tool("braid_dispatch_task", args).await
    }

    async fn submit_dag(&self, args: Value) -> Result<Value> {
        Ok(self
            .http
            .post(format!("{}/api/v1/dags", self.api_base))
            .json(&args)
            .send()
            .await?
            .json()
            .await?)
    }

    async fn task_status(&self, task_id: &str) -> Result<Value> {
        // Keep arbitrary task IDs out of URL paths in read-only mode.
        self.call_tool("braid_task_status", json!({ "task_id": task_id })).await
    }

    async fn memory_get(&self, namespace: &str, key: &str) -> Result<Value> {
        let val: Value = self
            .http
            .get(format!("{}/api/v1/memory?namespace={namespace}", self.api_base))
            .send()
            .await?
            .json()
            .await?;
        let found = val
            .get("entries")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.iter().find(|e| e.get("key").and_then(|k| k.as_str()) == Some(key)))
            .cloned();
        Ok(found.unwrap_or(Value::Null))
    }

    async fn memory_put(
        &self,
        namespace: &str,
        key: &str,
        rev: Option<u64>,
        value: &str,
    ) -> Result<Value> {
        Ok(self
            .http
            .post(format!("{}/api/v1/memory", self.api_base))
            .json(&json!({ "namespace": namespace, "key": key, "rev": rev, "value": value }))
            .send()
            .await?
            .json()
            .await?)
    }

    async fn wake_node(&self, node_id: &str) -> Result<Value> {
        Ok(self
            .http
            .post(format!("{}/api/v1/wake/{node_id}", self.api_base))
            .send()
            .await?
            .json()
            .await?)
    }

    async fn request_approval(&self, args: Value) -> Result<Value> {
        Ok(self
            .http
            .post(format!("{}/api/v1/approvals", self.api_base))
            .json(&args)
            .send()
            .await?
            .json()
            .await?)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let api = cli.api.trim_end_matches('/').to_string();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    match cli.cmd {
        Commands::Init {
            name,
            zone,
            role,
            relay,
            mac,
        } => {
            let dir = resolve_data_dir(cli.data_dir);
            std::fs::create_dir_all(&dir)?;
            let id = NodeIdentity::load_or_generate(&dir.join("identity.json"))?;
            let mut cfg = BraidConfig::default();
            if let Some(n) = name {
                cfg.display_name = n;
            }
            cfg.zone = zone;
            cfg.role = role.into();
            cfg.relay_url = relay;
            cfg.mac_address = mac;
            std::fs::write(dir.join("config.toml"), toml::to_string_pretty(&cfg)?)?;
            let pol_path = dir.join("node-policy.toml");
            if !pol_path.exists() {
                std::fs::write(&pol_path, toml::to_string_pretty(&NodePolicy::default())?)?;
            }
            println!("Initialized Braid node:");
            println!("  NodeId:   {}", id.node_id());
            println!("  Name:     {}", cfg.display_name);
            println!("  Zone:     {}", cfg.zone);
            println!("  Data Dir: {}", dir.display());
            println!("Start daemon with: braid up");
        }

        Commands::Up {
            http_bind,
            quic_bind,
            zone,
            relay,
            strict_allowlist,
        } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();
            let dir = resolve_data_dir(cli.data_dir);
            std::fs::create_dir_all(&dir)?;
            let cfg_path = dir.join("config.toml");
            let mut cfg: BraidConfig = if cfg_path.exists() {
                toml::from_str(&std::fs::read_to_string(&cfg_path)?)?
            } else {
                let d = BraidConfig::default();
                std::fs::write(&cfg_path, toml::to_string_pretty(&d)?)?;
                d
            };
            if let Some(h) = http_bind {
                cfg.http_bind = h;
            }
            if let Some(q) = quic_bind {
                cfg.quic_bind = q;
            }
            if let Some(z) = zone {
                cfg.zone = z;
            }
            if let Some(r) = relay {
                cfg.relay_url = Some(r);
            }
            let pol_path = dir.join("node-policy.toml");
            let pol: NodePolicy = if pol_path.exists() {
                toml::from_str(&std::fs::read_to_string(&pol_path)?)?
            } else {
                let d = NodePolicy::default();
                std::fs::write(&pol_path, toml::to_string_pretty(&d)?)?;
                d
            };

            let bind = cfg.http_bind.clone();
            let daemon = BraidDaemon::start(dir, cfg, pol, strict_allowlist).await?;
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            let actual = listener.local_addr()?.to_string();
            *daemon.http_addr.write().await = actual.clone();
            println!("Braid node '{}' online", daemon.config.display_name);
            println!("  NodeId:       {}", daemon.node_id());
            println!("  QUIC Mesh:    {}", daemon.mesh.local_quic_addr());
            println!("  PWA Console:  http://{actual}/");
            println!("  OpenAI Pool:  http://{actual}/v1");
            println!("  MCP HTTP:     http://{actual}/mcp");
            let app = build_http_router(daemon);
            axum::serve(listener, app).await?;
        }

        Commands::Status { json: as_json } => {
            let st: ClusterStatusSnapshot = http
                .get(format!("{api}/api/v1/status"))
                .send()
                .await
                .with_context(|| format!("connect to {api} (is `braid up` running?)"))?
                .json()
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "Braid Mesh | Local: {} ({}) | Zone: {} | Mode: {:?}",
                    st.display_name,
                    st.local_node_id.short(),
                    st.zone,
                    st.politeness_mode
                );
                println!(
                    "QUIC: {} | HTTP/OpenAI: {} | Active: {} | Queued: {} | Approvals: {}",
                    st.quic_addr, st.http_addr, st.active_tasks, st.queued_tasks, st.pending_approvals
                );
                println!(
                    "\n{:<18} {:<8} {:<8} {:<16} {:<6} {:<11} {:<8} {:<7} {}",
                    "NODE", "ZONE", "OS", "LINK", "CPU", "RAM FREE", "IDLE", "SLOTS", "GPU / MODELS / AGENTS"
                );
                for n in &st.nodes {
                    let t = &n.telemetry;
                    let models: Vec<String> = t.warm_models.iter().map(|m| {
                        format!("{}:{}", m.name, if m.loaded_in_memory { "warm" } else { "cold" })
                    }).collect();
                    let gpus: Vec<String> = t.gpus.iter().map(|g| {
                        format!("{} {}/{}MiB free", g.name, g.free_vram_mb, g.total_vram_mb)
                    }).collect();
                    let agents: Vec<&str> = t.agents.iter().map(|a| a.name.as_str()).collect();
                    println!(
                        "{:<18} {:<8} {:<8} {:<16} {:<6} {:<11} {:<8} {:<7} gpu=[{}] models=[{}] agents=[{}]",
                        if n.is_local {
                            format!("*{}", t.display_name)
                        } else {
                            t.display_name.clone()
                        },
                        t.zone,
                        t.platform.as_str(),
                        format!("{:?}/{}ms", n.link.path_type, n.link.rtt_ms),
                        format!("{:.0}%", t.cpu_usage_pct),
                        format!("{}MiB", t.available_ram_mb),
                        format!("{}s", t.user_idle_secs),
                        format!("{}/{}", t.active_tasks, t.max_slots),
                        gpus.join(","),
                        models.join(","),
                        agents.join(","),
                    );
                }
            }
        }

        Commands::Top => {
            tui::run_top_tui(&api).await?;
        }

        Commands::Pair => {
            let val: Value = http.get(format!("{api}/api/v1/pair")).send().await?.json().await?;
            let uri = val["uri"].as_str().unwrap_or("");
            let ticket = PairingTicket::from_uri(uri)?;
            println!("{}", ticket.render_terminal_qr()?);
            println!("Pairing URI (valid 10m):\n{uri}");
            println!("\nRun on another device:\n  braid join '{uri}'");
        }

        Commands::Join { uri } => {
            // A dash accepts a signed ticket on stdin without putting it in process arguments.
            let uri = if uri == "-" {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim().to_owned()
            } else { uri };
            let resp = http
                .post(format!("{api}/api/v1/join"))
                .json(&json!({ "uri": uri }))
                .send()
                .await?
                .error_for_status()?;
            let text = resp.text().await?;
            println!("{text}");
        }

        Commands::Run {
            title,
            os,
            zone,
            target_node,
            prio,
            workdir,
            hitl,
            wait,
            command,
        } => {
            let (cmd, args) = command.split_first().context("command required")?;
            let mut spec = TaskSpec::new(
                title.unwrap_or_else(|| format!("run: {cmd}")),
                WorkloadSpec::ComputeJob {
                    command: cmd.clone(),
                    args: args.to_vec(),
                    workdir,
                    git_bundle: None,
                    base_commit: None,
                    env: Default::default(),
                },
            );
            spec.priority = prio.into();
            spec.constraints.required_platform = os.map(Into::into);
            spec.constraints.preferred_zone = zone;
            pin_target(&http, &api, &mut spec, target_node.as_deref()).await?;
            spec.require_hitl = hitl;
            spec.semantics = if hitl {
                ExecutionSemantics::SideEffect
            } else {
                ExecutionSemantics::Idempotent
            };

            let resp = http.post(format!("{api}/api/v1/tasks")).json(&spec).send().await?;
            if !resp.status().is_success() {
                bail!("submit failed: {}", resp.text().await?);
            }
            let body: Value = resp.json().await?;
            let tid = body["task"]["spec"]["task_id"]
                .as_str()
                .unwrap_or(&spec.task_id)
                .to_string();
            println!("Submitted {tid}");
            if wait {
                wait_for_task(&http, &api, &tid).await?;
            }
        }

        Commands::Agent {
            adapter,
            prompt,
            os,
            zone,
            target_node,
            prio,
            workdir,
            wait,
        } => {
            let mut spec = TaskSpec::new(
                format!("agent:{adapter}"),
                WorkloadSpec::AgentTask {
                    adapter,
                    prompt,
                    workdir,
                    git_bundle: None,
                    base_commit: None,
                    max_turns: Some(25),
                    extra_args: vec![],
                },
            );
            spec.priority = prio.into();
            spec.constraints.required_platform = os.map(Into::into);
            spec.constraints.preferred_zone = zone;
            pin_target(&http, &api, &mut spec, target_node.as_deref()).await?;

            let resp = http.post(format!("{api}/api/v1/tasks")).json(&spec).send().await?;
            if !resp.status().is_success() {
                bail!("submit failed: {}", resp.text().await?);
            }
            let body: Value = resp.json().await?;
            let tid = body["task"]["spec"]["task_id"]
                .as_str()
                .unwrap_or(&spec.task_id)
                .to_string();
            println!("Submitted agent task {tid}");
            if wait {
                wait_for_task(&http, &api, &tid).await?;
            }
        }

        Commands::Dag { sub } => match sub {
            DagSub::Run { file } => {
                let raw = std::fs::read_to_string(&file)?;
                let dag: DagSpec = if file.extension().and_then(|e| e.to_str()) == Some("json") {
                    serde_json::from_str(&raw)?
                } else {
                    toml::from_str(&raw)?
                };
                let resp = http.post(format!("{api}/api/v1/dags")).json(&dag).send().await?;
                println!("{}", resp.text().await?);
            }
            DagSub::List => {
                let val: Value = http.get(format!("{api}/api/v1/dags")).send().await?.json().await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        },

        Commands::Approve { sub } => match sub {
            ApproveSub::List => {
                let val: Value = http.get(format!("{api}/api/v1/approvals")).send().await?.json().await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ApproveSub::Accept {
                approval_id,
                comment,
            } => {
                let val: Value = http
                    .post(format!("{api}/api/v1/approvals/{approval_id}/decide"))
                    .json(&json!({ "decision": HitlDecision::Approved, "comment": comment }))
                    .send()
                    .await?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ApproveSub::Reject {
                approval_id,
                comment,
            } => {
                let val: Value = http
                    .post(format!("{api}/api/v1/approvals/{approval_id}/decide"))
                    .json(&json!({ "decision": HitlDecision::Rejected, "comment": comment }))
                    .send()
                    .await?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        },

        Commands::Memory { sub } => match sub {
            MemorySub::List { namespace } => {
                let url = match namespace {
                    Some(ns) => format!("{api}/api/v1/memory?namespace={ns}"),
                    None => format!("{api}/api/v1/memory"),
                };
                let val: Value = http.get(url).send().await?.json().await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            MemorySub::Get { key, namespace } => {
                let val: Value = http
                    .get(format!("{api}/api/v1/memory?namespace={namespace}"))
                    .send()
                    .await?
                    .json()
                    .await?;
                let found = val["entries"]
                    .as_array()
                    .and_then(|a| a.iter().find(|e| e["key"].as_str() == Some(key.as_str())));
                println!("{}", serde_json::to_string_pretty(&found)?);
            }
            MemorySub::Put {
                key,
                value,
                namespace,
                rev,
            } => {
                let resp = http
                    .post(format!("{api}/api/v1/memory"))
                    .json(&json!({ "namespace": namespace, "key": key, "rev": rev, "value": value }))
                    .send()
                    .await?;
                println!("{}", resp.text().await?);
            }
        },

        Commands::Wake { target } => {
            let resp = http
                .post(format!("{api}/api/v1/wake/{target}"))
                .send()
                .await?;
            println!("{}", resp.text().await?);
        }

        Commands::Mode { mode } => {
            let m: PolitenessMode = mode.into();
            let resp = http
                .post(format!("{api}/api/v1/mode"))
                .json(&json!({ "mode": m }))
                .send()
                .await?;
            println!("{}", resp.text().await?);
        }

        Commands::Token { sub } => match sub {
            TokenSub::Issue {
                audience,
                tier,
                caps,
                ttl,
            } => {
                let dir = resolve_data_dir(cli.data_dir);
                let id = NodeIdentity::load_or_generate(&dir.join("identity.json"))?;
                let aud = NodeId::from_str(&audience)?;
                let grant = issue_capability_grant(&id, aud, tier.into(), caps, ttl)?;
                println!("{}", serde_json::to_string_pretty(&grant)?);
            }
        },

        Commands::Revoke { node_id, reason } => {
            let resp = http
                .post(format!("{api}/api/v1/revoke/{node_id}"))
                .json(&json!({ "reason": reason }))
                .send()
                .await?;
            println!("{}", resp.text().await?);
        }

        Commands::Mcp { read_only } => {
            let backend = HttpMcpBackend {
                api_base: api,
                http,
            };
            let access = if read_only { McpAccess::ReadOnly } else { McpAccess::Full };
            run_mcp_stdio_with_access(&backend, access).await?;
        }

        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "braid", &mut std::io::stdout());
        }
    }

    Ok(())
}

async fn wait_for_task(http: &reqwest::Client, api: &str, task_id: &str) -> Result<()> {
    loop {
        let val: Value = http
            .get(format!("{api}/api/v1/tasks/{task_id}"))
            .send()
            .await?
            .json()
            .await?;
        let status = val["status"].as_str().unwrap_or("");
        if matches!(status, "completed" | "failed" | "cancelled" | "needs_attention") {
            println!("Task {task_id} -> {status}");
            if let Some(out) = val["result"]["stdout"].as_str() {
                if !out.is_empty() {
                    println!("{out}");
                }
            }
            if let Some(err) = val["error"].as_str() {
                eprintln!("Error: {err}");
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    Ok(())
}
