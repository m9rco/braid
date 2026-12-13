use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use braid_adapters::mcp::{McpBackend, ProbeRequest, handle_mcp_jsonrpc};
use braid_proto::{
    DagSpec, DevicePlatform, ExecutionSemantics, HitlDecision, NodeId, PolitenessMode, TaskPriority,
    TaskSpec, TaskStatus, WorkloadSpec,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::runtime::{BraidDaemon, NodeStatusEntry};

#[cfg(test)]
mod tests;

const PWA_HTML: &str = include_str!("pwa.html");

const PWA_MANIFEST: &str = r##"{
  "name": "Braid Compute Mesh",
  "short_name": "Braid",
  "start_url": "./",
  "display": "standalone",
  "background_color": "#0b1120",
  "theme_color": "#0b1120",
  "description": "Heterogeneous multi-agent & personal compute mesh command center"
}"##;

pub fn build_http_router(daemon: BraidDaemon) -> Router {
    Router::new()
        // Embedded Mobile-First PWA Dashboard (works on iOS Safari, Android Chrome, Desktop)
        .route("/", get(|| async { Html(PWA_HTML) }))
        .route(
            "/manifest.json",
            get(|| async { ([("content-type", "application/manifest+json")], PWA_MANIFEST) }),
        )
        .route("/healthz", get(|| async { "ok" }))
        // Control Plane & Mobile REST API
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/tasks", get(list_tasks).post(submit_task))
        .route("/api/v1/tasks/{task_id}", get(get_task))
        .route("/api/v1/tasks/{task_id}/resolve", post(resolve_task))
        .route("/api/v1/dags", get(list_dags).post(submit_dag))
        .route("/api/v1/approvals", get(list_approvals).post(create_approval))
        .route("/api/v1/approvals/{approval_id}/decide", post(decide_approval))
        .route("/api/v1/memory", get(list_memory).post(put_memory))
        .route("/api/v1/pair", get(get_pair_ticket))
        .route("/api/v1/join", post(join_cluster))
        .route("/api/v1/wake/{target}", post(wake_peer))
        .route("/api/v1/mode", post(set_mode))
        .route("/api/v1/revoke/{node_id}", post(revoke_peer))
        // Zero-friction iOS Shortcuts / Siri Action Button Webhook
        .route("/api/v1/shortcuts/run", post(ios_shortcut_run))
        // Drop-in OpenAI-Compatible Mesh LLM Pool Gateway
        .route("/v1/models", get(v1_models))
        .route("/v1/chat/completions", post(v1_chat_completions))
        .route("/v1/embeddings", post(v1_embeddings))
        // MCP JSON-RPC 2.0 over HTTP
        .route("/mcp", post(mcp_http_handler))
        // Real-time WebSocket Event Stream
        .route("/ws", get(ws_events))
        .with_state(daemon)
}

async fn get_status(State(d): State<BraidDaemon>) -> Json<Value> {
    let snap = d.cluster_status_snapshot().await;
    Json(serde_json::to_value(snap).unwrap_or_default())
}

async fn list_tasks(State(d): State<BraidDaemon>) -> Result<Json<Value>, (StatusCode, String)> {
    let tasks = d
        .state
        .list_tasks(100)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "tasks": tasks })))
}

async fn get_task(
    State(d): State<BraidDaemon>,
    Path(task_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let task = d
        .state
        .get_task(&task_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, format!("task {task_id} not found")))?;
    Ok(Json(serde_json::to_value(task).unwrap_or_default()))
}

async fn submit_task(
    State(d): State<BraidDaemon>,
    Json(spec): Json<TaskSpec>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let (record, decision) = d
        .submit_task(spec)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({
        "task": record,
        "schedule_preview": decision,
    })))
}

#[derive(Deserialize)]
struct ResolvePayload {
    status: TaskStatus,
}

async fn resolve_task(
    State(d): State<BraidDaemon>,
    Path(task_id): Path<String>,
    Json(body): Json<ResolvePayload>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let rec = d
        .state
        .resolve_needs_attention(&task_id, body.status)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(rec).unwrap_or_default()))
}

async fn list_dags(State(d): State<BraidDaemon>) -> Result<Json<Value>, (StatusCode, String)> {
    let dags = d
        .state
        .list_dag_runs(50)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "dags": dags })))
}

async fn submit_dag(
    State(d): State<BraidDaemon>,
    Json(dag): Json<DagSpec>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let run = d
        .submit_dag(dag)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(run).unwrap_or_default()))
}

async fn list_approvals(State(d): State<BraidDaemon>) -> Result<Json<Value>, (StatusCode, String)> {
    let approvals = d
        .state
        .list_approvals()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Deserialize)]
struct CreateApprovalReq {
    title: String,
    summary: String,
    diff_preview: Option<String>,
    #[serde(default = "default_risk")]
    risk_level: String,
}

fn default_risk() -> String {
    "medium".into()
}

async fn create_approval(
    State(d): State<BraidDaemon>,
    Json(req): Json<CreateApprovalReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let rec = d
        .create_standalone_approval(req.title, req.summary, req.diff_preview, req.risk_level)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(rec).unwrap_or_default()))
}

#[derive(Deserialize)]
struct DecideApprovalReq {
    decision: HitlDecision,
    comment: Option<String>,
}

async fn decide_approval(
    State(d): State<BraidDaemon>,
    Path(approval_id): Path<String>,
    Json(req): Json<DecideApprovalReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let rec = d
        .decide_approval(&approval_id, req.decision, req.comment)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(rec).unwrap_or_default()))
}

#[derive(Deserialize)]
struct MemoryQuery {
    namespace: Option<String>,
}

async fn list_memory(
    State(d): State<BraidDaemon>,
    Query(q): Query<MemoryQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let entries = d
        .state
        .memory_list(q.namespace.as_deref())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let root = d.state.memory_merkle_root().unwrap_or_default();
    Ok(Json(json!({ "merkle_root": root, "entries": entries })))
}

#[derive(Deserialize)]
struct PutMemoryReq {
    #[serde(default = "default_ns")]
    namespace: String,
    key: String,
    rev: Option<u64>,
    value: String,
}

fn default_ns() -> String {
    "global".into()
}

async fn put_memory(
    State(d): State<BraidDaemon>,
    Json(req): Json<PutMemoryReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let entry = d
        .memory_put_signed(&req.namespace, &req.key, req.rev, &req.value)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    d.sync_memory_to_owner_peers().await;
    Ok(Json(serde_json::to_value(entry).unwrap_or_default()))
}

async fn get_pair_ticket(
    State(d): State<BraidDaemon>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let ticket = d
        .issue_pairing_ticket(600)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let uri = ticket
        .to_uri()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let svg = ticket
        .render_svg_qr()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "uri": uri,
        "svg_qr": svg,
        "ticket": ticket,
    })))
}

#[derive(Deserialize)]
struct JoinReq {
    uri: String,
}

async fn join_cluster(
    State(d): State<BraidDaemon>,
    Json(req): Json<JoinReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let peer = d
        .join_with_uri(&req.uri)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::to_value(peer).unwrap_or_default()))
}

async fn wake_peer(
    State(d): State<BraidDaemon>,
    Path(target): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let detail = d
        .wake_peer(&target)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "ok": true, "detail": detail })))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: PolitenessMode,
}

async fn set_mode(State(d): State<BraidDaemon>, Json(req): Json<ModeReq>) -> Json<Value> {
    d.set_politeness_mode(req.mode).await;
    Json(json!({ "ok": true, "mode": req.mode }))
}

#[derive(Deserialize)]
struct RevokeReq {
    #[serde(default = "default_revoke_reason")]
    reason: String,
}

fn default_revoke_reason() -> String {
    "manual revocation".into()
}

async fn revoke_peer(
    State(d): State<BraidDaemon>,
    Path(node_id_str): Path<String>,
    Json(req): Json<RevokeReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let nid = NodeId::from_str(&node_id_str)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    d.revoke_node(nid, req.reason)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "ok": true, "revoked": nid })))
}

#[derive(Deserialize)]
struct ShortcutRunReq {
    title: Option<String>,
    prompt: Option<String>,
    adapter: Option<String>,
    command: Option<String>,
    args: Option<Vec<String>>,
    zone: Option<String>,
    priority: Option<TaskPriority>,
}

/// Zero-friction Apple Shortcuts / Siri Action Button endpoint.
async fn ios_shortcut_run(
    State(d): State<BraidDaemon>,
    Json(req): Json<ShortcutRunReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let (title, workload) = if let Some(cmd) = req.command {
        (
            req.title.unwrap_or_else(|| format!("iOS Shortcut: {cmd}")),
            WorkloadSpec::ComputeJob {
                command: cmd,
                args: req.args.unwrap_or_default(),
                workdir: None,
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        )
    } else if let Some(prompt) = req.prompt {
        let adapter = req.adapter.unwrap_or_else(|| "claude".into());
        (
            req.title
                .unwrap_or_else(|| format!("iOS Voice -> {adapter}")),
            WorkloadSpec::AgentTask {
                adapter,
                prompt,
                workdir: None,
                git_bundle: None,
                base_commit: None,
                max_turns: Some(15),
                extra_args: vec![],
            },
        )
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "provide either 'prompt' or 'command'".into(),
        ));
    };

    let mut spec = TaskSpec::new(title, workload);
    if let Some(p) = req.priority {
        spec.priority = p;
    }
    spec.constraints.preferred_zone = req.zone;
    let (rec, decision) = d
        .submit_task(spec)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "task_id": rec.spec.task_id,
        "status": rec.status,
        "target_node": decision.selected,
    })))
}

// ---- Drop-in OpenAI-Compatible Mesh LLM Pool ----

async fn v1_models(State(d): State<BraidDaemon>) -> Json<Value> {
    let telemetries: Vec<_> = d.telemetries.read().await.values().cloned().collect();
    Json(d.llm_router.list_mesh_models(&telemetries))
}

async fn v1_chat_completions(
    State(d): State<BraidDaemon>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    route_openai_proxy(d, "chat", payload).await
}

async fn v1_embeddings(
    State(d): State<BraidDaemon>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    route_openai_proxy(d, "embeddings", payload).await
}

async fn route_openai_proxy(
    d: BraidDaemon,
    endpoint_kind: &str,
    payload: Value,
) -> (StatusCode, Json<Value>) {
    let telemetries: Vec<_> = d.telemetries.read().await.values().cloned().collect();
    let links = d.mesh.directory().link_qualities();
    match d
        .llm_router
        .route_request(
            d.node_id(),
            &d.mesh,
            &telemetries,
            &links,
            &d.policy,
            endpoint_kind,
            &payload,
        )
        .await
    {
        Ok((status, mut body, served_by)) => {
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "braid_served_by".to_string(),
                    Value::String(served_by.short()),
                );
            }
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            (code, Json(body))
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": { "message": e.to_string(), "type": "braid_routing_error" } })),
        ),
    }
}

// ---- MCP over HTTP ----

/// Resolve against the same snapshot for CLI and MCP. A full ID never falls back
/// to a display name. Count offline duplicates before selecting by name.
pub fn resolve_target_node<'a>(
    nodes: &'a [NodeStatusEntry],
    target: &str,
) -> anyhow::Result<&'a NodeStatusEntry> {
    if target.trim().is_empty() {
        bail!("target_node must be nonempty");
    }
    let id = NodeId::from_str(target).ok();
    let mut matches = nodes.iter().filter(|entry| match id {
        Some(id) => entry.telemetry.node_id == id,
        None => entry.telemetry.display_name == target,
    });
    let entry = matches.next().context("unknown target_node, use a full node ID or exact display name")?;
    if matches.next().is_some() {
        bail!("ambiguous target_node, use a full node ID");
    }
    if !entry.online {
        bail!("target_node is offline");
    }
    Ok(entry)
}

#[async_trait]
impl McpBackend for BraidDaemon {
    async fn cluster_status(&self) -> anyhow::Result<Value> {
        Ok(serde_json::to_value(self.cluster_status_snapshot().await)?)
    }

    async fn probe_node(&self, request: ProbeRequest) -> anyhow::Result<Value> {
        let snapshot = self.cluster_status_snapshot().await;
        let node = &resolve_target_node(&snapshot.nodes, request.target_node())?.telemetry;
        let spec = request.into_task(node.node_id, node.platform)?;
        let (mut record, _) = self.submit_task(spec).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !record.status.is_terminal()
            && !matches!(record.status, TaskStatus::WaitingApproval | TaskStatus::NeedsAttention)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
            record = self.state.get_task(&record.spec.task_id)?
                .context("probe task missing after submission")?;
        }
        let result = record.result.as_ref();
        Ok(json!({
            "task_id": record.spec.task_id,
            "target_node": node.node_id,
            "assigned_node": record.assigned_node,
            "status": record.status,
            "pending": !record.status.is_terminal(),
            "executed_by": result.map(|r| r.executed_by),
            "exit_code": result.map(|r| r.exit_code),
            "stdout": result.map(|r| &r.stdout),
            "stderr": result.map(|r| &r.stderr),
            "error": record.error,
        }))
    }

    async fn dispatch_task(&self, args: Value) -> anyhow::Result<Value> {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("MCP Task")
            .to_string();
        let kind = args
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("compute_job");
        let workload = match kind {
            "agent_task" => WorkloadSpec::AgentTask {
                adapter: args
                    .get("adapter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("claude")
                    .to_string(),
                prompt: args
                    .get("prompt")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                workdir: args
                    .get("workdir")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                git_bundle: None,
                base_commit: None,
                max_turns: Some(20),
                extra_args: vec![],
            },
            "inference_call" => WorkloadSpec::InferenceCall {
                model: args
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string(),
                endpoint_kind: "chat".into(),
                payload: args.get("payload").cloned().unwrap_or_else(|| json!({})),
            },
            "edge_action" => WorkloadSpec::EdgeAction {
                action: args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("notify")
                    .to_string(),
                payload: args.get("payload").cloned().unwrap_or_else(|| json!({})),
            },
            _ => WorkloadSpec::ComputeJob {
                command: args
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("echo")
                    .to_string(),
                args: args
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                workdir: args
                    .get("workdir")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                git_bundle: None,
                base_commit: None,
                env: Default::default(),
            },
        };

        let mut spec = TaskSpec::new(title, workload);
        if let Some(p_str) = args.get("priority").and_then(|v| v.as_str()) {
            spec.priority = match p_str {
                "p0_interactive" => TaskPriority::P0Interactive,
                "p2_scavenger" => TaskPriority::P2Scavenger,
                _ => TaskPriority::P1Async,
            };
        }
        if let Some(os) = args.get("required_platform").and_then(|v| v.as_str()) {
            spec.constraints.required_platform = match os {
                "macos" => Some(DevicePlatform::MacOS),
                "windows" => Some(DevicePlatform::Windows),
                "linux" => Some(DevicePlatform::Linux),
                "android" => Some(DevicePlatform::Android),
                "ios" => Some(DevicePlatform::Ios),
                _ => None,
            };
        }
        spec.constraints.preferred_zone = args
            .get("preferred_zone")
            .and_then(|v| v.as_str())
            .map(String::from);
        if let Some(target) = args.get("target_node") {
            let target = target.as_str().context("target_node must be a string")?;
            let snapshot = self.cluster_status_snapshot().await;
            let node = &resolve_target_node(&snapshot.nodes, target)?.telemetry;
            if spec.constraints.required_platform.is_some_and(|os| os != node.platform) {
                bail!("target_node does not match required_platform");
            }
            spec.constraints.target_node = Some(node.node_id);
        }
        spec.require_hitl = args
            .get("require_hitl")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        spec.semantics = if spec.require_hitl {
            ExecutionSemantics::SideEffect
        } else {
            ExecutionSemantics::Idempotent
        };

        let (rec, decision) = self.submit_task(spec).await?;
        Ok(json!({
            "task_id": rec.spec.task_id,
            "target_node": rec.spec.constraints.target_node,
            "status": rec.status,
            "task": rec,
            "schedule": decision,
        }))
    }

    async fn submit_dag(&self, args: Value) -> anyhow::Result<Value> {
        let dag: DagSpec = serde_json::from_value(args)?;
        let run = self.submit_dag(dag).await?;
        Ok(serde_json::to_value(run)?)
    }

    async fn task_status(&self, task_id: &str) -> anyhow::Result<Value> {
        let rec = self
            .state
            .get_task(task_id)?
            .ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
        Ok(serde_json::to_value(rec)?)
    }

    async fn memory_get(&self, namespace: &str, key: &str) -> anyhow::Result<Value> {
        let entry = self.state.memory_get(namespace, key)?;
        Ok(serde_json::to_value(entry)?)
    }

    async fn memory_put(
        &self,
        namespace: &str,
        key: &str,
        rev: Option<u64>,
        value: &str,
    ) -> anyhow::Result<Value> {
        let entry = self.memory_put_signed(namespace, key, rev, value)?;
        self.sync_memory_to_owner_peers().await;
        Ok(serde_json::to_value(entry)?)
    }

    async fn wake_node(&self, node_id: &str) -> anyhow::Result<Value> {
        let detail = self.wake_peer(node_id).await?;
        Ok(json!({ "ok": true, "detail": detail }))
    }

    async fn request_approval(&self, args: Value) -> anyhow::Result<Value> {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Approval Required")
            .to_string();
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let diff_preview = args
            .get("diff_preview")
            .and_then(|v| v.as_str())
            .map(String::from);
        let risk = args
            .get("risk_level")
            .and_then(|v| v.as_str())
            .unwrap_or("medium")
            .to_string();
        let rec = self
            .create_standalone_approval(title, summary, diff_preview, risk)
            .await?;
        Ok(serde_json::to_value(rec)?)
    }
}

async fn mcp_http_handler(State(d): State<BraidDaemon>, body: String) -> impl IntoResponse {
    match handle_mcp_jsonrpc(&d, &body).await {
        Some(reply) => (StatusCode::OK, [("content-type", "application/json")], reply),
        None => (
            StatusCode::ACCEPTED,
            [("content-type", "application/json")],
            "{}".to_string(),
        ),
    }
}

async fn ws_events(
    ws: WebSocketUpgrade,
    State(d): State<BraidDaemon>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_client(socket, d))
}

async fn handle_ws_client(socket: WebSocket, d: BraidDaemon) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = d.events_tx.subscribe();

    loop {
        tokio::select! {
            Ok(ev) = rx.recv() => {
                if let Ok(txt) = serde_json::to_string(&ev) {
                    if sender.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                }
            }
            maybe_msg = receiver.next() => {
                match maybe_msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
