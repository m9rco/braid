use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

mod probe;
#[cfg(test)]
mod tests;
pub use probe::ProbeRequest;

#[derive(Clone, Copy)]
pub enum McpAccess {
    Full,
    ReadOnly,
}

impl McpAccess {
    fn allows(self, name: &str) -> bool {
        match self {
            Self::Full => true,
            Self::ReadOnly => matches!(
                name,
                "braid_cluster_status" | "braid_task_status" | "braid_probe_node"
            ),
        }
    }
}

fn read_only_receipt(task: Value) -> Value {
    let spec = &task["spec"];
    let target = &spec["constraints"]["target_node"];
    let mut result = Value::Null;
    if task["result"].is_object() {
        result = json!({
            "executed_by": task["result"]["executed_by"],
            "exit_code": task["result"]["exit_code"],
        });
        if target == &task["assigned_node"]
            && target == &result["executed_by"]
            && probe::is_probe(spec)
        {
            result["stdout"] = task["result"]["stdout"].clone();
            result["stderr"] = task["result"]["stderr"].clone();
        }
    }
    json!({
        "task_id": spec["task_id"],
        "status": task["status"],
        "target_node": target,
        "assigned_node": task["assigned_node"],
        "result": result,
    })
}

/// Backend trait implemented by both `braidd` (direct in-process) and `braid mcp` (HTTP client to `braidd`).
#[async_trait]
pub trait McpBackend: Send + Sync {
    async fn cluster_status(&self) -> Result<Value>;
    async fn probe_node(&self, _request: ProbeRequest) -> Result<Value> {
        anyhow::bail!("node probes are not supported by this backend")
    }
    async fn dispatch_task(&self, args: Value) -> Result<Value>;
    async fn submit_dag(&self, args: Value) -> Result<Value>;
    async fn task_status(&self, task_id: &str) -> Result<Value>;
    async fn memory_get(&self, namespace: &str, key: &str) -> Result<Value>;
    async fn memory_put(&self, namespace: &str, key: &str, rev: Option<u64>, value: &str) -> Result<Value>;
    async fn wake_node(&self, node_id: &str) -> Result<Value>;
    async fn request_approval(&self, args: Value) -> Result<Value>;
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

pub fn mcp_tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "braid_cluster_status",
                "description": "Inspect all online nodes across Home/Office/Cloud/Mobile zones with CPU, RAM, GPU VRAM, user idle time, warm local LLMs, and link quality.",
                "annotations": { "readOnlyHint": true },
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "braid_probe_node",
                "description": "Run one fixed read-only diagnostic on an exact online macOS, Linux or Windows node. Returns task_id, status and actual output. If pending, query braid_task_status instead of resubmitting.",
                "annotations": { "readOnlyHint": true },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "target_node": { "type": "string", "minLength": 1, "description": "Full node ID or unique exact display name." },
                        "probe": { "type": "string", "enum": ["hostname", "system_info", "rust_version", "gpu"], "default": "hostname" },
                        "check_code": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$", "description": "Optional non-secret marker printed by the target with its hostname." }
                    },
                    "required": ["target_node"]
                }
            },
            {
                "name": "braid_dispatch_task",
                "description": "Schedule a Shell command, CLI Agent (claude/codex/hermes/opencode), Inference call, or Edge action onto the optimal idle device in the Braid mesh.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string" },
                        "kind": { "type": "string", "enum": ["compute_job", "agent_task", "inference_call", "edge_action"] },
                        "priority": { "type": "string", "enum": ["p0_interactive", "p1_async", "p2_scavenger"] },
                        "command": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" } },
                        "adapter": { "type": "string", "description": "CLI agent name: claude, codex, hermes, opencode, aider, gemini" },
                        "prompt": { "type": "string" },
                        "workdir": { "type": "string" },
                        "required_platform": { "type": "string", "enum": ["macos", "windows", "linux", "android", "ios"] },
                        "target_node": { "type": "string", "minLength": 1, "description": "Pin to a full node ID or unique exact display name. No fallback." },
                        "preferred_zone": { "type": "string", "description": "Soft preference only. Use target_node for an exact device." },
                        "require_hitl": { "type": "boolean" }
                    },
                    "required": ["title", "kind"]
                }
            },
            {
                "name": "braid_submit_dag",
                "description": "Submit a multi-step DAG workflow with parallel fan-out and fan-in across heterogeneous mesh devices.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "fail_fast": { "type": "boolean" },
                        "nodes": { "type": "array", "items": { "type": "object" } }
                    },
                    "required": ["name", "nodes"]
                }
            },
            {
                "name": "braid_task_status",
                "description": "Retrieve execution status, assigned node, stdout/stderr, and artifacts for a task ID.",
                "annotations": { "readOnlyHint": true },
                "inputSchema": {
                    "type": "object",
                    "properties": { "task_id": { "type": "string" } },
                    "required": ["task_id"]
                }
            },
            {
                "name": "braid_memory_get",
                "description": "Read an entry from Braid's E2EE versioned shared memory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string", "default": "global" },
                        "key": { "type": "string" }
                    },
                    "required": ["key"]
                }
            },
            {
                "name": "braid_memory_put",
                "description": "Write an entry into Braid shared memory with optimistic CAS rev protection and automatic Secret Guard screening.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string", "default": "global" },
                        "key": { "type": "string" },
                        "rev": { "type": "integer" },
                        "value": { "type": "string" }
                    },
                    "required": ["key", "value"]
                }
            },
            {
                "name": "braid_wake_node",
                "description": "Send a local or cross-zone Wake-on-LAN magic packet to wake a sleeping desktop/GPU node.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "node_id": { "type": "string" } },
                    "required": ["node_id"]
                }
            },
            {
                "name": "braid_request_approval",
                "description": "Push a Human-in-the-Loop (HITL) approval card to the user's iPhone/Android PWA dashboard before a sensitive operation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string" },
                        "summary": { "type": "string" },
                        "diff_preview": { "type": "string" },
                        "risk_level": { "type": "string", "enum": ["low", "medium", "high", "critical"] }
                    },
                    "required": ["title", "summary"]
                }
            }
        ]
    })
}

pub async fn handle_mcp_jsonrpc(backend: &dyn McpBackend, line: &str) -> Option<String> {
    handle_with_access(backend, line, McpAccess::Full).await
}

async fn handle_with_access(
    backend: &dyn McpBackend,
    line: &str,
    access: McpAccess,
) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(json!({ "code": -32700, "message": format!("parse error: {e}") })),
            };
            return serde_json::to_string(&resp).ok();
        }
    };

    // JSON-RPC notifications have no `id` and expect no reply
    let id = req.id?;

    let outcome: Result<Value, (i32, String)> = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "braid-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "tools/list" => {
            let mut definitions = mcp_tool_definitions();
            if let Some(tools) = definitions["tools"].as_array_mut() {
                tools.retain(|tool| access.allows(tool["name"].as_str().unwrap_or_default()));
            }
            Ok(definitions)
        }
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            let call_res = match name {
                _ if !access.allows(name) => Err(anyhow::anyhow!("tool disabled in read-only mode")),
                "braid_cluster_status" => backend.cluster_status().await,
                "braid_probe_node" => match ProbeRequest::parse(args) {
                    Ok(request) => backend.probe_node(request).await,
                    Err(err) => Err(err),
                },
                "braid_dispatch_task" => backend.dispatch_task(args).await,
                "braid_submit_dag" => backend.submit_dag(args).await,
                "braid_task_status" => {
                    let tid = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
                    match access {
                        McpAccess::Full => backend.task_status(tid).await,
                        McpAccess::ReadOnly if args.as_object().is_some_and(|a| a.len() == 1)
                            && !tid.is_empty()
                            && tid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) =>
                        {
                            backend.task_status(tid).await.map(read_only_receipt)
                        }
                        McpAccess::ReadOnly => Err(anyhow::anyhow!("expected only a valid task_id")),
                    }
                }
                "braid_memory_get" => {
                    let ns = args
                        .get("namespace")
                        .and_then(|v| v.as_str())
                        .unwrap_or("global");
                    let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    backend.memory_get(ns, key).await
                }
                "braid_memory_put" => {
                    let ns = args
                        .get("namespace")
                        .and_then(|v| v.as_str())
                        .unwrap_or("global");
                    let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    let rev = args.get("rev").and_then(|v| v.as_u64());
                    let val = args.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    backend.memory_put(ns, key, rev, val).await
                }
                "braid_wake_node" => {
                    let nid = args.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
                    backend.wake_node(nid).await
                }
                "braid_request_approval" => backend.request_approval(args).await,
                _ => Err(anyhow::anyhow!("unknown tool '{name}'")),
            };

            match call_res {
                Ok(val) => Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                    }]
                })),
                Err(e) => Ok(json!({
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": format!("error: {e}")
                    }]
                })),
            }
        }
        "ping" => Ok(json!({})),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    let resp = match outcome {
        Ok(result) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        },
        Err((code, message)) => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({ "code": code, "message": message })),
        },
    };
    serde_json::to_string(&resp).ok()
}

/// Runs an MCP JSON-RPC 2.0 server over stdin/stdout (for Antigravity, Claude Code, Cursor, Codex).
pub async fn run_mcp_stdio(backend: &dyn McpBackend) -> Result<()> {
    run_mcp_stdio_with_access(backend, McpAccess::Full).await
}

pub async fn run_mcp_stdio_with_access(backend: &dyn McpBackend, access: McpAccess) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await.context("read MCP stdin")? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_with_access(backend, trimmed, access).await {
            stdout.write_all(reply.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}
