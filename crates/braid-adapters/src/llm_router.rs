use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use braid_proto::{
    LinkQuality, NodeId, NodePolicy, NodeTelemetry, TaskPriority, TaskSpec, WarmModelInfo,
    WireMessage, WorkloadSpec,
};
use braid_scheduler::Scheduler;
use braid_transport::MeshRouter;
use uuid::Uuid;

/// Unified OpenAI-compatible Mesh LLM Router.
/// Aggregates every Ollama / MLX / llama.cpp / vLLM model across Home Mac, Windows GPU,
/// Work Mac, and cloud compute nodes behind one local endpoint (`http://127.0.0.1:7420/v1`).
#[derive(Clone)]
pub struct LlmMeshRouter {
    http: reqwest::Client,
}

impl Default for LlmMeshRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmMeshRouter {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }

    /// Aggregates all discovered models across online mesh nodes into OpenAI `/v1/models` format.
    pub fn list_mesh_models(&self, telemetries: &[NodeTelemetry]) -> serde_json::Value {
        let mut data = Vec::new();
        for node in telemetries {
            for m in &node.warm_models {
                data.push(serde_json::json!({
                    "id": m.name,
                    "object": "model",
                    "owned_by": format!("{} ({} / {})", node.display_name, node.zone, m.backend),
                    "braid_node_id": node.node_id.to_hex(),
                    "braid_loaded_in_memory": m.loaded_in_memory,
                    "braid_backend": m.backend,
                }));
            }
        }
        serde_json::json!({
            "object": "list",
            "data": data,
        })
    }

    /// Routes an OpenAI-compatible inference request to the highest-scoring mesh node
    /// (preferring warm models in RAM/VRAM and lowest latency).
    #[allow(clippy::too_many_arguments)]
    pub async fn route_request(
        &self,
        local_node_id: NodeId,
        mesh: &MeshRouter,
        telemetries: &[NodeTelemetry],
        link_qualities: &HashMap<NodeId, LinkQuality>,
        local_policy: &NodePolicy,
        endpoint_kind: &str,
        payload: &serde_json::Value,
    ) -> Result<(u16, serde_json::Value, NodeId)> {
        let model = payload
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_string();

        let mut task = TaskSpec::new(
            format!("llm:{model}"),
            WorkloadSpec::InferenceCall {
                model: model.clone(),
                endpoint_kind: endpoint_kind.to_string(),
                payload: payload.clone(),
            },
        );
        task.priority = TaskPriority::P0Interactive;
        task.constraints.preferred_model = Some(model.clone());

        let decision = Scheduler::select_node(
            &task,
            telemetries,
            link_qualities,
            local_node_id,
            local_policy,
        );
        let target_node = decision
            .selected
            .ok_or_else(|| anyhow::anyhow!("no online mesh node has a runtime for model '{model}'"))?;

        if target_node == local_node_id {
            let local_models = telemetries
                .iter()
                .find(|t| t.node_id == local_node_id)
                .map(|t| t.warm_models.as_slice())
                .unwrap_or(&[]);
            let (status, body) =
                execute_local_llm_request(&self.http, local_models, endpoint_kind, &model, payload)
                    .await?;
            return Ok((status, body, local_node_id));
        }

        // Forward across QUIC / E2EE Mesh to the chosen remote node
        let req_msg = WireMessage::LlmProxyRequest {
            request_id: format!("llm_{}", Uuid::new_v4().simple()),
            endpoint_kind: endpoint_kind.to_string(),
            model,
            payload: payload.clone(),
        };

        let reply = mesh
            .send_to_peer(target_node, &req_msg)
            .await
            .context("forward LLM request to remote mesh node")?;

        match reply {
            Some(WireMessage::LlmProxyResponse { status, body, .. }) => {
                Ok((status, body, target_node))
            }
            _ => bail!("remote node {} did not return LlmProxyResponse", target_node.short()),
        }
    }
}

/// Executes an inference request against the matching local Ollama / MLX / OpenAI-compatible server.
pub async fn execute_local_llm_request(
    http: &reqwest::Client,
    local_models: &[WarmModelInfo],
    endpoint_kind: &str,
    model: &str,
    payload: &serde_json::Value,
) -> Result<(u16, serde_json::Value)> {
    let chosen = local_models
        .iter()
        .find(|m| {
            m.name.eq_ignore_ascii_case(model)
                || m.name
                    .to_ascii_lowercase()
                    .starts_with(&model.to_ascii_lowercase())
        })
        .or_else(|| local_models.first())
        .ok_or_else(|| anyhow::anyhow!("no local LLM endpoint available on this node"))?;

    let base = chosen.endpoint.trim_end_matches('/');
    let url = match endpoint_kind {
        "embeddings" => format!("{base}/v1/embeddings"),
        "transcription" => format!("{base}/v1/audio/transcriptions"),
        _ => format!("{base}/v1/chat/completions"),
    };

    let mut body_to_send = payload.clone();
    if let Some(obj) = body_to_send.as_object_mut() {
        obj.insert("stream".to_string(), serde_json::Value::Bool(false));
    }

    let resp = http
        .post(&url)
        .json(&body_to_send)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = resp.status().as_u16();
    let json: serde_json::Value = resp
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "error": "non-JSON response from local backend" }));
    Ok((status, json))
}
