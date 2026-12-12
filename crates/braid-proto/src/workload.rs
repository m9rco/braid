use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::{DevicePlatform, NodeId, TrustTier};
use crate::memory::ArtifactRef;

/// Three-tier workload priority separating interactive work from opportunistic idle scavenging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPriority {
    /// Human actively waiting (coding, live inference, interactive shell).
    P0Interactive = 0,
    /// Asynchronous parallel fan-out (PR review, multi-module test/build, research).
    P1Async = 1,
    /// Opportunistic background scavenger (repo indexing, embeddings, nightly sweeps).
    /// Automatically preempted and stolen when user returns to keyboard.
    P2Scavenger = 2,
}

impl Default for TaskPriority {
    fn default() -> Self {
        Self::P1Async
    }
}

/// Distinguishes safely retryable workloads from side-effecting operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionSemantics {
    /// Safe to preempt, migrate, or retry on another node automatically.
    Idempotent,
    /// Must never be blindly re-executed on ambiguous disconnect; transitions to `NeedsAttention`.
    SideEffect,
}

impl Default for ExecutionSemantics {
    fn default() -> Self {
        Self::Idempotent
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkloadSpec {
    /// Autonomous CLI coding/research agent (`claude`, `codex`, `hermes`, `opencode`, `aider`, `gemini`).
    AgentTask {
        adapter: String,
        prompt: String,
        workdir: Option<String>,
        git_bundle: Option<ArtifactRef>,
        base_commit: Option<String>,
        max_turns: Option<u32>,
        extra_args: Vec<String>,
    },
    /// OpenAI/MLX/Ollama/Whisper inference routed across the mesh model pool.
    InferenceCall {
        model: String,
        endpoint_kind: String, // "chat" | "embeddings" | "transcription"
        payload: serde_json::Value,
    },
    /// Deterministic build, test, script, or Playwright job in a scoped directory/worktree.
    ComputeJob {
        command: String,
        args: Vec<String>,
        workdir: Option<String>,
        git_bundle: Option<ArtifactRef>,
        base_commit: Option<String>,
        env: BTreeMap<String, String>,
    },
    /// Mobile & physical-world bridge action (HITL approval, Wake-on-LAN, iOS Shortcut, Android ADB).
    EdgeAction {
        action: String,
        payload: serde_json::Value,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskConstraints {
    pub required_platform: Option<DevicePlatform>,
    pub target_node: Option<NodeId>,
    pub preferred_zone: Option<String>,
    pub required_capabilities: Vec<String>,
    pub min_ram_mb: Option<u64>,
    pub min_vram_mb: Option<u64>,
    pub preferred_model: Option<String>,
    pub required_trust_tier: TrustTier,
    pub allow_metered: bool,
    pub max_cost_tier: Option<u8>,
    pub input_artifacts: Vec<ArtifactRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub task_id: String,
    pub dag_id: Option<String>,
    pub title: String,
    pub priority: TaskPriority,
    pub semantics: ExecutionSemantics,
    pub workload: WorkloadSpec,
    pub constraints: TaskConstraints,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub require_hitl: bool,
    pub attach_memory_namespaces: Vec<String>,
}

impl TaskSpec {
    pub fn new(title: impl Into<String>, workload: WorkloadSpec) -> Self {
        Self {
            task_id: format!("tsk_{}", Uuid::new_v4().simple()),
            dag_id: None,
            title: title.into(),
            priority: TaskPriority::P1Async,
            semantics: ExecutionSemantics::Idempotent,
            workload,
            constraints: TaskConstraints::default(),
            timeout_secs: 600,
            max_retries: 2,
            require_hitl: false,
            attach_memory_namespaces: vec!["global".to_string()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Queued,
    WaitingApproval,
    Dispatched,
    Running,
    Preempted,
    Completed,
    NeedsAttention,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Dispatched | Self::Running)
    }
}

/// Fenced execution lease preventing split-brain duplicate side effects across WAN partitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionLease {
    pub lease_id: String,
    pub epoch: u64,
    pub task_id: String,
    pub owner_node: NodeId,
    pub issued_by: NodeId,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResult {
    pub task_id: String,
    pub executed_by: NodeId,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub structured_output: Option<serde_json::Value>,
    pub artifacts: Vec<ArtifactRef>,
    pub duration_ms: u64,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub spec: TaskSpec,
    pub status: TaskStatus,
    pub assigned_node: Option<NodeId>,
    pub lease: Option<ExecutionLease>,
    pub retries: u32,
    pub result: Option<TaskResult>,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagNodeSpec {
    pub id: String,
    pub depends_on: Vec<String>,
    pub task: TaskSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagSpec {
    pub dag_id: String,
    pub name: String,
    pub fail_fast: bool,
    pub nodes: Vec<DagNodeSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagRunRecord {
    pub dag_id: String,
    pub name: String,
    pub status: TaskStatus,
    pub node_task_ids: BTreeMap<String, String>,
    pub spec: DagSpec,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitlDecision {
    Pending,
    Approved,
    Rejected,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlApprovalRecord {
    pub approval_id: String,
    pub task_id: Option<String>,
    pub requested_by: NodeId,
    pub title: String,
    pub summary: String,
    pub diff_preview: Option<String>,
    pub risk_level: String, // "low" | "medium" | "high" | "critical"
    pub decision: HitlDecision,
    pub decided_by: Option<NodeId>,
    pub comment: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
