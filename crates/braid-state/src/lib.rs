use std::path::Path;
use std::sync::{Arc, Mutex};

use braid_crypto::SecretGuard;
use braid_proto::{
    DagRunRecord, ExecutionLease, HitlApprovalRecord, HitlDecision, MemoryDelta, MemoryEntry,
    NodeId, PeerRecord, TaskRecord, TaskResult, TaskSpec, TaskStatus,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("memory version conflict on {namespace}/{key}: expected rev={expected}, actual rev={actual}")]
    MemoryConflict {
        namespace: String,
        key: String,
        expected: u64,
        actual: u64,
    },
    #[error("secret guard blocked write: {0}")]
    SecretBlocked(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid state transition: {0}")]
    InvalidTransition(String),
}

/// Persistent SQLite state store managing peers, tasks, fenced leases,
/// DAG runs, HITL approvals, and Merkle-synced CAS shared memory.
#[derive(Clone)]
pub struct StateStore {
    conn: Arc<Mutex<Connection>>,
}

impl StateStore {
    pub fn open(path: &Path) -> Result<Self, StateError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        store.repair_late_acks()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StateError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StateError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS peers (
                node_id TEXT PRIMARY KEY,
                json TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                dag_id TEXT,
                assigned_node TEXT,
                lease_epoch INTEGER NOT NULL DEFAULT 0,
                json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dag_runs (
                dag_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hitl_approvals (
                approval_id TEXT PRIMARY KEY,
                task_id TEXT,
                decision TEXT NOT NULL,
                json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS memory_kv (
                namespace TEXT NOT NULL,
                key TEXT NOT NULL,
                rev INTEGER NOT NULL,
                value TEXT NOT NULL,
                updated_by TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                signature_hex TEXT NOT NULL,
                PRIMARY KEY (namespace, key)
            );

            CREATE TABLE IF NOT EXISTS memory_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                namespace TEXT NOT NULL,
                key TEXT NOT NULL,
                rev INTEGER NOT NULL,
                value TEXT NOT NULL,
                updated_by TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS lease_epoch_seq (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                epoch INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO lease_epoch_seq (id, epoch) VALUES (1, 1);

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    // ---- Peers ----

    pub fn upsert_peer(&self, peer: &PeerRecord) -> Result<(), StateError> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(peer)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO peers (node_id, json, revoked, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET json = excluded.json, revoked = excluded.revoked, updated_at = excluded.updated_at",
            params![peer.node_id.to_hex(), json, peer.revoked as i32, now],
        )?;
        Ok(())
    }

    pub fn list_peers(&self) -> Result<Vec<PeerRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM peers ORDER BY updated_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn revoke_peer(&self, node_id: NodeId) -> Result<(), StateError> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT json FROM peers WHERE node_id = ?1",
                params![node_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = existing {
            let mut peer: PeerRecord = serde_json::from_str(&raw)?;
            peer.revoked = true;
            let json = serde_json::to_string(&peer)?;
            conn.execute(
                "UPDATE peers SET json = ?1, revoked = 1, updated_at = ?2 WHERE node_id = ?3",
                params![json, Utc::now().to_rfc3339(), node_id.to_hex()],
            )?;
        }
        Ok(())
    }

    // ---- Tasks & Fenced Execution Leases ----

    // Acquire the SQLite writer reservation *before* reading. The mutex by itself
    // only serializes users of this connection, not a second StateStore.
    fn write_transaction<T>(
        &self,
        action: impl FnOnce(&Connection) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = action(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    fn change_task(
        &self,
        task_id: &str,
        change: impl FnOnce(&mut TaskRecord) -> Result<bool, StateError>,
    ) -> Result<TaskRecord, StateError> {
        self.write_transaction(|conn| {
            let mut task = Self::read_task(conn, task_id)?
                .ok_or_else(|| StateError::NotFound(task_id.into()))?;
            if change(&mut task)? {
                task.updated_at = Utc::now();
                Self::write_task(conn, &task)?;
            }
            Ok(task)
        })
    }

    /// Idempotently queues a task. If `task_id` already exists, returns the existing record.
    pub fn enqueue_task(&self, spec: TaskSpec) -> Result<TaskRecord, StateError> {
        let now = Utc::now();
        let initial_status = if spec.require_hitl {
            TaskStatus::WaitingApproval
        } else {
            TaskStatus::Queued
        };
        let record = TaskRecord {
            spec,
            status: initial_status,
            assigned_node: None,
            lease: None,
            retries: 0,
            result: None,
            error: None,
            created_at: now,
            updated_at: now,
        };
        self.write_transaction(|conn| {
            if let Some(existing) = Self::read_task(conn, &record.spec.task_id)? {
                return Ok(existing);
            }
            Self::write_task(conn, &record)?;
            Ok(record)
        })
    }

    pub fn save_task(&self, record: &TaskRecord) -> Result<(), StateError> {
        self.write_transaction(|conn| {
            let id = &record.spec.task_id;
            if record.status == TaskStatus::Completed
                && !record.result.as_ref().is_some_and(|r| {
                    r.task_id == *id
                        && r.exit_code == 0
                        && Self::check_assignment(record, Some(r.executed_by), None).is_ok()
                })
            {
                return Err(StateError::InvalidTransition(format!(
                    "missing exit evidence for {id}"
                )));
            }
            if Self::read_task(conn, id)?.is_some_and(|old| {
                old.status.is_terminal()
                    || old.result.is_some()
                    || old.updated_at > record.updated_at
                    || matches!(
                        old.status,
                        TaskStatus::WaitingApproval | TaskStatus::NeedsAttention
                    )
            }) {
                return Err(StateError::InvalidTransition(format!(
                    "stale write for task {id}"
                )));
            }
            Self::write_task(conn, record)
        })
    }

    fn write_task(conn: &Connection, record: &TaskRecord) -> Result<(), StateError> {
        let json = serde_json::to_string(record)?;
        let status = serde_json::to_string(&record.status)?;
        let lease_epoch = record.lease.as_ref().map(|l| l.epoch as i64).unwrap_or(0);
        conn.execute(
            "INSERT INTO tasks (task_id, status, dag_id, assigned_node, lease_epoch, json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(task_id) DO UPDATE SET
                status = excluded.status,
                assigned_node = excluded.assigned_node,
                lease_epoch = excluded.lease_epoch,
                json = excluded.json,
                updated_at = excluded.updated_at",
            params![
                record.spec.task_id,
                status,
                record.spec.dag_id,
                record.assigned_node.map(|n| n.to_hex()),
                lease_epoch,
                json,
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>, StateError> {
        Self::read_task(&self.conn.lock().unwrap(), task_id)
    }

    fn read_task(conn: &Connection, task_id: &str) -> Result<Option<TaskRecord>, StateError> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM tasks WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => {
                let task: TaskRecord = serde_json::from_str(&s)?;
                if task.spec.task_id != task_id {
                    return Err(StateError::InvalidTransition("inconsistent task id".into()));
                }
                Ok(Some(task))
            }
            None => Ok(None),
        }
    }

    pub fn list_tasks(&self, limit: usize) -> Result<Vec<TaskRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM tasks ORDER BY created_at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    /// Atomically allocates a monotonically increasing fenced lease epoch and assigns the task.
    pub fn issue_fenced_lease(
        &self,
        task_id: &str,
        worker: NodeId,
        issuer: NodeId,
        ttl_secs: i64,
    ) -> Result<(TaskRecord, ExecutionLease), StateError> {
        self.write_transaction(|conn| {
            let mut rec = Self::read_task(conn, task_id)?
                .ok_or_else(|| StateError::NotFound(task_id.into()))?;
            if rec.status != TaskStatus::Queued
                || rec.spec.require_hitl
                || rec.result.is_some()
                || rec
                    .spec
                    .constraints
                    .target_node
                    .is_some_and(|n| n != worker)
            {
                return Err(StateError::InvalidTransition(format!(
                    "cannot dispatch task {task_id}"
                )));
            }
            conn.execute(
                "UPDATE lease_epoch_seq SET epoch = epoch + 1 WHERE id = 1",
                [],
            )?;
            let epoch: u64 =
                conn.query_row("SELECT epoch FROM lease_epoch_seq WHERE id = 1", [], |r| {
                    r.get(0)
                })?;
            let now = Utc::now();
            let lease = ExecutionLease {
                lease_id: format!("lse_{}", Uuid::new_v4().simple()),
                epoch,
                task_id: task_id.to_string(),
                owner_node: worker,
                issued_by: issuer,
                issued_at: now,
                expires_at: now + Duration::seconds(ttl_secs),
            };
            rec.status = TaskStatus::Dispatched;
            rec.assigned_node = Some(worker);
            rec.lease = Some(lease.clone());
            rec.updated_at = now;
            Self::write_task(conn, &rec)?;
            Ok((rec, lease))
        })
    }

    pub fn mark_task_running(&self, task_id: &str) -> Result<TaskRecord, StateError> {
        self.ack_dispatch(task_id, None)
    }

    pub fn mark_task_running_for_lease(
        &self,
        task_id: &str,
        lease_id: &str,
    ) -> Result<TaskRecord, StateError> {
        self.ack_dispatch(task_id, Some(lease_id))
    }

    fn ack_dispatch(
        &self,
        task_id: &str,
        lease_id: Option<&str>,
    ) -> Result<TaskRecord, StateError> {
        self.change_task(task_id, |rec| {
            // A fast worker can return a result before the dispatch ACK arrives.
            if !rec.status.is_active() || rec.result.is_some() || rec.spec.require_hitl {
                return Ok(false);
            }
            Self::check_assignment(rec, rec.assigned_node, lease_id)?;
            if rec.status == TaskStatus::Running {
                return Ok(false);
            }
            rec.status = TaskStatus::Running;
            Ok(true)
        })
    }

    fn require_active(rec: &TaskRecord) -> Result<(), StateError> {
        if !rec.status.is_active() || rec.result.is_some() || rec.spec.require_hitl {
            return Err(StateError::InvalidTransition(format!(
                "task {} is not awaiting a result",
                rec.spec.task_id
            )));
        }
        Ok(())
    }

    fn check_assignment(
        rec: &TaskRecord,
        worker: Option<NodeId>,
        lease_id: Option<&str>,
    ) -> Result<(), StateError> {
        if let (Some(lease), Some(worker)) = (&rec.lease, worker) {
            // Legacy peers did not echo their lease. After reassignment their
            // replies cannot be distinguished from a previous attempt.
            let current = match lease_id {
                Some(id) => lease.lease_id == id,
                None => rec.retries == 0,
            };
            if current
                && rec.assigned_node == Some(worker)
                && rec.spec.constraints.target_node.is_none_or(|n| n == worker)
                && lease.task_id == rec.spec.task_id
                && lease.owner_node == worker
                && !lease.lease_id.is_empty()
                && lease.epoch > 0
            {
                return Ok(());
            }
        }
        Err(StateError::InvalidTransition(format!(
            "assignment mismatch for task {}",
            rec.spec.task_id
        )))
    }

    fn exit_status(result: &TaskResult) -> TaskStatus {
        if result.exit_code == 0 {
            TaskStatus::Completed
        } else {
            TaskStatus::Failed
        }
    }

    // Old coordinators could save an exit result and then overwrite just its
    // status with Running. Recover only unambiguous, first-attempt receipts
    // from known, non-revoked workers. Never synthesize an exit or rerun a task.
    fn repair_late_acks(&self) -> Result<(), StateError> {
        self.write_transaction(|conn| {
            let running = serde_json::to_string(&TaskStatus::Running)?;
            let approved = serde_json::to_string(&HitlDecision::Approved)?;
            let mut stmt = conn.prepare(
                "SELECT t.task_id, t.assigned_node, t.lease_epoch, t.json
                 FROM tasks t JOIN peers p ON p.node_id = t.assigned_node
                 WHERE t.status = ?1 AND p.revoked = 0 AND t.lease_epoch > 0
                 AND NOT EXISTS (SELECT 1 FROM hitl_approvals a
                                 WHERE a.task_id = t.task_id AND a.decision <> ?2)",
            )?;
            let mut rows = stmt.query(params![running, approved])?;
            let mut repairs = Vec::new();
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let worker: String = row.get(1)?;
                let epoch: u64 = row.get(2)?;
                let json: String = row.get(3)?;
                let Ok(task) = serde_json::from_str::<TaskRecord>(&json) else {
                    continue;
                };
                let (Some(result), Some(lease)) = (&task.result, &task.lease) else {
                    continue;
                };
                if task.status == TaskStatus::Running
                    && !task.spec.require_hitl
                    && task.error.is_none()
                    && task.spec.task_id == id
                    && result.task_id == id
                    && result.executed_by.to_hex() == worker
                    && Self::check_assignment(&task, Some(result.executed_by), None).is_ok()
                    && lease.epoch == epoch
                    && task.created_at <= lease.issued_at
                    && lease.issued_at <= result.finished_at
                    && result.finished_at <= lease.expires_at
                {
                    repairs.push((id, Self::exit_status(result)));
                }
            }
            // Patch only status, preserving the original receipt and timestamps.
            for (id, status) in repairs {
                conn.execute(
                    "UPDATE tasks SET status = ?1, json = json_set(json, '$.status', json(?1))
                     WHERE task_id = ?2 AND status = ?3",
                    params![serde_json::to_string(&status)?, id, running],
                )?;
            }
            Ok(())
        })
    }

    pub fn complete_task(&self, result: TaskResult) -> Result<TaskRecord, StateError> {
        self.complete_task_for_lease(result, None)
    }

    pub fn complete_task_for_lease(
        &self,
        result: TaskResult,
        lease_id: Option<&str>,
    ) -> Result<TaskRecord, StateError> {
        let id = result.task_id.clone();
        self.change_task(&id, |rec| {
            Self::require_active(rec)?;
            Self::check_assignment(rec, Some(result.executed_by), lease_id)?;
            rec.status = Self::exit_status(&result);
            rec.result = Some(result);
            Ok(true)
        })
    }

    pub fn fail_task(
        &self,
        task_id: &str,
        error: impl Into<String>,
        needs_attention: bool,
    ) -> Result<TaskRecord, StateError> {
        self.record_failure(task_id, error.into(), needs_attention, None, None)
    }

    pub fn fail_task_for_lease(
        &self,
        task_id: &str,
        error: String,
        needs_attention: bool,
        from: NodeId,
        lease_id: Option<&str>,
    ) -> Result<TaskRecord, StateError> {
        self.record_failure(task_id, error, needs_attention, Some(from), lease_id)
    }

    fn record_failure(
        &self,
        task_id: &str,
        error: String,
        needs_attention: bool,
        from: Option<NodeId>,
        lease_id: Option<&str>,
    ) -> Result<TaskRecord, StateError> {
        self.change_task(task_id, |rec| {
            Self::require_active(rec)?;
            Self::check_assignment(rec, from.or(rec.assigned_node), lease_id)?;
            rec.status = if needs_attention {
                TaskStatus::NeedsAttention
            } else {
                TaskStatus::Failed
            };
            rec.error = Some(error);
            Ok(true)
        })
    }

    pub fn preempt_and_requeue(
        &self,
        task_id: &str,
        reason: &str,
    ) -> Result<TaskRecord, StateError> {
        self.change_task(task_id, |rec| {
            Self::require_active(rec)?;
            rec.status = TaskStatus::Queued;
            rec.assigned_node = None;
            rec.lease = None;
            rec.retries += 1;
            rec.error = Some(format!("preempted: {reason}"));
            Ok(true)
        })
    }

    pub fn resolve_needs_attention(
        &self,
        task_id: &str,
        target_status: TaskStatus,
    ) -> Result<TaskRecord, StateError> {
        self.change_task(task_id, |rec| {
            if rec.status != TaskStatus::NeedsAttention
                || rec.result.is_some()
                || !matches!(
                    target_status,
                    TaskStatus::Queued | TaskStatus::Cancelled | TaskStatus::Failed
                )
            {
                return Err(StateError::InvalidTransition(format!(
                    "cannot resolve task {task_id} from {:?} to {target_status:?}",
                    rec.status
                )));
            }
            if target_status == TaskStatus::Queued {
                rec.assigned_node = None;
                rec.lease = None;
                rec.retries += 1;
            }
            rec.status = target_status;
            Ok(true)
        })
    }

    // ---- DAG Runs ----

    pub fn save_dag_run(&self, dag: &DagRunRecord) -> Result<(), StateError> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(dag)?;
        let status = serde_json::to_string(&dag.status)?;
        conn.execute(
            "INSERT INTO dag_runs (dag_id, status, json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(dag_id) DO UPDATE SET status = excluded.status, json = excluded.json, updated_at = excluded.updated_at",
            params![
                dag.dag_id,
                status,
                json,
                dag.created_at.to_rfc3339(),
                dag.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_dag_run(&self, dag_id: &str) -> Result<Option<DagRunRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM dag_runs WHERE dag_id = ?1",
                params![dag_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn list_dag_runs(&self, limit: usize) -> Result<Vec<DagRunRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT json FROM dag_runs ORDER BY created_at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    // ---- HITL Approvals ----

    pub fn save_approval(&self, record: &HitlApprovalRecord) -> Result<(), StateError> {
        self.write_transaction(|conn| {
            // A repeated push cannot replace an existing approval or its decision.
            if Self::read_approval(conn, &record.approval_id)?.is_none() {
                Self::write_approval(conn, record)?;
            }
            Ok(())
        })
    }

    fn write_approval(conn: &Connection, record: &HitlApprovalRecord) -> Result<(), StateError> {
        let json = serde_json::to_string(record)?;
        let decision = serde_json::to_string(&record.decision)?;
        conn.execute(
            "INSERT INTO hitl_approvals (approval_id, task_id, decision, json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(approval_id) DO UPDATE SET decision = excluded.decision, json = excluded.json, updated_at = excluded.updated_at",
            params![
                record.approval_id,
                record.task_id,
                decision,
                json,
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_approval(
        &self,
        approval_id: &str,
    ) -> Result<Option<HitlApprovalRecord>, StateError> {
        Self::read_approval(&self.conn.lock().unwrap(), approval_id)
    }

    fn read_approval(
        conn: &Connection,
        approval_id: &str,
    ) -> Result<Option<HitlApprovalRecord>, StateError> {
        let raw: Option<(String, Option<String>, String)> = conn
            .query_row(
                "SELECT json, task_id, decision FROM hitl_approvals WHERE approval_id = ?1",
                params![approval_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match raw {
            Some((json, task_id, decision)) => {
                let rec: HitlApprovalRecord = serde_json::from_str(&json)?;
                if rec.approval_id != approval_id
                    || rec.task_id != task_id
                    || serde_json::to_string(&rec.decision)? != decision
                {
                    return Err(StateError::InvalidTransition(
                        "inconsistent approval".into(),
                    ));
                }
                Ok(Some(rec))
            }
            None => Ok(None),
        }
    }

    pub fn list_approvals(&self) -> Result<Vec<HitlApprovalRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT json FROM hitl_approvals ORDER BY created_at DESC LIMIT 100")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn decide_approval(
        &self,
        approval_id: &str,
        decision: HitlDecision,
        decided_by: NodeId,
        comment: Option<String>,
    ) -> Result<HitlApprovalRecord, StateError> {
        self.decide_approval_on_node(approval_id, decision, decided_by, comment, decided_by)
    }

    pub fn decide_approval_on_node(
        &self,
        approval_id: &str,
        decision: HitlDecision,
        decided_by: NodeId,
        comment: Option<String>,
        local_node: NodeId,
    ) -> Result<HitlApprovalRecord, StateError> {
        self.write_transaction(|conn| {
            let mut rec = Self::read_approval(conn, approval_id)?
                .ok_or_else(|| StateError::NotFound(approval_id.into()))?;
            if rec.decision == decision {
                return Ok(rec);
            }
            if rec.decision != HitlDecision::Pending {
                return Err(StateError::InvalidTransition(format!(
                    "approval {approval_id} already decided"
                )));
            }
            rec.decision = decision;
            rec.decided_by = Some(decided_by);
            rec.comment = comment;
            rec.updated_at = Utc::now();
            Self::write_approval(conn, &rec)?;

            // A remote push with a colliding task id can never unlock local work.
            let Some(tid) = rec
                .task_id
                .as_ref()
                .filter(|_| rec.requested_by == local_node)
            else {
                return Ok(rec);
            };
            let mut task =
                Self::read_task(conn, tid)?.ok_or_else(|| StateError::NotFound(tid.clone()))?;
            let reviewed = rec
                .diff_preview
                .as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
            if !task.spec.require_hitl
                || task.status != TaskStatus::WaitingApproval
                || task.result.is_some()
                || rec.created_at < task.created_at
                || reviewed != Some(serde_json::to_value(&task.spec.workload)?)
            {
                return Err(StateError::InvalidTransition(
                    "approval does not match pending task".into(),
                ));
            }
            task.status = match decision {
                HitlDecision::Approved => {
                    task.spec.require_hitl = false;
                    TaskStatus::Queued
                }
                HitlDecision::Rejected | HitlDecision::Expired => TaskStatus::Cancelled,
                HitlDecision::Pending => TaskStatus::WaitingApproval,
            };
            task.updated_at = rec.updated_at;
            Self::write_task(conn, &task)?;
            Ok(rec)
        })
    }

    // ---- CAS Versioned & Merkle CRDT Shared Memory ----

    pub fn memory_put(
        &self,
        namespace: &str,
        key: &str,
        expected_rev: Option<u64>,
        value: &str,
        updated_by: NodeId,
        signature_hex: &str,
    ) -> Result<MemoryEntry, StateError> {
        let findings = SecretGuard::scan(value);
        if !findings.is_empty() {
            let desc = findings
                .iter()
                .map(|f| format!("{}({})", f.rule, f.snippet))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(StateError::SecretBlocked(desc));
        }

        let conn = self.conn.lock().unwrap();
        let current_rev: u64 = conn
            .query_row(
                "SELECT rev FROM memory_kv WHERE namespace = ?1 AND key = ?2",
                params![namespace, key],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0) as u64;

        if let Some(exp) = expected_rev {
            if exp != current_rev {
                return Err(StateError::MemoryConflict {
                    namespace: namespace.to_string(),
                    key: key.to_string(),
                    expected: exp,
                    actual: current_rev,
                });
            }
        }

        let new_rev = current_rev + 1;
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        conn.execute(
            "INSERT INTO memory_kv (namespace, key, rev, value, updated_by, updated_at, signature_hex)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(namespace, key) DO UPDATE SET
                rev = excluded.rev,
                value = excluded.value,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at,
                signature_hex = excluded.signature_hex",
            params![
                namespace,
                key,
                new_rev as i64,
                value,
                updated_by.to_hex(),
                now_str,
                signature_hex,
            ],
        )?;

        conn.execute(
            "INSERT INTO memory_history (namespace, key, rev, value, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                namespace,
                key,
                new_rev as i64,
                value,
                updated_by.to_hex(),
                now_str,
            ],
        )?;

        Ok(MemoryEntry {
            namespace: namespace.to_string(),
            key: key.to_string(),
            rev: new_rev,
            value: value.to_string(),
            updated_by,
            updated_at: now,
            signature_hex: signature_hex.to_string(),
        })
    }

    pub fn memory_get(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<MemoryEntry>, StateError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT namespace, key, rev, value, updated_by, updated_at, signature_hex
                 FROM memory_kv WHERE namespace = ?1 AND key = ?2",
                params![namespace, key],
                parse_memory_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn memory_list(&self, namespace: Option<&str>) -> Result<Vec<MemoryEntry>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(ns) = namespace {
            let mut stmt = conn.prepare(
                "SELECT namespace, key, rev, value, updated_by, updated_at, signature_hex
                 FROM memory_kv WHERE namespace = ?1 ORDER BY namespace, key",
            )?;
            let rows = stmt.query_map(params![ns], parse_memory_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT namespace, key, rev, value, updated_by, updated_at, signature_hex
                 FROM memory_kv ORDER BY namespace, key",
            )?;
            let rows = stmt.query_map([], parse_memory_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Deterministic BLAKE3 Merkle digest of all shared memory entries for fast WAN anti-entropy.
    pub fn memory_merkle_root(&self) -> Result<String, StateError> {
        let entries = self.memory_list(None)?;
        let mut hasher = blake3::Hasher::new();
        for e in &entries {
            hasher.update(e.namespace.as_bytes());
            hasher.update(b"\0");
            hasher.update(e.key.as_bytes());
            hasher.update(&e.rev.to_be_bytes());
            hasher.update(e.value.as_bytes());
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn memory_delta_since(&self, since: Option<DateTime<Utc>>) -> Result<MemoryDelta, StateError> {
        let merkle_root = self.memory_merkle_root()?;
        let entries: Vec<MemoryEntry> = self
            .memory_list(None)?
            .into_iter()
            .filter(|e| since.map(|s| e.updated_at >= s).unwrap_or(true))
            .collect();
        Ok(MemoryDelta {
            merkle_root,
            entries,
        })
    }

    /// Causal CRDT merge of remote shared memory entries (higher rev wins, tie-broken by timestamp).
    pub fn apply_memory_delta(&self, delta: &MemoryDelta) -> Result<usize, StateError> {
        let mut applied = 0usize;
        for entry in &delta.entries {
            if !SecretGuard::is_clean(&entry.value) {
                continue;
            }
            let existing = self.memory_get(&entry.namespace, &entry.key)?;
            let should_apply = match existing {
                None => true,
                Some(cur) => {
                    entry.rev > cur.rev
                        || (entry.rev == cur.rev && entry.updated_at > cur.updated_at)
                }
            };
            if should_apply {
                let conn = self.conn.lock().unwrap();
                conn.execute(
                    "INSERT INTO memory_kv (namespace, key, rev, value, updated_by, updated_at, signature_hex)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(namespace, key) DO UPDATE SET
                        rev = excluded.rev,
                        value = excluded.value,
                        updated_by = excluded.updated_by,
                        updated_at = excluded.updated_at,
                        signature_hex = excluded.signature_hex",
                    params![
                        entry.namespace,
                        entry.key,
                        entry.rev as i64,
                        entry.value,
                        entry.updated_by.to_hex(),
                        entry.updated_at.to_rfc3339(),
                        entry.signature_hex,
                    ],
                )?;
                applied += 1;
            }
        }
        Ok(applied)
    }

    pub fn record_audit(&self, event_type: &str, actor: &str, detail: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_log (event_type, actor, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![event_type, actor, detail, Utc::now().to_rfc3339()],
            );
        }
    }
}

fn parse_memory_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryEntry> {
    let namespace: String = row.get(0)?;
    let key: String = row.get(1)?;
    let rev = row.get::<_, i64>(2)? as u64;
    let value: String = row.get(3)?;
    let updated_by_hex: String = row.get(4)?;
    let updated_at_str: String = row.get(5)?;
    let signature_hex: String = row.get(6)?;

    let updated_by = updated_by_hex
        .parse::<NodeId>()
        .unwrap_or_else(|_| NodeId::from_bytes([0u8; 32]));
    let updated_at = DateTime::parse_from_rfc3339(&updated_at_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());

    Ok(MemoryEntry {
        namespace,
        key,
        rev,
        value,
        updated_by,
        updated_at,
        signature_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use braid_crypto::NodeIdentity;

    #[test]
    fn memory_cas_secret_guard_and_merkle_sync() {
        let store_a = StateStore::open_in_memory().unwrap();
        let store_b = StateStore::open_in_memory().unwrap();
        let id = NodeIdentity::generate();

        // Secret guard must reject API keys
        let err = store_a.memory_put(
            "global",
            "bad",
            Some(0),
            &format!("sk-proj-{}", "TEST".repeat(9)),
            id.node_id(),
            "sig",
        );
        assert!(matches!(err, Err(StateError::SecretBlocked(_))));

        // Normal CAS write succeeds
        let e1 = store_a
            .memory_put("global", "roster", Some(0), "2 Mac + 1 Win", id.node_id(), "sig")
            .unwrap();
        assert_eq!(e1.rev, 1);

        // Stale rev=0 fails CAS conflict
        assert!(matches!(
            store_a.memory_put("global", "roster", Some(0), "conflict", id.node_id(), "sig"),
            Err(StateError::MemoryConflict { actual: 1, .. })
        ));

        // Merkle sync to store_b converges identical root hash
        let delta = store_a.memory_delta_since(None).unwrap();
        let applied = store_b.apply_memory_delta(&delta).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(
            store_a.memory_merkle_root().unwrap(),
            store_b.memory_merkle_root().unwrap()
        );
    }
}
