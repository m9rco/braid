use std::path::Path;
use std::sync::{Arc, Mutex};

use braid_crypto::SecretGuard;
use braid_proto::{
    DagRunRecord, ExecutionLease, HitlApprovalRecord, HitlDecision, MemoryDelta, MemoryEntry,
    NodeId, PeerRecord, TaskRecord, TaskResult, TaskSpec, TaskStatus,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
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

    /// Idempotently queues a task. If `task_id` already exists, returns the existing record.
    pub fn enqueue_task(&self, spec: TaskSpec) -> Result<TaskRecord, StateError> {
        if let Some(existing) = self.get_task(&spec.task_id)? {
            return Ok(existing);
        }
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
        self.save_task(&record)?;
        Ok(record)
    }

    pub fn save_task(&self, record: &TaskRecord) -> Result<(), StateError> {
        let conn = self.conn.lock().unwrap();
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
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM tasks WHERE task_id = ?1",
                params![task_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn list_tasks(&self, limit: usize) -> Result<Vec<TaskRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT json FROM tasks ORDER BY created_at DESC LIMIT ?1")?;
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
        let epoch = {
            let conn = self.conn.lock().unwrap();
            conn.execute("UPDATE lease_epoch_seq SET epoch = epoch + 1 WHERE id = 1", [])?;
            let e: i64 =
                conn.query_row("SELECT epoch FROM lease_epoch_seq WHERE id = 1", [], |r| {
                    r.get(0)
                })?;
            e as u64
        };

        let mut rec = self
            .get_task(task_id)?
            .ok_or_else(|| StateError::NotFound(task_id.to_string()))?;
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
        self.save_task(&rec)?;
        Ok((rec, lease))
    }

    pub fn mark_task_running(&self, task_id: &str) -> Result<TaskRecord, StateError> {
        let mut rec = self
            .get_task(task_id)?
            .ok_or_else(|| StateError::NotFound(task_id.to_string()))?;
        rec.status = TaskStatus::Running;
        rec.updated_at = Utc::now();
        self.save_task(&rec)?;
        Ok(rec)
    }

    pub fn complete_task(&self, result: TaskResult) -> Result<TaskRecord, StateError> {
        let mut rec = self
            .get_task(&result.task_id)?
            .ok_or_else(|| StateError::NotFound(result.task_id.clone()))?;
        rec.status = if result.exit_code == 0 {
            TaskStatus::Completed
        } else {
            TaskStatus::Failed
        };
        rec.result = Some(result);
        rec.updated_at = Utc::now();
        self.save_task(&rec)?;
        Ok(rec)
    }

    pub fn fail_task(
        &self,
        task_id: &str,
        error: impl Into<String>,
        needs_attention: bool,
    ) -> Result<TaskRecord, StateError> {
        let mut rec = self
            .get_task(task_id)?
            .ok_or_else(|| StateError::NotFound(task_id.to_string()))?;
        rec.status = if needs_attention {
            TaskStatus::NeedsAttention
        } else {
            TaskStatus::Failed
        };
        rec.error = Some(error.into());
        rec.updated_at = Utc::now();
        self.save_task(&rec)?;
        Ok(rec)
    }

    pub fn preempt_and_requeue(&self, task_id: &str, reason: &str) -> Result<TaskRecord, StateError> {
        let mut rec = self
            .get_task(task_id)?
            .ok_or_else(|| StateError::NotFound(task_id.to_string()))?;
        rec.status = TaskStatus::Queued;
        rec.assigned_node = None;
        rec.lease = None;
        rec.retries += 1;
        rec.error = Some(format!("preempted: {reason}"));
        rec.updated_at = Utc::now();
        self.save_task(&rec)?;
        Ok(rec)
    }

    pub fn resolve_needs_attention(
        &self,
        task_id: &str,
        target_status: TaskStatus,
    ) -> Result<TaskRecord, StateError> {
        let mut rec = self
            .get_task(task_id)?
            .ok_or_else(|| StateError::NotFound(task_id.to_string()))?;
        if rec.status != TaskStatus::NeedsAttention {
            return Err(StateError::InvalidTransition(format!(
                "task {task_id} is {:?}, expected NeedsAttention",
                rec.status
            )));
        }
        rec.status = target_status;
        rec.updated_at = Utc::now();
        self.save_task(&rec)?;
        Ok(rec)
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
        let conn = self.conn.lock().unwrap();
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

    pub fn get_approval(&self, approval_id: &str) -> Result<Option<HitlApprovalRecord>, StateError> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM hitl_approvals WHERE approval_id = ?1",
                params![approval_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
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
        let mut rec = self
            .get_approval(approval_id)?
            .ok_or_else(|| StateError::NotFound(approval_id.to_string()))?;
        rec.decision = decision;
        rec.decided_by = Some(decided_by);
        rec.comment = comment;
        rec.updated_at = Utc::now();
        self.save_approval(&rec)?;

        // Unblock or cancel linked task automatically
        if let Some(tid) = &rec.task_id {
            if let Some(mut task) = self.get_task(tid)? {
                if task.status == TaskStatus::WaitingApproval {
                    task.status = match decision {
                        HitlDecision::Approved => TaskStatus::Queued,
                        HitlDecision::Rejected | HitlDecision::Expired => TaskStatus::Cancelled,
                        HitlDecision::Pending => TaskStatus::WaitingApproval,
                    };
                    task.updated_at = Utc::now();
                    self.save_task(&task)?;
                }
            }
        }
        Ok(rec)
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
