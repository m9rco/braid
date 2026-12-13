use braid_proto::{
    HitlApprovalRecord, HitlDecision, NodeId, TaskRecord, TaskResult, TaskSpec, TaskStatus,
    WorkloadSpec,
};
use braid_state::StateStore;
use chrono::{Duration, Utc};
use rusqlite::{Connection, params};
use uuid::Uuid;

const WORKER: NodeId = NodeId::from_bytes([1; 32]);
const ISSUER: NodeId = NodeId::from_bytes([2; 32]);

fn spec() -> TaskSpec {
    let mut spec = TaskSpec::new(
        "probe",
        WorkloadSpec::ComputeJob {
            command: "hostname".into(),
            args: vec![],
            workdir: None,
            git_bundle: None,
            base_commit: None,
            env: Default::default(),
        },
    );
    spec.constraints.target_node = Some(WORKER);
    spec
}

fn dispatch(store: &StateStore, exit_code: i32) -> (TaskRecord, TaskResult) {
    let id = store.enqueue_task(spec()).unwrap().spec.task_id;
    let (task, _) = store.issue_fenced_lease(&id, WORKER, ISSUER, 60).unwrap();
    let result = TaskResult {
        task_id: id,
        executed_by: WORKER,
        exit_code,
        stdout: "worker\r\n".into(),
        stderr: String::new(),
        structured_output: None,
        artifacts: vec![],
        duration_ms: 0,
        finished_at: Utc::now(),
    };
    (task, result)
}

#[test]
fn fast_result_survives_late_ack_failure_and_stale_writes() {
    let store = StateStore::open_in_memory().unwrap();
    for (code, expected) in [(0, TaskStatus::Completed), (7, TaskStatus::Failed)] {
        let (stale, result) = dispatch(&store, code);
        let id = &result.task_id;
        let done = store.complete_task(result.clone()).unwrap();
        assert_eq!(done.status, expected);
        assert_eq!(store.mark_task_running(id).unwrap().status, expected);
        let _ = store.fail_task(id, "late nack", true);
        let _ = store.preempt_and_requeue(id, "late preemption");
        let _ = store.save_task(&stale);
        assert!(store.issue_fenced_lease(id, WORKER, ISSUER, 60).is_err());
        let _ = store.complete_task(TaskResult {
            exit_code: 12,
            stdout: "different".into(),
            ..result.clone()
        });
        let persisted = store.get_task(id).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(persisted).unwrap(),
            serde_json::to_value(done).unwrap()
        );
    }
}

#[test]
fn ack_and_exit_on_separate_connections_converge() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.db");
    let sender = StateStore::open(&db).unwrap();
    let receiver = StateStore::open(&db).unwrap();
    for _ in 0..16 {
        let (task, result) = dispatch(&sender, 0);
        let id = &task.spec.task_id;
        std::thread::scope(|scope| {
            scope.spawn(|| sender.mark_task_running(id).unwrap());
            receiver.complete_task(result).unwrap();
        });
        let persisted = sender.get_task(id).unwrap().unwrap();
        assert_eq!(persisted.status, TaskStatus::Completed);
        assert_eq!(persisted.result.unwrap().exit_code, 0);
    }
}

#[test]
fn stale_events_do_not_bypass_approval_cancellation_or_attention() {
    let store = StateStore::open_in_memory().unwrap();
    let mut gated = spec();
    gated.require_hitl = true;
    let id = store.enqueue_task(gated).unwrap().spec.task_id;
    assert!(store.issue_fenced_lease(&id, WORKER, ISSUER, 60).is_err());
    assert_eq!(
        store.mark_task_running(&id).unwrap().status,
        TaskStatus::WaitingApproval
    );

    let (_, result) = dispatch(&store, 0);
    let id = &result.task_id;
    store.mark_task_running(id).unwrap();
    let mut wrong = result.clone();
    wrong.executed_by = ISSUER;
    assert!(store.complete_task(wrong).is_err());
    store.fail_task(id, "disconnected", true).unwrap();
    assert!(store.complete_task(result.clone()).is_err());
    assert_eq!(
        store.mark_task_running(id).unwrap().status,
        TaskStatus::NeedsAttention
    );
    store
        .resolve_needs_attention(id, TaskStatus::Cancelled)
        .unwrap();
    assert!(store.complete_task(result.clone()).is_err());
    assert_eq!(
        store.mark_task_running(id).unwrap().status,
        TaskStatus::Cancelled
    );
}

#[test]
fn current_lease_is_required_after_retry_even_on_the_same_worker() {
    let store = StateStore::open_in_memory().unwrap();
    let (task, result) = dispatch(&store, 0);
    let id = &result.task_id;
    let old = task.lease.unwrap().lease_id;
    store.preempt_and_requeue(id, "retry").unwrap();
    let (_, lease) = store.issue_fenced_lease(id, WORKER, ISSUER, 60).unwrap();
    for stale in [None, Some(old.as_str())] {
        assert!(
            store
                .complete_task_for_lease(result.clone(), stale)
                .is_err()
        );
        assert!(
            store
                .fail_task_for_lease(id, "stale".into(), false, WORKER, stale)
                .is_err()
        );
    }
    assert!(store.mark_task_running_for_lease(id, &old).is_err());
    let current = lease.lease_id.as_str();
    assert!(
        store
            .fail_task_for_lease(id, "wrong sender".into(), false, ISSUER, Some(current))
            .is_err()
    );
    assert_eq!(
        store
            .mark_task_running_for_lease(id, current)
            .unwrap()
            .status,
        TaskStatus::Running
    );
    assert!(store.mark_task_running_for_lease(id, &old).is_err());
    let done = store
        .complete_task_for_lease(result, Some(current))
        .unwrap();
    assert_eq!(done.status, TaskStatus::Completed);
}

fn approval(task: &TaskRecord, requester: NodeId) -> HitlApprovalRecord {
    HitlApprovalRecord {
        approval_id: Uuid::new_v4().to_string(),
        task_id: Some(task.spec.task_id.clone()),
        requested_by: requester,
        title: "review".into(),
        summary: "review".into(),
        diff_preview: Some(serde_json::to_string_pretty(&task.spec.workload).unwrap()),
        risk_level: "high".into(),
        decision: HitlDecision::Pending,
        decided_by: None,
        comment: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

#[test]
fn only_the_originating_approval_can_release_a_matching_task() {
    let store = StateStore::open_in_memory().unwrap();
    let mut gated = spec();
    gated.require_hitl = true;
    let pending = store.enqueue_task(gated).unwrap();
    let id = &pending.spec.task_id;
    let local = approval(&pending, ISSUER);
    let remote = approval(&pending, WORKER);
    let mut bad = approval(&pending, ISSUER);
    bad.diff_preview = Some("{}".into());
    for a in [&local, &remote, &bad] {
        store.save_approval(a).unwrap();
    }
    let approve = |a: &HitlApprovalRecord| {
        store.decide_approval_on_node(&a.approval_id, HitlDecision::Approved, WORKER, None, ISSUER)
    };
    approve(&remote).unwrap();
    assert!(approve(&bad).is_err());
    assert_eq!(
        store
            .get_approval(&bad.approval_id)
            .unwrap()
            .unwrap()
            .decision,
        HitlDecision::Pending
    );
    assert_eq!(
        store.get_task(id).unwrap().unwrap().status,
        TaskStatus::WaitingApproval
    );
    let mut duplicate = remote.clone();
    duplicate.approval_id = local.approval_id.clone();
    store.save_approval(&duplicate).unwrap();
    approve(&local).unwrap();
    let released = store.get_task(id).unwrap().unwrap();
    assert!(!released.spec.require_hitl);
    assert_eq!(released.status, TaskStatus::Queued);
    store.save_approval(&local).unwrap();
    assert!(
        store
            .decide_approval(&local.approval_id, HitlDecision::Rejected, ISSUER, None)
            .is_err()
    );
    store.issue_fenced_lease(id, WORKER, ISSUER, 60).unwrap();
}

#[test]
fn denied_gate_cannot_be_reopened_by_an_approval_replay() {
    let store = StateStore::open_in_memory().unwrap();
    for decision in [HitlDecision::Rejected, HitlDecision::Expired] {
        let mut task = spec();
        task.require_hitl = true;
        let pending = store.enqueue_task(task).unwrap();
        let request = approval(&pending, ISSUER);
        store.save_approval(&request).unwrap();
        store
            .decide_approval(&request.approval_id, decision, ISSUER, None)
            .unwrap();
        store.save_approval(&request).unwrap();
        assert!(
            store
                .decide_approval(&request.approval_id, HitlDecision::Approved, ISSUER, None)
                .is_err()
        );
        let id = &pending.spec.task_id;
        let cancelled = store.mark_task_running(id).unwrap();
        assert_eq!(cancelled.status, TaskStatus::Cancelled);
        assert!(cancelled.spec.require_hitl);
        assert!(store.issue_fenced_lease(id, WORKER, ISSUER, 60).is_err());
    }
}

#[test]
fn startup_repairs_only_consistent_first_attempt_receipts_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.db");
    let store = StateStore::open(&db).unwrap();
    let mut expected = Vec::new();
    for case in [
        "ok",
        "failed",
        "missing",
        "worker",
        "task",
        "target",
        "lease",
        "epoch",
        "expired",
        "retried",
        "pending",
        "cancelled",
        "bad_exit",
        "column",
        "revoked",
    ] {
        let (mut task, mut result) = dispatch(&store, if case == "failed" { 23 } else { 0 });
        let id = task.spec.task_id.clone();
        task.status = TaskStatus::Running;
        // The worker clock may be slightly ahead of the coordinator's ACK.
        result.finished_at += Duration::milliseconds(400);
        task.result = Some(result);
        let revoked = NodeId::from_bytes([3; 32]);
        match case {
            "missing" => task.result = None,
            "worker" => task.result.as_mut().unwrap().executed_by = ISSUER,
            "task" => task.result.as_mut().unwrap().task_id = "other".into(),
            "target" => task.spec.constraints.target_node = Some(ISSUER),
            "lease" => task.lease.as_mut().unwrap().owner_node = ISSUER,
            "expired" => task.result.as_mut().unwrap().finished_at += Duration::seconds(90),
            "retried" => task.retries = 1,
            "pending" => store.save_approval(&approval(&task, ISSUER)).unwrap(),
            "cancelled" => task.status = TaskStatus::Cancelled,
            "revoked" => {
                task.spec.constraints.target_node = Some(revoked);
                task.assigned_node = Some(revoked);
                task.lease.as_mut().unwrap().owner_node = revoked;
                task.result.as_mut().unwrap().executed_by = revoked;
            }
            _ => {}
        }
        store.save_task(&task).unwrap();
        let conn = Connection::open(&db).unwrap();
        for (node, disabled) in [(WORKER, false), (revoked, true)] {
            conn.execute(
                "INSERT OR IGNORE INTO peers VALUES (?1, '{}', ?2, '')",
                params![node.to_hex(), disabled],
            )
            .unwrap();
        }
        match case {
            "epoch" => {
                conn.execute(
                    "UPDATE tasks SET lease_epoch = lease_epoch + 1 WHERE task_id = ?1",
                    [&id],
                )
                .unwrap();
            }
            "column" => {
                conn.execute(
                    "UPDATE tasks SET assigned_node = NULL WHERE task_id = ?1",
                    [&id],
                )
                .unwrap();
            }
            "bad_exit" => {
                conn.execute("UPDATE tasks SET json = json_remove(json, '$.result.exit_code') WHERE task_id = ?1", [&id]).unwrap();
            }
            "ok" => task.status = TaskStatus::Completed,
            "failed" => task.status = TaskStatus::Failed,
            _ => {}
        }
        let mut json = serde_json::to_value(&task).unwrap();
        if case == "bad_exit" {
            json["result"].as_object_mut().unwrap().remove("exit_code");
        }
        expected.push((id, json));
    }
    drop(store);
    for _ in 0..2 {
        StateStore::open(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        for (id, json) in &expected {
            let (status, raw): (String, String) = conn
                .query_row(
                    "SELECT status, json FROM tasks WHERE task_id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&raw).unwrap(),
                *json
            );
            assert_eq!(status, json["status"].to_string());
        }
    }
}
