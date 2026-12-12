use std::sync::Arc;
use std::time::Duration;

use braid_daemon::{BraidDaemon, build_http_router};
use braid_proto::{
    BraidConfig, DagNodeSpec, DagSpec, HitlDecision, NodePolicy, PolitenessMode, TaskPriority,
    TaskSpec, TaskStatus, TrustTier, WorkloadSpec,
};
use braid_relay::{RelayState, build_relay_router};
use braid_transport::PeerNetInfo;
use serde_json::{Value, json};
use tempfile::tempdir;

fn make_test_config(name: &str, zone: &str, relay_url: Option<String>) -> BraidConfig {
    BraidConfig {
        display_name: name.to_string(),
        zone: zone.to_string(),
        politeness_mode: PolitenessMode::Harvest,
        quic_bind: "127.0.0.1:0".to_string(),
        http_bind: "127.0.0.1:0".to_string(),
        enable_mdns: false,
        stun_servers: vec![],
        relay_url,
        static_peers: vec![],
        local_llm_endpoints: vec![],
        ..BraidConfig::default()
    }
}

#[tokio::test]
async fn e2e_quic_pairing_remote_dispatch_dag_and_memory_sync() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let node_a = BraidDaemon::start(
        dir_a.path().to_path_buf(),
        make_test_config("work-mac", "office", None),
        NodePolicy::default(),
        true,
    )
    .await
    .unwrap();

    let node_b = BraidDaemon::start(
        dir_b.path().to_path_buf(),
        make_test_config("home-mac", "home", None),
        NodePolicy::default(),
        true,
    )
    .await
    .unwrap();

    // Exchange independently signed tickets, keeping both allowlists strict.
    let ticket_a = node_a.issue_pairing_ticket(300).await.unwrap().to_uri().unwrap();
    let ticket_b = node_b.issue_pairing_ticket(300).await.unwrap().to_uri().unwrap();
    let (a, b) = tokio::join!(node_a.join_with_uri(&ticket_b), node_b.join_with_uri(&ticket_a));
    assert_eq!(a.unwrap().node_id, node_b.node_id());
    assert_eq!(b.unwrap().node_id, node_a.node_id());

    // Wait briefly for telemetry exchange
    for _ in 0..20 {
        if node_a.telemetries.read().await.contains_key(&node_b.node_id()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        node_a.telemetries.read().await.contains_key(&node_b.node_id()),
        "node A must receive telemetry from node B over QUIC mTLS"
    );

    // 2. Dispatch a task explicitly targeting Node B (remote execution over QUIC mTLS)
    let mut remote_task = TaskSpec::new(
        "remote echo on home-mac",
        WorkloadSpec::ComputeJob {
            command: "echo".into(),
            args: vec!["hello-from-home-mac".into()],
            workdir: None,
            git_bundle: None,
            base_commit: None,
            env: Default::default(),
        },
    );
    remote_task.constraints.target_node = Some(node_b.node_id());
    remote_task.priority = TaskPriority::P0Interactive;
    let (queued, _) = node_a.submit_task(remote_task).await.unwrap();

    let mut completed = None;
    for _ in 0..40 {
        if let Some(t) = node_a.state.get_task(&queued.spec.task_id).unwrap() {
            if t.status == TaskStatus::Completed {
                completed = Some(t);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let done = completed.expect("remote QUIC task must complete");
    let res = done.result.expect("task result present");
    assert_eq!(res.executed_by, node_b.node_id());
    assert!(res.stdout.contains("hello-from-home-mac"));

    // 3. Shared Memory CAS + Merkle Sync across nodes
    node_a
        .memory_put_signed("global", "cluster.goal", Some(0), "Utilize all 5 devices")
        .unwrap();
    node_a.sync_memory_to_owner_peers().await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let synced = node_b.state.memory_get("global", "cluster.goal").unwrap();
    assert_eq!(
        synced.map(|e| e.value),
        Some("Utilize all 5 devices".to_string())
    );
    assert_eq!(
        node_a.state.memory_merkle_root().unwrap(),
        node_b.state.memory_merkle_root().unwrap()
    );

    // 4. Parallel Fan-Out / Fan-In DAG execution
    let dag = DagSpec {
        dag_id: "dag_test_01".into(),
        name: "parallel fanout".into(),
        fail_fast: true,
        nodes: vec![
            DagNodeSpec {
                id: "step_a".into(),
                depends_on: vec![],
                task: TaskSpec::new(
                    "step a",
                    WorkloadSpec::ComputeJob {
                        command: "echo".into(),
                        args: vec!["A".into()],
                        workdir: None,
                        git_bundle: None,
                        base_commit: None,
                        env: Default::default(),
                    },
                ),
            },
            DagNodeSpec {
                id: "step_b".into(),
                depends_on: vec![],
                task: TaskSpec::new(
                    "step b",
                    WorkloadSpec::ComputeJob {
                        command: "echo".into(),
                        args: vec!["B".into()],
                        workdir: None,
                        git_bundle: None,
                        base_commit: None,
                        env: Default::default(),
                    },
                ),
            },
            DagNodeSpec {
                id: "step_merge".into(),
                depends_on: vec!["step_a".into(), "step_b".into()],
                task: TaskSpec::new(
                    "merge",
                    WorkloadSpec::ComputeJob {
                        command: "echo".into(),
                        args: vec!["MERGED".into()],
                        workdir: None,
                        git_bundle: None,
                        base_commit: None,
                        env: Default::default(),
                    },
                ),
            },
        ],
    };
    node_a.submit_dag(dag).await.unwrap();

    let mut dag_done = false;
    for _ in 0..50 {
        if let Some(d) = node_a.state.get_dag_run("dag_test_01").unwrap() {
            if d.status == TaskStatus::Completed {
                dag_done = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(dag_done, "3-node fan-out/fan-in DAG must reach Completed");

    node_a.mesh.shutdown();
    node_b.mesh.shutdown();
}

#[tokio::test]
async fn e2e_zero_knowledge_wan_relay_task_execution() {
    // 1. Start in-process zero-knowledge braid-relay
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_state = Arc::new(RelayState::default());
    let relay_app = build_relay_router(relay_state);
    tokio::spawn(async move {
        let _ = axum::serve(relay_listener, relay_app).await;
    });
    let relay_url = format!("ws://{relay_addr}/ws");

    // 2. Start two nodes with NO direct addresses to each other — forced through E2EE relay!
    let dir_office = tempdir().unwrap();
    let dir_home = tempdir().unwrap();

    let office = BraidDaemon::start(
        dir_office.path().to_path_buf(),
        make_test_config("office-mac", "office", Some(relay_url.clone())),
        NodePolicy::default(),
        false,
    )
    .await
    .unwrap();

    let home = BraidDaemon::start(
        dir_home.path().to_path_buf(),
        make_test_config("home-win-sim", "home", Some(relay_url.clone())),
        NodePolicy::default(),
        false,
    )
    .await
    .unwrap();

    // Register peer cryptographic identities WITHOUT any direct IP/port (simulates double CGNAT!)
    let mut info_home = PeerNetInfo::new(home.node_id(), "home-win-sim", "home");
    info_home.x25519_public_hex = Some(home.identity.x25519_public_hex());
    info_home.relay_url = Some(relay_url.clone());
    office.mesh.register_peer(info_home);

    let mut info_office = PeerNetInfo::new(office.node_id(), "office-mac", "office");
    info_office.x25519_public_hex = Some(office.identity.x25519_public_hex());
    info_office.relay_url = Some(relay_url.clone());
    home.mesh.register_peer(info_office);

    // Wait for both relay clients to connect & exchange E2EE telemetry through the relay
    for _ in 0..40 {
        if office
            .telemetries
            .read()
            .await
            .contains_key(&home.node_id())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        office
            .telemetries
            .read()
            .await
            .contains_key(&home.node_id()),
        "office node must discover home node telemetry via E2EE zero-knowledge relay"
    );

    // Dispatch task purely over E2EE relay
    let mut spec = TaskSpec::new(
        "relayed wan compute",
        WorkloadSpec::ComputeJob {
            command: "echo".into(),
            args: vec!["encrypted-over-wan-relay".into()],
            workdir: None,
            git_bundle: None,
            base_commit: None,
            env: Default::default(),
        },
    );
    spec.constraints.target_node = Some(home.node_id());
    spec.constraints.required_trust_tier = TrustTier::Owner;
    let (queued, _) = office.submit_task(spec).await.unwrap();

    let mut finished = None;
    for _ in 0..40 {
        if let Some(t) = office.state.get_task(&queued.spec.task_id).unwrap() {
            if t.status == TaskStatus::Completed {
                finished = Some(t);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let done = finished.expect("task dispatched through zero-knowledge relay must complete");
    assert_eq!(done.result.as_ref().unwrap().executed_by, home.node_id());
    assert!(done
        .result
        .as_ref()
        .unwrap()
        .stdout
        .contains("encrypted-over-wan-relay"));

    office.mesh.shutdown();
    home.mesh.shutdown();
}

#[tokio::test]
async fn e2e_http_pwa_hitl_gate_shortcuts_and_mcp() {
    let dir = tempdir().unwrap();
    let daemon = BraidDaemon::start(
        dir.path().to_path_buf(),
        make_test_config("mac-main", "home", None),
        NodePolicy::default(),
        false,
    )
    .await
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_http_router(daemon.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. PWA HTML & Manifest
    let html = http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("Braid Mesh"));
    let manifest: Value = http
        .get(format!("{base}/manifest.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["short_name"], "Braid");
    assert_eq!(manifest["start_url"], "./");
    assert!(html.contains("fetch('./api/v1/status')"));

    // 2. MCP JSON-RPC initialize & tools/list
    let mcp_init: Value = http
        .post(format!("{base}/mcp"))
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_init["result"]["serverInfo"]["name"], "braid-mcp");

    let mcp_tools: Value = http
        .post(format!("{base}/mcp"))
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(mcp_tools["result"]["tools"].as_array().unwrap().len() >= 8);

    // 3. HITL Gate intercepts `git push --force`, then rejection cancels task safely
    let risky_spec = TaskSpec::new(
        "force push main",
        WorkloadSpec::ComputeJob {
            command: "git".into(),
            args: vec!["push".into(), "--force".into(), "origin".into(), "main".into()],
            workdir: None,
            git_bundle: None,
            base_commit: None,
            env: Default::default(),
        },
    );
    let submit_res: Value = http
        .post(format!("{base}/api/v1/tasks"))
        .json(&risky_spec)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(submit_res["task"]["status"], "waiting_approval");
    let task_id = submit_res["task"]["spec"]["task_id"].as_str().unwrap();

    let approvals: Value = http
        .get(format!("{base}/api/v1/approvals"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let apr_id = approvals["approvals"][0]["approval_id"].as_str().unwrap();

    let _ = http
        .post(format!("{base}/api/v1/approvals/{apr_id}/decide"))
        .json(&json!({ "decision": HitlDecision::Rejected, "comment": "no force push" }))
        .send()
        .await
        .unwrap();

    let task_after: Value = http
        .get(format!("{base}/api/v1/tasks/{task_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(task_after["status"], "cancelled");

    // 4. iOS Shortcuts webhook dispatches & completes cleanly
    let sc_res: Value = http
        .post(format!("{base}/api/v1/shortcuts/run"))
        .json(&json!({ "command": "echo", "args": ["from-iphone-siri"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sc_res["ok"], true);
    let sc_tid = sc_res["task_id"].as_str().unwrap();

    let mut sc_ok = false;
    for _ in 0..30 {
        let st: Value = http
            .get(format!("{base}/api/v1/tasks/{sc_tid}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if st["status"] == "completed" {
            assert!(st["result"]["stdout"]
                .as_str()
                .unwrap_or("")
                .contains("from-iphone-siri"));
            sc_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(sc_ok, "iOS Shortcuts task must execute and complete");

    daemon.mesh.shutdown();
}
