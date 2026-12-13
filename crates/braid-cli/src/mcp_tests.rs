use super::*;
use axum::{Json, Router, routing::post};
use braid_adapters::mcp::handle_mcp_jsonrpc;

#[test]
fn cli_accepts_pin_with_soft_zone_and_read_only_mode() {
    let run = Cli::try_parse_from([
        "braid",
        "run",
        "--zone",
        "home",
        "--target-node",
        "mac",
        "--",
        "hostname",
    ])
    .unwrap();
    assert!(
        matches!(run.cmd, Commands::Run { target_node:Some(ref target),zone:Some(ref zone), .. } if target=="mac" && zone=="home")
    );
    let agent =
        Cli::try_parse_from(["braid", "agent", "codex", "test", "--target-node", "pc"]).unwrap();
    assert!(
        matches!(agent.cmd, Commands::Agent { target_node:Some(ref target), .. } if target=="pc")
    );
    for read_only in [true, false] {
        let mut args = vec!["braid", "mcp"];
        if read_only {
            args.push("--read-only");
        }
        assert!(
            matches!(Cli::try_parse_from(args).unwrap().cmd, Commands::Mcp { read_only:flag } if flag==read_only)
        );
    }
}

#[tokio::test]
async fn stdio_refuses_legacy_unpinned_dispatch_and_unwraps_one_envelope() {
    let app = Router::new().route("/mcp", post(|Json(request): Json<Value>| async move {
        let result = match request["method"].as_str().unwrap() {
            "tools/list" => json!({"tools":[{"name":"braid_dispatch_task","inputSchema":{"properties":{}}}]}),
            "tools/call" => {
                let params = &request["params"];
                assert!(params["arguments"].get("target_node").is_none());
                match params["name"].as_str().unwrap() {
                    "braid_dispatch_task" => json!({"content":[{"type":"text","text":r#"{"task_id":"tsk_ok","task":{"status":"queued"}}"#}]}),
                    "braid_task_status" => json!({"isError":true,"content":[{"type":"text","text":"error: task not found"}]}),
                    _ => panic!(),
                }
            }
            _ => panic!(),
        };
        Json(json!({"jsonrpc":"2.0","id":1,"result":result}))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = HttpMcpBackend {
        api_base: format!("http://{}", listener.local_addr().unwrap()),
        http: reqwest::Client::new(),
    };
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let error = backend
        .dispatch_task(json!({"target_node":"node"}))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not support target_node"));
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braid_dispatch_task","arguments":{"title":"legacy","kind":"compute_job"}}});
    let line = handle_mcp_jsonrpc(&backend, &call.to_string())
        .await
        .unwrap();
    let response: Value = serde_json::from_str(&line).unwrap();
    let receipt: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["task_id"], "tsk_ok");
    assert_eq!(receipt["task"]["status"], "queued");
    assert_eq!(
        backend
            .task_status("missing")
            .await
            .unwrap_err()
            .to_string(),
        "task not found"
    );
    server.abort();
}
