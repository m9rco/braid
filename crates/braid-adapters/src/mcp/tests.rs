use super::*;
use crate::{PolicyVerdict, evaluate_policy};
use braid_proto::{DevicePlatform, NodeId, NodePolicy, WorkloadSpec};

struct Stub;

#[async_trait]
impl McpBackend for Stub {
    async fn cluster_status(&self) -> Result<Value> {
        Ok(json!({"nodes": []}))
    }
    async fn probe_node(&self, request: ProbeRequest) -> Result<Value> {
        Ok(serde_json::to_value(request)?)
    }
    async fn task_status(&self, id: &str) -> Result<Value> {
        assert_eq!(id, "tsk_ok");
        Ok(json!({
            "spec": {"task_id": id, "workload": {"env": {"key":"private"}}},
            "result": {"executed_by":"worker", "exit_code": 0, "stdout": "private"},
            "status":"completed", "error":"private"
        }))
    }
    async fn dispatch_task(&self, _: Value) -> Result<Value> {
        panic!("unexpected dispatch")
    }
    async fn submit_dag(&self, _: Value) -> Result<Value> {
        panic!("unexpected DAG")
    }
    async fn memory_get(&self, _: &str, _: &str) -> Result<Value> {
        panic!("unexpected memory read")
    }
    async fn memory_put(&self, _: &str, _: &str, _: Option<u64>, _: &str) -> Result<Value> {
        panic!("unexpected memory write")
    }
    async fn wake_node(&self, _: &str) -> Result<Value> {
        panic!("unexpected wake")
    }
    async fn request_approval(&self, _: Value) -> Result<Value> {
        panic!("unexpected approval")
    }
}

async fn rpc(method: &str, params: Value) -> Value {
    let line = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}).to_string();
    let reply = handle_with_access(&Stub, &line, McpAccess::ReadOnly)
        .await
        .unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test]
async fn read_only_filters_list_and_denies_direct_calls() {
    let reply = rpc("tools/list", json!({})).await;
    let tools = reply["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3);
    for tool in mcp_tool_definitions()["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        let allowed = matches!(
            name,
            "braid_cluster_status" | "braid_task_status" | "braid_probe_node"
        );
        assert_eq!(tools.contains(tool), allowed);
        assert_eq!(tool["annotations"]["readOnlyHint"] == true, allowed);
        if !allowed {
            assert_eq!(
                rpc("tools/call", json!({"name":name})).await["result"]["isError"],
                true
            );
        }
    }
    for method in ["resources/read", "resources/list", "braid_dispatch_task"] {
        assert_eq!(rpc(method, json!({})).await["error"]["code"], -32601);
    }
    let name = "braid_task_status";
    for args in [
        json!({"task_id":"../pair"}),
        json!({"task_id":"%2f"}),
        json!({"task_id":"ok","args":[]}),
    ] {
        assert_eq!(
            rpc("tools/call", json!({"name":name,"arguments":args})).await["result"]["isError"],
            true
        );
    }
    let reply = rpc(
        "tools/call",
        json!({"name":name,"arguments":{"task_id":"tsk_ok"}}),
    )
    .await;
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains("private"));
    let receipt: Value = serde_json::from_str(text).unwrap();
    assert_eq!(receipt["result"]["exit_code"], 0);
    assert!(receipt.get("spec").is_none());
}

#[tokio::test]
async fn probe_rejects_unknown_fields_and_unsafe_markers() {
    let name = "braid_probe_node";
    let reply = rpc(
        "tools/call",
        json!({"name":name, "arguments":{"target_node":"node"}}),
    )
    .await;
    let reply: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply, json!({"target_node":"node", "probe":"hostname"}));
    for field in [
        "command",
        "args",
        "env",
        "cwd",
        "workdir",
        "attach_memory_namespaces",
        "require_hitl",
        "shell",
        "script",
        "payload",
    ] {
        let mut args = json!({"target_node":"node"});
        args[field] = Value::Null;
        assert!(ProbeRequest::parse(args).is_err());
    }
    for args in [
        json!({}),
        json!(["node"]),
        json!({"target_node":1}),
        json!({"target_node":" "}),
        json!({"target_node":"node","probe":"arbitrary"}),
        json!({"target_node":"node","probe":null}),
        json!({"target_node":"node","check_code":null}),
        json!({"target_node":"node","check_code":7}),
    ] {
        assert!(ProbeRequest::parse(args).is_err());
    }
    for code in [
        "",
        "含",
        "a.b",
        "a b",
        "$()",
        "';",
        "\n",
        "x\n",
        &"a".repeat(33),
    ] {
        let args = json!({"target_node":"node","check_code":code});
        assert!(ProbeRequest::parse(args).is_err());
    }
    assert!(ProbeRequest::parse(json!({"target_node":"node","check_code":"a".repeat(32)})).is_ok());
}

#[test]
fn probe_receipts_require_a_fixed_workload_and_matching_executor() {
    let id = NodeId::from_bytes([7; 32]);
    for platform in [
        DevicePlatform::Windows,
        DevicePlatform::MacOS,
        DevicePlatform::Linux,
    ] {
        for probe in ["hostname", "system_info", "rust_version", "gpu"] {
            for code in [None, Some("_Code-7")] {
                let mut args = json!({"target_node":"name-never-in-script", "probe":probe});
                if let Some(code) = code {
                    args["check_code"] = json!(code);
                }
                let spec = ProbeRequest::parse(args)
                    .unwrap()
                    .into_task(id, platform)
                    .unwrap();
                assert_eq!(spec.constraints.target_node, Some(id));
                assert_eq!(spec.constraints.required_platform, Some(platform));
                assert!(spec.attach_memory_namespaces.is_empty());
                assert_eq!(spec.max_retries, 0);
                let WorkloadSpec::ComputeJob {
                    command,
                    args,
                    workdir,
                    env,
                    git_bundle,
                    base_commit,
                } = &spec.workload
                else {
                    panic!()
                };
                assert!(
                    env.is_empty()
                        && workdir.is_none()
                        && git_bundle.is_none()
                        && base_commit.is_none()
                );
                assert!(!args.join(" ").contains("name-never-in-script"));
                if platform == DevicePlatform::Windows {
                    assert_eq!(command, "powershell.exe");
                    assert_eq!(&args[..3], ["-NoProfile", "-NonInteractive", "-Command"]);
                } else {
                    assert_eq!(command, "/bin/sh");
                    assert_eq!(args[0], "-c");
                }
                let mut policy = NodePolicy {
                    allow_shell: false,
                    ..Default::default()
                };
                assert!(matches!(
                    evaluate_policy(&policy, &spec),
                    PolicyVerdict::Deny(_)
                ));
                policy.allow_shell = true;
                policy.hitl_required_patterns = vec![command.clone()];
                assert!(matches!(
                    evaluate_policy(&policy, &spec),
                    PolicyVerdict::RequireHitl(_)
                ));
                let mut task = json!({"spec":spec,"assigned_node":id,"result":{"executed_by":id,"stdout":"ok"}});
                assert_eq!(read_only_receipt(task.clone())["result"]["stdout"], "ok");
                task["result"]["executed_by"] = json!(NodeId::from_bytes([8; 32]));
                assert!(
                    read_only_receipt(task.clone())["result"]
                        .get("stdout")
                        .is_none()
                );
                task["result"]["executed_by"] = json!(id);
                task["spec"]["workload"]["env"] = json!({"test":"forged"});
                assert!(
                    read_only_receipt(task.clone())["result"]
                        .get("stdout")
                        .is_none()
                );
                task["spec"]["workload"]["env"] = json!({});
                task["spec"]["workload"]["args"][1] = json!("forged");
                assert!(read_only_receipt(task)["result"].get("stdout").is_none());
            }
        }
    }
}

#[test]
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn hostname_probe_prints_marker_and_real_hostname_in_one_process() {
    let args = json!({"target_node":"node","check_code":"-Verify_42"});
    let spec = ProbeRequest::parse(args)
        .unwrap()
        .into_task(NodeId::from_bytes([3; 32]), DevicePlatform::current())
        .unwrap();
    let WorkloadSpec::ComputeJob { command, args, .. } = spec.workload else {
        panic!()
    };
    let output = std::process::Command::new(command)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("-Verify_42"));
    assert!(lines.next().is_some_and(|line| !line.is_empty()));
    assert_eq!(lines.next(), None);
}
