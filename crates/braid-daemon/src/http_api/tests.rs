use super::*;
use braid_proto::NodeTelemetry;
use chrono::Utc;

fn node(n: u8, name: &str, online: bool) -> NodeStatusEntry {
    NodeStatusEntry {
        telemetry: NodeTelemetry {
            node_id: NodeId::from_bytes([n; 32]),
            display_name: name.into(),
            platform: DevicePlatform::Linux,
            arch: "test".into(),
            role: Default::default(),
            trust_tier: Default::default(),
            zone: "home".into(),
            politeness_mode: Default::default(),
            cpu_cores: 4,
            cpu_usage_pct: 0.0,
            total_ram_mb: 8192,
            available_ram_mb: 4096,
            gpus: vec![],
            power: Default::default(),
            thermal: Default::default(),
            user_idle_secs: 0,
            active_tasks: 0,
            max_slots: 2,
            capabilities: vec![],
            agents: vec![],
            warm_models: vec![],
            mac_address: None,
            http_port: 0,
            quic_port: 0,
            timestamp: Utc::now(),
        },
        link: Default::default(),
        is_local: false,
        online,
    }
}

#[test]
fn target_resolution_rejects_prefix_ambiguity_offline_and_id_spoofing() {
    let mut nodes = vec![node(1, "desk", true), node(2, "remote", false)];
    let id = nodes[0].telemetry.node_id;
    assert_eq!(
        resolve_target_node(&nodes, "desk")
            .unwrap()
            .telemetry
            .node_id,
        id
    );
    for target in [
        "",
        " ",
        "Desk",
        "des",
        "unknown",
        &id.short(),
        "remote",
        &nodes[1].telemetry.node_id.to_hex(),
    ] {
        assert!(resolve_target_node(&nodes, target).is_err());
    }
    nodes.push(node(3, "desk", false));
    assert!(
        resolve_target_node(&nodes, "desk")
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
    nodes[2].online = true;
    assert!(resolve_target_node(&nodes, "desk").is_err());
    assert_eq!(
        resolve_target_node(&nodes, &id.to_hex())
            .unwrap()
            .telemetry
            .node_id,
        id
    );
    let unknown = NodeId::from_bytes([9; 32]).to_hex();
    nodes.push(node(4, &unknown, true));
    assert!(resolve_target_node(&nodes, &unknown).is_err());
}
