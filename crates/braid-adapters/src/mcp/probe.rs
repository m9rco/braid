use anyhow::{Context, Result, bail};
use braid_proto::{DevicePlatform, NodeId, TaskSpec, WorkloadSpec};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Probe {
    Hostname,
    SystemInfo,
    RustVersion,
    Gpu,
}

fn valid_code(code: &str) -> bool {
    (1..=32).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Only the strict parser can construct a request. Both MCP transports use it.
#[derive(Debug, Serialize)]
pub struct ProbeRequest {
    target_node: String,
    probe: Probe,
    #[serde(skip_serializing_if = "Option::is_none")]
    check_code: Option<String>,
}

impl ProbeRequest {
    pub(super) fn parse(args: Value) -> Result<Self> {
        let args = args
            .as_object()
            .context("probe arguments must be an object")?;
        if args
            .keys()
            .any(|key| !matches!(key.as_str(), "target_node" | "probe" | "check_code"))
        {
            bail!("only target_node, probe and check_code are allowed")
        }
        let target_node = args
            .get("target_node")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .context("target_node must be a nonempty string")?;
        let probe = match args.get("probe").map(Value::as_str) {
            None | Some(Some("hostname")) => Probe::Hostname,
            Some(Some("system_info")) => Probe::SystemInfo,
            Some(Some("rust_version")) => Probe::RustVersion,
            Some(Some("gpu")) => Probe::Gpu,
            _ => bail!("probe must be hostname, system_info, rust_version or gpu"),
        };
        let check_code = match args.get("check_code") {
            None => None,
            Some(Value::String(code)) if valid_code(code) => Some(code.clone()),
            _ => bail!("check_code must match [A-Za-z0-9_-]{{1,32}}"),
        };
        Ok(Self {
            target_node: target_node.to_owned(),
            probe,
            check_code,
        })
    }

    pub fn target_node(&self) -> &str {
        &self.target_node
    }

    fn workload(self, platform: DevicePlatform) -> Result<WorkloadSpec> {
        let (command, args) = match platform {
            DevicePlatform::MacOS | DevicePlatform::Linux => {
                // The marker is a positional argument, never shell source.
                let mut script = String::from(
                    r#"if [ "$#" -gt 0 ]; then printf '%s\n' "$1"; fi; /bin/hostname"#,
                );
                script.push_str(match self.probe {
                    Probe::Hostname => "",
                    Probe::SystemInfo if platform == DevicePlatform::MacOS =>
                        " && /usr/bin/sw_vers -productVersion && /usr/bin/uname -m",
                    Probe::SystemInfo => " && /usr/bin/uname -srm",
                    Probe::RustVersion => " && rustc -vV",
                    Probe::Gpu if platform == DevicePlatform::MacOS =>
                        " && /usr/sbin/system_profiler SPDisplaysDataType -detailLevel mini | /usr/bin/awk '/Chipset Model:/ {print; found=1} END {exit !found}'",
                    Probe::Gpu => " && nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv",
                });
                let mut args = vec!["-c".into(), script, "braid-probe".into()];
                args.extend(self.check_code);
                ("/bin/sh", args)
            }
            DevicePlatform::Windows => {
                let mut script = String::from("$ErrorActionPreference = 'Stop'; ");
                // The private parser permits only ASCII letters, digits, '_' and '-'.
                if let Some(code) = self.check_code {
                    script.push_str(&format!("Write-Output '{code}'; "));
                }
                script.push_str("[Environment]::MachineName");
                script.push_str(match self.probe {
                    Probe::Hostname => "",
                    Probe::SystemInfo => "; [Environment]::OSVersion.VersionString; [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE')",
                    Probe::RustVersion => "; rustc.exe -vV; exit $LASTEXITCODE",
                    Probe::Gpu => "; Get-CimInstance -ClassName Win32_VideoController | Select-Object Name,DriverVersion,AdapterRAM",
                });
                (
                    "powershell.exe",
                    vec![
                        "-NoProfile".into(),
                        "-NonInteractive".into(),
                        "-Command".into(),
                        script,
                    ],
                )
            }
            _ => bail!("node probes support macOS, Linux and Windows only"),
        };
        Ok(WorkloadSpec::ComputeJob {
            command: command.into(),
            args,
            workdir: None,
            git_bundle: None,
            base_commit: None,
            env: Default::default(),
        })
    }

    pub fn into_task(self, node_id: NodeId, platform: DevicePlatform) -> Result<TaskSpec> {
        let mut spec = TaskSpec::new("Read-only node probe", self.workload(platform)?);
        spec.constraints.target_node = Some(node_id);
        spec.constraints.required_platform = Some(platform);
        spec.attach_memory_namespaces.clear();
        spec.max_retries = 0;
        spec.timeout_secs = 15;
        Ok(spec)
    }
}

/// A user-controlled title is not evidence that stdout is safe to expose.
/// Reconstruct and compare the entire allowlisted workload, including env and cwd.
pub(super) fn is_probe(spec: &Value) -> bool {
    let Ok(spec) = serde_json::from_value::<TaskSpec>(spec.clone()) else {
        return false;
    };
    let Some(platform) = spec.constraints.required_platform else {
        return false;
    };
    let WorkloadSpec::ComputeJob { args, .. } = &spec.workload else {
        return false;
    };
    if spec.constraints.target_node.is_none() || !spec.attach_memory_namespaces.is_empty() {
        return false;
    }
    let code = match platform {
        DevicePlatform::MacOS | DevicePlatform::Linux => args.get(3).map(String::as_str),
        DevicePlatform::Windows => args
            .get(3)
            .and_then(|script| script.split_once("Write-Output '"))
            .and_then(|(_, rest)| rest.split_once('\'').map(|(code, _)| code)),
        _ => return false,
    };
    if code.is_some_and(|s| !valid_code(s)) {
        return false;
    }
    let Ok(actual) = serde_json::to_value(&spec.workload) else {
        return false;
    };
    [
        Probe::Hostname,
        Probe::SystemInfo,
        Probe::RustVersion,
        Probe::Gpu,
    ]
    .into_iter()
    .any(|probe| {
        let request = ProbeRequest {
            target_node: String::new(),
            probe,
            check_code: code.map(String::from),
        };
        request
            .workload(platform)
            .ok()
            .and_then(|workload| serde_json::to_value(workload).ok())
            .is_some_and(|expected| expected == actual)
    })
}
