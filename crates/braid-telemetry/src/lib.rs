use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use braid_proto::{
    AgentCapability, DevicePlatform, GpuInfo, NodeId, NodeRole, NodeTelemetry, PolitenessMode,
    PowerState, ThermalState, TrustTier, WarmModelInfo,
};
use chrono::Utc;
use sysinfo::System;
use tracing::debug;

pub struct TelemetryCollector {
    sys: System,
    http: reqwest::Client,
    llm_endpoints: Vec<String>,
    cached_agents: Vec<AgentCapability>,
    cached_caps: Vec<String>,
    cached_gpus: Vec<GpuInfo>,
    cached_models: Vec<WarmModelInfo>,
    cached_power: PowerState,
    last_slow_probe: Option<Instant>,
}

impl TelemetryCollector {
    pub fn new(llm_endpoints: Vec<String>) -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(800))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let (cached_agents, cached_caps) = discover_cli_agents_and_caps();

        Self {
            sys,
            http,
            llm_endpoints,
            cached_agents,
            cached_caps,
            cached_gpus: Vec::new(),
            cached_models: Vec::new(),
            cached_power: PowerState::Unknown,
            last_slow_probe: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn sample(
        &mut self,
        node_id: NodeId,
        display_name: &str,
        role: NodeRole,
        trust_tier: TrustTier,
        zone: &str,
        politeness_mode: PolitenessMode,
        active_tasks: u32,
        max_slots: u32,
        mac_address: Option<String>,
        http_port: u16,
        quic_port: u16,
    ) -> NodeTelemetry {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();

        let total_ram_mb = self.sys.total_memory() / (1024 * 1024);
        let available_ram_mb = self.sys.available_memory() / (1024 * 1024);
        // Some macOS versions report zero through sysinfo even with free VM pages.
        #[cfg(target_os = "macos")]
        let available_ram_mb = if available_ram_mb == 0 {
            macos_free_pages_mb().unwrap_or(0).min(total_ram_mb)
        } else {
            available_ram_mb
        };
        let cpu_cores = self.sys.cpus().len().max(1) as u32;
        let cpu_usage_pct = self.sys.global_cpu_usage();

        // Refresh slower probes (GPUs, warm LLMs, battery) every 20s to keep overhead near zero
        let should_slow_probe = self
            .last_slow_probe
            .map(|t| t.elapsed() >= Duration::from_secs(20))
            .unwrap_or(true);
        if should_slow_probe {
            self.cached_gpus = detect_gpus(total_ram_mb, available_ram_mb);
            self.cached_power = detect_power_state();
            self.cached_models = probe_warm_models(&self.http, &self.llm_endpoints).await;
            self.last_slow_probe = Some(Instant::now());
        }

        let user_idle_secs = detect_hid_idle_secs();
        let thermal = detect_thermal_state(&self.cached_gpus);

        NodeTelemetry {
            node_id,
            display_name: display_name.to_string(),
            platform: DevicePlatform::current(),
            arch: std::env::consts::ARCH.to_string(),
            role,
            trust_tier,
            zone: zone.to_string(),
            politeness_mode,
            cpu_cores,
            cpu_usage_pct,
            total_ram_mb,
            available_ram_mb,
            gpus: self.cached_gpus.clone(),
            power: self.cached_power,
            thermal,
            user_idle_secs,
            active_tasks,
            max_slots,
            capabilities: self.cached_caps.clone(),
            agents: self.cached_agents.clone(),
            warm_models: self.cached_models.clone(),
            mac_address,
            http_port,
            quic_port,
            timestamp: Utc::now(),
        }
    }
}

/// Native OS HID user idle time detection (seconds since last keyboard/mouse event).
/// Zero subprocess overhead on macOS and Windows.
pub fn detect_hid_idle_secs() -> u64 {
    #[cfg(target_os = "macos")]
    {
        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            fn CGEventSourceSecondsSinceLastEventType(
                source_state_id: i32,
                event_type: u32,
            ) -> f64;
        }
        // kCGEventSourceStateHIDSystemState = 1, kCGAnyInputEventType = u32::MAX
        let secs = unsafe { CGEventSourceSecondsSinceLastEventType(1, u32::MAX) };
        if secs.is_finite() && secs >= 0.0 {
            return secs as u64;
        }
        0
    }

    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct LastInputInfo {
            cb_size: u32,
            dw_time: u32,
        }
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetTickCount() -> u32;
        }
        let mut info = LastInputInfo {
            cb_size: std::mem::size_of::<LastInputInfo>() as u32,
            dw_time: 0,
        };
        unsafe {
            if GetLastInputInfo(&mut info) != 0 {
                let now = GetTickCount();
                return (now.wrapping_sub(info.dw_time) / 1000) as u64;
            }
        }
        0
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        // Headless Linux servers / Android background sentinels have no desktop HID input
        3600
    }
}

fn detect_power_state() -> PowerState {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("pmset").args(["-g", "batt"]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            let on_ac = txt.contains("AC Power");
            let pct = txt.split('%').next().and_then(|prefix| {
                prefix
                    .split(|c: char| !c.is_ascii_digit())
                    .filter(|s| !s.is_empty())
                    .last()
                    .and_then(|d| d.parse::<u8>().ok())
            });
            if let Some(battery_pct) = pct {
                return if on_ac || txt.contains("charging;") || txt.contains("charged;") {
                    PowerState::Charging { battery_pct }
                } else {
                    PowerState::Battery { battery_pct }
                };
            }
            if on_ac {
                return PowerState::Ac;
            }
        }
        PowerState::Ac
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") {
            for entry in entries.flatten() {
                let p = entry.path();
                let cap_path = p.join("capacity");
                if let Ok(cap_str) = std::fs::read_to_string(&cap_path) {
                    if let Ok(battery_pct) = cap_str.trim().parse::<u8>() {
                        let status = std::fs::read_to_string(p.join("status"))
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        return if status.contains("charging") || status.contains("full") {
                            PowerState::Charging { battery_pct }
                        } else {
                            PowerState::Battery { battery_pct }
                        };
                    }
                }
            }
        }
        PowerState::Ac
    }

    #[cfg(target_os = "windows")]
    {
        PowerState::Ac
    }
}

fn detect_gpus(total_ram_mb: u64, available_ram_mb: u64) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();

    // Probe NVIDIA GPUs via nvidia-smi (works on Windows & Linux with zero compile-time CUDA dep)
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,memory.free,utilization.gpu,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                if cols.len() >= 5 {
                    let total_vram_mb = cols[1].parse::<u64>().unwrap_or(0);
                    let free_vram_mb = cols[2].parse::<u64>().unwrap_or(0);
                    let utilization_pct = cols[3].parse::<f32>().unwrap_or(0.0);
                    let temp_celsius = cols[4].parse::<u32>().ok();
                    gpus.push(GpuInfo {
                        name: cols[0].to_string(),
                        backend: "cuda".to_string(),
                        total_vram_mb,
                        free_vram_mb,
                        utilization_pct,
                        temp_celsius,
                        unified_memory: false,
                    });
                }
            }
        }
    }

    // Apple Silicon unified memory GPU detection
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        if gpus.is_empty() {
            let chip_name = Command::new("sysctl")
                .args(["-n", "machdep.cpu.brand_string"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Apple Silicon GPU".to_string());
            // macOS allows Metal / MLX to wire ~75% of unified memory by default
            let max_metal_mb = (total_ram_mb * 3) / 4;
            let free_metal_mb = (available_ram_mb * 3) / 4;
            gpus.push(GpuInfo {
                name: chip_name,
                backend: "metal".to_string(),
                total_vram_mb: max_metal_mb,
                free_vram_mb: free_metal_mb,
                utilization_pct: 0.0,
                temp_celsius: None,
                unified_memory: true,
            });
        }
    }

    let _ = (total_ram_mb, available_ram_mb);
    gpus
}

fn detect_thermal_state(gpus: &[GpuInfo]) -> ThermalState {
    if let Some(max_temp) = gpus.iter().filter_map(|g| g.temp_celsius).max() {
        return match max_temp {
            0..=69 => ThermalState::Nominal,
            70..=79 => ThermalState::Fair,
            80..=87 => ThermalState::Serious,
            _ => ThermalState::Critical,
        };
    }
    ThermalState::Nominal
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(target_os = "windows")]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
            let cmd = dir.join(format!("{bin}.cmd"));
            if cmd.is_file() {
                return Some(cmd);
            }
        }
    }
    None
}

fn discover_cli_agents_and_caps() -> (Vec<AgentCapability>, Vec<String>) {
    let known_agents: &[(&str, u8)] = &[
        ("claude", 3),
        ("codex", 3),
        ("gemini", 3),
        ("hermes", 2),
        ("opencode", 2),
        ("aider", 2),
    ];

    let mut agents = Vec::new();
    for (name, cost_tier) in known_agents {
        if let Some(p) = find_in_path(name) {
            agents.push(AgentCapability {
                name: (*name).to_string(),
                binary_path: p.to_string_lossy().to_string(),
                cost_tier: *cost_tier,
                available: true,
            });
        }
    }

    let known_tools = [
        "git",
        "cargo",
        "rustc",
        "uname",
        "python3",
        "node",
        "docker",
        "playwright",
        "xcodebuild",
        "adb",
        "ffmpeg",
        "whisper",
        "ollama",
        "mlx_lm.server",
    ];
    let mut caps = vec!["shell".to_string()];
    for tool in known_tools {
        if find_in_path(tool).is_some() {
            caps.push(tool.to_string());
        }
    }

    (agents, caps)
}

async fn probe_warm_models(http: &reqwest::Client, endpoints: &[String]) -> Vec<WarmModelInfo> {
    let mut models = Vec::new();

    for base in endpoints {
        let base_trimmed = base.trim_end_matches('/');

        // 1. Check Ollama running models (`/api/ps`) -> truly warm in RAM/VRAM
        if let Ok(resp) = http.get(format!("{base_trimmed}/api/ps")).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    if let Some(arr) = val.get("models").and_then(|v| v.as_array()) {
                        for m in arr {
                            if let Some(name) = m.get("name").and_then(|v| v.as_str()) {
                                let size_mb = m
                                    .get("size")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0)
                                    / (1024 * 1024);
                                models.push(WarmModelInfo {
                                    name: name.to_string(),
                                    backend: "ollama".to_string(),
                                    endpoint: base_trimmed.to_string(),
                                    loaded_in_memory: true,
                                    size_mb,
                                });
                            }
                        }
                    }
                }
            }
        }

        // 2. Check Ollama installed models (`/api/tags`)
        if let Ok(resp) = http.get(format!("{base_trimmed}/api/tags")).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    if let Some(arr) = val.get("models").and_then(|v| v.as_array()) {
                        for m in arr {
                            if let Some(name) = m.get("name").and_then(|v| v.as_str()) {
                                if models.iter().any(|x| x.name == name && x.endpoint == base_trimmed) {
                                    continue;
                                }
                                let size_mb = m
                                    .get("size")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0)
                                    / (1024 * 1024);
                                models.push(WarmModelInfo {
                                    name: name.to_string(),
                                    backend: "ollama".to_string(),
                                    endpoint: base_trimmed.to_string(),
                                    loaded_in_memory: false,
                                    size_mb,
                                });
                            }
                        }
                    }
                }
                continue;
            }
        }

        // 3. Check generic OpenAI-compatible servers (MLX server, llama.cpp, vLLM, LM Studio)
        if let Ok(resp) = http.get(format!("{base_trimmed}/v1/models")).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
                        for m in arr {
                            if let Some(name) = m.get("id").and_then(|v| v.as_str()) {
                                debug!(endpoint = %base_trimmed, model = %name, "discovered local OpenAI-compatible model");
                                models.push(WarmModelInfo {
                                    name: name.to_string(),
                                    backend: "openai_compat".to_string(),
                                    endpoint: base_trimmed.to_string(),
                                    loaded_in_memory: true,
                                    size_mb: 0,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    models
}

#[cfg(target_os = "macos")]
fn macos_free_pages_mb() -> Option<u64> {
    let output = Command::new("/usr/bin/vm_stat").output().ok()?;
    let stats = std::str::from_utf8(&output.stdout).ok()?;
    let page_bytes = stats.lines().next()?.split("page size of ").nth(1)?
        .split_whitespace().next()?.parse::<u64>().ok()?;
    let free = stats.lines().find_map(|s| s.strip_prefix("Pages free:"))?
        .trim().trim_end_matches('.').parse::<u64>().ok()?;
    Some(free.checked_mul(page_bytes)? / (1024 * 1024))
}
