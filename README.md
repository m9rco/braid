<h1 align="center">Braid</h1>

<p align="center">
  <strong>LAN-Fast, WAN-Native Zero-Trust Heterogeneous Multi-Agent &amp; Personal Compute Mesh in Pure Rust</strong><br />
  局域网极速、广域网原生的零信任异构多 Agent 与个人算力编排网格
</p>

<p align="center">
  <strong>简体中文</strong> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-Rust%202024-orange" alt="Rust" />
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Android%20%7C%20iOS%20PWA-333333" alt="Platform" />
  <img src="https://img.shields.io/badge/Protocol-QUIC%20mTLS%20%2B%20E2EE%20Relay%20%2B%20MCP-06b6d4" alt="Protocol" />
  <img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue" alt="License" />
</p>

---

**Braid** 将你分散在家里、办公室、云端和口袋里的异构设备（例如 **1 Windows 独显 + 2 macOS + 1 iOS + 1 Android + 可选云 VPS/GPU**）编织成一个统一调度、用户无打扰（User-Polite）、零信任加密的算力与多 Agent 协作网格。

告别「主力机风扇狂转、其他四台设备长期吃灰」和脆弱的 SSH/聊天群脚本——**同局域网自动走千兆 QUIC 直连，外出跨公网自动切换 P2P / 零知识 E2EE 中继**。

## 核心亮点

- **身份寻址与三档自适应多路径传输（LAN-Fast, WAN-Native）**：
  - 每台节点以永久密码学 `NodeId = BLAKE3(Ed25519PubKey)` 寻址，完全解耦动态 IP；
  - **Tier 0 (`LanDirect`)**：`mdns-sd` 局域网零配置自动发现 + 千兆 QUIC 双向 mTLS；
  - **Tier 1 (`WanDirect`)**：内置 RFC 5389 STUN 地址探测 + 跨网 QUIC 直连（天然兼容 Tailscale/WireGuard）；
  - **Tier 2 (`Relayed`)**：附带独立超轻量零知识中继 **`braid-relay`**（X25519 + ChaCha20-Poly1305 端到端加密，中继无法解密任何 Prompt、代码或日志，并内置离线密文信箱）。
- **六维「礼貌榨干」调度引擎**：
  - 原生采集 CPU / RAM / NVIDIA CUDA (`nvidia-smi`) / Apple Silicon Metal 统一内存 / 温控 / 电源状态；
  - **原生人机空闲检测（HID Idle）**：macOS CoreGraphics 与 Windows `GetLastInputInfo` 零子进程开销实时感知你是否在敲键盘；
  - **三级优先级与自动抢占（Work-Stealing）**：`P0` 交互优先、`P1` 异步并行扇出、`P2` 闲置算力收割（一旦你坐回电脑敲键盘，后台 `P2` 任务自动礼让并迁移至其他空闲设备）；
  - **数据重力、5G 计费保护与三层信任域**：支持 `Owner` / `ComputeOnly`（租用云 GPU 不接触隐私记忆）/ `Federated`（UCAN 离线能力令牌）。
- **通用 Agent 编排 + 统一本地模型池 + MCP 超级总线**：
  - 统一调度 `claude` / `codex` / `hermes` / `opencode` / `aider` / `gemini` CLI Agent、Shell/Git Worktree 任务、跨区 **Wake-on-LAN**、Android ADB 与 iOS Shortcuts；
  - **Drop-in OpenAI 兼容网关（`http://127.0.0.1:7420/v1`）**：自动聚合全网所有机器的 Ollama / MLX / llama.cpp / vLLM，优先路由至模型已热驻留内存的节点；
  - **原生 MCP Server（`braid mcp` & `POST /mcp`）**：直接接入 Antigravity / Claude Code / Cursor / Codex，让主力机主 Agent 一键调动家中其余所有设备并行干活。
- **内置 Mobile-First PWA 与终端实时监控（`braid top`）**：
  - `braidd` 开箱内置响应式暗黑 PWA 控制面板（iPhone/Android 浏览器「添加到主屏幕」即成随身控制台），支持查看全域节点、一键切换 `Auto/Harvest/DND`、语音/Shortcuts 派单、一键滑动处理 **HITL 高危操作审批**；
  - 内置 `braid top`（`ratatui` 交互式多机算力总览）与终端扫码配对 `braid pair`。
- **共享记忆与防泄露护栏**：
  - CAS 乐观并发版本化 + BLAKE3 Merkle CRDT 增量同步共享记忆；
  - 内置 **Secret Guard**，在写入前自动拦截 OpenAI/Anthropic/AWS/GitHub 密钥与 PEM 私钥。

---

## 系统架构

```mermaid
flowchart TB
    subgraph Entry["统一入口层"]
        CLI["braid CLI / braid top TUI"]
        MCP["braid mcp - IDE/Claude/Codex 总线"]
        LLM["OpenAI 透明网关 127.0.0.1:7420/v1"]
        PWA["内置 Mobile PWA + iOS Shortcuts"]
    end

    subgraph Core["Braid 控制与调度层"]
        Sched["六维调度引擎 - 礼让/热模型/数据重力/信任域"]
        DAG["DAG 扇出扇入引擎 + 栅栏租约 + HITL"]
        State["SQLite + Merkle CRDT 共享记忆 + BLAKE3 CAS"]
    end

    subgraph Net["自适应多路径零信任传输"]
        LAN["Tier 0: mDNS + QUIC mTLS 局域网直连"]
        WAN["Tier 1: STUN + QUIC 跨网直连"]
        REL["Tier 2: braid-relay 零知识 E2EE 中继"]
    end

    Entry --> Core
    Core <--> Net
```

---

## 快速上手（5 分钟联通你的 1 Win + 2 Mac + 1 iOS + 1 Android）

### 1. 构建安装

```bash
git clone https://github.com/m9rco/braid.git
cd braid
./install.sh          # macOS / Linux / Android Termux
# Windows PowerShell: .\install.ps1
```

### 2. 初始化并启动主力节点（例如 Work Mac）

```bash
braid init --name work-mac --zone office --role anchor
braid up --strict-allowlist
```

启动后即可访问：
- **Mobile-First PWA 控制台**：`http://127.0.0.1:7420/`（仅监听本机。跨机请用 SSH 隧道或经过身份验证的 HTTPS 反代，控制 API 本身没有登录保护）
- **统一 OpenAI 本地模型池**：`http://127.0.0.1:7420/v1`
- **实时多机监控 TUI**：新开终端运行 `braid top`

### 3. 扫码/一键配对其他设备（Home Mac / Windows GPU / Android Termux）

在主力节点生成 10 分钟有效的签名配对二维码与 URI：

```bash
braid pair
```

在家里 Mac / Windows / Android 节点上执行：

```bash
braid init --name home-win --zone home --mac AA:BB:CC:DD:EE:FF
braid up --strict-allowlist &
braid join -  # 从标准输入粘贴主力节点签发的配对 URI
braid pair    # 在主力节点也执行 braid join - 并粘贴此设备签发的 URI
```

### 4. 可选：在公网 VPS 启动零知识跨网中继（让公司 Mac & 5G 手机随时调动家中算力）

```bash
# 在任意公网 VPS 上（单二进制，<20MB 内存，仅盲转发 E2EE 密文）
braid-relay --bind 0.0.0.0:7422

# 在各设备上指定中继地址
braid up --strict-allowlist --relay wss://relay.example.com/ws  # 需配置 TLS 反向代理
```

### 5. 接入 IDE / Claude Code / Codex（MCP Server）

在你的 MCP 配置文件中加入：

```json
{
  "mcpServers": {
    "braid": {
      "command": "braid",
      "args": ["mcp"]
    }
  }
}
```

只需要设备诊断的客户端（例如 WorkBuddy）可将参数改成 `["mcp", "--read-only"]`。此模式只提供 `braid_cluster_status`、`braid_probe_node` 和 `braid_task_status`，在服务端拒绝其他工具。它只限制该 stdio 连接，不能替代操作系统权限或保护单独的 HTTP 接口。

指定一台机器时，先查在线设备，再把完整节点 ID 或唯一的显示名传给 `target_node`。未知、重名或离线的目标会被拒绝。`preferred_zone` 和 CLI 的 `--zone` 仅表达区域偏好。下例读取指定设备的系统版本和架构。

```json
{"name":"braid_probe_node","arguments":{"target_node":"home-mac","probe":"system_info"}}
```

探测仅接受固定的主机名、系统信息、Rust 版本或 GPU 查询，不接受自定义命令、环境或工作目录。可选的 `check_code` 仅用于公开关联标记。探测也会生成任务记录并遵循设备策略。用原任务 ID 查询回执，核对执行节点、终态和退出码。遇到审批、超时或排队，请勿重复派发。

### 6. 常用命令速查

```bash
braid status                                         # 查看全域节点、链路类型、GPU/RAM/热模型
braid top                                            # 打开 ratatui 实时监控面板
braid run --target-node home-win --wait -- hostname  # 只允许指定节点执行
braid mcp --read-only                                # 仅开放状态和固定诊断工具
braid run --zone home --prio p2 -- cargo test        # 派发闲置收割任务（人机活跃自动礼让）
braid agent claude "审计 src/ 的并发安全性" --wait     # 自动路由至可用 CLI Agent 节点
braid dag run examples/dags/cross_platform_ship.json # 并行扇出/扇入多机 DAG 工作流
braid wake home-win                                  # 本区或跨区 Wake-on-LAN 唤醒休眠 Windows
braid mode harvest                                   # 切换本机模式: auto | harvest | dnd
braid memory put project.goal "Release v0.1" --rev 0 # CAS 写入共享记忆（自动 Secret Guard 拦截密钥）
braid token issue --audience <node_id> --tier compute_only --caps execute:inference
```

---

## Workspace 结构

| Crate | 职责 |
| :--- | :--- |
| `braid-proto` | `NodeId`、三层信任域、遥测快照、四类工作负载、DAG、UCAN 与线缆协议 |
| `braid-crypto` | Ed25519/X25519 身份、SAN 双向 mTLS 验证器、E2EE 中继信封、QR 配对、UCAN、Secret Guard |
| `braid-transport` | `mdns-sd` 局域网发现、`quinn` QUIC 连接池、RFC 5389 STUN、Wake-on-LAN、E2EE 中继客户端 |
| `braid-relay` | 独立超轻量零知识 WebSocket 密文中继与离线信箱二进制 |
| `braid-telemetry` | 跨平台 CPU/RAM/GPU/电源/温控、macOS/Windows 原生 HID 空闲检测、Ollama/MLX/CLI Agent 探测 |
| `braid-state` | Bundled SQLite 状态机、栅栏租约、HITL 审批与 Merkle CRDT 版本化共享记忆 |
| `braid-cas` | BLAKE3 内容寻址压缩存储、LRU 淘汰与 Git Thin-Patch 增量同步 |
| `braid-scheduler` | 六维评分调度器、P2 礼貌抢占检测（Work-Stealing）与 Kahn DAG 拓扑编排 |
| `braid-adapters` | 本地策略守卫、Shell/Agent/LLM/Edge 执行器、OpenAI 聚合路由与 MCP Server |
| `braid-daemon` | `braidd` 核心守护进程、高可用锚点选主、HTTP/OpenAI/MCP/WS 网关与内置 Mobile PWA |
| `braid-cli` | `braid` 命令行工具与 `ratatui` 实时终端监控面板 |
| `braid-ffi` | 跨语言 C ABI 静态/动态库（`libbraid_ffi` + [braid_ffi.h](crates/braid-ffi/include/braid_ffi.h)） |
| `apps/ios` | 原生 iOS 17+ / macOS 14+ SwiftPM 工程（零 FFI `CryptoKit` + SwiftUI HITL 面板 + `AppIntents` Siri 快捷指令） |
| `apps/android` | Android Kotlin Foreground Service 24×7 哨兵 App + Termux 原生 Rust 哨兵脚本 |

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
