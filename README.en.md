<h1 align="center">Braid</h1>

<p align="center">
  <strong>LAN-Fast, WAN-Native Zero-Trust Heterogeneous Multi-Agent &amp; Personal Compute Mesh in Pure Rust</strong>
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <strong>English</strong>
</p>

---

**Braid** weaves all your idle heterogeneous devices — across **Home LAN, Office Wi-Fi, 5G Mobile, and optional Cloud VPS/GPUs** (e.g. `1 Windows GPU + 2 macOS + 1 iOS + 1 Android`) — into a single user-polite, zero-trust encrypted compute and multi-agent orchestration mesh.

## Key Capabilities

- **Identity-First Adaptive Multi-Path Transport**: Permanent `NodeId = BLAKE3(Ed25519PubKey)` decoupled from IPs. Automatically prefers **Tier 0 `LanDirect`** (mDNS + Gigabit QUIC mTLS), upgrades to **Tier 1 `WanDirect`** (STUN/NAT traversal), and falls back seamlessly to **Tier 2 `Relayed`** via the included zero-knowledge E2EE **`braid-relay`** server (X25519 + ChaCha20-Poly1305).
- **6-Dimensional User-Polite Scheduler**: Native CPU/RAM/CUDA/Apple Silicon Unified Memory/Thermal/Battery telemetry + zero-overhead OS HID idle detection (macOS CoreGraphics & Windows `GetLastInputInfo`). Preempts and work-steals `P2` background scavenger jobs the instant you touch your keyboard; respects 5G metered links, data gravity, and 3 trust tiers (`Owner`, `ComputeOnly`, `Federated`).
- **Universal Agent Fabric + Unified OpenAI Gateway + MCP Server**:
  - Orchestrates `claude`, `codex`, `hermes`, `opencode`, `aider`, `gemini`, Shell/Git-patch jobs, cross-zone Wake-on-LAN, Android ADB, and iOS Shortcuts.
  - Exposes all LAN/WAN Ollama/MLX/vLLM backends behind a single drop-in OpenAI-compatible endpoint (`http://127.0.0.1:7420/v1`) with warm-model affinity.
  - Built-in **MCP Server** (`braid mcp` and `POST /mcp`) so your IDE coding agent can dispatch parallel DAGs across all your devices natively.
- **Zero-Friction Mobile Control & Native Companions**: Embedded dark-mode Mobile-First PWA (`/`), Apple Shortcuts webhook (`/api/v1/shortcuts/run`), HITL approval cards, QR terminal pairing (`braid pair`), `ratatui` live monitor (`braid top`), plus native **iOS 17+ SwiftUI + AppIntents** (`apps/ios`), **Android Kotlin Foreground Sentinel + Termux runner** (`apps/android`), and **`braid-ffi`** C-ABI library (`crates/braid-ffi`).
- **High-Availability Anchor Failover & Pluggable Relays**: Deterministic lease-based `AnchorElection` promotes standby nodes automatically if a primary laptop sleeps, alongside a pluggable `TransportPlugin` trait for zero-VPS serverless mailbox relays.

## Quick Start

```bash
./install.sh          # or .\install.ps1 on Windows
braid init --name work-mac --zone office --role anchor
braid up --strict-allowlist  # PWA: http://127.0.0.1:7420/ | OpenAI Pool: /v1
braid top             # Live multi-node terminal monitor
braid pair            # Print terminal QR code to join another Mac/Win/Android
```

Exchange signed tickets in both directions over a trusted channel with `braid pair` and `braid join -` (stdin). The HTTP control plane binds to loopback by default. For mobile access, use an SSH tunnel or an authenticated HTTPS reverse proxy.

See [README.md](README.md) for full architecture diagrams, MCP configuration, and CLI reference.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
