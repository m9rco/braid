# Braid Android Sentinel & Companion

Android devices are uniquely powerful in a personal Braid mesh because they run **24×7 at 2–5 W** on Home Wi-Fi and can execute **native compiled Rust (`aarch64-linux-android`) binaries** — acting as your always-on Raft/Anchor witness, Wake-on-LAN trigger for sleeping Windows GPUs, ADB/mobile test target, and charging-only micro-compute node.

## Option A — Instant Native Sentinel via Termux (Zero APK Build Needed)

```bash
pkg install rust git termux-api
git clone https://github.com/m9rco/braid.git
cd braid
./apps/android/termux-sentinel.sh
```

## Option B — Native Kotlin Foreground Service App (`apps/android`)

Includes:
- `BraidSentinelService`: Android Foreground Service with persistent notification, battery/charging/Wi-Fi/thermal politeness gate (`charging && battery >= 80% && Wi-Fi`), and local L2 Wake-on-LAN magic packet broadcaster.
- `BraidNativeBridge`: JNI bridge to `libbraid_ffi.so` (`crates/braid-ffi`) + pure-Kotlin WoL & HTTP client.
- `MainActivity`: Jetpack Compose control dashboard for HITL approvals, mode toggles, and 1-tap Wake Windows GPU.

Build `libbraid_ffi.so` for Android ARM64 with `cargo-ndk`:

```bash
cargo ndk -t arm64-v8a -o apps/android/app/src/main/jniLibs build --release -p braid-ffi
```
