use std::path::PathBuf;

use anyhow::Result;
use braid_daemon::{BraidDaemon, build_http_router};
use braid_proto::{BraidConfig, NodePolicy};
use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "braidd",
    about = "Braid background daemon — LAN-fast, WAN-native multi-agent compute mesh node"
)]
struct Args {
    /// Data directory (default: ~/.braid)
    #[arg(long, env = "BRAID_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Override HTTP / OpenAI / PWA listen address
    #[arg(long, env = "BRAID_HTTP_BIND")]
    http_bind: Option<String>,

    /// Override QUIC mesh listen address
    #[arg(long, env = "BRAID_QUIC_BIND")]
    quic_bind: Option<String>,

    /// Override node zone label (e.g. home, office, cloud, mobile)
    #[arg(long, env = "BRAID_ZONE")]
    zone: Option<String>,

    /// Override zero-knowledge relay URL (e.g. ws://vps:7422/ws)
    #[arg(long, env = "BRAID_RELAY_URL")]
    relay_url: Option<String>,

    /// Require explicit pairing before accepting peer connections
    #[arg(long, default_value_t = false)]
    strict_allowlist: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let data_dir = args
        .data_dir
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".braid"));
    std::fs::create_dir_all(&data_dir)?;

    let cfg_path = data_dir.join("config.toml");
    let mut config: BraidConfig = if cfg_path.exists() {
        let raw = std::fs::read_to_string(&cfg_path)?;
        toml::from_str(&raw)?
    } else {
        let def = BraidConfig::default();
        std::fs::write(&cfg_path, toml::to_string_pretty(&def)?)?;
        def
    };

    if let Some(h) = args.http_bind {
        config.http_bind = h;
    }
    if let Some(q) = args.quic_bind {
        config.quic_bind = q;
    }
    if let Some(z) = args.zone {
        config.zone = z;
    }
    if let Some(r) = args.relay_url {
        config.relay_url = Some(r);
    }

    let policy_path = data_dir.join("node-policy.toml");
    let policy: NodePolicy = if policy_path.exists() {
        let raw = std::fs::read_to_string(&policy_path)?;
        toml::from_str(&raw)?
    } else {
        let def = NodePolicy::default();
        std::fs::write(&policy_path, toml::to_string_pretty(&def)?)?;
        def
    };

    let http_bind = config.http_bind.clone();
    let daemon = BraidDaemon::start(data_dir, config, policy, args.strict_allowlist).await?;

    let listener = tokio::net::TcpListener::bind(&http_bind).await?;
    let actual_http = listener.local_addr()?.to_string();
    *daemon.http_addr.write().await = actual_http.clone();

    info!(
        http = %format!("http://{actual_http}"),
        openai_gateway = %format!("http://{actual_http}/v1"),
        quic = %daemon.mesh.local_quic_addr(),
        "braidd online — open PWA dashboard or point AI clients to /v1"
    );

    let app = build_http_router(daemon);
    axum::serve(listener, app).await?;
    Ok(())
}
