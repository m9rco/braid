use clap::Parser;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "braid-relay",
    about = "Ultra-lightweight zero-knowledge E2EE ciphertext relay for Braid WAN mesh"
)]
struct Args {
    /// Listen address (e.g. 0.0.0.0:7422)
    #[arg(long, default_value = "0.0.0.0:7422", env = "BRAID_RELAY_BIND")]
    bind: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let listener = tokio::net::TcpListener::bind(&args.bind).await?;
    info!(bind = %args.bind, "braid-relay listening (zero-knowledge E2EE mode)");
    braid_relay::serve_relay(listener).await
}
