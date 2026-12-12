#!/usr/bin/env sh
set -eu
umask 077

# Keeps Android CPU awake in low-power sentinel mode inside Termux
if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock || true
fi

ZONE="${BRAID_ZONE:-home}"
NAME="${BRAID_NAME:-android-sentinel}"
RELAY="${BRAID_RELAY_URL:-}"

cargo build --locked --release --bin braid --bin braidd

if [ ! -f "$HOME/.braid/config.toml" ]; then
  ./target/release/braid init --name "$NAME" --zone "$ZONE" --role sentinel ${RELAY:+--relay "$RELAY"}
fi
echo "Starting Braid Android 24x7 Sentinel ($NAME in zone:$ZONE)..."
exec ./target/release/braidd --strict-allowlist --http-bind 127.0.0.1:7420 --zone "$ZONE" ${RELAY:+--relay-url "$RELAY"}
