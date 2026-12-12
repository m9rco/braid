#!/usr/bin/env sh
set -eu

REPO="${BRAID_REPO:-m9rco/braid}"
PREFIX="${BRAID_PREFIX:-$HOME/.local/bin}"

echo "Installing Braid binaries (braid, braidd, braid-relay) into $PREFIX ..."
mkdir -p "$PREFIX"

if command -v cargo >/dev/null 2>&1 && [ -f "./Cargo.toml" ]; then
  echo "Building from local workspace in --release mode..."
  cargo build --release --bin braid --bin braidd --bin braid-relay
  # Replace each executable atomically. Overwriting an in-use Mach-O can invalidate
  # the cached code signature on macOS.
  for bin in braid braidd braid-relay; do
    staged=$(mktemp "$PREFIX/.$bin.XXXXXX")
    if ! install -m 755 "target/release/$bin" "$staged" || ! mv -f "$staged" "$PREFIX/$bin"; then
      rm -f "$staged"
      exit 1
    fi
  done
else
  echo "No local workspace detected; install via cargo:"
  echo "  cargo install --git https://github.com/$REPO braid-cli braid-daemon braid-relay"
  exit 1
fi

# Install Zsh/Bash completions when possible
if [ -n "${SHELL:-}" ]; then
  case "$SHELL" in
    */zsh)
      mkdir -p "$HOME/.zsh/completions"
      "$PREFIX/braid" completions zsh > "$HOME/.zsh/completions/_braid" || true
      ;;
    */bash)
      mkdir -p "$HOME/.local/share/bash-completion/completions"
      "$PREFIX/braid" completions bash > "$HOME/.local/share/bash-completion/completions/braid" || true
      ;;
  esac
fi

echo "Done! Ensure $PREFIX is on your PATH, then run:"
echo "  braid init --zone home"
echo "  braid up"
