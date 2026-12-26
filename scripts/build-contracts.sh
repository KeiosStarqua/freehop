#!/usr/bin/env bash
# Canonical build for every Freenet contract WASM in this repo.
# - runs from a throwaway target dir so a stale cache cannot change the bytes
# - remaps all three path roots so no build-machine path is embedded
# - refuses a build that still contains a machine path
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$REPO/published}"
CRATE_DIR="$REPO/contracts/registry"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"

TARGET_DIR="$(mktemp -d)"
trap 'rm -rf "$TARGET_DIR"' EXIT

export CARGO_HOME RUSTUP_HOME
export CARGO_BUILD_RUSTFLAGS="\
--remap-path-prefix=$CARGO_DIR=/cargo \
--remap-path-prefix=$RUSTUP_DIR=/rustup \
--remap-path-prefix=$REPO=/build"

cd "$CRATE_DIR"
CARGO_TARGET_DIR="$TARGET_DIR" cargo build --release --locked \
  --target wasm32-unknown-unknown --features contract,freenet-main-contract

WASM="$TARGET_DIR/wasm32-unknown-unknown/release/freehop_registry_contract.wasm"
if [ ! -f "$WASM" ]; then
  echo "error: expected $WASM was not produced" >&2
  exit 1
fi

for probe in "$CARGO_DIR" "$RUSTUP_DIR" "$REPO" "${HOME:-/nonexistent}"; do
  if grep -qaF -- "$probe" "$WASM"; then
    echo "REFUSING: freehop_registry_contract.wasm contains build-machine path '$probe'." >&2
    exit 1
  fi
done
if grep -qaE -- '/(home|Users)/[A-Za-z0-9._-]+/' "$WASM"; then
  echo "REFUSING: freehop_registry_contract.wasm contains a home-directory path." >&2
  exit 1
fi

mkdir -p "$OUT"
cp "$WASM" "$OUT/registry.wasm"
echo "built $OUT/registry.wasm ($(wc -c < "$OUT/registry.wasm") bytes)"
