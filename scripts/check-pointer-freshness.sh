#!/usr/bin/env bash
# Offline CI gate: fail if pointer-records.toml is stale, unsigned, or drifted.
#
# Verifies, with no network and no key, that every record's code_hash matches
# BLAKE3 of the committed WASM at wasm_path, the 100-byte state signature
# verifies under author_verifying_key, version and pointer_key match, and the
# pointer code hash is the frozen constant.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REGISTRY_CLI:-$REPO_ROOT/tools/registry-cli/target/release/freehop-registry-cli}"
cd "$REPO_ROOT"

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$#" -eq 0 ] || die "unknown argument '$1' (expected no arguments)"
[ -f pointer-records.toml ] || die "pointer-records.toml not found"
[ -x "$CLI" ] || die "registry CLI not found at $CLI (build tools/registry-cli first: cd tools/registry-cli && cargo build --release)"

"$CLI" pointer-verify --record pointer-records.toml
echo "All pointer records are fresh, signed, and name the committed WASM."
