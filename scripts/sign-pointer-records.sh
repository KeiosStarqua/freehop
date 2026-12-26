#!/usr/bin/env bash
# Re-sign pointer-records.toml against the WASM currently in the working tree.
#
# Offline: reads the registry master seed (mode 600), derives the pointer author
# key deterministically from it, computes each record's code hash with the CLI,
# and bumps `version` only when the WASM hash changed. Rewrites field lines in
# place (preserving header comments) and then runs the freshness gate.
#
# Usage:
#   scripts/sign-pointer-records.sh
# Key override:
#   REGISTRY_SEED_FILE=/path/to/seed scripts/sign-pointer-records.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOML_PATH="pointer-records.toml"
KEY_FILE="${REGISTRY_SEED_FILE:-$REPO_ROOT/.secrets/registry.seed}"
CLI="${REGISTRY_CLI:-$REPO_ROOT/tools/registry-cli/target/release/freehop-registry-cli}"

cd "$REPO_ROOT"

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$#" -eq 0 ] || die "unknown argument '$1' (expected no arguments)"
command -v python3 >/dev/null 2>&1 || die "python3 not found (needed to parse/update pointer-records.toml)"
[ -f "$KEY_FILE" ] || die "key file not found: $KEY_FILE"
[ -f "$TOML_PATH" ] || die "$TOML_PATH not found"
[ -x "$CLI" ] || die "registry CLI not found at $CLI (build tools/registry-cli first: cd tools/registry-cli && cargo build --release)"

PERMS="$(stat -c '%a' "$KEY_FILE")"
[ "$PERMS" = "600" ] || die "$KEY_FILE has mode $PERMS; expected 600. Fix with: chmod 600 '$KEY_FILE'"

mapfile -t LINES < <(python3 - "$TOML_PATH" <<'PY'
import sys, tomllib
with open(sys.argv[1], 'rb') as f:
    doc = tomllib.load(f)
print(doc.get('author_verifying_key', ''))
for rec in doc.get('record', []):
    print('\t'.join(str(rec.get(k, '')) for k in ('app_id', 'wasm_path', 'version', 'code_hash')))
PY
)

AUTHOR_VK="${LINES[0]:-}"
[ -n "$AUTHOR_VK" ] || die "no author_verifying_key in $TOML_PATH"
[ "${#LINES[@]}" -gt 1 ] || die "no [[record]] blocks in $TOML_PATH"

field() { printf '%s\n' "$1" | sed -n "s/^$2=//p"; }

CHANGED=0
for line in "${LINES[@]:1}"; do
    IFS=$'\t' read -r APP_ID WASM_PATH OLD_VERSION OLD_HASH <<< "$line"
    [ -n "$APP_ID" ] && [ -n "$WASM_PATH" ] && [ -n "$OLD_VERSION" ] && [ -n "$OLD_HASH" ] \
        || die "record is missing app_id, wasm_path, version or code_hash"
    [ -f "$WASM_PATH" ] || die "$WASM_PATH not found (record $APP_ID)"

    # Probe the current WASM hash (signing at the old version is discarded if it
    # turns out unchanged). Also catches author-key drift from the committed file.
    PROBE="$("$CLI" pointer-sign --key "$KEY_FILE" --app-id "$APP_ID" --version "$OLD_VERSION" --wasm "$WASM_PATH")" \
        || die "probing $APP_ID failed"
    NEW_HASH="$(field "$PROBE" code_hash)"
    PROBE_AUTHOR="$(field "$PROBE" author_verifying_key)"
    [ "$PROBE_AUTHOR" = "$AUTHOR_VK" ] || die "derived author_verifying_key $PROBE_AUTHOR does not match $TOML_PATH ($AUTHOR_VK); refusing to re-sign"

    if [ "$NEW_HASH" = "$OLD_HASH" ]; then
        echo "$APP_ID: unchanged at $NEW_HASH (version $OLD_VERSION)"
        continue
    fi

    NEW_VERSION=$((OLD_VERSION + 1))
    echo "$APP_ID: $OLD_HASH -> $NEW_HASH (version $OLD_VERSION -> $NEW_VERSION)"

    OUT="$("$CLI" pointer-sign --key "$KEY_FILE" --app-id "$APP_ID" --version "$NEW_VERSION" --wasm "$WASM_PATH")" \
        || die "signing $APP_ID failed"
    NEW_VERSION_OUT="$(field "$OUT" version)"
    NEW_HASH_OUT="$(field "$OUT" code_hash)"
    NEW_KEY="$(field "$OUT" pointer_key)"
    NEW_STATE="$(field "$OUT" state)"
    [ "$NEW_VERSION_OUT" = "$NEW_VERSION" ] && [ "$NEW_HASH_OUT" = "$NEW_HASH" ] \
        && [ -n "$NEW_KEY" ] && [ -n "$NEW_STATE" ] \
        || die "signer produced incomplete or inconsistent output for $APP_ID"

    python3 - "$TOML_PATH" "$APP_ID" "$NEW_VERSION" "$NEW_HASH" "$NEW_STATE" "$NEW_KEY" <<'PY'
import os, re, sys, tempfile
path, app_id, version, code_hash, state, key = sys.argv[1:7]
with open(path, encoding='utf-8') as f:
    src = f.read()
blocks = src.split('[[record]]')
out = [blocks[0]]
hits = 0
for b in blocks[1:]:
    if re.search(r'^app_id\s*=\s*"%s"\s*$' % re.escape(app_id), b, re.M):
        hits += 1
        b = re.sub(r'^version\s*=.*$', 'version = %s' % version, b, count=1, flags=re.M)
        b = re.sub(r'^code_hash\s*=.*$', 'code_hash = "%s"' % code_hash, b, count=1, flags=re.M)
        b = re.sub(r'^state\s*=.*$', 'state = "%s"' % state, b, count=1, flags=re.M)
        b = re.sub(r'^pointer_key\s*=.*$', 'pointer_key = "%s"' % key, b, count=1, flags=re.M)
    out.append(b)
if hits != 1:
    sys.exit("expected exactly one [[record]] with app_id=%s, found %d" % (app_id, hits))

d = os.path.dirname(os.path.abspath(path)) or '.'
mode = os.stat(path).st_mode & 0o777
fd, tmp = tempfile.mkstemp(dir=d, prefix='.pointer-records.', suffix='.tmp')
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write('[[record]]'.join(out))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
    CHANGED=1
done

if [ "$CHANGED" -eq 0 ]; then
    echo "Nothing to do — every record already names the WASM in the working tree."
    exit 0
fi

echo ""
echo "Re-verifying through the freshness gate..."
REGISTRY_CLI="$CLI" ./scripts/check-pointer-freshness.sh
echo ""
echo "Next: commit pointer-records.toml alongside the WASM change. Signing does not publish to the network."
