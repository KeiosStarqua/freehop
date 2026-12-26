# FreeHop

*Don't search. Discover.*

FreeHop is a tiny serendipity door into Freenet: one click opens a random website
from a curated registry of Freenet sites. The UI is a Freenet web container and
the registry is a Freenet data contract read live from the visitor's node.

## What is in the repo

```
contracts/registry/        Freenet data contract (Rust → WASM), own Cargo.lock
  src/lib.rs               hybrid-PQ-signed registry state + merge laws + tests
  freenet.toml
tools/registry-cli/        native offline signer and pointer tool
  src/pointer.rs           pointer-record sign/verify + Ed25519 author key derivation
registry/sites.json        147 discovered Freenet sites (seed list)
pointer-records.toml       signed pointer record for freehop.registry-contract
published/                 committed build artifacts: registry.wasm,
                           registry.parameters, state-v1.json, contract-id.txt
web/                       TypeScript + Vite UI (vanilla TS, no framework)
  src/freenet.ts           subscribed WebSocket read + live registry updates
  src/main.ts              shuffle-bag random pick, live/snapshot status, local hide list
  src/style.css            cream/ink/vermilion single screen
  e2e/liveness.spec.ts     Playwright gateway smoke test
scripts/build-contracts.sh canonical reproducible contract build
scripts/check-pointer-freshness.sh offline CI gate for pointer-records.toml
scripts/sign-pointer-records.sh    re-sign pointer record after a WASM re-key
experiments/blood-contract/ whether Blood can build a Freenet contract (it can)
FREENET.md                 contract identities and integration notes
AGENTS.md                  notes for future agents
```

## How it works

- **Registry contract** `7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX`
  - Parameters: 32-byte `key_set_id` (BLAKE3-derived hash of the hybrid
    Ed25519 + ML-DSA-65 verifying key set, domain `freehop.registry.keys.v1`).
  - State: canonical JSON
    `{"body":{"version":u64,"sites":[{title,snippet,tags,contract_id,path}]},"keys":"<hex>","sig":"<hex>"}`
    signed by the curator's hybrid key set over `freehop.registry.v1` +
    canonical body bytes.
  - `update_state` is last-writer-wins by `(version, blake3(state bytes))` — a
    total order, so it is associative, commutative and idempotent for every
    valid state. It opts in to `update_validates`.
  - `summarize_state` is 40 bytes (`version` BE + state digest); `get_state_delta`
    returns empty to an up-to-date peer or when the peer ranks higher, and the
    signed full state otherwise.
  - Only the holder of the signing seed can write. Removing a site is publishing
    a higher version without it; lower versions never win the merge, so removals
    stick. There is no open write path, so no stranger can flood the registry or
    add illegal links. `registry/sites.json` was seeded from the live Atlas index
    (Freenet locators only).
  - Unit tests (`cargo test` in `contracts/registry`): merge laws, canonical
    encoding, hybrid signature presence, tampering every signed field fails,
    wrong parameters fail, self-delta empty, summary smaller than state, plus
    validation bounds, malformed/oversized/unknown-field rejection, signature
    tampering, merge/update ordering and batch laws, and summary determinism.
    Tests are `cfg(test)`-only; the rebuilt WASM stays byte-identical to
    `published/registry.wasm`.
  - `fdev verify-merge` result: 16/16 cases held, 0 violations on the committed
    WASM/params/states.
  - **Pointer record** (`pointer-records.toml`): a 100-byte signed pointer at
    the fixed pointer-contract key `8cbwV4NMZ5cMKqzimb5jJxfpw4V9mJCVAfvwXhtwfV2r`
    names this registry's current code hash (`app_id`
    `freehop.registry-contract`). The pointer author Ed25519 key is derived
    from `.secrets/registry.seed` (no new secret). It solves addressing only;
    state migration across a re-key remains a separate step. The signed record
    is committed but **not yet published** to the network.
- **UI** (`web/`) reads `published/contract-id.txt` at build time through Vite
  `define` (`__REGISTRY_INSTANCE_ID__`), failing the build loudly if the id is
  missing or malformed. It renders immediately from the bundled seed list and
  subscribes to the registry via `FreenetWsApi` (`GetRequest` with
  `subscribe=true`, live `UpdateNotification` handling, reconnect + snapshot
  fallback) derived from `window.location` (works on any host/port and in the
  gateway shell). The hop link is a plain `<a href target="_blank">` to
  `/v1/contract/web/<contract_id><path>`; a shuffle bag avoids repeats and picks
  the next destination right after a click. A user-local hide list
  (`localStorage` key `freehop.hidden.v1`) drops destinations from the shuffle
  bag, with a "Show all" reset and an all-hidden fallback.
- **No external assets**: system fonts only, all JS/CSS bundled by Vite, relative
  `base: "./"` so the gateway iframe loads assets.

## Live deployment (2026-12-27)

- **Website contract id:** `A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1`
  - Public URL: https://web.freenet.org/v1/contract/web/A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1/
  - Local gateway URL: http://127.0.0.1:7509/v1/contract/web/A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1/
  - Owner key: `~/.config/freenet/website-keys/freehop.toml` (mode 0600 — back it
    up; losing it freezes the site at its current version).
- **Registry contract id:** `7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX`
  (live with version 1, 147 sites).
- **Registry pointer (not yet published):** pointer contract key
  `8cbwV4NMZ5cMKqzimb5jJxfpw4V9mJCVAfvwXhtwfV2r`, `app_id`
  `freehop.registry-contract`, author Ed25519 vk
  `45fedad61c2b9ba4f117f3739ece2686119390d550ed245c752c763764dd3759`, version 1
  pointing at code hash
  `ba1480238e875cb5cb5be80939f38a96a11aaeb4cdd1be845ccaacab06ab1593`.
  `pointer-records.toml` is signed offline; publishing the record to the
  pointer contract is a separate network step (e.g. via `freenet-migrate`'s
  `pointer-record` publisher).
- **UI deployment note:** the live web container still serves the previously
  published UI; the new subscribed/live-update + hide-list UI is in `web/dist/`
  and needs `fdev website update ./web/dist --key freehop` to go live.
- Verified live against the real node (7509): gateway liveness test passed
  (iframe shell, CSS weight 600, `live · 147 places on Freenet`, hop href valid
  and changing after click, no fatal console/network errors).

## Build and test

Local machine note: Rust builds here go through the shared `pueue` `rust` group
(`pueue add --group rust --working-directory <dir> -- cargo ...`).

```sh
# Contract WASM (canonical: throwaway target dir, remapped paths, fail-closed path check)
./scripts/build-contracts.sh

# Native signer + pointer tool
(cd tools/registry-cli && cargo test && cargo build --release)

# Pointer-record freshness gate (requires the CLI above)
./scripts/check-pointer-freshness.sh

# Contract unit tests
(cd contracts/registry && cargo test)

# Merge-law verifier on the committed WASM
fdev verify-merge --wasm published/registry.wasm \
  --params published/registry.parameters \
  --state published/state-v1.json --state /tmp/state-v2.json \
  --transition published/state-v1.json /tmp/state-v2.json --max-cases 128

# UI
(cd web && npm ci && npm run build)
```

### Registry key and publishing

The curator signing seed lives at `.secrets/registry.seed` (gitignored, mode
0600). **Back it up in at least three independent places.** Losing it freezes the
registry at its last version forever; leaking it lets anyone rewrite the list.

```sh
# derive parameters (already committed as published/registry.parameters)
./tools/registry-cli/target/release/freehop-registry-cli params \
  --key .secrets/registry.seed --out published/registry.parameters

# sign a new version of registry/sites.json (bump N strictly)
./tools/registry-cli/target/release/freehop-registry-cli sign \
  --key .secrets/registry.seed --version N --sites registry/sites.json \
  --out published/state-vN.json

# first publish (key is fixed by WASM + params)
fdev publish --code published/registry.wasm \
  --parameters published/registry.parameters contract \
  --state published/state-v1.json

# later updates (either --as-state or plain delta work; both carry the signed state)
fdev execute update 7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX published/state-vN.json --as-state
```

Website publishing uses `fdev website` (the stock web container, whose URL stays
put across updates):

```sh
fdev website init freehop                  # once: creates ~/.config/freenet/website-keys/freehop.toml
chmod 600 ~/.config/freenet/website-keys/freehop.toml
(cd web && npm run build)
fdev website publish ./web/dist --key freehop      # first publish
fdev website update  ./web/dist --key freehop      # later releases
```

`fdev website list` shows the website contract key/URL for each key name. The
website key is a second identity that must be backed up; losing it freezes the
site, losing the registry seed freezes the data.

### Local isolated test (what was run here)

```sh
hc run --bg --name freehop-test-node -- freenet network --is-gateway \
  --skip-load-from-network --network-port 31338 \
  --public-network-address 127.0.0.1 --public-network-port 31338 \
  --ws-api-port 7510 \
  --config-dir /tmp/opencode/freenet-test-node/config \
  --data-dir /tmp/opencode/freenet-test-node/data \
  --log-dir /tmp/opencode/freenet-test-node/logs

fdev --port 7510 publish --code published/registry.wasm \
  --parameters published/registry.parameters contract --state published/state-v1.json
fdev website init freehop-test
chmod 600 ~/.config/freenet/website-keys/freehop-test.toml
fdev --port 7510 website publish ./web/dist --key freehop-test

cd web && FREENET_BASE_URL=http://127.0.0.1:7510/v1/contract/web/<website-id>/ \
  npx playwright test
```

Verified on the isolated node: webapp mounts inside the gateway shell, status
reaches `live · 147 places on Freenet`, `hop` href points at a valid
`/v1/contract/web/<id>/` destination and changes after click, zero fatal console
or network errors; registry v1→v2 update works and `get` returns version 2.

## Author, contact, and moderation

- Contact / site submissions: `hello@taquangkhoi.com` (constant in
  `web/src/config.ts`; change before a public release if desired).
- Source: this repository (not yet pushed to a public remote).
- Moderation: the registry is curator-signed. To remove a site, delete its entry
  from `registry/sites.json`, bump the version, re-sign, and publish the update.
  Report problems to the contact address above.

## Blood experiment

See `experiments/blood-contract/README.md`: a complete Freenet contract WASM
(4 ABI exports + `__frnt__initiate_buffer`) was compiled from Blood 0.0.23 with
zero imports, passed `fdev verify-merge` (33 held, 0 violations), and round-tripped
publish/get/update on the isolated node. It needs a manual ABI shim (bincode
results, buffer layout) and lands on the legacy one-shot input protocol; no new
language was needed, but Rust remains the practical choice for the signed
production registry.

## Known caveats / remaining work

- The live website publishes under `freehop` at the contract id above; its
  signing key is `~/.config/freenet/website-keys/freehop.toml` and the registry
  seed is `.secrets/registry.seed`. **Back up both** (three independent places)
  before doing anything else — losing either freezes that contract permanently.
- `published/state-v1.json` is the live signed state; local test updates moved
  the isolated node to version 2 but the public registry is version 1.
- Pointer record is signed and checked offline but not published; third parties
  resolving it on the network will get nothing until it is published. State
  survival across a re-key is not provided by the pointer; keep
  `published/state-vN.json` and migrate explicitly.
- The UI changes (live subscription, hide list, build-time id guard) are built
  but not yet published to the live website contract.
- `scripts/sign-pointer-records.sh` / `check-pointer-freshness.sh` need the
  release CLI built at `tools/registry-cli/target/release/freehop-registry-cli`
  (and `python3` with `tomllib` for the signer).
- `published/state-vN` files are kept only when useful for reproducibility.
- The registry lists 147 Atlas-discovered sites; links may rot or go offline —
  the UI only navigates, the destination contract loads from Freenet on demand.
- Rust toolchain pin in `contracts/registry/rust-toolchain.toml` is `stable`
  (1.100.1 was used); pin an exact release once CI is set up.
