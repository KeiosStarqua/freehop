# FreeHop agent notes

- Project is a Freenet dApp: `contracts/registry` (data contract WASM),
  `tools/registry-cli` (native signer), `web` (TypeScript + Vite UI served from a
  web container), `experiments/blood-contract` (Blood ABI feasibility probe).
- Rust builds on this machine: use the shared `pueue` `rust` group, never run
  cargo directly (`pueue add --group rust --working-directory <dir> -- cargo test`;
  use `--working-directory`, do not wrap in `sh -c` with quotes because pueue
  strips them). `justrust` is not installed here.
- Contract artifacts are committed under `published/` and are authoritative:
  `registry.wasm`, `registry.parameters`, `state-v1.json`, `contract-id.txt`.
  Do not rebuild the WASM casually: any byte change re-keys the contract and
  strands state. Build only through `scripts/build-contracts.sh` (throwaway target
  dir + path remap + fail-closed path scan) for a deliberate re-key.
- `.secrets/registry.seed` is the live registry signing key (gitignored, 0600).
  Back it up; never commit it. Losing it freezes the registry; leaking it lets
  anyone rewrite the list. The UI reads the registry key from
  `published/contract-id.txt` at Vite build time.
- Registry update workflow: edit `registry/sites.json`, bump version, sign with
  `tools/registry-cli sign --version N --out published/state-vN.json`, then
  `fdev execute update 7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX published/state-vN.json --as-state`.
  Removing a site: delete it, bump version, re-sign, update (lower versions never
  win the merge, so removals stick).
- Pointer record workflow (`pointer-records.toml`, `scripts/sign-pointer-records.sh`,
  `scripts/check-pointer-freshness.sh`): a 100-byte Ed25519-signed pointer at
  fixed key `8cbwV4NMZ5cMKqzimb5jJxfpw4V9mJCVAfvwXhtwfV2r` names the registry's
  current code hash (`app_id` `freehop.registry-contract`). The pointer author
  Ed25519 key is derived from `.secrets/registry.seed` via freenet-crypto's v1
  derivation (`AlgId::ED25519 = 0x0001`) — no second secret. After a deliberate
  WASM change run `./scripts/sign-pointer-records.sh` (bumps version only when
  code hash changed) and commit `pointer-records.toml` with the WASM. Both
  pointer scripts require the release CLI at
  `tools/registry-cli/target/release/freehop-registry-cli` (build it first;
  `sign-pointer-records.sh` also needs `python3` with `tomllib`). The v1 record
  is published on the network (2026-12-27; read-back matched the signed state);
  the pointer fixes addressing only, not state survival across re-key. Keep
  tests `cfg(test)`-only
  and verify `scripts/build-contracts.sh /tmp/...` stays byte-identical to
  `published/registry.wasm` unless a re-key is intentional.
- UI quirks discovered:
  - Gateway shell handles cross-contract links: plain `<a href>` navigates the
    same tab in current freenet-core; we use `target="_blank" rel="noopener"` so
    the hop opens a new tab and FreeHop stays available for another click.
  - `FreenetWsApi` connects asynchronously; wait for `onOpen` before calling
    `api.get(...)` or you get `InvalidStateError: WebSocket is not open`.
  - Derive the WS URL from `location` (`wss:` on https); Vite dev proxies `/v1`
    to `http://127.0.0.1:7509` (`FREENET_NODE` overrides). Build with `base: "./"`
    for the gateway iframe; no external assets (gateway CSP blocks CDNs).
  - `vite.config.ts` fails the build loudly if `published/contract-id.txt` is
    missing/empty/malformed. UI subscribes via `GetRequest(key, false, true,
    false)`; stdlib 0.4 delivers `UpdateDataType.StateUpdate` with full state in
    `onContractUpdateNotification` (no separate SubscribeRequest needed).
    Since stdlib has no public close API, `freenet.ts` closes its private `ws`
    directly — revisit if stdlib is upgraded. User-local hide list lives in
    `localStorage` key `freehop.hidden.v1` (contract_id|path), all-hidden falls
    back to showing all with a note. The current UI (including the review card
    and Skip/Next) is published to the live website container (version
    1798346567).
  - The hop card shows the candidate's title, snippet and tag chips for review.
    Clicking the card still opens the site in a new tab; the Skip and Next
    buttons below it advance to the next pick in place (no navigation).
  - In the Playwright liveness test, navigate to the absolute gateway URL
    (`FREENET_BASE_URL`), use `page.frameLocator("iframe#app")`, and close any
    popup opened by the hop click. Kill headless Chrome after browser tests.
- Isolated node used for testing: `hc run --bg --name freehop-test-node -- ...`
  on HTTP/WS port 7510, network port 31338, dirs under `/tmp/opencode/freenet-test-node`.
  Always clean up with `hc kill <t> && hc rm <t>`; never use the network-facing
  node on 7509 for throwaway publishes. Test website key `freehop-test` is a
  throwaway in `~/.config/freenet/website-keys/`; remove when done.
- The Blood probe in `experiments/blood-contract/` is not production code:
  it uses the legacy one-shot buffer ABI (no `freenet_contract_io` import),
  replicates freenet-stdlib's bincode/descriptor layout manually, and a toy FNV
  summary. See its README for commands/results.
- Public publish is DONE (2026-12-27) after user confirmation: registry
  contract `7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX` (v1, 147 sites) and
  website contract `A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1` under key
  `freehop` (`~/.config/freenet/website-keys/freehop.toml`). Both live on the
  network-facing node at port 7509; live gateway liveness test passed.
  Remind the user to back up `.secrets/registry.seed` and
  `~/.config/freenet/website-keys/freehop.toml`.
- `published/contract-id.txt` is `7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX`;
  code hash (from `fdev verify-merge`) is
  `DXNxq5SaY2NfTwQwyijtY3KfrjHnos73jhB9s3SSmLLA`; latest committed state is v1
  (147 sites); local test node also saw v2 update work.
