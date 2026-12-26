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
- UI quirks discovered:
  - Gateway shell handles cross-contract links: plain `<a href>` navigates the
    same tab in current freenet-core; we use `target="_blank" rel="noopener"` so
    the hop opens a new tab and FreeHop stays available for another click.
  - `FreenetWsApi` connects asynchronously; wait for `onOpen` before calling
    `api.get(...)` or you get `InvalidStateError: WebSocket is not open`.
  - Derive the WS URL from `location` (`wss:` on https); Vite dev proxies `/v1`
    to `http://127.0.0.1:7509` (`FREENET_NODE` overrides). Build with `base: "./"`
    for the gateway iframe; no external assets (gateway CSP blocks CDNs).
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
