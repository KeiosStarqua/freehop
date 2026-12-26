# FreeHop Registry

A Freenet site registry: a single curator-signed contract that publishes a
curated list of Freenet websites, plus the tooling to sign and update it.

## Repository layout

| Path | What it is |
| --- | --- |
| `contracts/registry/` | Freenet contract WASM crate (`freehop-registry-contract`) holding the signed site list |
| `tools/registry-cli/` | Offline CLI: generate keys, derive contract parameters, sign a state document |
| `registry/sites.json` | Source list of sites (title, snippet, tags, contract_id, path) |
| `scripts/build-contracts.sh` | Reproducible WASM build (remaps paths, refuses machine-path leaks) |
| `published/` | Built contract artifacts (`registry.wasm`, `contract-id.txt`, `registry.parameters`, signed `state-v1.json`) |
| `web/` | Frontend for browsing the registry |
| `.secrets/` | Local signing seed (gitignored, never commit) |

## How it works

The contract state is a single canonical JSON document:

```json
{
  "body": { "version": 1, "sites": [ { "title": "...", "snippet": "...", "tags": ["..."], "contract_id": "...", "path": "/" } ] },
  "keys": "<hex verifying key set>",
  "sig": "<hex signature>"
}
```

- Only the holder of the hybrid post-quantum key set committed to by the
  32-byte contract parameters can write state.
- Sites are validated and sorted by unique `(contract_id, path)`.
- Updates merge last-writer-wins by `(version, blake3(state_bytes))`, a total
  order, so merges are associative, commutative and idempotent.
- Removing a site means signing a higher-version state without it; lower
  versions can never win.

## Building the contract

```sh
./scripts/build-contracts.sh
```

Produces `published/registry.wasm`. The script enforces a clean, path-remapped
release build so the WASM bytes (and therefore the contract address) are
reproducible.

## Signing a registry update

Build the CLI from `tools/registry-cli` and run:

```sh
# first time only: create a signing seed and contract parameters
freehop-registry-cli keygen --key .secrets/registry.seed --params published/registry.parameters

# sign a new version of registry/sites.json
freehop-registry-cli sign --key .secrets/registry.seed --version 2 \
  --sites registry/sites.json --out published/state-v1.json
```

Keep `.secrets/registry.seed` secret and backed up; anyone with it can rewrite
the registry.

## Web UI

```sh
cd web
npm install
npm run dev
```
