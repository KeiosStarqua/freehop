# FREENET.md

Contract and app identities for FreeHop.

## freehop-registry-contract

- **Purpose:** curated list of Freenet websites, read by the FreeHop UI to pick a
  random destination. Signed by the curator's hybrid Ed25519 + ML-DSA-65 key set.
- **Source:** `contracts/registry/` (`src/lib.rs`), built canonically by
  `scripts/build-contracts.sh`; committed artifact `published/registry.wasm`.
- **Parameters:** `published/registry.parameters` — 32-byte `key_set_id` of the
  curator's verifying key set (domain `freehop.registry.keys.v1`). Not secret.
- **Instance id:** `7Qu4GokFCLM2WzaFK4zcHCecFckJm2ndwZjti6r2MPZX` (connects to
  the committed WASM + parameters + state via `fdev get-contract-id`).
- **State:** canonical JSON snapshot; see `README.md`. Current committed state:
  `published/state-v1.json` (147 sites, version 1).
- **Who can write:** only the holder of `.secrets/registry.seed` (gitignored,
  mode 0600). None of the seed, keys, or signatures reveal the secret.
- **Upgrades:** any change to the WASM or parameters re-keys the contract. The
  UI embeds the instance id at build time (`published/contract-id.txt` →
  `__REGISTRY_INSTANCE_ID__`), so a re-key requires rebuilding/re-publishing the
  UI and carrying state forward with a new signed snapshot.

## web-container (FreeHop UI)

- **Purpose:** static UI bundle (Vite build in `web/dist/`), published with
  `fdev website`.
- **Source:** `web/`; deployed key name: `freehop`
  (`~/.config/freenet/website-keys/freehop.toml` — back it up; mode 0600).
- **UI contract id:** `A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1`
  - Local gateway URL: http://127.0.0.1:7509/v1/contract/web/A3DVuAFRn9jmG9rR6JEDQjM7TwQMHt2btZXmbHXNbrp1/
  - Published 2026-12-27 (version 1798302046) on the network-facing node.
- **Upgrades:** publish with `fdev website update ./web/dist --key freehop`; the
  URL stays fixed while the key and container WASM stay the same.

## Integrations / notes

- The UI reads the registry with a runtime-derived WebSocket URL
  (`/v1/contract/command`), no auth token (the gateway shell injects it).
- For an external integration: the registry is single-writer, so reading is
  safe; writing requires the seed. Do not pin a delegate key; there is no
  delegate.
