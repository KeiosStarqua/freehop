# Blood → Freenet contract feasibility probe

**Question:** can a Freenet WASM contract be written in [Blood](https://github.com/anomalyco/blood)
instead of Rust, or is a new language needed?

**Short answer:** yes, a self-contained contract can be written in Blood today by
implementing the host ABI manually; the language itself needs nothing new, but the
ABI is Rust/freenet-stdlib-specific and Blood has no Freenet bindings or crate.

## What was tested

`probe.blood` implements the full Freenet contract ABI in Blood with no C shim and
no host imports:

- exports `memory`, `validate_state`, `update_state`, `summarize_state`,
  `get_state_delta` and `__frnt__initiate_buffer`;
- allocates its buffers with its own exported `blood_alloc` through an
  `extern service` (resolved locally by the linker);
- reads the legacy one-shot input buffers directly from linear memory using
  `std.ffi.Ptr` / `MutPtr` under `std.Unsafe`;
- writes result descriptors (`{ ptr: i64, kind: i32, size: u32 }`) and the
  bincode-serialized results the host expects.

The toy contract semantics were kept deliberately simple so every ABI path gets
exercised: state is any byte string; `validate_state` accepts all states;
`update_state` merges by lexicographic maximum (associative, commutative,
idempotent, empty-state identity); `summarize_state` is a 64-bit FNV-1a digest;
`get_state_delta` returns the full state unless the summary matches.

## Results

Built with `blood 0.0.23` (required `clang` and `wasm-ld`):

```sh
nix shell nixpkgs#clang nixpkgs#lld -c \
  blood build --target wasm32-unknown-unknown --emit cdylib -o freehop_registry_blood_probe.wasm
# -> 7,714 bytes, exports the ABI, zero imports
```

`fdev verify-merge` (the same verifier the network runs) on the Blood WASM:

```
merge check: 3 state(s), 0 delta(s), 0 summary/summaries in the corpus
merge check: 33 case(s) run — 33 held, 0 violation(s), 0 inconclusive
  state_idempotence: held, state_commutativity: held, state_associativity: held,
  emitted_state_validity: held, reconciliation_cycle: held, path_agreement: held,
  transition_path_agreement: held
no merge-law violations found.
```

End-to-end on an isolated `freenet network` gateway node:

```
publish  -> 3vJMwQG1pagsMTkdR8mKC1VdjNEShuWAss5xWSnumHgU (state "alpha")
get      -> alpha
update   -> delta "gamma" (summarize_bytes: 8)
get      -> gamma
```

## Caveats and what would be needed for real use

- **It speaks the legacy one-shot buffer protocol.** Streaming input is selected
  by the host when the WASM imports `freenet_contract_io::__frnt__fill_buffer`.
  Blood's `extern service` does not let you name the WASM import module, so this
  probe has no imports and relies on the host's legacy path (`capacity ==
  data.len()`, no `[total_len: u32]` header). Inputs must fit the one-shot buffer;
  large/streamed states would need the import module, via compiler support or a
  small C shim.
- **The ABI is not a documented C ABI.** It is freenet-stdlib's Rust layout:
  `BufferBuilder` field offsets, `ContractInterfaceResult` descriptor, bincode
  encoding of `Result<ValidateResult, ContractError>` / `UpdateModification` /
  `UpdateData`, and result `kind` discriminants. It can move with stdlib releases.
- **Hybrid post-quantum signatures / CBOR / JSON would have to be implemented in
  Blood** or reached through FFI; Blood's crypto libraries are unaudited and have
  no Freenet-specific primitives. For the production FreeHop registry contract,
  Rust + `freenet-crypto` remains the safer choice.
- The probe's FNV summary is collision-prone and only suitable for testing.

## Run it yourself

```sh
nix shell nixpkgs#clang nixpkgs#lld -c sh -c '
  blood check && blood lint &&
  blood build --target wasm32-unknown-unknown --emit cdylib -o /tmp/blood_probe.wasm
'
printf alpha > /tmp/s1; printf beta > /tmp/s2; printf alphabeta > /tmp/s3; : > /tmp/p
fdev verify-merge --wasm /tmp/blood_probe.wasm --params /tmp/p \
  --state /tmp/s1 --state /tmp/s2 --state /tmp/s3
```
