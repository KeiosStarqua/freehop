//! Freenet pointer-record support for `freehop.registry-contract`.
//!
//! Wire format:
//!   params = author_vk (32 bytes) || app_id (1..=64 bytes, [a-z0-9._-])
//!   state  = version u32 BE (4) || code_hash (32) || signature (64) = 100 bytes
//!   signature = Ed25519(b"freenet-pointer/state-v1" || params || version_be || code_hash)
//!   pointer_key = base58(BLAKE3(pointer_code_hash_bytes || params))
//!
//! The pointer author key is derived deterministically from the registry master
//! seed using the freenet-crypto v1 Ed25519 derivation (`AlgId::ED25519` =
//! 0x0001), so no new secret is introduced.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;

/// Frozen code hash of Freenet's pointer contract (base58 of the 32-byte hash).
pub const POINTER_CODE_HASH: &str = "8wnAPaSRY1oYZCz723fdwK6BgzL6q8ozP3buVovXnt6v";
pub const POINTER_SIGN_DOMAIN: &[u8] = b"freenet-pointer/state-v1";
pub const POINTER_STATE_LEN: usize = 4 + 32 + 64;
pub const MAX_APP_ID_LEN: usize = 64;

/// `freenet-crypto` 0.1.1 `SIGNING_SEED_CONTEXT` (sig.rs).
const SIGNING_SEED_CONTEXT: &str = "freenet-crypto v1 2026-12 signing-key seed";
/// `freenet-crypto` 0.1.1 `AlgId::ED25519` (alg.rs).
const ED25519_ALG_ID: u16 = 0x0001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPointer {
    pub author_vk: [u8; 32],
    pub app_id: String,
    pub params: Vec<u8>,
    pub pointer_key: String,
    pub version: u32,
    pub code_hash: [u8; 32],
    pub state: [u8; POINTER_STATE_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedState {
    pub version: u32,
    pub code_hash: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerRecordsFile {
    author_verifying_key: String,
    pointer_code_hash: String,
    #[serde(default, rename = "record")]
    records: Vec<PointerRecordEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerRecordEntry {
    app_id: String,
    wasm_path: String,
    pointer_key: String,
    version: u32,
    code_hash: String,
    state: String,
}

pub fn validate_app_id(app_id: &str) -> Result<(), String> {
    if app_id.is_empty() || app_id.len() > MAX_APP_ID_LEN {
        return Err(format!(
            "app_id must be 1..={MAX_APP_ID_LEN} bytes, got {}",
            app_id.len()
        ));
    }
    if !app_id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "app_id '{app_id}' contains characters outside [a-z0-9._-]"
        ));
    }
    Ok(())
}

/// Derive the pointer author's Ed25519 key from the registry master seed,
/// exactly as `freenet-crypto` 0.1.1 derives its Ed25519 component:
/// BLAKE3 derive_key(context, AlgId::ED25519 BE || seed)[0..32].
pub fn derive_pointer_signing_key(seed: &[u8; 32]) -> SigningKey {
    let mut h = blake3::Hasher::new_derive_key(SIGNING_SEED_CONTEXT);
    h.update(&ED25519_ALG_ID.to_be_bytes());
    h.update(seed);
    let mut key = [0u8; 32];
    h.finalize_xof().fill(&mut key);
    SigningKey::from_bytes(&key)
}

pub fn decode_hex_exact<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(text.trim()).map_err(|e| format!("{what}: invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{what}: expected {N} bytes, got {}", v.len()))
}

pub fn parse_verifying_key_hex(text: &str, what: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex_exact::<32>(text, what)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("{what}: invalid Ed25519 key: {e}"))
}

pub fn pointer_params(author_vk: &VerifyingKey, app_id: &str) -> Result<Vec<u8>, String> {
    validate_app_id(app_id)?;
    let mut params = Vec::with_capacity(32 + app_id.len());
    params.extend_from_slice(author_vk.as_bytes());
    params.extend_from_slice(app_id.as_bytes());
    Ok(params)
}

/// Derive the pointer contract instance id from the frozen pointer code hash
/// and `(author_vk || app_id)`: base58(BLAKE3(code_hash_bytes || params)).
pub fn pointer_contract_key(pointer_code_hash: &str, params: &[u8]) -> Result<String, String> {
    let code_hash = decode_base58_exact_32(pointer_code_hash, "pointer_code_hash")?;
    let mut h = blake3::Hasher::new();
    h.update(&code_hash);
    h.update(params);
    Ok(bs58::encode(h.finalize().as_bytes()).into_string())
}

fn decode_base58_exact_32(text: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = bs58::decode(text.trim())
        .into_vec()
        .map_err(|e| format!("{what}: invalid base58: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{what}: expected 32 bytes, got {}", v.len()))
}

pub fn wasm_code_hash(wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(wasm).as_bytes()
}

pub fn pointer_signed_payload(params: &[u8], version: u32, code_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(POINTER_SIGN_DOMAIN.len() + params.len() + 4 + 32);
    msg.extend_from_slice(POINTER_SIGN_DOMAIN);
    msg.extend_from_slice(params);
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(code_hash);
    msg
}

pub fn sign_pointer_state(
    signing_key: &SigningKey,
    app_id: &str,
    version: u32,
    code_hash: &[u8; 32],
) -> Result<SignedPointer, String> {
    let author_vk = signing_key.verifying_key();
    let params = pointer_params(&author_vk, app_id)?;
    let payload = pointer_signed_payload(&params, version, code_hash);
    let sig = signing_key.sign(&payload).to_bytes();

    let mut state = [0u8; POINTER_STATE_LEN];
    state[..4].copy_from_slice(&version.to_be_bytes());
    state[4..36].copy_from_slice(code_hash);
    state[36..].copy_from_slice(&sig);

    let pointer_key = pointer_contract_key(POINTER_CODE_HASH, &params)?;
    Ok(SignedPointer {
        author_vk: author_vk.to_bytes(),
        app_id: app_id.to_string(),
        params,
        pointer_key,
        version,
        code_hash: *code_hash,
        state,
    })
}

pub fn parse_pointer_state(bytes: &[u8]) -> Result<ParsedState, String> {
    if bytes.len() != POINTER_STATE_LEN {
        return Err(format!(
            "pointer state must be {POINTER_STATE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let version = u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes"));
    let code_hash: [u8; 32] = bytes[4..36].try_into().expect("32 bytes");
    let signature: [u8; 64] = bytes[36..].try_into().expect("64 bytes");
    Ok(ParsedState {
        version,
        code_hash,
        signature,
    })
}

pub fn verify_pointer_state(
    author_vk: &VerifyingKey,
    app_id: &str,
    state_bytes: &[u8],
) -> Result<ParsedState, String> {
    let parsed = parse_pointer_state(state_bytes)?;
    let params = pointer_params(author_vk, app_id)?;
    let payload = pointer_signed_payload(&params, parsed.version, &parsed.code_hash);
    let sig = Signature::from_bytes(&parsed.signature);
    author_vk
        .verify_strict(&payload, &sig)
        .map_err(|_| "pointer state signature does not verify under the author key".to_string())?;
    Ok(parsed)
}

/// Verify one record's state and optional expected fields.
pub fn verify_pointer_fields(
    author_vk: &VerifyingKey,
    app_id: &str,
    state_bytes: &[u8],
    expected_version: Option<u32>,
    expected_code_hash: Option<&[u8; 32]>,
    expected_pointer_key: Option<&str>,
) -> Result<(ParsedState, String), String> {
    let parsed = verify_pointer_state(author_vk, app_id, state_bytes)?;
    if let Some(version) = expected_version {
        if parsed.version != version {
            return Err(format!(
                "state version {} does not match expected version {version}",
                parsed.version
            ));
        }
    }
    if let Some(expected) = expected_code_hash {
        if &parsed.code_hash != expected {
            return Err(format!(
                "state code_hash {} does not match expected {}",
                hex::encode(parsed.code_hash),
                hex::encode(expected)
            ));
        }
    }
    let params = pointer_params(author_vk, app_id)?;
    let pointer_key = pointer_contract_key(POINTER_CODE_HASH, &params)?;
    if let Some(expected) = expected_pointer_key {
        if pointer_key != expected {
            return Err(format!(
                "derived pointer_key {pointer_key} does not match expected {expected}"
            ));
        }
    }
    Ok((parsed, pointer_key))
}

/// Verify `pointer-records.toml` against the committed WASMs in the current
/// working directory. Returns one line per verified record.
pub fn verify_records_file(path: &str) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let doc: PointerRecordsFile =
        toml::from_str(&text).map_err(|e| format!("parse {path}: {e}"))?;

    if doc.pointer_code_hash != POINTER_CODE_HASH {
        return Err(format!(
            "pointer_code_hash is {} but the frozen pointer contract hash is {POINTER_CODE_HASH}",
            doc.pointer_code_hash
        ));
    }
    let author_vk = parse_verifying_key_hex(&doc.author_verifying_key, "author_verifying_key")?;
    if doc.records.is_empty() {
        return Err(format!("{path} has no [[record]] blocks"));
    }

    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for (i, rec) in doc.records.iter().enumerate() {
        let n = i + 1;
        if !seen.insert(rec.app_id.as_str()) {
            return Err(format!("duplicate app_id '{}' in {path}", rec.app_id));
        }
        validate_app_id(&rec.app_id).map_err(|e| format!("record {n}: {e}"))?;
        let expected_code_hash =
            decode_hex_exact::<32>(&rec.code_hash, &format!("record {} code_hash", rec.app_id))?;
        let state_bytes =
            decode_hex_exact::<POINTER_STATE_LEN>(&rec.state, &format!("record {} state", rec.app_id))
                .map_err(|e| format!("record {}: {e}", rec.app_id))?;
        let wasm = fs::read(&rec.wasm_path)
            .map_err(|e| format!("record {}: read {}: {e}", rec.app_id, rec.wasm_path))?;
        let actual_code_hash = wasm_code_hash(&wasm);
        if actual_code_hash != expected_code_hash {
            return Err(format!(
                "record {} is STALE: the record names code_hash {} but {} has BLAKE3 {}; re-sign with scripts/sign-pointer-records.sh",
                rec.app_id,
                rec.code_hash,
                rec.wasm_path,
                hex::encode(actual_code_hash)
            ));
        }

        let (parsed, pointer_key) = verify_pointer_fields(
            &author_vk,
            &rec.app_id,
            &state_bytes,
            Some(rec.version),
            Some(&actual_code_hash),
            Some(&rec.pointer_key),
        )
        .map_err(|e| format!("record {}: {e}", rec.app_id))?;

        lines.push(format!(
            "OK {}: version {}, code_hash {}, pointer_key {} (state signature verified)",
            rec.app_id,
            parsed.version,
            rec.code_hash,
            pointer_key
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const WASM: &[u8] = b"example registry wasm bytes";

    fn author() -> SigningKey {
        derive_pointer_signing_key(&SEED)
    }

    #[test]
    fn author_derivation_matches_freenet_crypto_ed25519() {
        use freenet_crypto::{AlgId, SigningKeySet};
        let keys = SigningKeySet::from_seed(&SEED, &[AlgId::ED25519]).unwrap();
        let expected = keys.verifying_keys();
        let expected = expected.get(AlgId::ED25519).unwrap().body();
        assert_eq!(author().verifying_key().as_bytes(), expected);
    }

    #[test]
    fn pointer_key_derivation_matches_atlas_vector() {
        // Cross-check against Atlas's published pointer record.
        let vk = parse_verifying_key_hex(
            "430b530d2089c82db23df0b6f01e3f7d04069714ad8ee48e3732280f6f31e9f8",
            "atlas author_vk",
        )
        .unwrap();
        let params = pointer_params(&vk, "atlas.index-contract").unwrap();
        let key = pointer_contract_key(POINTER_CODE_HASH, &params).unwrap();
        assert_eq!(key, "BwsKx5iDhjBJGDNAPtZbbC9f6twDAUrnb2Yh1D6Wng2K");
    }

    #[test]
    fn atlas_state_vector_verifies() {
        let vk = parse_verifying_key_hex(
            "430b530d2089c82db23df0b6f01e3f7d04069714ad8ee48e3732280f6f31e9f8",
            "atlas author_vk",
        )
        .unwrap();
        let state = hex::decode(
            "00000001ee6713f87a43f870f8c697f1749b4e367cb3dd2d5affb9d7a51cd27dce12647ba12555d602e821fb61fd06984ad31fe76d3bb794683937278450097fc5957f8ca7af237c8c3bc2223222810fb15bb5fe51c1cd74d3175e6ac67b9cd767b82c0e",
        )
        .unwrap();
        let parsed = verify_pointer_state(&vk, "atlas.index-contract", &state).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(
            hex::encode(parsed.code_hash),
            "ee6713f87a43f870f8c697f1749b4e367cb3dd2d5affb9d7a51cd27dce12647b"
        );
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = author();
        let code_hash = wasm_code_hash(WASM);
        let signed = sign_pointer_state(&key, "freehop.registry-contract", 3, &code_hash).unwrap();
        assert_eq!(signed.state.len(), 100);
        assert_eq!(&signed.state[..4], &3u32.to_be_bytes());
        assert_eq!(&signed.state[4..36], &code_hash);

        let vk = key.verifying_key();
        let (parsed, pointer_key) = verify_pointer_fields(
            &vk,
            "freehop.registry-contract",
            &signed.state,
            Some(3),
            Some(&code_hash),
            Some(&signed.pointer_key),
        )
        .unwrap();
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.code_hash, code_hash);
        assert_eq!(pointer_key, signed.pointer_key);
        assert_eq!(signed.author_vk, vk.to_bytes());
        assert_eq!(signed.params.len(), 32 + "freehop.registry-contract".len());
    }

    #[test]
    fn tampering_is_rejected() {
        let key = author();
        let code_hash = wasm_code_hash(WASM);
        let signed = sign_pointer_state(&key, "freehop.registry-contract", 1, &code_hash).unwrap();
        let vk = key.verifying_key();

        let mut bad_version = signed.state;
        bad_version[..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(verify_pointer_state(&vk, "freehop.registry-contract", &bad_version).is_err());

        let mut bad_hash = signed.state;
        bad_hash[4] ^= 1;
        assert!(verify_pointer_state(&vk, "freehop.registry-contract", &bad_hash).is_err());

        let mut bad_sig = signed.state;
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 1;
        assert!(verify_pointer_state(&vk, "freehop.registry-contract", &bad_sig).is_err());

        assert!(verify_pointer_state(&vk, "freehop.other-contract", &signed.state).is_err());

        let other = derive_pointer_signing_key(&[8u8; 32]).verifying_key();
        assert!(verify_pointer_state(&other, "freehop.registry-contract", &signed.state).is_err());

        assert!(verify_pointer_state(&vk, "freehop.registry-contract", &signed.state[..99]).is_err());

        assert!(
            verify_pointer_fields(
                &vk,
                "freehop.registry-contract",
                &signed.state,
                Some(2),
                Some(&code_hash),
                Some(&signed.pointer_key),
            )
            .is_err()
        );
        let wrong_hash = wasm_code_hash(b"other");
        assert!(
            verify_pointer_fields(
                &vk,
                "freehop.registry-contract",
                &signed.state,
                Some(1),
                Some(&wrong_hash),
                Some(&signed.pointer_key),
            )
            .is_err()
        );
        assert!(
            verify_pointer_fields(
                &vk,
                "freehop.registry-contract",
                &signed.state,
                Some(1),
                Some(&code_hash),
                Some("wrong-key"),
            )
            .is_err()
        );
    }

    #[test]
    fn app_id_validation() {
        assert!(validate_app_id("freehop.registry-contract").is_ok());
        assert!(validate_app_id("a").is_ok());
        assert!(validate_app_id("").is_err());
        assert!(validate_app_id("Bad").is_err());
        assert!(validate_app_id("has space").is_err());
        assert!(validate_app_id(&"a".repeat(65)).is_err());
    }
}
