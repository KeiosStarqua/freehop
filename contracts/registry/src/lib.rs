//! FreeHop site registry contract.
//!
//! State is a single curator-signed JSON document listing Freenet websites:
//! `{ "body": { "version": u64, "sites": [...] }, "keys": hex, "sig": hex }`.
//!
//! Only the holder of the hybrid post-quantum key set committed to by the
//! 32-byte contract parameters can write. Updates are last-writer-wins by
//! `(version, blake3(state_bytes))`, which is a total order, so the merge is
//! associative, commutative and idempotent. The state is small (a few tens of
//! KB) and changes rarely; the delta is simply the newer canonical state.
//!
//! Removing a site is done by publishing a higher-version signed state without
//! it: lower versions can never win the merge, so removals stick.

use blake3::Hasher;
use freenet_crypto::{SignatureSet, VerifyingKeySet, HYBRID_DEFAULT, key_set_id};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};

/// Domain separated into every signed state payload.
pub const SIGN_DOMAIN: &[u8] = b"freehop.registry.v1";
/// Domain separated into the key-set id placed in the contract parameters.
pub const PARAM_DOMAIN: &[u8] = b"freehop.registry.keys.v1";

pub const MAX_STATE_BYTES: usize = 2_000_000;
pub const MAX_SITES: usize = 600;
pub const MAX_TITLE: usize = 120;
pub const MAX_SNIPPET: usize = 400;
pub const MAX_PATH: usize = 256;
pub const MAX_TAGS: usize = 8;
pub const MAX_TAG: usize = 32;
pub const PARAMS_LEN: usize = 32;
pub const SUMMARY_LEN: usize = 8 + 32;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub title: String,
    pub snippet: String,
    pub tags: Vec<String>,
    pub contract_id: String,
    pub path: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u64,
    pub sites: Vec<Site>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StateDoc {
    pub body: Body,
    pub keys: String,
    pub sig: String,
}

pub fn is_base58_char(c: char) -> bool {
    matches!(c, '1'..='9' | 'A'..='H' | 'J'..='N' | 'P'..='Z' | 'a'..='k' | 'm'..='z')
}

fn ascii_display_ok(s: &str, max_bytes: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_bytes
        && s.chars().all(|c| !c.is_control())
}

fn site_key(s: &Site) -> (&str, &str) {
    (s.contract_id.as_str(), s.path.as_str())
}

pub fn validate_site(site: &Site) -> Result<(), String> {
    if !ascii_display_ok(&site.title, MAX_TITLE) {
        return Err("title must be 1..=120 bytes without control characters".into());
    }
    if site.snippet.len() > MAX_SNIPPET || site.snippet.chars().any(|c| c.is_control()) {
        return Err("snippet must be <= 400 bytes without control characters".into());
    }
    if site.contract_id.len() != 43
        && site.contract_id.len() != 44
        || !site.contract_id.chars().all(is_base58_char)
    {
        return Err("contract_id must be a 43-44 char base58 Freenet contract id".into());
    }
    if site.path.len() > MAX_PATH
        || !(site.path.is_empty() || site.path.starts_with('/'))
        || site
            .path
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\\' || c == '"' || c == '\'')
    {
        return Err("path must be empty or start with '/' and use <= 256 safe URL path bytes".into());
    }
    if site.tags.len() > MAX_TAGS {
        return Err("at most 8 tags".into());
    }
    for tag in &site.tags {
        if !ascii_display_ok(tag, MAX_TAG) {
            return Err("tags must be 1..=32 bytes without control characters".into());
        }
    }
    Ok(())
}

pub fn validate_body(body: &Body) -> Result<(), String> {
    if body.version == 0 {
        return Err("version must be >= 1".into());
    }
    if body.sites.len() > MAX_SITES {
        return Err(format!("at most {MAX_SITES} sites"));
    }
    for site in &body.sites {
        validate_site(site)?;
    }
    // Canonical order and no duplicate (contract_id, path).
    for pair in body.sites.windows(2) {
        if site_key(&pair[0]) >= site_key(&pair[1]) {
            return Err("sites must be sorted by unique (contract_id, path)".into());
        }
    }
    Ok(())
}

pub fn canonical_body_bytes(body: &Body) -> Result<Vec<u8>, String> {
    serde_json::to_vec(body).map_err(|e| e.to_string())
}

pub fn canonical_state_bytes(doc: &StateDoc) -> Result<Vec<u8>, String> {
    serde_json::to_vec(doc).map_err(|e| e.to_string())
}

pub fn parse_params(parameters: &Parameters<'_>) -> Result<[u8; 32], ContractError> {
    let bytes = parameters.as_ref();
    if bytes.len() != PARAMS_LEN {
        return Err(ContractError::Deser(format!(
            "parameters must be {PARAMS_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; PARAMS_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Parse and fully validate a state document against `params`.
pub fn parse_valid_state(
    params: &[u8; PARAMS_LEN],
    bytes: &[u8],
) -> Result<Option<StateDoc>, ContractError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > MAX_STATE_BYTES {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: format!("state exceeds {MAX_STATE_BYTES} bytes"),
        });
    }
    let doc: StateDoc = serde_json::from_slice(bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
    // Canonical encoding: peers compare exact bytes, so a state that does not
    // round-trip byte-identically to what merge would emit is rejected.
    let canonical = canonical_state_bytes(&doc)
        .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
    if canonical != bytes {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: "state is not canonically encoded".into(),
        });
    }
    validate_body(&doc.body).map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

    let keys = VerifyingKeySet::from_bytes(
        &hex::decode(&doc.keys).map_err(|e| ContractError::Deser(e.to_string()))?,
    )
    .map_err(|e| ContractError::InvalidUpdateWithInfo {
        reason: format!("invalid verifying key set: {e:?}"),
    })?;
    let sig = SignatureSet::from_bytes(
        &hex::decode(&doc.sig).map_err(|e| ContractError::Deser(e.to_string()))?,
    )
    .map_err(|e| ContractError::InvalidUpdateWithInfo {
        reason: format!("invalid signature set: {e:?}"),
    })?;
    let expected_id = key_set_id(PARAM_DOMAIN, &keys).map_err(|e| ContractError::InvalidUpdateWithInfo {
        reason: format!("invalid key set: {e:?}"),
    })?;
    if &expected_id != params {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: "state key set does not match contract parameters".into(),
        });
    }
    let payload = canonical_body_bytes(&doc.body)
        .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
    keys.verify_exact(&HYBRID_DEFAULT, SIGN_DOMAIN, &payload, &sig)
        .map_err(|e| ContractError::InvalidUpdateWithInfo {
            reason: format!("invalid signature: {e:?}"),
        })?;
    Ok(Some(doc))
}

fn state_digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// Total order used by the merge: higher version wins, ties broken by digest.
pub fn rank(version: u64, bytes: &[u8]) -> (u64, [u8; 32]) {
    (version, state_digest(bytes))
}

fn summarize_doc(doc: &StateDoc, bytes: &[u8]) -> [u8; SUMMARY_LEN] {
    let mut out = [0u8; SUMMARY_LEN];
    out[..8].copy_from_slice(&doc.body.version.to_be_bytes());
    out[8..].copy_from_slice(&state_digest(bytes));
    out
}

/// Sign a site list into canonical state JSON. Shared by tests and the CLI tool.
pub fn sign_state(
    seed: &[u8; 32],
    version: u64,
    mut sites: Vec<Site>,
) -> Result<(StateDoc, Vec<u8>, [u8; PARAMS_LEN]), String> {
    sites.sort_by(|a, b| site_key(a).cmp(&site_key(b)));
    let body = Body { version, sites };
    validate_body(&body)?;
    let keys = freenet_crypto::SigningKeySet::from_seed(seed, &HYBRID_DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    let verifying = keys.verifying_keys();
    let payload = canonical_body_bytes(&body)?;
    let sigs = keys
        .sign(SIGN_DOMAIN, &payload)
        .map_err(|e| format!("{e:?}"))?;
    let doc = StateDoc {
        body,
        keys: hex::encode(verifying.to_bytes()),
        sig: hex::encode(sigs.to_bytes()),
    };
    let bytes = canonical_state_bytes(&doc)?;
    let params = key_set_id(PARAM_DOMAIN, &verifying).map_err(|e| format!("{e:?}"))?;
    Ok((doc, bytes, params))
}

/// Parameters derived from a signing seed's verifying key set.
pub fn params_from_seed(seed: &[u8; 32]) -> Result<[u8; PARAMS_LEN], String> {
    let keys = freenet_crypto::SigningKeySet::from_seed(seed, &HYBRID_DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    let verifying = keys.verifying_keys();
    key_set_id(PARAM_DOMAIN, &verifying).map_err(|e| format!("{e:?}"))
}

#[allow(dead_code)]
struct FreeHopRegistry;

#[contract(update_validates)]
impl ContractInterface for FreeHopRegistry {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = parse_params(&parameters)?;
        parse_valid_state(&params, state.as_ref())?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = parse_params(&parameters)?;
        let mut current_bytes = state.as_ref().to_vec();
        let mut current = parse_valid_state(&params, &current_bytes)?;

        for update in data {
            let incoming_bytes: &[u8] = match &update {
                UpdateData::State(s) => s.as_ref(),
                UpdateData::Delta(d) => d.as_ref(),
                UpdateData::StateAndDelta { state: s, .. } => s.as_ref(),
                _ => return Err(ContractError::InvalidUpdate),
            };
            let incoming = match parse_valid_state(&params, incoming_bytes)? {
                Some(doc) => doc,
                None => continue,
            };
            let incoming_rank = rank(incoming.body.version, incoming_bytes);
            let wins = match &current {
                None => true,
                Some(cur) => incoming_rank > rank(cur.body.version, &current_bytes),
            };
            if wins {
                current_bytes = incoming_bytes.to_vec();
                current = Some(incoming);
            }
        }

        Ok(UpdateModification::valid(State::from(current_bytes)))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let bytes = state.as_ref();
        if bytes.is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        let doc: StateDoc =
            serde_json::from_slice(bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateSummary::from(summarize_doc(&doc, bytes).to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let bytes = state.as_ref();
        if bytes.is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let doc: StateDoc =
            serde_json::from_slice(bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
        let ours = summarize_doc(&doc, bytes);
        let theirs = summary.as_ref();
        if theirs == ours {
            return Ok(StateDelta::from(Vec::new()));
        }
        // Empty or truncated summary means the peer holds nothing (or an older
        // unknown shape): send the full state. Otherwise only the side with the
        // higher rank sends, so reconciliation terminates.
        let send = if theirs.len() != SUMMARY_LEN {
            true
        } else {
            let their_version = u64::from_be_bytes(theirs[..8].try_into().expect("8 bytes"));
            let their_digest: [u8; 32] = theirs[8..].try_into().expect("32 bytes");
            (doc.body.version, state_digest(bytes)) > (their_version, their_digest)
        };
        if send {
            Ok(StateDelta::from(bytes.to_vec()))
        } else {
            Ok(StateDelta::from(Vec::new()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];

    fn site(i: u32) -> Site {
        Site {
            title: format!("Site {i}"),
            snippet: format!("A Freenet site number {i}"),
            tags: vec!["test".into()],
            contract_id: "1111111111111111111111111111111111111111111".into(),
            path: format!("/p{i}"),
        }
    }

    fn params() -> Parameters<'static> {
        Parameters::from(params_from_seed(&SEED).unwrap().to_vec())
    }

    fn state_for(version: u64, sites: Vec<Site>) -> (Vec<u8>, StateDoc) {
        let (doc, bytes, _) = sign_state(&SEED, version, sites).unwrap();
        (bytes, doc)
    }

    fn update(state: &[u8], data: UpdateData<'static>) -> Result<Vec<u8>, ContractError> {
        let res = FreeHopRegistry::update_state(
            params(),
            State::from(state.to_vec()),
            vec![data],
        )?;
        Ok(res.new_state.expect("valid state").into_bytes())
    }

    fn validate(state: &[u8]) -> Result<ValidateResult, ContractError> {
        FreeHopRegistry::validate_state(
            params(),
            State::from(state.to_vec()),
            RelatedContracts::new(),
        )
    }

    #[test]
    fn empty_state_valid_and_accepts_first_update() {
        assert!(validate(b"").is_ok());
        let (a, _) = state_for(1, vec![site(1)]);
        let out = update(b"", UpdateData::State(State::from(a.clone()))).unwrap();
        assert_eq!(out, a);
        assert!(validate(&out).is_ok());
    }

    #[test]
    fn merge_laws() {
        let (a, _) = state_for(1, vec![site(1)]);
        let (b, _) = state_for(2, vec![site(1), site(2)]);
        let (c, _) = state_for(2, vec![site(3)]);
        let merge = |x: &[u8], y: &[u8]| {
            update(x, UpdateData::Delta(StateDelta::from(y.to_vec()))).unwrap()
        };
        for x in [&a[..], &b[..], &c[..], b""] {
            for y in [&a[..], &b[..], &c[..], b""] {
                assert_eq!(merge(x, y), merge(y, x), "commutativity");
                let once = merge(x, y);
                assert_eq!(merge(&once, y), once, "absorption / idempotence");
                assert_eq!(merge(&once, &once), once, "idempotence");
            }
        }
        assert_eq!(
            merge(&merge(&a, &b), &c),
            merge(&a, &merge(&b, &c)),
            "associativity"
        );
    }

    #[test]
    fn tampering_every_signed_field_fails_validation() {
        let (bytes, doc) = state_for(1, vec![site(1)]);
        assert!(validate(&bytes).is_ok());
        // Tamper title, snippet, tags, contract_id, path, version.
        let mut variants = Vec::new();
        let mut d = doc.clone();
        d.body.sites[0].title = "Evil".into();
        variants.push(d);
        let mut d = doc.clone();
        d.body.sites[0].snippet = "Evil".into();
        variants.push(d);
        let mut d = doc.clone();
        d.body.sites[0].tags = vec!["evil".into()];
        variants.push(d);
        let mut d = doc.clone();
        d.body.sites[0].contract_id = "2222222222222222222222222222222222222222222".into();
        variants.push(d);
        let mut d = doc.clone();
        d.body.sites[0].path = "/evil".into();
        variants.push(d);
        let mut d = doc.clone();
        d.body.version = 9;
        variants.push(d);
        for mut d in variants {
            // Re-sort if needed, then serialize (no valid signature).
            let bad = canonical_state_bytes(&d).unwrap();
            assert!(validate(&bad).is_err(), "tampered state must fail");
            d.sig = doc.sig.clone();
        }
    }

    #[test]
    fn wrong_params_fail() {
        let (bytes, _) = state_for(1, vec![site(1)]);
        let wrong = Parameters::from(vec![9u8; 32]);
        assert!(
            FreeHopRegistry::validate_state(
                wrong,
                State::from(bytes),
                RelatedContracts::new()
            )
            .is_err()
        );
    }

    #[test]
    fn summary_and_delta_contract() {
        let (a, _) = state_for(1, vec![site(1)]);
        let (b, _) = state_for(2, vec![site(1), site(2)]);
        let sum_a = FreeHopRegistry::summarize_state(params(), State::from(a.clone()))
            .unwrap()
            .into_bytes();
        let sum_b = FreeHopRegistry::summarize_state(params(), State::from(b.clone()))
            .unwrap()
            .into_bytes();
        assert_eq!(sum_a.len(), SUMMARY_LEN);
        assert!(sum_a.len() * 10 < a.len());
        // Delta to self is empty.
        let self_delta = FreeHopRegistry::get_state_delta(
            params(),
            State::from(a.clone()),
            StateSummary::from(sum_a.clone()),
        )
        .unwrap();
        assert!(self_delta.as_ref().is_empty());
        // Higher sends to lower; lower sends nothing to higher.
        let up = FreeHopRegistry::get_state_delta(
            params(),
            State::from(b.clone()),
            StateSummary::from(sum_a.clone()),
        )
        .unwrap();
        assert_eq!(up.as_ref(), &b[..]);
        let down = FreeHopRegistry::get_state_delta(
            params(),
            State::from(a.clone()),
            StateSummary::from(sum_b.clone()),
        )
        .unwrap();
        assert!(down.as_ref().is_empty());
        // Empty summary gets state.
        let from_empty = FreeHopRegistry::get_state_delta(
            params(),
            State::from(a),
            StateSummary::from(Vec::new()),
        )
        .unwrap();
        assert!(!from_empty.as_ref().is_empty());
    }

    #[test]
    fn canonical_encoding_required() {
        let (bytes, doc) = state_for(1, vec![site(1)]);
        // Pretty-print JSON is valid semantically but not canonical.
        let pretty = serde_json::to_vec_pretty(&doc).unwrap();
        assert_ne!(pretty, bytes);
        assert!(validate(&pretty).is_err());
    }

    #[test]
    fn unsigned_and_unsorted_rejected() {
        let (_, doc) = state_for(1, vec![site(1), site(2)]);
        let mut unsorted = doc.clone();
        unsorted.body.sites.reverse();
        let bytes = canonical_state_bytes(&unsorted).unwrap();
        assert!(validate(&bytes).is_err());
    }

    #[test]
    fn signer_and_verifier_roundtrip_hybrid() {
        use freenet_crypto::AlgId;
        let (doc, _, _) = sign_state(&SEED, 1, vec![site(1)]).unwrap();
        let keys = VerifyingKeySet::from_bytes(&hex::decode(&doc.keys).unwrap()).unwrap();
        let sigs = SignatureSet::from_bytes(&hex::decode(&doc.sig).unwrap()).unwrap();
        // Both Ed25519 and ML-DSA-65 signatures are present and required.
        assert!(keys.get(AlgId::ED25519).is_some());
        assert!(keys.get(AlgId::ML_DSA_65).is_some());
        assert!(sigs.get(AlgId::ED25519).is_some());
        assert!(sigs.get(AlgId::ML_DSA_65).is_some());
    }
}
