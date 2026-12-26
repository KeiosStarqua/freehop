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

    const OTHER_SEED: [u8; 32] = [9u8; 32];

    fn update_batch(state: &[u8], data: Vec<UpdateData<'static>>) -> Result<Vec<u8>, ContractError> {
        let res = FreeHopRegistry::update_state(
            params(),
            State::from(state.to_vec()),
            data,
        )?;
        Ok(res.new_state.expect("valid state").into_bytes())
    }

    fn assert_not_canonical(bytes: &[u8]) {
        let p = params_from_seed(&SEED).unwrap();
        let err = parse_valid_state(&p, bytes).expect_err("expected non-canonical state rejection");
        let text = format!("{err:?}");
        assert!(
            text.contains("not canonically encoded"),
            "expected canonical rejection, got {text}"
        );
    }

    fn assert_parse_error(bytes: &[u8], needle: &str) {
        let p = params_from_seed(&SEED).unwrap();
        let err = parse_valid_state(&p, bytes).expect_err("expected state rejection");
        let text = format!("{err:?}");
        assert!(text.contains(needle), "expected {needle:?} in {text}");
    }

    fn sign_with_algs(
        seed: &[u8; 32],
        algs: &[freenet_crypto::AlgId],
        version: u64,
        sites: Vec<Site>,
    ) -> (StateDoc, Vec<u8>, [u8; PARAMS_LEN]) {
        let body = Body { version, sites };
        validate_body(&body).unwrap();
        let keys = freenet_crypto::SigningKeySet::from_seed(seed, algs).unwrap();
        let verifying = keys.verifying_keys();
        let payload = canonical_body_bytes(&body).unwrap();
        let sigs = keys.sign(SIGN_DOMAIN, &payload).unwrap();
        let doc = StateDoc {
            body,
            keys: hex::encode(verifying.to_bytes()),
            sig: hex::encode(sigs.to_bytes()),
        };
        let bytes = canonical_state_bytes(&doc).unwrap();
        let p = key_set_id(PARAM_DOMAIN, &verifying).unwrap();
        (doc, bytes, p)
    }

    #[test]
    fn validation_bounds_and_edge_cases() {
        let mut s = site(1);

        // Title: 1..=120 bytes, no control characters.
        for bad in [
            String::new(),
            "a".repeat(MAX_TITLE + 1),
            "bad\n".into(),
            "bad\r".into(),
            "bad\t".into(),
            "bad\u{0}".into(),
            "bad\u{7f}".into(),
            "bad\u{85}".into(),
        ] {
            s.title = bad.clone();
            assert!(validate_site(&s).is_err(), "title should reject {bad:?}");
        }
        s.title = "a".repeat(MAX_TITLE);
        assert!(validate_site(&s).is_ok());
        s.title = "Café 日本語".into();
        assert!(validate_site(&s).is_ok());
        s.title = "Site 1".into();

        // Snippet: empty allowed, <= 400 bytes, no control characters.
        s.snippet = String::new();
        assert!(validate_site(&s).is_ok());
        s.snippet = "a".repeat(MAX_SNIPPET);
        assert!(validate_site(&s).is_ok());
        s.snippet = "a".repeat(MAX_SNIPPET + 1);
        assert!(validate_site(&s).is_err());
        s.snippet = "é".repeat(MAX_SNIPPET / 2 + 1);
        assert!(validate_site(&s).is_err());
        s.snippet = "bad\nsnippet".into();
        assert!(validate_site(&s).is_err());
        s.snippet = "A Freenet site".into();

        // Tags: at most 8, each 1..=32 bytes without control characters.
        s.tags = Vec::new();
        assert!(validate_site(&s).is_ok());
        s.tags = (0..MAX_TAGS).map(|i| format!("tag{i}")).collect();
        assert!(validate_site(&s).is_ok());
        s.tags.push("extra".into());
        assert!(validate_site(&s).is_err());
        for bad_tag in [
            String::new(),
            "a".repeat(MAX_TAG + 1),
            "bad\u{0}".into(),
            "bad\n".into(),
            "bad\u{7f}".into(),
        ] {
            s.tags = vec![bad_tag.clone()];
            assert!(validate_site(&s).is_err(), "tag should reject {bad_tag:?}");
        }
        s.tags = vec!["a".repeat(MAX_TAG)];
        assert!(validate_site(&s).is_ok());
        s.tags = vec!["ok".into()];

        // Contract id: 43 or 44 base58 characters (Bitcoin/Freenet alphabet).
        let alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        s.contract_id = alphabet[..43].to_string();
        assert!(validate_site(&s).is_ok());
        s.contract_id = alphabet[..44].to_string();
        assert!(validate_site(&s).is_ok());
        for bad in [String::new(), "1".repeat(42), "1".repeat(45)] {
            s.contract_id = bad;
            assert!(validate_site(&s).is_err());
        }
        for ch in ['0', 'O', 'I', 'l'] {
            let mut id: Vec<char> = std::iter::repeat('1').take(43).collect();
            id[10] = ch;
            s.contract_id = id.into_iter().collect();
            assert!(validate_site(&s).is_err(), "base58 must reject {ch:?}");
        }
        s.contract_id = format!("{} ", "1".repeat(42));
        assert!(validate_site(&s).is_err());
        s.contract_id = "1111111111111111111111111111111111111111111".into();

        // Path: empty or starts with '/', <= 256 bytes, no space/control/backslash/quotes.
        for ok in [
            String::new(),
            "/".into(),
            "/a".into(),
            "/a/b?c=d&e=f".into(),
            format!("/{}", "a".repeat(MAX_PATH - 1)),
        ] {
            s.path = ok.clone();
            assert!(validate_site(&s).is_ok(), "path should accept {ok:?}");
        }
        for bad in [
            "relative".into(),
            " /space".into(),
            "/a b".into(),
            "/a\tb".into(),
            "/a\nb".into(),
            "/a\\b".into(),
            "/a\"b".into(),
            "/a'b".into(),
            "/a\u{0}b".into(),
            format!("/{}", "a".repeat(MAX_PATH)),
        ] {
            s.path = bad.clone();
            assert!(validate_site(&s).is_err(), "path should reject {bad:?}");
        }
        s.path = "/p1".into();

        // Version 0 rejected; version 1 and u64::MAX accepted when otherwise valid.
        assert!(validate_body(&Body { version: 0, sites: vec![site(1)] }).is_err());
        assert!(validate_body(&Body { version: 1, sites: Vec::new() }).is_ok());
        assert!(validate_body(&Body { version: u64::MAX, sites: Vec::new() }).is_ok());

        // Site count bound.
        let many_sites = |n: usize| -> Vec<Site> {
            (0..n)
                .map(|i| {
                    let mut s = site(0);
                    s.path = format!("/p{i:05}");
                    s
                })
                .collect()
        };
        assert!(
            validate_body(&Body { version: 1, sites: many_sites(MAX_SITES) }).is_ok()
        );
        assert!(
            validate_body(&Body { version: 1, sites: many_sites(MAX_SITES + 1) }).is_err()
        );

        // Canonical order by (contract_id, path), and duplicate keys rejected.
        let mk = |contract_id: &str, path: &str, i: u32| {
            let mut s = site(i);
            s.contract_id = contract_id.into();
            s.path = path.into();
            s
        };
        let sorted = vec![
            mk("1111111111111111111111111111111111111111111", "/a", 1),
            mk("1111111111111111111111111111111111111111111", "/b", 2),
            mk("2222222222222222222222222222222222222222222", "/a", 3),
        ];
        assert!(validate_body(&Body { version: 1, sites: sorted.clone() }).is_ok());

        let mut swapped = sorted.clone();
        swapped.swap(1, 2);
        assert!(validate_body(&Body { version: 1, sites: swapped }).is_err());

        let mut reversed = sorted.clone();
        reversed.reverse();
        assert!(validate_body(&Body { version: 1, sites: reversed }).is_err());

        let mut dup = sorted.clone();
        dup[1] = mk("1111111111111111111111111111111111111111111", "/a", 2);
        dup[1].title = "Different content, same key".into();
        assert!(validate_body(&Body { version: 1, sites: dup }).is_err());
    }

    #[test]
    fn canonical_encoding_variants_rejected_and_valid_roundtrip() {
        let p = params_from_seed(&SEED).unwrap();
        let (bytes, doc) = state_for(1, vec![site(1), site(2)]);

        // Canonical round-trip.
        assert_eq!(canonical_state_bytes(&doc).unwrap(), bytes);
        let parsed = parse_valid_state(&p, &bytes).unwrap().unwrap();
        assert_eq!(parsed, doc);
        assert_eq!(canonical_state_bytes(&parsed).unwrap(), bytes);

        let text = String::from_utf8(bytes.clone()).unwrap();
        let mut variants: Vec<(&str, Vec<u8>)> = vec![
            ("pretty", serde_json::to_vec_pretty(&doc).unwrap()),
            ("leading space", format!(" {text}").into_bytes()),
            ("trailing newline", format!("{text}\n").into_bytes()),
            ("trailing crlf", format!("{text}\r\n").into_bytes()),
            ("trailing tab", format!("{text}\t").into_bytes()),
            ("space after first colon", text.replacen(':', ": ", 1).into_bytes()),
            ("space after comma", text.replacen(',', ", ", 1).into_bytes()),
            (
                "newline after first brace",
                format!("{}\n{}", &text[..1], &text[1..]).into_bytes(),
            ),
        ];

        let body = String::from_utf8(canonical_body_bytes(&doc.body).unwrap()).unwrap();
        let keys_json = serde_json::to_string(&doc.keys).unwrap();
        let sig_json = serde_json::to_string(&doc.sig).unwrap();

        let reordered_top = format!(r#"{{"keys":{keys_json},"body":{body},"sig":{sig_json}}}"#);
        variants.push(("top-level field reorder", reordered_top.into_bytes()));

        let reordered_body_fields = format!(
            r#"{{"sites":{},"version":{}}}"#,
            serde_json::to_string(&doc.body.sites).unwrap(),
            doc.body.version
        );
        let reordered_body_state =
            format!(r#"{{"body":{reordered_body_fields},"keys":{keys_json},"sig":{sig_json}}}"#);
        variants.push((
            "body field reorder",
            reordered_body_state.into_bytes(),
        ));

        let first = &doc.body.sites[0];
        let second = &doc.body.sites[1];
        let reordered_site = format!(
            r#"{{"path":{},"contract_id":{},"tags":{},"snippet":{},"title":{}}}"#,
            serde_json::to_string(&first.path).unwrap(),
            serde_json::to_string(&first.contract_id).unwrap(),
            serde_json::to_string(&first.tags).unwrap(),
            serde_json::to_string(&first.snippet).unwrap(),
            serde_json::to_string(&first.title).unwrap(),
        );
        let second_site = serde_json::to_string(second).unwrap();
        let body_with_reordered_site = format!(
            r#"{{"version":{},"sites":[{reordered_site},{second_site}]}}"#,
            doc.body.version
        );
        let state_with_reordered_site = format!(
            r#"{{"body":{body_with_reordered_site},"keys":{keys_json},"sig":{sig_json}}}"#
        );
        variants.push((
            "site field reorder",
            state_with_reordered_site.into_bytes(),
        ));

        for (name, variant) in variants {
            assert_ne!(variant, bytes, "{name} must differ from canonical bytes");
            assert!(
                serde_json::from_slice::<StateDoc>(&variant).is_ok(),
                "{name} should still be valid JSON"
            );
            assert_not_canonical(&variant);
        }
    }

    #[test]
    fn malformed_json_oversized_state_and_unknown_fields_rejected() {
        let p = params_from_seed(&SEED).unwrap();
        let (bytes, _) = state_for(1, vec![site(1)]);

        // Malformed / truncated / trailing garbage JSON.
        for bad in [&b"{"[..], &b"null"[..], &b"[]"[..], &b"not json"[..]] {
            assert!(parse_valid_state(&p, bad).is_err());
            assert!(validate(bad).is_err());
        }
        let half = &bytes[..bytes.len() / 2];
        assert!(parse_valid_state(&p, half).is_err());
        let mut trailing = bytes.clone();
        trailing.extend_from_slice(b"garbage");
        assert!(parse_valid_state(&p, &trailing).is_err());

        // Empty state is the one valid non-document.
        assert_eq!(parse_valid_state(&p, b"").unwrap(), None);
        assert!(validate(b"").is_ok());

        // Oversized state rejected before parsing.
        let huge = vec![b' '; MAX_STATE_BYTES + 1];
        assert!(parse_valid_state(&p, &huge).is_err());

        // Unknown fields rejected at every object level (`deny_unknown_fields`).
        let text = String::from_utf8(bytes).unwrap();
        let state_extra = format!("{},\"extra\":1}}", &text[..text.len() - 1]);
        let body_extra = text.replacen("\"body\":{", "\"body\":{\"extra\":1,", 1);
        let site_extra = text.replacen("\"sites\":[{", "\"sites\":[{\"extra\":1,", 1);
        assert_ne!(body_extra, text);
        assert_ne!(site_extra, text);
        for extra in [state_extra, body_extra, site_extra] {
            assert!(serde_json::from_slice::<StateDoc>(extra.as_bytes()).is_err());
            assert!(parse_valid_state(&p, extra.as_bytes()).is_err());
            assert!(validate(extra.as_bytes()).is_err());
        }
    }

    #[test]
    fn tampering_every_signed_field_and_encoding_fails() {
        let p = params_from_seed(&SEED).unwrap();
        let (bytes, doc) = state_for(1, vec![site(1), site(2)]);
        assert!(parse_valid_state(&p, &bytes).unwrap().is_some());

        // Tamper every signed body field while keeping the doc otherwise valid.
        let mut variants: Vec<(&str, StateDoc)> = Vec::new();
        let mut d = doc.clone();
        d.body.sites[0].title = "Evil".into();
        variants.push(("title", d));
        let mut d = doc.clone();
        d.body.sites[0].snippet = "Evil".into();
        variants.push(("snippet", d));
        let mut d = doc.clone();
        d.body.sites[0].tags = vec!["evil".into()];
        variants.push(("tags", d));
        let mut d = doc.clone();
        for s in &mut d.body.sites {
            s.contract_id = "2222222222222222222222222222222222222222222".into();
        }
        variants.push(("contract_id", d));
        let mut d = doc.clone();
        d.body.sites[0].path = "/q1".into();
        d.body.sites[1].path = "/q2".into();
        variants.push(("path", d));
        let mut d = doc.clone();
        d.body.version = 2;
        variants.push(("version", d));
        let mut d = doc.clone();
        d.body.sites.pop();
        variants.push(("sites remove", d));
        let mut d = doc.clone();
        d.body.sites.push(site(3));
        variants.push(("sites add", d));
        let mut d = doc.clone();
        d.body.sites.clear();
        variants.push(("sites empty", d));

        for (name, variant) in variants {
            let tampered = canonical_state_bytes(&variant).unwrap();
            assert_ne!(tampered, bytes, "tampering {name} must change bytes");
            assert_parse_error(&tampered, "invalid signature");
        }

        // Tamper the keys field: another valid key set, malformed hex, or truncated.
        let (other_doc, _, other_params) = sign_state(&OTHER_SEED, 1, vec![site(1)]).unwrap();
        assert_ne!(other_params, p);
        let mut d = doc.clone();
        d.keys = other_doc.keys.clone();
        let bad = canonical_state_bytes(&d).unwrap();
        assert_parse_error(&bad, "does not match contract parameters");

        for bad_keys in [
            String::new(),
            "zz".into(),
            "00".into(),
            doc.keys[..doc.keys.len() - 1].to_string(),
            format!("{}g", &doc.keys[..doc.keys.len() - 1]),
        ] {
            let mut d = doc.clone();
            d.keys = bad_keys.clone();
            let bad = canonical_state_bytes(&d).unwrap();
            assert!(
                parse_valid_state(&p, &bad).is_err(),
                "malformed keys encoding {bad_keys:?} must fail"
            );
        }

        // Tamper the sig field: valid signature from another payload, another key,
        // mutated bytes, malformed hex, truncated.
        let (_, other_same_seed) = state_for(1, vec![site(3)]);
        let mut d = doc.clone();
        d.sig = other_same_seed.sig.clone();
        let bad = canonical_state_bytes(&d).unwrap();
        assert_parse_error(&bad, "invalid signature");

        let other_seed_doc = state_for_with_seed(&OTHER_SEED, 1, vec![site(1)]).0;
        let mut d = doc.clone();
        d.sig = other_seed_doc.sig.clone();
        let bad = canonical_state_bytes(&d).unwrap();
        assert!(parse_valid_state(&p, &bad).is_err());

        let mut sig_chars: Vec<char> = doc.sig.chars().collect();
        let mid = sig_chars.len() / 2;
        sig_chars[mid] = if sig_chars[mid] == '0' { '1' } else { '0' };
        let mut d = doc.clone();
        d.sig = sig_chars.into_iter().collect();
        let bad = canonical_state_bytes(&d).unwrap();
        assert!(parse_valid_state(&p, &bad).is_err());

        for bad_sig in [
            String::new(),
            "zz".into(),
            "00".into(),
            doc.sig[..doc.sig.len() - 1].to_string(),
            format!("{}g", &doc.sig[..doc.sig.len() - 1]),
        ] {
            let mut d = doc.clone();
            d.sig = bad_sig.clone();
            let bad = canonical_state_bytes(&d).unwrap();
            assert!(
                parse_valid_state(&p, &bad).is_err(),
                "malformed sig encoding {bad_sig:?} must fail"
            );
        }
    }

    fn state_for_with_seed(seed: &[u8; 32], version: u64, sites: Vec<Site>) -> (StateDoc, Vec<u8>) {
        let (doc, bytes, _) = sign_state(seed, version, sites).unwrap();
        (doc, bytes)
    }

    #[test]
    fn wrong_parameters_and_key_set_mismatch_fail() {
        let p = params_from_seed(&SEED).unwrap();
        let (bytes, _) = state_for(1, vec![site(1)]);
        let other = params_from_seed(&OTHER_SEED).unwrap();
        assert_ne!(p, other);

        for bad in [
            vec![9u8; 32],
            Vec::new(),
            vec![0u8; 31],
            vec![0u8; 33],
            other.to_vec(),
        ] {
            assert!(
                FreeHopRegistry::validate_state(
                    Parameters::from(bad.clone()),
                    State::from(bytes.clone()),
                    RelatedContracts::new()
                )
                .is_err(),
                "validate_state must reject parameters of len {}",
                bad.len()
            );
        }
        assert!(parse_params(&Parameters::from(vec![0u8; 31])).is_err());
        assert!(parse_params(&Parameters::from(vec![0u8; 33])).is_err());
        assert!(parse_params(&Parameters::from(Vec::<u8>::new())).is_err());
        assert_eq!(parse_params(&Parameters::from(p.to_vec())).unwrap(), p);

        // update_state rejects wrong key parameters too.
        assert!(
            FreeHopRegistry::update_state(
                Parameters::from(vec![9u8; 32]),
                State::from(Vec::<u8>::new()),
                vec![UpdateData::State(State::from(bytes.clone()))],
            )
            .is_err()
        );
        assert!(
            FreeHopRegistry::update_state(
                Parameters::from(vec![0u8; 31]),
                State::from(Vec::<u8>::new()),
                vec![UpdateData::State(State::from(bytes))],
            )
            .is_err()
        );

        // A validly signed state for another key set fails against our params,
        // while passing against its own parameters.
        let (_, other_bytes, other_p) = sign_state(&OTHER_SEED, 1, vec![site(1)]).unwrap();
        assert!(parse_valid_state(&other_p, &other_bytes).unwrap().is_some());
        let err = parse_valid_state(&p, &other_bytes).unwrap_err();
        assert!(format!("{err:?}").contains("does not match contract parameters"));
    }

    #[test]
    fn hybrid_signature_requires_both_algorithms() {
        use freenet_crypto::AlgId;
        let p = params_from_seed(&SEED).unwrap();
        let (_, doc) = state_for(1, vec![site(1)]);
        let keys = VerifyingKeySet::from_bytes(&hex::decode(&doc.keys).unwrap()).unwrap();
        let sigs = SignatureSet::from_bytes(&hex::decode(&doc.sig).unwrap()).unwrap();
        assert_eq!(keys.keys().len(), 2);
        assert_eq!(sigs.signatures().len(), 2);

        // Stripping either required signature must fail verification.
        for removed in [AlgId::ED25519, AlgId::ML_DSA_65] {
            let kept: Vec<_> = sigs
                .signatures()
                .iter()
                .filter(|s| s.alg() != removed)
                .cloned()
                .collect();
            let stripped = SignatureSet::new(kept).unwrap();
            assert_eq!(stripped.signatures().len(), 1);
            let mut d = doc.clone();
            d.sig = hex::encode(stripped.to_bytes());
            let bad = canonical_state_bytes(&d).unwrap();
            assert!(
                parse_valid_state(&p, &bad).is_err(),
                "state missing {removed:?} signature must fail"
            );
        }

        // Even with matching parameters for its own single-key set, a state
        // signed by only one algorithm must be rejected.
        for algs in [
            vec![AlgId::ED25519],
            vec![AlgId::ML_DSA_65],
        ] {
            let (_, single_bytes, single_p) =
                sign_with_algs(&SEED, &algs, 1, vec![site(1)]);
            assert_ne!(single_p, p);
            assert!(
                parse_valid_state(&single_p, &single_bytes).is_err(),
                "single-algorithm state {algs:?} must be rejected"
            );
        }
    }

    #[test]
    fn update_rejects_invalid_incoming_and_bad_inputs() {
        let (valid_bytes, doc) = state_for(1, vec![site(1)]);

        let mut tampered_doc = doc.clone();
        tampered_doc.body.sites[0].title = "Evil".into();
        let tampered = canonical_state_bytes(&tampered_doc).unwrap();
        let pretty = serde_json::to_vec_pretty(&doc).unwrap();
        let mut trailing = valid_bytes.clone();
        trailing.push(b'\n');
        let mut v0_doc = doc.clone();
        v0_doc.body.version = 0;
        let version_zero = canonical_state_bytes(&v0_doc).unwrap();
        let (_, other_key) = state_for_with_seed(&OTHER_SEED, 1, vec![site(1)]);

        let bad_incoming: Vec<(&str, Vec<u8>)> = vec![
            ("tampered body", tampered),
            ("pretty encoding", pretty),
            ("trailing newline", trailing),
            ("version zero", version_zero),
            ("malformed json", b"{not json".to_vec()),
            ("other key set", other_key),
        ];
        for (name, bad) in bad_incoming {
            assert!(
                FreeHopRegistry::update_state(
                    params(),
                    State::from(Vec::<u8>::new()),
                    vec![UpdateData::State(State::from(bad))],
                )
                .is_err(),
                "update from empty must reject {name}"
            );
        }

        // Invalid incoming fails even when current state is valid.
        assert!(
            FreeHopRegistry::update_state(
                params(),
                State::from(valid_bytes.clone()),
                vec![UpdateData::State(State::from(
                    b"{\"not\":\"valid\"}".to_vec()
                ))],
            )
            .is_err()
        );
        assert!(
            FreeHopRegistry::update_state(
                params(),
                State::from(valid_bytes.clone()),
                vec![UpdateData::State(State::from(b"1".to_vec()))],
            )
            .is_err()
        );

        // Invalid current state also fails rather than being silently replaced.
        assert!(
            FreeHopRegistry::update_state(
                params(),
                State::from(b"not json".to_vec()),
                vec![UpdateData::State(State::from(valid_bytes.clone()))],
            )
            .is_err()
        );

        // Empty incoming state is ignored (still returns the valid current state).
        let out = FreeHopRegistry::update_state(
            params(),
            State::from(valid_bytes.clone()),
            vec![UpdateData::State(State::from(Vec::<u8>::new()))],
        )
        .unwrap()
        .new_state
        .unwrap()
        .into_bytes();
        assert_eq!(out, valid_bytes);

        let mut tampered_doc = doc.clone();
        tampered_doc.body.sites[0].snippet = "Evil".into();
        let tampered = canonical_state_bytes(&tampered_doc).unwrap();
        assert!(
            update_batch(
                b"",
                vec![
                    UpdateData::State(State::from(valid_bytes)),
                    UpdateData::State(State::from(tampered)),
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn update_version_order_tie_and_batch_laws() {
        let (a, doc_a) = state_for(1, vec![site(1)]);
        let (b, _) = state_for(2, vec![site(1), site(2)]);
        let (c, _) = state_for(2, vec![site(3)]);
        let (d, _) = state_for(3, vec![]);

        // Newer version wins; older version is ignored; same state is idempotent.
        assert_eq!(
            update(&a, UpdateData::State(State::from(b.clone()))).unwrap(),
            b
        );
        assert_eq!(
            update(&b, UpdateData::State(State::from(a.clone()))).unwrap(),
            b
        );
        assert_eq!(
            update(&a, UpdateData::State(State::from(a.clone()))).unwrap(),
            a
        );

        // Same-version tie broken deterministically by state digest, commutative.
        let rb = rank(2, &b);
        let rc = rank(2, &c);
        assert_ne!(rb, rc);
        let expected = if rb > rc { b.clone() } else { c.clone() };
        let bc = update(&b, UpdateData::State(State::from(c.clone()))).unwrap();
        let cb = update(&c, UpdateData::State(State::from(b.clone()))).unwrap();
        assert_eq!(bc, expected);
        assert_eq!(cb, expected);
        assert_eq!(bc, cb);

        // Multi-update batch: order-independent, deduplicated, accepts State/Delta/StateAndDelta,
        // and rejects an invalid member even after valid members.
        let batch = |order: &[&[u8]]| -> Result<Vec<u8>, ContractError> {
            update_batch(
                b"",
                order
                    .iter()
                    .map(|s| UpdateData::State(State::from(s.to_vec())))
                    .collect(),
            )
        };
        assert_eq!(batch(&[&a, &c, &b, &a, &d]).unwrap(), d);
        assert_eq!(batch(&[&d, &b, &a, &c, &a]).unwrap(), d);
        assert_eq!(batch(&[&d, &d, &d]).unwrap(), d);
        let empty_batch: &[&[u8]] = &[];
        assert_eq!(batch(empty_batch).unwrap(), Vec::<u8>::new());

        let mixed = update_batch(
            b"",
            vec![
                UpdateData::State(State::from(a.clone())),
                UpdateData::Delta(StateDelta::from(c.clone())),
                UpdateData::StateAndDelta {
                    state: State::from(b.clone()),
                    delta: StateDelta::from(Vec::<u8>::new()),
                },
                UpdateData::State(State::from(a.clone())),
                UpdateData::State(State::from(d.clone())),
            ],
        )
        .unwrap();
        assert_eq!(mixed, d);

        // StateAndDelta takes the state component, ignoring its delta.
        let sad = update_batch(
            b"",
            vec![UpdateData::StateAndDelta {
                state: State::from(b.clone()),
                delta: StateDelta::from(a.clone()),
            }],
        )
        .unwrap();
        assert_eq!(sad, b);

        // Invalid member after valid ones fails validation.
        let mut tampered_doc = doc_a;
        tampered_doc.body.sites[0].title = "Evil".into();
        let tampered = canonical_state_bytes(&tampered_doc).unwrap();
        assert!(
            update_batch(
                b"",
                vec![
                    UpdateData::State(State::from(d)),
                    UpdateData::State(State::from(tampered)),
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn merge_laws_across_versions_ties_and_deletions() {
        let (a, _) = state_for(1, vec![site(1)]);
        let (b, _) = state_for(2, vec![site(1), site(2)]);
        let (c, _) = state_for(2, vec![site(3)]);
        let (d, _) = state_for(3, vec![]);
        let states: Vec<Vec<u8>> = vec![Vec::new(), a, b, c, d];

        let merge = |x: &[u8], y: &[u8]| {
            update(x, UpdateData::Delta(StateDelta::from(y.to_vec()))).unwrap()
        };

        // Compute the 5x5 merge table; each entry must be the rank-max of its inputs.
        let mut table: Vec<Vec<Vec<u8>>> = Vec::new();
        for x in &states {
            let mut row = Vec::new();
            for y in &states {
                let merged = merge(x, y);
                let expected = match (x.is_empty(), y.is_empty()) {
                    (true, true) => Vec::new(),
                    (true, false) => y.clone(),
                    (false, true) => x.clone(),
                    (false, false) => {
                        let dx = parse_doc_version_and_bytes(x);
                        let dy = parse_doc_version_and_bytes(y);
                        if rank(dx.0, dx.1) > rank(dy.0, dy.1) {
                            x.clone()
                        } else {
                            y.clone()
                        }
                    }
                };
                assert_eq!(merged, expected, "merge must return the rank-max input");
                row.push(merged);
            }
            table.push(row);
        }

        // Commutativity: the whole table is symmetric.
        for i in 0..states.len() {
            for j in 0..states.len() {
                assert_eq!(table[i][j], table[j][i], "commutativity for ({i},{j})");
            }
        }

        // Idempotence and absorption (x merge x == x, (x merge y) merge y == x merge y).
        for i in 0..states.len() {
            assert_eq!(merge(&states[i], &states[i]), states[i], "idempotence");
        }
        for (i, j) in [(1, 3), (2, 3), (3, 4), (1, 4)] {
            let once = &table[i][j];
            assert_eq!(&merge(once, &states[j]), once, "absorption ({i},{j})");
        }

        // Associativity on representative triples with versions, tie, and deletion.
        for (i, j, k) in [(1, 2, 3), (2, 3, 4), (1, 3, 4)] {
            let left = merge(&merge(&states[i], &states[j]), &states[k]);
            let right = merge(&states[i], &merge(&states[j], &states[k]));
            assert_eq!(left, right, "associativity for ({i},{j},{k})");
        }
    }

    fn parse_doc_version_and_bytes(bytes: &[u8]) -> (u64, &[u8]) {
        let doc: StateDoc = serde_json::from_slice(bytes).unwrap();
        (doc.body.version, bytes)
    }

    #[test]
    fn summary_is_deterministic_40_bytes_and_delta_fallback() {
        let (a, doc_a) = state_for(1, vec![site(1)]);
        let (b, doc_b) = state_for(2, vec![site(1), site(2)]);
        let (tie, _) = state_for(2, vec![site(3)]);

        let sum_a1 = FreeHopRegistry::summarize_state(params(), State::from(a.clone()))
            .unwrap()
            .into_bytes();
        let sum_a2 = FreeHopRegistry::summarize_state(params(), State::from(a.clone()))
            .unwrap()
            .into_bytes();
        assert_eq!(sum_a1, sum_a2, "summary must be deterministic");
        assert_eq!(sum_a1.len(), SUMMARY_LEN);
        assert_eq!(SUMMARY_LEN, 40);
        assert_eq!(&sum_a1[..8], &doc_a.body.version.to_be_bytes());
        assert_eq!(&sum_a1[8..], &state_digest(&a));
        let (v, digest) = rank(doc_a.body.version, &a);
        let mut expected = Vec::new();
        expected.extend_from_slice(&v.to_be_bytes());
        expected.extend_from_slice(&digest);
        assert_eq!(sum_a1, expected);
        assert!(SUMMARY_LEN < a.len(), "summary must be smaller than state");

        let sum_b = FreeHopRegistry::summarize_state(params(), State::from(b.clone()))
            .unwrap()
            .into_bytes();
        len_assert_summary(&sum_b);
        let sum_tie = FreeHopRegistry::summarize_state(params(), State::from(tie.clone()))
            .unwrap()
            .into_bytes();
        len_assert_summary(&sum_tie);
        assert_eq!(&sum_b[..8], &doc_b.body.version.to_be_bytes());
        assert_eq!(&sum_b[..8], &sum_tie[..8]);
        assert_ne!(sum_b, sum_tie);
        assert_ne!(sum_b, sum_a1);

        // Empty state has empty summary and never sends a delta.
        let sum_empty = FreeHopRegistry::summarize_state(params(), State::from(Vec::<u8>::new()))
            .unwrap()
            .into_bytes();
        assert!(sum_empty.is_empty());
        for summary in [Vec::<u8>::new(), sum_a1.clone(), sum_b.clone()] {
            let delta = FreeHopRegistry::get_state_delta(
                params(),
                State::from(Vec::<u8>::new()),
                StateSummary::from(summary),
            )
            .unwrap();
            assert!(delta.as_ref().is_empty());
        }

        // Equal summaries produce no delta.
        for (state, sum) in [(&a[..], &sum_a1[..]), (&b[..], &sum_b[..])] {
            let delta = FreeHopRegistry::get_state_delta(
                params(),
                State::from(state.to_vec()),
                StateSummary::from(sum.to_vec()),
            )
            .unwrap();
            assert!(delta.as_ref().is_empty());
        }

        // Truncated, empty, or wrong-length summaries fall back to sending full state.
        let mut malformed_summaries: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0u8; 1],
            vec![0u8; 8],
            sum_a1[..SUMMARY_LEN - 1].to_vec(),
            sum_a1[..8].to_vec(),
            vec![0u8; SUMMARY_LEN + 1],
            vec![0xFF; 39],
            vec![0u8; SUMMARY_LEN],
        ];
        malformed_summaries.push(vec![0xAA; 100]);
        for summary in malformed_summaries {
            let delta = FreeHopRegistry::get_state_delta(
                params(),
                State::from(a.clone()),
                StateSummary::from(summary.clone()),
            )
            .unwrap();
            assert_eq!(
                delta.as_ref(),
                &a[..],
                "summary len {} must fall back to full state",
                summary.len()
            );
        }

        // Older summary: higher state sends; newer/higher summary: lower state is silent.
        let up = FreeHopRegistry::get_state_delta(
            params(),
            State::from(b.clone()),
            StateSummary::from(sum_a1.clone()),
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

        // Same-version tie: only the higher-ranked state sends its full state.
        let rb = rank(2, &b);
        let rt = rank(2, &tie);
        assert_ne!(rb, rt);
        let from_b = FreeHopRegistry::get_state_delta(
            params(),
            State::from(b.clone()),
            StateSummary::from(sum_tie.clone()),
        )
        .unwrap();
        let from_tie = FreeHopRegistry::get_state_delta(
            params(),
            State::from(tie.clone()),
            StateSummary::from(sum_b.clone()),
        )
        .unwrap();
        if rb > rt {
            assert_eq!(from_b.as_ref(), &b[..]);
            assert!(from_tie.as_ref().is_empty());
        } else {
            assert!(from_b.as_ref().is_empty());
            assert_eq!(from_tie.as_ref(), &tie[..]);
        }
    }

    fn len_assert_summary(sum: &[u8]) {
        assert_eq!(sum.len(), SUMMARY_LEN);
    }

    #[test]
    fn sign_state_sorts_and_rejects_invalid_before_signing() {
        let seed_p = params_from_seed(&SEED).unwrap();
        assert!(sign_state(&SEED, 0, vec![site(1)]).is_err());

        let mut bad_title = site(1);
        bad_title.title = String::new();
        assert!(sign_state(&SEED, 1, vec![bad_title]).is_err());

        let mut bad_path = site(1);
        bad_path.path = "no-leading-slash".into();
        assert!(sign_state(&SEED, 1, vec![bad_path]).is_err());

        let mut bad_id = site(1);
        bad_id.contract_id = "0OIl".into();
        assert!(sign_state(&SEED, 1, vec![bad_id]).is_err());

        let mut too_many_tags = site(1);
        too_many_tags.tags = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert!(sign_state(&SEED, 1, vec![too_many_tags]).is_err());

        assert!(sign_state(&SEED, 1, vec![site(1), site(1)]).is_err());

        let too_many_sites: Vec<Site> = (0..=MAX_SITES)
            .map(|i| {
                let mut s = site(0);
                s.path = format!("/p{i:05}");
                s
            })
            .collect();
        assert!(sign_state(&SEED, 1, too_many_sites).is_err());

        // Unsorted input is sorted by (contract_id, path) before signing and
        // produces the same deterministic bytes as pre-sorted input.
        let (sorted_doc, bytes, returned_p) =
            sign_state(&SEED, 1, vec![site(3), site(1), site(2)]).unwrap();
        assert_eq!(returned_p, seed_p);
        let paths: Vec<&str> = sorted_doc.body.sites.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["/p1", "/p2", "/p3"]);
        let (sorted_doc2, bytes_sorted, _) =
            sign_state(&SEED, 1, vec![site(1), site(2), site(3)]).unwrap();
        assert_eq!(bytes, bytes_sorted);
        assert_eq!(sorted_doc.body.sites, sorted_doc2.body.sites);
        assert_eq!(parse_valid_state(&seed_p, &bytes).unwrap().unwrap(), sorted_doc);
    }
}
