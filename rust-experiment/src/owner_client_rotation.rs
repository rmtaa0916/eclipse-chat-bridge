//! Public-data-only client key replacement review and verification.
//! Reuse the existing server/owner signer and exact typed parity scope.
//! The caller MUST already have verified the current signed generation and
//! its trusted scope digest and owner/server pin. This module performs no
//! activation, authority write, process restart, enrollment or key storage.
//! An activation transaction must separately consume the prior generation
//! witness/nonce exactly once, rebind V3 and session pins, and preserve history.
use crate::{owner_client_rotation_shape::validate_single_provider_replacement, tunnel_discovery};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_SCOPE: usize = 64 * 1024;
const REVIEW_TTL: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { Malformed, Scope, Pin, Signature, Expired }
type R<T> = Result<T, Error>;

// These field orderings match the existing typed ParityPolicy serialization
// at the pinned authenticated client/source checkpoint.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    provider: String,
    client_public_key: String,
    root_alias: String,
    profile_digest: Option<String>,
    actions: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisteredBinding {
    provider: String,
    root_alias: String,
    profile_digest: String,
    recipe_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipe_id: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityBinding { provider: String, root_alias: String, capability_id: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityScope { policy_digest: String, bindings: Vec<CapabilityBinding> }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisteredOnly {
    registry_digest: String,
    recipes: Vec<RegisteredBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    historical_status_recipes: Vec<RegisteredBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    historical_capability_scopes: Vec<CapabilityScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capability_scope: Option<CapabilityScope>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParityPolicy {
    schema_version: u8,
    route_digest: String,
    root_policy_digest: String,
    issued_at: u64,
    expires_at: u64,
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registered_only: Option<RegisteredOnly>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub schema_version: u8,
    pub provider: String,
    pub prior_generation_digest: String,
    pub prior_scope_digest: String,
    pub successor_scope_digest: String,
    pub prior_client_public_key: String,
    pub replacement_client_public_key: String,
    pub server_public_key: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
}
#[derive(Debug, Clone)]
pub struct Replacement {
    pub review: Review,
    /// Exact typed scope successor, not installed.
    pub successor_scope: Value,
}

fn sha(raw: &[u8]) -> String { format!("{:x}", Sha256::digest(raw)) }
fn digest(s: &str) -> R<()> {
    tunnel_discovery::bytes::<32>(s).map_err(|_| Error::Malformed)?;
    Ok(())
}
fn valid_pin(s: &str) -> R<()> {
    digest(s)?;
    if s.bytes().all(|b| b == b'0') { Err(Error::Pin) } else { Ok(()) }
}
fn canonical<T: Serialize>(v: &T) -> R<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Malformed)
}
fn message(domain: &str, review: &Review) -> R<Vec<u8>> {
    let mut v = format!("{domain}\n").into_bytes();
    v.extend(canonical(review)?);
    v.push(b'\n');
    Ok(v)
}

/// Trusted inputs come from the already verified current generation, NOT from
/// a prospective client or an unauthenticated discovery response.
pub fn prepare(
    old_scope: &Value,
    trusted_old_digest: &str,
    trusted_generation_digest: &str,
    trusted_server_pin: &str,
    provider: &str,
    replacement_pin: &str,
    nonce: &str,
    now: u64,
) -> R<Replacement> {
    digest(trusted_old_digest)?;
    digest(trusted_generation_digest)?;
    valid_pin(trusted_server_pin)?;
    valid_pin(replacement_pin)?;
    valid_pin(nonce)?;
    if !matches!(provider, "chatgpt" | "gemini") { return Err(Error::Scope); }
    if canonical(old_scope)?.len() > MAX_SCOPE { return Err(Error::Malformed); }
    let old: ParityPolicy = serde_json::from_value(old_scope.clone()).map_err(|_| Error::Malformed)?;
    if old.schema_version != 2 || old.issued_at > now || old.expires_at <= now {
        return Err(Error::Expired);
    }
    if sha(&canonical(&old)?) != trusted_old_digest { return Err(Error::Scope); }
    let prior_pin = old.rules.iter().find(|r| r.provider == provider)
        .ok_or(Error::Scope)?.client_public_key.clone();
    valid_pin(&prior_pin)?;
    if replacement_pin == prior_pin || replacement_pin == trusted_server_pin {
        return Err(Error::Pin);
    }
    let mut next = old;
    for rule in &mut next.rules {
        if rule.provider == provider { rule.client_public_key = replacement_pin.into(); }
    }
    let successor_scope = serde_json::to_value(&next).map_err(|_| Error::Malformed)?;
    // Reuse prior reviewed shape guard: no rights, roots, mode, profiles,
    // recipe, capability, historical data or expiry changed.
    validate_single_provider_replacement(
        old_scope, &successor_scope, provider, &prior_pin, replacement_pin, now,
    ).map_err(|_| Error::Scope)?;
    let review = Review {
        schema_version: 1,
        provider: provider.into(),
        prior_generation_digest: trusted_generation_digest.into(),
        prior_scope_digest: trusted_old_digest.into(),
        successor_scope_digest: sha(&canonical(&next)?),
        prior_client_public_key: prior_pin,
        replacement_client_public_key: replacement_pin.into(),
        server_public_key: trusted_server_pin.into(),
        nonce: nonce.into(),
        issued_at: now,
        expires_at: next.expires_at.min(now.saturating_add(REVIEW_TTL)),
    };
    Ok(Replacement { review, successor_scope })
}

/// Prospective client proves possession locally. No private key is exported.
pub fn sign_client_proof(key: &Ed25519KeyPair, review: &Review) -> R<String> {
    if tunnel_discovery::public_key(key) != review.replacement_client_public_key {
        return Err(Error::Pin);
    }
    Ok(key.sign(&message("ECLIPSE_CLIENT_REPLACEMENT_PROOF_V1", review)?)
        .as_ref().iter().map(|b| format!("{b:02x}")).collect())
}
fn verify_signature(public: &str, raw: &[u8], signature: &str) -> R<()> {
    let key = tunnel_discovery::bytes::<32>(public).map_err(|_| Error::Pin)?;
    let signature = tunnel_discovery::bytes::<64>(signature).map_err(|_| Error::Signature)?;
    UnparsedPublicKey::new(&ED25519, key).verify(raw, &signature).map_err(|_| Error::Signature)
}
/// Bytes for the existing OWNER-LOCAL review/signing entrypoint. This function
/// does not sign. Only the owner's exact approval of this review can authorize
/// a later generation transition.
pub fn owner_review_message(review: &Review, client_proof: &str) -> R<Vec<u8>> {
    let raw = message("ECLIPSE_CLIENT_REPLACEMENT_PROOF_V1", review)?;
    verify_signature(&review.replacement_client_public_key, &raw, client_proof)?;
    let mut v = message("ECLIPSE_CLIENT_REPLACEMENT_OWNER_REVIEW_V1", review)?;
    v.extend(client_proof.as_bytes());
    v.push(b'\n');
    Ok(v)
}

/// Recompute the exact candidate against current trusted state and verify both
/// signatures. No stored review or caller-provided successor can grant rights.
pub fn verify_replacement(
    old_scope: &Value, trusted_old_digest: &str, trusted_generation_digest: &str,
    trusted_server_pin: &str, review: &Review, client_proof: &str,
    owner_signature: &str, now: u64,
) -> R<Replacement> {
    if now < review.issued_at || now >= review.expires_at { return Err(Error::Expired); }
    let expected = prepare(old_scope, trusted_old_digest, trusted_generation_digest,
        trusted_server_pin, &review.provider, &review.replacement_client_public_key,
        &review.nonce, review.issued_at)?;
    if &expected.review != review { return Err(Error::Scope); }
    verify_signature(trusted_server_pin, &owner_review_message(review, client_proof)?, owner_signature)?;
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn key(n: u8) -> Ed25519KeyPair { Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap() }
    fn pin(n: u8) -> String { tunnel_discovery::public_key(&key(n)) }
    fn scope() -> (Value, String) {
        let v = json!({"schema_version":2,"route_digest":"a".repeat(64),"root_policy_digest":"b".repeat(64),
            "issued_at":1,"expires_at":1000,"rules":[
                {"provider":"chatgpt","client_public_key":pin(1),"root_alias":"fixture-root","profile_digest":null,"actions":["run_capability"]},
                {"provider":"gemini","client_public_key":pin(2),"root_alias":"fixture-root","profile_digest":null,"actions":["run_capability"]}],
            "registered_only":{"registry_digest":"c".repeat(64),"recipes":[],"capability_scope":{"policy_digest":"d".repeat(64),
                "bindings":[{"provider":"chatgpt","root_alias":"fixture-root","capability_id":"fixture-root-list"}]}}});
        let typed: ParityPolicy = serde_json::from_value(v).unwrap();
        let digest=sha(&canonical(&typed).unwrap());
        (serde_json::to_value(typed).unwrap(),digest)
    }
    fn fixture() -> (Value,String,Replacement,String,String) {
        let (old,d)=scope();
        let p=prepare(&old,&d,&"e".repeat(64),&pin(3),"chatgpt",&pin(4),&"f".repeat(64),100).unwrap();
        let pop=sign_client_proof(&key(4),&p.review).unwrap();
        let owner=key(3).sign(&owner_review_message(&p.review,&pop).unwrap()).as_ref().iter()
            .map(|x|format!("{x:02x}")).collect();
        (old,d,p,pop,owner)
    }
    #[test]
    fn exact_same_rights_owner_review_and_new_key_proof() {
        let (old,d,p,pop,sig)=fixture();
        let v=verify_replacement(&old,&d,&"e".repeat(64),&pin(3),&p.review,&pop,&sig,101).unwrap();
        assert_eq!(v.successor_scope["rules"][0]["client_public_key"],pin(4));
        assert_eq!(v.successor_scope["rules"][1],old["rules"][1]);
        assert_eq!(v.successor_scope["registered_only"],old["registered_only"]);
        assert_eq!(v.successor_scope["expires_at"],old["expires_at"]);
    }
    #[test]
    fn rejects_wrong_signer_wrong_generation_expiry_and_broadened_review() {
        let (old,d,p,pop,sig)=fixture();
        assert!(sign_client_proof(&key(2),&p.review).is_err());
        assert!(verify_replacement(&old,&d,&"0".repeat(64),&pin(3),&p.review,&pop,&sig,101).is_err());
        assert!(verify_replacement(&old,&d,&"e".repeat(64),&pin(3),&p.review,&pop,&sig,p.review.expires_at).is_err());
        let mut bad=p.review.clone();bad.successor_scope_digest="0".repeat(64);
        assert!(verify_replacement(&old,&d,&"e".repeat(64),&pin(3),&bad,&pop,&sig,101).is_err());
        assert!(verify_replacement(&old,&d,&"e".repeat(64),&pin(3),&p.review,&pop,&"0".repeat(128),101).is_err());
    }
    #[test]
    fn no_cross_provider_or_server_key_reuse() {
        let (old,d)=scope();
        for replacement in [pin(1),pin(2),pin(3)] {
            assert!(prepare(&old,&d,&"e".repeat(64),&pin(3),"chatgpt",&replacement,&"f".repeat(64),100).is_err());
        }
    }
}
