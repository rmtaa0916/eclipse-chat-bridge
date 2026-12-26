//! Standalone specification prototype for an additive HTTPS client identity transition.
//! Deliberately NOT linked into production. Keys are public Ed25519 pins, never secrets.
//! Caller must authenticate the owner decision and proof-of-possession cryptographically,
//! bind both to the exact old/new scope digests, and atomically persist the transition.
//! This module models the authorization invariant; it does not implement that ceremony.
use std::collections::{BTreeMap, BTreeSet};

const MAX_IDENTITIES: usize = 8;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Provider { ChatGpt, Gemini }
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Client { provider: Provider, public_pin: [u8; 32] }
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Scope { root: String, profile: Option<String>, selector: String }
type Grants = BTreeSet<Scope>;
type Registry = BTreeMap<Client, Grants>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal { Invalid, Capacity, Duplicate, UnknownSponsor, Expansion, ChangedExisting }

fn valid_registry(registry: &Registry) -> Result<(), Refusal> {
    if registry.is_empty() { return Err(Refusal::Invalid); }
    if registry.len() > MAX_IDENTITIES { return Err(Refusal::Capacity); }
    let mut pins = BTreeSet::new();
    for (client, grants) in registry {
        if client.public_pin == [0;32] || grants.is_empty() {
            return Err(Refusal::Invalid);
        }
        if !pins.insert(client.public_pin) { return Err(Refusal::Duplicate); }
        if grants.iter().any(|s| s.root.is_empty() || s.selector.is_empty()) {
            return Err(Refusal::Invalid);
        }
    }
    Ok(())
}

// Models the exact proposed change after a separate authenticated owner review.
// The sponsor is an existing scope bound, NOT a party allowed to enroll clients.
fn validate_additive(old: &Registry, next: &Registry, sponsor: Client, new: Client)
    -> Result<(), Refusal>
{
    valid_registry(old)?;
    valid_registry(next)?;
    if old.contains_key(&new) || old.keys().any(|c| c.public_pin == new.public_pin) {
        return Err(Refusal::Duplicate);
    }
    let ceiling = old.get(&sponsor).ok_or(Refusal::UnknownSponsor)?;
    if sponsor.provider != new.provider { return Err(Refusal::Expansion); }
    if old.iter().any(|(client, scopes)| next.get(client) != Some(scopes)) {
        return Err(Refusal::ChangedExisting);
    }
    if next.len() != old.len() + 1 { return Err(Refusal::ChangedExisting); }
    let scopes = next.get(&new).ok_or(Refusal::Invalid)?;
    if !scopes.is_subset(ceiling) { return Err(Refusal::Expansion); }
    Ok(())
}

// The legacy pin is explicit, not derived from rule iteration order. The
// transition must preserve every existing provider's pin unchanged.
type LegacyPins = BTreeMap<Provider, Client>;

// Validate the explicit map against every represented provider, independently
// of iteration order. A missing provider cannot be repaired by guessing a key.
fn validate_legacy_map(registry: &Registry, pins: &LegacyPins) -> Result<(), Refusal> {
    valid_registry(registry)?;
    if registry.keys().any(|client| !pins.contains_key(&client.provider))
        || pins.iter().any(|(provider, client)| {
            client.provider != *provider || !registry.contains_key(client)
        })
    {
        return Err(Refusal::Invalid);
    }
    Ok(())
}

// Initial migration is only from a verified one-pin-per-provider legacy
// registry. The explicit map must name precisely those original identities.
// An already multi-client registry needs retained authenticated map evidence;
// it cannot bootstrap a new legacy pin by selecting one of several candidates.
fn validate_legacy_bootstrap(registry: &Registry, pins: &LegacyPins) -> Result<(), Refusal> {
    validate_legacy_map(registry, pins)?;
    if registry.len() != pins.len() {
        return Err(Refusal::Invalid);
    }
    Ok(())
}

fn validate_legacy_transition(
    old: &LegacyPins, next: &LegacyPins, old_registry: &Registry, next_registry: &Registry,
) -> Result<(), Refusal> {
    if old != next {
        return Err(Refusal::ChangedExisting);
    }
    validate_legacy_map(old_registry, old)?;
    validate_legacy_map(next_registry, next)
}

// Structural checks are one decision, not independent optional gates. The
// authenticated owner approval, key possession, signed scope digests, expiry,
// and atomic persistence remain prerequisites outside this isolated model.
fn validate_enrollment(
    old: &Registry, next: &Registry, old_pins: &LegacyPins, next_pins: &LegacyPins,
    sponsor: Client, new: Client,
) -> Result<(), Refusal> {
    validate_additive(old, next, sponsor, new)?;
    validate_legacy_transition(old_pins, next_pins, old, next)
}
fn legacy_status_allowed(pins:&BTreeMap<Provider,Client>,client:Client)->bool{
 pins.get(&client.provider)==Some(&client)
}

// Use only a client authenticated by the handshake and inner signature.
fn authorizes(registry: &Registry, client: Client, scope: &Scope) -> bool {
    registry.get(&client).is_some_and(|grants| grants.contains(scope))
}

// Request IDs remain globally unique; receipt/status/ACK are identity-bound.
// This models comparison only; legacy receipt migration must preserve old owner pins.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct RequestOwner { client: Client, request_id: String }

#[cfg(test)]
mod tests {
    use super::*;
    fn client(n: u8) -> Client { Client { provider: Provider::ChatGpt, public_pin: [n;32] } }
    fn scope(selector: &str) -> Scope {
        Scope { root: "coldwatch".into(), profile: Some("profile-original".into()), selector: selector.into() }
    }
    fn grants(items: &[&str]) -> Grants { items.iter().map(|s| scope(s)).collect() }
    fn original() -> Registry { [(client(1),grants(&["read","build"]))].into_iter().collect() }
    fn proposed() -> Registry { let mut r=original(); r.insert(client(2),grants(&["read"])); r }

    #[test] fn add_same_provider_with_exact_subset() {
        let old=original(); let next=proposed();
        assert_eq!(validate_additive(&old,&next,client(1),client(2)),Ok(()));
        assert!(authorizes(&next,client(1),&scope("build")));
        assert!(authorizes(&next,client(2),&scope("read")));
        assert!(!authorizes(&next,client(2),&scope("build")));
    }
    #[test] fn legacy_pin_stays_bound_when_new_client_is_enrolled() {
        let old:BTreeMap<Provider,Client>=[(Provider::ChatGpt,client(1))].into_iter().collect();
        let next=old.clone();
        assert_eq!(validate_legacy_transition(&old,&next,&original(),&proposed()),Ok(()));
        assert!(legacy_status_allowed(&next,client(1)));
        assert!(!legacy_status_allowed(&next,client(2)));
        let changed:BTreeMap<Provider,Client>=[(Provider::ChatGpt,client(2))].into_iter().collect();
        assert_eq!(validate_legacy_transition(&old,&changed,&original(),&proposed()),Err(Refusal::ChangedExisting));
        assert_eq!(validate_legacy_transition(&old,&next,&Registry::new(),&proposed()),Err(Refusal::Invalid));
    }
    #[test] fn rejects_unknown_pin() { assert!(!authorizes(&proposed(),client(3),&scope("read"))); }
    #[test] fn rejects_expansion() {
        let mut next=proposed(); next.insert(client(2),grants(&["delete"]));
        assert_eq!(validate_additive(&original(),&next,client(1),client(2)),Err(Refusal::Expansion));
    }
    #[test] fn rejects_old_rights_mutation() {
        let mut next=proposed(); next.insert(client(1),grants(&["read"]));
        assert_eq!(validate_additive(&original(),&next,client(1),client(2)),Err(Refusal::ChangedExisting));
    }
    #[test] fn rejects_old_identity_removal() {
        let mut next=proposed(); next.remove(&client(1));
        assert_eq!(validate_additive(&original(),&next,client(1),client(2)),Err(Refusal::ChangedExisting));
    }
    #[test] fn rejects_duplicate_pin_across_providers() {
        let mut next=proposed(); next.insert(Client{provider:Provider::Gemini,public_pin:[1;32]},grants(&["read"]));
        assert_eq!(valid_registry(&next),Err(Refusal::Duplicate));
    }
    #[test] fn rejects_cross_provider_sponsor() {
        let mut next=original(); let new=Client{provider:Provider::Gemini,public_pin:[2;32]};
        next.insert(new,grants(&["read"]));
        assert_eq!(validate_additive(&original(),&next,client(1),new),Err(Refusal::Expansion));
    }
    #[test] fn receipt_identity_isolation() {
        assert_ne!(RequestOwner{client:client(1),request_id:"same-id".into()},
                   RequestOwner{client:client(2),request_id:"same-id".into()});
    }
    #[test] fn rejects_extra_unreviewed_client() {
        let mut next=proposed(); next.insert(client(3),grants(&["read"]));
        assert_eq!(validate_additive(&original(),&next,client(1),client(2)),Err(Refusal::ChangedExisting));
    }
    #[test] fn rejects_zero_pin_and_capacity_overrun() {
        let mut next=original(); next.insert(client(0),grants(&["read"]));
        assert_eq!(valid_registry(&next),Err(Refusal::Invalid));
        let next:Registry=(1..=9).map(|n|(client(n),grants(&["read"]))).collect();
        assert_eq!(valid_registry(&next),Err(Refusal::Capacity));
    }

    fn legacy() -> LegacyPins {
        [(Provider::ChatGpt,client(1))].into_iter().collect()
    }
    #[test] fn exact_bootstrap_refuses_missing_or_ambiguous_legacy_identity() {
        assert_eq!(validate_legacy_bootstrap(&original(),&legacy()),Ok(()));
        assert_eq!(validate_legacy_bootstrap(&original(),&LegacyPins::new()),Err(Refusal::Invalid));
        assert_eq!(validate_legacy_bootstrap(&proposed(),&legacy()),Err(Refusal::Invalid));
        let wrong: LegacyPins = [(Provider::ChatGpt,client(2))].into_iter().collect();
        assert_eq!(validate_legacy_bootstrap(&original(),&wrong),Err(Refusal::Invalid));
    }
    #[test] fn complete_legacy_map_covers_each_provider() {
        let gem = Client{provider:Provider::Gemini,public_pin:[3;32]};
        let mut old=original(); old.insert(gem,grants(&["read"]));
        let mut next=old.clone(); next.insert(client(2),grants(&["read"]));
        assert_eq!(validate_enrollment(&old,&next,&legacy(),&legacy(),client(1),client(2)),Err(Refusal::Invalid));
        let mut pins=legacy(); pins.insert(Provider::Gemini,gem);
        assert_eq!(validate_legacy_bootstrap(&old,&pins),Ok(()));
        assert_eq!(validate_enrollment(&old,&next,&pins,&pins,client(1),client(2)),Ok(()));
        let wrong: LegacyPins = [(Provider::ChatGpt,client(1)),(Provider::Gemini,client(1))].into_iter().collect();
        assert_eq!(validate_legacy_bootstrap(&old,&wrong),Err(Refusal::Invalid));
        assert_eq!(validate_enrollment(&old,&next,&pins,&wrong,client(1),client(2)),Err(Refusal::ChangedExisting));
    }
    #[test] fn combined_gate_refuses_stale_map_and_changed_grants() {
        let p=legacy(); let old=original(); let mut next=proposed();
        assert_eq!(validate_enrollment(&old,&next,&p,&p,client(1),client(2)),Ok(()));
        let missing=LegacyPins::new();
        assert_eq!(validate_enrollment(&old,&next,&missing,&missing,client(1),client(2)),Err(Refusal::Invalid));
        next.insert(client(2),grants(&["delete"]));
        assert_eq!(validate_enrollment(&old,&next,&p,&p,client(1),client(2)),Err(Refusal::Expansion));
    }
    #[test] fn later_enrollment_keeps_exact_original_legacy_identity() {
        let old=proposed(); let mut next=old.clone(); next.insert(client(3),grants(&["read"]));
        let p=legacy();
        assert_eq!(validate_enrollment(&old,&next,&p,&p,client(1),client(3)),Ok(()));
        let rebound: LegacyPins = [(Provider::ChatGpt,client(2))].into_iter().collect();
        assert_eq!(validate_enrollment(&old,&next,&p,&rebound,client(1),client(3)),Err(Refusal::ChangedExisting));
        assert!(legacy_status_allowed(&p,client(1)));
        assert!(!legacy_status_allowed(&p,client(2)));
    }
}
