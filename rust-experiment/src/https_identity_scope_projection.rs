//! Inert, actual-schema projection for owner enrollment review.
//! This module is compiled only in tests. It cannot authorize a request, grant
//! execution, or supply a handshake identity. The active scope anchor remains
//! schema 2 and its original validation is unchanged. Before future wiring,
//! authenticate the prior anchor and owner-approved successor, bind the exact
//! map and grants to signed generation digests, and integrate durable ownership.
use super::{decode, protocol, Error, ParityPolicy, R};
use std::collections::{BTreeMap,BTreeSet};

const MAX_IDENTITIES: usize = 8;
#[cfg(test)] #[path="https_identity_enrollment_preview.rs"] mod signed_enrollment_preview;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(tag="kind", rename_all="snake_case", deny_unknown_fields)]
enum Grant {
    Recipe { root:String, profile:String, selector:String, recipe_digest:String },
    Capability { root:String, selector:String, policy_digest:String },
}

#[derive(Debug)]
struct LegacyReviewProjection {
    // A map derived ONLY from each validated one-pin-per-provider legacy
    // scope. This is not a way to re-derive a historical map after enrollment.
    legacy: BTreeMap<String,String>,
    ceilings: BTreeMap<(String,String),BTreeSet<Grant>>,
}

impl LegacyReviewProjection {
    // Pure preview from the legacy schema. This repeats structural checks
    // needed for the projection but DOES NOT authenticate the source anchor.
    fn project(policy:&ParityPolicy)->R<Self> {
        let restricted=policy.registered_only.as_ref().ok_or(Error::Scope)?;
        if policy.schema_version!=2 || !(1..=16).contains(&policy.rules.len())
            || !(1..=16).contains(&restricted.recipes.len()) {
            return Err(Error::Scope)
        }
        let mut legacy=BTreeMap::<String,String>::new();
        let mut owners=BTreeMap::<String,String>::new();
        let mut rule_keys=BTreeSet::new();
        let mut ceilings=BTreeMap::<(String,String),BTreeSet<Grant>>::new();
        for rule in &policy.rules {
            protocol(&rule.provider)?;
            if decode::<32>(&rule.client_public_key)?==[0;32] || rule.root_alias.is_empty() {
                return Err(Error::Scope)
            }
            if legacy.insert(rule.provider.clone(),rule.client_public_key.clone())
                .is_some_and(|pin|pin!=rule.client_public_key) ||
                owners.insert(rule.client_public_key.clone(),rule.provider.clone())
                .is_some_and(|provider|provider!=rule.provider) ||
                !rule_keys.insert((rule.provider.clone(),rule.root_alias.clone(),rule.profile_digest.clone())) {
                return Err(Error::Scope)
            }
            match &rule.profile_digest {
                Some(profile) if rule.actions==["run_registered"]=>{decode::<32>(profile)?;},
                None if rule.actions==["run_capability"]=>{},
                _=>return Err(Error::Scope),
            }
            ceilings.entry((rule.provider.clone(),rule.client_public_key.clone())).or_default();
        }
        if legacy.len()>MAX_IDENTITIES {return Err(Error::Capacity)}
        decode::<32>(&restricted.registry_digest)?;
        let mut used=BTreeSet::new();
        let mut recipe_selectors=BTreeSet::new();
        for recipe in &restricted.recipes {
            protocol(&recipe.provider)?;
            decode::<32>(&recipe.profile_digest)?;
            decode::<32>(&recipe.recipe_digest)?;
            if !crate::protocol::valid_id(recipe.selector()) ||
                !recipe_selectors.insert((recipe.provider.clone(),recipe.selector().to_owned())) {
                return Err(Error::Scope)
            }
            let key=(recipe.provider.clone(),recipe.root_alias.clone(),Some(recipe.profile_digest.clone()));
            if !rule_keys.contains(&key) {return Err(Error::Scope)}
            used.insert(key);
            let pin=legacy.get(&recipe.provider).ok_or(Error::Scope)?;
            let grants=ceilings.get_mut(&(recipe.provider.clone(),pin.clone())).ok_or(Error::Scope)?;
            if !grants.insert(Grant::Recipe{root:recipe.root_alias.clone(),profile:recipe.profile_digest.clone(),
                selector:recipe.selector().to_owned(),recipe_digest:recipe.recipe_digest.clone()}) {
                return Err(Error::Conflict)
            }
        }
        if let Some(capability)=&restricted.capability_scope {
            decode::<32>(&capability.policy_digest)?;
            if !(1..=32).contains(&capability.bindings.len()) {return Err(Error::Scope)}
            let mut selectors=BTreeSet::new();
            for binding in &capability.bindings {
                protocol(&binding.provider)?;
                if !crate::protocol::valid_id(&binding.capability_id) ||
                    !selectors.insert((binding.provider.clone(),binding.capability_id.clone())) {
                    return Err(Error::Scope)
                }
                let key=(binding.provider.clone(),binding.root_alias.clone(),None);
                if !rule_keys.contains(&key) {return Err(Error::Scope)}
                used.insert(key);
                let pin=legacy.get(&binding.provider).ok_or(Error::Scope)?;
                let grants=ceilings.get_mut(&(binding.provider.clone(),pin.clone())).ok_or(Error::Scope)?;
                if !grants.insert(Grant::Capability{root:binding.root_alias.clone(),selector:binding.capability_id.clone(),
                    policy_digest:capability.policy_digest.clone()}) {return Err(Error::Conflict)}
            }
        }
        // Unmatched rules and historical-only grants never become new rights.
        if used!=rule_keys || ceilings.values().any(BTreeSet::is_empty) {return Err(Error::Scope)}
        Ok(Self{legacy,ceilings})
    }

    // Review the structural ceiling for one *proposed* new identity. The
    // return value is only a diagnostic; no owner approval or key possession
    // is checked here and callers must not turn it into execution authority.
    fn check_proposed_subset(&self,provider:&str,sponsor_pin:&str,new_pin:&str,requested:&BTreeSet<Grant>)->R<()> {
        protocol(provider)?;
        if decode::<32>(new_pin)?==[0;32] || self.legacy.values().any(|p|p==new_pin)
            || requested.is_empty() {return Err(Error::Scope)}
        if self.ceilings.len()>=MAX_IDENTITIES {return Err(Error::Capacity)}
        if self.legacy.get(provider).map(String::as_str)!=Some(sponsor_pin) {return Err(Error::Scope)}
        let ceiling=self.ceilings.get(&(provider.to_owned(),sponsor_pin.to_owned())).ok_or(Error::Scope)?;
        if !requested.is_subset(ceiling) {return Err(Error::Scope)}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{ParityRule,RegisteredOnly,RegisteredBinding,CapabilityTransportScope,CapabilityTransportBinding};
    fn d(n:u8)->String {format!("{n:02x}").repeat(32)}
    fn base()->ParityPolicy {
        ParityPolicy{schema_version:2,route_digest:d(1),root_policy_digest:d(2),issued_at:10,expires_at:20,
            rules:vec![
                ParityRule{provider:"chatgpt".into(),client_public_key:d(3),root_alias:"fixture".into(),profile_digest:Some(d(4)),actions:vec!["run_registered".into()]},
                ParityRule{provider:"chatgpt".into(),client_public_key:d(3),root_alias:"fixture".into(),profile_digest:None,actions:vec!["run_capability".into()]},
            ],
            registered_only:Some(RegisteredOnly{registry_digest:d(5),
                recipes:vec![RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture".into(),profile_digest:d(4),recipe_digest:d(6),recipe_id:Some("fixture-head".into())}],
                historical_status_recipes:vec![RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture".into(),profile_digest:d(9),recipe_digest:d(10),recipe_id:Some("fixture-head".into())}],
                historical_capability_scopes:vec![],
                capability_scope:Some(CapabilityTransportScope{policy_digest:d(7),bindings:vec![CapabilityTransportBinding{provider:"chatgpt".into(),root_alias:"fixture".into(),capability_id:"fixture-read".into()}]})
            })}
    }
    fn recipe()->Grant {Grant::Recipe{root:"fixture".into(),profile:d(4),selector:"fixture-head".into(),recipe_digest:d(6)}}
    fn capability()->Grant {Grant::Capability{root:"fixture".into(),selector:"fixture-read".into(),policy_digest:d(7)}}
    fn singleton(g:Grant)->BTreeSet<Grant>{[g].into_iter().collect()}
    #[test]
    fn registered_schema_projects_exact_legacy_ceiling_without_activation() {
        let p=LegacyReviewProjection::project(&base()).unwrap();
        assert_eq!(p.legacy.get("chatgpt"),Some(&d(3)));
        assert_eq!(p.ceilings.values().next().unwrap(),&[recipe(),capability()].into_iter().collect());
        assert_eq!(p.check_proposed_subset("chatgpt",&d(3),&d(8),&singleton(recipe())),Ok(()));
        // Scope projection was not mutated and the candidate is not enrolled.
        assert_eq!(p.legacy.len(),1);
        assert_eq!(p.ceilings.len(),1);
        assert!(!p.ceilings.contains_key(&("chatgpt".into(),d(8))));
    }
    #[test]
    fn projection_refuses_ambiguous_source_and_cross_provider_pin_reuse() {
        let mut a=base(); a.rules[1].client_public_key=d(8);
        assert!(LegacyReviewProjection::project(&a).is_err());
        let mut a=base(); a.rules[1].provider="gemini".into();
        assert!(LegacyReviewProjection::project(&a).is_err());
        let mut a=base(); a.rules.push(a.rules[0].clone());
        assert!(LegacyReviewProjection::project(&a).is_err());
    }
    #[test]
    fn projection_refuses_unmatched_rule_and_missing_binding() {
        let mut a=base(); a.rules.pop();
        assert!(LegacyReviewProjection::project(&a).is_err());
        let mut a=base(); a.registered_only.as_mut().unwrap().capability_scope=None;
        assert!(LegacyReviewProjection::project(&a).is_err());
        let mut a=base(); a.registered_only=None;
        assert!(LegacyReviewProjection::project(&a).is_err());
    }
    #[test]
    fn historical_and_mutated_scope_are_not_enrollment_ceiling() {
        let p=LegacyReviewProjection::project(&base()).unwrap();
        for requested in [
            Grant::Recipe{root:"fixture".into(),profile:d(9),selector:"fixture-head".into(),recipe_digest:d(10)},
            Grant::Recipe{root:"other".into(),profile:d(4),selector:"fixture-head".into(),recipe_digest:d(6)},
            Grant::Recipe{root:"fixture".into(),profile:d(4),selector:"fixture-head".into(),recipe_digest:d(8)},
            Grant::Capability{root:"fixture".into(),selector:"fixture-read".into(),policy_digest:d(10)},
            Grant::Capability{root:"fixture".into(),selector:"fixture-create".into(),policy_digest:d(7)},
        ] {
            assert_eq!(p.check_proposed_subset("chatgpt",&d(3),&d(8),&singleton(requested)),Err(Error::Scope));
        }
        for (provider,sponsor,new) in [("gemini",d(3),d(8)),("chatgpt",d(8),d(3)),("chatgpt",d(3),d(0)),("chatgpt",d(3),d(3))] {
            assert_eq!(p.check_proposed_subset(provider,&sponsor,&new,&singleton(recipe())),Err(Error::Scope));
        }
    }
}
