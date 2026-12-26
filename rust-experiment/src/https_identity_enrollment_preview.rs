//! Test-only signed enrollment preview. Not an installed wire protocol.
//! The input predecessor and owner/server pins MUST come from authenticated
//! owner-local state in any future integration. This module never loads keys,
//! writes a marker, creates a session, or produces an execution authorization.
//! Verification is stateless; atomically consuming the exact predecessor with
//! the durable generation transaction remains mandatory before activation.
use super::{Grant,LegacyReviewProjection,MAX_IDENTITIES};
use super::super::{decode,hex,protocol,sha,ParityPolicy,Error,R};
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Serialize,Deserialize};
use std::collections::{BTreeMap,BTreeSet};

const OWNER_DOMAIN:&str="ECLIPSE_EXPERIMENTAL_IDENTITY_ENROLLMENT_OWNER_V1";
const POP_DOMAIN:&str="ECLIPSE_EXPERIMENTAL_IDENTITY_ENROLLMENT_POSSESSION_V1";
// Preview limits, not an approved production wire contract.
const MAX_REVIEW_WINDOW:u64=300;
const MAX_BYTES:usize=256*1024;

#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    provider:String,
    pin:String,
    grants:BTreeSet<Grant>,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version:u8,
    legacy_anchor_digest:String,
    route_digest:String,
    root_policy_digest:String,
    registry_digest:String,
    expires_at:u64,
    generation:u64,
    legacy:BTreeMap<String,String>,
    identities:Vec<Identity>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    schema_version:u8,
    predecessor_digest:String,
    owner_pin:String,
    server_pin:String,
    issued_at:u64,
    approval_expires_at:u64,
    nonce:String,
    sponsor_pin:String,
    candidate:Identity,
    successor:State,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPreview {
    body:Body,
    owner_signature:String,
    possession_signature:String,
}

fn canonical<T:Serialize>(value:&T)->R<Vec<u8>>{
    serde_json::to_vec(value).map_err(|_|Error::Malformed)
}
fn domain_message(domain:&str,body:&Body)->R<Vec<u8>>{
    let mut message=format!("{domain}\n").into_bytes();
    message.extend(canonical(body)?);
    Ok(message)
}
fn state_digest(state:&State)->R<String>{Ok(sha(&canonical(state)?))}

impl State {
    // Construct only from an independently verified legacy anchor.
    // No owner/public key signature is inferred from its raw bytes here.
    fn legacy_preview(anchor:&ParityPolicy,anchor_digest:&str)->R<Self>{
        decode::<32>(anchor_digest)?;
        decode::<32>(&anchor.route_digest)?;
        decode::<32>(&anchor.root_policy_digest)?;
        if anchor.expires_at<=anchor.issued_at{return Err(Error::Expired)}
        let projection=LegacyReviewProjection::project(anchor)?;
        let registry_digest=anchor.registered_only.as_ref().ok_or(Error::Scope)?.registry_digest.clone();
        let identities=projection.ceilings.into_iter().map(|((provider,pin),grants)|Identity{provider,pin,grants}).collect();
        Ok(State{schema_version:1,legacy_anchor_digest:anchor_digest.to_owned(),route_digest:anchor.route_digest.clone(),
            root_policy_digest:anchor.root_policy_digest.clone(),registry_digest,expires_at:anchor.expires_at,
            generation:0,legacy:projection.legacy,identities})
    }

    // Confirm the existing state is complete, deterministically ordered, and
    // each enrolled identity remains a subset of the original legacy sponsor.
    fn validate(&self)->R<()>{
        if self.schema_version!=1 || self.identities.is_empty() || self.identities.len()>MAX_IDENTITIES {
            return Err(Error::Scope)
        }
        for digest in [&self.legacy_anchor_digest,&self.route_digest,&self.root_policy_digest,&self.registry_digest] {
            decode::<32>(digest)?;
        }
        let mut providers=BTreeSet::new();
        let mut pins=BTreeSet::new();
        let mut prior:Option<(&str,&str)>=None;
        for identity in &self.identities {
            protocol(&identity.provider)?;
            let tuple=(identity.provider.as_str(),identity.pin.as_str());
            if prior.is_some_and(|p|p>=tuple) || decode::<32>(&identity.pin)?==[0;32] || identity.grants.is_empty()
                || !pins.insert(identity.pin.as_str()) {
                return Err(Error::Scope)
            }
            prior=Some(tuple);
            providers.insert(identity.provider.as_str());
        }
        if providers.len()!=self.legacy.len(){return Err(Error::Scope)}
        for provider in providers {
            let legacy_pin=self.legacy.get(provider).ok_or(Error::Scope)?;
            let legacy=self.identities.iter().find(|identity|identity.provider==provider&&identity.pin==*legacy_pin).ok_or(Error::Scope)?;
            if self.identities.iter().filter(|identity|identity.provider==provider)
                .any(|identity|!identity.grants.is_subset(&legacy.grants)) {
                return Err(Error::Scope)
            }
        }
        // Generation starts at zero and increases by exactly one per new
        // identity. Revocation/rotation/different rights are separate modes.
        if self.generation != (self.identities.len()-self.legacy.len()) as u64 {
            return Err(Error::Scope)
        }
        Ok(())
    }

    fn exact_successor(&self,sponsor_pin:&str,candidate:&Identity)->R<Self>{
        self.validate()?;
        let provider=candidate.provider.as_str();
        protocol(provider)?;
        if self.identities.len()>=MAX_IDENTITIES {return Err(Error::Capacity)}
        if decode::<32>(&candidate.pin)?==[0;32] || self.identities.iter().any(|i|i.pin==candidate.pin)
            || candidate.grants.is_empty() || self.legacy.get(provider).map(String::as_str)!=Some(sponsor_pin){
            return Err(Error::Scope)
        }
        let ceiling=self.identities.iter().find(|i|i.provider==provider&&i.pin==sponsor_pin).ok_or(Error::Scope)?;
        if !candidate.grants.is_subset(&ceiling.grants){return Err(Error::Scope)}
        let mut successor=self.clone();
        successor.generation=successor.generation.checked_add(1).ok_or(Error::Capacity)?;
        successor.identities.push(candidate.clone());
        successor.identities.sort_by(|a,b|(&a.provider,&a.pin).cmp(&(&b.provider,&b.pin)));
        successor.validate()?;
        Ok(successor)
    }
}

// Return a verified proposal only. The caller's predecessor must be the exact
// CURRENT durable state; verifying again against a stale predecessor is not
// replay protection. A future atomic compare-and-set/nonce consume must
// precede any change to owner state or session availability.
fn verify_preview(raw:&[u8],current:&State,expected_owner:&str,expected_server:&str,now:u64)->R<State>{
    if raw.is_empty()||raw.len()>MAX_BYTES{return Err(Error::Malformed)}
    current.validate()?;
    let signed:SignedPreview=serde_json::from_slice(raw).map_err(|_|Error::Malformed)?;
    if canonical(&signed)?!=raw{return Err(Error::Malformed)}
    let body=&signed.body;
    if body.schema_version!=1||body.owner_pin!=expected_owner||body.server_pin!=expected_server||
       body.predecessor_digest!=state_digest(current)?{
        return Err(Error::Scope)
    }
    if decode::<32>(expected_owner)?==[0;32]||decode::<32>(expected_server)?==[0;32]||
       decode::<16>(&body.nonce)?==[0;16]||body.candidate.pin==expected_owner||body.candidate.pin==expected_server {
        return Err(Error::Scope)
    }
    if body.issued_at>now||body.approval_expires_at<=now||body.approval_expires_at<=body.issued_at||
       body.approval_expires_at-body.issued_at>MAX_REVIEW_WINDOW||body.approval_expires_at>current.expires_at {
        return Err(Error::Expired)
    }
    UnparsedPublicKey::new(&ED25519,decode::<32>(expected_owner)?)
        .verify(&domain_message(OWNER_DOMAIN,body)?,&decode::<64>(&signed.owner_signature)?).map_err(|_|Error::Authentication)?;
    UnparsedPublicKey::new(&ED25519,decode::<32>(&body.candidate.pin)?)
        .verify(&domain_message(POP_DOMAIN,body)?,&decode::<64>(&signed.possession_signature)?).map_err(|_|Error::Authentication)?;
    let expected=current.exact_successor(&body.sponsor_pin,&body.candidate)?;
    if expected!=body.successor{return Err(Error::Scope)}
    Ok(expected)
}

#[cfg(test)]
mod tests{
    use super::*;
    use super::super::super::{ParityRule,RegisteredOnly,RegisteredBinding};
    use ring::signature::{Ed25519KeyPair,KeyPair};
    fn key(n:u8)->Ed25519KeyPair{Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap()}
    fn pin(k:&Ed25519KeyPair)->String{hex(k.public_key().as_ref())}
    fn d(n:u8)->String{format!("{n:02x}").repeat(32)}
    fn base()->State {
        let p=ParityPolicy{schema_version:2,route_digest:d(1),root_policy_digest:d(2),issued_at:10,expires_at:1000,
            rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:pin(&key(1)),root_alias:"fixture".into(),profile_digest:Some(d(3)),actions:vec!["run_registered".into()]}],
            registered_only:Some(RegisteredOnly{registry_digest:d(4),recipes:vec![RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture".into(),profile_digest:d(3),recipe_digest:d(5),recipe_id:Some("fixture-head".into())}],
                historical_status_recipes:vec![],historical_capability_scopes:vec![],capability_scope:None})};
        State::legacy_preview(&p,&d(6)).unwrap()
    }
    fn body(prior:&State,candidate:&Ed25519KeyPair)->Body{
        let new=Identity{provider:"chatgpt".into(),pin:pin(candidate),grants:prior.identities.iter().find(|i|i.pin==pin(&key(1))).unwrap().grants.clone()};
        let next=prior.exact_successor(&pin(&key(1)),&new).unwrap();
        Body{schema_version:1,predecessor_digest:state_digest(prior).unwrap(),owner_pin:pin(&key(9)),server_pin:pin(&key(8)),
            issued_at:100,approval_expires_at:200,nonce:"01".repeat(16),sponsor_pin:pin(&key(1)),candidate:new,successor:next}
    }
    fn sign(body:Body,owner:&Ed25519KeyPair,pop:&Ed25519KeyPair)->Vec<u8>{
        canonical(&SignedPreview{owner_signature:hex(owner.sign(&domain_message(OWNER_DOMAIN,&body).unwrap()).as_ref()),
            possession_signature:hex(pop.sign(&domain_message(POP_DOMAIN,&body).unwrap()).as_ref()),body}).unwrap()
    }
    fn verify(raw:&[u8],current:&State,now:u64)->R<State>{
        verify_preview(raw,current,&pin(&key(9)),&pin(&key(8)),now)
    }
    #[test] fn signed_additive_chain_and_predecessor_replay_refusal(){
        let s=base();let b=body(&s,&key(2));let raw=sign(b,&key(9),&key(2));let next=verify(&raw,&s,150).unwrap();
        assert_eq!(next.identities.len(),2);assert_eq!(next.generation,1);assert_eq!(next.legacy,s.legacy);
        assert_eq!(verify(&raw,&next,150),Err(Error::Scope));
        let raw2=sign(body(&next,&key(3)),&key(9),&key(3));let later=verify(&raw2,&next,150).unwrap();
        assert_eq!(later.identities.len(),3);assert_eq!(later.generation,2);assert_eq!(later.legacy,s.legacy);
        assert_eq!(verify(&raw2,&s,150),Err(Error::Scope));
    }
    #[test] fn both_distinct_signatures_and_exact_pins_required(){
        let s=base();
        assert_eq!(verify(&sign(body(&s,&key(2)),&key(7),&key(2)),&s,150),Err(Error::Authentication));
        assert_eq!(verify(&sign(body(&s,&key(2)),&key(9),&key(7)),&s,150),Err(Error::Authentication));
        let mut signed:SignedPreview=serde_json::from_slice(&sign(body(&s,&key(2)),&key(9),&key(2))).unwrap();
        signed.possession_signature=signed.owner_signature.clone();
        assert_eq!(verify(&canonical(&signed).unwrap(),&s,150),Err(Error::Authentication));
        let raw=sign(body(&s,&key(2)),&key(9),&key(2));
        assert_eq!(verify_preview(&raw,&s,&pin(&key(7)),&pin(&key(8)),150),Err(Error::Scope));
    }
    #[test] fn exact_signed_times_and_canonical_bytes(){
        let s=base();let mut b=body(&s,&key(2));
        let raw=sign(b.clone(),&key(9),&key(2));assert_eq!(verify(&raw,&s,99),Err(Error::Expired));
        assert_eq!(verify(&raw,&s,200),Err(Error::Expired));
        let mut padded=raw.clone();padded.push(b'\n');assert_eq!(verify(&padded,&s,150),Err(Error::Malformed));
        b.approval_expires_at=1001;assert_eq!(verify(&sign(b,&key(9),&key(2)),&s,150),Err(Error::Expired));
        let mut changed:SignedPreview=serde_json::from_slice(&raw).unwrap();changed.body.nonce="02".repeat(16);
        assert_eq!(verify(&canonical(&changed).unwrap(),&s,150),Err(Error::Authentication));
    }
    #[test] fn signed_but_changed_existing_scope_and_expansion_refused(){
        let s=base();
        let mut b=body(&s,&key(2));b.successor.legacy.insert("chatgpt".into(),pin(&key(2)));
        assert_eq!(verify(&sign(b,&key(9),&key(2)),&s,150),Err(Error::Scope));
        let mut b=body(&s,&key(2));b.successor.route_digest=d(9);
        assert_eq!(verify(&sign(b,&key(9),&key(2)),&s,150),Err(Error::Scope));
        let mut b=body(&s,&key(2));b.successor.identities[0].grants.clear();
        assert_eq!(verify(&sign(b,&key(9),&key(2)),&s,150),Err(Error::Scope));
        let mut b=body(&s,&key(2));b.candidate.grants.insert(Grant::Recipe{root:"another".into(),profile:d(3),selector:"fixture-head".into(),recipe_digest:d(5)});
        assert_eq!(verify(&sign(b,&key(9),&key(2)),&s,150),Err(Error::Scope));
    }
}
