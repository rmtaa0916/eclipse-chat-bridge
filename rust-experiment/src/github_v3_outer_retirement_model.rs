//! Evidence model for outer-only unknown carrier retirement.
//! No remote execution or authorization is granted by this module.
//! A real core signer must produce its drained witness under the same
//! authoritative interlock and keep that guard held during owner review
//! and the eventual exact V3 commit. This model does not prove that guard.
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Serialize,Deserialize};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(s:&str,n:usize)->bool{s.len()==n*2&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn bytes(s:&str,n:usize)->Option<Vec<u8>>{if !hex(s,n){return None}(0..n).map(|i|u8::from_str_radix(&s[i*2..i*2+2],16).ok()).collect()}
fn id(s:&str)->bool{(8..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct HeldOuterEvidence{
 pub schema_version:u8,pub outer_id:String,pub broker_session:String,pub fingerprint:String,pub slot:u8,pub generation:u64,
 pub outer_payload_sha256:String,pub signed_hello_request_sha256:String,pub signed_hello_receipt_sha256:String,pub server_session_id:String,
 pub signed_session_expiry:i64,pub outer_issued_at:i64,pub scheduler_claimed_at:i64,pub scheduler_blocked_at:i64,pub scheduler_attempt:u8,
 pub scheduler_state:String,pub reservation_state:String,pub outer_response_known:bool,
}
impl HeldOuterEvidence{
 fn validate(&self)->Result<(),String>{
  if self.schema_version!=1||!id(&self.outer_id)||!id(&self.broker_session)||!(1..=4).contains(&self.slot)||self.generation==0
   ||[&self.fingerprint,&self.outer_payload_sha256,&self.signed_hello_request_sha256,&self.signed_hello_receipt_sha256,&self.server_session_id].iter().any(|s|!hex(s,32))
   ||self.fingerprint!=self.outer_payload_sha256||self.signed_session_expiry<0||self.outer_issued_at<self.signed_session_expiry
   ||self.scheduler_claimed_at<self.outer_issued_at||self.scheduler_blocked_at<self.scheduler_claimed_at||self.scheduler_attempt!=1
   ||self.scheduler_state!="BLOCKED"||self.reservation_state!="HOLD"||self.outer_response_known{return Err("Not exact expired outer hold".into())}
  Ok(())
 }
 pub fn digest(&self)->Result<String,String>{self.validate()?;Ok(sha(&serde_json::to_vec(self).map_err(|_|"Evidence encoding refused")?))}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DrainedWitnessBody{
 pub schema_version:u8,pub evidence_sha256:String,pub current_scope_digest:String,pub current_manifest_sha256:String,
 pub core_guard_witness_sha256:String,pub durable_inventory_sha256:String,pub server_public_key:String,
 pub inflight_count:u64,pub unresolved_count:u64,pub issued_at:i64,pub expires_at:i64,
 pub classification:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDrainedWitness{pub body:DrainedWitnessBody,pub signature:String}
fn signed_message(body:&DrainedWitnessBody)->Result<Vec<u8>,String>{
 let value=serde_json::to_value(body).map_err(|_|"Witness body refused")?;
 let raw=serde_json::to_string(&value).map_err(|_|"Witness body refused")?;
 Ok(format!("ECLIPSE_V3_OUTER_QUARANTINE_DRAIN_V1\n{raw}\n").into_bytes())
}
#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
pub struct OuterRetirementReview{
 pub schema_version:u8,pub evidence_sha256:String,pub signed_witness_sha256:String,
 pub core_guard_witness_sha256:String,pub outer_id:String,pub fingerprint:String,pub slot:u8,pub generation:u64,
 pub classification:String,pub inner_plaintext_binding:String,pub outcome_unknown:bool,pub execution_confirmed:bool,pub replay_performed:bool,
}
/// Preview only. A valid signature is NOT proof the signer still owns the
/// core guard. It is not permission to change an outer reservation.
///
/// The caller must independently verify old owner pin and current signed scope,
/// authenticate retained client+server hello and exact persisted request and
/// scheduler chain, and maintain the same core+V3 interlocks across commit.
pub fn retirement_review(e:&HeldOuterEvidence,w:&SignedDrainedWitness,trusted_pin:&str,expected_scope:&str,expected_manifest:&str,now:i64)->Result<OuterRetirementReview,String>{
 let evidence_sha=e.digest()?;let b=&w.body;
 if b.schema_version!=1||b.evidence_sha256!=evidence_sha||b.current_scope_digest!=expected_scope||b.current_manifest_sha256!=expected_manifest||b.server_public_key!=trusted_pin
  ||[&b.evidence_sha256,&b.current_scope_digest,&b.current_manifest_sha256,&b.core_guard_witness_sha256,&b.durable_inventory_sha256,&b.server_public_key].iter().any(|s|!hex(s,32))
  ||b.inflight_count!=0||b.unresolved_count!=0||b.classification!="global_drained_no_unresolved_effects"
  ||b.issued_at<e.scheduler_blocked_at||b.expires_at.checked_sub(b.issued_at).is_none_or(|d|d<=0||d>300)||now<b.issued_at||now>=b.expires_at{return Err("Exact drained witness refused".into())}
 let pin=bytes(trusted_pin,32).ok_or("Pinned key refused")?;let sig=bytes(&w.signature,64).ok_or("Witness signature refused")?;
 UnparsedPublicKey::new(&ED25519,pin).verify(&signed_message(b)?,&sig).map_err(|_|"Witness signature refused")?;
 let canonical=serde_json::to_value(w).map_err(|_|"Witness encoding refused")?;
 let wh=sha(&serde_json::to_vec(&canonical).map_err(|_|"Witness encoding refused")?);
 Ok(OuterRetirementReview{schema_version:1,evidence_sha256:evidence_sha,signed_witness_sha256:wh,core_guard_witness_sha256:b.core_guard_witness_sha256.clone(),outer_id:e.outer_id.clone(),fingerprint:e.fingerprint.clone(),slot:e.slot,generation:e.generation,classification:"outer_transport_retired_unknown".into(),inner_plaintext_binding:"unverified".into(),outcome_unknown:true,execution_confirmed:false,replay_performed:false})
}
/// Pure *preview* receipt. Do not feed this into a current broker, which
/// intentionally does not yet accept this new terminal status.
/// A separate exact owner review and durable guarded checkpoint are required.
pub fn preview_terminal_receipt(r:&OuterRetirementReview,broker_session:&str,owner_review_sha256:&str)->Result<Value,String>{
 if !id(broker_session)||!hex(owner_review_sha256,32)||r.schema_version!=1||r.classification!="outer_transport_retired_unknown"||r.inner_plaintext_binding!="unverified"||!r.outcome_unknown||r.execution_confirmed||r.replay_performed{return Err("Unknown retirement review refused".into())}
 Ok(json!({"session":broker_session,"id":r.outer_id,"fingerprint":r.fingerprint,"slot":r.slot,"generation":r.generation,"status":"retired_uncertain","result":{"classification":r.classification,"inner_plaintext_binding":r.inner_plaintext_binding,"outcome_unknown":true,"execution_confirmed":false,"transport_attempted":true,"replay_performed":false,"evidence_sha256":r.evidence_sha256,"signed_witness_sha256":r.signed_witness_sha256,"owner_review_sha256":owner_review_sha256}}))
}
#[cfg(test)]mod tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hx(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
 fn evidence()->HeldOuterEvidence{HeldOuterEvidence{schema_version:1,outer_id:"fixture-outer".into(),broker_session:"fixture-session".into(),fingerprint:"a".repeat(64),slot:2,generation:9,outer_payload_sha256:"a".repeat(64),signed_hello_request_sha256:"b".repeat(64),signed_hello_receipt_sha256:"c".repeat(64),server_session_id:"d".repeat(64),signed_session_expiry:100,outer_issued_at:101,scheduler_claimed_at:102,scheduler_blocked_at:103,scheduler_attempt:1,scheduler_state:"BLOCKED".into(),reservation_state:"HOLD".into(),outer_response_known:false}}
 fn fixture()->(HeldOuterEvidence,SignedDrainedWitness,Ed25519KeyPair){
 let e=evidence();let k=Ed25519KeyPair::from_seed_unchecked(&[4;32]).unwrap();let body=DrainedWitnessBody{schema_version:1,evidence_sha256:e.digest().unwrap(),current_scope_digest:"e".repeat(64),current_manifest_sha256:"f".repeat(64),core_guard_witness_sha256:"1".repeat(64),durable_inventory_sha256:"2".repeat(64),server_public_key:hx(k.public_key().as_ref()),inflight_count:0,unresolved_count:0,issued_at:105,expires_at:120,classification:"global_drained_no_unresolved_effects".into()};let signature=hx(k.sign(&signed_message(&body).unwrap()).as_ref());(e,SignedDrainedWitness{body,signature},k)
 }
 #[test]fn retirement_model_remains_unknown_and_requires_exact_signed_drain(){
 let(e,w,k)=fixture();let pin=hx(k.public_key().as_ref());let r=retirement_review(&e,&w,&pin,&"e".repeat(64),&"f".repeat(64),110).unwrap();
 let v=preview_terminal_receipt(&r,&e.broker_session,&"3".repeat(64)).unwrap();assert_eq!(v["status"],"retired_uncertain");assert_eq!(v["result"]["outcome_unknown"],true);assert_eq!(v["result"]["execution_confirmed"],false);assert_eq!(v["result"]["inner_plaintext_binding"],"unverified");
 let mut bad=w.clone();bad.body.unresolved_count=1;bad.signature=hx(k.sign(&signed_message(&bad.body).unwrap()).as_ref());assert!(retirement_review(&e,&bad,&pin,&"e".repeat(64),&"f".repeat(64),110).is_err());
 assert!(retirement_review(&e,&w,&pin,&"e".repeat(64),&"f".repeat(64),120).is_err());
 let mut other=e.clone();other.generation+=1;assert!(retirement_review(&other,&w,&pin,&"e".repeat(64),&"f".repeat(64),110).is_err());
 let mut bad=w.clone();bad.signature="0".repeat(128);assert!(retirement_review(&e,&bad,&pin,&"e".repeat(64),&"f".repeat(64),110).is_err());
 }
}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveGuardBody{
 pub schema_version:u8,pub nonce:String,pub evidence_sha256:String,pub witness_sha256:String,
 pub server_public_key:String,pub owner_review_sha256:String,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLiveGuard{pub body:LiveGuardBody,pub signature:String}
/// Exact fresh challenge, signed only while the authoritative core guard is
/// held by the parent. A recorded witness cannot independently release a job.
pub fn verify_live_guard(g:&SignedLiveGuard,r:&OuterRetirementReview,nonce:&str,pin:&str)->Result<String,String>{
 let b=&g.body;
 if b.schema_version!=1||b.nonce!=nonce||b.evidence_sha256!=r.evidence_sha256||b.witness_sha256!=r.signed_witness_sha256||b.server_public_key!=pin
 ||[&b.nonce,&b.evidence_sha256,&b.witness_sha256,&b.server_public_key,&b.owner_review_sha256].iter().any(|s|!hex(s,32)){return Err("LIVE_GUARD_BINDING_REFUSED".into())}
 let raw=serde_json::to_string(&serde_json::to_value(b).map_err(|_|"LIVE_GUARD_BODY_REFUSED")?).map_err(|_|"LIVE_GUARD_BODY_REFUSED")?;
 let message=format!("ECLIPSE_V3_OUTER_QUARANTINE_LIVE_GUARD_V1\n{raw}\n");
 let key=bytes(pin,32).ok_or("LIVE_GUARD_PIN_REFUSED")?;let sig=bytes(&g.signature,64).ok_or("LIVE_GUARD_SIGNATURE_REFUSED")?;
 UnparsedPublicKey::new(&ED25519,key).verify(message.as_bytes(),&sig).map_err(|_|"LIVE_GUARD_SIGNATURE_REFUSED")?;
 Ok(b.owner_review_sha256.clone())
}

#[cfg(test)]mod live_guard_tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hx(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
 #[test]fn exact_fresh_outer_guard_signature_required(){
  let k=Ed25519KeyPair::from_seed_unchecked(&[9u8;32]).unwrap();let pin=hx(k.public_key().as_ref());
  let r=OuterRetirementReview{schema_version:1,evidence_sha256:"1".repeat(64),signed_witness_sha256:"2".repeat(64),core_guard_witness_sha256:"3".repeat(64),outer_id:"fixture-outer".into(),fingerprint:"4".repeat(64),slot:2,generation:9,classification:"outer_transport_retired_unknown".into(),inner_plaintext_binding:"unverified".into(),outcome_unknown:true,execution_confirmed:false,replay_performed:false};
  let b=LiveGuardBody{schema_version:1,nonce:"5".repeat(64),evidence_sha256:r.evidence_sha256.clone(),witness_sha256:r.signed_witness_sha256.clone(),server_public_key:pin.clone(),owner_review_sha256:"6".repeat(64)};
  let msg=format!("ECLIPSE_V3_OUTER_QUARANTINE_LIVE_GUARD_V1\n{}\n",serde_json::to_string(&serde_json::to_value(&b).unwrap()).unwrap());
  let sig=hx(k.sign(msg.as_bytes()).as_ref());let mut g=SignedLiveGuard{body:b.clone(),signature:sig};
  assert_eq!(verify_live_guard(&g,&r,&b.nonce,&pin).unwrap(),b.owner_review_sha256);
  assert!(verify_live_guard(&g,&r,&"7".repeat(64),&pin).is_err());
  g.body.owner_review_sha256="8".repeat(64);assert!(verify_live_guard(&g,&r,&b.nonce,&pin).is_err());
 }
}
