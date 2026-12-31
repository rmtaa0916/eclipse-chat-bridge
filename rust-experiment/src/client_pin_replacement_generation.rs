//! Shared pure verifier called from the real V3 marker materializer.
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Serialize,Deserialize};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn unhex(s:&str,n:usize)->Option<Vec<u8>>{if s.len()!=2*n||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None} (0..n).map(|i|u8::from_str_radix(&s[i*2..i*2+2],16).ok()).collect()}
fn field<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().ok_or_else(||"Local configuration invalid".into())}
fn verify(pin:&str,bytes:&[u8],sig:&str)->bool{match(unhex(pin,32),unhex(sig,64)){(Some(p),Some(s))=>UnparsedPublicKey::new(&ED25519,p).verify(bytes,&s).is_ok(),_=>false}}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct ClientPinReview{
 schema_version:u8,provider:String,prior_generation_digest:String,prior_scope_digest:String,successor_scope_digest:String,
 prior_client_public_key:String,replacement_client_public_key:String,server_public_key:String,nonce:String,issued_at:u64,expires_at:u64
}
/// One explicit pin replacement: same owner, same rights, same expiry.
pub(super) fn client_pin_replacement_scope_shape(old:&Value,new:&Value,prior_hash:&str,manifest:&str,t:u64)->Result<(),String>{
 let o=&old["setup"];let n=&new["setup"];let a=&n["rotation_attestation"];
 if a.as_object().is_none_or(|m|m.len()!=3){return Err("Client replacement attestation missing".into())}
 let r:ClientPinReview=serde_json::from_value(a["review"].clone()).map_err(|_|"Client replacement review refused")?;
 let pin=field(o,"server_public_key")?;
 if r.schema_version!=1||!matches!(r.provider.as_str(),"chatgpt"|"gemini")||r.prior_generation_digest!=prior_hash||
  r.prior_scope_digest!=field(o,"transport_scope_digest")?||r.successor_scope_digest!=field(n,"transport_scope_digest")?||
  r.prior_scope_digest==r.successor_scope_digest||r.server_public_key!=pin||field(n,"server_public_key")?!=pin||
  [&r.prior_client_public_key,&r.replacement_client_public_key,&r.nonce,&r.prior_generation_digest,&r.prior_scope_digest,&r.successor_scope_digest].iter().any(|v|unhex(v,32).is_none()||v.bytes().all(|b|b==b'0'))||
  r.prior_client_public_key==r.replacement_client_public_key||r.replacement_client_public_key==pin||
  r.issued_at>t||r.expires_at<=t||r.expires_at.checked_sub(r.issued_at).is_none_or(|d|d==0||d>300)||
  o["scope"]["expires_at"].as_u64().is_none_or(|v|v<r.expires_at)||
  old["renewal_status"]["standing_expires_at"]!=new["renewal_status"]["standing_expires_at"]||
  old["renewal_status"]["standing_expires_at"].as_u64().is_none_or(|v|v<=t){return Err("Client replacement pin, expiry or prior binding refused".into())}
 // Both full registered-only scopes are independently validated by the
 // actual carrier setup parser before this helper is called. Recheck the
 // changed provider and cross-provider collision without granting new rights.
 let old_rules=o["scope"]["rules"].as_array().ok_or("Client replacement rules missing")?;
 if !old_rules.iter().any(|v|v["provider"].as_str()==Some(r.provider.as_str())&&v["client_public_key"].as_str()==Some(r.prior_client_public_key.as_str()))||
    old_rules.iter().any(|v|v["provider"].as_str()!=Some(r.provider.as_str())&&(v["client_public_key"].as_str()==Some(r.prior_client_public_key.as_str())||v["client_public_key"].as_str()==Some(r.replacement_client_public_key.as_str()))){
  return Err("Client replacement existing provider identity refused".into())
 }
 let mut exact=o["scope"].clone();
 for rule in exact["rules"].as_array_mut().ok_or("Client replacement rules missing")?{
  if rule["provider"].as_str()==Some(r.provider.as_str()){
   if rule["client_public_key"].as_str()!=Some(r.prior_client_public_key.as_str()){return Err("Client replacement old pin differs".into())}
   rule["client_public_key"]=json!(r.replacement_client_public_key);
  }
 }
 if exact!=n["scope"]{return Err("Client replacement changed scope beyond one pin".into())}
 let review=serde_json::to_string(&r).map_err(|_|"Client replacement review encoding refused")?;let proof=field(a,"client_proof")?;
 if !verify(&r.replacement_client_public_key,format!("ECLIPSE_CLIENT_REPLACEMENT_PROOF_V1\n{review}\n").as_bytes(),proof)||
    !verify(pin,format!("ECLIPSE_CLIENT_REPLACEMENT_OWNER_REVIEW_V1\n{review}\n{proof}\n").as_bytes(),field(a,"owner_signature")?){
  return Err("Client replacement possession or owner signature refused".into())
 }
 let body=json!({"schema_version":1,"prior_scope_digest":r.prior_scope_digest,"new_scope_digest":r.successor_scope_digest,
   "generation_manifest_sha":manifest,"server_public_key":pin,"rotation_attestation_sha256":sha(&serde_json::to_vec(a).map_err(|_|"Client replacement attestation encoding refused")?)});
 let cert=&n["generation_rebind"];let raw=serde_json::to_string(&body).map_err(|_|"Client replacement rebind encoding refused")?;
 if cert["body"]!=body||!verify(pin,format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes(),field(cert,"signature")?){
  return Err("Client replacement signed transport rebind refused".into())
 }
 Ok(())
}

#[cfg(test)] mod client_pin_replacement_generation_tests{
 use super::*;
 use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hex(v:&[u8])->String{v.iter().map(|b|format!("{b:02x}")).collect()}
 #[test]fn owner_rotation_requires_exact_prior_possession_scope_and_rebind(){
  let server=Ed25519KeyPair::from_seed_unchecked(&[1;32]).unwrap();
  let old_key=Ed25519KeyPair::from_seed_unchecked(&[2;32]).unwrap();
  let new_key=Ed25519KeyPair::from_seed_unchecked(&[3;32]).unwrap();
  let sp=hex(server.public_key().as_ref());let op=hex(old_key.public_key().as_ref());let np=hex(new_key.public_key().as_ref());
  let scope=json!({"schema_version":2,"route_digest":"a".repeat(64),"root_policy_digest":"b".repeat(64),
    "issued_at":10,"expires_at":1000,"rules":[{"provider":"chatgpt","client_public_key":op,"root_alias":"fixture-root","profile_digest":"c".repeat(64),"actions":["run_registered"]}],
    "registered_only":{"registry_digest":"d".repeat(64),"recipes":[{"provider":"chatgpt","root_alias":"fixture-root","profile_digest":"c".repeat(64),"recipe_digest":"e".repeat(64)}]}});
  let prior="1".repeat(64);let manifest="2".repeat(64);let old_digest="3".repeat(64);let new_digest="4".repeat(64);
  let old=json!({"setup":{"scope":scope,"transport_scope_digest":old_digest,"server_public_key":sp},"renewal_status":{"standing_expires_at":1000}});
  let r=ClientPinReview{schema_version:1,provider:"chatgpt".into(),prior_generation_digest:prior.clone(),prior_scope_digest:old_digest.clone(),successor_scope_digest:new_digest.clone(),
   prior_client_public_key:op,replacement_client_public_key:np.clone(),server_public_key:sp.clone(),nonce:"5".repeat(64),issued_at:100,expires_at:200};
  let raw=serde_json::to_string(&r).unwrap();
  let proof=hex(new_key.sign(format!("ECLIPSE_CLIENT_REPLACEMENT_PROOF_V1\n{raw}\n").as_bytes()).as_ref());
  let owner=hex(server.sign(format!("ECLIPSE_CLIENT_REPLACEMENT_OWNER_REVIEW_V1\n{raw}\n{proof}\n").as_bytes()).as_ref());
  let a=json!({"review":r,"client_proof":proof,"owner_signature":owner});
  let body=json!({"schema_version":1,"prior_scope_digest":old_digest,"new_scope_digest":new_digest,"generation_manifest_sha":manifest,"server_public_key":sp,"rotation_attestation_sha256":sha(&serde_json::to_vec(&a).unwrap())});
  let sig=hex(server.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{}\n",serde_json::to_string(&body).unwrap()).as_bytes()).as_ref());
  let mut next=old.clone();next["setup"]["scope"]["rules"][0]["client_public_key"]=json!(np);next["setup"]["transport_scope_digest"]=json!(new_digest);
  next["setup"]["rotation_attestation"]=a;next["setup"]["generation_rebind"]=json!({"body":body,"signature":sig});
  assert!(client_pin_replacement_scope_shape(&old,&next,&prior,&manifest,150).is_ok());
  assert!(client_pin_replacement_scope_shape(&old,&next,&"6".repeat(64),&manifest,150).is_err());
  assert!(client_pin_replacement_scope_shape(&old,&next,&prior,&manifest,200).is_err());
  let mut bad=next.clone();bad["setup"]["scope"]["rules"][0]["root_alias"]=json!("other");assert!(client_pin_replacement_scope_shape(&old,&bad,&prior,&manifest,150).is_err());
  let mut bad=next.clone();bad["renewal_status"]["standing_expires_at"]=json!(1001);assert!(client_pin_replacement_scope_shape(&old,&bad,&prior,&manifest,150).is_err());
  let mut bad=next.clone();bad["setup"]["rotation_attestation"]["client_proof"]=json!("0".repeat(128));assert!(client_pin_replacement_scope_shape(&old,&bad,&prior,&manifest,150).is_err());
  let mut bad=next.clone();bad["setup"]["generation_rebind"]["signature"]=json!("0".repeat(128));assert!(client_pin_replacement_scope_shape(&old,&bad,&prior,&manifest,150).is_err());
 }
}
