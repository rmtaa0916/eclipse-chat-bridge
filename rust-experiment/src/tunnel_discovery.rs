//! Staging-only discovery records and monotonic authentication. The public
//! URL is data, never authorization. Actual ingress requests and receipts must
//! be independently authenticated with the pinned server key.
use ring::signature::{Ed25519KeyPair,KeyPair,UnparsedPublicKey,ED25519};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use url::Url;
const DOMAIN:&[u8]=b"ECLIPSE-STAGING-TUNNEL-DISCOVERY-V1\n";
const TTL:u64=180;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]pub enum Error{Invalid,Signature,Expired,Rollback,Storage,Network,Authentication,Document,Conflict}
pub type Result<T>=std::result::Result<T,Error>;
fn hex(input:&[u8])->String{input.iter().map(|b|format!("{b:02x}")).collect()}
pub fn bytes<const N:usize>(value:&str)->Result<[u8;N]>{
 if value.len()!=N*2||!value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Invalid)}
 let mut out=[0u8;N];for(i,v)in out.iter_mut().enumerate(){*v=u8::from_str_radix(&value[i*2..i*2+2],16).map_err(|_|Error::Invalid)?;}Ok(out)
}
pub fn public_key(key:&Ed25519KeyPair)->String{hex(key.public_key().as_ref())}
pub fn random_epoch()->Result<String>{let mut raw=[0u8;16];getrandom::getrandom(&mut raw).map_err(|_|Error::Storage)?;Ok(hex(&raw))}
/// Strict exact Quick Tunnel origin. No userinfo, path, query, fragment,
/// non-default port, IP literal, nested subdomain, IDNA or normalization.
pub fn quick_origin(s:&str)->Result<&str>{
 if s.len()>128||!s.is_ascii()||!s.starts_with("https://"){return Err(Error::Invalid)}
 let u=Url::parse(s).map_err(|_|Error::Invalid)?;let host=u.host_str().ok_or(Error::Invalid)?;
 let label=host.strip_suffix(".trycloudflare.com").ok_or(Error::Invalid)?;
 if label.len()<3||label.len()>63||label.starts_with('-')||label.ends_with('-')||!label.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'z').contains(&b)||b==b'-')||s!=format!("https://{host}")||u.path()!="/"||u.port().is_some()||!u.username().is_empty()||u.password().is_some()||u.query().is_some()||u.fragment().is_some(){return Err(Error::Invalid)}
 Ok(s)
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Record{pub schema:u8,pub generation:u64,pub epoch:String,pub issued_at:u64,pub expires_at:u64,pub origin:Option<String>,pub server_key:String,pub revoked:bool}
impl Record{
 pub fn available(generation:u64,epoch:String,now:u64,origin:String,server_key:String)->Result<Self>{let r=Self{schema:1,generation,epoch,issued_at:now,expires_at:now.checked_add(TTL).ok_or(Error::Invalid)?,origin:Some(origin),server_key,revoked:false};r.check()?;Ok(r)}
 pub fn unavailable(generation:u64,epoch:String,now:u64,server_key:String)->Result<Self>{let r=Self{schema:1,generation,epoch,issued_at:now,expires_at:now.checked_add(TTL).ok_or(Error::Invalid)?,origin:None,server_key,revoked:false};r.check()?;Ok(r)}
 pub fn revoked(generation:u64,epoch:String,now:u64,server_key:String)->Result<Self>{let r=Self{schema:1,generation,epoch,issued_at:now,expires_at:now.checked_add(TTL).ok_or(Error::Invalid)?,origin:None,server_key,revoked:true};r.check()?;Ok(r)}
 fn check(&self)->Result<()>{
  if self.schema!=1||self.generation==0||self.generation>i64::MAX as u64||self.expires_at<=self.issued_at||self.expires_at-self.issued_at>TTL{return Err(Error::Invalid)}
  bytes::<16>(&self.epoch)?;bytes::<32>(&self.server_key)?;match(self.revoked,&self.origin){(true,None)|(false,None)=>Ok(()),(false,Some(v))=>quick_origin(v).map(|_|()),_=>Err(Error::Invalid)}
 }
 fn message(&self)->Result<Vec<u8>>{self.check()?;let mut v=DOMAIN.to_vec();v.extend(serde_json::to_vec(self).map_err(|_|Error::Invalid)?);Ok(v)}
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedRecord{pub record:Record,pub signature:String}
impl SignedRecord{
 pub fn sign(record:Record,key:&Ed25519KeyPair)->Result<Self>{let signature=hex(key.sign(&record.message()?).as_ref());Ok(Self{record,signature})}
 pub fn parse(raw:&str)->Result<Self>{if raw.len()>2048{return Err(Error::Invalid)}serde_json::from_str(raw).map_err(|_|Error::Invalid)}
 pub fn verify_signature(&self,owner_pin:&str,server_pin:&str)->Result<()>{
  let pin=bytes::<32>(owner_pin)?;bytes::<32>(server_pin)?;
  if self.record.server_key!=server_pin{return Err(Error::Signature)}
  UnparsedPublicKey::new(&ED25519,pin).verify(&self.record.message()?,&bytes::<64>(&self.signature)?).map_err(|_|Error::Signature)
 }
 pub fn digest(&self)->Result<String>{Ok(hex(&Sha256::digest(serde_json::to_vec(self).map_err(|_|Error::Invalid)?)))}
}
/// Every caller persists this high-water state atomically before using a
/// newly observed origin. Repeated identical records are idempotent (not new
/// authority), conflicting same-generation records and rollback are denied.
#[derive(Debug,Clone,Default,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighWater{pub generation:u64,pub digest:String,pub clock:u64,pub revoked:bool}
impl HighWater{
 pub fn check(&self,record:&SignedRecord,owner_pin:&str,server_pin:&str,now:u64)->Result<Self>{
  record.verify_signature(owner_pin,server_pin)?;
  if now<self.clock||record.record.issued_at>now.saturating_add(5)||now>=record.record.expires_at{return Err(Error::Expired)}
  let digest=record.digest()?;let g=record.record.generation;
  if g<self.generation||(g==self.generation&&digest!=self.digest){return Err(Error::Rollback)}
  // A local revocation is a terminal policy decision, not a temporary outage.
  if self.revoked&&(!record.record.revoked||g!=self.generation){return Err(Error::Rollback)}
  Ok(Self{generation:g,digest,clock:now,revoked:record.record.revoked})
 }
}
#[cfg(test)]mod tests{
 use super::*;
 fn key(n:u8)->Ed25519KeyPair{Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap()}
 fn rec(g:u64,t:u64,server:&str)->SignedRecord{SignedRecord::sign(Record::available(g,"11".repeat(16),t,"https://test-quick-origin.trycloudflare.com".into(),server.into()).unwrap(),&key(1)).unwrap()}
 #[test]fn origin_refuses_confusion_and_redirect_targets(){assert!(quick_origin("https://good-tunnel.trycloudflare.com").is_ok());for bad in ["http://good.trycloudflare.com","https://user@good.trycloudflare.com","https://good.trycloudflare.com/","https://good.trycloudflare.com.evil.test","https://good.trycloudflare.com:443","https://127.0.0.1","https://good.trycloudflare.com?x","https://a.b.trycloudflare.com","https://GOOD.trycloudflare.com","https://-good.trycloudflare.com","https://good.trycloudflare.com/#x"]{assert!(quick_origin(bad).is_err(),"{bad}");}}
 #[test]fn signatures_pin_and_expiry_checked(){let owner=public_key(&key(1));let server=public_key(&key(2));let r=rec(1,100,&server);assert!(HighWater::default().check(&r,&owner,&server,101).is_ok());assert_eq!(HighWater::default().check(&r,&owner,&server,280).unwrap_err(),Error::Expired);assert_eq!(HighWater::default().check(&r,&public_key(&key(3)),&server,101).unwrap_err(),Error::Signature);let mut t=r.clone();t.record.origin=Some("https://evil-tunnel.trycloudflare.com".into());assert_eq!(HighWater::default().check(&t,&owner,&server,101).unwrap_err(),Error::Signature);}
 #[test]fn monotonic_replay_idempotency_revocation(){let owner=public_key(&key(1));let server=public_key(&key(2));let a=rec(2,100,&server);let f=HighWater::default().check(&a,&owner,&server,101).unwrap();assert!(f.check(&a,&owner,&server,102).is_ok());assert_eq!(f.check(&rec(1,100,&server),&owner,&server,102).unwrap_err(),Error::Rollback);assert_eq!(f.check(&rec(2,101,&server),&owner,&server,102).unwrap_err(),Error::Rollback);let revoked=SignedRecord::sign(Record::revoked(3,"11".repeat(16),103,server.clone()).unwrap(),&key(1)).unwrap();let f=f.check(&revoked,&owner,&server,103).unwrap();assert_eq!(f.check(&rec(4,104,&server),&owner,&server,104).unwrap_err(),Error::Rollback);}
}
