//! One-shot end-to-end encryption for owner-pinned HTTPS clients.
//!
//! The tunnel is an untrusted relay. A signed hello binds both endpoints and
//! the operation, and an ephemeral X25519 exchange derives independent AEAD
//! keys for request and response. These keys authorize *no* Bridge action:
//! plaintext is still the ordinary signed request, independently checked by
//! the production admission pipeline. No credential or session key is stored
//! on disk. An intercepted request can be dropped/reordered but not decrypted,
//! changed or accepted twice by this transport. Retry with a new session and
//! the same logical request ID; durable dedup remains in the worker.
#![cfg(target_os="linux")]
use base64::{engine::general_purpose::STANDARD_NO_PAD,Engine as _};
use ring::{aead,agreement,hkdf,rand::{SecureRandom,SystemRandom},
 signature::{Ed25519KeyPair,KeyPair,UnparsedPublicKey,ED25519}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::collections::HashMap;

pub const MAX_HELLO_BYTES:usize=4096;
pub const MAX_REQUEST_PLAINTEXT:usize=64*1024;
pub const MAX_REQUEST_WIRE:usize=128*1024;
pub const MAX_RESPONSE_PLAINTEXT:usize=4*1024*1024+8192;
pub const MAX_RESPONSE_WIRE:usize=6*1024*1024;
const MAX_SESSIONS:usize=64;
const TTL:u64=30;
const SKEW:u64=5;
const VERSION:u8=2;
// A new hello version only. The signed server response and AEAD framing remain v2;
// the hello digest binds the explicit identity into the existing transcript.
const IDENTITY_HELLO_VERSION:u8=3;
const MAX_ENROLLED_CLIENTS:usize=8;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Malformed,Authentication,Expired,Replay,Capacity,Crypto}
type R<T>=Result<T,Error>;

#[derive(Clone,Copy,Serialize,Deserialize,Debug,Eq,PartialEq)]
#[serde(rename_all="snake_case")]
pub enum SecureOperation{Submit,Status}
impl SecureOperation{
 pub fn name(self)->&'static str{match self{Self::Submit=>"submit",Self::Status=>"status"}}
}

fn provider_ok(p:&str)->bool{matches!(p,"chatgpt"|"gemini")}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn unhex<const N:usize>(s:&str)->R<[u8;N]>{
 if s.len()!=2*N||!s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)){return Err(Error::Malformed)}
 let mut out=[0u8;N];for(i,b)in out.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|Error::Malformed)?;}Ok(out)
}
fn hash(bytes:&[u8])->[u8;32]{Sha256::digest(bytes).into()}
fn fresh(issued:u64,expires:u64,now:u64)->bool{
 issued<=now.saturating_add(SKEW)&&expires>now&&expires>issued&&expires-issued<=TTL
}
fn random32()->R<[u8;32]>{let mut b=[0u8;32];SystemRandom::new().fill(&mut b).map_err(|_|Error::Crypto)?;Ok(b)}
fn check_sig(pin:&str,message:&[u8],sig:&str)->R<()>{
 let public=unhex::<32>(pin)?;let signature=unhex::<64>(sig)?;
 UnparsedPublicKey::new(&ED25519,public).verify(message,&signature).map_err(|_|Error::Authentication)
}

#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientHello{
 pub version:u8,pub provider:String,pub operation:SecureOperation,
 pub client_ephemeral:String,pub nonce:String,pub issued_at:u64,pub expires_at:u64,pub signature:String,
 #[serde(default,skip_serializing_if="Option::is_none")]
 pub client_pin:Option<String>
}
impl ClientHello{
 pub fn parse(raw:&[u8])->R<Self>{
  if raw.len()>MAX_HELLO_BYTES{return Err(Error::Malformed)}
  serde_json::from_slice(raw).map_err(|_|Error::Malformed)
 }
 fn bytes(&self)->Vec<u8>{
  if self.version==IDENTITY_HELLO_VERSION{
   return format!("ECLIPSE_HTTPS_V3_CLIENT_HELLO\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",self.version,self.provider,self.operation.name(),self.client_pin.as_deref().unwrap_or("-"),self.client_ephemeral,self.nonce,self.issued_at,self.expires_at).into_bytes()
  }
  format!("ECLIPSE_HTTPS_V2_CLIENT_HELLO\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",self.version,self.provider,self.operation.name(),self.client_ephemeral,self.nonce,self.issued_at,self.expires_at).into_bytes()
 }
 // Bind the actual client signature, not just its signed fields, into both
 // the server response authentication and derived session keys.
 fn digest(&self)->R<String>{
  let mut bytes=self.bytes();bytes.extend_from_slice(&unhex::<64>(&self.signature)?);Ok(hex(&hash(&bytes)))
 }
 fn check(&self,client_pin:&str,now:u64)->R<()>{
  if !provider_ok(&self.provider){return Err(Error::Malformed)}
  match (self.version,self.client_pin.as_deref()){
   (VERSION,None)=>(),
   (IDENTITY_HELLO_VERSION,Some(pin))=>{
    if unhex::<32>(pin)?==[0;32]||pin!=client_pin{return Err(Error::Authentication)}
   },
   _=>return Err(Error::Malformed)
  }
  if !fresh(self.issued_at,self.expires_at,now){return Err(Error::Expired)}
  unhex::<32>(&self.client_ephemeral)?;unhex::<32>(&self.nonce)?;
  check_sig(client_pin,&self.bytes(),&self.signature)
 }
}

#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerHello{
 pub version:u8,pub hello_digest:String,pub session_id:String,pub server_ephemeral:String,
 pub issued_at:u64,pub expires_at:u64,pub signature:String
}
impl ServerHello{
 pub fn parse(raw:&[u8])->R<Self>{
  if raw.len()>MAX_HELLO_BYTES{return Err(Error::Malformed)}
  serde_json::from_slice(raw).map_err(|_|Error::Malformed)
 }
 fn bytes(&self)->Vec<u8>{
  format!("ECLIPSE_HTTPS_V2_SERVER_HELLO\n{}\n{}\n{}\n{}\n{}\n{}\n",self.version,self.hello_digest,self.session_id,self.server_ephemeral,self.issued_at,self.expires_at).into_bytes()
 }
 fn check(&self,hello:&ClientHello,server_pin:&str,now:u64)->R<()>{
  if self.version!=VERSION||self.hello_digest!=hello.digest()?{return Err(Error::Authentication)}
  if !fresh(self.issued_at,self.expires_at,now)||self.expires_at>hello.expires_at||!fresh(hello.issued_at,hello.expires_at,now){return Err(Error::Expired)}
  unhex::<32>(&self.session_id)?;unhex::<32>(&self.server_ephemeral)?;
  check_sig(server_pin,&self.bytes(),&self.signature)
 }
 fn transcript(&self)->R<[u8;32]>{
  let mut bytes=self.bytes();bytes.extend_from_slice(&unhex::<64>(&self.signature)?);Ok(hash(&bytes))
 }
}

#[derive(Serialize,Deserialize,Clone,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EncryptedMessage{pub version:u8,pub session_id:String,pub ciphertext:String}
impl EncryptedMessage{
 pub fn parse_request(raw:&[u8])->R<Self>{Self::parse(raw,MAX_REQUEST_WIRE)}
 pub fn parse_response(raw:&[u8])->R<Self>{Self::parse(raw,MAX_RESPONSE_WIRE)}
 fn parse(raw:&[u8],max:usize)->R<Self>{
  if raw.len()>max{return Err(Error::Malformed)}
  let v:Self=serde_json::from_slice(raw).map_err(|_|Error::Malformed)?;
  if v.version!=VERSION{return Err(Error::Malformed)}unhex::<32>(&v.session_id)?;Ok(v)
 }
 fn decode(&self,limit:usize)->R<Vec<u8>>{
  // Bound before decoding, including the 16-byte authentication tag.
  let max=4*(limit+aead::CHACHA20_POLY1305.tag_len()+2)/3+4;
  if self.ciphertext.len()>max{return Err(Error::Malformed)}
  let b=STANDARD_NO_PAD.decode(&self.ciphertext).map_err(|_|Error::Malformed)?;
  if b.len()<aead::CHACHA20_POLY1305.tag_len()||b.len()>limit+aead::CHACHA20_POLY1305.tag_len()||
    STANDARD_NO_PAD.encode(&b)!=self.ciphertext{return Err(Error::Malformed)}Ok(b)
 }
}

struct KeyLength;
impl hkdf::KeyType for KeyLength{fn len(&self)->usize{32}}
struct SessionKeys{request:aead::LessSafeKey,response:aead::LessSafeKey}
fn derive(private:agreement::EphemeralPrivateKey,peer:&str,transcript:&[u8;32])->R<SessionKeys>{
 let peer=agreement::UnparsedPublicKey::new(&agreement::X25519,unhex::<32>(peer)?);
 agreement::agree_ephemeral(private,&peer,|shared|{
  let salt=hkdf::Salt::new(hkdf::HKDF_SHA256,transcript);let prk=salt.extract(shared);
  let make=|label:&[u8]|->R<aead::LessSafeKey>{
   let info=[label];let okm=prk.expand(&info,KeyLength).map_err(|_|Error::Crypto)?;
   let mut material=[0u8;32];okm.fill(&mut material).map_err(|_|Error::Crypto)?;
   let key=aead::UnboundKey::new(&aead::CHACHA20_POLY1305,&material).map_err(|_|Error::Crypto)?;
   material.fill(0);Ok(aead::LessSafeKey::new(key))
  };
  Ok(SessionKeys{request:make(b"ECLIPSE_HTTPS_V2_CLIENT_TO_SERVER")?,response:make(b"ECLIPSE_HTTPS_V2_SERVER_TO_CLIENT")?})
 }).map_err(|_|Error::Authentication)?
}
fn aad(transcript:&[u8;32],request_digest:Option<&[u8;32]>)->Vec<u8>{
 let mut b=Vec::with_capacity(100);
 match request_digest{None=>b.extend_from_slice(b"ECLIPSE_HTTPS_V2_REQUEST\0"),Some(_)=>b.extend_from_slice(b"ECLIPSE_HTTPS_V2_RESPONSE\0")}
 b.extend_from_slice(transcript);if let Some(d)=request_digest{b.extend_from_slice(d)}b
}
// Every direction has its own single-use derived key, held by move-only
// client/server types. Only one seal/open under each direction key is possible.
// The fixed nonce is valid *only* with these one-shot keys. Do not expose a
// reusable encryption API or serialize/persist SessionKeys.
fn seal(key:aead::LessSafeKey,transcript:&[u8;32],request_digest:Option<&[u8;32]>,id:&str,plain:&[u8],cap:usize)->R<(EncryptedMessage,[u8;32])>{
 if plain.len()>cap{return Err(Error::Malformed)}
 let mut buf=plain.to_vec();key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key([0;12]),aead::Aad::from(aad(transcript,request_digest)),&mut buf).map_err(|_|Error::Crypto)?;
 let digest=hash(&buf);
 Ok((EncryptedMessage{version:VERSION,session_id:id.into(),ciphertext:STANDARD_NO_PAD.encode(buf)},digest))
}
fn open(key:aead::LessSafeKey,transcript:&[u8;32],request_digest:Option<&[u8;32]>,id:&str,encrypted:&EncryptedMessage,cap:usize)->R<(Vec<u8>,[u8;32])>{
 if encrypted.version!=VERSION||encrypted.session_id!=id{return Err(Error::Authentication)}
 let mut buf=encrypted.decode(cap)?;let digest=hash(&buf);
 let len=key.open_in_place(aead::Nonce::assume_unique_for_key([0;12]),aead::Aad::from(aad(transcript,request_digest)),&mut buf).map_err(|_|Error::Authentication)?.len();
 buf.truncate(len);Ok((buf,digest))
}

pub struct ClientPending{hello:ClientHello,private:agreement::EphemeralPrivateKey}
impl ClientPending{
 /// Create a signed, short-lived hello using the existing enrolled Ed25519 key.
 pub fn begin(provider:&str,operation:SecureOperation,key:&Ed25519KeyPair,now:u64)->R<(ClientHello,Self)>{
  Self::begin_variant(provider,operation,key,now,false)
 }
 /// Experimental explicit identity hello. No negotiation or automatic fallback.
 /// Use only after an independently verified server declares this capability.
 pub fn begin_identity(provider:&str,operation:SecureOperation,key:&Ed25519KeyPair,now:u64)->R<(ClientHello,Self)>{
  Self::begin_variant(provider,operation,key,now,true)
 }
 fn begin_variant(provider:&str,operation:SecureOperation,key:&Ed25519KeyPair,now:u64,identity:bool)->R<(ClientHello,Self)>{
  if !provider_ok(provider){return Err(Error::Malformed)}
  let private=agreement::EphemeralPrivateKey::generate(&agreement::X25519,&SystemRandom::new()).map_err(|_|Error::Crypto)?;
  let public=private.compute_public_key().map_err(|_|Error::Crypto)?;
  let mut hello=ClientHello{version:if identity{IDENTITY_HELLO_VERSION}else{VERSION},provider:provider.into(),operation,client_ephemeral:hex(public.as_ref()),nonce:hex(&random32()?),issued_at:now,expires_at:now.checked_add(TTL).ok_or(Error::Expired)?,signature:String::new(),client_pin:identity.then(||hex(key.public_key().as_ref()))};
  hello.signature=hex(key.sign(&hello.bytes()).as_ref());
  Ok((hello.clone(),Self{hello,private}))
 }
 pub fn finish(self,server:&ServerHello,server_pin:&str,now:u64)->R<ClientSession>{
  server.check(&self.hello,server_pin,now)?;let transcript=server.transcript()?;
  let keys=derive(self.private,&server.server_ephemeral,&transcript)?;
  Ok(ClientSession{id:server.session_id.clone(),transcript,keys,expires_at:server.expires_at})
 }
}
pub struct ClientSession{id:String,transcript:[u8;32],keys:SessionKeys,expires_at:u64}
impl ClientSession{
 pub fn seal(self,plain:&[u8],now:u64)->R<(EncryptedMessage,ResponseOpener)>{
  if now>=self.expires_at{return Err(Error::Expired)}
  let (message,digest)=seal(self.keys.request,&self.transcript,None,&self.id,plain,MAX_REQUEST_PLAINTEXT)?;
  Ok((message,ResponseOpener{id:self.id,transcript:self.transcript,request_digest:digest,key:self.keys.response}))
 }
}
pub struct ResponseOpener{id:String,transcript:[u8;32],request_digest:[u8;32],key:aead::LessSafeKey}
impl ResponseOpener{
 /// The caller must still verify the server's signed inner receipt.
 pub fn open(self,encrypted:&EncryptedMessage)->R<Vec<u8>>{
  open(self.key,&self.transcript,Some(&self.request_digest),&self.id,encrypted,MAX_RESPONSE_PLAINTEXT).map(|v|v.0)
 }
}

struct PendingServer{provider:String,client_pin:String,operation:SecureOperation,expires_at:u64,transcript:[u8;32],keys:SessionKeys}
/// One process, bounded one-shot session table. Restart destroys all pending
/// sessions, not any durable Bridge approval or receipt. Entries are never
/// execution grants. Owner enrollment/policy is checked separately by caller.
pub struct ServerSessions{pending:HashMap<String,PendingServer>,seen:HashMap<String,u64>,last_now:Option<u64>}
impl Default for ServerSessions{fn default()->Self{Self::new()}}
impl ServerSessions{
 pub fn new()->Self{Self{pending:HashMap::new(),seen:HashMap::new(),last_now:None}}
 fn cleanup(&mut self,now:u64)->R<()>{if self.last_now.is_some_and(|n|now<n){return Err(Error::Expired)}self.last_now=Some(now);self.pending.retain(|_,p|p.expires_at>now);self.seen.retain(|_,e|*e>now);Ok(())}
 /// Explicit selector for future multi-client ingress wiring. Caller supplies
 /// only currently enrolled pins for the asserted provider from trusted owner
 /// state, plus the original legacy pin. Do not use before receipt isolation.
 pub fn begin_enrolled(&mut self,hello:&ClientHello,provider:&str,legacy_pin:&str,enrolled_pins:&[String],server:&Ed25519KeyPair,now:u64)->R<ServerHello>{
  if !provider_ok(provider)||hello.provider!=provider||enrolled_pins.is_empty()||enrolled_pins.len()>MAX_ENROLLED_CLIENTS{return Err(Error::Authentication)}
  let mut unique=std::collections::BTreeSet::new();
  for pin in enrolled_pins{if unhex::<32>(pin)?==[0;32]||!unique.insert(pin.as_str()){return Err(Error::Authentication)}}
  if !unique.contains(legacy_pin){return Err(Error::Authentication)}
  let pin=match (hello.version,hello.client_pin.as_deref()){
   (VERSION,None)=>legacy_pin,
   (IDENTITY_HELLO_VERSION,Some(pin)) if unique.contains(pin)=>pin,
   _=>return Err(Error::Authentication)
  };
  // One selected pin only. No signature trial across enrolled clients.
  self.begin(hello,pin,server,now)
 }
 pub fn begin(&mut self,hello:&ClientHello,current_client_pin:&str,server:&Ed25519KeyPair,now:u64)->R<ServerHello>{
  self.cleanup(now)?;
  hello.check(current_client_pin,now)?;
  let hello_digest=hello.digest()?;
  if self.seen.contains_key(&hello_digest){return Err(Error::Replay)}
  if self.pending.len()>=MAX_SESSIONS||self.seen.len()>=MAX_SESSIONS{return Err(Error::Capacity)}
  let private=agreement::EphemeralPrivateKey::generate(&agreement::X25519,&SystemRandom::new()).map_err(|_|Error::Crypto)?;
  let pubkey=private.compute_public_key().map_err(|_|Error::Crypto)?;
  let id=hex(&random32()?);if self.pending.contains_key(&id){return Err(Error::Crypto)}
  let expiry=hello.expires_at.min(now.checked_add(TTL).ok_or(Error::Expired)?);
  let mut reply=ServerHello{version:VERSION,hello_digest:hello_digest.clone(),session_id:id.clone(),server_ephemeral:hex(pubkey.as_ref()),issued_at:now,expires_at:expiry,signature:String::new()};
  reply.signature=hex(server.sign(&reply.bytes()).as_ref());
  let transcript=reply.transcript()?;let keys=derive(private,&hello.client_ephemeral,&transcript)?;
  self.seen.insert(hello_digest,hello.expires_at);
  self.pending.insert(id,PendingServer{provider:hello.provider.clone(),client_pin:current_client_pin.into(),operation:hello.operation,expires_at:expiry,transcript,keys});Ok(reply)
 }
 /// Consume the session before AEAD open. Tampering, retry or replay cannot
 /// preserve an old direction key for another accepted decrypt. Wrong path
 /// never changes the originally signed operation. A new session is required.
 pub fn accept(&mut self,message:&EncryptedMessage,operation:SecureOperation,now:u64)->R<(String,String,Vec<u8>,ResponseSealer)>{
  self.cleanup(now)?;
  if message.version!=VERSION{return Err(Error::Malformed)}unhex::<32>(&message.session_id)?;
  let session=self.pending.remove(&message.session_id).ok_or(Error::Replay)?;
  if session.operation!=operation{return Err(Error::Authentication)}
  let (plain,digest)=open(session.keys.request,&session.transcript,None,&message.session_id,message,MAX_REQUEST_PLAINTEXT)?;
  Ok((session.provider,session.client_pin,plain,ResponseSealer{id:message.session_id.clone(),transcript:session.transcript,request_digest:digest,key:session.keys.response}))
 }
}
pub struct ResponseSealer{id:String,transcript:[u8;32],request_digest:[u8;32],key:aead::LessSafeKey}
impl ResponseSealer{
 /// Only the caller's independently signed and authorized receipt may enter.
 pub fn seal(self,plain:&[u8])->R<EncryptedMessage>{
  seal(self.key,&self.transcript,Some(&self.request_digest),&self.id,plain,MAX_RESPONSE_PLAINTEXT).map(|v|v.0)
 }
}

#[cfg(test)]
mod tests{
 use super::*;
 fn key(n:u8)->Ed25519KeyPair{Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap()}
 fn pin(k:&Ed25519KeyPair)->String{hex(k.public_key().as_ref())}
 fn session(s:&mut ServerSessions,client:&Ed25519KeyPair,server:&Ed25519KeyPair,op:SecureOperation,now:u64)->(EncryptedMessage,ResponseOpener){
  let (hello,pending)=ClientPending::begin("chatgpt",op,client,now).unwrap();
  let reply=s.begin(&hello,&pin(client),server,now).unwrap();
  pending.finish(&reply,&pin(server),now).unwrap().seal(b"private command body",now).unwrap()
 }
 #[test]fn encrypted_exchange_is_one_shot_and_does_not_contain_plaintext(){
  let c=key(1);let s=key(2);let mut table=ServerSessions::new();
  let (h,p)=ClientPending::begin("chatgpt",SecureOperation::Submit,&c,100).unwrap();
  let hello=ClientHello::parse(&serde_json::to_vec(&h).unwrap()).unwrap();
  let server=table.begin(&hello,&pin(&c),&s,100).unwrap();
  assert!(matches!(table.begin(&hello,&pin(&c),&s,100),Err(Error::Replay)));
  let reply=ServerHello::parse(&serde_json::to_vec(&server).unwrap()).unwrap();
  let (encrypted,opener)=p.finish(&reply,&pin(&s),100).unwrap().seal(b"private command body",100).unwrap();
  let wire=serde_json::to_vec(&encrypted).unwrap();assert!(!String::from_utf8(wire.clone()).unwrap().contains("private command body"));
  let encrypted=EncryptedMessage::parse_request(&wire).unwrap();
  let (provider,client_pin,plain,sealer)=table.accept(&encrypted,SecureOperation::Submit,100).unwrap();
  assert_eq!(provider,"chatgpt");assert_eq!(plain,b"private command body");
  assert!(matches!(table.accept(&encrypted,SecureOperation::Submit,100),Err(Error::Replay)));
  let encrypted_reply=sealer.seal(b"private receipt").unwrap();
  let wire=serde_json::to_vec(&encrypted_reply).unwrap();assert!(!String::from_utf8(wire.clone()).unwrap().contains("private receipt"));
  assert_eq!(opener.open(&EncryptedMessage::parse_response(&wire).unwrap()).unwrap(),b"private receipt");
 }
 #[test]fn authentication_role_and_transcript_tampering_fail_closed(){
  let c=key(3);let s=key(4);let other=key(5);let mut table=ServerSessions::new();
  let (mut hello,pending)=ClientPending::begin("chatgpt",SecureOperation::Status,&c,100).unwrap();
  assert!(matches!(table.begin(&hello,&pin(&other),&s,100),Err(Error::Authentication)));
  hello.provider="gemini".into();assert!(matches!(table.begin(&hello,&pin(&c),&s,100),Err(Error::Authentication)));hello.provider="chatgpt".into();
  let mut server=table.begin(&hello,&pin(&c),&s,100).unwrap();server.session_id=hex(&[9;32]);
  assert!(matches!(pending.finish(&server,&pin(&s),100),Err(Error::Authentication)));
  let (hello,pending)=ClientPending::begin("chatgpt",SecureOperation::Status,&c,100).unwrap();
  let server=table.begin(&hello,&pin(&c),&s,100).unwrap();assert!(matches!(pending.finish(&server,&pin(&other),100),Err(Error::Authentication)));
  let (m,_)=session(&mut table,&c,&s,SecureOperation::Submit,100);
  assert!(matches!(table.accept(&m,SecureOperation::Status,100),Err(Error::Authentication)));
  assert!(matches!(table.accept(&m,SecureOperation::Submit,100),Err(Error::Replay)));
 }
 #[test]fn ciphertext_tamper_cross_session_and_restart_are_rejected(){
  let c=key(6);let s=key(7);let mut table=ServerSessions::new();
  let (m,_)=session(&mut table,&c,&s,SecureOperation::Submit,100);
  let mut bad=m.clone();let mut b=bad.decode(MAX_REQUEST_PLAINTEXT).unwrap();b[0]^=1;bad.ciphertext=STANDARD_NO_PAD.encode(b);
  assert!(matches!(table.accept(&bad,SecureOperation::Submit,100),Err(Error::Authentication)));
  assert!(matches!(table.accept(&m,SecureOperation::Submit,100),Err(Error::Replay)));
  let (a,o)=session(&mut table,&c,&s,SecureOperation::Submit,100);let (b,_)=session(&mut table,&c,&s,SecureOperation::Submit,100);
  assert!(a.ciphertext!=b.ciphertext);assert!(a.session_id!=b.session_id);
  let (_,_,_,sealer)=table.accept(&b,SecureOperation::Submit,100).unwrap();let mut reply=sealer.seal(b"receipt").unwrap();reply.session_id=a.session_id.clone();
  assert!(matches!(o.open(&reply),Err(Error::Authentication)));
  assert!(matches!(ServerSessions::new().accept(&a,SecureOperation::Submit,100),Err(Error::Replay)));
 }
 #[test]fn bounded_expiry_capacity_limits_and_invalid_frames(){
  let c=key(8);let s=key(9);let mut table=ServerSessions::new();
  for _ in 0..MAX_SESSIONS{let (h,_)=ClientPending::begin("gemini",SecureOperation::Status,&c,100).unwrap();table.begin(&h,&pin(&c),&s,100).unwrap();}
  let (h,_)=ClientPending::begin("gemini",SecureOperation::Status,&c,100).unwrap();
  assert!(matches!(table.begin(&h,&pin(&c),&s,100),Err(Error::Capacity)));
  assert!(matches!(table.begin(&h,&pin(&c),&s,99),Err(Error::Expired)));
  assert!(matches!(table.begin(&h,&pin(&c),&s,131),Err(Error::Expired)));
  let (m,_)=session(&mut table,&c,&s,SecureOperation::Status,131);
  assert!(matches!(table.accept(&m,SecureOperation::Status,161),Err(Error::Replay)));
  let (h,p)=ClientPending::begin("chatgpt",SecureOperation::Submit,&c,161).unwrap();let reply=table.begin(&h,&pin(&c),&s,161).unwrap();
  assert!(matches!(p.finish(&reply,&pin(&s),161).unwrap().seal(&vec![0;MAX_REQUEST_PLAINTEXT+1],161),Err(Error::Malformed)));
  assert!(EncryptedMessage::parse_request(&vec![0;MAX_REQUEST_WIRE+1]).is_err());
  assert!(ClientHello::parse(&vec![0;MAX_HELLO_BYTES+1]).is_err());
 }
 #[test]fn multi_client_explicit_hello_isolates_sessions_and_keeps_legacy_wire(){
  let a=key(21);let b=key(22);let server=key(23);let mut table=ServerSessions::new();
  let pins=vec![pin(&a),pin(&b)];let legacy=&pins[0];
  let (old,p)=ClientPending::begin("chatgpt",SecureOperation::Submit,&a,100).unwrap();
  assert_eq!(old.version,VERSION);
  assert!(!serde_json::to_value(&old).unwrap().as_object().unwrap().contains_key("client_pin"));
  let reply=table.begin_enrolled(&old,"chatgpt",legacy,&pins,&server,100).unwrap();
  let (old_msg,_)=p.finish(&reply,&pin(&server),100).unwrap().seal(b"legacy",100).unwrap();
  let (new,p)=ClientPending::begin_identity("chatgpt",SecureOperation::Submit,&b,100).unwrap();
  let new=ClientHello::parse(&serde_json::to_vec(&new).unwrap()).unwrap();
  assert_eq!(new.client_pin.as_deref(),Some(pins[1].as_str()));
  let reply=table.begin_enrolled(&new,"chatgpt",legacy,&pins,&server,100).unwrap();
  let (new_msg,opener)=p.finish(&reply,&pin(&server),100).unwrap().seal(b"new",100).unwrap();
  let (_,old_pin,plain,_)=table.accept(&old_msg,SecureOperation::Submit,100).unwrap();
  assert_eq!(old_pin,pins[0]);assert_eq!(plain,b"legacy");
  let (_,new_pin,plain,sealer)=table.accept(&new_msg,SecureOperation::Submit,100).unwrap();
  assert_eq!(new_pin,pins[1]);assert_eq!(plain,b"new");
  assert_eq!(opener.open(&sealer.seal(b"receipt").unwrap()).unwrap(),b"receipt");
  assert!(matches!(table.begin_enrolled(&new,"chatgpt",legacy,&pins,&server,100),Err(Error::Replay)));
 }
 #[test]fn multi_client_hello_rejects_swapped_pin_unknown_pin_and_downgrade(){
  let a=key(24);let b=key(25);let other=key(26);let server=key(27);let mut table=ServerSessions::new();
  let pins=vec![pin(&a),pin(&b)];let legacy=&pins[0];
  let (hello,_)=ClientPending::begin_identity("chatgpt",SecureOperation::Status,&b,100).unwrap();
  let mut forged=hello.clone();forged.client_pin=Some(pin(&a));
  assert!(matches!(table.begin_enrolled(&forged,"chatgpt",legacy,&pins,&server,100),Err(Error::Authentication)));
  forged=hello.clone();forged.version=VERSION;forged.client_pin=None;
  assert!(matches!(table.begin_enrolled(&forged,"chatgpt",legacy,&pins,&server,100),Err(Error::Authentication)));
  let (unknown,_)=ClientPending::begin_identity("chatgpt",SecureOperation::Status,&other,100).unwrap();
  assert!(matches!(table.begin_enrolled(&unknown,"chatgpt",legacy,&pins,&server,100),Err(Error::Authentication)));
  assert!(matches!(table.begin_enrolled(&hello,"gemini",legacy,&pins,&server,100),Err(Error::Authentication)));
  let (wrong_legacy,_)=ClientPending::begin("chatgpt",SecureOperation::Status,&b,100).unwrap();
  assert!(matches!(table.begin_enrolled(&wrong_legacy,"chatgpt",legacy,&pins,&server,100),Err(Error::Authentication)));
  assert!(matches!(table.begin_enrolled(&hello,"chatgpt",legacy,&[pin(&a),pin(&a)],&server,100),Err(Error::Authentication)));
  assert!(table.begin_enrolled(&hello,"chatgpt",legacy,&pins,&server,100).is_ok());
 }
 #[test]fn response_key_cannot_reflect_request_ciphertext(){
  let c=key(10);let s=key(11);let mut t=ServerSessions::new();
  let (m,o)=session(&mut t,&c,&s,SecureOperation::Status,100);
  assert!(matches!(o.open(&m),Err(Error::Authentication)));
 }
}
