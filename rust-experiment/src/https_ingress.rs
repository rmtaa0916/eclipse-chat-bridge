//! Authenticated HTTPS ingress proposals. No subprocess, dispatch permit,
//! execution receipt state, or remote approval is stored here.
#![cfg(target_os="linux")]
use crate::{installed_recipes::RegisteredRegistry, production_review::{ApprovalQueue,BackgroundProof,LocalReviewRoutes,RootPolicy},protocol::{Protocol,extended::{self,ExtendedRequest}},approved_runner::unix_now};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair,UnparsedPublicKey,ED25519}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params,OpenFlags};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,BufRead,Read,Write,IsTerminal},os::unix::fs::{MetadataExt,DirBuilderExt,OpenOptionsExt},path::{Path,PathBuf},time::{Duration,Instant}};
const MAX_PROPOSALS:u64=128;
const DOMAIN:&str="ECLIPSE_HTTPS_INGRESS_V1";
const DB:&str="proposals.sqlite";
const APP:i64=0x45484931;
const MAX_PAYLOAD:usize=8192;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Authentication,Expired,Malformed,Storage,Conflict,Capacity,Busy}
type R<T>=Result<T,Error>;
fn db(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}}
fn now()->R<u64>{unix_now().map_err(|_|Error::Expired)}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn sha(b:&[u8])->String{hex(&Sha256::digest(b))}
fn decode<const N:usize>(s:&str)->R<[u8;N]>{
 if s.len()!=2*N||!s.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v)){return Err(Error::Malformed)}
 let mut b=[0;N];for(i,v)in b.iter_mut().enumerate(){*v=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|Error::Malformed)?;}Ok(b)
}
fn protocol(p:&str)->R<Protocol>{match p{"chatgpt"=>Ok(Protocol::Chatgpt),"gemini"=>Ok(Protocol::Gemini),_=>Err(Error::Scope)}}
fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Storage)?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Storage)?!=p||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err(Error::Scope)}Ok(())
}
fn private_file(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Storage)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.nlink()!=1||m.mode()&0o7777!=0o600{return Err(Error::Scope)}Ok(())
}
fn write_private(p:&Path,bytes:&[u8])->R<()>{
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|Error::Storage)?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)
}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct Rule{provider:String,client_public_key:String,recipe_digest:String,root_alias:String,profile_digest:String}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct OwnerPolicy{schema_version:u8,route_digest:String,root_policy_digest:String,registry_digest:String,issued_at:u64,expires_at:u64,rules:Vec<Rule>}
#[derive(Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct Envelope{pub payload_json:String,pub signature:String}
#[derive(Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Payload{schema_version:u8,provider:String,route_digest:String,root_policy_digest:String,registry_digest:String,profile_digest:String,root_alias:String,issued_at:u64,expires_at:u64,request:serde_json::Value}
#[derive(Clone,Copy,Eq,PartialEq)]pub enum Operation{Submit,Status}
impl Operation{fn name(self)->&'static str{match self{Self::Submit=>"submit",Self::Status=>"status"}}}
fn signature_bytes(op:Operation,payload:&str)->String{format!("{DOMAIN}\n{}\n{payload}\n",op.name())}
fn canonical(raw:&str)->R<Payload>{
 if raw.len()>MAX_PAYLOAD{return Err(Error::Malformed)}
 let v:serde_json::Value=serde_json::from_str(raw).map_err(|_|Error::Malformed)?;
 if serde_json::to_string(&v).map_err(|_|Error::Malformed)?!=raw{return Err(Error::Malformed)}
 serde_json::from_value(v).map_err(|_|Error::Malformed)
}
#[derive(Clone)]
pub struct ValidatedRequest{request:ExtendedRequest,envelope:Envelope,expires:u64,binding:String}
impl ValidatedRequest{
 pub fn request(&self)->&ExtendedRequest{&self.request}
 pub fn binding(&self)->&str{&self.binding}
 pub(crate) fn matches_proof(&self,proof:&BackgroundProof)->bool{
  canonical(&self.envelope.payload_json).is_ok_and(|p|proof.request()==&self.request&&proof.route_digest()==p.route_digest&&proof.root_policy_digest()==p.root_policy_digest&&proof.registered_registry_digest()==Some(p.registry_digest.as_str())&&proof.profile_digest()==Some(p.profile_digest.as_str())&&proof.root_alias()==p.root_alias)
 }
}
fn binding(p:&Payload,r:&ExtendedRequest)->String{
 sha(format!("ECLIPSE_HTTPS_SCOPE_V1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",p.provider,p.route_digest,p.root_policy_digest,p.registry_digest,p.profile_digest,p.root_alias,r.id,r.fingerprint).as_bytes())
}
#[derive(Clone)]
pub struct Ingress{root:PathBuf,routes:LocalReviewRoutes,policy:RootPolicy}
impl Ingress{
 fn check_root(root:&Path)->R<()>{
  private_dir(root)?;
  if !root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-https-ingress-")){return Err(Error::Scope)}Ok(())
 }
 pub fn open(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->R<Self>{
  Self::check_root(root)?;let value=Self{root:root.into(),routes:routes.clone(),policy:policy.clone()};value.db()?;Ok(value)
 }
 fn identity(&self)->R<String>{
  Self::check_root(&self.root)?;let m=fs::symlink_metadata(&self.root).map_err(|_|Error::Storage)?;
  Ok(sha(format!("https-proposals-v1\n{}\n{}\n{}\n{}\n",self.routes.route_digest(),self.policy.digest(),m.dev(),m.ino()).as_bytes()))
 }
 fn db(&self)->R<Connection>{self.db_mode(false)}
 fn db_mode(&self,read_only:bool)->R<Connection>{
  Self::check_root(&self.root)?;private_file(&self.root.join(DB))?;
  for ext in ["-journal","-wal","-shm"]{let p=self.root.join(format!("{DB}{ext}"));match fs::symlink_metadata(&p){Ok(_)=>private_file(&p)?,Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Storage)}}
  let flags=if read_only{OpenFlags::SQLITE_OPEN_READ_ONLY}else{OpenFlags::SQLITE_OPEN_READ_WRITE};
  let c=Connection::open_with_flags(self.root.join(DB),flags|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(db)?;
  c.busy_timeout(Duration::from_millis(300)).map_err(db)?;
  c.execute_batch(if read_only{"PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;"}else{"PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;"}).map_err(db)?;
  if c.pragma_query_value(None,"application_id",|r|r.get::<_,i64>(0)).map_err(db)?!=APP||
     c.query_row("SELECT count(*) FROM identity",[],|r|r.get::<_,i64>(0)).map_err(db)?!=1||c.query_row("SELECT identity FROM identity",[],|r|r.get::<_,String>(0)).map_err(db)?!=self.identity()?{return Err(Error::Scope)}Ok(c)
 }
 fn owner(&self,registry:&RegisteredRegistry)->R<OwnerPolicy>{
  let raw=crate::runtime_profile::read_owner_recipe(&self.root.join("owner.json")).map_err(|_|Error::Scope)?;
  let p:OwnerPolicy=serde_json::from_slice(&raw).map_err(|_|Error::Malformed)?;
  let n=now()?;
  if p.schema_version!=1||p.route_digest!=self.routes.route_digest()||p.root_policy_digest!=self.policy.digest()||p.registry_digest!=registry.digest()||
   p.issued_at>n||p.expires_at<=n||p.expires_at>registry.https_expiry()||p.expires_at.saturating_sub(p.issued_at)>7*86400||!(1..=2).contains(&p.rules.len()){return Err(Error::Scope)}
  let mut seen=std::collections::BTreeSet::new();
  for rule in &p.rules{protocol(&rule.provider)?;if !seen.insert(rule.provider.clone())||decode::<32>(&rule.client_public_key)?.iter().all(|v|*v==0){return Err(Error::Scope)}}
  Ok(p)
 }
 pub fn authenticate(&self,registry:&RegisteredRegistry,op:Operation,e:&Envelope)->R<ValidatedRequest>{
  let owner=self.owner(registry)?;let p=canonical(&e.payload_json)?;let n=now()?;
  if p.schema_version!=1||p.route_digest!=owner.route_digest||p.root_policy_digest!=owner.root_policy_digest||p.registry_digest!=owner.registry_digest||
   p.issued_at>n.saturating_add(5)||n.saturating_sub(p.issued_at)>60||p.expires_at<=n||p.expires_at<=p.issued_at||p.expires_at-p.issued_at>60||p.expires_at>owner.expires_at{return Err(Error::Expired)}
  let provider=protocol(&p.provider)?;
  let rule=owner.rules.iter().find(|r|r.provider==p.provider).ok_or(Error::Scope)?;
  if p.profile_digest!=rule.profile_digest||p.root_alias!=rule.root_alias{return Err(Error::Scope)}
  let key=decode::<32>(&rule.client_public_key)?;let sig=decode::<64>(&e.signature)?;
  UnparsedPublicKey::new(&ED25519,key).verify(signature_bytes(op,&e.payload_json).as_bytes(),&sig).map_err(|_|Error::Authentication)?;
  let request=extended::parse_review_transport_request(provider,&p.request.to_string()).map_err(|_|Error::Malformed)?;
  let actual=registry.https_git_scope(&request,&self.routes,&self.policy).map_err(|_|Error::Scope)?;
  if actual.profile_digest!=rule.profile_digest||actual.root_alias!=rule.root_alias||actual.recipe_digest!=rule.recipe_digest{return Err(Error::Scope)}
  let bind=binding(&p,&request);Ok(ValidatedRequest{request,envelope:e.clone(),expires:p.expires_at,binding:bind})
 }
 /// A verified proposal can only enter the existing approval path. No claim,
 /// permit, execution status, or receipt lives in this bounded inbox.
 pub fn submit(&self,registry:&RegisteredRegistry,e:&Envelope)->R<ValidatedRequest>{
  let v=self.authenticate(registry,Operation::Submit,e)?;
  let raw=serde_json::to_string(e).map_err(|_|Error::Malformed)?;
  let mut c=self.db()?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  let old:Option<(String,String)>=tx.query_row("SELECT provider,fingerprint FROM proposals WHERE id=?1",[&v.request.id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db)?;
  if let Some((provider,fp))=old{if provider!=code(v.request.protocol)||fp!=v.request.fingerprint{return Err(Error::Conflict)}}
  else{
   let count:u64=tx.query_row("SELECT count(*) FROM proposals",[],|r|r.get(0)).map_err(db)?;
   if count>=MAX_PROPOSALS{return Err(Error::Capacity)}
   tx.execute("INSERT INTO proposals(id,provider,fingerprint,envelope,expires_at) VALUES(?1,?2,?3,?4,?5)",params![v.request.id,code(v.request.protocol),v.request.fingerprint,raw,v.expires]).map_err(db)?;
  }
  tx.commit().map_err(db)?;Ok(v)
 }
 pub fn contains(&self,r:&ExtendedRequest)->R<bool>{
  let c=self.db_mode(true)?;let row:Option<(String,String)>=c.query_row("SELECT provider,fingerprint FROM proposals WHERE id=?1",[&r.id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db)?;
  match row{None=>Ok(false),Some((p,fp))if p==code(r.protocol)&&fp==r.fingerprint=>Ok(true),_=>Err(Error::Conflict)}
 }
 pub fn wake_stamp(&self)->R<(i64,i64,u64)>{
  private_file(&self.root.join(DB))?;let m=fs::symlink_metadata(self.root.join(DB)).map_err(|_|Error::Storage)?;
  Ok((m.mtime(),m.mtime_nsec(),m.len()))
 }
 fn exact_proposal(&self,id:&str,e:&Envelope)->bool{
  self.db().and_then(|c|{
   let raw:String=c.query_row("SELECT envelope FROM proposals WHERE id=?1",[id],|r|r.get(0)).map_err(db)?;
   Ok(raw==serde_json::to_string(e).map_err(|_|Error::Malformed)?)
  }).unwrap_or(false)
 }
 pub fn generation(&self)->R<u64>{self.db()?.query_row("SELECT COALESCE(max(seq),0) FROM proposals",[],|r|r.get(0)).map_err(db)}
 pub fn pending(&self,registry:&RegisteredRegistry)->R<Vec<ValidatedRequest>>{
  let c=self.db()?;let mut st=c.prepare("SELECT id,provider,fingerprint,envelope FROM proposals WHERE expires_at>?1 ORDER BY seq LIMIT 129").map_err(db)?;
  let rows=st.query_map([now()?],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).map_err(db)?;
  let mut result=vec![];let mut count=0;
  for row in rows{count+=1;if count>MAX_PROPOSALS{return Err(Error::Capacity)}
   let(id,p,fp,raw)=row.map_err(db)?;let e:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
   if let Ok(v)=self.authenticate(registry,Operation::Submit,&e){
    if v.request.id!=id||code(v.request.protocol)!=p||v.request.fingerprint!=fp{return Err(Error::Conflict)}result.push(v)
   }
  }Ok(result)
 }
 /// Worker-local admission. At most one existing standing grant, only if no
 /// grant is already waiting. Never claims or dispatches.
 pub fn admit_one(&self,registry:&RegisteredRegistry,queue:&mut ApprovalQueue)->R<bool>{
  if !queue.list_approved().map_err(|_|Error::Busy)?.is_empty(){return Ok(false)}
  for v in self.pending(registry)?{
   if queue.approve_registered_standing(registry,&v.request).map_err(|_|Error::Scope)?{return Ok(true)}
  }Ok(false)
 }
 /// Exact signed inbox read after ordinary independent owner review, before
 /// the global claim/permit. Freshness will also be rechecked in dispatch.
 pub(crate) fn observe(&self,registry:&RegisteredRegistry,proof:&BackgroundProof)->R<Option<HttpsObservation>>{
  if !matches!(proof.request().action,crate::protocol::extended::ExtendedAction::RunRegistered{..}){return Ok(None)}
  let c=self.db()?;let raw:Option<String>=c.query_row("SELECT envelope FROM proposals WHERE id=?1",[&proof.request().id],|r|r.get(0)).optional().map_err(db)?;
  let Some(raw)=raw else{return Ok(None)};
  if !self.contains(proof.request())?{return Err(Error::Conflict)}
  let e:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
  let v=match self.authenticate(registry,Operation::Submit,&e){Ok(v)=>v,Err(Error::Expired|Error::Scope|Error::Authentication)=>return Ok(None),Err(e)=>return Err(e)};
  if !v.matches_proof(proof)||self.routes.doc_for(v.request.protocol)!=proof.doc_id(){return Err(Error::Conflict)}
  let p=canonical(&e.payload_json)?;
  if proof.profile_digest()!=Some(p.profile_digest.as_str())||proof.root_alias()!=p.root_alias{return Err(Error::Scope)}
  Ok(Some(HttpsObservation{ingress:self.clone(),registry:registry.clone(),proposal:v,approval:proof.proof_digest().into(),document:proof.doc_id().into(),observed:Instant::now(),revision:sha(raw.as_bytes())}))
 }
 pub fn server_key(&self)->R<Ed25519KeyPair>{
  let b=crate::runtime_profile::read_owner_recipe(&self.root.join("server-key.pk8")).map_err(|_|Error::Scope)?;
  Ed25519KeyPair::from_pkcs8(&b).map_err(|_|Error::Scope)
 }
 pub fn enroll(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,profile_parent:&Path,clients:&[(String,String)])->R<()>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!(1..=2).contains(&clients.len()){return Err(Error::Scope)}
  let mut rules=vec![];let mut seen=std::collections::BTreeSet::new();
  for(provider,key)in clients{
   let p=protocol(provider)?;
   if !seen.insert(provider.clone())||decode::<32>(key)?.iter().all(|v|*v==0){return Err(Error::Scope)}
   let rule=registry.https_git_enrollment(p,routes,policy,profile_parent).map_err(|_|Error::Scope)?;
   rules.push(Rule{provider:provider.clone(),client_public_key:key.clone(),recipe_digest:rule.recipe_digest,root_alias:rule.root_alias,profile_digest:rule.profile_digest});
  }
  let n=now()?;let owner=OwnerPolicy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:policy.digest().into(),registry_digest:registry.digest().into(),issued_at:n,expires_at:registry.https_expiry(),rules};
  if owner.expires_at<=n||owner.expires_at-n>7*86400{return Err(Error::Expired)}
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;let approval=sha(&raw);
  println!("Restricted direct transport enrollment (existing Git-version selector only): {}\nExpires no later than the existing owner registry. No approval expansion. Type ENABLE {approval} to authorize this transport key binding.",serde_json::to_string_pretty(&owner).map_err(|_|Error::Malformed)?);
  io::stdout().flush().map_err(|_|Error::Storage)?;let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\n','\r'])!=format!("ENABLE {approval}"){return Err(Error::Authentication)}
  for r in &owner.rules{let checked=registry.https_git_enrollment(protocol(&r.provider)?,routes,policy,profile_parent).map_err(|_|Error::Scope)?;
   if checked.recipe_digest!=r.recipe_digest||checked.profile_digest!=r.profile_digest||checked.root_alias!=r.root_alias{return Err(Error::Scope)}}
  Self::init(root,routes,policy,&owner)?;
  let opened=Self::open(root,routes,policy)?;
  println!("HTTPS ingress enrolled, server PUBLIC key: {}. No action executed.",hex(opened.server_key()?.public_key().as_ref()));
  Ok(())
 }
 fn init(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,owner:&OwnerPolicy)->R<()>{
  private_dir(root.parent().ok_or(Error::Scope)?)?;
  if !root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-https-ingress-")){return Err(Error::Scope)}
  fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Storage)?;Self::check_root(root)?;
  write_private(&root.join("owner.json"),&serde_json::to_vec(owner).map_err(|_|Error::Malformed)?)?;
  let pkcs8=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|Error::Storage)?;
  write_private(&root.join("server-key.pk8"),pkcs8.as_ref())?;write_private(&root.join(DB),b"")?;
  let value=Self{root:root.into(),routes:routes.clone(),policy:policy.clone()};
  let c=Connection::open_with_flags(root.join(DB),OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(db)?;
  c.pragma_update(None,"application_id",APP).map_err(db)?;
  c.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE; CREATE TABLE identity(identity TEXT NOT NULL); CREATE TABLE proposals(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,provider TEXT NOT NULL,fingerprint TEXT NOT NULL,envelope TEXT NOT NULL,expires_at INTEGER NOT NULL); COMMIT;").map_err(db)?;
  c.execute("INSERT INTO identity(identity) VALUES(?1)",[value.identity()?]).map_err(db)?;
  File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(())
 }
}
/// Sealed authenticated local observation. No ability to execute. Rechecks
/// live enrolled public key, registry, exact proposal and independent proof.
pub(crate) struct HttpsObservation{ingress:Ingress,registry:RegisteredRegistry,proposal:ValidatedRequest,approval:String,document:String,observed:Instant,revision:String}
impl HttpsObservation{
 pub(crate) fn request(&self)->&ExtendedRequest{&self.proposal.request}
 pub(crate) fn doc(&self)->&str{&self.document}
 pub(crate) fn route(&self)->&str{self.ingress.routes.route_digest()}
 pub(crate) fn approval(&self)->&str{&self.approval}
 pub(crate) fn revision(&self)->&str{&self.revision}
 pub(crate) fn fresh(&self,proof:&BackgroundProof)->bool{
  self.observed.elapsed()<=Duration::from_secs(5)&&now().is_ok_and(|n|n<self.proposal.expires&&n<proof.expires_at())&&
  self.approval==proof.proof_digest()&&self.document==proof.doc_id()&&self.proposal.matches_proof(proof)&&
  self.ingress.exact_proposal(&proof.request().id,&self.proposal.envelope)&&self.ingress.authenticate(&self.registry,Operation::Submit,&self.proposal.envelope).is_ok_and(|v|v.request==*proof.request())
 }
}
pub fn public_key(key:&Ed25519KeyPair)->String{hex(key.public_key().as_ref())}
pub fn challenge(key:&Ed25519KeyPair,nonce:&str)->R<serde_json::Value>{
 decode::<32>(nonce)?;let public=public_key(key);
 let signed=format!("ECLIPSE_HTTPS_INGRESS_CHALLENGE_V1\n{nonce}\n{public}\n");
 Ok(serde_json::json!({"nonce":nonce,"server_public_key":public,"signature":hex(key.sign(signed.as_bytes()).as_ref())}))
}
/// Sign only a narrow, safe projection of an existing verified receipt/state.
/// The caller is authenticated independently; no path/profile/credential values
/// from the underlying command receipt are returned.
pub fn signed_result(key:&Ed25519KeyPair,value:&serde_json::Value)->R<serde_json::Value>{
 let text=serde_json::to_string(value).map_err(|_|Error::Malformed)?;
 if text.len()>4096{return Err(Error::Capacity)}
 let signature=hex(key.sign(format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V1\n{text}\n").as_bytes()).as_ref());
 Ok(serde_json::json!({"receipt_json":text,"signature":signature}))
}

#[cfg(test)]
pub(crate) fn test_enroll(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,profile_parent:&Path,provider:Protocol)->(Ingress,Ed25519KeyPair){
 let recipe=registry.https_git_enrollment(provider,routes,policy,profile_parent).unwrap();
 let k=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(k.as_ref()).unwrap();
 let owner=OwnerPolicy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:policy.digest().into(),registry_digest:registry.digest().into(),issued_at:now().unwrap(),expires_at:registry.https_expiry(),rules:vec![Rule{provider:code(provider).into(),client_public_key:public_key(&key),recipe_digest:recipe.recipe_digest,root_alias:recipe.root_alias,profile_digest:recipe.profile_digest}]};
 Ingress::init(root,routes,policy,&owner).unwrap();(Ingress::open(root,routes,policy).unwrap(),key)
}
#[cfg(test)]
pub(crate) fn test_sign(ingress:&Ingress,registry:&RegisteredRegistry,key:&Ed25519KeyPair,op:Operation,id:&str)->Envelope{
 let owner=ingress.owner(registry).unwrap();let rule=&owner.rules[0];let n=now().unwrap();
 let value=serde_json::json!({"schema_version":1,"provider":rule.provider,"route_digest":owner.route_digest,"root_policy_digest":owner.root_policy_digest,"registry_digest":owner.registry_digest,"profile_digest":rule.profile_digest,"root_alias":rule.root_alias,"issued_at":n,"expires_at":n+55,"request":{"id":id,"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":rule.recipe_digest,"device_requirement":"background"}});
 let raw=serde_json::to_string(&value).unwrap();let sig=hex(key.sign(signature_bytes(op,&raw).as_bytes()).as_ref());Envelope{payload_json:raw,signature:sig}
}

/// Verified response at the caller side, bound to the exact signed request
/// scope. This is not an execution permit and never changes an ID.
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum RemoteState{Completed,Failed,Accepted,Approved,Queued,Running,Busy,Hold,Unknown,ReviewRequired}
pub struct VerifiedStatus{state:RemoteState,request:ExtendedRequest,value:serde_json::Value}
impl VerifiedStatus{pub fn state(&self)->RemoteState{self.state}pub fn value(&self)->&serde_json::Value{&self.value}}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct SignedResponse{receipt_json:String,signature:String}
pub fn verify_response(server_public:&str,expected_payload_json:&str,response:&[u8])->R<VerifiedStatus>{
 if response.len()>8192{return Err(Error::Malformed)}
 let expected=canonical(expected_payload_json)?;
 let request=extended::parse_review_transport_request(protocol(&expected.provider)?,&expected.request.to_string()).map_err(|_|Error::Malformed)?;
 if !matches!(&request.action,crate::protocol::extended::ExtendedAction::RunRegistered{recipe_id,..}if recipe_id=="registered-git-version"){return Err(Error::Scope)}
 let signed:SignedResponse=serde_json::from_slice(response).map_err(|_|Error::Malformed)?;
 if signed.receipt_json.len()>4096{return Err(Error::Malformed)}
 let public=decode::<32>(server_public)?;
 UnparsedPublicKey::new(&ED25519,public).verify(format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V1\n{}\n",signed.receipt_json).as_bytes(),&decode::<64>(&signed.signature)?).map_err(|_|Error::Authentication)?;
 let value:serde_json::Value=serde_json::from_str(&signed.receipt_json).map_err(|_|Error::Malformed)?;
 if value["id"].as_str()!=Some(request.id.as_str())||value["fingerprint"].as_str()!=Some(request.fingerprint.as_str())||value["scope_binding"].as_str()!=Some(binding(&expected,&request).as_str()){return Err(Error::Scope)}
 let state=match value["status"].as_str(){
  Some("completed")=>RemoteState::Completed,Some("failed")=>RemoteState::Failed,Some("accepted")=>RemoteState::Accepted,
  Some("approved")=>RemoteState::Approved,Some("queued")=>RemoteState::Queued,Some("running")=>RemoteState::Running,
  Some("busy")=>RemoteState::Busy,Some("hold")=>RemoteState::Hold,Some("unknown")=>RemoteState::Unknown,Some("review_required")=>RemoteState::ReviewRequired,_=>return Err(Error::Malformed)
 };
 if matches!(state,RemoteState::Completed|RemoteState::Failed){
  decode::<32>(value["receipt_digest"].as_str().ok_or(Error::Malformed)?)?;
  if value["recipe_id"]!="registered-git-version"{return Err(Error::Scope)}
  if state==RemoteState::Completed&&(value["exit_code"].as_i64()!=Some(0)||!value["stdout"].as_str().is_some_and(|v|v.len()<=128&&v.starts_with("git version ")&&v.trim().lines().count()==1)){return Err(Error::Malformed)}
 }
 Ok(VerifiedStatus{state,request,value})
}
/// Caller must supply a freshly verified exact Docs state. The planner cannot
/// query Docs or send anything, and never treats a timeout as nonexecution.
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum DocsState{VerifiedAbsent,ExactPending,ExactReceipt,ConflictOrUnknown}
#[derive(Debug,PartialEq)]pub enum Fallback{UseTerminalReceipt,Wait,Review,SameIdDocsProposal(serde_json::Value)}
pub fn fallback(status:&VerifiedStatus,docs:DocsState)->Fallback{
 match status.state{
  RemoteState::Completed|RemoteState::Failed=>Fallback::UseTerminalReceipt,
  RemoteState::Hold|RemoteState::ReviewRequired=>Fallback::Review,
  _=>match docs{
   DocsState::ConflictOrUnknown=>Fallback::Review,
   DocsState::ExactPending|DocsState::ExactReceipt=>Fallback::Wait,
   DocsState::VerifiedAbsent=>match status.state{
    RemoteState::Unknown|RemoteState::Accepted|RemoteState::Approved|RemoteState::Queued=>Fallback::SameIdDocsProposal(status.request.payload.clone()),
    _=>Fallback::Wait
   }
  }
 }
}
#[cfg(test)]
mod client_tests{
 use super::*;
 #[test]fn signed_scope_and_same_id_fallback_after_verified_status(){
  let p=serde_json::json!({"schema_version":1,"provider":"chatgpt","route_digest":"a".repeat(64),"root_policy_digest":"b".repeat(64),"registry_digest":"c".repeat(64),"profile_digest":"d".repeat(64),"root_alias":"fixture-root","issued_at":100,"expires_at":150,"request":{"id":"auto-https-client-fixture","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"e".repeat(64),"device_requirement":"background"}});
  let payload=serde_json::to_string(&p).unwrap();let expected=canonical(&payload).unwrap();
  let r=extended::parse_review_transport_request(Protocol::Chatgpt,&p["request"].to_string()).unwrap();
  let key=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
  let sign=|status:&str|serde_json::to_vec(&signed_result(&key,&serde_json::json!({"status":status,"id":r.id,"fingerprint":r.fingerprint,"scope_binding":binding(&expected,&r)})).unwrap()).unwrap();
  let v=verify_response(&public_key(&key),&payload,&sign("accepted")).unwrap();
  assert_eq!(fallback(&v,DocsState::VerifiedAbsent),Fallback::SameIdDocsProposal(r.payload.clone()));
  assert_eq!(fallback(&v,DocsState::ConflictOrUnknown),Fallback::Review);
  assert_eq!(fallback(&verify_response(&public_key(&key),&payload,&sign("running")).unwrap(),DocsState::VerifiedAbsent),Fallback::Wait);
  assert_eq!(fallback(&verify_response(&public_key(&key),&payload,&sign("hold")).unwrap(),DocsState::VerifiedAbsent),Fallback::Review);
  let mut bad=p.clone();bad["provider"]=serde_json::json!("gemini");assert!(verify_response(&public_key(&key),&bad.to_string(),&sign("accepted")).is_err());
 }
}
