//! Authenticated HTTPS ingress proposals. No subprocess, dispatch permit,
//! execution receipt state, or remote approval is stored here.
#![cfg(target_os="linux")]
use crate::{installed_recipes::RegisteredRegistry, production_review::{ApprovalQueue,BackgroundProof,LocalReviewRoutes,RootPolicy,StandingAuthorization},protocol::{Protocol,extended::{self,ExtendedRequest}},approved_runner::unix_now};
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
const MAX_PARITY_PAYLOAD:usize=64*1024;
const MAX_PARITY_RECEIPT:usize=1024*1024;
const PARITY_DOMAIN:&str="ECLIPSE_HTTPS_INGRESS_V2";
#[path="https_transport_renewal.rs"] mod renewal;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Authentication,Expired,Malformed,Storage,Conflict,Capacity,Busy}
type R<T>=Result<T,Error>;
fn db(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}}
fn now()->R<u64>{unix_now().map_err(|_|Error::Expired)}
/// An exact previously live row may have expired and been purged between
/// bounded snapshot reads. A still-live disappearance is an integrity fault.
fn snapshot_disappeared(prior_expiry:u64,n:u64)->R<()>{if n>=prior_expiry{Ok(())}else{Err(Error::Conflict)}}
fn reusable_inventory_error(e:crate::production_review::Error)->Error{
 use crate::production_review::Error as Q;
 if e!=Q::Busy{eprintln!("Capability approval inventory refused: {e:?}");}
 match e{Q::Busy=>Error::Busy,Q::ClockRollback|Q::Conflict=>Error::Conflict,Q::Storage|Q::LocalFile=>Error::Storage,Q::Capacity=>Error::Capacity,_=>Error::Scope}
}
fn reusable_grant_result(r:crate::production_review::Result<bool>)->R<bool>{
 use crate::production_review::Error as Q;
 match r{Ok(v)=>Ok(v),Err(Q::Expired)=>Ok(false),Err(e)=>Err(reusable_inventory_error(e))}
}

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
impl Operation{pub fn name(self)->&'static str{match self{Self::Submit=>"submit",Self::Status=>"status"}}}
fn signature_bytes(op:Operation,payload:&str)->String{format!("{DOMAIN}\n{}\n{payload}\n",op.name())}
fn canonical(raw:&str)->R<Payload>{
 if raw.len()>MAX_PAYLOAD{return Err(Error::Malformed)}
 let v:serde_json::Value=serde_json::from_str(raw).map_err(|_|Error::Malformed)?;
 if serde_json::to_string(&v).map_err(|_|Error::Malformed)?!=raw{return Err(Error::Malformed)}
 serde_json::from_value(v).map_err(|_|Error::Malformed)
}

#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct ParityRule{provider:String,client_public_key:String,root_alias:String,profile_digest:Option<String>,actions:Vec<String>}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct ParityPolicy{schema_version:u8,route_digest:String,root_policy_digest:String,issued_at:u64,expires_at:u64,rules:Vec<ParityRule>,#[serde(default,skip_serializing_if="Option::is_none")]registered_only:Option<RegisteredOnly>}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct RegisteredOnly{registry_digest:String,recipes:Vec<RegisteredBinding>,#[serde(default,skip_serializing_if="Vec::is_empty")]historical_status_recipes:Vec<RegisteredBinding>,#[serde(default,skip_serializing_if="Vec::is_empty")]historical_capability_scopes:Vec<CapabilityTransportScope>,#[serde(default,skip_serializing_if="Option::is_none")]capability_scope:Option<CapabilityTransportScope>}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct CapabilityTransportScope{policy_digest:String,bindings:Vec<CapabilityTransportBinding>}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct CapabilityTransportBinding{provider:String,root_alias:String,capability_id:String}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct RegisteredBinding{provider:String,root_alias:String,profile_digest:String,recipe_digest:String,#[serde(default,skip_serializing_if="Option::is_none")]recipe_id:Option<String>}
impl RegisteredBinding { fn selector(&self)->&str{self.recipe_id.as_deref().unwrap_or("registered-git-version")} fn matches_request(&self,provider:&str,root_alias:&str,profile:Option<&str>,request:&serde_json::Value)->bool{self.provider==provider&&self.root_alias==root_alias&&Some(self.profile_digest.as_str())==profile&&request["recipe_id"].as_str()==Some(self.selector())&&request["recipe_digest"].as_str()==Some(self.recipe_digest.as_str())} }
#[derive(Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct ParityPayload{schema_version:u8,provider:String,route_digest:String,root_policy_digest:String,transport_scope_digest:String,registry_digest:Option<String>,profile_digest:Option<String>,root_alias:String,issued_at:u64,expires_at:u64,request:serde_json::Value}
fn parity_signature_bytes(op:Operation,payload:&str)->String{format!("{PARITY_DOMAIN}\n{}\n{payload}\n",op.name())}
fn canonical_parity(raw:&str)->R<ParityPayload>{
 if raw.len()>MAX_PARITY_PAYLOAD{return Err(Error::Malformed)}
 let v:serde_json::Value=serde_json::from_str(raw).map_err(|_|Error::Malformed)?;
 if serde_json::to_string(&v).map_err(|_|Error::Malformed)?!=raw{return Err(Error::Malformed)}
 let p:ParityPayload=serde_json::from_value(v).map_err(|_|Error::Malformed)?;
 if p.schema_version!=2{return Err(Error::Malformed)}Ok(p)
}
fn parity_binding(p:&ParityPayload,r:&ExtendedRequest)->String{
 sha(format!("ECLIPSE_HTTPS_SCOPE_V2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",p.provider,p.route_digest,p.root_policy_digest,p.transport_scope_digest,p.registry_digest.as_deref().unwrap_or("-"),p.profile_digest.as_deref().unwrap_or("-"),p.root_alias,r.id,r.fingerprint).as_bytes())
}
fn capability_request_matches(restricted:&RegisteredOnly,provider:&str,alias:&str,profile:Option<&str>,request:&ExtendedRequest)->R<()>{
 let cap=restricted.capability_scope.as_ref().ok_or(Error::Scope)?;capability_scope_matches(cap,provider,alias,profile,request)
}
fn capability_scope_matches(cap:&CapabilityTransportScope,provider:&str,alias:&str,profile:Option<&str>,request:&ExtendedRequest)->R<()>{
 let crate::protocol::extended::ExtendedAction::RunCapability{capability_json}=&request.action else{return Err(Error::Scope)};
 let r=crate::owner_capabilities::CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::Scope)?;
 if profile.is_some()||r.provider!=provider||r.root_alias!=alias||r.policy_sha256!=cap.policy_digest||r.fingerprint().map_err(|_|Error::Scope)?!=request.fingerprint||
 !cap.bindings.iter().any(|b|b.provider==provider&&b.root_alias==alias&&b.capability_id==r.capability_id){return Err(Error::Scope)}Ok(())
}
fn historical_capability_matches(scope:&RegisteredOnly,provider:&str,alias:&str,profile:Option<&str>,request:&ExtendedRequest)->bool{scope.historical_capability_scopes.iter().any(|c|capability_scope_matches(c,provider,alias,profile,request).is_ok())}
fn parity_action(r:&ExtendedRequest)->R<&str>{
 match r.payload.get("action").and_then(serde_json::Value::as_str){
  Some(a@("read_file"|"list_files"|"run"|"run_rust"|"run_registered"|"run_capability"))=>Ok(a),_=>Err(Error::Scope)
 }
}
fn request_version(e:&Envelope)->R<u64>{
 let v:serde_json::Value=serde_json::from_str(&e.payload_json).map_err(|_|Error::Malformed)?;
 v["schema_version"].as_u64().ok_or(Error::Malformed)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ProposalPresence{Absent,Live,Expired}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct AdmissionReport{pub outcome:&'static str,pub expired_approvals:usize,pub live_proposals:usize,pub refused_proposals:usize,
 pub auth_busy:usize,pub auth_scope:usize,pub auth_expired:usize,pub auth_signature:usize,pub auth_other:usize,pub standing_not_granted:usize,pub expired_after_scan:usize}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
struct PendingRefusals{busy:usize,scope:usize,expired:usize,signature:usize,other:usize}
impl PendingRefusals{
 fn record(&mut self,e:Error){match e{Error::Busy=>self.busy+=1,Error::Scope=>self.scope+=1,Error::Expired=>self.expired+=1,Error::Authentication=>self.signature+=1,_=>self.other+=1}}
 fn total(&self)->usize{self.busy+self.scope+self.expired+self.signature+self.other}
}
#[derive(Clone)]
pub struct ValidatedRequest{request:ExtendedRequest,envelope:Envelope,expires:u64,binding:String,parity:bool,registered_only:bool}
impl ValidatedRequest{
 pub fn request(&self)->&ExtendedRequest{&self.request}
 pub fn binding(&self)->&str{&self.binding}
 pub fn is_parity(&self)->bool{self.parity}
 pub(crate) fn historical_profile_status(&self,ingress:&Ingress)->R<bool>{if !self.parity{return Ok(false)}let p=canonical_parity(&self.envelope.payload_json)?;let(owner,_)=ingress.parity_anchor()?;Ok(owner.registered_only.as_ref().is_some_and(|scope|scope.historical_status_recipes.iter().any(|b|b.matches_request(&p.provider,&p.root_alias,p.profile_digest.as_deref(),&p.request))||historical_capability_matches(scope,&p.provider,&p.root_alias,p.profile_digest.as_deref(),&self.request)))}
 pub fn root_alias(&self)->R<String>{if self.parity{Ok(canonical_parity(&self.envelope.payload_json)?.root_alias)}else{Ok(canonical(&self.envelope.payload_json)?.root_alias)}}
 pub fn profile_digest(&self)->R<Option<String>>{if self.parity{Ok(canonical_parity(&self.envelope.payload_json)?.profile_digest)}else{Ok(Some(canonical(&self.envelope.payload_json)?.profile_digest))}}
 pub(crate) fn matches_proof(&self,proof:&BackgroundProof)->bool{
  if self.parity{
   canonical_parity(&self.envelope.payload_json).is_ok_and(|p|proof.request()==&self.request&&proof.route_digest()==p.route_digest&&proof.root_policy_digest()==p.root_policy_digest&&proof.profile_digest()==p.profile_digest.as_deref()&&proof.root_alias()==p.root_alias&&(if matches!(self.request.action,crate::protocol::extended::ExtendedAction::RunCapability{..}){proof.registered_registry_digest().is_none()&&proof.grant_id().starts_with("capability-")}else if self.registered_only{proof.registered_registry_digest()==p.registry_digest.as_deref()}else{proof.registered_registry_digest().is_none_or(|d|Some(d)==p.registry_digest.as_deref())}))
  }else{
   canonical(&self.envelope.payload_json).is_ok_and(|p|proof.request()==&self.request&&proof.route_digest()==p.route_digest&&proof.root_policy_digest()==p.root_policy_digest&&proof.registered_registry_digest()==Some(p.registry_digest.as_str())&&proof.profile_digest()==Some(p.profile_digest.as_str())&&proof.root_alias()==p.root_alias)
  }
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
  let bind=binding(&p,&request);Ok(ValidatedRequest{request,envelope:e.clone(),expires:p.expires_at,binding:bind,parity:false,registered_only:false})
 }

 /// Current owner-local transport policy is separate from authority to execute.
 /// All keys/actions/root/profile combinations are explicitly displayed at
 /// enrollment. This does not modify or extend standing/recipe grants.
 fn parity_anchor(&self)->R<(ParityPolicy,String)>{
  let raw=crate::runtime_profile::read_owner_recipe(&self.root.join("owner-v2.json")).map_err(|_|Error::Scope)?;
  let p:ParityPolicy=serde_json::from_slice(&raw).map_err(|_|Error::Malformed)?;
  let n=now()?;
  if p.schema_version!=2||p.route_digest!=self.routes.route_digest()||p.root_policy_digest!=self.policy.digest()||p.issued_at>n||
   p.expires_at<=p.issued_at||p.expires_at.saturating_sub(p.issued_at)>7*86400||p.rules.is_empty()||p.rules.len()>512{return Err(Error::Scope)}
  let roots=self.policy.direct_transport_roots().map_err(|_|Error::Scope)?;
  if let Some(scope)=&p.registered_only{
   decode::<32>(&scope.registry_digest)?;
   if !(1..=16).contains(&scope.recipes.len())||p.rules.len()>16{return Err(Error::Scope)}
   let mut providers=std::collections::BTreeSet::new();
   for b in &scope.recipes{protocol(&b.provider)?;decode::<32>(&b.recipe_digest)?;decode::<32>(&b.profile_digest)?;
    if !crate::protocol::valid_id(b.selector())||!providers.insert((b.provider.clone(),b.selector().to_owned()))||!p.rules.iter().any(|r|r.provider==b.provider&&r.root_alias==b.root_alias&&r.profile_digest.as_deref()==Some(b.profile_digest.as_str())&&r.actions==["run_registered"]){return Err(Error::Scope)}
   }
   if scope.historical_status_recipes.len()>16{return Err(Error::Scope)}
   let mut historic=std::collections::BTreeSet::new();
   for b in &scope.historical_status_recipes{protocol(&b.provider)?;decode::<32>(&b.recipe_digest)?;decode::<32>(&b.profile_digest)?;
    if !crate::protocol::valid_id(b.selector())||!historic.insert((b.provider.clone(),b.selector().to_owned(),b.profile_digest.clone(),b.recipe_digest.clone()))||scope.recipes.contains(b)||!scope.recipes.iter().any(|r|r.provider==b.provider&&r.root_alias==b.root_alias&&r.selector()==b.selector()&&r.profile_digest!=b.profile_digest){return Err(Error::Scope)}
   }
   if scope.historical_capability_scopes.len()>4{return Err(Error::Scope)}let mut historic_cap_digests=std::collections::BTreeSet::new();
   for c in &scope.historical_capability_scopes{decode::<32>(&c.policy_digest)?;let active=scope.capability_scope.as_ref().ok_or(Error::Scope)?;if c.policy_digest==active.policy_digest||!c.bindings.iter().all(|b|active.bindings.contains(b))||!historic_cap_digests.insert(c.policy_digest.clone()){return Err(Error::Scope)}}
   if let Some(cap)=&scope.capability_scope{decode::<32>(&cap.policy_digest)?;if cap.bindings.is_empty()||cap.bindings.len()>32{return Err(Error::Scope)}let mut seen=std::collections::BTreeSet::new();for b in &cap.bindings{protocol(&b.provider)?;if !seen.insert((b.provider.clone(),b.capability_id.clone()))||!p.rules.iter().any(|r|r.provider==b.provider&&r.root_alias==b.root_alias&&r.profile_digest.is_none()&&r.actions==["run_capability"]){return Err(Error::Scope)}}}
   if p.rules.iter().any(|r|!scope.recipes.iter().any(|b|r.provider==b.provider&&r.root_alias==b.root_alias&&r.profile_digest.as_deref()==Some(b.profile_digest.as_str()))&&!scope.capability_scope.as_ref().is_some_and(|cap|cap.bindings.iter().any(|b|b.provider==r.provider&&b.root_alias==r.root_alias&&r.profile_digest.is_none()&&r.actions==["run_capability"]))){return Err(Error::Scope)}
  }
  let mut keys=std::collections::BTreeMap::new();let mut seen=std::collections::BTreeSet::new();
  for r in &p.rules{
   protocol(&r.provider)?;if decode::<32>(&r.client_public_key)?.iter().all(|v|*v==0){return Err(Error::Scope)}
   if keys.insert(r.provider.clone(),r.client_public_key.clone()).is_some_and(|v|v!=r.client_public_key){return Err(Error::Scope)}
   if !seen.insert((r.provider.clone(),r.root_alias.clone(),r.profile_digest.clone())){return Err(Error::Scope)}
   let (_,profiles)=roots.iter().find(|(a,_)|a==&r.root_alias).ok_or(Error::Scope)?;
   let expected=if let Some(d)=&r.profile_digest{
    if !profiles.contains(d){return Err(Error::Scope)}if p.registered_only.is_some(){vec!["run_registered"]}else{vec!["run","run_rust","run_registered"]}
   }else{if let Some(restricted)=&p.registered_only{if restricted.capability_scope.as_ref().is_some_and(|cap|cap.bindings.iter().any(|b|b.provider==r.provider&&b.root_alias==r.root_alias)){vec!["run_capability"]}else{return Err(Error::Scope)}}else{vec!["read_file","list_files"]}};
   if r.actions.iter().map(String::as_str).collect::<Vec<_>>()!=expected{return Err(Error::Scope)}
  }
  Ok((p,sha(&raw)))
 }
 /// The immutable anchor digest remains the logical scope binding. Only
 /// owner-approved transport lease times can advance independently.
 fn parity_owner(&self)->R<(ParityPolicy,String)>{
  let(mut owner,digest)=self.parity_anchor()?;let n=now()?;
  owner.expires_at=renewal::effective(self,&owner,&digest,n)?;Ok((owner,digest))
 }
 /// Public key is the sole handshake authentication input; no action grant is
 /// issued. Only a current transport enrollment can begin a v2 session.
 pub fn parity_enrolled(&self)->bool{self.parity_owner().is_ok()}
 pub fn parity_client_pin(&self,provider:&str)->R<String>{
  protocol(provider)?;let(p,_)=self.parity_owner()?;
  p.rules.iter().find(|r|r.provider==provider).map(|r|r.client_public_key.clone()).ok_or(Error::Scope)
 }
 pub fn authenticate_parity(&self,registry:Option<&RegisteredRegistry>,op:Operation,e:&Envelope)->R<ValidatedRequest>{
  let(owner,digest)=self.parity_owner()?;let p=canonical_parity(&e.payload_json)?;let n=now()?;
  if p.route_digest!=owner.route_digest||p.root_policy_digest!=owner.root_policy_digest||p.transport_scope_digest!=digest||
   p.issued_at>n.saturating_add(5)||n.saturating_sub(p.issued_at)>60||p.expires_at<=n||p.expires_at<=p.issued_at||p.expires_at-p.issued_at>60||p.expires_at>owner.expires_at{return Err(Error::Expired)}
  let provider=protocol(&p.provider)?;
  let historic=op==Operation::Status&&owner.registered_only.as_ref().is_some_and(|scope|scope.historical_status_recipes.iter().any(|b|b.matches_request(&p.provider,&p.root_alias,p.profile_digest.as_deref(),&p.request)));
  let rule=owner.rules.iter().find(|r|r.provider==p.provider&&r.root_alias==p.root_alias&&(r.profile_digest==p.profile_digest||(historic&&r.actions==["run_registered"]))).ok_or(Error::Scope)?;
  UnparsedPublicKey::new(&ED25519,decode::<32>(&rule.client_public_key)?).verify(parity_signature_bytes(op,&e.payload_json).as_bytes(),&decode::<64>(&e.signature)?).map_err(|_|Error::Authentication)?;
  let request=extended::parse_review_transport_request(provider,&p.request.to_string()).map_err(|_|Error::Malformed)?;
  let action=parity_action(&request)?;
  if !rule.actions.iter().any(|a|a==action){return Err(Error::Scope)}
  // Before owner approval, validate the lexical/transport shape only. Never
  // probe or disclose whether an unapproved target exists. The actual local
  // review and dispatch repeat exact physical path/profile validation.
  if !historic{self.policy.validate_direct_status_scope(&request,&p.root_alias,p.profile_digest.as_deref()).map_err(|_|Error::Scope)?;}else if action!="run_registered"||op!=Operation::Status{return Err(Error::Scope)}
  if let Some(restricted)=&owner.registered_only{
   let registry=registry.ok_or(Error::Scope)?;
   if p.registry_digest.as_deref()!=Some(restricted.registry_digest.as_str())||registry.digest()!=restricted.registry_digest{return Err(Error::Scope)}
   if action=="run_capability"{if !(op==Operation::Status&&historical_capability_matches(restricted,&p.provider,&p.root_alias,p.profile_digest.as_deref(),&request)){capability_request_matches(restricted,&p.provider,&p.root_alias,p.profile_digest.as_deref(),&request)?;}}else{
   if action!="run_registered"{return Err(Error::Scope)}
   if !historic{let expected=restricted.recipes.iter().find(|r|r.matches_request(&p.provider,&p.root_alias,p.profile_digest.as_deref(),&p.request)).ok_or(Error::Scope)?;
   let enrolled=if expected.recipe_id.is_none(){registry.https_git_scope(&request,&self.routes,&self.policy).map_err(|_|Error::Scope)?}else{registry.standing_scope(&request,&self.routes,&self.policy).map_err(|_|Error::Scope)?.ok_or(Error::Scope)?};
   if enrolled.root_alias!=expected.root_alias||enrolled.profile_digest!=expected.profile_digest||enrolled.recipe_digest!=expected.recipe_digest{return Err(Error::Scope)}}
   }
  }else if action=="run_capability"{return Err(Error::Scope)}else if action=="run_registered"{
   let registry=registry.ok_or(Error::Scope)?;
   if p.registry_digest.as_deref()!=Some(registry.digest()){return Err(Error::Scope)}
   let enrolled=registry.direct_scope(&request,&self.routes,&self.policy).map_err(|_|Error::Scope)?.ok_or(Error::Scope)?;
   if enrolled.root_alias!=p.root_alias||Some(enrolled.profile_digest.as_str())!=p.profile_digest.as_deref(){return Err(Error::Scope)}
  }else if p.registry_digest.is_some(){return Err(Error::Scope)}
  let binding=parity_binding(&p,&request);
  Ok(ValidatedRequest{request,envelope:e.clone(),expires:p.expires_at,binding,parity:true,registered_only:owner.registered_only.is_some()})
 }
 /// This file is owner-private, create-new, and cannot alter an existing
 /// signing key, root policy, standing authorization or registered recipe.
 pub fn enroll_parity(&self,clients:&[(String,String)],duration_hours:u64)->R<serde_json::Value>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!(1..=2).contains(&clients.len())||!(1..=168).contains(&duration_hours){return Err(Error::Scope)}
  let roots=self.policy.direct_transport_roots().map_err(|_|Error::Scope)?;
  let mut rules=vec![];let mut seen=std::collections::BTreeSet::new();
  for(provider,key)in clients{
   protocol(provider)?;if !seen.insert(provider.clone())||decode::<32>(key)?.iter().all(|v|*v==0){return Err(Error::Scope)}
   for(alias,profiles)in &roots{
    rules.push(ParityRule{provider:provider.clone(),client_public_key:key.clone(),root_alias:alias.clone(),profile_digest:None,actions:vec!["read_file".into(),"list_files".into()]});
    for profile in profiles{rules.push(ParityRule{provider:provider.clone(),client_public_key:key.clone(),root_alias:alias.clone(),profile_digest:Some(profile.clone()),actions:vec!["run".into(),"run_rust".into(),"run_registered".into()]});}
   }
  }
  if rules.is_empty()||rules.len()>512{return Err(Error::Capacity)}
  let n=now()?;let owner=ParityPolicy{schema_version:2,route_digest:self.routes.route_digest().into(),root_policy_digest:self.policy.digest().into(),issued_at:n,expires_at:n+duration_hours*3600,rules,registered_only:None};
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;if raw.len()>24_000{return Err(Error::Capacity)}let approval=sha(&raw);
  println!("Encrypted transport enrollment only; EACH execution still requires the existing exact standing or local TTY approval. No new root, profile, device, native-artifact or tool rights.\n{}\nExpires at Unix {}. Type ENABLE {approval} to enroll this transport scope; Enter cancels.",serde_json::to_string_pretty(&owner).map_err(|_|Error::Malformed)?,owner.expires_at);
  io::stdout().flush().map_err(|_|Error::Storage)?;let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENABLE {approval}"){return Err(Error::Authentication)}
  if self.policy.direct_transport_roots().map_err(|_|Error::Scope)?!=roots{return Err(Error::Scope)}
  write_private(&self.root.join("owner-v2.json"),&raw)?;File::open(&self.root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let(_,digest)=self.parity_owner()?;
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":digest,"server_public_key":public_key(&self.server_key()?)}))
 }
 pub(crate) fn capability_policy_digest(&self)->R<Option<String>>{Ok(self.parity_owner()?.0.registered_only.and_then(|r|r.capability_scope).map(|c|c.policy_digest))}
 pub fn registered_only_mode(&self)->R<bool>{Ok(self.parity_anchor()?.0.registered_only.is_some())}
 fn restricted_policy(routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,profile_parent:&Path,clients:&[(String,String)],duration_hours:u64)->R<ParityPolicy>{
  if !(1..=2).contains(&clients.len())||!(1..=168).contains(&duration_hours){return Err(Error::Scope)}
  let mut rules=vec![];let mut recipes=vec![];let mut seen=std::collections::BTreeSet::new();
  for(provider,key)in clients{
   let p=protocol(provider)?;if !seen.insert(provider.clone())||decode::<32>(key)?.iter().all(|v|*v==0){return Err(Error::Scope)}
   let exact=registry.https_git_enrollment(p,routes,policy,profile_parent).map_err(|_|Error::Scope)?;
   rules.push(ParityRule{provider:provider.clone(),client_public_key:key.clone(),root_alias:exact.root_alias.clone(),profile_digest:Some(exact.profile_digest.clone()),actions:vec!["run_registered".into()]});
   recipes.push(RegisteredBinding{provider:provider.clone(),root_alias:exact.root_alias,profile_digest:exact.profile_digest,recipe_digest:exact.recipe_digest,recipe_id:None});
  }
  let n=now()?;Ok(ParityPolicy{schema_version:2,route_digest:routes.route_digest().into(),root_policy_digest:policy.digest().into(),issued_at:n,expires_at:n+duration_hours*3600,rules,registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],historical_status_recipes:vec![],registry_digest:registry.digest().into(),recipes,capability_scope:None})})
 }
 /// Distinct encrypted registered-only root. Never replaces or relabels an
 /// existing ingress; v1 owner policy is deliberately invalid even if setup
 /// stops halfway. Transport expiry is independent of action registry expiry.
 /// Read back the exact public-only setup after separate local enrollment.
 pub fn registered_only_public_setup(&self)->R<serde_json::Value>{
  let(owner,scope)=self.parity_anchor()?;
  if owner.registered_only.is_none(){return Err(Error::Scope)}
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":scope,"server_public_key":public_key(&self.server_key()?)}))
 }

 /// The independent Docs enrollment is rooted in the same verified active
 /// scope but does not install or share any HTTPS/V3 client signing key.
 pub(crate) fn docs_capability_context(&self,p:Protocol,capabilities:&crate::owner_capabilities::CapabilityPolicy)->R<(String,u64,String,Vec<crate::docs_owner_enrollment::Binding>)>{
  let (owner,digest)=self.parity_owner()?;
  let cap=owner.registered_only.as_ref().and_then(|r|r.capability_scope.as_ref()).ok_or(Error::Scope)?;
  if cap.policy_digest!=capabilities.digest(){return Err(Error::Scope)}
  let name=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
  let mut bindings=cap.bindings.iter().filter(|b|b.provider==name).map(|b|crate::docs_owner_enrollment::Binding{root_alias:b.root_alias.clone(),capability_id:b.capability_id.clone()}).collect::<Vec<_>>();
  bindings.sort_by(|a,b|(&a.root_alias,&a.capability_id).cmp(&(&b.root_alias,&b.capability_id)));
  if bindings.is_empty(){return Err(Error::Scope)}
  Ok((digest,owner.expires_at.min(capabilities.expires_at()),public_key(&self.server_key()?),bindings))
 }
 fn docs_enrollment_path(&self,p:Protocol)->PathBuf{self.root.join(if p==Protocol::Chatgpt{"docs-owner-enrollment-chatgpt.json"}else{"docs-owner-enrollment-gemini.json"})}
 pub(crate) fn read_docs_enrollment(&self,p:Protocol)->R<Option<Vec<u8>>>{
  private_dir(&self.root)?;
  let path=self.docs_enrollment_path(p);
  let revoked=path.with_extension("revoked");
  match fs::symlink_metadata(revoked){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Ok(None)}
  match fs::symlink_metadata(&path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err(Error::Storage),Ok(_)=>{}}
  private_file(&path)?;
  crate::runtime_profile::read_owner_recipe(&path).map(Some).map_err(|_|Error::Scope)
 }
 /// Exact owner-local one-time additive transport enrollment. Every listed
 /// capability remains independently bound to the current generation policy.
 /// Any later scope/expiry change invalidates this sidecar. To revoke, stop
 /// accepting it using the private .revoked marker; no prior grant is replayed.
 pub(crate) fn install_docs_enrollment(&self,p:Protocol,capabilities:&crate::owner_capabilities::CapabilityPolicy,acl:&crate::docs_owner_enrollment::AclWitness,refresh:impl FnOnce()->R<crate::docs_owner_enrollment::AclWitness>)->R<()>{
  use crate::docs_owner_enrollment::{self as enrollment,EnrollmentBody};
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Scope)}
  private_dir(&self.root)?;
  let path=self.docs_enrollment_path(p);
  for candidate in [&path,&path.with_extension("revoked")]{match fs::symlink_metadata(candidate){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::Conflict)}}
  let (scope,expiry,pin,bindings)=self.docs_capability_context(p,capabilities)?;
  let n=now()?;if expiry<=n||acl.doc()!=self.routes.doc_for(p){return Err(Error::Scope)}
  let b=EnrollmentBody{schema_version:1,provider:if p==Protocol::Chatgpt{"chatgpt".into()}else{"gemini".into()},doc_id:self.routes.doc_for(p).into(),owner_permission_id:acl.owner().into(),acl_digest:acl.digest().into(),route_digest:self.routes.route_digest().into(),root_policy_digest:self.policy.digest().into(),capability_policy_digest:capabilities.digest().into(),active_scope_digest:scope.clone(),issued_at:n,expires_at:expiry.min(n+604800),bindings:bindings.clone()};
  let exact=sha(&b.signed_bytes().map_err(|_|Error::Malformed)?);
  println!("Authorize this private owner-only Docs request channel to submit the listed capabilities, not new commands or roots. All clients able to write as the owner can submit these bounded requests.\n{}",serde_json::to_string_pretty(&b).map_err(|_|Error::Malformed)?);
  println!("Type ENROLL DOCS {exact} to install this additive enrollment; Enter cancels.");
  print!("> ");io::stdout().flush().map_err(|_|Error::Storage)?;
  let mut line=String::new();io::stdin().lock().take(256).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENROLL DOCS {exact}"){return Err(Error::Scope)}
  let post=refresh()?;let t=now()?;
  if t>=b.expires_at||t.saturating_sub(n)>120{return Err(Error::Expired)}
  // The same owner-only ACL identity is required after confirmation. The
  // actual request observation later enforces stable Drive version.
  if post.doc()!=b.doc_id||post.owner()!=b.owner_permission_id||post.digest()!=b.acl_digest{return Err(Error::Scope)}
  let current=self.docs_capability_context(p,capabilities)?;
  if current!=(scope,expiry,pin.clone(),bindings.clone()){return Err(Error::Conflict)}
  let raw=b.sign(&self.server_key()?).map_err(|_|Error::Authentication)?;
  enrollment::verify(&raw,p,&self.routes,&self.policy,capabilities,&b.active_scope_digest,expiry,&pin,&bindings,&post,t).map_err(|_|Error::Scope)?;
  write_private(&path,&raw)?;File::open(&self.root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  println!("Exact owner-signed Docs enrollment installed. No job executed.");Ok(())
 }
 /// Owner-local preview-only successor of the signed registered scope.
 /// Dedicated native recipes bind exact typed action and native owner policy
 /// via their distinct recipe digest. Existing registered rules unchanged.
 /// No approval marker, inbox, key or active launcher is changed here.
 /// Nonactive dynamic capability transport scope preview: retain all
 /// existing registered selector bindings and client identities; add only
 /// already owner-enrolled native capability IDs/root pairs and exact policy SHA.
 /// One owner-reviewed first generation may add the exact linked spatial
 /// registry and reusable native classes in a single signed transport rebind.
 pub fn preview_initial_capability_generation(&self,candidate_policy:&RootPolicy,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profiles:&Path,routes_path:&Path,roots_path:&Path,manifest_sha:&str,duration_hours:u64,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer)->R<serde_json::Value>{
  self.initial_capability_preview_at(candidate_policy,prior,candidate,profiles,routes_path,roots_path,manifest_sha,duration_hours,capabilities,issuer,now()?)
 }
 fn initial_capability_preview_at(&self,candidate_policy:&RootPolicy,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profiles:&Path,routes_path:&Path,roots_path:&Path,manifest_sha:&str,duration_hours:u64,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,n:u64)->R<serde_json::Value>{
  let preview=self.generation_preview_at(candidate_policy,prior,candidate,profiles,routes_path,roots_path,manifest_sha,duration_hours,n)?;
  self.extend_initial_capability_preview(candidate_policy,candidate,capabilities,issuer,preview,n)
 }
 fn extend_initial_capability_preview(&self,candidate_policy:&RootPolicy,candidate:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,mut preview:serde_json::Value,n:u64)->R<serde_json::Value>{
  capabilities.verify_native_transport(issuer,&self.routes,candidate_policy).map_err(|_|Error::Scope)?;
  let mut owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  let old=self.parity_anchor()?.0;let mut bindings=Vec::new();
  let mut selected=capabilities.native_bindings(&self.routes,candidate_policy).map_err(|_|Error::Scope)?;selected.extend(capabilities.reviewed_tool_bindings(&self.routes,candidate_policy).map_err(|_|Error::Scope)?);for(provider,root_alias,capability_id)in selected{
   let pin=old.rules.iter().find(|r|r.provider==provider).ok_or(Error::Scope)?.client_public_key.clone();
   let rule=ParityRule{provider:provider.clone(),client_public_key:pin,root_alias:root_alias.clone(),profile_digest:None,actions:vec!["run_capability".into()]};
   if !owner.rules.contains(&rule){owner.rules.push(rule)}bindings.push(CapabilityTransportBinding{provider,root_alias,capability_id});
  }
  if bindings.is_empty()||owner.rules.len()>16{return Err(Error::Capacity)}
  let authority=capabilities.expires_at().min(candidate.https_expiry()).min(issuer.capability_expiry().map_err(|_|Error::Scope)?);
  let horizon=preview["renewal_horizon"].as_u64().ok_or(Error::Scope)?.min(authority);
  owner.expires_at=owner.expires_at.min(authority);if owner.expires_at<=now()?||owner.expires_at<=n{return Err(Error::Expired)}
  owner.registered_only.as_mut().ok_or(Error::Scope)?.capability_scope=Some(CapabilityTransportScope{policy_digest:capabilities.digest().into(),bindings});
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;if raw.len()>24000{return Err(Error::Capacity)}
  preview["transport_scope_digest"]=serde_json::json!(sha(&raw));preview["scope"]=serde_json::to_value(owner).map_err(|_|Error::Malformed)?;
  preview["renewal_horizon"]=serde_json::json!(horizon);preview["initial_capability_generation"]=serde_json::json!(true);Ok(preview)
 }
 pub fn validate_initial_capability_generation(&self,candidate_policy:&RootPolicy,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profiles:&Path,routes_path:&Path,roots_path:&Path,manifest_sha:&str,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,preview:&serde_json::Value)->R<()>{
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  let duration=preview["duration_hours"].as_u64().ok_or(Error::Malformed)?;
  if self.initial_capability_preview_at(candidate_policy,prior,candidate,profiles,routes_path,roots_path,manifest_sha,duration,capabilities,issuer,owner.issued_at)?!=*preview{return Err(Error::Conflict)}Ok(())
 }
 pub fn materialize_initial_capability_generation(&self,new_root:&Path,candidate_policy:&RootPolicy,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profiles:&Path,routes_path:&Path,roots_path:&Path,manifest_sha:&str,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  self.validate_initial_capability_generation(candidate_policy,prior,candidate,profiles,routes_path,roots_path,manifest_sha,capabilities,issuer,preview)?;
  let pin=public_key(&self.server_key()?);verify_generation_owner_review(approval,&pin,now()?,true)?;
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||approval["body"]["generation_manifest_sha256"]!=manifest_sha||approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||review["capability_scope_preview"]!=*preview||review["capability_policy_sha256"]!=capabilities.digest(){return Err(Error::Authentication)}
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  self.materialize_exact_generation(new_root,candidate_policy,candidate,routes_path,roots_path,manifest_sha,preview,owner)
 }
 /// Explicit owner-reviewed same-rights successor. All prior action
 /// artifacts are immutable; only new issuance/expiry and their digests may
 /// change, validated by independent registry/native/capability comparators.
 pub fn preview_same_rights_renewal(&self,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,old_issuer:&crate::production_native_fs::NativeFsIssuer,new_issuer:&crate::production_native_fs::NativeFsIssuer,expiry:u64)->R<serde_json::Value>{
  self.same_rights_renewal_at(prior,candidate,old_cap,new_cap,old_issuer,new_issuer,expiry,now()?)
 }
 fn same_rights_renewal_at(&self,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,old_issuer:&crate::production_native_fs::NativeFsIssuer,new_issuer:&crate::production_native_fs::NativeFsIssuer,expiry:u64,n:u64)->R<serde_json::Value>{
  if n>now()?||now()?.saturating_sub(n)>600||expiry<=now()?||expiry.checked_sub(n).is_none_or(|v|v>7*86400){return Err(Error::Expired)}
  prior.verify_same_rights_renewal(candidate,&self.routes,&self.policy,expiry).map_err(|_|Error::Scope)?;
  old_issuer.verify_same_rights_renewal(new_issuer,expiry).map_err(|_|Error::Scope)?;
  old_cap.verify_same_rights_renewal(new_cap,old_issuer.policy_digest(),new_issuer.policy_digest(),&self.routes,&self.policy,expiry).map_err(|_|Error::Scope)?;
  old_cap.verify_native_transport(old_issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)?;new_cap.verify_native_transport(new_issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)?;
  let(old,old_digest)=self.parity_anchor()?;let prev=old.registered_only.as_ref().ok_or(Error::Scope)?;
  let prev_cap=prev.capability_scope.as_ref().ok_or(Error::Scope)?;
  if prev.registry_digest!=prior.digest()||prev_cap.policy_digest!=old_cap.digest()||expiry<=old.expires_at{return Err(Error::Scope)}
  let mut bindings=new_cap.native_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?;bindings.extend(new_cap.reviewed_tool_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?);
  let actual=bindings.into_iter().map(|(provider,root_alias,capability_id)|CapabilityTransportBinding{provider,root_alias,capability_id}).collect::<Vec<_>>();
  if prev_cap.bindings!=actual||prev.historical_capability_scopes.len()>=4{return Err(Error::Scope)}
  let renewal=self.transport_renewal_status()?;
  if renewal["opt_in"]!=true||renewal["enabled"]!=true||renewal["revoked"]!=false||renewal["transport_scope_digest"]!=old_digest{return Err(Error::Scope)}
  let mut owner=old.clone();owner.issued_at=n;owner.expires_at=expiry;let next=owner.registered_only.as_mut().ok_or(Error::Scope)?;
  next.registry_digest=candidate.digest().into();next.historical_capability_scopes.push(prev_cap.clone());next.capability_scope=Some(CapabilityTransportScope{policy_digest:new_cap.digest().into(),bindings:actual});
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;if raw.len()>24000{return Err(Error::Capacity)}
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":sha(&raw),"prior_scope_digest":old_digest,"server_public_key":public_key(&self.server_key()?),"candidate_only":true,"same_rights_renewal":true,"renewal_horizon":expiry,"prior_registry_digest":prior.digest(),"new_registry_digest":candidate.digest(),"prior_capability_policy_digest":old_cap.digest(),"new_capability_policy_digest":new_cap.digest(),"prior_native_policy_digest":old_issuer.policy_digest(),"new_native_policy_digest":new_issuer.policy_digest(),"expiry":expiry}))
 }
 pub fn validate_same_rights_renewal(&self,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,old_issuer:&crate::production_native_fs::NativeFsIssuer,new_issuer:&crate::production_native_fs::NativeFsIssuer,preview:&serde_json::Value)->R<()>{
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  if self.same_rights_renewal_at(prior,candidate,old_cap,new_cap,old_issuer,new_issuer,preview["expiry"].as_u64().ok_or(Error::Malformed)?,owner.issued_at)?!=*preview{return Err(Error::Conflict)}Ok(())
 }
 pub fn materialize_same_rights_renewal(&self,new_root:&Path,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,old_issuer:&crate::production_native_fs::NativeFsIssuer,new_issuer:&crate::production_native_fs::NativeFsIssuer,routes_path:&Path,roots_path:&Path,manifest_sha:&str,chain_sha:&str,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  decode::<32>(manifest_sha)?;decode::<32>(chain_sha)?;self.validate_same_rights_renewal(prior,candidate,old_cap,new_cap,old_issuer,new_issuer,preview)?;
  let pin=public_key(&self.server_key()?);verify_generation_owner_review(approval,&pin,now()?,true)?;
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||approval["body"]["generation_manifest_sha256"]!=manifest_sha||approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||review["archive_chain_sha256"]!=chain_sha||review["capability_scope_preview"]!=*preview||review["capability_policy_sha256"]!=new_cap.digest(){return Err(Error::Authentication)}
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  self.materialize_exact_generation(new_root,&self.policy,candidate,routes_path,roots_path,manifest_sha,preview,owner)
 }
 /// Explicit additive trusted script scope successor, with no action
 /// authority renewal. Prior capability policy remains status-only.
 pub fn preview_script_scope_expansion(&self,registry:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,profiles:&Path)->R<serde_json::Value>{
  self.script_scope_expansion_at(registry,old_cap,new_cap,issuer,profiles,now()?)
 }
 fn script_scope_expansion_at(&self,registry:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,profiles:&Path,n:u64)->R<serde_json::Value>{
  if n>now()?||now()?.saturating_sub(n)>600{return Err(Error::Expired)}
  old_cap.verify_script_scope_expansion(new_cap,&self.routes,&self.policy,profiles).map_err(|_|Error::Scope)?;
  old_cap.verify_native_transport(issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)?;new_cap.verify_native_transport(issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)?;
  let(old,old_digest)=self.parity_anchor()?;let prev=old.registered_only.as_ref().ok_or(Error::Scope)?;let prior_cap=prev.capability_scope.as_ref().ok_or(Error::Scope)?;
  if prev.registry_digest!=registry.digest()||prior_cap.policy_digest!=old_cap.digest()||prev.historical_capability_scopes.len()>=4||new_cap.expires_at()!=old_cap.expires_at(){return Err(Error::Scope)}
  let mut bindings=new_cap.native_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?;bindings.extend(new_cap.reviewed_tool_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?);
  let actual=bindings.into_iter().map(|(provider,root_alias,capability_id)|CapabilityTransportBinding{provider,root_alias,capability_id}).collect::<Vec<_>>();
  if actual.len()<=prior_cap.bindings.len()||!prior_cap.bindings.iter().all(|b|actual.contains(b))||actual.iter().any(|b|!old.rules.iter().any(|r|r.provider==b.provider&&r.root_alias==b.root_alias&&r.profile_digest.is_none()&&r.actions==["run_capability"])){return Err(Error::Scope)}
  let renewal=self.transport_renewal_status()?;
  if renewal["opt_in"]!=true||renewal["enabled"]!=true||renewal["revoked"]!=false||renewal["transport_scope_digest"]!=old_digest{return Err(Error::Scope)}
  let authority=old.expires_at.min(new_cap.expires_at()).min(registry.https_expiry()).min(issuer.capability_expiry().map_err(|_|Error::Scope)?);
  let lease=renewal["lease_expires_at"].as_u64().ok_or(Error::Scope)?.min(authority);
  let horizon=renewal["standing_expires_at"].as_u64().ok_or(Error::Scope)?.min(authority);
  if lease<=now()?||lease<=n||horizon<=now()?{return Err(Error::Expired)}
  let mut owner=old.clone();owner.issued_at=n;owner.expires_at=lease;let next=owner.registered_only.as_mut().ok_or(Error::Scope)?;
  next.historical_capability_scopes.push(prior_cap.clone());next.capability_scope=Some(CapabilityTransportScope{policy_digest:new_cap.digest().into(),bindings:actual});
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;if raw.len()>24000{return Err(Error::Capacity)}
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":sha(&raw),"prior_scope_digest":old_digest,"server_public_key":public_key(&self.server_key()?),"candidate_only":true,"script_scope_expansion":true,"renewal_horizon":horizon,"registry_digest":registry.digest(),"prior_capability_policy_digest":old_cap.digest(),"new_capability_policy_digest":new_cap.digest(),"native_policy_digest":issuer.policy_digest(),"expiry_unchanged":authority}))
 }
 pub fn validate_script_scope_expansion(&self,registry:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,profiles:&Path,preview:&serde_json::Value)->R<()>{
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  if self.script_scope_expansion_at(registry,old_cap,new_cap,issuer,profiles,owner.issued_at)?!=*preview{return Err(Error::Conflict)}Ok(())
 }
 pub fn materialize_script_scope_expansion(&self,new_root:&Path,registry:&RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,profiles:&Path,routes_path:&Path,roots_path:&Path,manifest_sha:&str,chain_sha:&str,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  decode::<32>(manifest_sha)?;decode::<32>(chain_sha)?;self.validate_script_scope_expansion(registry,old_cap,new_cap,issuer,profiles,preview)?;
  let pin=public_key(&self.server_key()?);verify_generation_owner_review(approval,&pin,now()?,true)?;
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||approval["body"]["generation_manifest_sha256"]!=manifest_sha||approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||review["archive_chain_sha256"]!=chain_sha||review["capability_scope_preview"]!=*preview||review["capability_policy_sha256"]!=new_cap.digest(){return Err(Error::Authentication)}
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  self.materialize_exact_generation(new_root,&self.policy,registry,routes_path,roots_path,manifest_sha,preview,owner)
 }
 pub fn preview_capability_scope(&self,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer)->R<serde_json::Value>{self.preview_capability_scope_at(registry,capabilities,issuer,now()?)}
 pub fn validate_capability_scope_preview(&self,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,preview:&serde_json::Value)->R<()>{
 let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
 if self.preview_capability_scope_at(registry,capabilities,issuer,owner.issued_at)?!=*preview{return Err(Error::Conflict)}Ok(())
 }
 fn preview_capability_scope_at(&self,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,n:u64)->R<serde_json::Value>{
  if n>now()?||now()?.saturating_sub(n)>600{return Err(Error::Expired)}
  capabilities.verify_native_transport(issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)?;
  let(old,old_digest)=self.parity_anchor()?;let restricted=old.registered_only.as_ref().ok_or(Error::Scope)?;
  if restricted.registry_digest!=registry.digest()||restricted.capability_scope.is_some(){return Err(Error::Scope)}
  let mut owner=old.clone();let mut bindings=Vec::new();
  let mut selected=capabilities.native_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?;selected.extend(capabilities.reviewed_tool_bindings(&self.routes,&self.policy).map_err(|_|Error::Scope)?);for(provider,root_alias,capability_id)in selected{
   let pin=old.rules.iter().find(|r|r.provider==provider).ok_or(Error::Scope)?.client_public_key.clone();
   let rule=ParityRule{provider:provider.clone(),client_public_key:pin,root_alias:root_alias.clone(),profile_digest:None,actions:vec!["run_capability".into()]};
   if !owner.rules.contains(&rule){owner.rules.push(rule)}bindings.push(CapabilityTransportBinding{provider,root_alias,capability_id});
  }
  if bindings.is_empty()||owner.rules.len()>16{return Err(Error::Capacity)}
  let renewal=self.transport_renewal_status()?;let(lease,horizon)=if renewal["opt_in"].as_bool()==Some(false){(old.expires_at,0)}else{if renewal["enabled"]!=true||renewal["revoked"]!=false||renewal["transport_scope_digest"]!=old_digest{return Err(Error::Scope)}(renewal["lease_expires_at"].as_u64().ok_or(Error::Scope)?,renewal["standing_expires_at"].as_u64().ok_or(Error::Scope)?)};
  let authority=capabilities.expires_at().min(registry.https_expiry()).min(issuer.capability_expiry().map_err(|_|Error::Scope)?);owner.issued_at=n;owner.expires_at=lease.min(authority);if owner.expires_at<=now()?||owner.expires_at<=n{return Err(Error::Expired)}
  owner.registered_only.as_mut().ok_or(Error::Scope)?.capability_scope=Some(CapabilityTransportScope{policy_digest:capabilities.digest().into(),bindings});
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;Ok(serde_json::json!({"scope":owner,"transport_scope_digest":sha(&raw),"prior_scope_digest":old_digest,"server_public_key":public_key(&self.server_key()?),"candidate_only":true,"renewal_horizon":horizon.min(authority)}))
 }
 /// Future guarded release materialization. Exact owner signed combined
 /// review binds both the reusable class scope and complete archive chain.
 /// No current launcher or existing registry changes in this API.
 pub fn materialize_capability_scope_generation(&self,new_root:&Path,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,routes_path:&Path,roots_path:&Path,manifest_sha:&str,chain_sha:&str,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  decode::<32>(manifest_sha)?;decode::<32>(chain_sha)?;
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  if self.preview_capability_scope_at(registry,capabilities,issuer,owner.issued_at)?!=*preview{return Err(Error::Conflict)}
  let pin=public_key(&self.server_key()?);verify_generation_owner_review(approval,&pin,now()?,true)?;
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||approval["body"]["generation_manifest_sha256"]!=manifest_sha||
     approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||review["archive_chain_sha256"]!=chain_sha||review["capability_scope_preview"]!=*preview{return Err(Error::Authentication)}
  let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
  let key=crate::runtime_profile::read_owner_recipe(&self.root.join("server-key.pk8")).map_err(|_|Error::Scope)?;
  Self::init_with_key(new_root,&self.routes,&self.policy,&disabled,&key)?;
  write_private(&new_root.join("owner-v2.json"),&serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?)?;
  let active=Self::open(new_root,&self.routes,&self.policy)?;let mut setup=active.registered_only_public_setup()?;
  let horizon=preview["renewal_horizon"].as_u64().ok_or(Error::Malformed)?;if horizon>now()?{let renewal=renewal::install_generation_renewal(&active,routes_path,roots_path,horizon)?;setup["transport_renewal"]=renewal["transport_renewal"].clone();}
  let body=serde_json::json!({"schema_version":1,"prior_scope_digest":preview["prior_scope_digest"],"new_scope_digest":setup["transport_scope_digest"],"generation_manifest_sha":manifest_sha,"server_public_key":setup["server_public_key"]});
  let raw=serde_json::to_string(&body).map_err(|_|Error::Malformed)?;let sig=hex(active.server_key()?.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref());
  setup["generation_rebind"]=serde_json::json!({"body":body,"signature":sig});write_private(&new_root.join("generation-public-setup.json"),&serde_json::to_vec(&setup).map_err(|_|Error::Malformed)?)?;File::open(new_root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(setup)
 }
 pub fn preview_native_selector_scope(&self,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profile_parent:&Path,issuer:&crate::production_native_fs::NativeFsIssuer)->R<serde_json::Value>{
  self.preview_native_selector_scope_at(prior,candidate,profile_parent,issuer,now()?)
 }
 fn preview_native_selector_scope_at(&self,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profile_parent:&Path,issuer:&crate::production_native_fs::NativeFsIssuer,n:u64)->R<serde_json::Value>{
  if n>now()?||now()?.saturating_sub(n)>600{return Err(Error::Expired)}
  let ids=prior.verify_additive_native_selectors(candidate,&self.routes,&self.policy).map_err(|_|Error::Scope)?;
  let(old,old_digest)=self.parity_anchor()?;let previous=old.registered_only.as_ref().ok_or(Error::Scope)?;
  if previous.registry_digest!=prior.digest()||old.rules.iter().any(|r|r.actions!=["run_registered"]){return Err(Error::Scope)}
  let renewal=self.transport_renewal_status()?;
  let (lease,horizon)=if renewal["opt_in"].as_bool()==Some(false){(old.expires_at,0)}else{
   if renewal["enabled"].as_bool()!=Some(true)||renewal["revoked"].as_bool()!=Some(false)||renewal["transport_scope_digest"].as_str()!=Some(old_digest.as_str()){return Err(Error::Scope)}
   (renewal["lease_expires_at"].as_u64().ok_or(Error::Scope)?,renewal["standing_expires_at"].as_u64().ok_or(Error::Scope)?)
  };
  let authority_expiry=issuer.enrollment_expiry().map_err(|_|Error::Scope)?.min(candidate.https_expiry());
  let mut rules=old.rules.clone();let mut bindings=previous.recipes.clone();
  for id in ids{
   let exact=candidate.native_transport_enrollment(&id,&self.routes,&self.policy,profile_parent,issuer).map_err(|_|Error::Scope)?;
   let old_rule=rules.iter().find(|r|r.provider=="chatgpt"&&r.root_alias==exact.root_alias&&r.profile_digest.as_deref()==Some(exact.profile_digest.as_str())).ok_or(Error::Scope)?;
   if old_rule.actions!=["run_registered"]{return Err(Error::Scope)}
   bindings.push(RegisteredBinding{provider:exact.provider,root_alias:exact.root_alias,profile_digest:exact.profile_digest,recipe_digest:exact.recipe_digest,recipe_id:Some(id)});
  }
  let expires=lease.min(authority_expiry);if expires<=now()?||expires<=n{return Err(Error::Expired)}
  let owner=ParityPolicy{schema_version:2,route_digest:old.route_digest,root_policy_digest:old.root_policy_digest,issued_at:n,expires_at:expires,rules:std::mem::take(&mut rules),registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],historical_status_recipes:old.registered_only.as_ref().ok_or(Error::Scope)?.historical_status_recipes.clone(),registry_digest:candidate.digest().into(),recipes:bindings,capability_scope:None})};
  let bytes=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":sha(&bytes),"prior_scope_digest":old_digest,"server_public_key":public_key(&self.server_key()?),"candidate_only":true,"renewal_horizon":horizon.min(authority_expiry)}))
 }
 /// Native successor staging only. Existing signed owner transaction must
 /// bind exact chain digest and transport preview; no activation by this API.
 pub fn materialize_native_selector_generation(&self,new_root:&Path,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profile_parent:&Path,issuer:&crate::production_native_fs::NativeFsIssuer,routes_path:&Path,roots_path:&Path,manifest_sha:&str,chain_sha:&str,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  decode::<32>(chain_sha)?;decode::<32>(manifest_sha)?;
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  if self.preview_native_selector_scope_at(prior,candidate,profile_parent,issuer,owner.issued_at)?!=*preview{return Err(Error::Conflict)}
  let pin=public_key(&self.server_key()?);verify_generation_owner_review(approval,&pin,now()?,true)?;
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||
     approval["body"]["generation_manifest_sha256"]!=manifest_sha||
     approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||
     review["archive_chain_sha256"]!=chain_sha||review["native_scope_preview"]!=*preview{return Err(Error::Authentication)}
  let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:candidate.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
  let pkcs8=crate::runtime_profile::read_owner_recipe(&self.root.join("server-key.pk8")).map_err(|_|Error::Scope)?;
  Self::init_with_key(new_root,&self.routes,&self.policy,&disabled,&pkcs8)?;
  write_private(&new_root.join("owner-v2.json"),&serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?)?;
  let active=Self::open(new_root,&self.routes,&self.policy)?;
  let mut setup=active.registered_only_public_setup()?;let horizon=preview["renewal_horizon"].as_u64().ok_or(Error::Malformed)?;
  if horizon>now()?{let renewal=renewal::install_generation_renewal(&active,routes_path,roots_path,horizon)?;setup["transport_renewal"]=renewal["transport_renewal"].clone();}
  let body=serde_json::json!({"schema_version":1,"prior_scope_digest":preview["prior_scope_digest"],"new_scope_digest":setup["transport_scope_digest"],"generation_manifest_sha":manifest_sha,"server_public_key":setup["server_public_key"]});
  let raw=serde_json::to_string(&body).map_err(|_|Error::Malformed)?;let sig=hex(active.server_key()?.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref());
  setup["generation_rebind"]=serde_json::json!({"body":body,"signature":sig});write_private(&new_root.join("generation-public-setup.json"),&serde_json::to_vec(&setup).map_err(|_|Error::Malformed)?)?;File::open(new_root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(setup)
 }
 /// Preview only: verify the precise additive local registry and retain all
 /// already-bound client pins; no new server/client key or approval created.
 pub fn preview_registered_generation(&self,candidate_policy:&RootPolicy,prior_registry:&RegisteredRegistry,candidate_registry:&RegisteredRegistry,profile_parent:&Path,routes_path:&Path,candidate_roots_path:&Path,manifest_sha:&str,duration_hours:u64)->R<serde_json::Value>{
  self.generation_preview_at(candidate_policy,prior_registry,candidate_registry,profile_parent,routes_path,candidate_roots_path,manifest_sha,duration_hours,now()?)
 }
 fn generation_preview_at(&self,candidate_policy:&RootPolicy,prior_registry:&RegisteredRegistry,candidate_registry:&RegisteredRegistry,profile_parent:&Path,routes_path:&Path,candidate_roots_path:&Path,manifest_sha:&str,duration_hours:u64,n:u64)->R<serde_json::Value>{
  decode::<32>(manifest_sha)?;if !(1..=168).contains(&duration_hours)||n>now()?||now()?.saturating_sub(n)>600{return Err(Error::Expired)}
  let(_,added_ids)=prior_registry.generation_delta(candidate_registry,&self.routes,&self.policy,candidate_policy).map_err(|_|Error::Scope)?;
  let(old,old_digest)=self.parity_anchor()?;let scope=old.registered_only.as_ref().ok_or(Error::Scope)?;
  if scope.registry_digest!=prior_registry.digest()||old.rules.iter().any(|r|r.actions!=["run_registered"]){return Err(Error::Scope)}
  let renewal=self.transport_renewal_status()?;
  if renewal["opt_in"].as_bool()==Some(false){if old.expires_at<=now()?{return Err(Error::Expired)}}else if renewal["enabled"].as_bool()!=Some(true)||renewal["revoked"].as_bool()!=Some(false)||renewal["transport_scope_digest"].as_str()!=Some(old_digest.as_str()){return Err(Error::Scope)}
  let chat=old.rules.iter().find(|r|r.provider=="chatgpt").ok_or(Error::Scope)?.client_public_key.clone();
  let mut rules=old.rules.clone();let mut recipes=scope.recipes.clone();let mut historical=scope.historical_status_recipes.clone();
  for b in &mut recipes{
   let exact=candidate_registry.https_generation_enrollment(protocol(&b.provider)?,b.selector(),&self.routes,candidate_policy,profile_parent).map_err(|_|Error::Scope)?;
   if exact.root_alias!=b.root_alias{return Err(Error::Scope)}
   if exact.recipe_digest!=b.recipe_digest||exact.profile_digest!=b.profile_digest{
    if exact.profile_digest==b.profile_digest||exact.recipe_digest==b.recipe_digest{return Err(Error::Scope)}
    historical.push(b.clone());
    let rule=rules.iter_mut().find(|r|r.provider==b.provider&&r.root_alias==b.root_alias&&r.profile_digest.as_deref()==Some(b.profile_digest.as_str())).ok_or(Error::Scope)?;
    rule.profile_digest=Some(exact.profile_digest.clone());b.profile_digest=exact.profile_digest;b.recipe_digest=exact.recipe_digest;
   }
  }
  for id in added_ids{
   let exact=candidate_registry.https_generation_enrollment(Protocol::Chatgpt,id,&self.routes,candidate_policy,profile_parent).map_err(|_|Error::Scope)?;
   let rule=ParityRule{provider:"chatgpt".into(),client_public_key:chat.clone(),root_alias:exact.root_alias.clone(),profile_digest:Some(exact.profile_digest.clone()),actions:vec!["run_registered".into()]};
   if !rules.contains(&rule){rules.push(rule)}
   recipes.push(RegisteredBinding{provider:"chatgpt".into(),root_alias:exact.root_alias,profile_digest:exact.profile_digest,recipe_digest:exact.recipe_digest,recipe_id:Some(id.into())});
  }
  let expiry=n.checked_add(duration_hours*3600).ok_or(Error::Expired)?.min(candidate_registry.https_expiry());
  if expiry<=now()?{return Err(Error::Expired)}
  let horizon=if renewal["enabled"].as_bool()==Some(true)&&renewal["revoked"].as_bool()==Some(false){renewal["standing_expires_at"].as_u64().ok_or(Error::Scope)?.min(candidate_registry.https_expiry())}else{0};
  let owner=ParityPolicy{schema_version:2,route_digest:old.route_digest,root_policy_digest:candidate_policy.digest().into(),issued_at:n,expires_at:expiry,rules,registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],historical_status_recipes:historical,registry_digest:candidate_registry.digest().into(),recipes,capability_scope:None})};
  let bytes=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;if bytes.len()>24000{return Err(Error::Capacity)}
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":sha(&bytes),"server_public_key":public_key(&self.server_key()?),"prior_scope_digest":old_digest,
   "generation_manifest_sha":manifest_sha,"duration_hours":duration_hours,"renewal_horizon":horizon,
   "routes_file_sha":sha(&crate::runtime_profile::read_owner_recipe(routes_path).map_err(|_|Error::Scope)?),
   "candidate_roots_file_sha":sha(&crate::runtime_profile::read_owner_recipe(candidate_roots_path).map_err(|_|Error::Scope)?)}))
 }
 /// Called ONLY by the owner-local guarded release checker AFTER exact
 /// combined approval. Distinct create-new generation, no old DB mutation.

 pub fn validate_registered_generation_preview(&self,candidate_policy:&RootPolicy,prior_registry:&RegisteredRegistry,candidate_registry:&RegisteredRegistry,profile_parent:&Path,routes_path:&Path,candidate_roots_path:&Path,manifest_sha:&str,preview:&serde_json::Value)->R<()>{
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  let duration=preview["duration_hours"].as_u64().ok_or(Error::Malformed)?;
  if self.generation_preview_at(candidate_policy,prior_registry,candidate_registry,profile_parent,routes_path,candidate_roots_path,manifest_sha,duration,owner.issued_at)?!=*preview{return Err(Error::Conflict)}
  Ok(())
 }
 pub fn materialize_registered_generation(&self,new_root:&Path,candidate_policy:&RootPolicy,prior_registry:&RegisteredRegistry,candidate_registry:&RegisteredRegistry,profile_parent:&Path,routes_path:&Path,candidate_roots_path:&Path,manifest_sha:&str,preview:&serde_json::Value)->R<serde_json::Value>{
  if new_root==self.root||new_root.exists(){return Err(Error::Conflict)}
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  let duration=preview["duration_hours"].as_u64().ok_or(Error::Malformed)?;
  if self.generation_preview_at(candidate_policy,prior_registry,candidate_registry,profile_parent,routes_path,candidate_roots_path,manifest_sha,duration,owner.issued_at)?!=*preview{return Err(Error::Conflict)}
  self.materialize_exact_generation(new_root,candidate_policy,candidate_registry,routes_path,candidate_roots_path,manifest_sha,preview,owner)
 }
 /// A client-key replacement is an explicit successor, never a mutable pin
 /// override. The current signed activation is checked against this ingress's
 /// exact persisted setup; the candidate must prove possession of its new key.
 pub fn verify_client_replacement_native_scope(&self,cap:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer)->R<()>{
  if self.capability_policy_digest()?.as_deref()!=Some(cap.digest()){return Err(Error::Scope)}
  cap.verify_native_transport(issuer,&self.routes,&self.policy).map_err(|_|Error::Scope)
 }
 pub fn preview_client_pin_replacement(&self,registry:&RegisteredRegistry,prior_commit_raw:&[u8],prior_approval:&serde_json::Value,candidate:&serde_json::Value)->R<serde_json::Value>{
  use crate::owner_client_rotation as rotation;
  if prior_commit_raw.len()>65536||candidate.as_object().is_none_or(|m|m.len()!=5)||candidate["schema_version"]!=1||candidate["candidate_only"]!=true{return Err(Error::Malformed)}
  let prior_commit:serde_json::Value=serde_json::from_slice(prior_commit_raw).map_err(|_|Error::Malformed)?;
  let active=self.registered_only_public_setup()?;let server=public_key(&self.server_key()?);
  verify_generation_activation_commit(&prior_commit,prior_approval,&server)?;
  let actual_setup=crate::runtime_profile::read_owner_recipe(&self.root.join("generation-public-setup.json")).map_err(|_|Error::Scope)?;
  let persisted:serde_json::Value=serde_json::from_slice(&actual_setup).map_err(|_|Error::Malformed)?;
  let old_digest=active["transport_scope_digest"].as_str().ok_or(Error::Scope)?;
  if prior_commit["body"]["ingress_setup_sha256"]!=sha(&actual_setup)||prior_commit["body"]["new_scope_digest"]!=old_digest||prior_commit["body"]["server_public_key"]!=server||
     persisted["scope"]!=active["scope"]||persisted["transport_scope_digest"]!=old_digest||persisted["server_public_key"]!=server||
     active["scope"]["registered_only"]["registry_digest"]!=registry.digest(){return Err(Error::Scope)}
  let reviewed:rotation::Review=serde_json::from_value(candidate["review"].clone()).map_err(|_|Error::Malformed)?;
  let n=now()?;if n<reviewed.issued_at||n>=reviewed.expires_at{return Err(Error::Expired)}
  let prior_commit_sha=sha(prior_commit_raw);
  let exact=rotation::prepare(&active["scope"],old_digest,&prior_commit_sha,&server,&reviewed.provider,&reviewed.replacement_client_public_key,&reviewed.nonce,reviewed.issued_at).map_err(|_|Error::Scope)?;
  if exact.review!=reviewed||exact.successor_scope!=candidate["successor_scope"]{return Err(Error::Scope)}
  let proof=candidate["client_proof"].as_str().ok_or(Error::Malformed)?;
  rotation::owner_review_message(&reviewed,proof).map_err(|_|Error::Authentication)?;
  let renewal=self.transport_renewal_status()?;
  let horizon=renewal["standing_expires_at"].as_u64().ok_or(Error::Scope)?;
  if renewal["enabled"]!=true||renewal["revoked"]!=false||renewal["transport_scope_digest"]!=old_digest||horizon<=n{return Err(Error::Expired)}
  Ok(serde_json::json!({"scope":exact.successor_scope,"transport_scope_digest":reviewed.successor_scope_digest,"prior_scope_digest":old_digest,"server_public_key":server,"candidate_only":true,"client_pin_replacement":true,"renewal_horizon":horizon,"prior_activation_commit_sha256":prior_commit_sha,"replacement_candidate":candidate}))
 }
 /// Materialize only an INACTIVE ingress after exact existing owner approval.
 /// The caller must hold the production drain/transport interlock; no launcher,
 /// active root, V3 config, queue, or native permission is changed here.
 pub fn materialize_client_pin_replacement(&self,new_root:&Path,registry:&RegisteredRegistry,routes_path:&Path,roots_path:&Path,manifest_sha:&str,chain_sha:&str,prior_commit_raw:&[u8],prior_approval:&serde_json::Value,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  use crate::owner_client_rotation as rotation;
  if new_root==self.root||new_root.exists()||new_root.parent()!=self.root.parent()||!new_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err(Error::Scope)}
  decode::<32>(manifest_sha)?;decode::<32>(chain_sha)?;
  let candidate=&preview["replacement_candidate"];
  if self.preview_client_pin_replacement(registry,prior_commit_raw,prior_approval,candidate)?!=*preview{return Err(Error::Conflict)}
  let signer=self.server_key()?;let pin=public_key(&signer);
  verify_generation_owner_review(approval,&pin,now()?,true)?;
  let plan=&review["v3_plan"];
  if approval["body"]["review_sha256"]!=sha(&serde_json::to_vec(review).map_err(|_|Error::Malformed)?)||approval["body"]["generation_manifest_sha256"]!=manifest_sha||
     approval["body"]["prior_scope_digest"]!=preview["prior_scope_digest"]||approval["body"]["new_scope_digest"]!=preview["transport_scope_digest"]||review["archive_chain_sha256"]!=chain_sha||
     review["capability_scope_preview"]!=*preview||review["capability_policy_sha256"]!=preview["scope"]["registered_only"]["capability_scope"]["policy_digest"]||
     plan["client_pin_replacement"]!=true||plan["prior_activation_commit_sha256"]!=preview["prior_activation_commit_sha256"]||plan["same_rights_renewal"]==true||plan["script_scope_expansion"]==true||
     approval["body"]["v3_plan_sha256"]!=review["v3_plan_sha256"]{return Err(Error::Authentication)}
  let replacement_review:rotation::Review=serde_json::from_value(candidate["review"].clone()).map_err(|_|Error::Malformed)?;
  let proof=candidate["client_proof"].as_str().ok_or(Error::Malformed)?;
  let message=rotation::owner_review_message(&replacement_review,proof).map_err(|_|Error::Authentication)?;
  let owner_signature=hex(signer.sign(&message).as_ref());
  let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).map_err(|_|Error::Malformed)?;
  let mut bound=preview.clone();
  bound["rotation_attestation"]=serde_json::json!({"review":replacement_review,"client_proof":proof,"owner_signature":owner_signature});
  self.materialize_exact_generation(new_root,&self.policy,registry,routes_path,roots_path,manifest_sha,&bound,owner)
 }
 fn materialize_exact_generation(&self,new_root:&Path,candidate_policy:&RootPolicy,candidate_registry:&RegisteredRegistry,routes_path:&Path,candidate_roots_path:&Path,manifest_sha:&str,preview:&serde_json::Value,owner:ParityPolicy)->R<serde_json::Value>{
  let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:candidate_registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
  let pkcs8=crate::runtime_profile::read_owner_recipe(&self.root.join("server-key.pk8")).map_err(|_|Error::Scope)?;
  Self::init_with_key(new_root,&self.routes,candidate_policy,&disabled,&pkcs8)?;
  let bytes=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;
  write_private(&new_root.join("owner-v2.json"),&bytes)?;File::open(new_root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let active=Self::open(new_root,&self.routes,candidate_policy)?;
  if !active.registered_only_mode()?||public_key(&active.server_key()?)!=preview["server_public_key"].as_str().ok_or(Error::Scope)?{return Err(Error::Scope)}
  let mut setup=active.registered_only_public_setup()?;
  let horizon=preview["renewal_horizon"].as_u64().ok_or(Error::Malformed)?;
  if horizon>now()?{
   let renewal=renewal::install_generation_renewal(&active,routes_path,candidate_roots_path,horizon)?;
   setup["transport_renewal"]=renewal["transport_renewal"].clone();
  }
  let mut body=serde_json::json!({"schema_version":1,"prior_scope_digest":preview["prior_scope_digest"],"new_scope_digest":setup["transport_scope_digest"],"generation_manifest_sha":manifest_sha,"server_public_key":setup["server_public_key"]});
  if let Some(attestation)=preview.get("rotation_attestation"){
   if preview["client_pin_replacement"]!=true{return Err(Error::Scope)}
   body["rotation_attestation_sha256"]=serde_json::json!(sha(&serde_json::to_vec(attestation).map_err(|_|Error::Malformed)?));
   setup["rotation_attestation"]=attestation.clone();
  }
  let raw=serde_json::to_string(&body).map_err(|_|Error::Malformed)?;
  let signature=hex(active.server_key()?.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref());
  setup["generation_rebind"]=serde_json::json!({"body":body,"signature":signature});
  write_private(&new_root.join("generation-public-setup.json"),&serde_json::to_vec(&setup).map_err(|_|Error::Malformed)?)?;
  File::open(new_root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  Ok(setup)
 }

 /// Startup and service bind must use the exact owner-materialized signed
 /// generation descriptor, never a caller-supplied alternate setup.
 pub fn verify_active_generation(&self,prior:&Ingress,manifest_sha:&str,candidate_registry:&RegisteredRegistry)->R<()>{
  if self.root==prior.root{return Err(Error::Scope)}
  let stored=crate::runtime_profile::read_owner_recipe(&self.root.join("generation-public-setup.json")).map_err(|_|Error::Scope)?;
  let setup:serde_json::Value=serde_json::from_slice(&stored).map_err(|_|Error::Malformed)?;
  let active=self.registered_only_public_setup()?;
  let old=prior.registered_only_public_setup()?;
  for field in ["scope","transport_scope_digest","server_public_key"]{if setup[field]!=active[field]{return Err(Error::Conflict)}}
  if setup["scope"]["registered_only"]["registry_digest"].as_str()!=Some(candidate_registry.digest()){return Err(Error::Scope)}
  verify_generation_rebind(&old,&setup,manifest_sha)?;
  let(_,digest)=self.parity_owner()?;
  if setup["transport_scope_digest"].as_str()!=Some(digest.as_str()){return Err(Error::Scope)}
  let status=self.transport_renewal_status()?;
  if setup.get("transport_renewal").is_some()&&(status["enabled"].as_bool()!=Some(true)||status["transport_renewal"]!=setup["transport_renewal"]){return Err(Error::Scope)}
  Ok(())
 }
 pub fn enroll_registered_only(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,profile_parent:&Path,clients:&[(String,String)],duration_hours:u64)->R<serde_json::Value>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Scope)}
  let owner=Self::restricted_policy(routes,policy,registry,profile_parent,clients,duration_hours)?;
  let raw=serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?;let approval=sha(&raw);
  println!("REGISTERED-ONLY ENCRYPTED TRANSPORT. Exactly the existing local Git-version registered recipes; no read/list/run/run_rust, no V1 route, no extra recipe or execution grant. Existing registry expiry Unix {} remains unchanged.\n{}\nType ENABLE REGISTERED {approval} or Enter cancels.",registry.https_expiry(),serde_json::to_string_pretty(&owner).map_err(|_|Error::Malformed)?);
  io::stdout().flush().map_err(|_|Error::Storage)?;let mut line=String::new();io::stdin().lock().take(180).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENABLE REGISTERED {approval}"){return Err(Error::Authentication)}
  let again=Self::restricted_policy(routes,policy,registry,profile_parent,clients,duration_hours)?;
  if again.rules!=owner.rules||again.registered_only!=owner.registered_only||again.route_digest!=owner.route_digest||again.root_policy_digest!=owner.root_policy_digest||now()?>=owner.expires_at{return Err(Error::Scope)}
  // init is create-new. Schema zero and no rules make V1 permanently invalid
  // for this specific root, even before the v2 anchor is written.
  let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
  Self::init(root,routes,policy,&disabled)?;write_private(&root.join("owner-v2.json"),&raw)?;File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let v=Self::open(root,routes,policy)?;if !v.registered_only_mode()?{return Err(Error::Scope)}
  Ok(serde_json::json!({"scope":owner,"transport_scope_digest":approval,"server_public_key":public_key(&v.server_key()?)}))
 }
 /// Same durable proposal inbox; refresh only the exact original scope after
 /// its previous authenticated request expires. Approval, permits and receipt
 /// state are never touched. Different scope/ID payload is a conflict.
 pub fn submit_parity(&self,registry:Option<&RegisteredRegistry>,e:&Envelope)->R<ValidatedRequest>{
  let v=self.authenticate_parity(registry,Operation::Submit,e)?;let raw=serde_json::to_string(e).map_err(|_|Error::Malformed)?;
  let mut c=self.db()?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  let old:Option<(String,String,String,u64)>=tx.query_row("SELECT provider,fingerprint,envelope,expires_at FROM proposals WHERE id=?1",[&v.request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(db)?;
  if let Some((provider,fp,previous,expiry))=old{
   let old_e:Envelope=serde_json::from_str(&previous).map_err(|_|Error::Conflict)?;
   let before=canonical_parity(&old_e.payload_json).map_err(|_|Error::Conflict)?;
   let next=canonical_parity(&e.payload_json)?;
   if provider!=code(v.request.protocol)||fp!=v.request.fingerprint||before.request!=next.request||parity_binding(&before,&v.request)!=v.binding||before.expires_at!=expiry{return Err(Error::Conflict)}
   if expiry<=now()?&&next.issued_at>=before.issued_at&&v.expires>expiry{
    tx.execute("UPDATE proposals SET envelope=?1,expires_at=?2 WHERE id=?3 AND expires_at=?4",params![raw,v.expires,v.request.id,expiry]).map_err(db)?;
   }
  }else{
   let count:u64=tx.query_row("SELECT count(*) FROM proposals",[],|r|r.get(0)).map_err(db)?;
   if count>=MAX_PROPOSALS{return Err(Error::Capacity)}
   tx.execute("INSERT INTO proposals(id,provider,fingerprint,envelope,expires_at) VALUES(?1,?2,?3,?4,?5)",params![v.request.id,code(v.request.protocol),v.request.fingerprint,raw,v.expires]).map_err(db)?;
  }
  tx.commit().map_err(db)?;Ok(v)
 }
 pub fn parity_lookup(&self,registry:Option<&RegisteredRegistry>,provider:Protocol,id:&str)->R<ValidatedRequest>{
  if !crate::protocol::valid_id(id){return Err(Error::Malformed)}
  let c=self.db_mode(true)?;
  let raw:Option<String>=c.query_row("SELECT envelope FROM proposals WHERE id=?1 AND provider=?2",params![id,code(provider)],|r|r.get(0)).optional().map_err(db)?;
  let e:Envelope=serde_json::from_str(&raw.ok_or(Error::Scope)?).map_err(|_|Error::Malformed)?;
  let v=self.authenticate_parity(registry,Operation::Submit,&e)?;
  if v.request.id!=id||v.request.protocol!=provider||!self.contains(&v.request)?{return Err(Error::Conflict)}Ok(v)
 }
 fn authenticate_any(&self,registry:Option<&RegisteredRegistry>,e:&Envelope)->R<ValidatedRequest>{
  match request_version(e)?{1=>self.authenticate(registry.ok_or(Error::Scope)?,Operation::Submit,e),2=>self.authenticate_parity(registry,Operation::Submit,e),_=>Err(Error::Malformed)}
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
 pub(crate) fn proposal_presence(&self,r:&ExtendedRequest)->R<ProposalPresence>{
  let c=self.db_mode(true)?;let row:Option<(String,String,u64)>=c.query_row("SELECT provider,fingerprint,expires_at FROM proposals WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(db)?;
  match row{None=>Ok(ProposalPresence::Absent),Some((p,fp,expiry))if p==code(r.protocol)&&fp==r.fingerprint=>Ok(if expiry>now()?{ProposalPresence::Live}else{ProposalPresence::Expired}),_=>Err(Error::Conflict)}
 }
 /// Immutable prior-generation inbox inventory. Includes expired/unadmitted
 /// proposal IDs even if no local proof or global gate record exists.
 /// This API never authenticates, renews, submits, approves or writes.
 pub(crate) fn retained_generation_inventory(&self)->R<(String,std::collections::BTreeSet<String>)>{
  let root_identity=self.identity()?;
  let result={
   let c=self.db_mode(true)?;let mut st=c.prepare("SELECT id,provider,fingerprint,envelope,expires_at FROM proposals ORDER BY id LIMIT 129").map_err(db)?;
   let mut ids=std::collections::BTreeSet::new();let mut h=Sha256::new();h.update(b"ECLIPSE_RETAINED_HTTPS_INBOX_V1\n");h.update(root_identity.as_bytes());
   for row in st.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,u64>(4)?))).map_err(db)?{
    let(id,p,fp,raw,expiry)=row.map_err(db)?;if ids.len()>=MAX_PROPOSALS as usize||!crate::protocol::valid_id(&id)||!ids.insert(id.clone())||fp.len()!=64||decode::<32>(&fp).is_err(){return Err(Error::Conflict)}
    let envelope:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
    let(provider_code,request_json,signed_expiry)=match request_version(&envelope)?{
     1=>{let v=canonical(&envelope.payload_json)?;(v.provider,v.request,v.expires_at)},
     2=>{let v=canonical_parity(&envelope.payload_json)?;(v.provider,v.request,v.expires_at)},
     _=>return Err(Error::Malformed)
    };
    let req=extended::parse_review_transport_request(protocol(&provider_code)?,&request_json.to_string()).map_err(|_|Error::Malformed)?;
    if provider_code!=p||req.id!=id||req.fingerprint!=fp||signed_expiry!=expiry||decode::<64>(&envelope.signature).is_err(){return Err(Error::Conflict)}
    h.update(b"\n");h.update(id.as_bytes());h.update(b"\n");h.update(p.as_bytes());h.update(b"\n");h.update(fp.as_bytes());h.update(b"\n");h.update(expiry.to_be_bytes());h.update(Sha256::digest(raw.as_bytes()));
   }
   (format!("{:x}",h.finalize()),ids)
  };
  if self.identity()?!=root_identity{return Err(Error::Scope)}Ok(result)
 }

 /// Verify an already-authenticated current-generation status request against
 /// the immutable old encrypted proposal and its independently retained proof.
 /// Never grants approval, submits an old envelope, or uses an expired lease
 /// to authorize a new action. Only the caller's new signed STATUS is current.
 pub(crate) fn authenticate_retained_status(&self,active:&Ingress,validated:&ValidatedRequest,proof:&BackgroundProof)->R<()>{
  if !validated.parity||!validated.registered_only||self.root==active.root||self.routes.route_digest()!=active.routes.route_digest(){return Err(Error::Scope)}
  if public_key(&self.server_key()?)!=public_key(&active.server_key()?){return Err(Error::Scope)}
  let current=canonical_parity(&validated.envelope.payload_json)?;
  let (current_owner,current_digest)=active.parity_owner()?;
  if current_owner.registered_only.is_none()||current.transport_scope_digest!=current_digest||current.route_digest!=current_owner.route_digest||
     current.root_policy_digest!=current_owner.root_policy_digest||current.expires_at<=now()?{return Err(Error::Scope)}
  let current_key=active.parity_client_pin(&current.provider)?;
  UnparsedPublicKey::new(&ED25519,decode::<32>(&current_key)?).verify(parity_signature_bytes(Operation::Status,&validated.envelope.payload_json).as_bytes(),&decode::<64>(&validated.envelope.signature)?).map_err(|_|Error::Authentication)?;
  let (old_owner,old_digest)=self.parity_anchor()?;
  let old_scope=old_owner.registered_only.as_ref().ok_or(Error::Scope)?;
  let r=validated.request();
  let c=self.db_mode(true)?;
  let (provider,fp,raw,expiry):(String,String,String,u64)=c.query_row("SELECT provider,fingerprint,envelope,expires_at FROM proposals WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).map_err(db)?;
  let archived:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
  let old=canonical_parity(&archived.payload_json)?;
  if old.provider!=current.provider||provider!=current.provider||fp!=r.fingerprint||expiry!=old.expires_at||
     old.request!=current.request||old.root_alias!=current.root_alias||old.profile_digest!=current.profile_digest||
     old.route_digest!=old_owner.route_digest||old.root_policy_digest!=old_owner.root_policy_digest||
     old.transport_scope_digest!=old_digest||old.registry_digest.as_deref()!=Some(old_scope.registry_digest.as_str())||
     old.expires_at<=old.issued_at||old.expires_at-old.issued_at>60||old.issued_at<old_owner.issued_at||
     !(old_scope.recipes.iter().any(|b|b.matches_request(&old.provider,&old.root_alias,old.profile_digest.as_deref(),&old.request))||capability_request_matches(old_scope,&old.provider,&old.root_alias,old.profile_digest.as_deref(),r).is_ok()){return Err(Error::Scope)}
  let old_key=old_owner.rules.iter().find(|rule|rule.provider==old.provider&&rule.root_alias==old.root_alias&&rule.profile_digest==old.profile_digest&&rule.actions==[parity_action(r).unwrap_or("-")]).ok_or(Error::Scope)?;
  if old_key.client_public_key!=current_key{return Err(Error::Authentication)}
  UnparsedPublicKey::new(&ED25519,decode::<32>(&old_key.client_public_key)?).verify(parity_signature_bytes(Operation::Submit,&archived.payload_json).as_bytes(),&decode::<64>(&archived.signature)?).map_err(|_|Error::Authentication)?;
  let req=extended::parse_review_transport_request(protocol(&old.provider)?,&old.request.to_string()).map_err(|_|Error::Malformed)?;
  if &req!=r||proof.request()!=r||proof.doc_id()!=self.routes.doc_for(r.protocol)||proof.route_digest()!=old.route_digest||
     proof.root_policy_digest()!=old.root_policy_digest||proof.root_alias()!=old.root_alias||proof.profile_digest()!=old.profile_digest.as_deref()||
     (if matches!(r.action,crate::protocol::extended::ExtendedAction::RunCapability{..}){proof.registered_registry_digest().is_some()||!proof.grant_id().starts_with("capability-")}else{proof.registered_registry_digest()!=old.registry_digest.as_deref()}){return Err(Error::Scope)}
  Ok(())
 }
 pub fn contains(&self,r:&ExtendedRequest)->R<bool>{Ok(self.proposal_presence(r)?!=ProposalPresence::Absent)}
 /// Scheduling hint only, not admission/authentication. A fresh direct inbox
 /// must get an opportunity before potentially blocking Docs network reads.
 pub fn pending_hint(&self)->R<Option<(u64,u64)>>{
  let c=self.db_mode(true)?;
  c.query_row("SELECT seq,expires_at FROM proposals WHERE expires_at>?1 ORDER BY seq DESC LIMIT 1",[now()?],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db)
 }
 #[cfg(test)]pub(crate) fn test_renewal_clock_floor(&self)->u64{self.db_mode(true).unwrap().query_row("SELECT clock_floor FROM transport_renewal WHERE singleton=1",[],|r|r.get(0)).unwrap()}
 #[cfg(test)]pub(crate) fn test_expire_proposal(&self,id:&str){let c=self.db().unwrap();assert_eq!(c.execute("UPDATE proposals SET expires_at=?1 WHERE id=?2",params![now().unwrap().saturating_sub(1),id]).unwrap(),1);}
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
  self.pending_all(Some(registry)).map(|v|v.into_iter().filter(|v|!v.parity).collect())
 }
 fn pending_scan(&self,registry:Option<&RegisteredRegistry>)->R<(Vec<ValidatedRequest>,usize,PendingRefusals)>{
  // Snapshot only bounded identifiers/expiry and release the DELETE-mode
  // SQLite read cursor before per-proposal authentication. Renewable
  // transport authentication may persist a signed clock floor in this same
  // database; retaining the cursor while it commits self-blocks at a second
  // boundary. No transaction or clock/authorization check is omitted.
  let snapshot={
   let c=self.db_mode(true)?;let mut st=c.prepare("SELECT id,provider,fingerprint,expires_at FROM proposals WHERE expires_at>?1 ORDER BY seq LIMIT 129").map_err(db)?;
   let rows=st.query_map([now()?],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u64>(3)?))).map_err(db)?;
   let mut out=vec![];
   for row in rows{if out.len()>=MAX_PROPOSALS as usize{return Err(Error::Capacity)}out.push(row.map_err(db)?)}out
  };
  let count=snapshot.len();let mut result=vec![];let mut refused=PendingRefusals::default();
  for(id,p,fp,expiry)in snapshot{
   if expiry<=now()?{refused.record(Error::Expired);continue}
   // Materialize just one exact envelope, then release its short read too.
   let raw={
    let c=self.db_mode(true)?;
    let row:Option<(String,String,String,u64)>=c.query_row("SELECT provider,fingerprint,envelope,expires_at FROM proposals WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(db)?;
    let Some((provider,fingerprint,raw,current_expiry))=row else{snapshot_disappeared(expiry,now()?)?;refused.record(Error::Expired);continue};
    if provider!=p||fingerprint!=fp||current_expiry!=expiry{return Err(Error::Conflict)}raw
   };
   let e:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
   match self.authenticate_any(registry,&e){
    Ok(v)=>{
     if v.request.id!=id||code(v.request.protocol)!=p||v.request.fingerprint!=fp||v.expires!=expiry{return Err(Error::Conflict)}
     match self.proposal_presence(&v.request)?{ProposalPresence::Live=>result.push(v),ProposalPresence::Expired=>refused.record(Error::Expired),ProposalPresence::Absent=>{snapshot_disappeared(expiry,now()?)?;refused.record(Error::Expired)}}
    },
    Err(e)=>refused.record(e)
   }
  }Ok((result,count,refused))
 }
 pub fn pending_all(&self,registry:Option<&RegisteredRegistry>)->R<Vec<ValidatedRequest>>{self.pending_scan(registry).map(|v|v.0)}
 /// Compatibility v1 fixture still admits only exact registered Git.
 pub fn admit_one(&self,registry:&RegisteredRegistry,queue:&mut ApprovalQueue)->R<bool>{
  if !queue.list_approved().map_err(|_|Error::Busy)?.is_empty(){return Ok(false)}
  for v in self.pending(registry)?{
   if queue.approve_registered_standing(registry,&v.request).map_err(|_|Error::Scope)?{return Ok(true)}
  }Ok(false)
 }
 /// At most one existing standing grant, and never an implicit manual grant.
 /// The parity owner transport policy alone cannot authorize execution.
 /// Exact reusable scope proposals are only admitted by the matching local
 /// owner capability policy. The signed transport envelope alone cannot mint
 /// a grant; invalid class/path/provider remains an inert proposal.
 pub(crate) fn admit_reviewed_tool(&self,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,queue:&mut ApprovalQueue,profile_parent:&std::path::Path)->R<bool>{
  let (live,_)=queue.live_approval_inventory().map_err(reusable_inventory_error)?;if !live.is_empty(){return Ok(false)}
  let(owner,_)=self.parity_owner()?;let restricted=owner.registered_only.as_ref().ok_or(Error::Scope)?;
  if restricted.capability_scope.as_ref().is_none_or(|c|c.policy_digest!=capabilities.digest()){return Err(Error::Scope)}
  for v in self.pending_scan(Some(registry))?.0{
   let Ok(a)=capabilities.authorize_tool_extended(&v.request,&self.routes,&self.policy)else{continue};if !crate::reviewed_tool_execution::supports(&a){continue}
   let plan=a.tool_plan().ok_or(Error::Scope)?;let path=profile_parent.join(if v.request.protocol==crate::protocol::Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
   let Ok(runner)=crate::runtime_profile::ProfileRunner::open(&path,self.routes.doc_for(v.request.protocol),&plan.profile_digest)else{continue};
   if crate::reviewed_tool_execution::candidate(&a,&runner,&self.policy).is_err(){continue}
   if v.expires<=now()?{continue}
   if reusable_grant_result(queue.approve_reviewed_tool_capability(capabilities,&v.request))?{return Ok(true)}
  }Ok(false)
 }
 pub(crate) fn admit_native_capability(&self,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,queue:&mut ApprovalQueue)->R<bool>{
  if !queue.list_approved().map_err(reusable_inventory_error)?.is_empty(){return Ok(false)}
  let(owner,_)=self.parity_owner()?;let restricted=owner.registered_only.as_ref().ok_or(Error::Scope)?;
  if restricted.capability_scope.as_ref().is_none_or(|c|c.policy_digest!=capabilities.digest()){return Err(Error::Scope)}
  for v in self.pending_scan(Some(registry))?.0{
   if !matches!(v.request.action,crate::protocol::extended::ExtendedAction::RunCapability{..}){continue}
   if v.expires<=now()?{continue}
   if capabilities.authorize_native_extended(&v.request,&self.routes,&self.policy).is_ok()&&reusable_grant_result(queue.approve_native_capability(capabilities,&v.request))?{return Ok(true)}
  }Ok(false)
 }
 pub fn admit_any(&self,registry:Option<&RegisteredRegistry>,standing:Option<&StandingAuthorization>,queue:&mut ApprovalQueue)->R<bool>{
  Ok(self.admit_any_detailed(registry,standing,queue)?.outcome=="granted")
 }
 pub(crate) fn admit_any_detailed(&self,registry:Option<&RegisteredRegistry>,standing:Option<&StandingAuthorization>,queue:&mut ApprovalQueue)->R<AdmissionReport>{
  let(approved,expired)=queue.live_approval_inventory().map_err(|_|Error::Busy)?;
  let mut report=AdmissionReport{outcome:"idle",expired_approvals:expired,live_proposals:0,refused_proposals:0,auth_busy:0,auth_scope:0,auth_expired:0,auth_signature:0,auth_other:0,standing_not_granted:0,expired_after_scan:0};
  if !approved.is_empty(){report.outcome="existing_live_approval";return Ok(report)}
  let(pending,total,refused)=self.pending_scan(registry)?;report.live_proposals=total;report.refused_proposals=refused.total();report.auth_busy=refused.busy;report.auth_scope=refused.scope;report.auth_expired=refused.expired;report.auth_signature=refused.signature;report.auth_other=refused.other;
  for v in pending{
   // No new local approval if a previously read proposal has since expired.
   if v.expires<=now()?{report.refused_proposals+=1;report.expired_after_scan+=1;continue}
   let granted=if v.registered_only{
    let registry=registry.ok_or(Error::Scope)?;
    queue.approve_registered_standing(registry,&v.request).map_err(|_|Error::Scope)?
   }else if v.parity{
    let root=v.root_alias()?;let profile=v.profile_digest()?;
    match queue.approve_direct_standing(standing,registry,&v.request,&root,profile.as_deref()){
     Ok(v)=>v,
     Err(crate::production_review::Error::Root|crate::production_review::Error::Unsupported|crate::production_review::Error::InvalidRequest|crate::production_review::Error::Confirmation|crate::production_review::Error::Expired)=>false,
     Err(_)=>return Err(Error::Scope)
    }
   }else if let Some(registry)=registry{
    queue.approve_registered_standing(registry,&v.request).map_err(|_|Error::Scope)?
   }else{false};
   if granted{report.outcome="granted";return Ok(report)}
   report.refused_proposals+=1;report.standing_not_granted+=1;
  }
  if total!=0{report.outcome="no_eligible_proposal"}
  Ok(report)
 }
 /// Exact authenticated local observation. Worker independently verifies
 /// existing local approval, fresh proposal, transport scope and registry.
 pub(crate) fn observe_any(&self,registry:Option<&RegisteredRegistry>,proof:&BackgroundProof)->R<Option<HttpsObservation>>{
  let c=self.db_mode(true)?;let raw:Option<String>=c.query_row("SELECT envelope FROM proposals WHERE id=?1",[&proof.request().id],|r|r.get(0)).optional().map_err(db)?;
  let Some(raw)=raw else{return Ok(None)};
  if !self.contains(proof.request())?{return Err(Error::Conflict)}
  let e:Envelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
  let v=match self.authenticate_any(registry,&e){Ok(v)=>v,Err(Error::Expired|Error::Scope|Error::Authentication)=>return Ok(None),Err(e)=>return Err(e)};
  if !v.matches_proof(proof)||self.routes.doc_for(v.request.protocol)!=proof.doc_id(){return Err(Error::Conflict)}
  if v.profile_digest()?.as_deref()!=proof.profile_digest()||v.root_alias()?!=proof.root_alias(){return Err(Error::Scope)}
  // A transport assertion is never the path validation. The ordinary
  // approval/dispatch still checks the live root and exact physical target.
  Ok(Some(HttpsObservation{ingress:self.clone(),registry:registry.cloned(),proposal:v,approval:proof.proof_digest().into(),document:proof.doc_id().into(),observed:Instant::now(),revision:sha(raw.as_bytes())}))
 }
 pub(crate) fn observe(&self,registry:&RegisteredRegistry,proof:&BackgroundProof)->R<Option<HttpsObservation>>{
  self.observe_any(Some(registry),proof)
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
  let pkcs8=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|Error::Storage)?;
  Self::init_with_key(root,routes,policy,owner,pkcs8.as_ref())
 }
 fn init_with_key(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,owner:&OwnerPolicy,pkcs8:&[u8])->R<()>{
  Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_|Error::Scope)?;
  private_dir(root.parent().ok_or(Error::Scope)?)?;
  if !root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-https-ingress-")){return Err(Error::Scope)}
  fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Storage)?;Self::check_root(root)?;
  write_private(&root.join("owner.json"),&serde_json::to_vec(owner).map_err(|_|Error::Malformed)?)?;
  write_private(&root.join("server-key.pk8"),pkcs8)?;write_private(&root.join(DB),b"")?;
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
pub(crate) struct HttpsObservation{ingress:Ingress,registry:Option<RegisteredRegistry>,proposal:ValidatedRequest,approval:String,document:String,observed:Instant,revision:String}
impl HttpsObservation{
 pub(crate) fn request(&self)->&ExtendedRequest{&self.proposal.request}
 pub(crate) fn is_parity(&self)->bool{self.proposal.parity}
 pub(crate) fn doc(&self)->&str{&self.document}
 pub(crate) fn route(&self)->&str{self.ingress.routes.route_digest()}
 pub(crate) fn approval(&self)->&str{&self.approval}
 pub(crate) fn revision(&self)->&str{&self.revision}
 pub(crate) fn fresh(&self,proof:&BackgroundProof)->bool{
  self.observed.elapsed()<=Duration::from_secs(5)&&now().is_ok_and(|n|n<self.proposal.expires&&n<proof.expires_at())&&
  self.approval==proof.proof_digest()&&self.document==proof.doc_id()&&self.proposal.matches_proof(proof)&&
  self.ingress.exact_proposal(&proof.request().id,&self.proposal.envelope)&&self.ingress.authenticate_any(self.registry.as_ref(),&self.proposal.envelope).is_ok_and(|v|v.request==*proof.request()&&v.binding==self.proposal.binding)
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


#[cfg(test)]pub(crate) fn test_parity_setup(ingress:&Ingress,key:&Ed25519KeyPair,provider:Protocol)->serde_json::Value{
 let mut rules=vec![];let name=code(provider).to_owned();let pin=public_key(key);
 for(alias,profiles)in ingress.policy.direct_transport_roots().unwrap(){
  rules.push(ParityRule{provider:name.clone(),client_public_key:pin.clone(),root_alias:alias.clone(),profile_digest:None,actions:vec!["read_file".into(),"list_files".into()]});
  for profile in profiles{rules.push(ParityRule{provider:name.clone(),client_public_key:pin.clone(),root_alias:alias.clone(),profile_digest:Some(profile),actions:vec!["run".into(),"run_rust".into(),"run_registered".into()]});}
 }
 let n=now().unwrap();let owner=ParityPolicy{schema_version:2,route_digest:ingress.routes.route_digest().into(),root_policy_digest:ingress.policy.digest().into(),issued_at:n,expires_at:n+600,rules,registered_only:None};
 let raw=serde_json::to_vec(&owner).unwrap();write_private(&ingress.root.join("owner-v2.json"),&raw).unwrap();
 serde_json::json!({"scope":owner,"transport_scope_digest":sha(&raw),"server_public_key":public_key(&ingress.server_key().unwrap())})
}
#[cfg(test)]pub(crate) fn test_registered_only_setup(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,profiles:&Path,provider:Protocol)->(Ingress,Ed25519KeyPair,serde_json::Value){
 let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let client=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();
 let owner=Ingress::restricted_policy(routes,policy,registry,profiles,&[(code(provider).into(),public_key(&client))],1).unwrap();
 let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
 Ingress::init(root,routes,policy,&disabled).unwrap();let bytes=serde_json::to_vec(&owner).unwrap();write_private(&root.join("owner-v2.json"),&bytes).unwrap();
 let i=Ingress::open(root,routes,policy).unwrap();let setup=serde_json::json!({"scope":owner,"transport_scope_digest":sha(&bytes),"server_public_key":public_key(&i.server_key().unwrap())});
 (i,client,setup)
}
#[cfg(test)]pub(crate) fn test_native_selector_scope(root:&Path,old:&Ingress,routes:&LocalReviewRoutes,policy:&RootPolicy,prior:&RegisteredRegistry,candidate:&RegisteredRegistry,profiles:&Path,issuer:&crate::production_native_fs::NativeFsIssuer)->(Ingress,serde_json::Value){
 let preview=old.preview_native_selector_scope(prior,candidate,profiles,issuer).unwrap();
 let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).unwrap();
 let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:candidate.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
 Ingress::init(root,routes,policy,&disabled).unwrap();let bytes=serde_json::to_vec(&owner).unwrap();write_private(&root.join("owner-v2.json"),&bytes).unwrap();
 let ingress=Ingress::open(root,routes,policy).unwrap();let setup=ingress.registered_only_public_setup().unwrap();(ingress,setup)
}
#[cfg(test)]pub(crate) fn test_capability_scope(root:&Path,prior:&Ingress,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer)->(Ingress,serde_json::Value){
 let preview=prior.preview_capability_scope(registry,capabilities,issuer).unwrap();let owner:ParityPolicy=serde_json::from_value(preview["scope"].clone()).unwrap();
 // The initial-generation overlay is exercised separately from physical
 // linked-worktree staging; it preserves the exact existing registered
 // bindings and independently binds new native/trusted classes.
 let(old,old_sha)=prior.parity_anchor().unwrap();
 let mut synthetic=old.clone();synthetic.issued_at=owner.issued_at;synthetic.expires_at=owner.expires_at;
 let base=serde_json::json!({"scope":synthetic,"transport_scope_digest":old_sha,"renewal_horizon":preview["renewal_horizon"]});
 let first=prior.extend_initial_capability_preview(policy,registry,capabilities,issuer,base,owner.issued_at).unwrap();
 assert_eq!(first["scope"],preview["scope"]);assert_eq!(first["scope"]["registered_only"]["recipes"],serde_json::to_value(&old.registered_only.unwrap().recipes).unwrap());assert_eq!(first["initial_capability_generation"],true);
 let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
 let pkcs8=crate::runtime_profile::read_owner_recipe(&prior.root.join("server-key.pk8")).unwrap();Ingress::init_with_key(root,routes,policy,&disabled,&pkcs8).unwrap();let raw=serde_json::to_vec(&owner).unwrap();write_private(&root.join("owner-v2.json"),&raw).unwrap();
 let active=Ingress::open(root,routes,policy).unwrap();let setup=active.registered_only_public_setup().unwrap();(active,setup)
}
#[cfg(test)]pub(crate) fn test_chain_rebind(prior:&Ingress,root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&RegisteredRegistry,manifest_sha:&str,stage:&Path)->(Ingress,serde_json::Value){
 let(old,old_digest)=prior.parity_anchor().unwrap();
 let mut owner=old.clone();owner.registered_only.as_mut().unwrap().registry_digest=registry.digest().into();owner.expires_at=owner.expires_at.min(registry.https_expiry());
 let disabled=OwnerPolicy{schema_version:0,route_digest:owner.route_digest.clone(),root_policy_digest:owner.root_policy_digest.clone(),registry_digest:registry.digest().into(),issued_at:owner.issued_at,expires_at:owner.issued_at,rules:vec![]};
 Ingress::init(root,routes,policy,&disabled).unwrap();let key=root.join("server-key.pk8");fs::remove_file(&key).unwrap();write_private(&key,&crate::runtime_profile::read_owner_recipe(&prior.root.join("server-key.pk8")).unwrap()).unwrap();
 let bytes=serde_json::to_vec(&owner).unwrap();write_private(&root.join("owner-v2.json"),&bytes).unwrap();let next=Ingress::open(root,routes,policy).unwrap();
 let new_digest=sha(&bytes);let server=public_key(&prior.server_key().unwrap());
 let body=serde_json::json!({"schema_version":1,"prior_scope_digest":old_digest,"new_scope_digest":new_digest,"generation_manifest_sha":manifest_sha,"server_public_key":server});
 let sig=hex(prior.server_key().unwrap().sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{}\n",serde_json::to_string(&body).unwrap()).as_bytes()).as_ref());
 let mut setup=next.registered_only_public_setup().unwrap();setup["generation_rebind"]=serde_json::json!({"body":body,"signature":sig});
 let raw=serde_json::to_vec(&setup).unwrap();write_private(&root.join("generation-public-setup.json"),&raw).unwrap();
 let n=now().unwrap();let review=serde_json::json!({"schema_version":1,"review_sha256":"1".repeat(64),"generation_manifest_sha256":manifest_sha,"prior_scope_digest":old_digest,"new_scope_digest":new_digest,"server_public_key":server,"v3_plan_sha256":"2".repeat(64),"launcher_sha256":"3".repeat(64),"candidate_binary_sha256":"4".repeat(64),"candidate_source_sha":"5".repeat(40),"approved_at":n,"expires_at":n+60});
 let approval=prior.sign_generation_owner_review(&review).unwrap();let approval_raw=serde_json::to_vec(&approval).unwrap();write_private(&stage.join("activation-review.approved.json"),&approval_raw).unwrap();
 let mut commit=review;commit["approval_sha256"]=sha(&approval_raw).into();commit["generation_setup_sha256"]="6".repeat(64).into();commit["ingress_setup_sha256"]=sha(&raw).into();commit["v3_config_sha256"]="7".repeat(64).into();commit["v3_marker_sha256"]="8".repeat(64).into();commit["committed_at"]=n.into();
 let signed=prior.sign_generation_activation_commit(&commit,&approval).unwrap();write_private(&stage.join("activation-commit.json"),&serde_json::to_vec(&signed).unwrap()).unwrap();
 (next,setup)
}
#[cfg(test)]pub(crate) fn test_enable_registered_renewal(ingress:&Ingress,routes_path:&Path,roots_path:&Path)->serde_json::Value{renewal::test_enable(ingress,routes_path,roots_path)}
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

 /// Inner signed result only for an authenticated encrypted v2 exchange.
 /// Ordinary v1 remains constrained to harmless Git projection.
 pub fn signed_parity_result(key:&Ed25519KeyPair,value:&serde_json::Value)->R<serde_json::Value>{
  let raw=serde_json::to_string(value).map_err(|_|Error::Malformed)?;
  if raw.len()>MAX_PARITY_RECEIPT+8192{return Err(Error::Capacity)}
  let signature=hex(key.sign(format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V2\n{raw}\n").as_bytes()).as_ref());
  Ok(serde_json::json!({"receipt_json":raw,"signature":signature}))
 }
 /// Backward-compatible encrypted STATUS extension, not a new action,
/// endpoint, execution grant or receipt mutation. Existing carrier transports
/// can forward this opaque nested status wrapper unchanged.
#[derive(Clone,serde::Serialize,serde::Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryAckBody{
 pub schema_version:u32,pub provider:String,pub client_public_key:String,
 pub transport_scope_digest:String,pub request_id:String,pub request_fingerprint:String,
 pub receipt_digest:String,pub status_payload_sha256:String,pub issued_at:u64,pub expires_at:u64
}
#[derive(Clone,serde::Serialize,serde::Deserialize,Debug)]
#[serde(deny_unknown_fields)]
pub struct SignedDeliveryAck{pub body:DeliveryAckBody,pub signature:String}
#[derive(Clone,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryAckEnvelope{pub envelope:Envelope,pub delivery_ack:SignedDeliveryAck}
fn ack_message(body:&DeliveryAckBody)->R<String>{Ok(format!("ECLIPSE_DIRECT_RECEIPT_ACK_V1\n{}\n",serde_json::to_string(body).map_err(|_|Error::Malformed)?))}
/// Called only after verifying an actual signed terminal response from the
/// pinned server. Creates a fresh signed STATUS for the exact same request.
pub fn sign_verified_delivery_ack(setup:&serde_json::Value,key:&Ed25519KeyPair,original:&Envelope,response:&[u8])->R<DeliveryAckEnvelope>{
 let server=setup["server_public_key"].as_str().ok_or(Error::Scope)?;
 let verified=verify_parity_response(server,&original.payload_json,response)?;
 if !matches!(verified.state(),RemoteState::Completed|RemoteState::Failed){return Err(Error::Scope)}
 let old=canonical_parity(&original.payload_json)?;
 let env=sign_parity(setup,key,&old.provider,&old.root_alias,old.profile_digest.as_deref(),old.registry_digest.as_deref(),&old.request,Operation::Status)?;
 let now=now()?;let p=canonical_parity(&env.payload_json)?;
 let receipt=verified.value()["receipt_digest"].as_str().ok_or(Error::Scope)?;
 if p.request!=old.request||verified.request.fingerprint!=extended::parse_review_transport_request(protocol(&p.provider)?,&p.request.to_string()).map_err(|_|Error::Malformed)?.fingerprint||verified.value()["scope_binding"].as_str()!=Some(parity_binding(&p,&verified.request).as_str()){return Err(Error::Scope)}
 let body=DeliveryAckBody{schema_version:1,provider:p.provider,client_public_key:hex(key.public_key().as_ref()),transport_scope_digest:p.transport_scope_digest,request_id:verified.request.id.clone(),request_fingerprint:verified.request.fingerprint.clone(),receipt_digest:receipt.into(),status_payload_sha256:sha(env.payload_json.as_bytes()),issued_at:now,expires_at:p.expires_at.min(now+55)};
 let signature=hex(key.sign(ack_message(&body)?.as_bytes()).as_ref());Ok(DeliveryAckEnvelope{envelope:env,delivery_ack:SignedDeliveryAck{body,signature}})
}
/// Opaque durable client-delivery evidence. Only created after independently
/// checking exact signed client status and matching terminal receipt digest.
pub(crate) struct VerifiedDirectDelivery{request_id:String,receipt_digest:String,proof_fingerprint:String}
impl VerifiedDirectDelivery{pub(crate) fn matches(&self,v:&crate::production_dispatch::VerifiedProductionReceipt)->bool{self.request_id==v.request().id&&self.receipt_digest==v.receipt_digest()&&self.proof_fingerprint==v.request().fingerprint}}
impl Ingress{
 fn validate_delivery_ack(&self,wrapper:&DeliveryAckEnvelope,received:u64)->R<(ExtendedRequest,String)>{
  let p=canonical_parity(&wrapper.envelope.payload_json)?;let(owner,scope)=self.parity_anchor()?;
  let b=&wrapper.delivery_ack.body;let r=extended::parse_review_transport_request(protocol(&p.provider)?,&p.request.to_string()).map_err(|_|Error::Malformed)?;
  let rule=owner.rules.iter().find(|r|r.provider==p.provider&&r.root_alias==p.root_alias&&r.profile_digest==p.profile_digest).ok_or(Error::Scope)?;
  if b.schema_version!=1||b.provider!=p.provider||b.client_public_key!=rule.client_public_key||b.transport_scope_digest!=scope||p.transport_scope_digest!=scope||
     p.route_digest!=owner.route_digest||p.root_policy_digest!=owner.root_policy_digest||b.request_id!=r.id||b.request_fingerprint!=r.fingerprint||b.status_payload_sha256!=sha(wrapper.envelope.payload_json.as_bytes())||
     b.issued_at>received||received>=b.expires_at||b.expires_at<=b.issued_at||b.expires_at-b.issued_at>60||received>=p.expires_at{return Err(Error::Scope)}
  decode::<32>(&b.receipt_digest)?;
  let key=decode::<32>(&rule.client_public_key)?;let verifier=UnparsedPublicKey::new(&ED25519,key);
  verifier.verify(parity_signature_bytes(Operation::Status,&wrapper.envelope.payload_json).as_bytes(),&decode::<64>(&wrapper.envelope.signature)?).map_err(|_|Error::Authentication)?;
  verifier.verify(ack_message(b)?.as_bytes(),&decode::<64>(&wrapper.delivery_ack.signature)?).map_err(|_|Error::Authentication)?;
  Ok((r,b.receipt_digest.clone()))
 }
 /// Called by encrypted status handler AFTER ordinary authenticated status
 /// lookup verified the exact durable terminal result. No existing request
 /// state, owner grants or receipts are changed on this path.
 pub(crate) fn record_client_delivery(&self,validated:&ValidatedRequest,wrapper:&DeliveryAckEnvelope,state:&serde_json::Value,client_pin:&str)->R<()>{
  let n=now()?;let(r,digest)=self.validate_delivery_ack(wrapper,n)?;
  if wrapper.delivery_ack.body.client_public_key!=client_pin||validated.request()!=&r||!matches!(state["status"].as_str(),Some("completed"|"failed"))||state["receipt_digest"].as_str()!=Some(digest.as_str()){return Err(Error::Scope)}
  let receipt:crate::action_dispatch::DispatchReceipt=serde_json::from_value(state["receipt"].clone()).map_err(|_|Error::Malformed)?;
  if sha(&serde_json::to_vec(&receipt).map_err(|_|Error::Malformed)?)!=digest||receipt.request_id!=r.id||receipt.fingerprint!=r.fingerprint||receipt.status!=state["status"].as_str().ok_or(Error::Malformed)?{return Err(Error::Scope)}
  let raw=serde_json::to_string(wrapper).map_err(|_|Error::Malformed)?;if raw.len()>64000{return Err(Error::Capacity)}
  let mut c=self.db()?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  tx.execute_batch("CREATE TABLE IF NOT EXISTS direct_delivery_ack(id TEXT PRIMARY KEY,receipt_digest TEXT NOT NULL,wrapper TEXT NOT NULL,received_at INTEGER NOT NULL);").map_err(db)?;
  let previous:Option<(String,String,u64)>=tx.query_row("SELECT receipt_digest,wrapper,received_at FROM direct_delivery_ack WHERE id=?1",[&r.id],|w|Ok((w.get(0)?,w.get(1)?,w.get(2)?))).optional().map_err(db)?;
  if let Some((d,old,received))=previous{
   let old:DeliveryAckEnvelope=serde_json::from_str(&old).map_err(|_|Error::Conflict)?;let (old_r,old_d)=self.validate_delivery_ack(&old,received)?;
   if d!=digest||old_d!=digest||old_r!=r{return Err(Error::Conflict)}
  }else{
   let count:u64=tx.query_row("SELECT count(*) FROM direct_delivery_ack",[],|w|w.get(0)).map_err(db)?;if count>=MAX_PROPOSALS as u64{return Err(Error::Capacity)}
   tx.execute("INSERT INTO direct_delivery_ack VALUES(?1,?2,?3,?4)",params![r.id,digest,raw,n]).map_err(db)?;
  }tx.commit().map_err(db)
 }
 /// Receipt-only readback. Expired original request remains expired; a
 /// recorded ACK is historical evidence, not fresh authorization.
 pub(crate) fn verified_direct_delivery(&self,verified:&crate::production_dispatch::VerifiedProductionReceipt)->R<Option<VerifiedDirectDelivery>>{
  let c=self.db_mode(true)?;let exists:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='direct_delivery_ack')",[],|row|row.get(0)).map_err(db)?;
  if !exists{return Ok(None)}
  let prior:Option<(String,String,u64)>=c.query_row("SELECT receipt_digest,wrapper,received_at FROM direct_delivery_ack WHERE id=?1",[&verified.request().id],|w|Ok((w.get(0)?,w.get(1)?,w.get(2)?))).optional().map_err(db)?;
  let Some((d,raw,received))=prior else{return Ok(None)};
  if received>now()?||d!=verified.receipt_digest(){return Err(Error::Scope)}
  let wrapper:DeliveryAckEnvelope=serde_json::from_str(&raw).map_err(|_|Error::Malformed)?;
  let (r,digest)=self.validate_delivery_ack(&wrapper,received)?;
  if &r!=verified.request()||digest!=d||verified.document_id()!=self.routes.doc_for(r.protocol)||verified.route_digest()!=self.routes.route_digest(){return Err(Error::Scope)}
  Ok(Some(VerifiedDirectDelivery{request_id:r.id,receipt_digest:digest,proof_fingerprint:r.fingerprint}))
 }
}
pub fn verify_parity_response(server_public:&str,expected_payload_json:&str,response:&[u8])->R<VerifiedStatus>{
  if response.len()>4*1024*1024+8192{return Err(Error::Malformed)}
  let expected=canonical_parity(expected_payload_json)?;
  let request=extended::parse_review_transport_request(protocol(&expected.provider)?,&expected.request.to_string()).map_err(|_|Error::Malformed)?;
  let action=parity_action(&request)?;
  let signed:SignedResponse=serde_json::from_slice(response).map_err(|_|Error::Malformed)?;
  if signed.receipt_json.len()>MAX_PARITY_RECEIPT+8192{return Err(Error::Malformed)}
  UnparsedPublicKey::new(&ED25519,decode::<32>(server_public)?).verify(format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V2\n{}\n",signed.receipt_json).as_bytes(),&decode::<64>(&signed.signature)?).map_err(|_|Error::Authentication)?;
  let value:serde_json::Value=serde_json::from_str(&signed.receipt_json).map_err(|_|Error::Malformed)?;
  if value["id"].as_str()!=Some(request.id.as_str())||value["fingerprint"].as_str()!=Some(request.fingerprint.as_str())||value["scope_binding"].as_str()!=Some(parity_binding(&expected,&request).as_str()){return Err(Error::Scope)}
  let state=match value["status"].as_str(){
   Some("completed")=>RemoteState::Completed,Some("failed")=>RemoteState::Failed,Some("accepted")=>RemoteState::Accepted,
   Some("approved")=>RemoteState::Approved,Some("queued")=>RemoteState::Queued,Some("running")=>RemoteState::Running,
   Some("busy")=>RemoteState::Busy,Some("hold")=>RemoteState::Hold,Some("unknown")=>RemoteState::Unknown,Some("review_required")=>RemoteState::ReviewRequired,_=>return Err(Error::Malformed)
  };
  if matches!(state,RemoteState::Completed|RemoteState::Failed){
   let digest=value["receipt_digest"].as_str().ok_or(Error::Malformed)?;decode::<32>(digest)?;
   let rec:crate::action_dispatch::DispatchReceipt=serde_json::from_value(value["receipt"].clone()).map_err(|_|Error::Malformed)?;
   let bytes=serde_json::to_vec(&rec).map_err(|_|Error::Malformed)?;
   if bytes.len()>MAX_PARITY_RECEIPT||sha(&bytes)!=digest||rec.request_id!=request.id||rec.fingerprint!=request.fingerprint||rec.action!=action||
     Some(rec.status.as_str())!=value["status"].as_str(){return Err(Error::Authentication)}
  }else if value.get("receipt").is_some()||value.get("receipt_digest").is_some(){return Err(Error::Malformed)}
  Ok(VerifiedStatus{state,request,value})
 }
 /// Offline signer uses only the existing public owner policy descriptor and
 /// matched local client key. A signed proposal is not an execution approval.
 pub fn sign_parity(setup:&serde_json::Value,key:&Ed25519KeyPair,provider:&str,root_alias:&str,profile:Option<&str>,registry_digest:Option<&str>,request:&serde_json::Value,op:Operation)->R<Envelope>{
  let owner:ParityPolicy=serde_json::from_value(setup["scope"].clone()).map_err(|_|Error::Malformed)?;
  let scope=setup["transport_scope_digest"].as_str().ok_or(Error::Malformed)?;
  decode::<32>(scope)?;
  if owner.schema_version!=2||sha(&serde_json::to_vec(&owner).map_err(|_|Error::Malformed)?)!=scope{return Err(Error::Scope)}
  let historic=op==Operation::Status&&owner.registered_only.as_ref().is_some_and(|scope|scope.historical_status_recipes.iter().any(|b|b.matches_request(provider,root_alias,profile,request)));
  let rule=owner.rules.iter().find(|r|r.provider==provider&&r.root_alias==root_alias&&(r.profile_digest.as_deref()==profile||(historic&&r.actions==["run_registered"]))).ok_or(Error::Scope)?;
  if hex(key.public_key().as_ref())!=rule.client_public_key{return Err(Error::Authentication)}
  let r=extended::parse_review_transport_request(protocol(provider)?,&request.to_string()).map_err(|_|Error::Malformed)?;
  let action=parity_action(&r)?;if !rule.actions.iter().any(|a|a==action){return Err(Error::Scope)}
  if let Some(restricted)=&owner.registered_only{
   if registry_digest!=Some(restricted.registry_digest.as_str()){return Err(Error::Scope)}
   if action=="run_capability"{if !(op==Operation::Status&&historical_capability_matches(restricted,provider,root_alias,profile,&r)){capability_request_matches(restricted,provider,root_alias,profile,&r)?;}}
   else if action!="run_registered"||!r.id.starts_with("auto-")||(!historic&&!restricted.recipes.iter().any(|b|b.matches_request(provider,root_alias,profile,request))){return Err(Error::Scope)}
  }else if action=="run_capability"{return Err(Error::Scope)}else if action=="run_registered"{decode::<32>(registry_digest.ok_or(Error::Scope)?)?;}else if registry_digest.is_some(){return Err(Error::Scope)}
  let n=now()?;let expiry=renewal::client_expiry(setup,&owner,scope,n)?;
  let p=serde_json::json!({"schema_version":2,"provider":provider,"route_digest":owner.route_digest,"root_policy_digest":owner.root_policy_digest,
   "transport_scope_digest":scope,"registry_digest":registry_digest,"profile_digest":profile,"root_alias":root_alias,"issued_at":n,"expires_at":expiry.min(n+55),"request":request});
  let raw=serde_json::to_string(&p).map_err(|_|Error::Malformed)?;canonical_parity(&raw)?;
  Ok(Envelope{signature:hex(key.sign(parity_signature_bytes(op,&raw).as_bytes()).as_ref()),payload_json:raw})
 }
/// Bind a public-only owner-signed renewal certificate to an existing exact
/// client setup. No signing key or secret is included, no network action.

 /// Verify a signed generation transition using the already pinned server
 /// key and independently supplied owner-reviewed manifest digest.
 pub fn verify_generation_rebind(prior:&serde_json::Value,next:&serde_json::Value,manifest_sha:&str)->R<()>{
  decode::<32>(manifest_sha)?;
  let old:ParityPolicy=serde_json::from_value(prior["scope"].clone()).map_err(|_|Error::Malformed)?;
  let new:ParityPolicy=serde_json::from_value(next["scope"].clone()).map_err(|_|Error::Malformed)?;
  let old_digest=sha(&serde_json::to_vec(&old).map_err(|_|Error::Malformed)?);
  let new_digest=sha(&serde_json::to_vec(&new).map_err(|_|Error::Malformed)?);
  let pin=prior["server_public_key"].as_str().ok_or(Error::Scope)?;
  if old.registered_only.is_none()||new.registered_only.is_none()||old_digest==new_digest||old.route_digest!=new.route_digest||
   prior["transport_scope_digest"].as_str()!=Some(old_digest.as_str())||next["transport_scope_digest"].as_str()!=Some(new_digest.as_str())||next["server_public_key"].as_str()!=Some(pin){return Err(Error::Scope)}
  let rotation=if let Some(a)=next.get("rotation_attestation"){
   use crate::owner_client_rotation as rotation;
   if a.as_object().is_none_or(|m|m.len()!=3){return Err(Error::Malformed)}
   let r:rotation::Review=serde_json::from_value(a["review"].clone()).map_err(|_|Error::Malformed)?;
   if r.issued_at>now()?{return Err(Error::Expired)}
   // Rebind is a durable historical certificate. Freshness is enforced on
   // preview/materialization; verify the archived signatures at their own
   // reviewed time, not by treating expired approval as new authority.
   let expected=rotation::verify_replacement(&prior["scope"],&old_digest,&r.prior_generation_digest,pin,&r,a["client_proof"].as_str().ok_or(Error::Malformed)?,a["owner_signature"].as_str().ok_or(Error::Malformed)?,r.issued_at).map_err(|_|Error::Authentication)?;
   if expected.successor_scope!=next["scope"]||r.successor_scope_digest!=new_digest{return Err(Error::Scope)}
   Some(sha(&serde_json::to_vec(a).map_err(|_|Error::Malformed)?))
  }else{None};
  if rotation.is_none(){
  let old_reg=old.registered_only.as_ref().ok_or(Error::Scope)?;let new_reg=new.registered_only.as_ref().ok_or(Error::Scope)?;
  let mut retired=old_reg.historical_status_recipes.clone();
  for b in &old_reg.recipes{
   if new_reg.recipes.contains(b){continue}
   let n=new_reg.recipes.iter().find(|v|v.provider==b.provider&&v.root_alias==b.root_alias&&v.selector()==b.selector()&&v.profile_digest!=b.profile_digest&&v.recipe_digest!=b.recipe_digest).ok_or(Error::Scope)?;
   if !old.rules.iter().any(|v|v.provider==b.provider&&v.root_alias==b.root_alias&&v.profile_digest.as_deref()==Some(b.profile_digest.as_str())&&new.rules.iter().any(|r|r.provider==v.provider&&r.root_alias==v.root_alias&&r.profile_digest.as_deref()==Some(n.profile_digest.as_str())&&r.actions==v.actions&&r.client_public_key==v.client_public_key)){return Err(Error::Scope)}
   retired.push(b.clone());
  }
  if retired!=new_reg.historical_status_recipes{return Err(Error::Scope)}
  if old.rules.iter().any(|r|!new.rules.contains(r)&&!old_reg.recipes.iter().any(|b|b.provider==r.provider&&b.root_alias==r.root_alias&&Some(b.profile_digest.as_str())==r.profile_digest.as_deref()&&retired.contains(b)))||new.rules.iter().any(|r|(r.actions!=["run_registered"]&&!new_reg.capability_scope.as_ref().is_some_and(|cap|r.actions==["run_capability"]&&r.profile_digest.is_none()&&cap.bindings.iter().any(|b|b.provider==r.provider&&b.root_alias==r.root_alias)))||!old.rules.iter().any(|o|o.provider==r.provider&&o.client_public_key==r.client_public_key)){return Err(Error::Scope)}
  if let Some(old_cap)=&old_reg.capability_scope{
   let new_cap=new_reg.capability_scope.as_ref().ok_or(Error::Scope)?;
   if old_cap!=new_cap{
    let mut historic=old_reg.historical_capability_scopes.clone();historic.push(old_cap.clone());
    let renewal=old_reg.registry_digest!=new_reg.registry_digest&&new_cap.bindings==old_cap.bindings&&new.expires_at>old.expires_at;
    let script_expansion=old_reg.registry_digest==new_reg.registry_digest&&new_cap.bindings.len()>old_cap.bindings.len()&&old_cap.bindings.iter().all(|b|new_cap.bindings.contains(b))&&new.expires_at<=old.expires_at;
    if new_cap.policy_digest==old_cap.policy_digest||(!renewal&&!script_expansion)||old.rules!=new.rules||old.root_policy_digest!=new.root_policy_digest||old_reg.recipes!=new_reg.recipes||old_reg.historical_status_recipes!=new_reg.historical_status_recipes||new.issued_at<old.issued_at||new_reg.historical_capability_scopes!=historic{return Err(Error::Scope)}
   }else if old_reg.historical_capability_scopes!=new_reg.historical_capability_scopes{return Err(Error::Scope)}
  }else if !new_reg.historical_capability_scopes.is_empty(){return Err(Error::Scope)}
  if old_reg.capability_scope.is_none()&&new_reg.capability_scope.is_some()&&old.root_policy_digest==new.root_policy_digest&&(old_reg.recipes!=new_reg.recipes||old_reg.registry_digest!=new_reg.registry_digest){return Err(Error::Scope)}
  }
  let mut expected=serde_json::json!({"schema_version":1,"prior_scope_digest":old_digest,"new_scope_digest":new_digest,"generation_manifest_sha":manifest_sha,"server_public_key":pin});
  if let Some(d)=rotation{expected["rotation_attestation_sha256"]=serde_json::json!(d);}
  let cert=&next["generation_rebind"];
  if cert["body"]!=expected{return Err(Error::Scope)}
  let raw=serde_json::to_string(&expected).map_err(|_|Error::Malformed)?;
  UnparsedPublicKey::new(&ED25519,decode::<32>(pin)?).verify(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes(),&decode::<64>(cert["signature"].as_str().ok_or(Error::Malformed)?)?).map_err(|_|Error::Authentication)?;
  if let Some(cert)=next.get("transport_renewal"){renewal::bind_client(next,cert,now()?)?;}
  Ok(())
 }

const GENERATION_REVIEW_DOMAIN:&str="ECLIPSE_GENERATION_OWNER_REVIEW_V1";
const GENERATION_COMMIT_DOMAIN:&str="ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1";
const REVIEW_FIELDS:&[&str]=&["schema_version","review_sha256","generation_manifest_sha256","prior_scope_digest","new_scope_digest","server_public_key","v3_plan_sha256","launcher_sha256","candidate_binary_sha256","candidate_source_sha","approved_at","expires_at"];
const COMMIT_FIELDS:&[&str]=&["approval_sha256","generation_setup_sha256","ingress_setup_sha256","v3_config_sha256","v3_marker_sha256","committed_at"];
fn generation_schema(body:&serde_json::Value,commit:bool)->R<(u64,u64)>{
 let map=body.as_object().ok_or(Error::Malformed)?;
 if map.len()!=REVIEW_FIELDS.len()+if commit{COMMIT_FIELDS.len()}else{0}||REVIEW_FIELDS.iter().any(|k|!map.contains_key(*k))||
  (commit&&COMMIT_FIELDS.iter().any(|k|!map.contains_key(*k)))||body["schema_version"].as_u64()!=Some(1){return Err(Error::Malformed)}
 for &k in REVIEW_FIELDS.iter().chain(if commit{COMMIT_FIELDS.iter()}else{COMMIT_FIELDS[..0].iter()}){
  match k{
   "schema_version"|"approved_at"|"expires_at"|"committed_at"=>{body[k].as_u64().ok_or(Error::Malformed)?;},
   "candidate_source_sha"=>{decode::<20>(body[k].as_str().ok_or(Error::Malformed)?)?;},
   _=>{decode::<32>(body[k].as_str().ok_or(Error::Malformed)?)?;}
  }
 }
 let approved=body["approved_at"].as_u64().ok_or(Error::Malformed)?;let expiry=body["expires_at"].as_u64().ok_or(Error::Malformed)?;
 if approved==0||expiry<=approved||expiry-approved>300||body["prior_scope_digest"]==body["new_scope_digest"]{return Err(Error::Scope)}
 if commit{let t=body["committed_at"].as_u64().ok_or(Error::Malformed)?;if t<approved||t>expiry{return Err(Error::Expired)}}
 Ok((approved,expiry))
}
fn generation_signature_message(domain:&str,body:&serde_json::Value)->R<String>{
 let raw=serde_json::to_string(body).map_err(|_|Error::Malformed)?;
 if raw.len()>8192{return Err(Error::Capacity)}
 Ok(format!("{domain}\n{raw}\n"))
}
fn verify_generation_signed(signed:&serde_json::Value,pin:&str,domain:&str,commit:bool)->R<(u64,u64)>{
 let map=signed.as_object().ok_or(Error::Malformed)?;
 if map.len()!=2||signed["body"]["server_public_key"].as_str()!=Some(pin){return Err(Error::Scope)}
 let times=generation_schema(&signed["body"],commit)?;
 UnparsedPublicKey::new(&ED25519,decode::<32>(pin)?).verify(generation_signature_message(domain,&signed["body"])?.as_bytes(),&decode::<64>(signed["signature"].as_str().ok_or(Error::Malformed)?)?).map_err(|_|Error::Authentication)?;
 Ok(times)
}
/// Verify a signed exact local review. Historic verification is only for a
/// later committed transaction; freshness is required before new writes.
pub fn verify_generation_owner_review(signed:&serde_json::Value,prior_pin:&str,n:u64,require_fresh:bool)->R<()>{
 let(approved,expiry)=verify_generation_signed(signed,prior_pin,GENERATION_REVIEW_DOMAIN,false)?;
 if approved>n||(require_fresh&&expiry<n){return Err(Error::Expired)}Ok(())
}
/// Verify that the final commit was signed during the *same* reviewed
/// transaction. Old approval TTL does not invalidate a durable commit.
pub fn verify_generation_activation_commit(signed:&serde_json::Value,approval:&serde_json::Value,prior_pin:&str)->R<()>{
 let n=now()?;verify_generation_owner_review(approval,prior_pin,n,false)?;
 verify_generation_signed(signed,prior_pin,GENERATION_COMMIT_DOMAIN,true)?;
 let body=&signed["body"];
 if REVIEW_FIELDS.iter().any(|k|body[*k]!=approval["body"][*k])||
    body["approval_sha256"].as_str()!=Some(sha(&serde_json::to_vec(approval).map_err(|_|Error::Malformed)?).as_str())||
    body["committed_at"].as_u64().ok_or(Error::Malformed)?>n{return Err(Error::Scope)}
 Ok(())
}
impl Ingress{
 /// Used only by the guarded owner-local release checker after explicit
 /// exact TTY consent. Not exposed by any transport endpoint or generic signer.
 pub fn sign_generation_owner_review(&self,body:&serde_json::Value)->R<serde_json::Value>{
  let key=self.server_key()?;let pin=public_key(&key);let (_,scope)=self.parity_owner()?;
  if body["prior_scope_digest"].as_str()!=Some(scope.as_str())||body["server_public_key"].as_str()!=Some(pin.as_str()){return Err(Error::Scope)}
  generation_schema(body,false)?;
  let signed=serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(GENERATION_REVIEW_DOMAIN,body)?.as_bytes()).as_ref())});
  verify_generation_owner_review(&signed,&pin,now()?,true)?;Ok(signed)
 }
 /// Final owner-reviewed transaction commit only; exact approval and its
 /// short deadline must still be valid. No command authority is implied.
 pub fn sign_generation_activation_commit(&self,body:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  let key=self.server_key()?;let pin=public_key(&key);let (_,scope)=self.parity_anchor()?;
  if body["prior_scope_digest"].as_str()!=Some(scope.as_str())||body["server_public_key"].as_str()!=Some(pin.as_str()){return Err(Error::Scope)}
  verify_generation_owner_review(approval,&pin,now()?,true)?;generation_schema(body,true)?;
  let signed=serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(GENERATION_COMMIT_DOMAIN,body)?.as_bytes()).as_ref())});
  verify_generation_activation_commit(&signed,approval,&pin)?;Ok(signed)
 }
}
/// One exact post-commit executable correction; never new action authority.
/// The original owner approval, commit, review and transport scope remain
/// immutable. Only the launcher B path and executable/source digest change.
const ARTIFACT_REPAIR_DOMAIN:&str="ECLIPSE_GENERATION_ARTIFACT_REPAIR_V1";
fn artifact_repair_body(body:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value,pin:&str)->R<(u64,u64)>{
 const KEYS:&[&str]=&["schema_version","reason","original_commit_sha256","original_approval_sha256","original_review_sha256","generation_manifest_sha256","ingress_setup_sha256","prior_scope_digest","new_scope_digest","server_public_key","original_launcher_sha256","original_binary_sha256","original_source_sha","new_launcher_sha256","new_binary_sha256","new_source_sha","review_bytes","approved_at","expires_at","owner_review_sha256","committed_at"];
 let mut plan=body.as_object().ok_or(Error::Malformed)?.clone();
 if plan.len()!=KEYS.len()||KEYS.iter().any(|k|!plan.contains_key(*k))||body["schema_version"]!=1||body["reason"]!="activation_review_size_bound"{return Err(Error::Scope)}
 verify_generation_activation_commit(commit,approval,pin)?;
 let original=&commit["body"];
 if body["original_commit_sha256"]!=sha(&serde_json::to_vec(commit).map_err(|_|Error::Malformed)?)||body["original_approval_sha256"]!=sha(&serde_json::to_vec(approval).map_err(|_|Error::Malformed)?)||body["server_public_key"]!=pin{return Err(Error::Scope)}
 for(k,v)in [("original_review_sha256","review_sha256"),("generation_manifest_sha256","generation_manifest_sha256"),("ingress_setup_sha256","ingress_setup_sha256"),("prior_scope_digest","prior_scope_digest"),("new_scope_digest","new_scope_digest"),("original_launcher_sha256","launcher_sha256"),("original_binary_sha256","candidate_binary_sha256"),("original_source_sha","candidate_source_sha")]{if body[k]!=original[v]{return Err(Error::Scope)}}
 for key in ["original_commit_sha256","original_approval_sha256","original_review_sha256","generation_manifest_sha256","ingress_setup_sha256","prior_scope_digest","new_scope_digest","server_public_key","original_launcher_sha256","original_binary_sha256","new_launcher_sha256","new_binary_sha256","owner_review_sha256"]{decode::<32>(body[key].as_str().ok_or(Error::Malformed)?)?;}
 for key in ["original_source_sha","new_source_sha"]{decode::<20>(body[key].as_str().ok_or(Error::Malformed)?)?;}
 if body["new_launcher_sha256"]==body["original_launcher_sha256"]||body["new_binary_sha256"]==body["original_binary_sha256"]||body["new_source_sha"]==body["original_source_sha"]||!body["review_bytes"].as_u64().is_some_and(|v|(24001..=64*1024).contains(&v)){return Err(Error::Scope)}
 let approved=body["approved_at"].as_u64().ok_or(Error::Malformed)?;let expires=body["expires_at"].as_u64().ok_or(Error::Malformed)?;let repaired=body["committed_at"].as_u64().ok_or(Error::Malformed)?;
 if approved<original["committed_at"].as_u64().ok_or(Error::Malformed)?||expires<=approved||expires-approved>300||repaired<approved||repaired>expires||repaired>now()?{return Err(Error::Expired)}
 plan.remove("owner_review_sha256");plan.remove("committed_at");
 if body["owner_review_sha256"]!=sha(&serde_json::to_vec(&serde_json::Value::Object(plan)).map_err(|_|Error::Malformed)?){return Err(Error::Conflict)}
 Ok((repaired,expires))
}
pub fn verify_generation_artifact_repair(signed:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value,prior_pin:&str)->R<()>{
 if signed.as_object().is_none_or(|m|m.len()!=2){return Err(Error::Malformed)}
 artifact_repair_body(&signed["body"],commit,approval,prior_pin)?;
 UnparsedPublicKey::new(&ED25519,decode::<32>(prior_pin)?).verify(generation_signature_message(ARTIFACT_REPAIR_DOMAIN,&signed["body"])?.as_bytes(),&decode::<64>(signed["signature"].as_str().ok_or(Error::Malformed)?)?).map_err(|_|Error::Authentication)
}
impl Ingress{
 /// Owner-local guarded repair caller only. No transport command exposes
 /// this signer. Fresh explicit repair consent, same old authority.
 pub fn sign_generation_artifact_repair(&self,body:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  let key=self.server_key()?;let pin=public_key(&key);let(_,scope)=self.parity_anchor()?;
  if body["prior_scope_digest"]!=scope||body["server_public_key"]!=pin{return Err(Error::Scope)}
  let(t,expires)=artifact_repair_body(body,commit,approval,&pin)?;let n=now()?;if n>expires||n.saturating_sub(t)>5{return Err(Error::Expired)}
  let signed=serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(ARTIFACT_REPAIR_DOMAIN,body)?.as_bytes()).as_ref())});
  verify_generation_artifact_repair(&signed,commit,approval,&pin)?;Ok(signed)
 }
}
/// A second independently owner-reviewed artifact correction extends
/// exactly one prior durable repair. Neither signed receipt is rewritten.
const ARTIFACT_REPAIR_V2_DOMAIN:&str="ECLIPSE_GENERATION_ARTIFACT_REPAIR_V2";
fn artifact_repair_v2_body(body:&serde_json::Value,first:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value,pin:&str)->R<(u64,u64)>{
 const KEYS:&[&str]=&["schema_version","reason","original_commit_sha256","original_approval_sha256","original_review_sha256","generation_manifest_sha256","ingress_setup_sha256","prior_scope_digest","new_scope_digest","server_public_key","previous_repair_sha256","previous_launcher_sha256","previous_binary_sha256","previous_source_sha","new_launcher_sha256","new_binary_sha256","new_source_sha","review_bytes","approved_at","expires_at","owner_review_sha256","committed_at"];
 let mut plan=body.as_object().ok_or(Error::Malformed)?.clone();
 if plan.len()!=KEYS.len()||KEYS.iter().any(|k|!plan.contains_key(*k))||body["schema_version"]!=2||body["reason"]!="native_ipc_regular_publication_and_hold_continuity"{return Err(Error::Scope)}
 verify_generation_artifact_repair(first,commit,approval,pin)?;
 let old=&first["body"];
 for key in ["original_commit_sha256","original_approval_sha256","original_review_sha256","generation_manifest_sha256","ingress_setup_sha256","prior_scope_digest","new_scope_digest","server_public_key","review_bytes"]{if body[key]!=old[key]{return Err(Error::Scope)}}
 if body["previous_repair_sha256"]!=sha(&serde_json::to_vec(first).map_err(|_|Error::Malformed)?)||body["previous_launcher_sha256"]!=old["new_launcher_sha256"]||body["previous_binary_sha256"]!=old["new_binary_sha256"]||body["previous_source_sha"]!=old["new_source_sha"]||body["server_public_key"]!=pin{return Err(Error::Scope)}
 for key in ["previous_repair_sha256","previous_launcher_sha256","previous_binary_sha256","new_launcher_sha256","new_binary_sha256","owner_review_sha256"]{decode::<32>(body[key].as_str().ok_or(Error::Malformed)?)?;}
 for key in ["previous_source_sha","new_source_sha"]{decode::<20>(body[key].as_str().ok_or(Error::Malformed)?)?;}
 if body["new_launcher_sha256"]==old["original_launcher_sha256"]||body["new_launcher_sha256"]==body["previous_launcher_sha256"]||body["new_binary_sha256"]==old["original_binary_sha256"]||body["new_binary_sha256"]==body["previous_binary_sha256"]||body["new_source_sha"]==old["original_source_sha"]||body["new_source_sha"]==body["previous_source_sha"]{return Err(Error::Scope)}
 let approved=body["approved_at"].as_u64().ok_or(Error::Malformed)?;let expires=body["expires_at"].as_u64().ok_or(Error::Malformed)?;let repaired=body["committed_at"].as_u64().ok_or(Error::Malformed)?;
 if approved<old["committed_at"].as_u64().ok_or(Error::Malformed)?||expires<=approved||expires-approved>300||repaired<approved||repaired>expires||repaired>now()?{return Err(Error::Expired)}
 plan.remove("owner_review_sha256");plan.remove("committed_at");
 if body["owner_review_sha256"]!=sha(&serde_json::to_vec(&serde_json::Value::Object(plan)).map_err(|_|Error::Malformed)?){return Err(Error::Conflict)}
 Ok((repaired,expires))
}
pub fn verify_generation_artifact_repair_v2(signed:&serde_json::Value,first:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value,prior_pin:&str)->R<()>{
 if signed.as_object().is_none_or(|m|m.len()!=2){return Err(Error::Malformed)}
 artifact_repair_v2_body(&signed["body"],first,commit,approval,prior_pin)?;
 UnparsedPublicKey::new(&ED25519,decode::<32>(prior_pin)?).verify(generation_signature_message(ARTIFACT_REPAIR_V2_DOMAIN,&signed["body"])?.as_bytes(),&decode::<64>(signed["signature"].as_str().ok_or(Error::Malformed)?)?).map_err(|_|Error::Authentication)
}
impl Ingress{
 /// Existing prior owner key only, with fresh local owner artifact consent.
 pub fn sign_generation_artifact_repair_v2(&self,body:&serde_json::Value,first:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value)->R<serde_json::Value>{
  let key=self.server_key()?;let pin=public_key(&key);let(_,scope)=self.parity_anchor()?;
  if body["prior_scope_digest"]!=scope||body["server_public_key"]!=pin{return Err(Error::Scope)}
  let(t,expires)=artifact_repair_v2_body(body,first,commit,approval,&pin)?;let n=now()?;if n>expires||n.saturating_sub(t)>5{return Err(Error::Expired)}
  let signed=serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(ARTIFACT_REPAIR_V2_DOMAIN,body)?.as_bytes()).as_ref())});
  verify_generation_artifact_repair_v2(&signed,first,commit,approval,&pin)?;Ok(signed)
 }
}
pub fn bind_transport_renewal(setup:&serde_json::Value,certificate:&serde_json::Value)->R<serde_json::Value>{renewal::bind_client(setup,certificate,now()?)}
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
#[cfg(test)]
mod registered_selector_tests{
 use super::*;
 #[test] fn signed_generation_rebind_rejects_wrong_manifest_or_pin(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
  let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();
  let public=public_key(&key);let n=now().unwrap();let manifest="e".repeat(64);
  let old=ParityPolicy{schema_version:2,route_digest:"a".repeat(64),root_policy_digest:"b".repeat(64),issued_at:n,expires_at:n+600,
   rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:public.clone(),root_alias:"fixture-root".into(),profile_digest:Some("c".repeat(64)),actions:vec!["run_registered".into()]}],
   registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],historical_status_recipes:vec![],registry_digest:"d".repeat(64),capability_scope:None,recipes:vec![RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:"c".repeat(64),recipe_digest:"f".repeat(64),recipe_id:None}]})};
  let old_digest=sha(&serde_json::to_vec(&old).unwrap());
  let mut new=old.clone();new.root_policy_digest="1".repeat(64);new.registered_only.as_mut().unwrap().registry_digest="2".repeat(64);
  let new_digest=sha(&serde_json::to_vec(&new).unwrap());
  let before=serde_json::json!({"scope":old,"transport_scope_digest":old_digest,"server_public_key":public});
  let body=serde_json::json!({"schema_version":1,"prior_scope_digest":old_digest,"new_scope_digest":new_digest,"generation_manifest_sha":manifest,"server_public_key":public});
  let text=serde_json::to_string(&body).unwrap();
  let signature=hex(key.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{text}\n").as_bytes()).as_ref());
  let next=serde_json::json!({"scope":new,"transport_scope_digest":new_digest,"server_public_key":public,"generation_rebind":{"body":body,"signature":signature}});
  assert!(verify_generation_rebind(&before,&next,&manifest).is_ok());
  assert!(verify_generation_rebind(&before,&next,&"0".repeat(64)).is_err());
  let mut tampered=next.clone();tampered["generation_rebind"]["signature"]="0".repeat(128).into();
  assert!(verify_generation_rebind(&before,&tampered,&manifest).is_err());
  tampered=next.clone();tampered["server_public_key"]="0".repeat(64).into();
  assert!(verify_generation_rebind(&before,&tampered,&manifest).is_err());
 }

 #[test]fn client_pin_replacement_rebind_requires_both_signatures_and_exact_scope(){
  use crate::owner_client_rotation as rotation;
  let server=Ed25519KeyPair::from_seed_unchecked(&[1;32]).unwrap();let old_key=Ed25519KeyPair::from_seed_unchecked(&[2;32]).unwrap();let replacement=Ed25519KeyPair::from_seed_unchecked(&[3;32]).unwrap();
  let pin=public_key(&server);let n=now().unwrap();let manifest="e".repeat(64);let commit="f".repeat(64);
  let binding=RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:"c".repeat(64),recipe_digest:"d".repeat(64),recipe_id:None};
  let old=ParityPolicy{schema_version:2,route_digest:"a".repeat(64),root_policy_digest:"b".repeat(64),issued_at:n,expires_at:n+600,rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:public_key(&old_key),root_alias:binding.root_alias.clone(),profile_digest:Some(binding.profile_digest.clone()),actions:vec!["run_registered".into()]}],registered_only:Some(RegisteredOnly{registry_digest:"c".repeat(64),recipes:vec![binding],historical_status_recipes:vec![],historical_capability_scopes:vec![],capability_scope:None})};
  let old_digest=sha(&serde_json::to_vec(&old).unwrap());let prior=serde_json::json!({"scope":old,"transport_scope_digest":old_digest,"server_public_key":pin});
  let r=rotation::prepare(&prior["scope"],&old_digest,&commit,&pin,"chatgpt",&public_key(&replacement),&"a".repeat(64),n).unwrap();
  let proof=rotation::sign_client_proof(&replacement,&r.review).unwrap();let owner_sig=hex(server.sign(&rotation::owner_review_message(&r.review,&proof).unwrap()).as_ref());
  let attestation=serde_json::json!({"review":r.review,"client_proof":proof,"owner_signature":owner_sig});
  let sign=|scope:serde_json::Value,att:Option<serde_json::Value>|{let typed:ParityPolicy=serde_json::from_value(scope.clone()).unwrap();let digest=sha(&serde_json::to_vec(&typed).unwrap());let mut body=serde_json::json!({"schema_version":1,"prior_scope_digest":old_digest,"new_scope_digest":digest,"generation_manifest_sha":manifest,"server_public_key":pin});if let Some(a)=&att{body["rotation_attestation_sha256"]=sha(&serde_json::to_vec(a).unwrap()).into();}let raw=serde_json::to_string(&body).unwrap();let mut s=serde_json::json!({"scope":scope,"transport_scope_digest":digest,"server_public_key":pin,"generation_rebind":{"body":body,"signature":hex(server.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref())}});if let Some(a)=att{s["rotation_attestation"]=a;}s};
  let valid=sign(r.successor_scope.clone(),Some(attestation.clone()));assert!(verify_generation_rebind(&prior,&valid,&manifest).is_ok());
  assert!(verify_generation_rebind(&prior,&sign(r.successor_scope.clone(),None),&manifest).is_err());
  let mut wrong=attestation.clone();wrong["client_proof"]="0".repeat(128).into();assert!(verify_generation_rebind(&prior,&sign(r.successor_scope.clone(),Some(wrong)),&manifest).is_err());
  let mut expanded=r.successor_scope.clone();expanded["expires_at"]=(n+601).into();assert!(verify_generation_rebind(&prior,&sign(expanded,Some(attestation.clone())),&manifest).is_err());
  let mut changed=valid;changed["rotation_attestation"]["owner_signature"]="0".repeat(128).into();assert!(verify_generation_rebind(&prior,&changed,&manifest).is_err());
 }
 #[test]fn same_rights_renewal_old_capability_is_status_only(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();let pin=public_key(&key);let n=now().unwrap();
  let old_cap=CapabilityTransportScope{policy_digest:"1".repeat(64),bindings:vec![CapabilityTransportBinding{provider:"chatgpt".into(),root_alias:"fixture-root".into(),capability_id:"fixture-read".into()}]};
  let old=ParityPolicy{schema_version:2,route_digest:"a".repeat(64),root_policy_digest:"b".repeat(64),issued_at:n,expires_at:n+120,rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:pin.clone(),root_alias:"fixture-root".into(),profile_digest:None,actions:vec!["run_capability".into()]}],registered_only:Some(RegisteredOnly{registry_digest:"c".repeat(64),recipes:vec![],historical_status_recipes:vec![],historical_capability_scopes:vec![],capability_scope:Some(old_cap.clone())})};
  let old_sha=sha(&serde_json::to_vec(&old).unwrap());let prior=serde_json::json!({"scope":old,"transport_scope_digest":old_sha,"server_public_key":pin});
  let mut new=old.clone();new.expires_at=n+3600;let reg=new.registered_only.as_mut().unwrap();reg.registry_digest="d".repeat(64);reg.historical_capability_scopes=vec![old_cap];reg.capability_scope.as_mut().unwrap().policy_digest="2".repeat(64);
  let manifest="e".repeat(64);
  let setup=|owner:&ParityPolicy|{let digest=sha(&serde_json::to_vec(owner).unwrap());let body=serde_json::json!({"schema_version":1,"prior_scope_digest":old_sha,"new_scope_digest":digest,"generation_manifest_sha":manifest,"server_public_key":pin});let raw=serde_json::to_string(&body).unwrap();let signature=hex(key.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref());serde_json::json!({"scope":owner,"transport_scope_digest":digest,"server_public_key":pin,"generation_rebind":{"body":body,"signature":signature}})};
  let signed=setup(&new);assert!(verify_generation_rebind(&prior,&signed,&manifest).is_ok());
  let request=crate::owner_capabilities::CapabilityRequest{schema_version:1,id:"auto-renewal-old-capability".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:"1".repeat(64),capability_id:"fixture-read".into(),issued_at:n,expires_at:n+60,action:crate::owner_capabilities::CapabilityAction::NativeRead{relative:"approved/file.txt".into(),start_line:1,line_count:1}};
  let wire=serde_json::json!({"id":request.id,"action":"run_capability","capability_json":serde_json::to_string(&request).unwrap(),"device_requirement":"background"});
  assert!(sign_parity(&signed,&key,"chatgpt","fixture-root",None,Some(&"d".repeat(64)),&wire,Operation::Status).is_ok());assert!(sign_parity(&signed,&key,"chatgpt","fixture-root",None,Some(&"d".repeat(64)),&wire,Operation::Submit).is_err());
  let mut bad=new.clone();bad.registered_only.as_mut().unwrap().capability_scope.as_mut().unwrap().bindings[0].capability_id="extra-right".into();assert!(verify_generation_rebind(&prior,&setup(&bad),&manifest).is_err());
  let mut bad=new.clone();bad.registered_only.as_mut().unwrap().historical_capability_scopes.clear();assert!(verify_generation_rebind(&prior,&setup(&bad),&manifest).is_err());
  // An explicit additive-script transition preserves original expiry and registry,
  // all old bindings, and old scope as status-only. No old rights removed.
  let mut expanded=new.clone();expanded.expires_at=old.expires_at;let scope=expanded.registered_only.as_mut().unwrap();scope.registry_digest=old.registered_only.as_ref().unwrap().registry_digest.clone();scope.capability_scope.as_mut().unwrap().bindings.push(CapabilityTransportBinding{provider:"chatgpt".into(),root_alias:"fixture-root".into(),capability_id:"trusted-script".into()});
  assert!(verify_generation_rebind(&prior,&setup(&expanded),&manifest).is_ok());
  let mut bad=expanded;bad.registered_only.as_mut().unwrap().capability_scope.as_mut().unwrap().bindings.remove(0);assert!(verify_generation_rebind(&prior,&setup(&bad),&manifest).is_err());
 }
 #[test]fn profile_refresh_historical_signing_is_status_only(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();let pin=public_key(&key);let n=now().unwrap();let manifest="e".repeat(64);
  let binding=RegisteredBinding{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:"c".repeat(64),recipe_digest:"d".repeat(64),recipe_id:None};
  let old=ParityPolicy{schema_version:2,route_digest:"a".repeat(64),root_policy_digest:"b".repeat(64),issued_at:n,expires_at:n+600,
   rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:pin.clone(),root_alias:binding.root_alias.clone(),profile_digest:Some(binding.profile_digest.clone()),actions:vec!["run_registered".into()]}],
   registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],registry_digest:"f".repeat(64),recipes:vec![binding.clone()],historical_status_recipes:vec![],capability_scope:None})};
  let old_sha=sha(&serde_json::to_vec(&old).unwrap());let before=serde_json::json!({"scope":old,"transport_scope_digest":old_sha,"server_public_key":pin});
  let mut after=old.clone();after.root_policy_digest="1".repeat(64);after.rules[0].profile_digest=Some("2".repeat(64));let scope=after.registered_only.as_mut().unwrap();scope.registry_digest="3".repeat(64);scope.recipes[0].profile_digest="2".repeat(64);scope.recipes[0].recipe_digest="4".repeat(64);scope.historical_status_recipes.push(binding);
  let next_setup=|p:&ParityPolicy|{let digest=sha(&serde_json::to_vec(p).unwrap());let body=serde_json::json!({"schema_version":1,"prior_scope_digest":old_sha,"new_scope_digest":digest,"generation_manifest_sha":manifest,"server_public_key":pin});let raw=serde_json::to_string(&body).unwrap();let signature=hex(key.sign(format!("ECLIPSE_HTTPS_GENERATION_REBIND_V1\n{raw}\n").as_bytes()).as_ref());serde_json::json!({"scope":p,"transport_scope_digest":digest,"server_public_key":pin,"generation_rebind":{"body":body,"signature":signature}})};
  let setup=next_setup(&after);assert!(verify_generation_rebind(&before,&setup,&manifest).is_ok());
  let request=serde_json::json!({"id":"auto-refresh-historical-fixture","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"d".repeat(64),"device_requirement":"background"});
  assert!(sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&"c".repeat(64)),Some(&"3".repeat(64)),&request,Operation::Status).is_ok());
  assert!(sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&"c".repeat(64)),Some(&"3".repeat(64)),&request,Operation::Submit).is_err());
  let mut bad=after.clone();bad.registered_only.as_mut().unwrap().historical_status_recipes.clear();assert!(verify_generation_rebind(&before,&next_setup(&bad),&manifest).is_err());
  let mut bad=after.clone();bad.registered_only.as_mut().unwrap().historical_status_recipes[0].provider="gemini".into();assert!(verify_generation_rebind(&before,&next_setup(&bad),&manifest).is_err());
 }
 #[test] fn legacy_binding_keeps_exact_serialization_and_git_only(){
  let legacy=r#"{"provider":"chatgpt","root_alias":"fixture-root","profile_digest":"p","recipe_digest":"d"}"#;
  let binding:RegisteredBinding=serde_json::from_str(legacy).unwrap();
  assert_eq!(serde_json::to_string(&binding).unwrap(),legacy);
  let mut r=serde_json::json!({"recipe_id":"registered-git-version","recipe_digest":"d"});
  assert!(binding.matches_request("chatgpt","fixture-root",Some("p"),&r));
  r["recipe_id"]="coldwatch-status".into();
  assert!(!binding.matches_request("chatgpt","fixture-root",Some("p"),&r));
 }
 #[test] fn exact_new_selector_signer_rejects_other_actions_and_scope(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
  let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();
  let n=now().unwrap();
  let prof="a".repeat(64);let registry="b".repeat(64);
  let digest="c".repeat(64);let other="d".repeat(64);
  let owner=ParityPolicy{schema_version:2,route_digest:"e".repeat(64),root_policy_digest:"f".repeat(64),issued_at:n,expires_at:n+120,
   rules:vec![ParityRule{provider:"chatgpt".into(),client_public_key:public_key(&key),root_alias:"coldwatch-root".into(),profile_digest:Some(prof.clone()),actions:vec!["run_registered".into()]}],
   registered_only:Some(RegisteredOnly{historical_capability_scopes:vec![],historical_status_recipes:vec![],registry_digest:registry.clone(),capability_scope:None,recipes:vec![
    RegisteredBinding{provider:"chatgpt".into(),root_alias:"coldwatch-root".into(),profile_digest:prof.clone(),recipe_digest:digest.clone(),recipe_id:Some("coldwatch-status".into())},
    RegisteredBinding{provider:"chatgpt".into(),root_alias:"coldwatch-root".into(),profile_digest:prof.clone(),recipe_digest:other.clone(),recipe_id:Some("coldwatch-version".into())}
   ]})};
  let setup=serde_json::json!({"scope":owner,"transport_scope_digest":sha(&serde_json::to_vec(&owner).unwrap()),"server_public_key":public_key(&key)});
  let r=serde_json::json!({"id":"auto-coldwatch-check","action":"run_registered","recipe_id":"coldwatch-status","recipe_digest":digest,"device_requirement":"background"});
  let sign=|r:&serde_json::Value|sign_parity(&setup,&key,"chatgpt","coldwatch-root",Some(&prof),Some(&registry),r,Operation::Submit);
  assert!(sign(&r).is_ok());let mut wrong=r.clone();wrong["recipe_id"]="coldwatch-version".into();assert!(sign(&wrong).is_err());
  wrong["recipe_digest"]=other.into();assert!(sign(&wrong).is_ok());
  wrong["recipe_id"]="unknown".into();assert!(sign(&wrong).is_err());
  wrong=r.clone();wrong["id"]="manual-check".into();assert!(sign(&wrong).is_err());
  let run=serde_json::json!({"id":"auto-coldwatch-check","action":"run","cwd":".","script":"git status","timeout_seconds":5,"device_requirement":"background"});
  assert!(sign(&run).is_err());
  assert!(sign_parity(&setup,&key,"gemini","coldwatch-root",Some(&prof),Some(&registry),&r,Operation::Submit).is_err());
  assert!(sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&prof),Some(&registry),&r,Operation::Submit).is_err());
  assert!(sign_parity(&setup,&key,"chatgpt","coldwatch-root",Some(&prof),Some(&"0".repeat(64)),&r,Operation::Submit).is_err());
 }
}

#[cfg(test)]
mod generation_activation_certificate_tests{
 use super::*;
 #[test]fn exact_generation_artifact_repair_preserves_original_scope(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();let pin=public_key(&key);let n=now().unwrap();
  let old=serde_json::json!({"schema_version":1,"review_sha256":"a".repeat(64),"generation_manifest_sha256":"b".repeat(64),"prior_scope_digest":"c".repeat(64),"new_scope_digest":"d".repeat(64),"server_public_key":pin,"v3_plan_sha256":"e".repeat(64),"launcher_sha256":"f".repeat(64),"candidate_binary_sha256":"1".repeat(64),"candidate_source_sha":"2".repeat(40),"approved_at":n-20,"expires_at":n+100});
  let sign=|domain:&str,body:&serde_json::Value|serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(domain,body).unwrap().as_bytes()).as_ref())});
  let approval=sign(GENERATION_REVIEW_DOMAIN,&old);let mut original=old.clone();for k in ["generation_setup_sha256","ingress_setup_sha256","v3_config_sha256","v3_marker_sha256"]{original[k]="3".repeat(64).into();}
  original["approval_sha256"]=sha(&serde_json::to_vec(&approval).unwrap()).into();original["committed_at"]=(n-1).into();let commit=sign(GENERATION_COMMIT_DOMAIN,&original);
  let plan=serde_json::json!({"schema_version":1,"reason":"activation_review_size_bound","original_commit_sha256":sha(&serde_json::to_vec(&commit).unwrap()),"original_approval_sha256":sha(&serde_json::to_vec(&approval).unwrap()),"original_review_sha256":old["review_sha256"],"generation_manifest_sha256":old["generation_manifest_sha256"],"ingress_setup_sha256":original["ingress_setup_sha256"],"prior_scope_digest":old["prior_scope_digest"],"new_scope_digest":old["new_scope_digest"],"server_public_key":pin,"original_launcher_sha256":old["launcher_sha256"],"original_binary_sha256":old["candidate_binary_sha256"],"original_source_sha":old["candidate_source_sha"],"new_launcher_sha256":"4".repeat(64),"new_binary_sha256":"5".repeat(64),"new_source_sha":"6".repeat(40),"review_bytes":45348,"approved_at":n,"expires_at":n+120});
  let finish=|v:serde_json::Value|{let mut body=v;body["owner_review_sha256"]=sha(&serde_json::to_vec(&body).unwrap()).into();body["committed_at"]=n.into();sign(ARTIFACT_REPAIR_DOMAIN,&body)};
  let signed=finish(plan.clone());assert!(verify_generation_artifact_repair(&signed,&commit,&approval,&pin).is_ok());
  for(k,v)in [("new_scope_digest",serde_json::json!("0".repeat(64))),("original_commit_sha256",serde_json::json!("0".repeat(64))),("review_bytes",serde_json::json!(65537)),("review_bytes",serde_json::json!(24000)),("new_binary_sha256",old["candidate_binary_sha256"].clone())]{let mut bad=plan.clone();bad[k]=v;assert!(verify_generation_artifact_repair(&finish(bad),&commit,&approval,&pin).is_err());}
  let second_plan=serde_json::json!({"schema_version":2,"reason":"native_ipc_regular_publication_and_hold_continuity","original_commit_sha256":plan["original_commit_sha256"],"original_approval_sha256":plan["original_approval_sha256"],"original_review_sha256":plan["original_review_sha256"],"generation_manifest_sha256":plan["generation_manifest_sha256"],"ingress_setup_sha256":plan["ingress_setup_sha256"],"prior_scope_digest":plan["prior_scope_digest"],"new_scope_digest":plan["new_scope_digest"],"server_public_key":pin,"previous_repair_sha256":sha(&serde_json::to_vec(&signed).unwrap()),"previous_launcher_sha256":plan["new_launcher_sha256"],"previous_binary_sha256":plan["new_binary_sha256"],"previous_source_sha":plan["new_source_sha"],"new_launcher_sha256":"7".repeat(64),"new_binary_sha256":"8".repeat(64),"new_source_sha":"9".repeat(40),"review_bytes":45348,"approved_at":n,"expires_at":n+120});
  let sign_second=|mut v:serde_json::Value|{v["owner_review_sha256"]=sha(&serde_json::to_vec(&v).unwrap()).into();v["committed_at"]=n.into();sign(ARTIFACT_REPAIR_V2_DOMAIN,&v)};
  let second=sign_second(second_plan.clone());assert!(verify_generation_artifact_repair_v2(&second,&signed,&commit,&approval,&pin).is_ok());
  for(k,v)in [("previous_repair_sha256",serde_json::json!("0".repeat(64))),("new_scope_digest",serde_json::json!("0".repeat(64))),("new_binary_sha256",old["candidate_binary_sha256"].clone()),("new_source_sha",plan["new_source_sha"].clone())]{let mut bad=second_plan.clone();bad[k]=v;assert!(verify_generation_artifact_repair_v2(&sign_second(bad),&signed,&commit,&approval,&pin).is_err());}
  let mut wrong=second.clone();wrong["body"]["new_binary_sha256"]="0".repeat(64).into();assert!(verify_generation_artifact_repair_v2(&wrong,&signed,&commit,&approval,&pin).is_err());
  let mut tampered=signed;tampered["body"]["new_binary_sha256"]="9".repeat(64).into();assert!(verify_generation_artifact_repair(&tampered,&commit,&approval,&pin).is_err());
 }
 #[test] fn exact_owner_review_and_commit_bind_all_fields_and_time(){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
  let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();let pin=public_key(&key);let n=now().unwrap();
  let body=serde_json::json!({"schema_version":1,"review_sha256":"a".repeat(64),"generation_manifest_sha256":"b".repeat(64),"prior_scope_digest":"c".repeat(64),"new_scope_digest":"d".repeat(64),"server_public_key":pin,"v3_plan_sha256":"e".repeat(64),"launcher_sha256":"f".repeat(64),"candidate_binary_sha256":"1".repeat(64),"candidate_source_sha":"2".repeat(40),"approved_at":n-20,"expires_at":n+100});
  let sign=|domain:&str,body:&serde_json::Value|serde_json::json!({"body":body,"signature":hex(key.sign(generation_signature_message(domain,body).unwrap().as_bytes()).as_ref())});
  let approval=sign(GENERATION_REVIEW_DOMAIN,&body);
  assert!(verify_generation_owner_review(&approval,&pin,n,true).is_ok());
  assert!(verify_generation_owner_review(&approval,&pin,n+101,true).is_err());
  assert!(verify_generation_owner_review(&approval,&pin,n+101,false).is_ok());
  let mut commit=body.clone();for k in ["generation_setup_sha256","ingress_setup_sha256","v3_config_sha256","v3_marker_sha256"]{commit[k]="3".repeat(64).into();}
  commit["approval_sha256"]=sha(&serde_json::to_vec(&approval).unwrap()).into();commit["committed_at"]=n.into();
  let signed=sign(GENERATION_COMMIT_DOMAIN,&commit);assert!(verify_generation_activation_commit(&signed,&approval,&pin).is_ok());
  let mut wrong=commit.clone();wrong["candidate_binary_sha256"]="4".repeat(64).into();assert!(verify_generation_activation_commit(&sign(GENERATION_COMMIT_DOMAIN,&wrong),&approval,&pin).is_err());
  wrong=commit.clone();wrong["committed_at"]=(n+101).into();assert!(verify_generation_activation_commit(&sign(GENERATION_COMMIT_DOMAIN,&wrong),&approval,&pin).is_err());
  wrong=commit.clone();wrong["approval_sha256"]="0".repeat(64).into();assert!(verify_generation_activation_commit(&sign(GENERATION_COMMIT_DOMAIN,&wrong),&approval,&pin).is_err());
  wrong=commit.clone();wrong["extra"]="unreviewed".into();assert!(verify_generation_activation_commit(&sign(GENERATION_COMMIT_DOMAIN,&wrong),&approval,&pin).is_err());
  assert!(verify_generation_activation_commit(&signed,&approval,&"0".repeat(64)).is_err());
  assert!(verify_generation_activation_commit(&sign(GENERATION_REVIEW_DOMAIN,&commit),&approval,&pin).is_err());
 }
}

#[cfg(test)]mod reusable_admission_race_tests{
 use super::*;use crate::production_review::Error as Q;
 #[test]fn reusable_grant_races_remain_inert_and_identity_errors_fatal(){
  assert_eq!(reusable_grant_result(Err(Q::Expired)),Ok(false));
  assert_eq!(reusable_grant_result(Err(Q::Busy)),Err(Error::Busy));
  assert_eq!(reusable_grant_result(Err(Q::Conflict)),Err(Error::Conflict));
  assert_eq!(reusable_grant_result(Err(Q::ClockRollback)),Err(Error::Conflict));
  assert_eq!(reusable_grant_result(Err(Q::Confirmation)),Err(Error::Scope));
  assert_eq!(reusable_grant_result(Err(Q::Storage)),Err(Error::Storage));
  assert_eq!(reusable_grant_result(Ok(false)),Ok(false));
 }
 #[test]fn missing_snapshot_is_inert_only_after_exact_expiry(){
  assert_eq!(snapshot_disappeared(101,100),Err(Error::Conflict));
  assert_eq!(snapshot_disappeared(101,101),Ok(()));
  assert_eq!(snapshot_disappeared(101,102),Ok(()));
 }
}
