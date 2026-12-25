//! Independent owner-local background approval queue foundation. No live Docs,
//! device access, command execution, or production dispatcher. An exact local
//! request-file review must precede a durable one-use grant. The queue is not
//! an execution sandbox or a replacement for the independent production gate.
#![cfg(target_os="linux")]
pub mod diagnostics;
use crate::{approved_runner::unix_now,protocol::{self,Action,Protocol,extended::{self,ExtendedRequest,ExtendedAction,DeviceRequirement}}};
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,TransactionBehavior};use serde::{Deserialize,Serialize};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,BufRead},os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf,Component},time::Duration};
const PREFIX:&str="rust-prod-review-";const DB:&str="background-review.sqlite";const MAX_FILE:usize=65536;const MAX_ROOTS:usize=32;const MAX_GRANTS:i64=512;const MAX_TTL:u64=300;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Error{LocalFile,Root,Route,Unsupported,InvalidRequest,Expired,ClockRollback,Confirmation,Conflict,Busy,Storage,Missing,Consumed,Capacity}
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(e:rusqlite::Error)->Self{status_db(e)}}
fn uid()->u32{unsafe{libc::geteuid()}}
fn now()->Result<u64>{unix_now().map_err(|_|Error::ClockRollback)}
fn sha(s:&[u8])->String{format!("{:x}",Sha256::digest(s))}
fn digest_ok(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn provider(s:&str)->Result<Protocol>{match s{"chatgpt"=>Ok(Protocol::Chatgpt),"gemini"=>Ok(Protocol::Gemini),_=>Err(Error::Route)}}
fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn private_dir(path:&Path)->Result<()> {let m=fs::symlink_metadata(path).map_err(|_|Error::LocalFile)?;if !path.is_absolute()||!m.is_dir()||m.uid()!=uid()||m.mode()&0o777!=0o700||path.canonicalize().map_err(|_|Error::LocalFile)?!=path{return Err(Error::LocalFile)}Ok(())}
fn private_file(path:&Path)->Result<fs::Metadata>{let m=fs::symlink_metadata(path).map_err(|_|Error::LocalFile)?;if !m.is_file()||m.nlink()!=1||m.uid()!=uid()||m.mode()&0o777!=0o600{return Err(Error::LocalFile)}Ok(m)}
fn stamp(m:&fs::Metadata)->(u64,u64,u64,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn read_local(path:&Path)->Result<Vec<u8>>{private_dir(path.parent().ok_or(Error::LocalFile)?)?;let before=private_file(path)?;if before.len()>MAX_FILE as u64||path.canonicalize().map_err(|_|Error::LocalFile)?!=path{return Err(Error::LocalFile)}let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|Error::LocalFile)?;let m=file.metadata().map_err(|_|Error::LocalFile)?;if stamp(&m)!=stamp(&before)||m.nlink()!=1||m.uid()!=uid()||m.mode()&0o777!=0o600||!m.is_file(){return Err(Error::LocalFile)}let mut raw=Vec::new();(&file).take((MAX_FILE+1) as u64).read_to_end(&mut raw).map_err(|_|Error::LocalFile)?;if raw.len()>MAX_FILE||stamp(&file.metadata().map_err(|_|Error::LocalFile)?)!=stamp(&m)||stamp(&private_file(path)?)!=stamp(&m){return Err(Error::LocalFile)}Ok(raw)}
fn new_file(path:&Path)->Result<File>{OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)}
/// Deliberately separate local-only mode: there is NO approval Doc or ACL
/// proof in this configuration. ProductionRoutes remains unchanged.
#[derive(Clone)]pub struct LocalReviewRoutes{chat:String,gemini:String,digest:String}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct LocalRoutesFile{schema_version:u32,mode:String,chat_doc:String,gemini_doc:String}
impl LocalReviewRoutes{
 pub fn new(chat:&str,gemini:&str)->Result<Self>{let valid=|s:&str|(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_');if !valid(chat)||!valid(gemini)||chat==gemini{return Err(Error::Route)}let digest=sha(format!("production-local-owner-routes-v1\nchatgpt\n{chat}\ngemini\n{gemini}\n").as_bytes());Ok(Self{chat:chat.into(),gemini:gemini.into(),digest})}
 pub fn load_private(path:&Path)->Result<Self>{let raw=read_local(path)?;let f:LocalRoutesFile=serde_json::from_slice(&raw).map_err(|_|Error::Route)?;if f.schema_version!=1||f.mode!="owner_local_only"{return Err(Error::Route)}Self::new(&f.chat_doc,&f.gemini_doc)}
 pub fn doc_for(&self,p:Protocol)->&str{match p{Protocol::Chatgpt=>&self.chat,Protocol::Gemini=>&self.gemini}}
 pub fn route_digest(&self)->&str{&self.digest}
}
fn sensitive_part(s:&str)->bool{let s=s.to_ascii_lowercase();s.starts_with('.')||["secret","credential","token","password","cookie","keyring","oauth","gcloud","ssh"].iter().any(|e|s.contains(e))||[".pem",".key",".db",".sqlite",".pfx",".p12"].iter().any(|e|s.ends_with(e))}
fn deceptive_text(s:&str)->bool{s.chars().any(|c|matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))}
fn sensitive_text(s:&str)->bool{let s=s.to_ascii_lowercase();["access_token","refresh_token","client_secret","api_key","password","credential","private key","ghp_","github_pat","ya29.","bearer "].iter().any(|e|s.contains(e))}
fn safe_relative(path:&Path)->bool{path.components().all(|c|matches!(c,Component::Normal(n) if n.to_str().is_some_and(|s| !sensitive_part(s)&&!deceptive_text(s)&&!s.chars().any(char::is_control))))}
#[derive(Clone,Deserialize)]#[serde(deny_unknown_fields)]struct RootInput{alias:String,path:PathBuf,virtual_root:String,profile_digests:Vec<String>}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct PolicyFile{schema_version:u32,roots:Vec<RootInput>}
#[derive(Clone,Serialize,PartialEq,Eq)]struct RootIdentity{alias:String,path:PathBuf,virtual_root:String,profile_digests:Vec<String>,device:u64,inode:u64}
impl RootIdentity{
 fn from_input(mut r:RootInput)->Result<Self>{if !protocol::valid_id(&r.alias)||!r.path.is_absolute()||r.path.components().count()<3||!r.virtual_root.starts_with("/root/projects/")||!safe_relative(Path::new(&r.virtual_root).strip_prefix("/root/projects").map_err(|_|Error::Root)?)||r.virtual_root.ends_with('/')||r.virtual_root.contains("//")||r.virtual_root.split('/').any(|v|v=="."||v=="..")||r.virtual_root.contains('\\')||r.profile_digests.len()>32||r.profile_digests.iter().any(|d|!digest_ok(d)){return Err(Error::Root)}r.profile_digests.sort();if r.profile_digests.windows(2).any(|v|v[0]==v[1]){return Err(Error::Root)}let m=fs::symlink_metadata(&r.path).map_err(|_|Error::Root)?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0||r.path.canonicalize().map_err(|_|Error::Root)?!=r.path||!safe_relative(r.path.strip_prefix("/").map_err(|_|Error::Root)?){return Err(Error::Root)}Ok(Self{alias:r.alias,path:r.path,virtual_root:r.virtual_root,profile_digests:r.profile_digests,device:m.dev(),inode:m.ino()})}
 fn verify(&self)->Result<()> {let m=fs::symlink_metadata(&self.path).map_err(|_|Error::Root)?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0||m.dev()!=self.device||m.ino()!=self.inode||self.path.canonicalize().map_err(|_|Error::Root)?!=self.path{return Err(Error::Root)}Ok(())}
 fn digest(&self)->Result<String>{Ok(sha(&serde_json::to_vec(self).map_err(|_|Error::Root)?))}
 /// Lexical confinement for proposal validation: no target stat or open.
 fn relative_target<'a>(&self,path:&'a str)->Result<&'a Path>{
  let p=Path::new(path);let rel=if p.is_absolute(){p.strip_prefix(&self.virtual_root).map_err(|_|Error::Root)?}else{p};
  if !safe_relative(rel)||path.contains("//")||path.ends_with('/')||path.split('/').any(|x|x=="."||x==".."){return Err(Error::Root)}
  Ok(rel)
 }
 fn target(&self,path:&str,dir:bool)->Result<String>{self.verify()?;let rel=self.relative_target(path)?;let joined=self.path.join(rel);let m=fs::symlink_metadata(&joined).map_err(|_|Error::Root)?;if joined.canonicalize().map_err(|_|Error::Root)?!=joined||m.uid()!=uid()||m.mode()&0o022!=0||(dir&&!m.is_dir())||(!dir&&(!m.is_file()||m.nlink()!=1)){return Err(Error::Root)}Ok(rel.to_str().ok_or(Error::Root)?.into())}
}
#[derive(Clone)]pub struct RootPolicy{roots:Vec<RootIdentity>,digest:String}
impl RootPolicy{
 pub fn load_private(path:&Path)->Result<Self>{let bytes=read_local(path)?;let file:PolicyFile=serde_json::from_slice(&bytes).map_err(|_|Error::Root)?;if file.schema_version!=1||file.roots.is_empty()||file.roots.len()>MAX_ROOTS{return Err(Error::Root)}let mut roots=file.roots.into_iter().map(RootIdentity::from_input).collect::<Result<Vec<_>>>()?;roots.sort_by(|a,b|a.alias.cmp(&b.alias));for(i,a)in roots.iter().enumerate(){for b in &roots[i+1..]{if a.alias==b.alias||a.path.starts_with(&b.path)||b.path.starts_with(&a.path)||Path::new(&a.virtual_root).starts_with(&b.virtual_root)||Path::new(&b.virtual_root).starts_with(&a.virtual_root){return Err(Error::Root)}}}let digest=sha(&serde_json::to_vec(&roots).map_err(|_|Error::Root)?);Ok(Self{roots,digest})}
 pub fn digest(&self)->&str{&self.digest}
 /// Validate an additive candidate without authorizing it. Existing root
 /// identities, aliases, virtual paths and profiles must remain exact.
 /// RootPolicy::load_private already rejects overlapping roots.
 pub(crate) fn verify_single_additive_root(&self,candidate:&Self,alias:&str,physical:&Path,virtual_root:&str,profile:&str)->Result<String>{
  if self.roots.len().checked_add(1)!=Some(candidate.roots.len())||self.roots.iter().any(|r|r.alias==alias)||self.digest==candidate.digest{return Err(Error::Root)}
  for previous in &self.roots{
   previous.verify()?;
   let next=candidate.root(&previous.alias)?;
   if previous!=next{return Err(Error::Root)}
  }
  let added=candidate.root(alias)?;
  if added.path!=physical||added.virtual_root!=virtual_root||added.profile_digests.len()!=1||added.profile_digests[0]!=profile{return Err(Error::Root)}
  added.verify()?;added.digest()
 }
 /// Verify exactly two independently approved Coldwatch roots, retaining every
 /// earlier physical root identity and profile. Never infer either root from remote input.
 pub(crate) fn verify_coldwatch_successor_roots(&self,candidate:&Self,profile:&str)->Result<String>{
  let pairs=[("coldwatch-capture","/root/projects/cw-vendor-action-diagnostics-20261223"),("coldwatch-spatial","/root/projects/cw-stocked-spatial-source-20261224")];
  if self.roots.len().checked_add(pairs.len())!=Some(candidate.roots.len())||self.digest==candidate.digest{return Err(Error::Root)}
  for previous in &self.roots{previous.verify()?;if previous!=candidate.root(&previous.alias)?{return Err(Error::Root)}}
  let mut hashes=Vec::new();
  for (alias,path) in pairs{if self.roots.iter().any(|r|r.alias==alias){return Err(Error::Root)}
   let added=candidate.root(alias)?;
   if added.path!=Path::new(path)||added.virtual_root!=path||added.profile_digests!=[profile.to_owned()]{return Err(Error::Root)}
   added.verify()?;hashes.push(added.digest()?);
  }
  Ok(sha(format!("coldwatch-successor-root-pair-v1\n{}\n{}",hashes[0],hashes[1]).as_bytes()))
 }
 /// Structural profile rotation only: same pre-existing physical roots,
 /// same provider-derived mapping, and exact two already reviewed additions.
 /// Caller separately verifies executable identities and signed owner review.
 pub(crate) fn verify_coldwatch_profile_refresh_roots(&self,candidate:&Self,mapping:&std::collections::BTreeMap<String,String>,chat:&str)->Result<String>{
  let pairs=[("coldwatch-capture","/root/projects/cw-vendor-action-diagnostics-20261223"),("coldwatch-spatial","/root/projects/cw-stocked-spatial-source-20261224")];
  if mapping.is_empty()||mapping.iter().any(|(a,b)|!digest_ok(a)||!digest_ok(b))||mapping.values().collect::<std::collections::BTreeSet<_>>().len()!=mapping.len()||self.roots.len().checked_add(2)!=Some(candidate.roots.len())||self.digest==candidate.digest{return Err(Error::Root)}
  for previous in &self.roots{
   previous.verify()?;let mut expected=previous.clone();
   expected.profile_digests=previous.profile_digests.iter().map(|d|mapping.get(d).cloned().unwrap_or_else(||d.clone())).collect::<Vec<_>>();expected.profile_digests.sort();if expected.profile_digests.windows(2).any(|w|w[0]==w[1]){return Err(Error::Root)}
   let next=candidate.root(&previous.alias)?;next.verify()?;if &expected!=next{return Err(Error::Root)}
  }
  let mut hashes=Vec::new();
  for(alias,path)in pairs{if self.roots.iter().any(|r|r.alias==alias){return Err(Error::Root)}let added=candidate.root(alias)?;
   if added.path!=Path::new(path)||added.virtual_root!=path||added.profile_digests!=[chat.to_owned()]{return Err(Error::Root)}added.verify()?;hashes.push(added.digest()?);}
  Ok(sha(serde_json::to_vec(&("coldwatch-profile-refresh-v1",mapping,hashes)).map_err(|_|Error::Root)?.as_slice()))
 }
 /// Enumerate the existing owner-approved root aliases and profile digests
 /// for a local proposal-transport enrollment. No physical filesystem path
 /// or additional authorization is returned.
 pub fn direct_transport_roots(&self)->Result<Vec<(String,Vec<String>)>>{
  self.roots.iter().map(|r|{r.verify()?;Ok((r.alias.clone(),r.profile_digests.clone()))}).collect()
 }
 /// Check exact action and owner root/profile with lexical confinement, NOT
 /// authorization. A target may not exist; no target metadata is inspected.
 /// Full target verification belongs to independent local review/dispatch.
 pub(crate) fn validate_direct_status_scope(&self,r:&ExtendedRequest,alias:&str,profile:Option<&str>)->Result<()>{
  if r.device_requirement!=DeviceRequirement::Background||
     extended::parse_review_transport_request(r.protocol,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?!=*r{return Err(Error::InvalidRequest)}
  let root=self.root(alias)?;
  match &r.action{
   ExtendedAction::Existing(Action::ReadFile{..}|Action::ListFiles{..})|ExtendedAction::RunCapability{..} if profile.is_none()=>{},
   ExtendedAction::Run{timeout_seconds:1..=60,..}|ExtendedAction::RunRust{timeout_seconds:1..=60,..}|ExtendedAction::RunRegistered{..}
    if profile.is_some_and(|d|digest_ok(d)&&root.profile_digests.iter().any(|x|x==d))=>{},
   _=>return Err(Error::Unsupported)
  }
  inspect_request_mode(r,root,profile,false).map(|_|())
 }
 pub(crate) fn validate_direct_request(&self,r:&ExtendedRequest,alias:&str,profile:Option<&str>)->Result<()>{
  self.validate_direct_status_scope(r,alias,profile)?;
  inspect_request(r,self.root(alias)?,profile).map(|_|())
 }
 /// Binds an installed recipe's private runner workspace to an explicitly
 /// enrolled physical root and exact profile. No remote path input.
 pub(crate) fn recipe_workspace_binding(&self,alias:&str,workspace:&Path,profile:&str)->Result<String>{
  let root=self.root(alias)?;
  if root.path!=workspace||!root.profile_digests.iter().any(|d|d==profile){return Err(Error::Root)}
  let pinned=crate::read_actions::production_pin_root(&root.path,root.device,root.inode).map_err(|_|Error::Root)?;
  let meta=pinned.metadata().map_err(|_|Error::Root)?;
  if meta.dev()!=root.device||meta.ino()!=root.inode{return Err(Error::Root)}
  Ok(sha(format!("registered-recipe-workspace-v1\n{}\n{}\n{}",self.digest(),root.digest()?,profile).as_bytes()))
 }
 /// Pin an already owner-enrolled root for installed-tool production
 /// recipes. A distinct digest domain prevents use of a fixture scope.
 pub(crate) fn recipe_production_root(&self,alias:&str,profile:&str)->Result<(String,File)>{
  let root=self.root(alias)?;
  if !root.profile_digests.iter().any(|d|d==profile){return Err(Error::Root)}
  let pinned=crate::read_actions::production_pin_root(&root.path,root.device,root.inode).map_err(|_|Error::Root)?;
  Ok((sha(format!("registered-production-root-v1\n{}\n{}\n{}",self.digest(),root.digest()?,profile).as_bytes()),pinned))
 }
 /// Independently compare the exact canonical path and descriptor identity
 /// before and after pinning. Do not rely on PRoot's openat2 flags alone.
 pub(crate) fn recipe_production_cwd(&self,alias:&str,profile:&str,relative:&str)->Result<(String,File)>{
  let root=self.root(alias)?;
  let (bound,pinned)=self.recipe_production_root(alias,profile)?;
  let resolve=||->Result<fs::Metadata>{
   let joined=if relative.is_empty(){root.path.clone()}else{root.path.join(root.target(relative,true)?)};
   if joined.canonicalize().map_err(|_|Error::Root)?!=joined{return Err(Error::Root)}
   let m=fs::symlink_metadata(&joined).map_err(|_|Error::Root)?;
   if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0{return Err(Error::Root)}
   Ok(m)
  };
  let before=resolve()?;
  let cwd=crate::read_actions::production_pin_dir(&pinned,relative).map_err(|_|Error::Root)?;
  let f=cwd.metadata().map_err(|_|Error::Root)?;
  let after=resolve()?;
  if !f.is_dir()||f.uid()!=uid()||f.mode()&0o022!=0||(before.dev(),before.ino())!=(f.dev(),f.ino())||(after.dev(),after.ino())!=(f.dev(),f.ino()){return Err(Error::Root)}
  Ok((bound,cwd))
 }
 /// Owner-local enrollment helper: inventory only, no private root paths.
 pub fn recipe_profile_roots(&self,profile:&str)->Vec<String>{
  self.roots.iter().filter(|r|r.profile_digests.iter().any(|d|d==profile)&&r.verify().is_ok()).map(|r|r.alias.clone()).collect()
 }
 fn root(&self,alias:&str)->Result<&RootIdentity>{let r=self.roots.iter().find(|r|r.alias==alias).ok_or(Error::Root)?;r.verify()?;Ok(r)}
 /// Local owner plan input only; no authorization or remote exposure.
 pub fn owner_scope_root_metadata(&self,alias:&str)->Result<(PathBuf,u64,u64,Vec<String>)>{let root=self.root(alias)?;Ok((root.path.clone(),root.device,root.inode,root.profile_digests.clone()))}
 pub(crate) fn capability_native_root_identity(&self,alias:&str)->Result<(u64,u64)>{let root=self.root(alias)?;Ok((root.device,root.inode))}
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct RequestFile{schema_version:u32,provider:String,doc_id:String,grant_id:String,root_alias:String,profile_digest:Option<String>,issued_at:u64,expires_at:u64,request_json:String,#[serde(default)]registered_registry_digest:Option<String>}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]struct Binding{schema_version:u32,route_digest:String,root_policy_digest:String,root_alias:String,root_digest:String,target_relative:Option<String>,provider:String,doc_id:String,request_id:String,fingerprint:String,grant_id:String,profile_digest:Option<String>,issued_at:u64,expires_at:u64,request_json:String,file_digest:String,#[serde(default,skip_serializing_if="Option::is_none")]registered_registry_digest:Option<String>}
impl Binding{fn digest(&self)->Result<String>{Ok(sha(&serde_json::to_vec(self).map_err(|_|Error::InvalidRequest)?))}}
fn inspect_request(r:&ExtendedRequest,root:&RootIdentity,profile:Option<&str>)->Result<Option<String>>{inspect_request_mode(r,root,profile,true)}
fn inspect_request_mode(r:&ExtendedRequest,root:&RootIdentity,profile:Option<&str>,live_target:bool)->Result<Option<String>>{
 let target=|path:&str,dir:bool|->Result<String>{if live_target{root.target(path,dir)}else{Ok(root.relative_target(path)?.to_str().ok_or(Error::Root)?.into())}};
 if r.device_requirement!=DeviceRequirement::Background||deceptive_text(&r.payload.to_string()){return Err(Error::Unsupported)}
 if let Some(p)=profile{if !digest_ok(p)||!root.profile_digests.iter().any(|d|d==p)||!matches!(r.action,ExtendedAction::Run{..}|ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}){return Err(Error::Unsupported)}}
 let target=match &r.action{
  ExtendedAction::RunCapability{capability_json}=>{
   let c=crate::owner_capabilities::CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::InvalidRequest)?;
   if c.root_alias!=root.alias||profile.is_some()||c.id!=r.id||c.fingerprint().map_err(|_|Error::InvalidRequest)?!=r.fingerprint{return Err(Error::Unsupported)}
   use crate::owner_capabilities::CapabilityAction;
   let relative=match &c.action{CapabilityAction::NativeRead{relative,..}|CapabilityAction::NativeList{relative}|CapabilityAction::NativeCreateNew{relative,..}=>relative,CapabilityAction::ReviewedTool{..}|CapabilityAction::TrustedRustArtifact{..}|CapabilityAction::ReviewedCheckpointBuild{..}|CapabilityAction::TrustedWorkspaceScript{..}|CapabilityAction::TrustedInlineWorkspaceScript{..}=>return Ok(Some(String::new())),_=>return Err(Error::Unsupported)};
   if relative.is_empty(){if !matches!(c.action,CapabilityAction::NativeList{..}){return Err(Error::Root)}Some(String::new())}
   else if relative.starts_with('/'){return Err(Error::Root)}else{Some(root.relative_target(relative)?.to_str().ok_or(Error::Root)?.into())}
  },
  ExtendedAction::Existing(Action::ReadFile{path,..})=>Some(target(path,false)?),
  ExtendedAction::Existing(Action::ListFiles{path})=>Some(target(path,true)?),
  ExtendedAction::Existing(Action::ReadResult{..})=>None,
  ExtendedAction::Existing(Action::FindResult{query,..})=>{if sensitive_text(query){return Err(Error::Unsupported)}None},
  ExtendedAction::ContextSnapshot{project,goal}=>{if project!=&root.alias&&Path::new(&root.virtual_root).file_name().and_then(|s|s.to_str())!=Some(project){return Err(Error::Root)}if sensitive_text(goal){return Err(Error::Unsupported)}Some(String::new())},
  ExtendedAction::ContextOverview{root:path,query,..}|ExtendedAction::ContextSearch{root:path,query,..}=>{if query.as_ref().is_some_and(|q|sensitive_text(q)){return Err(Error::Unsupported)}Some(target(path,true)?)},
  ExtendedAction::Run{script,cwd,timeout_seconds}=>{if *timeout_seconds>60||sensitive_text(script){return Err(Error::Unsupported)}Some(target(cwd,true)?)},
  ExtendedAction::RunRegistered{..}=>{if profile.is_none(){return Err(Error::Unsupported)}Some(String::new())},
  // Native requests bind the locally reviewed profile and artifact digest to
  // the exact canonical request. Only the production dispatcher may verify
  // or execute the sealed artifact; this review only grants one invocation.
  ExtendedAction::RunRust{artifact,artifact_sha256,argv_json,cwd,timeout_seconds}=>{
   if profile.is_none()||!digest_ok(artifact_sha256)||sensitive_text(artifact)||!Path::new(cwd).is_absolute()||!(1..=60).contains(timeout_seconds){return Err(Error::Unsupported)}
   let argv:Vec<String>=serde_json::from_str(argv_json).map_err(|_|Error::InvalidRequest)?;
   if serde_json::to_string(&argv).map_err(|_|Error::InvalidRequest)?!=*argv_json||argv.iter().any(|arg|sensitive_text(arg)||deceptive_text(arg)||arg.chars().any(char::is_control)){return Err(Error::Unsupported)}
   Some(target(cwd,true)?)
  },
 };Ok(target)
}

/// Owner-enrolled standing authorization for exact request templates.
/// Shell recipes require an exact owner-reviewed script and existing runtime profile; no generic script permission and no remote enrollment.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingRule { provider:String, root_alias:String, #[serde(default,skip_serializing_if="Option::is_none")] profile_digest:Option<String>, request:serde_json::Value }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingInput { schema_version:u32, duration_hours:u64, rules:Vec<StandingRule> }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingFile { schema_version:u32, route_digest:String, root_digest:String, issued_at:u64, expires_at:u64, rules:Vec<StandingRule> }
pub struct StandingAuthorization { path:PathBuf, digest:String, file:StandingFile }
impl StandingAuthorization {
 fn rule_request(rule:&StandingRule, policy:&RootPolicy)->Result<ExtendedRequest>{
  let p=provider(&rule.provider)?;
  let mut value=rule.request.clone();
  let obj=value.as_object_mut().ok_or(Error::InvalidRequest)?;
  if obj.contains_key("id"){return Err(Error::InvalidRequest)}
  obj.insert("id".into(),serde_json::Value::String("auto-policy-template".into()));
  let r=extended::parse_extended_request(p,&value.to_string()).map_err(|_|Error::InvalidRequest)?;
  if r.device_requirement!=DeviceRequirement::Background{return Err(Error::Unsupported)}
  match &r.action{
   ExtendedAction::Existing(Action::ReadFile{..}|Action::ListFiles{..}) if rule.profile_digest.is_none()=>{},
   ExtendedAction::Run{timeout_seconds:1..=60,..} if rule.profile_digest.as_deref().is_some_and(digest_ok)=>{},
   _=>return Err(Error::Unsupported)
  }
  inspect_request(&r,policy.root(&rule.root_alias)?,rule.profile_digest.as_deref())?;
  Ok(r)
 }
 fn validate(file:&StandingFile,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<()> {
  let t=now()?;
  if file.schema_version!=1||file.route_digest!=routes.route_digest()||file.root_digest!=policy.digest()||file.issued_at>t||file.expires_at<=t||file.expires_at.checked_sub(file.issued_at).is_none_or(|n|n>7*86400)||file.rules.is_empty()||file.rules.len()>32{return Err(Error::Confirmation)}
  let mut seen=std::collections::BTreeSet::new();
  for rule in &file.rules { Self::rule_request(rule,policy)?; if !seen.insert((rule.provider.clone(),rule.request.to_string())){return Err(Error::Conflict)} }
  Ok(())
 }
 pub fn enroll(input:&Path,destination:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<()> {
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Confirmation)}
  let input:StandingInput=serde_json::from_slice(&read_local(input)?).map_err(|_|Error::InvalidRequest)?;
  if input.schema_version!=1||!(1..=168).contains(&input.duration_hours){return Err(Error::InvalidRequest)}
  private_dir(destination.parent().ok_or(Error::LocalFile)?)?;
  let t=now()?; let file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:t,expires_at:t+input.duration_hours*3600,rules:input.rules};
  Self::validate(&file,routes,policy)?;
  let raw=serde_json::to_vec(&file).map_err(|_|Error::InvalidRequest)?;let digest=sha(&raw);
  println!("Enable automatic authorization for these exact work templates until Unix {}.\n{}\nOnly the exact listed commands and file operations are authorized; no wildcard or arbitrary script permission. Remove the policy file or stop the policy worker to revoke future grants. An already issued grant expires within 60 seconds.\nType ENABLE {digest} to authorize this scope once.",file.expires_at,serde_json::to_string_pretty(&file).map_err(|_|Error::InvalidRequest)?);
  io::stdout().flush().map_err(|_|Error::Confirmation)?;
  let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|Error::Confirmation)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENABLE {digest}"){return Err(Error::Confirmation)}
  Self::validate(&file,routes,policy)?;
  let mut out=new_file(destination)?;out.write_all(&raw).and_then(|_|out.sync_all()).map_err(|_|Error::Storage)?;
  File::open(destination.parent().ok_or(Error::LocalFile)?).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  Ok(())
 }
 pub fn load(path:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{
  let raw=read_local(path)?;let file=serde_json::from_slice(&raw).map_err(|_|Error::InvalidRequest)?;
  Self::validate(&file,routes,policy)?;
  Ok(Self{path:path.into(),digest:sha(&raw),file})
 }
 pub fn matching_rule(&self,r:&ExtendedRequest,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Option<(String,Option<String>)>>{
  let live=Self::load(&self.path,routes,policy)?;
  if live.digest!=self.digest{return Err(Error::Confirmation)}
  if !r.id.starts_with("auto-")||r.device_requirement!=DeviceRequirement::Background||!matches!(&r.action,ExtendedAction::Existing(Action::ReadFile{..}|Action::ListFiles{..})|ExtendedAction::Run{timeout_seconds:1..=60,..}){return Ok(None)}
  let mut value=r.payload.clone();value.as_object_mut().ok_or(Error::InvalidRequest)?.remove("id");
  for rule in &self.file.rules{if rule.provider==code(r.protocol)&&rule.request==value{Self::rule_request(rule,policy)?;return Ok(Some((rule.root_alias.clone(),rule.profile_digest.clone())))}}
  Ok(None)
 }
}

#[derive(Clone)]pub struct ReviewCandidate{binding:Binding,request:ExtendedRequest,request_file:PathBuf,physical_root:PathBuf}
impl ReviewCandidate{
 pub fn digest(&self)->Result<String>{self.binding.digest()}
 pub fn review_text(&self)->Result<String>{Ok(format!("OWNER LOCAL REVIEW - BACKGROUND ONLY (NO EXECUTION)\nProvider: {}\nDocument: {}\nRequest ID: {}\nGrant ID: {}\nApproved root: {}\nRelative target: {}\nProfile: {}\nExpires (Unix): {}\nExact request JSON:\n{}\nFingerprint: {}\nConfirm digest: {}\n",self.binding.provider,self.binding.doc_id,self.binding.request_id,self.binding.grant_id,self.physical_root.display(),self.binding.target_relative.as_deref().unwrap_or("result receipt; future gate must verify source"),self.binding.profile_digest.as_deref().unwrap_or("strict default"),self.binding.expires_at,self.binding.request_json,self.binding.fingerprint,self.digest()?))}
}
/// Opaque confirmation token; only the local interactive TTY path can mint
/// one outside unit tests. Not a cryptographic proof of human identity; owner
/// control of the terminal and files is a mandatory deployment assumption.
pub struct OperatorConfirmation{digest:String,confirmed_at:u64}
pub fn confirm_local_tty(candidate:&ReviewCandidate)->Result<OperatorConfirmation>{if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Confirmation)}let digest=candidate.digest()?;let mut out=io::stdout().lock();write!(out,"{}Type exactly APPROVE {digest} to approve this one job, or press Enter to cancel.\n> ",candidate.review_text()?).and_then(|_|out.flush()).map_err(|_|Error::Confirmation)?;let mut line=String::new();io::stdin().lock().take(140).read_line(&mut line).map_err(|_|Error::Confirmation)?;if line.trim_end_matches(['\r','\n'])!=format!("APPROVE {digest}"){return Err(Error::Confirmation)}let t=now()?;if t>=candidate.binding.expires_at{return Err(Error::Expired)}Ok(OperatorConfirmation{digest,confirmed_at:t})}
/// Confirm a bounded exact batch once, using the real local terminal. Each
/// independent approved request is still re-read and registered individually.
pub fn confirm_local_tty_batch(candidates:&[ReviewCandidate])->Result<Vec<OperatorConfirmation>>{
    if candidates.is_empty()||candidates.len()>8||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Confirmation)}
    let mut digests=Vec::new();
    let mut seen=std::collections::HashSet::new();
    let mut out=io::stdout().lock();
    for c in candidates{let d=c.digest()?;if !seen.insert(c.binding.request_id.clone()){return Err(Error::Conflict)}
      write!(out,"{}\n",c.review_text()?).map_err(|_|Error::Confirmation)?;digests.push(d);}
    let aggregate=sha(format!("production-owner-review-batch-v1\n{}",digests.join("\n")).as_bytes());
    write!(out,"Type exactly APPROVE BATCH {aggregate} to approve these {} jobs, or press Enter to cancel.\n> ",candidates.len()).and_then(|_|out.flush()).map_err(|_|Error::Confirmation)?;
    let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|Error::Confirmation)?;
    if line.trim_end_matches(['\r','\n'])!=format!("APPROVE BATCH {aggregate}"){return Err(Error::Confirmation)}
    let t=now()?;if candidates.iter().any(|c|t>=c.binding.expires_at){return Err(Error::Expired)}
    Ok(digests.into_iter().map(|digest|OperatorConfirmation{digest,confirmed_at:t}).collect())
}
/// Owner-local temporary review manifests. Drop removes only files created by
/// this command; a crash can leave owner-private expired drafts, never grants.
pub struct ReviewBatch{dir:PathBuf,files:Vec<PathBuf>,candidates:Vec<ReviewCandidate>}
impl ReviewBatch{pub fn candidates(&self)->&[ReviewCandidate]{&self.candidates}}
impl Drop for ReviewBatch{fn drop(&mut self){for p in &self.files{let _=fs::remove_file(p);}let _=fs::remove_dir(&self.dir);}}
#[derive(Clone)]pub struct BackgroundProof{binding:Binding,request:ExtendedRequest,proof_digest:String,queue_root_digest:String,nonce:String}
impl BackgroundProof{pub fn request(&self)->&ExtendedRequest{&self.request}pub fn doc_id(&self)->&str{&self.binding.doc_id}pub fn issued_at(&self)->u64{self.binding.issued_at}pub fn route_digest(&self)->&str{&self.binding.route_digest}pub fn global_binding(&self,scope:&crate::global_admission::Scope)->Result<crate::global_admission::ApprovalBinding>{crate::global_admission::ApprovalBinding::reviewed(scope,&self.binding.doc_id,&self.request,&self.binding.grant_id,self.binding.profile_digest.as_deref(),self.binding.issued_at,self.binding.expires_at).map_err(|_|Error::InvalidRequest)}pub fn grant_id(&self)->&str{&self.binding.grant_id}pub fn expires_at(&self)->u64{self.binding.expires_at}pub fn profile_digest(&self)->Option<&str>{self.binding.profile_digest.as_deref()}pub fn root_digest(&self)->&str{&self.binding.root_digest}pub(crate) fn root_policy_digest(&self)->&str{&self.binding.root_policy_digest}pub fn root_alias(&self)->&str{&self.binding.root_alias}pub fn target_relative(&self)->Option<&str>{self.binding.target_relative.as_deref()}pub fn registered_registry_digest(&self)->Option<&str>{self.binding.registered_registry_digest.as_deref()}pub fn proof_digest(&self)->&str{&self.proof_digest}pub fn queue_root_digest(&self)->&str{&self.queue_root_digest}
 /// Exact transport scope equality for an independently validated durable
 /// proof. The caller must obtain the proof through the normal queue reader;
 /// for registered actions it must also check the live exact recipe registry.
 /// A signed transport request is never a substitute for this proof.
 pub(crate) fn matches_direct_scope(&self,r:&ExtendedRequest,routes:&LocalReviewRoutes,policy:&RootPolicy,root_alias:&str,profile:Option<&str>)->bool{
  self.request()==r&&self.doc_id()==routes.doc_for(r.protocol)&&self.route_digest()==routes.route_digest()&&
   self.root_policy_digest()==policy.digest()&&self.root_alias()==root_alias&&self.profile_digest()==profile&&
   policy.validate_direct_status_scope(r,root_alias,profile).is_ok()
 }
}
#[derive(Clone,Default)]
pub(crate) struct RetiredIdentities{pub(crate) request_ids:std::collections::BTreeSet<String>,pub(crate) grant_ids:std::collections::BTreeSet<String>}
impl RetiredIdentities{
 pub(crate) fn contains(&self,id:&str,grant:&str)->bool{self.request_ids.contains(id)||self.grant_ids.contains(grant)}
}
pub struct ApprovalQueue{root:PathBuf,conn:Connection,routes:LocalReviewRoutes,policy:RootPolicy,identity_digest:String,retired:Option<RetiredIdentities>,generation_registry:Option<crate::installed_recipes::RegisteredRegistry>,generation_capabilities:Option<crate::owner_capabilities::CapabilityPolicy>,_lock:File}
impl ApprovalQueue{
 fn root_identity(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<String>{private_dir(root)?;if !root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with(PREFIX)){return Err(Error::Root)}let m=fs::symlink_metadata(root).map_err(|_|Error::Root)?;Ok(format!("rust-production-background-review-v1\n{}\n{}\n{}\n{}\n{}\n",routes.route_digest(),policy.digest(),m.dev(),m.ino(),sha(root.as_os_str().as_encoded_bytes())))}
 fn lock(root:&Path,create:bool)->Result<File>{let p=root.join("review.lock");let f=if create{new_file(&p)?}else{let m=private_file(&p)?;let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|Error::LocalFile)?;if stamp(&m)!=stamp(&f.metadata().map_err(|_|Error::LocalFile)?){return Err(Error::LocalFile)}f};if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(if io::Error::last_os_error().kind()==io::ErrorKind::WouldBlock{Error::Busy}else{Error::LocalFile})}Ok(f)}
 fn open_db(root:&Path)->Result<Connection>{private_file(&root.join(DB))?;for suffix in ["-wal","-shm","-journal"]{let p=root.join(format!("{DB}{suffix}"));match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::LocalFile)}}let c=Connection::open_with_flags(root.join(DB),OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;c.busy_timeout(Duration::from_secs(3))?;c.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;Ok(c)}
 fn generation_path(root:&Path)->bool{root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-prod-review-generation-"))}
 pub fn create(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{
  if Self::generation_path(root){return Err(Error::Root)}Self::create_inner(root,routes,policy)
 }
 /// Create an empty candidate queue, never return an unguarded writer.
 pub fn create_generation_candidate(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<()>{
  if !Self::generation_path(root){return Err(Error::Root)}
  drop(Self::create_inner(root,routes,policy)?);Ok(())
 }
 fn create_inner(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{private_dir(root.parent().ok_or(Error::Root)?)?;if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with(PREFIX)){return Err(Error::Root)}fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Root)?;let lock=Self::lock(root,true)?;let id=Self::root_identity(root,routes,policy)?;let mut f=new_file(&root.join("identity"))?;f.write_all(id.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;new_file(&root.join(DB))?;let conn=Self::open_db(root)?;conn.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE identity(marker TEXT NOT NULL,clock_floor INTEGER NOT NULL); CREATE TABLE approvals(id TEXT PRIMARY KEY, grant_id TEXT UNIQUE NOT NULL, provider TEXT NOT NULL,doc TEXT NOT NULL, nonce TEXT UNIQUE NOT NULL,body TEXT NOT NULL,proof_digest TEXT NOT NULL,confirmed INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('APPROVED','RESERVED')));")?;conn.execute("INSERT INTO identity VALUES(?1,?2)",params![id,now()?])?;File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(Self{root:root.into(),conn,routes:routes.clone(),policy:policy.clone(),identity_digest:sha(id.as_bytes()),retired:None,generation_registry:None,generation_capabilities:None,_lock:lock})}
 pub fn open(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{
  if Self::generation_path(root){return Err(Error::Root)}Self::open_inner(root,routes,policy)
 }
 pub(crate) fn open_generation(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,retired:RetiredIdentities,registry:&crate::installed_recipes::RegisteredRegistry)->Result<Self>{
  if !Self::generation_path(root){return Err(Error::Root)}
  let mut q=Self::open_inner(root,routes,policy)?;q.install_retired_identity_guard(retired)?;q.generation_registry=Some(registry.clone());Ok(q)
 }
 fn open_inner(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{let id=Self::root_identity(root,routes,policy)?;let lock=Self::lock(root,false)?;if read_local(&root.join("identity"))?!=id.as_bytes(){return Err(Error::Root)}let conn=Self::open_db(root)?;let n:i64=conn.query_row("SELECT count(*) FROM identity WHERE marker=?1",[&id],|r|r.get(0))?;let all:i64=conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;if n!=1||all!=1{return Err(Error::Root)}Ok(Self{root:root.into(),conn,routes:routes.clone(),policy:policy.clone(),identity_digest:sha(id.as_bytes()),retired:None,generation_registry:None,generation_capabilities:None,_lock:lock})}
 fn check_identity(&self)->Result<()> {let id=Self::root_identity(&self.root,&self.routes,&self.policy)?;if sha(id.as_bytes())!=self.identity_digest||read_local(&self.root.join("identity"))?!=id.as_bytes(){return Err(Error::Root)}Ok(())}
 fn clock(&mut self)->Result<u64>{self.check_identity()?;let t=now()?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;let floor:u64=tx.query_row("SELECT clock_floor FROM identity",[],|r|r.get(0))?;if t<floor{return Err(Error::ClockRollback)}tx.execute("UPDATE identity SET clock_floor=?1",[t])?;tx.commit()?;Ok(t)}
 pub fn review_file(&self,path:&Path)->Result<ReviewCandidate>{self.check_identity()?;let raw=read_local(path)?;let f:RequestFile=serde_json::from_slice(&raw).map_err(|_|Error::InvalidRequest)?;let t=now()?;if f.schema_version!=1||!protocol::valid_id(&f.grant_id)||f.issued_at>t||f.expires_at<=f.issued_at||f.expires_at-f.issued_at>MAX_TTL{return Err(Error::InvalidRequest)}if t>=f.expires_at{return Err(Error::Expired)}let p=provider(&f.provider)?;if self.routes.doc_for(p)!=f.doc_id{return Err(Error::Route)}let r=extended::parse_review_transport_request(p,&f.request_json).map_err(|_|Error::InvalidRequest)?;if matches!(r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})&&f.grant_id.starts_with("policy-"){return Err(Error::Unsupported)}if f.registered_registry_digest.as_deref().is_some_and(|d|!digest_ok(d)||!f.grant_id.starts_with("registered-")||!matches!(&r.action,ExtendedAction::RunRegistered{..}))||f.grant_id.starts_with("registered-")!=f.registered_registry_digest.is_some(){return Err(Error::Unsupported)}if matches!(r.action,ExtendedAction::RunCapability{..})!=f.grant_id.starts_with("capability-"){return Err(Error::Unsupported)}let root=self.policy.root(&f.root_alias)?;let target=inspect_request(&r,root,f.profile_digest.as_deref())?;let binding=Binding{schema_version:1,route_digest:self.routes.route_digest().into(),root_policy_digest:self.policy.digest().into(),root_alias:f.root_alias,root_digest:root.digest()?,target_relative:target,provider:f.provider,doc_id:f.doc_id,request_id:r.id.clone(),fingerprint:r.fingerprint.clone(),grant_id:f.grant_id,profile_digest:f.profile_digest,issued_at:f.issued_at,expires_at:f.expires_at,request_json:r.payload.to_string(),file_digest:sha(&raw),registered_registry_digest:f.registered_registry_digest};Ok(ReviewCandidate{binding,request:r,request_file:path.into(),physical_root:root.path.clone()})}
 /// Prepare exact selected remote PROPOSALS as private temporary local files.
 /// Explicit operator root/profile selection, no approval until TTY confirms.
 /// This method accepts neither arbitrary file paths nor a remote root policy.
 pub fn prepare_remote_review_batch(&self,p:Protocol,root_alias:&str,profile:Option<&str>,requests:&[ExtendedRequest])->Result<ReviewBatch>{
    self.prepare_review_batch(p,root_alias,profile,requests,None,false)
 }
 /// The owner-local direct review command supplies an authenticated
 /// proposal and exact proposed root/profile, displays the ordinary local
 /// candidate, and obtains the existing explicit TTY confirmation. This
 /// helper creates a temporary draft only; it CANNOT grant approval.
 pub fn prepare_direct_review(&self,request:&ExtendedRequest,root_alias:&str,profile:Option<&str>,registry:Option<&crate::installed_recipes::RegisteredRegistry>)->Result<ReviewBatch>{
    self.check_identity()?;self.policy.validate_direct_request(request,root_alias,profile)?;
    if matches!(&request.action,ExtendedAction::RunRegistered{..}){
      let registry=registry.ok_or(Error::Unsupported)?;
      let rule=registry.direct_scope(request,&self.routes,&self.policy).map_err(|_|Error::Confirmation)?.ok_or(Error::Unsupported)?;
      if rule.root_alias!=root_alias||Some(rule.profile_digest.as_str())!=profile{return Err(Error::Unsupported)}
    }
    self.prepare_remote_review_batch(request.protocol,root_alias,profile,&[request.clone()])
 }
 fn prepare_review_batch(&self,p:Protocol,root_alias:&str,profile:Option<&str>,requests:&[ExtendedRequest],standing:Option<&str>,registered:bool)->Result<ReviewBatch>{
    self.check_identity()?;if requests.is_empty()||requests.len()>8{return Err(Error::Capacity)}
    let root=self.policy.root(root_alias)?;let mut ids=std::collections::HashSet::new();let mut manifests=Vec::new();let t=now()?;
    let mut any_run=false;
    for r in requests{
      if p!=r.protocol||!ids.insert(&r.id)||extended::parse_review_transport_request(p,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?!=*r{return Err(Error::InvalidRequest)}
      let selected_profile=match &r.action{ExtendedAction::Run{timeout_seconds:1..=60,..}=>{any_run=true;Some(profile.ok_or(Error::Unsupported)?)},ExtendedAction::RunRegistered{..} if standing.is_none()||registered=>{any_run=true;Some(profile.ok_or(Error::Unsupported)?)},ExtendedAction::RunRust{timeout_seconds:1..=60,..} if standing.is_none()=>{any_run=true;Some(profile.ok_or(Error::Unsupported)?)},ExtendedAction::Existing(Action::ReadFile{..}|Action::ListFiles{..})=>None,_=>return Err(Error::Unsupported)};
      inspect_request(r,root,selected_profile)?;
      let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1)",[&r.id],|row|row.get(0))?;if exists{return Err(Error::Conflict)}
      let mut rng=[0u8;16];getrandom::getrandom(&mut rng).map_err(|_|Error::Storage)?;let grant=rng.iter().map(|b|format!("{b:02x}")).collect::<String>();
      manifests.push(serde_json::json!({"schema_version":1,"provider":code(p),"doc_id":self.routes.doc_for(p),"grant_id":match standing{Some(d) if registered=>format!("registered-{}-{grant}",&d[..12]),Some(d)=>format!("policy-{}-{grant}",&d[..12]),None=>format!("local-{grant}")},"root_alias":root_alias,"profile_digest":selected_profile,"issued_at":t,"expires_at":t.checked_add(if standing.is_some(){60}else{MAX_TTL}).ok_or(Error::Expired)?,"request_json":r.payload.to_string(),"registered_registry_digest":if registered{standing}else{None}}));
    }
    if profile.is_some()&&!any_run{return Err(Error::Unsupported)}
    let mut rng=[0u8;16];getrandom::getrandom(&mut rng).map_err(|_|Error::Storage)?;let nonce=rng.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let dir=self.root.join(format!("review-draft-{nonce}"));fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|_|Error::Storage)?;private_dir(&dir)?;
    let mut batch=ReviewBatch{dir,files:Vec::new(),candidates:Vec::new()};
    for (i,manifest) in manifests.iter().enumerate(){let path=batch.dir.join(format!("request-{i}.json"));let mut file=new_file(&path)?;batch.files.push(path.clone());file.write_all(&serde_json::to_vec(manifest).map_err(|_|Error::InvalidRequest)?).and_then(|_|file.sync_all()).map_err(|_|Error::Storage)?;batch.candidates.push(self.review_file(&path)?);}
    File::open(&batch.dir).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(batch)
 }
 /// Manual TTY confirmation is the only non-test constructor for the proof.
 /// Re-read exact local file and root after confirmation. No remote input.
 pub fn approve_local(&mut self,candidate:&ReviewCandidate,confirmation:OperatorConfirmation)->Result<BackgroundProof>{if matches!(candidate.request.action,ExtendedAction::RunCapability{..}){return Err(Error::Unsupported)}let t=self.clock()?;let fresh=self.review_file(&candidate.request_file)?;if fresh.binding!=candidate.binding||fresh.request!=candidate.request||confirmation.digest!=candidate.digest()?||confirmation.confirmed_at>t||t-confirmation.confirmed_at>60{return Err(Error::Confirmation)}self.persist_authorized(fresh,confirmation.confirmed_at)}
 /// The generation loader supplies the retained IDs only after verifying
 /// its owner-pinned manifest. Existing queue contents also must be disjoint.
 pub(crate) fn install_retired_identity_guard(&mut self,retired:RetiredIdentities)->Result<()>{
  self.check_identity()?;
  if self.retired.is_some(){return Err(Error::Conflict)}
  let mut st=self.conn.prepare("SELECT id,grant_id FROM approvals LIMIT ?1")?;
  let mut count=0usize;
  for row in st.query_map([MAX_GRANTS+1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?{
   let(id,grant)=row?;count+=1;if count>MAX_GRANTS as usize||retired.contains(&id,&grant){return Err(Error::Conflict)}
  }
  self.retired=Some(retired);Ok(())
 }
 /// Generation loader may install only the explicitly owner-pinned reusable
 /// capability policy. Ordinary registered-only generation remains unchanged.
 pub(crate) fn install_generation_capabilities(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy){self.generation_capabilities=Some(policy.clone());}
 /// Exact authenticated capability proposal. One owner class review permits
 /// repeated bounded requests; every request still gets a distinct durable
 /// local proof before admission/claim. No manual arbitrary file can grant it.
 pub(crate) fn approve_native_capability(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy,request:&ExtendedRequest)->Result<bool>{self.approve_reusable_capability(policy,request,false)}
 pub(crate) fn approve_reviewed_tool_capability(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy,request:&ExtendedRequest)->Result<bool>{self.approve_reusable_capability(policy,request,true)}
 /// Typed expiry check for the exact canonical request only; clock rollback,
 /// identity changes and a changed/revoked owner policy remain independent faults.
 fn reusable_request_expiry(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy,request:&ExtendedRequest)->Result<()>{
  let ExtendedAction::RunCapability{capability_json}=&request.action else{return Err(Error::Unsupported)};
  let r=crate::owner_capabilities::CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::InvalidRequest)?;
  if r.id!=request.id||r.provider!=code(request.protocol)||r.policy_sha256!=policy.digest()||r.fingerprint().map_err(|_|Error::InvalidRequest)?!=request.fingerprint{return Err(Error::Confirmation)}
  let n=self.clock()?;
  if r.expires_at<=n&&n<policy.expires_at(){return Err(Error::Expired)}Ok(())
 }
 fn check_reusable_authorization_error(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy,request:&ExtendedRequest,e:crate::owner_capabilities::Error)->Error{
  // A previously authenticated proposal may expire during an independent
  // recheck. Only actual request expiry is inert; no revocation/storage
  // failure is reclassified as expiration.
  if e==crate::owner_capabilities::Error::Scope{if let Err(x)=self.reusable_request_expiry(policy,request){return x}}
  Error::Confirmation
 }
 fn approve_reusable_capability(&mut self,policy:&crate::owner_capabilities::CapabilityPolicy,request:&ExtendedRequest,tool:bool)->Result<bool>{
  self.check_identity()?;
  if self.retired.as_ref().is_some_and(|v|v.request_ids.contains(&request.id)){return Ok(false)}
  if self.generation_registry.is_some()&&self.generation_capabilities.as_ref().is_none_or(|p|p.digest()!=policy.digest()){return Err(Error::Confirmation)}
  self.reusable_request_expiry(policy,request)?;
  let approval=if tool{policy.authorize_tool_extended(request,&self.routes,&self.policy)}else{policy.authorize_native_extended(request,&self.routes,&self.policy)};
  let approved=match approval{Ok(v)=>v,Err(e)=>return Err(self.check_reusable_authorization_error(policy,request,e))};
  if tool&&!crate::reviewed_tool_execution::supports(&approved){return Err(Error::Unsupported)}
  if approved.fingerprint()!=request.fingerprint{return Err(Error::Confirmation)}
  let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1)",[&request.id],|row|row.get(0))?;if exists{return Ok(false)}
  let n=self.clock()?;let expiry=approved.request().expires_at;
  if expiry<=n{return Err(Error::Expired)}
  let mut rng=[0u8;16];getrandom::getrandom(&mut rng).map_err(|_|Error::Storage)?;let nonce=rng.iter().map(|b|format!("{b:02x}")).collect::<String>();
  let file=self.root.join(format!("capability-draft-{nonce}.json"));let value=serde_json::json!({"schema_version":1,"provider":code(request.protocol),"doc_id":self.routes.doc_for(request.protocol),"grant_id":format!("capability-{}-{nonce}",&policy.digest()[..12]),"root_alias":approved.request().root_alias,"profile_digest":null,"issued_at":n,"expires_at":expiry,"request_json":request.payload.to_string(),"registered_registry_digest":null});
  let mut f=new_file(&file)?;f.write_all(&serde_json::to_vec(&value).map_err(|_|Error::InvalidRequest)?).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;drop(f);
  let result=(||{let fresh=self.review_file(&file)?;
   self.reusable_request_expiry(policy,&fresh.request)?;
   let result=if tool{policy.authorize_tool_extended(&fresh.request,&self.routes,&self.policy)}else{policy.authorize_native_extended(&fresh.request,&self.routes,&self.policy)};
   let rechecked=match result{Ok(v)=>v,Err(e)=>return Err(self.check_reusable_authorization_error(policy,&fresh.request,e))};
   if fresh.request!=*request||rechecked.fingerprint()!=approved.fingerprint()||rechecked.rule()!=approved.rule(){return Err(Error::Confirmation)}
   let confirmed=self.clock()?;self.persist_authorized(fresh,confirmed)?;Ok(true)})();
  let cleanup=fs::remove_file(&file).map_err(|_|Error::Storage);cleanup?;result
 }
 fn persist_authorized(&mut self,fresh:ReviewCandidate,confirmed_at:u64)->Result<BackgroundProof>{
  if self.retired.as_ref().is_some_and(|r|r.contains(&fresh.binding.request_id,&fresh.binding.grant_id)){return Err(Error::Conflict)}
  if self.generation_registry.is_some()&&matches!(fresh.request.action,ExtendedAction::RunCapability{..}){
   let p=self.generation_capabilities.clone().ok_or(Error::Unsupported)?;
   self.reusable_request_expiry(&p,&fresh.request)?;
   if p.authorize_native_extended(&fresh.request,&self.routes,&self.policy).is_err(){
    let a=match p.authorize_tool_extended(&fresh.request,&self.routes,&self.policy){Ok(v)=>v,Err(e)=>return Err(self.check_reusable_authorization_error(&p,&fresh.request,e))};
    if !crate::reviewed_tool_execution::supports(&a){return Err(Error::Unsupported)}
   }
  }else if let Some(registry)=&self.generation_registry{
   {
   let rule=registry.standing_scope(&fresh.request,&self.routes,&self.policy).map_err(|_|Error::Confirmation)?.ok_or(Error::Unsupported)?;
   if rule.root_alias!=fresh.binding.root_alias||Some(rule.profile_digest.as_str())!=fresh.binding.profile_digest.as_deref()||fresh.binding.registered_registry_digest.as_deref()!=Some(registry.digest()){return Err(Error::Confirmation)}
   }
  }
if matches!(fresh.request.action,ExtendedAction::RunRust{..})&&fresh.binding.grant_id.starts_with("policy-"){return Err(Error::Unsupported)}if self.clock()?>=fresh.binding.expires_at{return Err(Error::Expired)}let mut rng=[0u8;32];getrandom::getrandom(&mut rng).map_err(|_|Error::Storage)?;let nonce=rng.iter().map(|b|format!("{b:02x}")).collect::<String>();let body=serde_json::to_string(&fresh.binding).map_err(|_|Error::Storage)?;let proof=proof_hash(&self.identity_digest,&nonce,&body,confirmed_at);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;let count:i64=tx.query_row("SELECT count(*) FROM approvals",[],|r|r.get(0))?;if count>=MAX_GRANTS{return Err(Error::Capacity)}let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1 OR grant_id=?2)",params![fresh.binding.request_id,fresh.binding.grant_id],|r|r.get(0))?;if exists{return Err(Error::Conflict)}tx.execute("INSERT INTO approvals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'APPROVED')",params![fresh.binding.request_id,fresh.binding.grant_id,fresh.binding.provider,fresh.binding.doc_id,nonce,body,proof,confirmed_at])?;tx.commit()?;Ok(BackgroundProof{binding:fresh.binding,request:fresh.request,proof_digest:proof,queue_root_digest:self.identity_digest.clone(),nonce})}

 /// Independent standing scope; never constructs a fake interactive token.
 pub fn approve_standing(&mut self,authorization:&StandingAuthorization,request:&ExtendedRequest)->Result<bool>{
   self.check_identity()?;
  if self.retired.as_ref().is_some_and(|v|v.request_ids.contains(&request.id)){return Ok(false)}
   let Some((root,profile))=authorization.matching_rule(request,&self.routes,&self.policy)? else{return Ok(false)};
   let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1)",[&request.id],|row|row.get(0))?;
   if exists{return Ok(false)}
   let draft=self.prepare_review_batch(request.protocol,&root,profile.as_deref(),&[request.clone()],Some(&authorization.digest),false)?;
   let candidate=&draft.candidates()[0];
   let fresh=self.review_file(&candidate.request_file)?;
   if fresh.binding!=candidate.binding||fresh.request!=candidate.request||authorization.matching_rule(&fresh.request,&self.routes,&self.policy)?.as_ref()!=Some(&(root.clone(),profile.clone())){return Err(Error::Confirmation)}
   let confirmed_at=self.clock()?;
   self.persist_authorized(fresh,confirmed_at)?;
   Ok(true)
 }
 /// Direct proposals can obtain only an EXISTING exact standing grant. The
 /// root/profile in the authenticated transport selection must equal the
 /// owner rule, not merely identify another enrolled root. Native artifacts
 /// remain manual-TTY-only. No transport policy can mint approval.
 pub(crate) fn approve_direct_standing(&mut self,standing:Option<&StandingAuthorization>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,request:&ExtendedRequest,root_alias:&str,profile:Option<&str>)->Result<bool>{
  self.check_identity()?;
  if self.retired.as_ref().is_some_and(|v|v.request_ids.contains(&request.id)){return Ok(false)}
  self.policy.validate_direct_request(request,root_alias,profile)?;
  match &request.action{
   ExtendedAction::RunRegistered{..}=>{
    let Some(registry)=registry else{return Ok(false)};
    let Some(rule)=registry.standing_scope(request,&self.routes,&self.policy).map_err(|_|Error::Confirmation)? else{return Ok(false)};
    if rule.root_alias!=root_alias||Some(rule.profile_digest.as_str())!=profile{return Ok(false)}
    self.approve_registered_standing(registry,request)
   },
   ExtendedAction::RunRust{..}=>Ok(false),
   _=>{
    let Some(standing)=standing else{return Ok(false)};
    let Some((root,reviewed_profile))=standing.matching_rule(request,&self.routes,&self.policy)? else{return Ok(false)};
    if root!=root_alias||reviewed_profile.as_deref()!=profile{return Ok(false)}
    self.approve_standing(standing,request)
   }
  }
 }
 /// Separate exact owner-enrolled registered standing policy. It grants
 /// one selector ID only; old shell standing rules gain no new authority.
 pub fn approve_registered_standing(&mut self,registry:&crate::installed_recipes::RegisteredRegistry,request:&ExtendedRequest)->Result<bool>{
   self.check_identity()?;
  if self.retired.as_ref().is_some_and(|v|v.request_ids.contains(&request.id)){return Ok(false)}
   let Some(rule)=registry.standing_scope(request,&self.routes,&self.policy).map_err(|_|Error::Confirmation)? else{return Ok(false)};
   let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE id=?1)",[&request.id],|row|row.get(0))?;
   if exists{return Ok(false)}
   let draft=self.prepare_review_batch(request.protocol,&rule.root_alias,Some(&rule.profile_digest),&[request.clone()],Some(registry.digest()),true)?;
   let candidate=&draft.candidates()[0];
   let fresh=self.review_file(&candidate.request_file)?;
   if fresh.binding!=candidate.binding||fresh.request!=candidate.request||
      registry.standing_scope(&fresh.request,&self.routes,&self.policy).map_err(|_|Error::Confirmation)?.as_ref()!=Some(&rule){return Err(Error::Confirmation)}
   let confirmed_at=self.clock()?;
   self.persist_authorized(fresh,confirmed_at)?;
   Ok(true)
 }
 /// Lookup remains a candidate proof; not a global execution permit. All
 /// path/profile and request checks are repeated, including root identity.
 pub fn lookup(&mut self,p:Protocol,doc:&str,id:&str)->Result<BackgroundProof>{self.lookup_approved_mode(p,doc,id,false)}
 /// Receipt absence reconciliation only: expired grants never authorize execution.
 pub(crate) fn lookup_expired_for_reconciliation(&mut self,p:Protocol,doc:&str,id:&str)->Result<BackgroundProof>{self.lookup_approved_mode(p,doc,id,true)}
 fn lookup_approved_mode(&mut self,p:Protocol,doc:&str,id:&str,expired_only:bool)->Result<BackgroundProof>{let t=self.clock()?;approved_proof(&self.conn,&self.routes,&self.policy,&self.identity_digest,t,p,doc,id,expired_only)}
 /// Pin exact independently reviewed owner root, no remote absolute path.
 pub(crate) fn pin_dispatch_root(&mut self,proof:&BackgroundProof)->Result<File>{let live=self.lookup(proof.request.protocol,proof.doc_id(),&proof.request.id)?;if live.binding!=proof.binding||live.request!=proof.request||live.proof_digest!=proof.proof_digest||live.queue_root_digest!=proof.queue_root_digest||live.nonce!=proof.nonce{return Err(Error::Conflict)}let root=self.policy.root(live.root_alias())?;if root.digest()?!=live.root_digest(){return Err(Error::Root)}crate::read_actions::production_pin_root(&root.path,root.device,root.inode).map_err(|_|Error::Root)}
 /// Recovery only; exact durable RESERVED proof, never new authorization.
 pub fn verify_reserved(&mut self,proof:&BackgroundProof)->Result<()> {let _=self.clock()?;if proof.queue_root_digest!=self.identity_digest||proof.route_digest()!=self.routes.route_digest()||self.routes.doc_for(proof.request.protocol)!=proof.doc_id(){return Err(Error::Conflict)}let row:Option<(String,String,String,String,String,String,u64,String)>=self.conn.query_row("SELECT provider,doc,grant_id,nonce,body,proof_digest,confirmed,state FROM approvals WHERE id=?1",[&proof.request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;let(pr,d,grant,nonce,body,digest,confirmed,state)=row.ok_or(Error::Missing)?;if state!="RESERVED"||pr!=proof.binding.provider||d!=proof.doc_id()||grant!=proof.grant_id()||nonce!=proof.nonce||digest!=proof.proof_digest||proof_hash(&self.identity_digest,&nonce,&body,confirmed)!=digest{return Err(Error::Conflict)}let b:Binding=serde_json::from_str(&body).map_err(|_|Error::Storage)?;let r=extended::parse_review_transport_request(proof.request.protocol,&b.request_json).map_err(|_|Error::InvalidRequest)?;if b!=proof.binding||r!=proof.request||b.root_policy_digest!=self.policy.digest(){return Err(Error::Conflict)}Ok(())}
 /// Bounded locally verified inventory, excluding expired unclaimed grants.
 /// Does not claim, execute or expose any raw output; consumers still need
 /// the full independent production gate and fresh provider observation.
 pub fn list_approved(&mut self)->Result<Vec<BackgroundProof>> {self.live_approval_inventory().map(|(v,_)|v)}
 /// Authenticated expired approvals remain immutable history and do not block
 /// a fresh standing selector. An invalid proof/clock/identity is still fatal;
 /// never treat corrupt approval metadata as an ordinary expiry.
 pub(crate) fn live_approval_inventory(&mut self)->Result<(Vec<BackgroundProof>,usize)>{
  let t=self.clock()?;let rows=self.select_ids("APPROVED")?;let mut out=Vec::new();let mut expired=0usize;
  for(p,doc,id) in rows{match self.lookup(p,&doc,&id){Ok(proof) if proof.expires_at()>t=>out.push(proof),Ok(_)|Err(Error::Expired)=>expired+=1,Err(e)=>return Err(e)}}
  Ok((out,expired))
 }
 #[cfg(test)]pub(crate) fn test_expire_authentic_approval(&mut self,id:&str){
  let(nonce,body):(String,String)=self.conn.query_row("SELECT nonce,body FROM approvals WHERE id=?1 AND state='APPROVED'",[id],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
  let mut b:Binding=serde_json::from_str(&body).unwrap();let n=now().unwrap();b.issued_at=n.saturating_sub(120);b.expires_at=n.saturating_sub(1);let confirmed=b.issued_at;
  let body=serde_json::to_string(&b).unwrap();let digest=proof_hash(&self.identity_digest,&nonce,&body,confirmed);
  assert_eq!(self.conn.execute("UPDATE approvals SET body=?1,proof_digest=?2,confirmed=?3 WHERE id=?4 AND state='APPROVED'",params![body,digest,confirmed,id]).unwrap(),1);
 }
 /// Compatibility rollback guard; inspect every durable approval, including
 /// expired or reserved records that must remain preserved.
 pub(crate) fn registered_records_present(&self)->Result<bool>{
  self.check_identity()?;
  let mut q=self.conn.prepare("SELECT body FROM approvals LIMIT ?1")?;
  let rows=q.query_map([MAX_GRANTS+1],|r|r.get::<_,String>(0))?;
  let mut count=0i64;for row in rows{
   count+=1;if count>MAX_GRANTS{return Err(Error::Capacity)}
   let b:Binding=serde_json::from_str(&row?).map_err(|_|Error::Storage)?;
   let p=provider(&b.provider)?;
   let r=extended::parse_review_transport_request(p,&b.request_json).map_err(|_|Error::Storage)?;
   if matches!(r.action,ExtendedAction::RunRegistered{..}){return Ok(true)}
  }Ok(false)
 }
 /// Receipt-only reserved inventory survives restart. No new authorization.
 pub fn list_reserved(&mut self)->Result<Vec<BackgroundProof>>{let rows=self.select_ids("RESERVED")?;rows.into_iter().map(|(p,doc,id)|self.lookup_reserved(p,&doc,&id)).collect()}
 fn select_ids(&self,state:&str)->Result<Vec<(Protocol,String,String)>>{let mut q=self.conn.prepare("SELECT provider,doc,id FROM approvals WHERE state=?1 ORDER BY id LIMIT ?2")?;let mut out=Vec::new();for row in q.query_map(params![state,MAX_GRANTS+1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?{let(p,d,id)=row?;out.push((provider(&p)?,d,id));}if out.len()>MAX_GRANTS as usize{return Err(Error::Capacity)}Ok(out)}
 /// Receipt recovery only, reconstructs the reserved opaque proof after a
 /// restart. Does not check expiry as authorization and cannot claim again.
 pub fn lookup_reserved(&mut self,p:Protocol,doc:&str,id:&str)->Result<BackgroundProof>{
    let _=self.clock()?;let proof=reserved_proof(&self.conn,&self.routes,&self.policy,&self.identity_digest,p,doc,id)?;
    self.verify_reserved(&proof)?;Ok(proof)
 }
 /// Irreversible reservation for future integration tests ONLY. Does not
 /// spawn, claim a live global lease, publish receipts or touch Docs. Once
 /// reserved it is consumed even if later work never starts.
 pub fn reserve_for_future_dispatch(&mut self,proof:&BackgroundProof)->Result<()> {let live=self.lookup(proof.request.protocol,&proof.binding.doc_id,&proof.request.id)?;if live.binding!=proof.binding||live.request!=proof.request||live.proof_digest!=proof.proof_digest||live.queue_root_digest!=proof.queue_root_digest||live.nonce!=proof.nonce{return Err(Error::Conflict)}let t=self.clock()?;if t>=live.binding.expires_at{return Err(Error::Expired)}if self.conn.execute("UPDATE approvals SET state='RESERVED' WHERE id=?1 AND nonce=?2 AND proof_digest=?3 AND state='APPROVED'",params![live.request.id,live.nonce,live.proof_digest])?!=1{return Err(Error::Consumed)}Ok(())}
}

// Read-only exact proof lookup for authenticated status. No queue instance,
// execution lock, local approval, reservation or clock advancement is possible.
fn approved_proof(conn:&Connection,routes:&LocalReviewRoutes,policy:&RootPolicy,identity_digest:&str,t:u64,p:Protocol,doc:&str,id:&str,expired_only:bool)->Result<BackgroundProof>{if routes.doc_for(p)!=doc||!protocol::valid_id(id){return Err(Error::Route)}let row:Option<(String,String,String,String,String,String,u64,String)>=conn.query_row("SELECT provider,doc,grant_id,nonce,body,proof_digest,confirmed,state FROM approvals WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;let(pr,d,grant,nonce,body,proof,confirmed,state)=row.ok_or(Error::Missing)?;if state!="APPROVED"{return Err(Error::Consumed)}if pr!=code(p)||d!=doc||!digest_ok(&nonce)||!digest_ok(&proof)||proof_hash(identity_digest,&nonce,&body,confirmed)!=proof{return Err(Error::Conflict)}let b:Binding=serde_json::from_str(&body).map_err(|_|Error::Storage)?;if (t>=b.expires_at)!=expired_only{return Err(Error::Expired)}if b.schema_version!=1||b.issued_at>confirmed||confirmed>t||b.expires_at<=b.issued_at||b.expires_at-b.issued_at>MAX_TTL||b.provider!=pr||b.doc_id!=d||b.grant_id!=grant||b.request_id!=id||b.route_digest!=routes.route_digest()||b.root_policy_digest!=policy.digest()||!digest_ok(&b.file_digest){return Err(Error::Conflict)}let r=extended::parse_review_transport_request(p,&b.request_json).map_err(|_|Error::InvalidRequest)?;if matches!(r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})&&b.grant_id.starts_with("policy-"){return Err(Error::Conflict)}let root=policy.root(&b.root_alias)?;if r.id!=id||r.fingerprint!=b.fingerprint||r.payload.to_string()!=b.request_json||root.digest()?!=b.root_digest||inspect_request(&r,root,b.profile_digest.as_deref())?!=b.target_relative{return Err(Error::Conflict)}Ok(BackgroundProof{binding:b,request:r,proof_digest:proof,queue_root_digest:identity_digest.to_owned(),nonce})}
fn reserved_proof(conn:&Connection,routes:&LocalReviewRoutes,policy:&RootPolicy,identity_digest:&str,p:Protocol,doc:&str,id:&str)->Result<BackgroundProof>{
    if routes.doc_for(p)!=doc||!protocol::valid_id(id){return Err(Error::Route)}
    let row:Option<(String,String,String,String,String,String,u64,String)>=conn.query_row("SELECT provider,doc,grant_id,nonce,body,proof_digest,confirmed,state FROM approvals WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;
    let(pr,d,grant,nonce,body,digest,confirmed,state)=row.ok_or(Error::Missing)?;
    if state!="RESERVED"||pr!=code(p)||d!=doc||!digest_ok(&nonce)||!digest_ok(&digest)||proof_hash(identity_digest,&nonce,&body,confirmed)!=digest{return Err(Error::Conflict)}
    let b:Binding=serde_json::from_str(&body).map_err(|_|Error::Storage)?;let request=extended::parse_review_transport_request(p,&b.request_json).map_err(|_|Error::InvalidRequest)?;
    if b.request_id!=id||request.id!=id||b.grant_id!=grant||b.doc_id!=doc||b.provider!=pr||b.fingerprint!=request.fingerprint||b.request_json!=request.payload.to_string()||b.route_digest!=routes.route_digest()||b.root_policy_digest!=policy.digest(){return Err(Error::Conflict)}
    let proof=BackgroundProof{binding:b,request,proof_digest:digest,queue_root_digest:identity_digest.to_owned(),nonce};Ok(proof)
 }

/// Short SQLite read transactions protect each exact identity/row lookup.
/// The read-only connection must not be accepted by any dispatch/admission API.
#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
pub(crate) struct QueueRetention{pub identity_digest:String,pub inventory_digest:String,pub expired_approvals:usize,pub reserved_approvals:usize}
pub(crate) struct ApprovalReadSnapshot{root:PathBuf,conn:Connection,routes:LocalReviewRoutes,policy:RootPolicy,identity:String,identity_digest:String,db_device:u64,db_inode:u64}
fn status_db(e:rusqlite::Error)->Error{
 match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}
}
impl ApprovalReadSnapshot{
 pub(crate) fn open(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Self>{
  let identity=ApprovalQueue::root_identity(root,routes,policy)?;
  if read_local(&root.join("identity"))?!=identity.as_bytes(){return Err(Error::Root)}
  let db=root.join(DB);let before=private_file(&db)?;
  for suffix in ["-wal","-shm","-journal"]{let p=root.join(format!("{DB}{suffix}"));match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::LocalFile)}}
  let conn=Connection::open_with_flags(&db,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(status_db)?;
  conn.busy_timeout(Duration::from_millis(300)).map_err(status_db)?;
  conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(status_db)?;
  let after=private_file(&db)?;
  // Mutable timestamps/length are normal while the worker commits; the
  // underlying device/inode and private regular-file identity must not change.
  if before.dev()!=after.dev()||before.ino()!=after.ino(){return Err(Error::Root)}
  let identity_digest=sha(identity.as_bytes());
  let result=Self{root:root.into(),conn,routes:routes.clone(),policy:policy.clone(),identity,identity_digest,db_device:after.dev(),db_inode:after.ino()};
  result.read(|_,_|Ok(()))?;Ok(result)
 }
 fn check_identity(&self)->Result<()>{
  if ApprovalQueue::root_identity(&self.root,&self.routes,&self.policy)?!=self.identity||read_local(&self.root.join("identity"))?!=self.identity.as_bytes(){return Err(Error::Root)}
  let m=private_file(&self.root.join(DB))?;if m.dev()!=self.db_device||m.ino()!=self.db_inode{return Err(Error::Root)}Ok(())
 }
 fn read<T>(&self,f:impl FnOnce(&Connection,u64)->Result<T>)->Result<T>{
  self.check_identity()?;
  let tx=self.conn.unchecked_transaction().map_err(status_db)?;
  let row:Option<(String,u64)>=tx.query_row("SELECT marker,clock_floor FROM identity",[],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(status_db)?;
  let count:i64=tx.query_row("SELECT count(*) FROM identity",[],|r|r.get(0)).map_err(status_db)?;
  let (marker,floor)=row.ok_or(Error::Root)?;if count!=1||marker!=self.identity{return Err(Error::Root)}
  let t=now()?;if t<floor{return Err(Error::ClockRollback)}
  let value=f(&tx,t)?;
  tx.commit().map_err(status_db)?;self.check_identity()?;Ok(value)
 }
 /// Historical queue retention witness, read-only. A future generation
 /// must retain this original policy, queue identity, every proof and
 /// state; this witness cannot issue/transfer rights or permit activation.
 pub(crate) fn retained_generation(&self)->Result<(QueueRetention,Vec<BackgroundProof>)>{
  self.read(|conn,t|{
   let mut st=conn.prepare("SELECT provider,doc,id,state FROM approvals ORDER BY id LIMIT ?1").map_err(status_db)?;
   let mut reserved=vec![];let mut expired=0usize;let mut count=0usize;
   let mut hash=Sha256::new();hash.update(b"ECLIPSE_RETAINED_REVIEW_QUEUE_V1\n");hash.update(self.identity_digest.as_bytes());
   for row in st.query_map([MAX_GRANTS+1],|q|Ok((q.get::<_,String>(0)?,q.get::<_,String>(1)?,q.get::<_,String>(2)?,q.get::<_,String>(3)?))).map_err(status_db)?{
    let(p,doc,id,state)=row.map_err(status_db)?;let p=provider(&p)?;count+=1;if count>MAX_GRANTS as usize{return Err(Error::Capacity)}
    let proof=match state.as_str(){
     "APPROVED"=>{let v=approved_proof(conn,&self.routes,&self.policy,&self.identity_digest,t,p,&doc,&id,true)?;expired+=1;v},
     "RESERVED"=>reserved_proof(conn,&self.routes,&self.policy,&self.identity_digest,p,&doc,&id)?,
     _=>return Err(Error::Conflict)
    };
    hash.update(b"\n");hash.update(state.as_bytes());hash.update(b"\n");hash.update(proof.proof_digest().as_bytes());
    if state=="RESERVED"{reserved.push(proof)}
   }
   let retained=QueueRetention{identity_digest:self.identity_digest.clone(),inventory_digest:format!("{:x}",hash.finalize()),expired_approvals:expired,reserved_approvals:reserved.len()};
   Ok((retained,reserved))
  })
 }
 /// Return only bounded identities for rejecting old IDs, never granting
 /// authority. The inventory is independently proof-validated before/after.
 pub(crate) fn retained_identity_set(&self)->Result<(QueueRetention,RetiredIdentities)>{
  let before=self.retained_generation()?.0;
  let set=self.read(|conn,_|{
   let mut st=conn.prepare("SELECT id,grant_id FROM approvals ORDER BY id LIMIT ?1").map_err(status_db)?;
   let mut result=RetiredIdentities::default();
   for row in st.query_map([MAX_GRANTS+1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(status_db)?{
    let(id,grant)=row.map_err(status_db)?;
    if !protocol::valid_id(&id)||!protocol::valid_id(&grant)||!result.request_ids.insert(id)||!result.grant_ids.insert(grant)||result.request_ids.len()>MAX_GRANTS as usize{return Err(Error::Conflict)}
   }
   Ok(result)
  })?;
  if self.retained_generation()?.0!=before||set.request_ids.len()!=before.expired_approvals+before.reserved_approvals{return Err(Error::Conflict)}
  Ok((before,set))
 }
 pub(crate) fn generation_identity_digest(&self)->Result<String>{self.check_identity()?;Ok(self.identity_digest.clone())}
 pub(crate) fn generation_approval_count(&self)->Result<usize>{
  self.read(|c,_|{let n:usize=c.query_row("SELECT count(*) FROM approvals",[],|r|r.get(0)).map_err(status_db)?;if n>MAX_GRANTS as usize{return Err(Error::Capacity)}Ok(n)})
 }
 pub(crate) fn lookup_any(&self,p:Protocol,doc:&str,id:&str)->Result<Option<BackgroundProof>>{
  self.read(|conn,t|{
   if self.routes.doc_for(p)!=doc||!protocol::valid_id(id){return Err(Error::Route)}
   let state:Option<String>=conn.query_row("SELECT state FROM approvals WHERE id=?1",[id],|r|r.get(0)).optional().map_err(status_db)?;
   match state.as_deref(){
    None=>Ok(None),
    Some("APPROVED")=>match approved_proof(conn,&self.routes,&self.policy,&self.identity_digest,t,p,doc,id,false){Ok(v)=>Ok(Some(v)),Err(Error::Expired)=>Ok(None),Err(e)=>Err(e)},
    Some("RESERVED")=>reserved_proof(conn,&self.routes,&self.policy,&self.identity_digest,p,doc,id).map(Some),
    _=>Err(Error::Conflict)
   }
  })
 }
 pub(crate) fn verify_reserved(&self,proof:&BackgroundProof)->Result<()>{
  self.read(|conn,_|{
   let live=reserved_proof(conn,&self.routes,&self.policy,&self.identity_digest,proof.request.protocol,proof.doc_id(),&proof.request.id)?;
   if live.binding!=proof.binding||live.request!=proof.request||live.proof_digest!=proof.proof_digest||live.queue_root_digest!=proof.queue_root_digest||live.nonce!=proof.nonce{return Err(Error::Conflict)}
   Ok(())
  })
 }
}

fn proof_hash(root:&str,nonce:&str,body:&str,confirmed:u64)->String{sha(format!("production-owner-review-v1\n{root}\n{nonce}\n{confirmed}\n{body}").as_bytes())}

#[cfg(test)]pub(crate) fn confirm_fixture_local(c:&ReviewCandidate)->OperatorConfirmation{OperatorConfirmation{digest:c.digest().unwrap(),confirmed_at:now().unwrap()}}
#[cfg(test)]mod tests{
use super::*;use serde_json::json;use std::{os::unix::fs::PermissionsExt,sync::atomic::{AtomicUsize,Ordering}};
const CHAT:&str="synthetic-production-chat-route-01";const GEM:&str="synthetic-production-gem-route-02";static SERIAL:AtomicUsize=AtomicUsize::new(0);
struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn write(path:&Path,v:&serde_json::Value){let mut f=new_file(path).unwrap();f.write_all(&serde_json::to_vec(v).unwrap()).unwrap();}
fn setup()->(Temp,LocalReviewRoutes,RootPolicy,ApprovalQueue){let root=std::env::temp_dir().canonicalize().unwrap().join(format!("local-prod-review-fixture-{}-{}",std::process::id(),SERIAL.fetch_add(1,Ordering::Relaxed)));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let project=root.join("project");fs::DirBuilder::new().mode(0o700).create(&project).unwrap();fs::write(project.join("demo.txt"),"synthetic only").unwrap();fs::set_permissions(project.join("demo.txt"),fs::Permissions::from_mode(0o600)).unwrap();fs::DirBuilder::new().mode(0o700).create(project.join("trial")).unwrap();let policy=root.join("roots.json");write(&policy,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":["a".repeat(64)]}]}));let p=RootPolicy::load_private(&policy).unwrap();let routes=LocalReviewRoutes::new(CHAT,GEM).unwrap();let q=ApprovalQueue::create(&root.join("rust-prod-review-fixture"),&routes,&p).unwrap();(Temp(root),routes,p,q)}
fn manifest(p:Protocol,id:&str,action:serde_json::Value)->serde_json::Value{let mut r=json!({"id":id});r.as_object_mut().unwrap().extend(action.as_object().unwrap().clone());let t=now().unwrap();json!({"schema_version":1,"provider":code(p),"doc_id":if p==Protocol::Chatgpt{CHAT}else{GEM},"grant_id":format!("grant-{id}"),"root_alias":"fixture-root","profile_digest":null,"issued_at":t,"expires_at":t+90,"request_json":r.to_string()})}
fn local_confirmation(c:&ReviewCandidate)->OperatorConfirmation{OperatorConfirmation{digest:c.digest().unwrap(),confirmed_at:now().unwrap()}}
#[test]fn additive_scope_generation_retains_old_root_and_queue_only(){
 let(t,routes,old,mut q)=setup();
 let original=t.0.join("project");let added=t.0.join("coldwatch");fs::DirBuilder::new().mode(0o700).create(&added).unwrap();
 let old_rule=json!({"alias":"fixture-root","path":original,"virtual_root":"/root/projects/fixture-root","profile_digests":["a".repeat(64)]});
 let new_rule=json!({"alias":"coldwatch","path":added,"virtual_root":"/root/projects/Freezer-Monitor","profile_digests":["a".repeat(64)]});
 let root_file=t.0.join("new-roots.json");write(&root_file,&json!({"schema_version":1,"roots":[old_rule.clone(),new_rule.clone()]}));
 let candidate=RootPolicy::load_private(&root_file).unwrap();
 assert!(old.verify_single_additive_root(&candidate,"coldwatch",&added,"/root/projects/Freezer-Monitor",&"a".repeat(64)).is_ok());
 assert!(old.verify_single_additive_root(&candidate,"coldwatch",&added,"/root/projects/Freezer-Monitor",&"b".repeat(64)).is_err());
 let mut altered=old_rule.clone();altered["profile_digests"]=json!(["b".repeat(64)]);
 fs::write(&root_file,serde_json::to_vec(&json!({"schema_version":1,"roots":[altered,new_rule.clone()]})).unwrap()).unwrap();
 let changed=RootPolicy::load_private(&root_file).unwrap();
 assert!(old.verify_single_additive_root(&changed,"coldwatch",&added,"/root/projects/Freezer-Monitor",&"a".repeat(64)).is_err());
 let mut overlap=new_rule.clone();overlap["path"]=json!(original.join("trial"));
 fs::write(&root_file,serde_json::to_vec(&json!({"schema_version":1,"roots":[old_rule,overlap]})).unwrap()).unwrap();
 assert!(RootPolicy::load_private(&root_file).is_err());
 let request=t.0.join("retained-approval.json");write(&request,&manifest(Protocol::Chatgpt,"retained-owner-read-01",json!({"action":"read_file","path":"demo.txt"})));
 let reviewed=q.review_file(&request).unwrap();let proof=q.approve_local(&reviewed,local_confirmation(&reviewed)).unwrap();
 let retained=ApprovalReadSnapshot::open(&t.0.join("rust-prod-review-fixture"),&routes,&old).unwrap();
 assert!(retained.retained_generation().is_err(),"live approvals cannot pass retention preflight");
 q.reserve_for_future_dispatch(&proof).unwrap();let (before,reserved)=retained.retained_generation().unwrap();
 assert_eq!(reserved.len(),1);assert_eq!(reserved[0].proof_digest(),proof.proof_digest());assert_eq!(before.reserved_approvals,1);
 assert!(ApprovalReadSnapshot::open(&t.0.join("rust-prod-review-fixture"),&routes,&candidate).is_err(),"old queue cannot be reopened as a new policy");
 assert_eq!(retained.retained_generation().unwrap().0,before);assert!(matches!(q.lookup(Protocol::Chatgpt,CHAT,&proof.request().id),Err(Error::Consumed)));
 let (witness,mut ids)=retained.retained_identity_set().unwrap();assert_eq!(witness,before);assert!(ids.request_ids.contains(&proof.request().id));
 assert!(ids.grant_ids.contains(proof.grant_id()));
 // A proposal that never reached any prior approval or global gate still
 // cannot be approved in the new queue after retiring its inbox identity.
 ids.request_ids.insert("retired-inbox-only-01".into());
 let active_path=t.0.join("rust-prod-review-generation-fixture");ApprovalQueue::create_generation_candidate(&active_path,&routes,&candidate).unwrap();
 assert!(ApprovalQueue::open(&active_path,&routes,&candidate).is_err(),"ordinary manual/standing API must not open generation queue");
 // Isolated guard fixture, no actual generation approval policy attached.
 let mut active=ApprovalQueue::open_inner(&active_path,&routes,&candidate).unwrap();active.install_retired_identity_guard(ids).unwrap();
 let same=active.review_file(&request).unwrap();assert!(matches!(active.approve_local(&same,local_confirmation(&same)),Err(Error::Conflict)));
 let inbox=t.0.join("inbox-approval.json");write(&inbox,&manifest(Protocol::Chatgpt,"retired-inbox-only-01",json!({"action":"read_file","path":"demo.txt"})));
 let attempted=active.review_file(&inbox).unwrap();assert!(matches!(active.approve_local(&attempted,local_confirmation(&attempted)),Err(Error::Conflict)));
 let new=t.0.join("fresh-approval.json");let mut reused_grant=manifest(Protocol::Chatgpt,"new-request-01",json!({"action":"read_file","path":"demo.txt"}));reused_grant["grant_id"]=json!(proof.grant_id());write(&new,&reused_grant);
 let attempted=active.review_file(&new).unwrap();assert!(matches!(active.approve_local(&attempted,local_confirmation(&attempted)),Err(Error::Conflict)));
 let independent=t.0.join("independent-approval.json");write(&independent,&manifest(Protocol::Chatgpt,"new-independent-01",json!({"action":"read_file","path":"demo.txt"})));
 let independent=active.review_file(&independent).unwrap();assert!(active.approve_local(&independent,local_confirmation(&independent)).is_ok());
 assert_eq!(retained.retained_generation().unwrap().0,before);

}
#[test]fn exact_review_both_providers_and_no_replay_after_restart(){let(t,routes,p,mut q)=setup();for provider in [Protocol::Chatgpt,Protocol::Gemini]{let id=if provider==Protocol::Chatgpt{"owner-read-chat-001"}else{"owner-read-gem-002"};let path=t.0.join(format!("{id}.json"));write(&path,&manifest(provider,id,json!({"action":"read_file","path":"/root/projects/fixture-root/demo.txt"})));let c=q.review_file(&path).unwrap();assert!(c.review_text().unwrap().contains("NO EXECUTION"));assert!(matches!(q.lookup(provider,routes.doc_for(provider),id),Err(Error::Missing)));let proof=q.approve_local(&c,local_confirmation(&c)).unwrap();assert_eq!(proof.request().id,id);assert_eq!(proof.target_relative(),Some("demo.txt"));assert_eq!(q.lookup(provider,routes.doc_for(provider),id).unwrap().proof_digest(),proof.proof_digest());assert!(matches!(q.approve_local(&c,local_confirmation(&c)),Err(Error::Conflict)));q.reserve_for_future_dispatch(&proof).unwrap();assert!(matches!(q.reserve_for_future_dispatch(&proof),Err(Error::Consumed)));drop(q);let deadline=std::time::Instant::now()+Duration::from_secs(1);q=loop{match ApprovalQueue::open(&t.0.join("rust-prod-review-fixture"),&routes,&p){Ok(v)=>break v,Err(Error::Busy) if std::time::Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(5)),Err(e)=>panic!("reopen: {e:?}")}};assert!(matches!(q.lookup(provider,routes.doc_for(provider),id),Err(Error::Consumed)));}}
#[test]fn changed_file_wrong_confirmation_root_profile_and_foreground_refused(){let(t,_routes,_p,mut q)=setup();let path=t.0.join("request.json");let m=manifest(Protocol::Chatgpt,"owner-change-001",json!({"action":"read_file","path":"demo.txt"}));write(&path,&m);let c=q.review_file(&path).unwrap();let mut changed=m.clone();changed["grant_id"]=json!("different-grant-id");fs::write(&path,serde_json::to_vec(&changed).unwrap()).unwrap();assert!(matches!(q.approve_local(&c,local_confirmation(&c)),Err(Error::Confirmation)));fs::write(&path,serde_json::to_vec(&m).unwrap()).unwrap();let c=q.review_file(&path).unwrap();assert!(matches!(q.approve_local(&c,OperatorConfirmation{digest:"f".repeat(64),confirmed_at:now().unwrap()}),Err(Error::Confirmation)));let outside=t.0.join("outside.txt");fs::write(&outside,"synthetic").unwrap();std::os::unix::fs::symlink(&outside,t.0.join("project/link.txt")).unwrap();for action in [json!({"action":"read_file","path":"link.txt"}),json!({"action":"read_file","path":"/root/projects/another-project/demo.txt"}),json!({"action":"read_file","path":"../outside.txt"}),json!({"action":"run","script":"printf held","cwd":"trial","device_requirement":"awake","timeout_seconds":5}),json!({"action":"run","script":"printf held","cwd":"trial","timeout_seconds":90})]{let x=manifest(Protocol::Chatgpt,"owner-bad-001",action);fs::write(&path,serde_json::to_vec(&x).unwrap()).unwrap();assert!(q.review_file(&path).is_err());}let mut run=manifest(Protocol::Chatgpt,"owner-profile-001",json!({"action":"run","script":"printf fixture-only","cwd":"trial","timeout_seconds":5}));run["profile_digest"]=json!("b".repeat(64));fs::write(&path,serde_json::to_vec(&run).unwrap()).unwrap();assert!(matches!(q.review_file(&path),Err(Error::Unsupported)));run["profile_digest"]=json!("a".repeat(64));fs::write(&path,serde_json::to_vec(&run).unwrap()).unwrap();let c=q.review_file(&path).unwrap();let proof=q.approve_local(&c,local_confirmation(&c)).unwrap();assert_eq!(proof.profile_digest(),Some("a".repeat(64).as_str()));assert_eq!(proof.target_relative(),Some("trial"));}
#[test]fn expiry_owner_private_files_and_root_identity(){let(t,routes,p,mut q)=setup();let path=t.0.join("expired.json");let mut m=manifest(Protocol::Chatgpt,"owner-expired-01",json!({"action":"read_file","path":"demo.txt"}));let n=now().unwrap();m["issued_at"]=json!(n-20);m["expires_at"]=json!(n-1);write(&path,&m);assert!(matches!(q.review_file(&path),Err(Error::Expired)));fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();assert!(matches!(q.review_file(&path),Err(Error::LocalFile)));assert!(matches!(ApprovalQueue::open(&t.0.join("rust-prod-review-fixture"),&routes,&p),Err(Error::Busy)));let path=t.0.join("valid.json");write(&path,&manifest(Protocol::Chatgpt,"owner-root-move-001",json!({"action":"read_file","path":"demo.txt"})));let c=q.review_file(&path).unwrap();let proof=q.approve_local(&c,local_confirmation(&c)).unwrap();fs::rename(t.0.join("project"),t.0.join("moved")).unwrap();assert!(matches!(q.lookup(Protocol::Chatgpt,CHAT,&proof.request().id),Err(Error::Root)));}
#[test]fn explicit_local_routes_no_fake_approval_doc_and_context_scope(){let(t,_old,_p,q)=setup();let path=t.0.join("local-routes.json");let raw=json!({"schema_version":1,"mode":"owner_local_only","chat_doc":CHAT,"gemini_doc":GEM});write(&path,&raw);let routes=LocalReviewRoutes::load_private(&path).unwrap();assert_eq!(routes.doc_for(Protocol::Gemini),GEM);assert_eq!(routes.route_digest(),LocalReviewRoutes::new(CHAT,GEM).unwrap().route_digest());let mut wrong=raw.clone();wrong["approval_doc"]=json!("synthetic-invalid-approval-route");fs::write(&path,serde_json::to_vec(&wrong).unwrap()).unwrap();assert!(matches!(LocalReviewRoutes::load_private(&path),Err(Error::Route)));assert!(matches!(LocalReviewRoutes::new(CHAT,CHAT),Err(Error::Route)));let path=t.0.join("scope.json");write(&path,&manifest(Protocol::Chatgpt,"owner-context-001",json!({"action":"context_snapshot","project":"fixture-root","goal":"synthetic local review"})));assert!(q.review_file(&path).is_ok());for action in [json!({"action":"list_files","path":"/root/projects/fixture-root"}),json!({"action":"context_overview","root":"/root/projects/fixture-root"}),json!({"action":"read_result","source_id":"previous-example-001"}),json!({"action":"find_result","source_id":"previous-example-001","query":"sample"})]{fs::write(&path,serde_json::to_vec(&manifest(Protocol::Chatgpt,"owner-review-scope-01",action)).unwrap()).unwrap();assert!(q.review_file(&path).is_ok());}}
#[test]fn noninteractive_confirmation_refused(){let(t,_r,_p,q)=setup();let path=t.0.join("request.json");write(&path,&manifest(Protocol::Chatgpt,"owner-tty-001",json!({"action":"read_file","path":"demo.txt"})));let c=q.review_file(&path).unwrap();if !std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){assert!(matches!(confirm_local_tty(&c),Err(Error::Confirmation)));}}
#[test]fn pending_remote_manifest_is_not_approval_and_exact_batch_scope(){
 let(t,routes,_p,mut q)=setup();let p=Protocol::Chatgpt;
 let request=extended::parse_extended_request(p,&json!({"id":"remote-proposal-one","action":"read_file","path":"demo.txt"}).to_string()).unwrap();
 let batch=q.prepare_remote_review_batch(p,"fixture-root",None,&[request.clone()]).unwrap();assert_eq!(batch.candidates().len(),1);assert!(batch.candidates()[0].review_text().unwrap().contains("remote-proposal-one"));assert!(matches!(q.lookup(p,routes.doc_for(p),&request.id),Err(Error::Missing)));
 assert!(q.prepare_remote_review_batch(p,"unknown-root",None,&[request.clone()]).is_err());assert!(q.prepare_remote_review_batch(Protocol::Gemini,"fixture-root",None,&[request.clone()]).is_err());assert!(q.prepare_remote_review_batch(p,"fixture-root",None,&[request.clone(),request.clone()]).is_err());
 let proof=q.approve_local(&batch.candidates()[0],local_confirmation(&batch.candidates()[0])).unwrap();assert_eq!(proof.request(),&request);let draft=batch.dir.clone();drop(batch);assert!(!draft.exists());assert!(q.prepare_remote_review_batch(p,"fixture-root",None,&[request]).is_err());
 let script=extended::parse_extended_request(p,&json!({"id":"remote-script-proposal","action":"run","script":"printf test","cwd":"trial","timeout_seconds":5}).to_string()).unwrap();assert!(q.prepare_remote_review_batch(p,"fixture-root",None,&[script.clone()]).is_err());let d="a".repeat(64);let batch=q.prepare_remote_review_batch(p,"fixture-root",Some(&d),&[script]).unwrap();assert_eq!(batch.candidates()[0].binding.profile_digest.as_deref(),Some(d.as_str()));drop(batch);drop(t);
}
#[test]fn standing_scope_only_exact_read_templates_and_no_replay(){
 let(t,routes,policy,mut q)=setup();
 let path=t.0.join("standing.json");let n=now().unwrap();
 let file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:n,expires_at:n+3600,rules:vec![StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:None,request:json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":2})}]};
 write(&path,&serde_json::to_value(file).unwrap());let auth=StandingAuthorization::load(&path,&routes,&policy).unwrap();
 let req=|p,v:serde_json::Value|extended::parse_extended_request(p,&v.to_string()).unwrap();
 let exact=req(Protocol::Chatgpt,json!({"id":"auto-exact-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2}));
 assert!(q.approve_standing(&auth,&exact).unwrap()); assert!(!q.approve_standing(&auth,&exact).unwrap());
 let proof=q.lookup(Protocol::Chatgpt,CHAT,&exact.id).unwrap();assert!(proof.grant_id().starts_with("policy-"));assert!(proof.expires_at()-proof.issued_at()<=60);
 for (provider,v) in [(Protocol::Gemini,json!({"id":"auto-foreign-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2})),(Protocol::Chatgpt,json!({"id":"auto-changed-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":3})),(Protocol::Chatgpt,json!({"id":"manual-exact-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2})),(Protocol::Chatgpt,json!({"id":"auto-script-001","action":"run","script":"printf test","cwd":"trial","timeout_seconds":5}))] {
  assert!(!q.approve_standing(&auth,&req(provider,v)).unwrap());
 }
 fs::remove_file(&path).unwrap();
 let fresh=req(Protocol::Chatgpt,json!({"id":"auto-revoked-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2}));
 assert!(q.approve_standing(&auth,&fresh).is_err());
}
#[test]fn standing_policy_refuses_script_and_expired_scope(){
 let(t,routes,policy,_q)=setup();let n=now().unwrap();let path=t.0.join("standing.json");
 let mut file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:n,expires_at:n+3600,rules:vec![StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:None,request:json!({"action":"run","script":"printf test","cwd":"trial","timeout_seconds":5})}]};
 write(&path,&serde_json::to_value(&file).unwrap());assert!(StandingAuthorization::load(&path,&routes,&policy).is_err());
 file.rules[0].request=json!({"action":"read_file","path":"demo.txt"});file.issued_at=n-10;file.expires_at=n-1;
 fs::write(&path,serde_json::to_vec(&file).unwrap()).unwrap();assert!(StandingAuthorization::load(&path,&routes,&policy).is_err());
}

#[test]fn standing_command_requires_exact_profiled_recipe(){
 let(t,routes,policy,mut q)=setup();let n=now().unwrap();let path=t.0.join("standing.json");
 let file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:n,expires_at:n+3600,rules:vec![StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:Some("a".repeat(64)),request:json!({"action":"run","script":"printf test","cwd":"trial","timeout_seconds":5})}]};
 write(&path,&serde_json::to_value(file).unwrap());let auth=StandingAuthorization::load(&path,&routes,&policy).unwrap();
 let p=Protocol::Chatgpt;
 let exact=extended::parse_extended_request(p,&json!({"id":"auto-pinned-script-001","action":"run","script":"printf test","cwd":"trial","timeout_seconds":5}).to_string()).unwrap();
 assert!(q.approve_standing(&auth,&exact).unwrap());assert_eq!(q.lookup(p,CHAT,&exact.id).unwrap().profile_digest(),Some("a".repeat(64).as_str()));
 let other=extended::parse_extended_request(p,&json!({"id":"auto-other-script-001","action":"run","script":"printf different","cwd":"trial","timeout_seconds":5}).to_string()).unwrap();
 assert!(!q.approve_standing(&auth,&other).unwrap());
}

#[test]fn physical_root_rejects_hidden_writable_and_symlink_paths(){
 let(t,_routes,_policy,_q)=setup();
 // A private visible fixture path is intentional. The tablet test harness
 // must use a nonhidden TMPDIR rather than weakening production path policy.
 let safe=t.0.join("visible-project");fs::DirBuilder::new().mode(0o700).create(&safe).unwrap();
 let hidden=t.0.join(".local");fs::DirBuilder::new().mode(0o700).create(&hidden).unwrap();
 let nested=hidden.join("visible-project");fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
 let alias=t.0.join("symlink-project");std::os::unix::fs::symlink(&safe,&alias).unwrap();
 let file=t.0.join("test-roots.json");
 let input=|path:&Path|json!({"schema_version":1,"roots":[{"alias":"test-root","path":path,"virtual_root":"/root/projects/test-root","profile_digests":[]} ]});
 write(&file,&input(&safe));assert!(RootPolicy::load_private(&file).is_ok());
 for invalid in [&nested,&alias]{fs::write(&file,serde_json::to_vec(&input(invalid)).unwrap()).unwrap();assert!(matches!(RootPolicy::load_private(&file),Err(Error::Root)));}
 fs::set_permissions(&safe,fs::Permissions::from_mode(0o770)).unwrap();
 fs::write(&file,serde_json::to_vec(&input(&safe)).unwrap()).unwrap();assert!(matches!(RootPolicy::load_private(&file),Err(Error::Root)));
}
#[test]fn native_exact_local_review_only_with_profile_and_no_replay(){
 let(t,routes,policy,mut q)=setup();let p=Protocol::Chatgpt;let digest="a".repeat(64);
 let action=json!({"action":"run_rust","artifact":"fixture-native","artifact_sha256":"b".repeat(64),"argv_json":"[\"example\"]","cwd":"/root/projects/fixture-root/trial","timeout_seconds":5});
 let mut m=manifest(p,"native-review-001",action.clone());let r=extended::parse_extended_request(p,m["request_json"].as_str().unwrap()).unwrap();
 assert!(q.prepare_remote_review_batch(p,"fixture-root",None,&[r.clone()]).is_err());
 assert!(q.prepare_remote_review_batch(p,"fixture-root",Some(&"c".repeat(64)),&[r.clone()]).is_err());
 assert!(q.prepare_remote_review_batch(Protocol::Gemini,"fixture-root",Some(&digest),&[r.clone()]).is_err());
 assert!(q.prepare_review_batch(p,"fixture-root",Some(&digest),&[r.clone()],Some(&digest),false).is_err());
 let batch=q.prepare_remote_review_batch(p,"fixture-root",Some(&digest),&[r.clone()]).unwrap();let candidate=&batch.candidates()[0];
 assert!(matches!(q.lookup(p,CHAT,&r.id),Err(Error::Missing)));
 assert_eq!(candidate.binding.target_relative.as_deref(),Some("trial"));
 assert!(candidate.review_text().unwrap().contains(&"b".repeat(64)));
 let proof=q.approve_local(candidate,local_confirmation(candidate)).unwrap();
 assert_eq!(proof.global_binding(&crate::global_admission::Scope::new("native-test-epoch",CHAT,GEM).unwrap()).unwrap().action,"run_rust");
 assert!(q.approve_local(candidate,local_confirmation(candidate)).is_err());q.reserve_for_future_dispatch(&proof).unwrap();
 assert!(matches!(q.lookup(p,CHAT,&r.id),Err(Error::Consumed)));
 drop(batch);drop(q);let mut q=ApprovalQueue::open(&t.0.join("rust-prod-review-fixture"),&routes,&policy).unwrap();
 assert!(matches!(q.lookup(p,CHAT,&r.id),Err(Error::Consumed)));
 let reserved=q.lookup_reserved(p,CHAT,&r.id).unwrap();assert_eq!(reserved.request(),&r);
 let path=t.0.join("native-review.json");m["profile_digest"]=json!(digest);m["grant_id"]=json!("policy-native-001");write(&path,&m);
 assert!(q.review_file(&path).is_err());
 let pth=t.0.join("native-standing.json");let n=now().unwrap();
 let file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:n,expires_at:n+3600,rules:vec![StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:Some("a".repeat(64)),request:action}]};
 write(&pth,&serde_json::to_value(file).unwrap());assert!(StandingAuthorization::load(&pth,&routes,&policy).is_err());
}

#[test]fn direct_adapter_reuses_exact_standing_and_manual_review_without_new_authority(){
 let(t,routes,policy,mut q)=setup();let p=Protocol::Chatgpt;let profile="a".repeat(64);
 let request=|p,v:serde_json::Value|extended::parse_review_transport_request(p,&v.to_string()).unwrap();
 assert_eq!(policy.direct_transport_roots().unwrap(),vec![("fixture-root".into(),vec![profile.clone()])]);
 let exact=request(p,json!({"id":"auto-direct-read-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2}));
 let path=t.0.join("standing-direct.json");let n=now().unwrap();
 let file=StandingFile{schema_version:1,route_digest:routes.route_digest().into(),root_digest:policy.digest().into(),issued_at:n,expires_at:n+3600,rules:vec![
   StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:None,request:json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":2})},
   StandingRule{provider:"chatgpt".into(),root_alias:"fixture-root".into(),profile_digest:Some(profile.clone()),request:json!({"action":"run","script":"printf fixture","cwd":"trial","timeout_seconds":5})}
 ]};
 write(&path,&serde_json::to_value(file).unwrap());let standing=StandingAuthorization::load(&path,&routes,&policy).unwrap();
 assert!(policy.validate_direct_request(&exact,"fixture-root",None).is_ok());
 assert!(policy.validate_direct_request(&exact,"fixture-root",Some(&profile)).is_err());
 assert!(q.approve_direct_standing(None,None,&exact,"fixture-root",None).is_ok_and(|v|!v));
 assert!(matches!(q.lookup(p,CHAT,&exact.id),Err(Error::Missing)));
 assert!(q.approve_direct_standing(Some(&standing),None,&exact,"unknown-root",None).is_err());
 assert!(q.approve_direct_standing(Some(&standing),None,&exact,"fixture-root",Some(&profile)).is_err());
 let foreign=request(Protocol::Gemini,json!({"id":"auto-direct-other-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":2}));
 let changed=request(p,json!({"id":"auto-direct-changed-001","action":"read_file","path":"demo.txt","start_line":1,"line_count":3}));
 for r in [&foreign,&changed]{assert!(!q.approve_direct_standing(Some(&standing),None,r,"fixture-root",None).unwrap());assert!(matches!(q.lookup(r.protocol,routes.doc_for(r.protocol),&r.id),Err(Error::Missing)));}
 assert!(q.approve_direct_standing(Some(&standing),None,&exact,"fixture-root",None).unwrap());
 let proof=q.lookup(p,CHAT,&exact.id).unwrap();
 assert!(proof.matches_direct_scope(&exact,&routes,&policy,"fixture-root",None));
 assert!(!proof.matches_direct_scope(&changed,&routes,&policy,"fixture-root",None));
 assert!(!proof.matches_direct_scope(&exact,&routes,&policy,"fixture-root",Some(&profile)));
 assert!(!q.approve_direct_standing(Some(&standing),None,&exact,"fixture-root",None).unwrap());

 let run=request(p,json!({"id":"auto-direct-run-001","action":"run","script":"printf fixture","cwd":"trial","timeout_seconds":5}));
 assert!(policy.validate_direct_request(&run,"fixture-root",None).is_err());
 assert!(q.approve_direct_standing(Some(&standing),None,&run,"fixture-root",Some(&profile)).unwrap());
 let proof=q.lookup(p,CHAT,&run.id).unwrap();assert!(proof.matches_direct_scope(&run,&routes,&policy,"fixture-root",Some(&profile)));

 let native=request(p,json!({"id":"auto-direct-native-001","action":"run_rust","artifact":"fixture-native","artifact_sha256":"b".repeat(64),"argv_json":"[\"fixture\"]","cwd":"/root/projects/fixture-root/trial","timeout_seconds":5}));
 assert!(!q.approve_direct_standing(Some(&standing),None,&native,"fixture-root",Some(&profile)).unwrap());
 let batch=q.prepare_direct_review(&native,"fixture-root",Some(&profile),None).unwrap();
 assert!(matches!(q.lookup(p,CHAT,&native.id),Err(Error::Missing)));
 let proof=q.approve_local(&batch.candidates()[0],local_confirmation(&batch.candidates()[0])).unwrap();
 assert!(proof.matches_direct_scope(&native,&routes,&policy,"fixture-root",Some(&profile)));
 assert!(!proof.grant_id().starts_with("policy-"));
 drop(batch);
 let unsupported=request(p,json!({"id":"direct-unsupported-001","action":"context_snapshot","project":"fixture-root","goal":"test"}));
 assert!(policy.validate_direct_request(&unsupported,"fixture-root",None).is_err());
 assert!(q.prepare_direct_review(&unsupported,"fixture-root",None,None).is_err());

 // Status-only lookup is not target access, and should not require the file
 // to survive after an authorized execution. New submissions still must pass
 // the same live target checks before review/dispatch.
 fs::remove_file(t.0.join("project/demo.txt")).unwrap();
 assert!(policy.validate_direct_status_scope(&exact,"fixture-root",None).is_ok());
 assert!(policy.validate_direct_request(&exact,"fixture-root",None).is_err());
 let missing=request(p,json!({"id":"direct-future-file-001","action":"read_file","path":"not-present.txt"}));
 assert!(policy.validate_direct_status_scope(&missing,"fixture-root",None).is_ok());
 assert!(policy.validate_direct_request(&missing,"fixture-root",None).is_err());
 for path in ["/root/projects/another-project/outside.txt","../outside.txt","private/.secret","./demo.txt","credentials.json","bad//path","deceptive\u{202e}.txt"]{
  let raw=json!({"id":"direct-lexical-refusal-001","action":"read_file","path":path}).to_string();
  if let Ok(r)=extended::parse_review_transport_request(p,&raw){assert!(policy.validate_direct_status_scope(&r,"fixture-root",None).is_err(),"lexical scope should refuse {path}");}
 }
 let outside=request(p,json!({"id":"direct-outside-command-001","action":"run","script":"printf test","cwd":"/root/projects/another-project","timeout_seconds":5}));
 assert!(policy.validate_direct_status_scope(&outside,"fixture-root",Some(&profile)).is_err());
}
#[test]fn direct_registered_manual_and_standing_selectors_use_existing_exact_registry(){
 let(t,routes,policy,mut q)=setup();let p=Protocol::Chatgpt;let profile="a".repeat(64);
 let n=now().unwrap();let mut rules=vec![];
 let request=|p,v:serde_json::Value|extended::parse_review_transport_request(p,&v.to_string()).unwrap();
 for (recipe_id,standing) in [("fixture-manual-selector",false),("fixture-standing-selector",true)]{
  let path=t.0.join(format!("{recipe_id}.json"));write(&path,&json!({"schema_version":1,"recipe_id":recipe_id,"profile_digest":profile,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let recipe=crate::installed_recipes::OwnerRecipe::load_private(&path).unwrap();
  rules.push(json!({"provider":"chatgpt","recipe_id":recipe_id,"recipe_digest":recipe.digest(),"recipe_file":path,"root_alias":"fixture-root","profile_digest":profile,"standing":standing}));
 }
 let path=t.0.join("direct-registry.json");write(&path,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+3600,"rules":rules}));
 let registry=crate::installed_recipes::RegisteredRegistry::load(&path,&routes,&policy).unwrap();
 let manual=request(p,json!({"id":"auto-direct-reg-manual-001","action":"run_registered","recipe_id":rules[0]["recipe_id"],"recipe_digest":rules[0]["recipe_digest"],"device_requirement":"background"}));
 assert!(!q.approve_direct_standing(None,Some(&registry),&manual,"fixture-root",Some(&profile)).unwrap());
 assert!(q.prepare_direct_review(&manual,"fixture-root",Some(&profile),None).is_err());
 assert!(q.prepare_direct_review(&manual,"fixture-root",None,Some(&registry)).is_err());
 let batch=q.prepare_direct_review(&manual,"fixture-root",Some(&profile),Some(&registry)).unwrap();
 assert!(matches!(q.lookup(p,CHAT,&manual.id),Err(Error::Missing)));
 let approved=q.approve_local(&batch.candidates()[0],local_confirmation(&batch.candidates()[0])).unwrap();
 assert!(approved.matches_direct_scope(&manual,&routes,&policy,"fixture-root",Some(&profile)));
 assert!(approved.registered_registry_digest().is_none());assert!(registry.recipe_for_proof(&approved,&routes,&policy).is_ok());drop(batch);
 let automatic=request(p,json!({"id":"auto-direct-reg-standing-001","action":"run_registered","recipe_id":rules[1]["recipe_id"],"recipe_digest":rules[1]["recipe_digest"],"device_requirement":"background"}));
 assert!(q.approve_direct_standing(None,Some(&registry),&automatic,"fixture-root",Some(&profile)).unwrap());
 let approved=q.lookup(p,CHAT,&automatic.id).unwrap();assert_eq!(approved.registered_registry_digest(),Some(registry.digest()));
 assert!(registry.recipe_for_proof(&approved,&routes,&policy).is_ok());
 let changed=request(p,json!({"id":"auto-direct-reg-changed-001","action":"run_registered","recipe_id":rules[1]["recipe_id"],"recipe_digest":"f".repeat(64),"device_requirement":"background"}));
 assert!(!q.approve_direct_standing(None,Some(&registry),&changed,"fixture-root",Some(&profile)).unwrap());
 assert!(q.prepare_direct_review(&changed,"fixture-root",Some(&profile),Some(&registry)).is_err());
 fs::remove_file(&path).unwrap();let new=request(p,json!({"id":"auto-direct-reg-revoked-001","action":"run_registered","recipe_id":rules[1]["recipe_id"],"recipe_digest":rules[1]["recipe_digest"],"device_requirement":"background"}));
 assert!(q.approve_direct_standing(None,Some(&registry),&new,"fixture-root",Some(&profile)).is_err());
}

#[test]fn status_reader_proves_exact_state_while_exclusive_worker_lock_is_held(){
 let(t,routes,policy,mut q)=setup();let p=Protocol::Chatgpt;let id="status-local-001";
 let draft=t.0.join("status-request.json");write(&draft,&manifest(p,id,json!({"action":"read_file","path":"demo.txt"})));
 let candidate=q.review_file(&draft).unwrap();let proof=q.approve_local(&candidate,local_confirmation(&candidate)).unwrap();
 let root=t.0.join("rust-prod-review-fixture");
 assert!(matches!(ApprovalQueue::open(&root,&routes,&policy),Err(Error::Busy)));
 // A deliberately older stored floor proves status lookup does not advance it.
 q.conn.execute("UPDATE identity SET clock_floor=0",[]).unwrap();
 let rt=routes.clone();let pl=policy.clone();let rp=root.clone();
 let approved=std::thread::spawn(move ||{
  let reader=ApprovalReadSnapshot::open(&rp,&rt,&pl).unwrap();
  assert!(reader.lookup_any(p,CHAT,"status-missing").unwrap().is_none());
  assert!(matches!(reader.lookup_any(p,GEM,id),Err(Error::Route)));
  let v=reader.lookup_any(p,CHAT,id).unwrap().unwrap();
  assert!(reader.verify_reserved(&v).is_err());v
 }).join().unwrap();
 assert_eq!(approved.proof_digest(),proof.proof_digest());
 assert_eq!(q.conn.query_row("SELECT clock_floor FROM identity",[],|r|r.get::<_,u64>(0)).unwrap(),0);
 q.reserve_for_future_dispatch(&proof).unwrap();
 q.conn.execute("UPDATE identity SET clock_floor=0",[]).unwrap();
 let rp=root.clone();let rt=routes.clone();let pl=policy.clone();
 let reserved=std::thread::spawn(move ||{
  let reader=ApprovalReadSnapshot::open(&rp,&rt,&pl).unwrap();
  let v=reader.lookup_any(p,CHAT,id).unwrap().unwrap();
  reader.verify_reserved(&v).unwrap();v
 }).join().unwrap();
 assert_eq!(reserved.proof_digest(),proof.proof_digest());
 assert_eq!(q.conn.query_row("SELECT clock_floor FROM identity",[],|r|r.get::<_,u64>(0)).unwrap(),0);
 let reader=ApprovalReadSnapshot::open(&root,&routes,&policy).unwrap();
 let mut altered=reserved.clone();altered.nonce="0".repeat(64);
 assert!(matches!(reader.verify_reserved(&altered),Err(Error::Conflict)));
 q.conn.execute("UPDATE approvals SET proof_digest=?1 WHERE id=?2",params!["0".repeat(64),id]).unwrap();
 assert!(matches!(reader.lookup_any(p,CHAT,id),Err(Error::Conflict)));
 q.conn.execute("UPDATE approvals SET proof_digest=?1 WHERE id=?2",params![reserved.proof_digest(),id]).unwrap();
 q.conn.execute("UPDATE identity SET clock_floor=?1",[now().unwrap()+60]).unwrap();
 assert!(matches!(reader.lookup_any(p,CHAT,id),Err(Error::ClockRollback)));
}

}
