//! Owner-local installed tool recipe registry. Remote requests may only
//! select exact recipe IDs/digests; no remote code, program path, argv, cwd,
//! environment, approval or dynamic executable upload.
use crate::{protocol::valid_id,runtime_profile::{self,ProfileRunner,ToolRequest,ToolReceipt,Error}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::path::{Path,PathBuf};
type Result<T>=runtime_profile::Result<T>;
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Recipe{schema_version:u32,recipe_id:String,profile_digest:String,tool:String,argv:Vec<String>,cwd:String,timeout_seconds:u64,#[serde(default,skip_serializing_if="Option::is_none")] native_fs:Option<NativeSelector>,#[serde(default,skip_serializing_if="Option::is_none")] checkpoint:Option<CheckpointBinding>}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeSelector{pub native_policy_sha256:String,pub action:crate::production_native_fs::wire::Action}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct CheckpointBinding{manifest_file:PathBuf,manifest_sha256:String,lock_file:PathBuf,task:crate::checkpoint_guard::FixedTask}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecipeSelector{pub id:String,pub recipe_id:String,pub recipe_digest:String}
fn digest_ok(d:&str)->bool{d.len()==64&&d.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
impl RecipeSelector{
 pub fn parse(raw:&str)->Result<Self>{
  if raw.len()>1024{return Err(Error::Capacity)}
  let s:Self=serde_json::from_str(raw).map_err(|_|Error::InvalidRequest)?;
  if !valid_id(&s.id)||!valid_id(&s.recipe_id)||!digest_ok(&s.recipe_digest){return Err(Error::InvalidRequest)}
  Ok(s)
 }
}
impl Recipe{
 fn request(&self,id:&str)->Result<ToolRequest>{
  if self.native_fs.is_some()||!valid_id(&self.recipe_id){return Err(Error::InvalidRequest)}
  match (self.schema_version,&self.checkpoint){(1,None)=>{},(2,Some(c))=>{
   if !digest_ok(&c.manifest_sha256)||!c.manifest_file.is_absolute()||!c.lock_file.is_absolute()||self.tool!=c.task.tool()||self.cwd!=c.task.cwd()||self.argv!=c.task.literal_argv()||self.timeout_seconds!=c.task.timeout_secs(){return Err(Error::InvalidRequest)}
  },_=>return Err(Error::InvalidRequest)}
  let r=ToolRequest{id:id.into(),profile_digest:self.profile_digest.clone(),tool:self.tool.clone(),args:self.argv.clone(),cwd:self.cwd.clone(),timeout_seconds:self.timeout_seconds};
  r.fingerprint()?;Ok(r)
 }
 fn digest(&self)->Result<String>{
  let mut h=Sha256::new();
  if let Some(n)=&self.native_fs{
   if self.schema_version!=3||self.checkpoint.is_some()||!valid_id(&self.recipe_id)||!digest_ok(&self.profile_digest)||!digest_ok(&n.native_policy_sha256)||!n.action.valid()||self.tool!="native-fs"||!self.argv.is_empty()||self.cwd!="."||self.timeout_seconds!=10{return Err(Error::InvalidRequest)}
   h.update(b"owner-native-fs-selector-v1\n");
  }else{self.request("recipe-template-check")?;h.update(if self.schema_version==1{b"owner-installed-recipe-v1\n"}else{b"owner-installed-recipe-v2\n"});}
  h.update(serde_json::to_vec(self).map_err(|_|Error::InvalidRequest)?);Ok(format!("{:x}",h.finalize()))
 }
}
/// File is authored independently by the owner and stored under private local
/// directory. Never create or edit this file from requested Doc content.
pub struct OwnerRecipe{path:PathBuf,initial:Recipe,digest:String}
/// Exact scoped local binding stored as a domain-separated fingerprint in the
/// ProfileRunner journal. Future global production grant must independently
/// persist this value before making it executable; this module is local only.
#[derive(Clone,Debug,Serialize,Eq,PartialEq)]
pub struct ScopedRecipeBinding{request_id:String,recipe_digest:String,scope_digest:String,grant_id:String}
impl ScopedRecipeBinding{pub fn scope_digest(&self)->&str{&self.scope_digest}pub fn grant_id(&self)->&str{&self.grant_id}}
pub(crate) fn native_selector_digest(recipe_id:&str,profile:&str,native:NativeSelector)->Result<String>{
 Recipe{schema_version:3,recipe_id:recipe_id.into(),profile_digest:profile.into(),tool:"native-fs".into(),argv:vec![],cwd:".".into(),timeout_seconds:10,native_fs:Some(native),checkpoint:None}.digest()
}
impl OwnerRecipe{
 pub fn load_private(path:&Path)->Result<Self>{
  let bytes=runtime_profile::read_owner_recipe(path)?;
  let recipe:Recipe=serde_json::from_slice(&bytes).map_err(|_|Error::InvalidRequest)?;
  let digest=recipe.digest()?;Ok(Self{path:path.into(),initial:recipe,digest})
 }
 pub fn digest(&self)->&str{&self.digest}
 pub fn selector(&self,id:&str)->Result<RecipeSelector>{
  let s=RecipeSelector{id:id.into(),recipe_id:self.initial.recipe_id.clone(),recipe_digest:self.digest.clone()};
  RecipeSelector::parse(&serde_json::to_string(&s).map_err(|_|Error::InvalidRequest)?)
 }
 fn bind(&self,s:&RecipeSelector)->Result<ToolRequest>{
  let live=Self::load_private(&self.path)?;
  if live.initial!=self.initial||live.digest!=self.digest||s.recipe_id!=self.initial.recipe_id||s.recipe_digest!=self.digest{return Err(Error::GrantMismatch)}
  self.initial.request(&s.id)
 }
 /// A dedicated native selector has no installed ToolRequest. Scope and
 /// action are owner-local data; normal recipe execution rejects it.
 pub(crate) fn native_selector(&self,s:&RecipeSelector)->Result<Option<NativeSelector>>{
  let live=Self::load_private(&self.path)?;
  if live.initial!=self.initial||live.digest!=self.digest||self.selector(&s.id)?!=*s{return Err(Error::GrantMismatch)}
  Ok(self.initial.native_fs.clone())
 }
 fn checked_checkpoint(&self,request:&ToolRequest,cwd:&std::fs::File)->Result<Option<crate::checkpoint_guard::CheckedCheckpoint>>{
  let Some(c)=&self.initial.checkpoint else{return Ok(None)};
  let m=crate::checkpoint_guard::CheckpointManifest::read_owner_manifest(&c.manifest_file,&c.manifest_sha256).map_err(|_|Error::Changed)?;
  if &m.task_request(&request.id,&c.task).map_err(|_|Error::GrantMismatch)?!=request{return Err(Error::GrantMismatch)}
  let guard=m.lock_and_verify_task(&c.lock_file,&c.task).map_err(|_|Error::Changed)?;
  guard.verify_pinned_cwd(cwd).map_err(|_|Error::Changed)?;
  Ok(Some(guard))
 }
 fn require_unbound_v1(&self)->Result<()>{if self.initial.checkpoint.is_some(){Err(Error::GrantMismatch)}else{Ok(())}}
 /// Owner-local explicit review of this request+recipe only. The existing
 /// runtime journal persists domain-separated recipe grants and claims once.
 pub fn approve_local(&self,runner:&mut ProfileRunner,grant:&str,s:&RecipeSelector,expires:u64)->Result<()>{
  self.require_unbound_v1()?;
  runner.approve_recipe_local(grant,&self.bind(s)?,expires,&self.digest)
 }
 pub fn approve_scoped_local(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,grant:&str,s:&RecipeSelector,expires:u64)->Result<ScopedRecipeBinding>{
  self.require_unbound_v1()?;
  let request=self.bind(s)?;let scope=runner.scoped_recipe_binding(policy,alias)?;
  runner.approve_scoped_recipe(grant,&request,expires,&self.digest,&scope)?;
  Ok(ScopedRecipeBinding{request_id:s.id.clone(),recipe_digest:self.digest.clone(),scope_digest:scope,grant_id:grant.into()})
 }
 fn verify_scope(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<(ToolRequest,String)>{
  let request=self.bind(s)?;let scope=runner.scoped_recipe_binding(policy,alias)?;
  if b.request_id!=s.id||b.recipe_digest!=self.digest||b.scope_digest!=scope||!valid_id(&b.grant_id){return Err(Error::GrantMismatch)}
  Ok((request,scope))
 }
 pub(crate) fn prepare_scoped_fixture(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,grant:&str,s:&RecipeSelector,expires:u64)->Result<ScopedRecipeBinding>{
  self.require_unbound_v1()?;
  let request=self.bind(s)?;let scope=runner.scoped_recipe_binding(policy,alias)?;
  match runner.verify_scoped_recipe_approved(doc,grant,&request,&self.digest,&scope,expires){
   Ok(())=>{},
   Err(Error::MissingApproval)=>runner.approve_scoped_recipe(grant,&request,expires,&self.digest,&scope)?,
   Err(e)=>return Err(e),
  }
  let binding=ScopedRecipeBinding{request_id:s.id.clone(),recipe_digest:self.digest.clone(),scope_digest:scope,grant_id:grant.into()};
  self.verify_scoped_ready(runner,policy,alias,doc,s,&binding,expires)?;Ok(binding)
 }
 pub(crate) fn verify_scoped_ready(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding,expires:u64)->Result<()>{
  self.require_unbound_v1()?;
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.verify_scoped_recipe_approved(doc,&b.grant_id,&request,&self.digest,&scope,expires)
 }
 pub fn execute_scoped_local(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  self.require_unbound_v1()?;
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.execute_scoped_recipe(doc,&b.grant_id,&request,&self.digest,&scope)
 }
 pub fn verify_scoped_terminal(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  self.require_unbound_v1()?;
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.verify_scoped_recipe_terminal(doc,&b.grant_id,&request,&self.digest,&scope)
 }
 /// Distinct production scope: exact already-enrolled physical root and
 /// the reviewed recipe's relative cwd. No policy roots are added.
 pub(crate) fn prepare_scoped_production(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,grant:&str,s:&RecipeSelector,expires:u64)->Result<ScopedRecipeBinding>{
  let request=self.bind(s)?;let(scope,cwd)=runner.production_recipe_scope(policy,alias,&request)?;
  let _checkpoint=self.checked_checkpoint(&request,&cwd)?;
  match runner.verify_scoped_recipe_approved(doc,grant,&request,&self.digest,&scope,expires){
   Ok(())=>{},
   Err(Error::MissingApproval)=>runner.approve_production_recipe(grant,&request,expires,&self.digest,&scope,cwd)?,
   Err(e)=>return Err(e),
  }
  let binding=ScopedRecipeBinding{request_id:s.id.clone(),recipe_digest:self.digest.clone(),scope_digest:scope,grant_id:grant.into()};
  drop(_checkpoint);self.verify_production_ready(runner,policy,alias,doc,s,&binding,expires)?;Ok(binding)
 }
 pub(crate) fn verify_production_ready(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding,expires:u64)->Result<()>{
  let request=self.bind(s)?;let(scope,cwd)=runner.production_recipe_scope(policy,alias,&request)?;
  let _checkpoint=self.checked_checkpoint(&request,&cwd)?;
  if b.request_id!=s.id||b.recipe_digest!=self.digest||b.scope_digest!=scope||!valid_id(&b.grant_id){return Err(Error::GrantMismatch)}
  runner.verify_scoped_recipe_approved(doc,&b.grant_id,&request,&self.digest,&scope,expires)
 }
 pub(crate) fn verify_production_unused(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,grant:&str,scope_digest:&str,expires:u64)->Result<()>{
  let request=self.bind(s)?;let(scope,_)=runner.production_recipe_scope(policy,alias,&request)?;
  if scope!=scope_digest||!valid_id(grant){return Err(Error::GrantMismatch)}
  runner.verify_scoped_recipe_unused(doc,grant,&request,&self.digest,&scope,expires)
 }
 pub(crate) fn execute_production_local(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  let request=self.bind(s)?;let(scope,cwd)=runner.production_recipe_scope(policy,alias,&request)?;
  if b.request_id!=s.id||b.recipe_digest!=self.digest||b.scope_digest!=scope||!valid_id(&b.grant_id){return Err(Error::GrantMismatch)}
  match self.checked_checkpoint(&request,&cwd)?{Some(guard)=>runner.execute_checkpoint_production_recipe(doc,&b.grant_id,&request,&self.digest,&scope,cwd,&guard),None=>runner.execute_production_recipe(doc,&b.grant_id,&request,&self.digest,&scope,cwd)}
 }
 /// Receipt-only; a revocation after legitimate dispatch cannot invalidate
 /// a durable terminal receipt. Never use this method for execution.
 pub(crate) fn verify_production_terminal(&self,runner:&ProfileRunner,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  if self.selector(&s.id)?!=*s||b.request_id!=s.id||b.recipe_digest!=self.digest{return Err(Error::GrantMismatch)}
  runner.verify_scoped_recipe_terminal(doc,&b.grant_id,&self.initial.request(&s.id)?,&self.digest,&b.scope_digest)
 }
 pub fn execute_local(&self,runner:&mut ProfileRunner,doc:&str,s:&RecipeSelector)->Result<ToolReceipt>{
  self.require_unbound_v1()?;
  runner.execute_recipe_local(doc,&self.bind(s)?,&self.digest)
 }
}
/// Explicitly local owner-authored registry. It may authorize an exact
/// immutable recipe selector for either provider, not arbitrary argv or cwd.
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredRule{
 pub provider:String,pub recipe_id:String,pub recipe_digest:String,pub recipe_file:PathBuf,
 pub root_alias:String,pub profile_digest:String,pub standing:bool
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct RegistryInput{schema_version:u32,duration_hours:u64,rules:Vec<RegisteredRule>}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
struct RegistryFile{schema_version:u32,route_digest:String,root_policy_digest:String,issued_at:u64,expires_at:u64,rules:Vec<RegisteredRule>}
#[derive(Clone)]
pub struct RegisteredRegistry{path:PathBuf,file:RegistryFile,digest:String}
impl RegisteredRule{
 fn protocol(&self)->Result<crate::protocol::Protocol>{match self.provider.as_str(){"chatgpt"=>Ok(crate::protocol::Protocol::Chatgpt),"gemini"=>Ok(crate::protocol::Protocol::Gemini),_=>Err(Error::InvalidRequest)}}
 fn load_recipe(&self)->Result<OwnerRecipe>{
  let r=OwnerRecipe::load_private(&self.recipe_file)?;
  if r.digest!=self.recipe_digest||r.initial.recipe_id!=self.recipe_id||r.initial.profile_digest!=self.profile_digest||r.initial.timeout_seconds>60{return Err(Error::GrantMismatch)}
  Ok(r)
 }
}
/// Exact fixed metadata and checkpoint-bound tasks for the two real tablet
/// checkouts. No tool name, cwd, argv or physical root from transport input.
pub const COLDWATCH_SUCCESSOR_IDS:[&str;8]=["coldwatch-capture-head","coldwatch-capture-status","coldwatch-spatial-head","coldwatch-spatial-status","coldwatch-spatial-files","coldwatch-spatial-unit-tests","coldwatch-spatial-model-tests","coldwatch-spatial-vite-bundle"];
pub fn coldwatch_successor_recipe(id:&str)->Option<(&'static str,&'static str,Vec<String>,String,u64,Option<crate::checkpoint_guard::FixedTask>)>{
 use crate::checkpoint_guard::FixedTask;
 let head=vec!["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"];
 let status=vec!["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"];
 let (alias,argv,ttl,task)=match id{
 "coldwatch-capture-head"=>("coldwatch-capture",head,5,None),
 "coldwatch-capture-status"=>("coldwatch-capture",status,10,None),
 "coldwatch-spatial-head"=>("coldwatch-spatial",vec![],5,Some(FixedTask::GitHead)),
 "coldwatch-spatial-status"=>("coldwatch-spatial",vec![],10,Some(FixedTask::GitStatus)),
 "coldwatch-spatial-files"=>("coldwatch-spatial",vec![],5,Some(FixedTask::GitFiles)),
 "coldwatch-spatial-unit-tests"=>("coldwatch-spatial",vec![],30,Some(FixedTask::UnitTests)),
 "coldwatch-spatial-model-tests"=>("coldwatch-spatial",vec![],45,Some(FixedTask::ModelTests)),
 "coldwatch-spatial-vite-bundle"=>("coldwatch-spatial",vec![],55,Some(FixedTask::ViteBundle)),
 _=>return None};
 if let Some(t)=task{Some((alias,t.tool(),t.literal_argv(),t.cwd().into(),t.timeout_secs(),Some(t)))}
 else{Some((alias,"git",argv.into_iter().map(str::to_owned).collect(),".".into(),ttl,None))}
}
fn verify_successor_rule(rule:&RegisteredRule,policy:&crate::production_review::RootPolicy)->Result<Option<CheckpointBinding>>{
 let (alias,tool,args,cwd,ttl,task)=coldwatch_successor_recipe(&rule.recipe_id).ok_or(Error::GrantMismatch)?;
 if rule.provider!="chatgpt"||rule.root_alias!=alias||!rule.standing{return Err(Error::GrantMismatch)}
 let recipe=rule.load_recipe()?;
 if recipe.initial.tool!=tool||recipe.initial.argv!=args||recipe.initial.cwd!=cwd||recipe.initial.timeout_seconds!=ttl{return Err(Error::GrantMismatch)}
 match (task,&recipe.initial.checkpoint){
 (None,None)=>Ok(None),
 (Some(t),Some(c)) if c.task==t=>{
  let m=crate::checkpoint_guard::CheckpointManifest::read_owner_manifest(&c.manifest_file,&c.manifest_sha256).map_err(|_|Error::Changed)?;
  if m.profile_digest()!=rule.profile_digest||m.task_request("successor-checkpoint",&t).map_err(|_|Error::GrantMismatch)?!=recipe.initial.request("successor-checkpoint")?{return Err(Error::GrantMismatch)}
  policy.recipe_workspace_binding(alias,m.workspace(),&rule.profile_digest).map_err(|_|Error::GrantMismatch)?;
  Ok(Some(c.clone()))
 },_=>Err(Error::GrantMismatch)}
}
impl RegisteredRegistry{
 fn validate(file:&RegistryFile,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<()>{
  let now=runtime_profile::unix_now()?;
  if file.schema_version!=1||file.route_digest!=routes.route_digest()||file.root_policy_digest!=policy.digest()||
      file.issued_at>now||file.expires_at<=now||file.expires_at.checked_sub(file.issued_at).is_none_or(|n|n>7*86400)||
      !(1..=16).contains(&file.rules.len()){return Err(Error::InvalidRequest)}
  let mut seen=std::collections::BTreeSet::new();
  for r in &file.rules{
   r.protocol()?;
   if !valid_id(&r.recipe_id)||!valid_id(&r.root_alias)||!digest_ok(&r.recipe_digest)||!digest_ok(&r.profile_digest)||
      !r.recipe_file.is_absolute()||!seen.insert((r.provider.clone(),r.recipe_id.clone())){return Err(Error::InvalidRequest)}
  }
  Ok(())
 }
 pub fn load(path:&Path,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<Self>{
  let raw=runtime_profile::read_owner_recipe(path)?;
  let file=serde_json::from_slice(&raw).map_err(|_|Error::InvalidRequest)?;
  Self::validate(&file,routes,policy)?;
  Ok(Self{path:path.into(),file,digest:format!("{:x}",Sha256::digest(&raw))})
 }
 pub fn digest(&self)->&str{&self.digest}
 /// A renewal candidate is never executable merely because it was staged.
 /// Preserve byte-equivalent exact rules and provider/profile/root identities,
 /// with new issuance/expiry only, and never overwrite the old registry.
 pub fn verify_same_rights_renewal(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,expiry:u64)->Result<()>{
  self.exact_live(routes,policy)?;candidate.exact_live(routes,policy)?;
  if self.path==candidate.path||self.digest==candidate.digest||candidate.file.expires_at!=expiry||expiry<=self.file.expires_at||candidate.file.issued_at<self.file.issued_at||self.file.rules!=candidate.file.rules{return Err(Error::GrantMismatch)}
  for rule in &candidate.file.rules{rule.load_recipe()?;policy.recipe_production_root(&rule.root_alias,&rule.profile_digest).map_err(|_|Error::GrantMismatch)?;}Ok(())
 }
 pub fn stage_same_rights_renewal(&self,destination:&Path,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,issued:u64,expiry:u64)->Result<String>{
  use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::{MetadataExt,OpenOptionsExt}};
  self.exact_live(routes,policy)?;let n=runtime_profile::unix_now()?;
  if issued>n||n.saturating_sub(issued)>300||expiry<=self.file.expires_at||expiry<=n||expiry.checked_sub(issued).is_none_or(|v|v>7*86400)||destination==self.path{return Err(Error::GrantMismatch)}
  let parent=destination.parent().ok_or(Error::UnsafePath)?;let m=fs::symlink_metadata(parent).map_err(|_|Error::UnsafePath)?;
  if !destination.is_absolute()||parent.canonicalize().map_err(|_|Error::UnsafePath)?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err(Error::UnsafePath)}
  let mut file=self.file.clone();file.issued_at=issued;file.expires_at=expiry;Self::validate(&file,routes,policy)?;
  for r in &file.rules{r.load_recipe()?;policy.recipe_production_root(&r.root_alias,&r.profile_digest).map_err(|_|Error::GrantMismatch)?;}
  let raw=serde_json::to_vec(&file).map_err(|_|Error::InvalidRequest)?;
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(destination).map_err(|_|Error::UnsafeState)?;
  f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let candidate=Self::load(destination,routes,policy)?;self.verify_same_rights_renewal(&candidate,routes,policy,expiry)?;Ok(candidate.digest)
 }
 /// Preflight only: immutable existing scope, exact new three read-only
 /// Coldwatch selectors and no implicit extension of existing grant expiry.
 pub fn verify_coldwatch_successor(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,
 old_policy:&crate::production_review::RootPolicy,new_policy:&crate::production_review::RootPolicy)->Result<(String,String)>{
 self.exact_live(routes,old_policy)?;candidate.exact_live(routes,new_policy)?;
 if candidate.file.expires_at>self.file.expires_at||candidate.file.rules.len()!=self.file.rules.len()+COLDWATCH_SUCCESSOR_IDS.len()||candidate.digest==self.digest{return Err(Error::GrantMismatch)}
 for old in &self.file.rules{old.load_recipe()?;if !candidate.file.rules.contains(old){return Err(Error::GrantMismatch)}}
 let existing=self.file.rules.iter().find(|r|r.provider=="chatgpt"&&r.recipe_id=="registered-git-version").ok_or(Error::GrantMismatch)?;
 let profile=&existing.profile_digest;
 let root_digest=old_policy.verify_coldwatch_successor_roots(new_policy,profile).map_err(|_|Error::GrantMismatch)?;
 let added=candidate.file.rules.iter().filter(|r|!self.file.rules.contains(r)).collect::<Vec<_>>();
 let mut checkpoint:Option<(PathBuf,String,PathBuf)>=None;
 for id in COLDWATCH_SUCCESSOR_IDS{
  let rule=added.iter().find(|r|r.recipe_id==id).ok_or(Error::GrantMismatch)?;
  if &rule.profile_digest!=profile{return Err(Error::GrantMismatch)}
  if let Some(c)=verify_successor_rule(rule,new_policy)?{
   let binding=(c.manifest_file,c.manifest_sha256,c.lock_file);
   if checkpoint.as_ref().is_some_and(|old|old!=&binding){return Err(Error::GrantMismatch)}
   checkpoint=Some(binding);
  }
 }
 checkpoint.ok_or(Error::GrantMismatch)?;
 // This structural generation witness must remain usable for historical
 // receipt recovery even when a later execution detects changed source.
 // Full byte verification is required in owner-local staging and execution.
 Ok((profile.clone(),root_digest))
 }
 /// A fresh profile generation may preserve recipe semantics, never old
 /// executable grants. Each provider retains its own exact prior selector.
 /// Historical files remain untouched; owner separately verifies new binaries.
 pub fn verify_coldwatch_successor_profile_refresh(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,
 old_policy:&crate::production_review::RootPolicy,new_policy:&crate::production_review::RootPolicy)->Result<(String,String)>{
  self.exact_live(routes,old_policy)?;candidate.exact_live(routes,new_policy)?;
  if candidate.file.expires_at>self.file.expires_at||self.file.rules.len()!=2||candidate.file.rules.len()!=self.file.rules.len()+COLDWATCH_SUCCESSOR_IDS.len()||candidate.digest==self.digest{return Err(Error::GrantMismatch)}
  let mut map=std::collections::BTreeMap::new();let mut providers=std::collections::BTreeSet::new();let mut chat=None;
  for old in &self.file.rules{
   if old.recipe_id!="registered-git-version"||!providers.insert(old.provider.clone()){return Err(Error::GrantMismatch)}
   let next=candidate.file.rules.iter().find(|r|r.provider==old.provider&&r.recipe_id==old.recipe_id).ok_or(Error::GrantMismatch)?;
   if next.root_alias!=old.root_alias||next.standing!=old.standing||map.insert(old.profile_digest.clone(),next.profile_digest.clone()).is_some_and(|existing|existing!=next.profile_digest){return Err(Error::GrantMismatch)}
   if next.profile_digest==old.profile_digest {if next!=old{return Err(Error::GrantMismatch)}}else if next.recipe_file==old.recipe_file||next.recipe_digest==old.recipe_digest{return Err(Error::GrantMismatch)}
   let mut prior_recipe=old.load_recipe()?.initial;let next_recipe=next.load_recipe()?.initial;
   prior_recipe.profile_digest=next.profile_digest.clone();if prior_recipe!=next_recipe{return Err(Error::GrantMismatch)}
   if old.provider=="chatgpt"{chat=Some(next.profile_digest.clone())}
  }
  if !map.iter().any(|(a,b)|a!=b)||providers!=["chatgpt".to_owned(),"gemini".to_owned()].into_iter().collect(){return Err(Error::GrantMismatch)}
  let profile=chat.ok_or(Error::GrantMismatch)?;let root_digest=old_policy.verify_coldwatch_profile_refresh_roots(new_policy,&map,&profile).map_err(|_|Error::GrantMismatch)?;
  let mut checkpoint:Option<(PathBuf,String,PathBuf)>=None;
  for id in COLDWATCH_SUCCESSOR_IDS{
   let rule=candidate.file.rules.iter().find(|r|r.recipe_id==id).ok_or(Error::GrantMismatch)?;
   if rule.profile_digest!=profile{return Err(Error::GrantMismatch)}
   if let Some(c)=verify_successor_rule(rule,new_policy)?{let b=(c.manifest_file,c.manifest_sha256,c.lock_file);if checkpoint.as_ref().is_some_and(|old|old!=&b){return Err(Error::GrantMismatch)}checkpoint=Some(b);}
  }
  checkpoint.ok_or(Error::GrantMismatch)?;Ok((profile,root_digest))
 }
 /// Select only either previously supported metadata migration or the exact
 /// two-root successor; this is structural validation, never authorization.
 pub(crate) fn generation_delta(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,old_policy:&crate::production_review::RootPolicy,new_policy:&crate::production_review::RootPolicy)->Result<(String,Vec<&'static str>)>{
 if candidate.file.rules.len()==self.file.rules.len()+COLDWATCH_SUCCESSOR_IDS.len(){
  let(_,root)=if self.file.rules.iter().all(|r|candidate.file.rules.contains(r)){self.verify_coldwatch_successor(candidate,routes,old_policy,new_policy)?}else{self.verify_coldwatch_successor_profile_refresh(candidate,routes,old_policy,new_policy)?};
  return Ok((root,COLDWATCH_SUCCESSOR_IDS.to_vec()))
 }
 let profile=self.verify_additive_coldwatch(candidate,routes,old_policy,new_policy)?;
 let root=old_policy.verify_single_additive_root(new_policy,"coldwatch",Path::new("/root/projects/Freezer-Monitor"),"/root/projects/Freezer-Monitor",&profile).map_err(|_|Error::GrantMismatch)?;
 Ok((root,vec!["coldwatch-git-head","coldwatch-git-status","coldwatch-spatial-tracked-files"]))
 }
 pub(crate) fn verify_additive_coldwatch(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,
  old_policy:&crate::production_review::RootPolicy,new_policy:&crate::production_review::RootPolicy)->Result<String>{
  self.exact_live(routes,old_policy)?;candidate.exact_live(routes,new_policy)?;
  if candidate.file.expires_at>self.file.expires_at||candidate.file.rules.len()!=self.file.rules.len()+3||candidate.digest==self.digest{return Err(Error::GrantMismatch)}
  for previous in &self.file.rules{
   previous.load_recipe()?;
   if !candidate.file.rules.contains(previous){return Err(Error::GrantMismatch)}
  }
  let existing=self.file.rules.iter().find(|r|r.provider=="chatgpt"&&r.recipe_id=="registered-git-version").ok_or(Error::GrantMismatch)?;
  let added=candidate.file.rules.iter().filter(|r|!self.file.rules.contains(r)).collect::<Vec<_>>();
  if added.len()!=3{return Err(Error::GrantMismatch)}
  for rule in added{
   if rule.provider!="chatgpt"||rule.root_alias!="coldwatch"||rule.profile_digest!=existing.profile_digest||!rule.standing{return Err(Error::GrantMismatch)}
   let recipe=rule.load_recipe()?;
   let (argv,timeout):(&[&str],u64)=match rule.recipe_id.as_str(){
    "coldwatch-git-head"=>(&["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"],5),
    "coldwatch-git-status"=>(&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"],10),
    "coldwatch-spatial-tracked-files"=>(&["--no-optional-locks","--no-pager","ls-files","--","webapp/coldwatch/spatial"],5),
    _=>return Err(Error::GrantMismatch)
   };
   if recipe.initial.tool!="git"||recipe.initial.cwd!="."||recipe.initial.timeout_seconds!=timeout||recipe.initial.argv.iter().map(String::as_str).ne(argv.iter().copied()){return Err(Error::GrantMismatch)}
  }
  Ok(existing.profile_digest.clone())
 }
 fn exact_live(&self,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<()>{
  let live=Self::load(&self.path,routes,policy)?;
  if live.digest!=self.digest||live.file!=self.file{return Err(Error::GrantMismatch)}
  Ok(())
 }
 fn scope(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<Option<RegisteredRule>>{
  use crate::protocol::extended::{self,ExtendedAction,DeviceRequirement};
  self.exact_live(routes,policy)?;
  if r.device_requirement!=DeviceRequirement::Background||extended::parse_review_transport_request(r.protocol,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?!=*r{return Err(Error::InvalidRequest)}
  let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Ok(None)};
  let Some(rule)=self.file.rules.iter().find(|v|v.protocol().ok()==Some(r.protocol)&&v.recipe_id==*recipe_id&&v.recipe_digest==*recipe_digest)else{return Ok(None)};
  rule.load_recipe()?;
  policy.recipe_production_root(&rule.root_alias,&rule.profile_digest).map_err(|_|Error::GrantMismatch)?;
  Ok(Some(rule.clone()))
 }
 pub fn standing_scope(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<Option<RegisteredRule>>{
  if !r.id.starts_with("auto-"){return Ok(None)}
  Ok(self.scope(r,routes,policy)?.filter(|v|v.standing))
 }
 /// Existing owner registry scope for a direct TRANSPORT proposal. This
 /// does not require standing=true because an exact local-TTY approval may
 /// authorize an already enrolled non-standing selector. No grant is minted.
 pub(crate) fn direct_scope(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<Option<RegisteredRule>>{
  self.scope(r,routes,policy)
 }
 /// Direct transport deliberately accepts only the existing harmless Git version rule.
 /// A recipe name alone is not authorization: inspect the installed exact recipe.
 pub(crate) fn https_git_scope(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<RegisteredRule>{
  let rule=self.standing_scope(r,routes,policy)?.ok_or(Error::GrantMismatch)?;
  let recipe=rule.load_recipe()?;
  if rule.recipe_id!="registered-git-version"||recipe.initial.tool!="git"||recipe.initial.argv!=vec!["--version".to_owned()]||recipe.initial.cwd!="."||recipe.initial.timeout_seconds!=5{return Err(Error::GrantMismatch)}
  Ok(rule)
 }
 pub(crate) fn https_git_enrollment(&self,p:crate::protocol::Protocol,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,profile_parent:&Path)->Result<RegisteredRule>{
  self.exact_live(routes,policy)?;
  let rule=self.file.rules.iter().find(|r|r.protocol().ok()==Some(p)&&r.recipe_id=="registered-git-version").ok_or(Error::GrantMismatch)?;
  let name=if p==crate::protocol::Protocol::Chatgpt{"chatgpt"}else{"gemini"};
  let req=crate::protocol::extended::parse_review_transport_request(p,&serde_json::json!({"id":"auto-https-enrollment-check","action":"run_registered","recipe_id":rule.recipe_id,"recipe_digest":rule.recipe_digest,"device_requirement":"background"}).to_string()).map_err(|_|Error::InvalidRequest)?;
  let checked=self.https_git_scope(&req,routes,policy)?;
  let recipe=checked.load_recipe()?;
  let runner=ProfileRunner::open(&profile_parent.join(format!("rust-runtime-{name}")),routes.doc_for(p),&checked.profile_digest)?;
  runner.production_recipe_scope(policy,&checked.root_alias,&recipe.initial.request("https-enrollment-check")?)?;
  runner.verify_reviewed_tool_hash("git")?;
  Ok(checked)
 }

 /// Existing registry rule plus the exact installed reviewed Git executable.
 /// The caller must independently verify additive candidate registry scope.
 /// Exact native typed selector scope candidate; no changes to existing
 /// registry or profile; no new roots, no arbitrary remote action parameters.
 pub fn verify_additive_native_selectors(&self,candidate:&Self,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<Vec<String>>{
  self.exact_live(routes,policy)?;candidate.exact_live(routes,policy)?;
  if candidate.file.expires_at>self.file.expires_at||candidate.file.rules.len()!=self.file.rules.len()+3||candidate.digest==self.digest{return Err(Error::GrantMismatch)}
  for previous in &self.file.rules{previous.load_recipe()?;if !candidate.file.rules.contains(previous){return Err(Error::GrantMismatch)}}
  let added=candidate.file.rules.iter().filter(|r|!self.file.rules.contains(r)).collect::<Vec<_>>();
  let mut policy_sha=None;let mut ids=Vec::new();
  for (id,operation) in [("native-fs-read-fixture",crate::production_native_fs::wire::Operation::NativeRead),("native-fs-list-fixture",crate::production_native_fs::wire::Operation::NativeList),("native-fs-create-fixture",crate::production_native_fs::wire::Operation::NativeCreateNew)]{
   let rule=added.iter().find(|r|r.recipe_id==id).ok_or(Error::GrantMismatch)?;
   let recipe=rule.load_recipe()?;let native=recipe.initial.native_fs.as_ref().ok_or(Error::GrantMismatch)?;
   if rule.provider!="chatgpt"||rule.root_alias!="fixture-root"||!rule.standing||native.action.operation()!=operation{return Err(Error::GrantMismatch)}
   let prior=self.file.rules.iter().find(|r|r.provider==rule.provider&&r.root_alias==rule.root_alias&&r.profile_digest==rule.profile_digest).ok_or(Error::GrantMismatch)?;
   prior.load_recipe()?;
   if policy_sha.as_ref().is_some_and(|x|x!=&native.native_policy_sha256){return Err(Error::GrantMismatch)}policy_sha=Some(native.native_policy_sha256.clone());
   policy.recipe_production_root(&rule.root_alias,&rule.profile_digest).map_err(|_|Error::GrantMismatch)?;
   ids.push(id.into());
  }
  Ok(ids)
 }
 pub(crate) fn native_transport_enrollment(&self,id:&str,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,profile_parent:&Path,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<RegisteredRule>{
  self.exact_live(routes,policy)?;
  if !matches!(id,"native-fs-read-fixture"|"native-fs-list-fixture"|"native-fs-create-fixture"){return Err(Error::GrantMismatch)}
  let rule=self.file.rules.iter().find(|r|r.provider=="chatgpt"&&r.recipe_id==id&&r.root_alias=="fixture-root"&&r.standing).ok_or(Error::GrantMismatch)?;
  let recipe=rule.load_recipe()?;let native=recipe.initial.native_fs.as_ref().ok_or(Error::GrantMismatch)?;
  let runner=ProfileRunner::open(&profile_parent.join("rust-runtime-chatgpt"),routes.doc_for(crate::protocol::Protocol::Chatgpt),&rule.profile_digest)?;
  runner.reviewed_profile()?.verify_identities()?;
  policy.recipe_production_root(&rule.root_alias,&rule.profile_digest).map_err(|_|Error::GrantMismatch)?;
  issuer.verify_enrollment(&rule.root_alias,routes.route_digest(),policy.digest(),native).map_err(|_|Error::GrantMismatch)?;
  Ok(rule.clone())
 }
 pub(crate) fn https_generation_enrollment(&self,p:crate::protocol::Protocol,recipe_id:&str,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,profile_parent:&Path)->Result<RegisteredRule>{
  self.exact_live(routes,policy)?;
  if COLDWATCH_SUCCESSOR_IDS.contains(&recipe_id){
   if p!=crate::protocol::Protocol::Chatgpt{return Err(Error::GrantMismatch)}
   let rule=self.file.rules.iter().find(|r|r.protocol().ok()==Some(p)&&r.recipe_id==recipe_id).ok_or(Error::GrantMismatch)?;
   verify_successor_rule(rule,policy)?;
   let recipe=rule.load_recipe()?;
   let runner=ProfileRunner::open(&profile_parent.join("rust-runtime-chatgpt"),routes.doc_for(p),&rule.profile_digest)?;
   runner.production_recipe_scope(policy,&rule.root_alias,&recipe.initial.request("successor-enrollment-check")?)?;
   runner.verify_reviewed_tool_hash(&recipe.initial.tool)?;
   return Ok(rule.clone())
  }
  if !matches!(recipe_id,"registered-git-version"|"coldwatch-git-head"|"coldwatch-git-status"|"coldwatch-spatial-tracked-files"){return Err(Error::GrantMismatch)}
  if recipe_id=="registered-git-version"{return self.https_git_enrollment(p,routes,policy,profile_parent)}
  if p!=crate::protocol::Protocol::Chatgpt{return Err(Error::GrantMismatch)}
  let rule=self.file.rules.iter().find(|r|r.protocol().ok()==Some(p)&&r.recipe_id==recipe_id).ok_or(Error::GrantMismatch)?;
  let req=crate::protocol::extended::parse_review_transport_request(p,&serde_json::json!({"id":"auto-https-enrollment-check","action":"run_registered","recipe_id":rule.recipe_id,"recipe_digest":rule.recipe_digest,"device_requirement":"background"}).to_string()).map_err(|_|Error::InvalidRequest)?;
  let checked=self.standing_scope(&req,routes,policy)?.ok_or(Error::GrantMismatch)?;
  let recipe=checked.load_recipe()?;
  let (argv,timeout):(&[&str],u64)=match recipe_id{
   "coldwatch-git-head"=>(&["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"],5),
   "coldwatch-git-status"=>(&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"],10),
   "coldwatch-spatial-tracked-files"=>(&["--no-optional-locks","--no-pager","ls-files","--","webapp/coldwatch/spatial"],5),
   _=>return Err(Error::GrantMismatch)
  };
  if checked.root_alias!="coldwatch"||recipe.initial.tool!="git"||recipe.initial.cwd!="."||recipe.initial.timeout_seconds!=timeout||recipe.initial.argv.iter().map(String::as_str).ne(argv.iter().copied()){return Err(Error::GrantMismatch)}
  let runner=ProfileRunner::open(&profile_parent.join("rust-runtime-chatgpt"),routes.doc_for(p),&checked.profile_digest)?;
  runner.production_recipe_scope(policy,&checked.root_alias,&recipe.initial.request("https-enrollment-check")?)?;
  runner.verify_reviewed_tool_hash("git")?;
  Ok(checked)
 }
 pub(crate) fn https_expiry(&self)->u64{self.file.expires_at}
 pub(crate) fn recipe_for_proof(&self,proof:&crate::production_review::BackgroundProof,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy)->Result<OwnerRecipe>{
  let r=proof.request();
  let rule=self.scope(r,routes,policy)?.ok_or(Error::GrantMismatch)?;
  if proof.doc_id()!=routes.doc_for(r.protocol)||proof.root_policy_digest()!=policy.digest()||
      proof.root_alias()!=rule.root_alias||proof.profile_digest()!=Some(rule.profile_digest.as_str())||
      proof.registered_registry_digest().is_some_and(|d|d!=self.digest||!rule.standing||!r.id.starts_with("auto-"))||
      proof.grant_id().starts_with("registered-")!=proof.registered_registry_digest().is_some(){return Err(Error::GrantMismatch)}
  rule.load_recipe()
 }
 /// Resume only an already locally enrolled exact Git-version fixture
 /// scope, without granting new authority or changing its expiry.
 pub fn existing_git_version_templates(&self,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,profile_parent:&Path,alias:&str)->Result<Vec<serde_json::Value>>{
  self.exact_live(routes,policy)?;
  if self.file.rules.len()!=2{return Err(Error::GrantMismatch)}
  let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|Error::Storage)?;
  let nonce=nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
  let mut templates=Vec::new();
  for provider in [crate::protocol::Protocol::Chatgpt,crate::protocol::Protocol::Gemini]{
   let name=if provider==crate::protocol::Protocol::Chatgpt{"chatgpt"}else{"gemini"};
   let rule=self.file.rules.iter().find(|r|r.protocol().ok()==Some(provider)).ok_or(Error::GrantMismatch)?;
   let recipe=rule.load_recipe()?;
   if !rule.standing||rule.root_alias!=alias||rule.recipe_id!="registered-git-version"||recipe.initial.tool!="git"||
      recipe.initial.argv!=vec!["--version".to_owned()]||recipe.initial.cwd!="."||recipe.initial.timeout_seconds!=5{return Err(Error::GrantMismatch)}
   let runner=ProfileRunner::open(&profile_parent.join(format!("rust-runtime-{name}")),routes.doc_for(provider),&rule.profile_digest)?;
   runner.production_recipe_scope(policy,alias,&recipe.initial.request("recipe-reuse-check")?)?;
   runner.verify_reviewed_tool_hash("git")?;
   templates.push(serde_json::json!({"provider":name,"request":{"id":format!("auto-registered-git-{name}-{}", &nonce[..12]),"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe.digest(),"device_requirement":"background"}}));
  }
  Ok(templates)
 }
 /// Owner-selected private input; validates and shows exact executable
 /// aliases, arguments, cwd, timeout and local root before one TTY consent.
 /// Never reads an input from Docs or changes the existing root policy.
 pub fn enroll(input:&Path,destination:&Path,routes:&crate::production_review::LocalReviewRoutes,policy:&crate::production_review::RootPolicy,profile_parent:&Path)->Result<()>{
  use std::{fs::{File,OpenOptions},io::{self,Write,BufRead,Read,IsTerminal},os::unix::fs::{MetadataExt,OpenOptionsExt}};
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::InvalidRequest)}
  let raw=runtime_profile::read_owner_recipe(input)?;
  let i:RegistryInput=serde_json::from_slice(&raw).map_err(|_|Error::InvalidRequest)?;
  if i.schema_version!=1||!(1..=168).contains(&i.duration_hours){return Err(Error::InvalidRequest)}
  let now=runtime_profile::unix_now()?;
  let file=RegistryFile{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:policy.digest().into(),issued_at:now,expires_at:now+i.duration_hours*3600,rules:i.rules};
  Self::validate(&file,routes,policy)?;
  let validate=||->Result<Vec<serde_json::Value>>{
   let mut review=Vec::new();
   for rule in &file.rules{
    let recipe=rule.load_recipe()?;
    let provider=rule.protocol()?;
    let runner=ProfileRunner::open(&profile_parent.join(if provider==crate::protocol::Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"}),routes.doc_for(provider),&rule.profile_digest)?;
    runner.production_recipe_scope(policy,&rule.root_alias,&recipe.initial.request("recipe-enrollment-check")?)?;
    runner.verify_reviewed_tool_hash(&recipe.initial.tool)?;
    review.push(serde_json::json!({"scope":rule,"exact_recipe":recipe.initial}));
   }
   Ok(review)
  };
  let view=validate()?;
  let bytes=serde_json::to_vec(&file).map_err(|_|Error::InvalidRequest)?;
  let digest=format!("{:x}",Sha256::digest(&bytes));
  println!("Registered installed recipes, local owner enrollment, until Unix {}.\n{}\nOnly these exact recipe selectors, provider, root and profile are allowed. Standing scope covers exact auto- IDs only. An enrolled executable is trusted installed code, not a filesystem sandbox. Type ENABLE {digest} to enroll once; Enter cancels.",file.expires_at,serde_json::to_string_pretty(&view).map_err(|_|Error::InvalidRequest)?);
  io::stdout().flush().map_err(|_|Error::Storage)?;
  let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENABLE {digest}"){return Err(Error::GrantMismatch)}
  Self::validate(&file,routes,policy)?;
  if runtime_profile::read_owner_recipe(input)?!=raw||validate()?!=view{return Err(Error::Changed)}
  let parent=destination.parent().ok_or(Error::UnsafeState)?;
  let m=std::fs::symlink_metadata(parent).map_err(|_|Error::UnsafeState)?;
  if !destination.is_absolute()||!m.is_dir()||m.mode()&0o777!=0o700||m.uid()!=unsafe{libc::geteuid()}||parent.canonicalize().map_err(|_|Error::UnsafeState)?!=parent{return Err(Error::UnsafeState)}
  let mut out=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(destination).map_err(|_|Error::UnsafeState)?;
  out.write_all(&bytes).and_then(|_|out.sync_all()).map_err(|_|Error::Storage)?;
  File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  println!("Registered recipe registry enrolled; no action executed.");
  Ok(())
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 use crate::runtime_profile::{ReviewedPath,ReviewedTool,RuntimeProfile,Stop,unix_now};
 use std::{fs::{self,DirBuilder,OpenOptions},io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt,symlink},process::Command,sync::atomic::{AtomicUsize,Ordering}};
 static NEXT:AtomicUsize=AtomicUsize::new(0);
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn review(p:&Path)->ReviewedPath{ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()}}
 fn write(path:&Path,v:&Recipe){let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(path).unwrap();f.write_all(&serde_json::to_vec(v).unwrap()).unwrap();}
 #[test]fn successor_exact_fixed_tools_and_root_aliases(){
 let mut ids=std::collections::BTreeSet::new();for id in COLDWATCH_SUCCESSOR_IDS{assert!(ids.insert(id));let(alias,tool,args,cwd,ttl,task)=coldwatch_successor_recipe(id).unwrap();assert!((1..=60).contains(&ttl));
 if id.starts_with("coldwatch-capture-"){assert_eq!(alias,"coldwatch-capture");assert_eq!(tool,"git");assert!(task.is_none());assert_eq!(cwd,".");}
 else{assert_eq!(alias,"coldwatch-spatial");let t=task.expect("Every spatial task has checkpoint binding");assert_eq!(tool,t.tool());assert_eq!(args,t.literal_argv());assert_eq!(cwd,t.cwd());}
 }
 assert_eq!(ids.len(),8);assert!(coldwatch_successor_recipe("coldwatch-arbitrary-shell").is_none());assert!(coldwatch_successor_recipe("npm-install").is_none());assert!(coldwatch_successor_recipe("coldwatch-restart").is_none());
 }
 #[test]fn checkpoint_recipe_v1_bytes_unchanged_and_v2_exact_selector(){
  let raw=format!(r#"{{"schema_version":1,"recipe_id":"registered-git-version","profile_digest":"{}","tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}}"#,"a".repeat(64));
  let r:Recipe=serde_json::from_str(&raw).unwrap();assert_eq!(serde_json::to_string(&r).unwrap(),raw);
  let mut h=Sha256::new();h.update(b"owner-installed-recipe-v1\n");h.update(raw.as_bytes());assert_eq!(r.digest().unwrap(),format!("{:x}",h.finalize()));
  let task=crate::checkpoint_guard::FixedTask::UnitTests;
  let recipe=Recipe{schema_version:2,recipe_id:"coldwatch-unit-test".into(),profile_digest:"a".repeat(64),tool:"node".into(),argv:task.literal_argv(),cwd:"webapp/coldwatch/spatial".into(),timeout_seconds:task.timeout_secs(),native_fs:None,checkpoint:Some(CheckpointBinding{manifest_file:"/synthetic/manifest.json".into(),manifest_sha256:"b".repeat(64),lock_file:"/synthetic/checkpoint.lock".into(),task})};
  assert!(recipe.digest().is_ok());let mut wrong=recipe.clone();wrong.argv.push("--watch".into());assert!(wrong.digest().is_err());
  let mut wrong=recipe.clone();wrong.schema_version=1;assert!(wrong.digest().is_err());
  let r=OwnerRecipe{path:"/synthetic/recipe.json".into(),digest:recipe.digest().unwrap(),initial:recipe};assert!(r.require_unbound_v1().is_err());
 }
 #[test]fn additive_coldwatch_registry_preserves_scope_exact_readonly_rules_and_expiry(){
  use crate::production_review::{LocalReviewRoutes,RootPolicy};use serde_json::json;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("additive-registry-fixture-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  DirBuilder::new().mode(0o700).create(&root).unwrap();let _temp=Temp(root.clone());
  let old_path=root.join("old-root");let new_path=root.join("new-root");for p in [&old_path,&new_path]{DirBuilder::new().mode(0o700).create(p).unwrap();}
  let write_json=|path:&Path,v:&serde_json::Value|{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();f.write_all(&serde_json::to_vec(v).unwrap()).unwrap();};
  let profile="a".repeat(64);let roots=|new:bool|{let mut entries=vec![json!({"alias":"fixture-root","path":old_path,"virtual_root":"/root/projects/fixture-root","profile_digests":[profile]})];if new{entries.push(json!({"alias":"coldwatch","path":new_path,"virtual_root":"/root/projects/Freezer-Monitor","profile_digests":[profile]}))}json!({"schema_version":1,"roots":entries})};
  let old_roots=root.join("old-roots.json");let new_roots=root.join("new-roots.json");write_json(&old_roots,&roots(false));write_json(&new_roots,&roots(true));
  let old_policy=RootPolicy::load_private(&old_roots).unwrap();let new_policy=RootPolicy::load_private(&new_roots).unwrap();let routes=LocalReviewRoutes::new("additive-registry-chat-fixture","additive-registry-gemini-fixture").unwrap();
  let definition=|id:&str,alias:&str,args:&[&str],ttl:u64|{
   let path=root.join(format!("{id}.json"));write_json(&path,&json!({"schema_version":1,"recipe_id":id,"profile_digest":profile,"tool":"git","argv":args,"cwd":".","timeout_seconds":ttl}));
   let recipe=OwnerRecipe::load_private(&path).unwrap();json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":recipe.digest(),"recipe_file":path,"root_alias":alias,"profile_digest":profile,"standing":true})
  };
  let prior_rule=definition("registered-git-version","fixture-root",&["--version"],5);
  let new_rules=vec![prior_rule.clone(),definition("coldwatch-git-head","coldwatch",&["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"],5),definition("coldwatch-git-status","coldwatch",&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"],10),definition("coldwatch-spatial-tracked-files","coldwatch",&["--no-optional-locks","--no-pager","ls-files","--","webapp/coldwatch/spatial"],5)];
  let now=unix_now().unwrap();let registry=|policy:&RootPolicy,rules:Vec<serde_json::Value>,expires:u64|json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":now,"expires_at":expires,"rules":rules});
  let a=root.join("prior-registry.json");let b=root.join("candidate-registry.json");write_json(&a,&registry(&old_policy,vec![prior_rule],now+600));write_json(&b,&registry(&new_policy,new_rules.clone(),now+500));
  let prior=RegisteredRegistry::load(&a,&routes,&old_policy).unwrap();let candidate=RegisteredRegistry::load(&b,&routes,&new_policy).unwrap();
  assert_eq!(prior.verify_additive_coldwatch(&candidate,&routes,&old_policy,&new_policy).unwrap(),profile);
  let renewed_path=root.join("registry-renewed.json");let renewed_sha=prior.stage_same_rights_renewal(&renewed_path,&routes,&old_policy,now,now+1200).unwrap();let renewed=RegisteredRegistry::load(&renewed_path,&routes,&old_policy).unwrap();assert_eq!(renewed.digest(),renewed_sha);assert!(prior.verify_same_rights_renewal(&renewed,&routes,&old_policy,now+1200).is_ok());assert!(prior.verify_same_rights_renewal(&candidate,&routes,&old_policy,now+500).is_err());assert!(prior.stage_same_rights_renewal(&renewed_path,&routes,&old_policy,now,now+1200).is_err());
  // Production generation queue uses the exact candidate registry and
  // retained identity set; ordinary opening cannot bypass either.
  let qroot=root.join("rust-prod-review-generation-coldwatch");
  crate::production_review::ApprovalQueue::create_generation_candidate(&qroot,&routes,&new_policy).unwrap();
  assert!(crate::production_review::ApprovalQueue::open(&qroot,&routes,&new_policy).is_err());
  let mut retired=crate::production_review::RetiredIdentities::default();retired.request_ids.insert("auto-retired-coldwatch-fixture".into());
  let mut q=crate::production_review::ApprovalQueue::open_generation(&qroot,&routes,&new_policy,retired,&candidate).unwrap();
  let digest=new_rules[1]["recipe_digest"].as_str().unwrap();
  let selector=|id:&str,recipe:&str,digest:&str|crate::protocol::extended::parse_review_transport_request(crate::protocol::Protocol::Chatgpt,&json!({"id":id,"action":"run_registered","recipe_id":recipe,"recipe_digest":digest,"device_requirement":"background"}).to_string()).unwrap();
  assert!(!q.approve_registered_standing(&candidate,&selector("auto-retired-coldwatch-fixture","coldwatch-git-head",digest)).unwrap());
  assert!(!q.approve_registered_standing(&candidate,&selector("auto-unenrolled-coldwatch-fixture","not-enrolled",digest)).unwrap());
  assert!(q.approve_registered_standing(&candidate,&selector("auto-new-coldwatch-fixture","coldwatch-git-head",digest)).unwrap());
  assert_eq!(q.list_approved().unwrap().len(),1);
  drop(q);

  let bad=root.join("bad-scope.json");let mut rules=new_rules.clone();rules[0]["root_alias"]=json!("coldwatch");write_json(&bad,&registry(&new_policy,rules,now+500));
  assert!(prior.verify_additive_coldwatch(&RegisteredRegistry::load(&bad,&routes,&new_policy).unwrap(),&routes,&old_policy,&new_policy).is_err());
  let expiry=root.join("bad-expiry.json");write_json(&expiry,&registry(&new_policy,new_rules.clone(),now+601));
  assert!(prior.verify_additive_coldwatch(&RegisteredRegistry::load(&expiry,&routes,&new_policy).unwrap(),&routes,&old_policy,&new_policy).is_err());
  let arbitrary=root.join("bad-action.json");let mut rules=new_rules;rules[1]=definition("arbitrary-git-write","coldwatch",&["reset","--hard"],5);write_json(&arbitrary,&registry(&new_policy,rules,now+500));
  assert!(prior.verify_additive_coldwatch(&RegisteredRegistry::load(&arbitrary,&routes,&new_policy).unwrap(),&routes,&old_policy,&new_policy).is_err());
 }
 #[test]fn real_git_read_only_recipe_exact_scope_and_persisted_single_use(){
  let git=Path::new("/usr/bin/git");assert!(git.is_file());
  let root=Path::new("/tmp").canonicalize().unwrap().join(format!("owner-installed-recipe-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  DirBuilder::new().mode(0o700).create(&root).unwrap();let _temp=Temp(root.clone());
  let profile=RuntimeProfile::review_local("recipe-profile-fixture",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
  let doc="synthetic-local-recipe-document";let runner_root=root.join("rust-runtime-recipe-fixture");
  let mut runner=ProfileRunner::create(&runner_root,doc,profile).unwrap();
  let repo=runner.workspace().join("repo");DirBuilder::new().mode(0o700).create(&repo).unwrap();
  // Synthetic setup only, no network or existing repository mutation.
  assert!(Command::new(git).env_clear().env("HOME",&root).env("PATH","/usr/bin:/bin").current_dir(&repo).args(["init","--quiet"]).status().unwrap().success());
  let definition=Recipe{schema_version:1,recipe_id:"git-status-fixture".into(),profile_digest:runner.profile_digest().into(),tool:"git".into(),argv:vec!["--no-optional-locks".into(),"status".into(),"--porcelain=v1".into(),"--untracked-files=no".into()],cwd:"repo".into(),timeout_seconds:5,native_fs:None,checkpoint:None};
  let file=root.join("recipe.json");write(&file,&definition);
  let recipe=OwnerRecipe::load_private(&file).unwrap();
  let selector=recipe.selector("recipe-status-request-one").unwrap();
  assert!(RecipeSelector::parse(&serde_json::to_string(&selector).unwrap().replace("\"recipe_id\":","\"argv\":[],\"recipe_id\":")).is_err());
  assert!(recipe.execute_local(&mut runner,doc,&selector).is_err());
  recipe.approve_local(&mut runner,"recipe-status-grant-one",&selector,unix_now().unwrap()+60).unwrap();
  let mut wrong=selector.clone();wrong.recipe_digest="0".repeat(64);
  assert_eq!(recipe.execute_local(&mut runner,doc,&wrong).unwrap_err(),Error::GrantMismatch);
  assert_eq!(runner.execute(doc,&definition.request(&selector.id).unwrap()).unwrap_err(),Error::GrantMismatch);
  let receipt=recipe.execute_local(&mut runner,doc,&selector).unwrap();
  assert_eq!(receipt.stop,Stop::Completed);assert_eq!(receipt.exit_code,Some(0));assert!(receipt.stdout.trim().is_empty());
  assert_eq!(receipt.recipe_digest.as_deref(),Some(recipe.digest()));
  assert_eq!(recipe.execute_local(&mut runner,doc,&selector).unwrap_err(),Error::Consumed);
  let next=recipe.selector("recipe-status-request-two").unwrap();
  recipe.approve_local(&mut runner,"recipe-status-grant-two",&next,unix_now().unwrap()+60).unwrap();
  let mut changed=definition.clone();changed.argv=vec!["--version".into()];
  fs::write(&file,serde_json::to_vec(&changed).unwrap()).unwrap();
  assert_eq!(recipe.execute_local(&mut runner,doc,&next).unwrap_err(),Error::GrantMismatch);
  let link=root.join("recipe-link.json");symlink(&file,&link).unwrap();assert!(OwnerRecipe::load_private(&link).is_err());
  let profile=runner.profile_digest().to_owned();drop(runner);
  let runner=ProfileRunner::open(&runner_root,doc,&profile).unwrap();
  assert_eq!(runner.receipt(&selector.id).unwrap(),Some(receipt));
  assert_eq!(runner.completed_receipts(8).unwrap().len(),1);
 }
 #[test]fn scoped_recipe_requires_exact_physical_workspace_grant_and_terminal_receipt(){
  let git=Path::new("/usr/bin/git");assert!(git.is_file());
  let root=Path::new("/tmp").canonicalize().unwrap().join(format!("owner-scoped-recipe-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  DirBuilder::new().mode(0o700).create(&root).unwrap();let _temp=Temp(root.clone());
  let profile=RuntimeProfile::review_local("scoped-recipe-profile",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
  let doc="synthetic-scoped-recipe-document";let runner_root=root.join("rust-runtime-scoped-recipe");
  let mut runner=ProfileRunner::create(&runner_root,doc,profile).unwrap();
  let definition=Recipe{schema_version:1,recipe_id:"scoped-recipe-fixture".into(),profile_digest:runner.profile_digest().into(),tool:"git".into(),argv:vec!["--version".into()],cwd:".".into(),timeout_seconds:5,native_fs:None,checkpoint:None};
  let file=root.join("recipe.json");write(&file,&definition);
  let recipe=OwnerRecipe::load_private(&file).unwrap();
  let selector=recipe.selector("scoped-recipe-request-one").unwrap();
  let policy_path=root.join("root-policy.json");
  let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&policy_path).unwrap();
  f.write_all(serde_json::json!({"schema_version":1,"roots":[{"alias":"scoped-fixture","path":runner.workspace(),"virtual_root":"/root/projects/scoped-fixture","profile_digests":[runner.profile_digest()]}]}).to_string().as_bytes()).unwrap();drop(f);
  let policy=crate::production_review::RootPolicy::load_private(&policy_path).unwrap();
  let binding=recipe.approve_scoped_local(&mut runner,&policy,"scoped-fixture","scoped-recipe-grant-one",&selector,unix_now().unwrap()+60).unwrap();
  assert!(recipe.verify_scoped_terminal(&runner,&policy,"scoped-fixture",doc,&selector,&binding).is_err());
  assert_eq!(recipe.execute_local(&mut runner,doc,&selector).unwrap_err(),Error::GrantMismatch);
  let mut wrong=binding.clone();wrong.grant_id="forged-grant-id".into();
  assert!(recipe.execute_scoped_local(&mut runner,&policy,"scoped-fixture",doc,&selector,&wrong).is_err());
  let receipt=recipe.execute_scoped_local(&mut runner,&policy,"scoped-fixture",doc,&selector,&binding).unwrap();
  assert_eq!(receipt.exit_code,Some(0));assert_eq!(receipt.recipe_grant_id.as_deref(),Some(binding.grant_id()));
  assert_eq!(receipt.recipe_scope_digest.as_deref(),Some(binding.scope_digest()));
  assert_eq!(recipe.verify_scoped_terminal(&runner,&policy,"scoped-fixture",doc,&selector,&binding).unwrap(),receipt);
  assert!(recipe.verify_scoped_terminal(&runner,&policy,"scoped-fixture",doc,&selector,&wrong).is_err());
  assert!(recipe.verify_scoped_terminal(&runner,&policy,"wrong-fixture",doc,&selector,&binding).is_err());
  let digest=runner.profile_digest().to_owned();drop(runner);
  let runner=ProfileRunner::open(&runner_root,doc,&digest).unwrap();
  assert_eq!(recipe.verify_scoped_terminal(&runner,&policy,"scoped-fixture",doc,&selector,&binding).unwrap(),receipt);
 }

}
