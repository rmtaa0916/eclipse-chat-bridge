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
struct Recipe{schema_version:u32,recipe_id:String,profile_digest:String,tool:String,argv:Vec<String>,cwd:String,timeout_seconds:u64}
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
  if self.schema_version!=1||!valid_id(&self.recipe_id){return Err(Error::InvalidRequest)}
  let r=ToolRequest{id:id.into(),profile_digest:self.profile_digest.clone(),tool:self.tool.clone(),args:self.argv.clone(),cwd:self.cwd.clone(),timeout_seconds:self.timeout_seconds};
  r.fingerprint()?;Ok(r)
 }
 fn digest(&self)->Result<String>{
  self.request("recipe-template-check")?;
  let mut h=Sha256::new();h.update(b"owner-installed-recipe-v1\n");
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
 /// Owner-local explicit review of this request+recipe only. The existing
 /// runtime journal persists domain-separated recipe grants and claims once.
 pub fn approve_local(&self,runner:&mut ProfileRunner,grant:&str,s:&RecipeSelector,expires:u64)->Result<()>{
  runner.approve_recipe_local(grant,&self.bind(s)?,expires,&self.digest)
 }
 pub fn approve_scoped_local(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,grant:&str,s:&RecipeSelector,expires:u64)->Result<ScopedRecipeBinding>{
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
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.verify_scoped_recipe_approved(doc,&b.grant_id,&request,&self.digest,&scope,expires)
 }
 pub fn execute_scoped_local(&self,runner:&mut ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.execute_scoped_recipe(doc,&b.grant_id,&request,&self.digest,&scope)
 }
 pub fn verify_scoped_terminal(&self,runner:&ProfileRunner,policy:&crate::production_review::RootPolicy,alias:&str,doc:&str,s:&RecipeSelector,b:&ScopedRecipeBinding)->Result<ToolReceipt>{
  let(request,scope)=self.verify_scope(runner,policy,alias,s,b)?;
  runner.verify_scoped_recipe_terminal(doc,&b.grant_id,&request,&self.digest,&scope)
 }
 pub fn execute_local(&self,runner:&mut ProfileRunner,doc:&str,s:&RecipeSelector)->Result<ToolReceipt>{
  runner.execute_recipe_local(doc,&self.bind(s)?,&self.digest)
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
  let definition=Recipe{schema_version:1,recipe_id:"git-status-fixture".into(),profile_digest:runner.profile_digest().into(),tool:"git".into(),argv:vec!["--no-optional-locks".into(),"status".into(),"--porcelain=v1".into(),"--untracked-files=no".into()],cwd:"repo".into(),timeout_seconds:5};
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
  let definition=Recipe{schema_version:1,recipe_id:"scoped-recipe-fixture".into(),profile_digest:runner.profile_digest().into(),tool:"git".into(),argv:vec!["--version".into()],cwd:".".into(),timeout_seconds:5};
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
