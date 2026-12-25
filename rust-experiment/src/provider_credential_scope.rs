//! Owner-local credential binding. No credential contents are read, copied,
//! logged or returned. Produces a local-only invocation witness, not authority.
use crate::capability_tool_adapters::{ClaspDialect,ToolCategory,ToolPlan,RequiredCheck};
use serde::{Deserialize,Serialize};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,Metadata},io::Read,os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},collections::BTreeMap};
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="provider",rename_all="snake_case",deny_unknown_fields)]
pub enum ProviderBinding{GitHub{config_dir:PathBuf,expected_login:String,repository:String,branch:String,gh_executable:PathBuf},Clasp{credential_file:PathBuf,account_alias:String,script_id:String,deployment_id:String,dialect:ClaspDialect}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct CredentialScope{pub schema_version:u32,pub root_alias:String,pub profile_digest:String,pub issued_at:u64,pub expires_at:u64,pub credential_parent_device:u64,pub credential_parent_inode:u64,pub binding:ProviderBinding}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct CredentialRef{pub path:PathBuf,pub sha256:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize,Default)]#[serde(deny_unknown_fields)]
pub struct CredentialRefs{pub github:Option<CredentialRef>,pub clasp:Option<CredentialRef>}
impl CredentialRefs{
 pub fn valid_for(&self,scope:&crate::capability_tool_adapters::ToolScope)->bool{
 let git=scope.categories.iter().any(|x|matches!(x,ToolCategory::GitFetch|ToolCategory::GitPush|ToolCategory::GitStagingPush));
 let clasp=scope.categories.iter().any(|x|matches!(x,ToolCategory::ClaspInspect|ToolCategory::ClaspReplace|ToolCategory::ClaspVersion|ToolCategory::ClaspDeploy));
 let valid=|r:&CredentialRef|r.path.is_absolute()&&hash(&r.sha256);
 git==self.github.is_some()&&clasp==self.clasp.is_some()&&self.github.as_ref().is_none_or(valid)&&self.clasp.as_ref().is_none_or(valid)
 }
 /// Owner-local review only. Verifies exact policy/credential metadata and
 /// returns account/destination labels, no credential contents or paths.
 pub(crate) fn review_for(&self,scope:&crate::capability_tool_adapters::ToolScope,t:u64)->R<Vec<String>>{
  if !self.valid_for(scope){return Err(Error::Scope)}let mut labels=Vec::new();
  if let Some(r)=&self.github{let c=OwnerCredentialScope::load_at(&r.path,&r.sha256,t)?;let d=scope.git_destination.as_ref().ok_or(Error::Scope)?;if c.scope.root_alias!=scope.root_alias||c.scope.profile_digest!=scope.profile_digest{return Err(Error::Scope)}let ProviderBinding::GitHub{expected_login,repository,branch,..}=&c.scope.binding else{return Err(Error::Scope)};if repository!=&d.https_repository||branch!=&d.branch{return Err(Error::Scope)}labels.push(format!("GitHub account {expected_login}; repository {repository}; branch {branch}; credential scope expires {}",c.scope.expires_at));}
  if let Some(r)=&self.clasp{let c=OwnerCredentialScope::load_at(&r.path,&r.sha256,t)?;let d=scope.clasp_destination.as_ref().ok_or(Error::Scope)?;if c.scope.root_alias!=scope.root_alias||c.scope.profile_digest!=scope.profile_digest{return Err(Error::Scope)}let ProviderBinding::Clasp{account_alias,script_id,deployment_id,dialect,..}=&c.scope.binding else{return Err(Error::Scope)};if script_id!=&d.script_id||deployment_id!=&d.deployment_id||dialect!=&d.dialect{return Err(Error::Scope)}labels.push(format!("CLASP alias {account_alias}; exact reviewed script/deployment; credential scope expires {}",c.scope.expires_at));}
  Ok(labels)
 }
 pub fn selected(&self,category:ToolCategory)->Option<&CredentialRef>{match category{ToolCategory::GitFetch|ToolCategory::GitPush|ToolCategory::GitStagingPush=>self.github.as_ref(),ToolCategory::ClaspInspect|ToolCategory::ClaspReplace|ToolCategory::ClaspVersion|ToolCategory::ClaspDeploy=>self.clasp.as_ref(),_=>None}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Error{Invalid,Scope,Expired,Revoked,Identity,Storage}
type R<T>=Result<T,Error>;
fn sha(x:&[u8])->String{format!("{:x}",Sha256::digest(x))}
fn hash(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn token(s:&str)->bool{(1..=200).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))}
fn uid()->u32{unsafe{libc::geteuid()}}
fn now()->R<u64>{crate::runtime_profile::unix_now().map_err(|_|Error::Expired)}
fn private_path(p:&Path)->R<()>{if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Identity)?!=p{return Err(Error::Identity)}Ok(())}
#[derive(Clone,Debug,PartialEq,Eq)]struct Stamp(u64,u64,u64,u64,u32,u32,i64,i64,i64,i64);
fn stamp(m:&Metadata)->Stamp{Stamp(m.dev(),m.ino(),m.len(),m.nlink(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn owner_dir(p:&Path,private:bool)->R<(u64,u64)>{private_path(p)?;let m=fs::symlink_metadata(p).map_err(|_|Error::Identity)?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o7022!=0||(private&&m.mode()&0o7777!=0o700){return Err(Error::Identity)}Ok((m.dev(),m.ino()))}
fn private_file(p:&Path,max:u64)->R<(File,Stamp)>{private_path(p)?;owner_dir(p.parent().ok_or(Error::Identity)?,false)?;let a=fs::symlink_metadata(p).map_err(|_|Error::Identity)?;if !a.is_file()||a.uid()!=uid()||a.nlink()!=1||a.mode()&0o7777!=0o600||a.len()==0||a.len()>max{return Err(Error::Identity)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|Error::Identity)?;let b=f.metadata().map_err(|_|Error::Identity)?;if stamp(&a)!=stamp(&b){return Err(Error::Identity)}Ok((f,stamp(&b)))}
fn metadata_only(p:&Path)->R<Stamp>{
 private_path(p)?;owner_dir(p.parent().ok_or(Error::Identity)?,false)?;let a=fs::symlink_metadata(p).map_err(|_|Error::Identity)?;
 if !a.is_file()||a.uid()!=uid()||a.nlink()!=1||a.mode()&0o7777!=0o600||a.len()==0||a.len()>1024*1024{return Err(Error::Identity)}
 // O_PATH descriptor does not confer read access to credential bytes.
 let f=OpenOptions::new().read(true).custom_flags(libc::O_PATH|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|Error::Identity)?;
 let b=stamp(&a);if stamp(&f.metadata().map_err(|_|Error::Identity)?)!=b||stamp(&fs::symlink_metadata(p).map_err(|_|Error::Identity)?)!=b{return Err(Error::Identity)}Ok(b)
}
fn policy_bytes(p:&Path)->R<Vec<u8>>{owner_dir(p.parent().ok_or(Error::Identity)?,true)?;let(f,b)=private_file(p,32*1024)?;let mut raw=vec![];(&f).take(32769).read_to_end(&mut raw).map_err(|_|Error::Storage)?;if raw.len()as u64!=b.2||stamp(&f.metadata().map_err(|_|Error::Identity)?)!=b||stamp(&fs::symlink_metadata(p).map_err(|_|Error::Identity)?)!=b{return Err(Error::Identity)}Ok(raw)}
fn credential_path(scope:&CredentialScope)->R<PathBuf>{match &scope.binding{ProviderBinding::GitHub{config_dir,..}=>{if config_dir.file_name().and_then(|s|s.to_str())!=Some("gh"){return Err(Error::Invalid)}owner_dir(config_dir,true)?;Ok(config_dir.join("hosts.yml"))},ProviderBinding::Clasp{credential_file,..}=>{if credential_file.file_name().and_then(|s|s.to_str())!=Some(".clasprc.json"){return Err(Error::Invalid)}Ok(credential_file.clone())}}}
fn safe_cli_path(path:&Path)->bool{path.is_absolute()&&path.to_str().is_some_and(|v|v.len()<=512&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-".contains(&b)))}
fn validate(scope:&CredentialScope,t:u64)->R<()>{if scope.schema_version!=1||!token(&scope.root_alias)||!hash(&scope.profile_digest)||scope.issued_at>t||scope.expires_at<=t||scope.expires_at-scope.issued_at>7*86400{return Err(Error::Expired)}
 match &scope.binding{ProviderBinding::GitHub{expected_login,repository,branch,gh_executable,..}=>{if !token(expected_login)||!repository.starts_with("https://github.com/")||!repository.ends_with(".git")||branch.is_empty()||!safe_cli_path(gh_executable){return Err(Error::Invalid)}},ProviderBinding::Clasp{account_alias,script_id,deployment_id,dialect,..}=>{if !token(account_alias)||!token(script_id)||!token(deployment_id)||(*dialect==ClaspDialect::V2&&account_alias!="default"){return Err(Error::Invalid)}}}Ok(())}
pub struct OwnerCredentialScope{path:PathBuf,digest:String,scope:CredentialScope,parent_identity:(u64,u64),credential_parent_identity:(u64,u64)}
/// Local-only. Never serialize args/env/account or paths into remote receipts.
pub struct CredentialInvocation{args:Vec<String>,env:BTreeMap<String,String>,account_check:Option<LocalAccountCheck>,scope_digest:String,plan_digest:String,binding_digest:String,credential_path:PathBuf,credential_stamp:Stamp}
pub struct LocalAccountCheck{tool:String,args:Vec<String>,expected_login:String}
impl LocalAccountCheck{pub fn tool(&self)->&str{&self.tool}pub fn args(&self)->&[String]{&self.args}pub fn matches_login(&self,observed:&str)->bool{observed.trim()==self.expected_login}}
impl CredentialInvocation{pub fn binding_digest(&self)->&str{&self.binding_digest}pub fn plan_digest(&self)->&str{&self.plan_digest}
 /// Local dispatcher-only execution metadata. These contain paths but no tokens.
 pub(crate) fn args(&self)->&[String]{&self.args}
 pub(crate) fn env(&self)->&BTreeMap<String,String>{&self.env}
 pub(crate) fn account_check(&self)->Option<&LocalAccountCheck>{self.account_check.as_ref()}}
impl CredentialScope{
 /// Construct inactive owner-local draft; no content read or permission grant.
 pub fn draft(root_alias:String,profile_digest:String,expires_at:u64,binding:ProviderBinding)->R<Self>{
  let n=now()?;let mut s=Self{schema_version:1,root_alias,profile_digest,issued_at:n,expires_at,credential_parent_device:0,credential_parent_inode:0,binding};
  validate(&s,n)?;let credential=credential_path(&s)?;let (device,inode)=owner_dir(credential.parent().ok_or(Error::Identity)?,false)?;metadata_only(&credential)?;s.credential_parent_device=device;s.credential_parent_inode=inode;Ok(s)
 }
}
impl OwnerCredentialScope{
 pub fn load(path:&Path,expected:&str)->R<Self>{Self::load_at(path,expected,now()?)}
 fn load_at(path:&Path,expected:&str,t:u64)->R<Self>{if !hash(expected){return Err(Error::Invalid)}let raw=policy_bytes(path)?;if sha(&raw)!=expected{return Err(Error::Revoked)}let scope:CredentialScope=serde_json::from_slice(&raw).map_err(|_|Error::Invalid)?;if serde_json::to_vec(&scope).map_err(|_|Error::Storage)?!=raw{return Err(Error::Invalid)}validate(&scope,t)?;let parent_identity=owner_dir(path.parent().ok_or(Error::Identity)?,true)?;let credential=credential_path(&scope)?;let credential_parent_identity=owner_dir(credential.parent().ok_or(Error::Identity)?,false)?;if credential_parent_identity!=(scope.credential_parent_device,scope.credential_parent_inode){return Err(Error::Identity)}metadata_only(&credential)?;let this=Self{path:path.into(),digest:expected.into(),scope,parent_identity,credential_parent_identity};this.check_revoked()?;Ok(this)}
 fn check_revoked(&self)->R<()>{let parent=self.path.parent().ok_or(Error::Identity)?;if owner_dir(parent,true)?!=self.parent_identity{return Err(Error::Revoked)}match fs::symlink_metadata(parent.join(format!("credential-scope-revoked-{}",self.digest))){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),_=>Err(Error::Revoked)}}
 fn check_current(&self,t:u64)->R<()>{self.check_revoked()?;validate(&self.scope,t)?;if sha(&policy_bytes(&self.path)?)!=self.digest{return Err(Error::Revoked)}let p=credential_path(&self.scope)?;if owner_dir(p.parent().ok_or(Error::Identity)?,false)?!=self.credential_parent_identity{return Err(Error::Identity)}Ok(())}
 /// The verified canonical gh path must come from the same owner-reviewed
 /// runtime profile; not from incoming transport. Auth file content untouched.
 fn prepare_plan(&self,plan:&ToolPlan,verified_gh_path:Option<&Path>)->R<CredentialInvocation>{self.check_current(now()?)?;if plan.root_alias!=self.scope.root_alias||plan.profile_digest!=self.scope.profile_digest{return Err(Error::Scope)}
  let mut env=BTreeMap::new();let mut args=plan.args.clone();let mut account_check=None;
  match &self.scope.binding{
   ProviderBinding::GitHub{config_dir,expected_login,repository,branch,gh_executable}=>{
    if plan.tool!="git"||!matches!(plan.category,ToolCategory::GitFetch|ToolCategory::GitPush|ToolCategory::GitStagingPush)||verified_gh_path!=Some(gh_executable.as_path())||!safe_cli_path(gh_executable)||!plan.checks.contains(&RequiredCheck::ApprovedGitHttpsDestination{repository:repository.clone(),branch:branch.clone()}){return Err(Error::Scope)}
    // Standard Git credential-helper configuration; fixed existing gh
    // executable, no arbitrary helper text from remote, no token argument.
    let gh=gh_executable.to_str().ok_or(Error::Invalid)?;
    let mut fixed=vec!["-c".into(),"credential.helper=".into(),"-c".into(),format!("credential.https://github.com.helper=!{gh} auth git-credential"),"-c".into(),"credential.useHttpPath=true".into(),"-c".into(),"credential.interactive=false".into()];fixed.append(&mut args);args=fixed;
    env.insert("GH_CONFIG_DIR".into(),config_dir.to_str().ok_or(Error::Invalid)?.into());env.insert("GH_HOST".into(),"github.com".into());env.insert("GH_PROMPT_DISABLED".into(),"1".into());env.insert("GIT_TERMINAL_PROMPT".into(),"0".into());
    account_check=Some(LocalAccountCheck{tool:"gh".into(),args:vec!["api".into(),"--hostname".into(),"github.com".into(),"user".into(),"--jq".into(),".login".into()],expected_login:expected_login.clone()});
   },
   ProviderBinding::Clasp{credential_file,account_alias,script_id,deployment_id,dialect}=>{
    if plan.tool!="clasp"||!matches!(plan.category,ToolCategory::ClaspInspect|ToolCategory::ClaspReplace|ToolCategory::ClaspVersion|ToolCategory::ClaspDeploy)||!plan.checks.contains(&RequiredCheck::ClaspLocalScriptBinding{script_id:script_id.clone(),dialect:*dialect})||!safe_cli_path(credential_file){return Err(Error::Scope)}
    if plan.category==ToolCategory::ClaspDeploy&&!plan.checks.iter().any(|x|matches!(x,RequiredCheck::ClaspExactDeployment{deployment_id:d,..}if d==deployment_id)){return Err(Error::Scope)}
    // Actual reviewed installed dialect must prove auth-file support.
    let mut fixed=vec!["--auth".into(),credential_file.to_str().ok_or(Error::Invalid)?.into()];if *dialect==ClaspDialect::V3{fixed.extend(["--user".into(),account_alias.clone()])}fixed.append(&mut args);args=fixed;
   },
  }
  if args.len()>32||args.iter().any(|a|a.len()>4096||a.chars().any(char::is_control)){return Err(Error::Invalid)}
  let credential=credential_path(&self.scope)?;let credential_stamp=metadata_only(&credential)?;let plan_digest=plan.fingerprint().map_err(|_|Error::Invalid)?;
  let binding_digest=sha(&serde_json::to_vec(&("eclipse-provider-credential-plan-v1",&self.digest,&plan_digest,&args,&env)).map_err(|_|Error::Storage)?);
  Ok(CredentialInvocation{args,env,account_check,scope_digest:self.digest.clone(),plan_digest,binding_digest,credential_path:credential,credential_stamp})
 }
 /// Only opaque authenticated capability admissions may prepare provider
 /// credentials. The credential reference is part of owner policy and is
 /// never selected from request data.
 pub(crate) fn prepare_admission(&self,admission:&crate::owner_capabilities::CapabilityAdmission,runner:&crate::runtime_profile::ProfileRunner)->R<CredentialInvocation>{
  let plan=admission.tool_plan().ok_or(Error::Scope)?;let reference=admission.credential_ref().ok_or(Error::Scope)?;
  if reference.path!=self.path||reference.sha256!=self.digest||runner.profile_digest()!=plan.profile_digest{return Err(Error::Scope)}
  runner.verify_reviewed_tool_hash(&plan.tool).map_err(|_|Error::Identity)?;
  let gh=if matches!(self.scope.binding,ProviderBinding::GitHub{..}){Some(runner.verified_tool_canonical_path("gh").map_err(|_|Error::Identity)?)}else{None};
  self.prepare_plan(plan,gh.as_deref())
 }
 pub(crate) fn recheck_admission(&self,admission:&crate::owner_capabilities::CapabilityAdmission,invocation:&CredentialInvocation)->R<()>{
  let plan=admission.tool_plan().ok_or(Error::Scope)?;let reference=admission.credential_ref().ok_or(Error::Scope)?;
  if reference.path!=self.path||reference.sha256!=self.digest{return Err(Error::Scope)}
  self.recheck_plan(plan,invocation)
 }
 /// Immediately before permit consumption; legitimate tool credential
 /// refresh can replace credentials, so next request prepares a fresh stamp.
 fn recheck_plan(&self,plan:&ToolPlan,invocation:&CredentialInvocation)->R<()>{self.check_current(now()?)?;if invocation.scope_digest!=self.digest||invocation.plan_digest!=plan.fingerprint().map_err(|_|Error::Invalid)?||invocation.credential_path!=credential_path(&self.scope)?||metadata_only(&invocation.credential_path)?!=invocation.credential_stamp{return Err(Error::Identity)}Ok(())}
}
#[cfg(test)]mod tests{use super::*;use crate::capability_tool_adapters::{ToolScope,ToolPlanRequest,ToolOperation,GitDestination,ClaspDestination};use std::{io::Write,os::unix::fs::{DirBuilderExt,PermissionsExt}};
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn private(p:&Path,b:&[u8]){OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(b).unwrap();}
 fn fixture()->Temp{let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let root=std::env::temp_dir().canonicalize().unwrap().join(format!("provider-credential-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();Temp(root)}
 fn load(root:&Path,binding:ProviderBinding)->OwnerCredentialScope{let n=now().unwrap();let raw=serde_json::to_vec(&CredentialScope::draft("project-fixture".into(),"a".repeat(64),n+300,binding).unwrap()).unwrap();let p=root.join("credential-policy.json");private(&p,&raw);OwnerCredentialScope::load_at(&p,&sha(&raw),n).unwrap()}
 fn git_plan(repo:&str)->ToolPlan{ToolScope{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel,build_checkpoints:Default::default(),root_alias:"project-fixture".into(),profile_digest:"a".repeat(64),categories:[ToolCategory::GitPush].into_iter().collect(),git_destination:Some(GitDestination{https_repository:repo.into(),branch:"main".into()}),clasp_destination:None,build_tasks:Default::default()}.plan(&ToolPlanRequest{id:"auto-git-test".into(),root_alias:"project-fixture".into(),operation:ToolOperation::GitPush{source_commit:"b".repeat(40),expected_remote_head:"c".repeat(40)}}).unwrap()}
 #[test]fn github_exact_destination_and_refresh_no_ambient_home(){let t=fixture();let gh=t.0.join("gh");fs::DirBuilder::new().mode(0o700).create(&gh).unwrap();let host=gh.join("hosts.yml");private(&host,b"synthetic-not-real");let path=PathBuf::from("/usr/bin/gh");let binding=load(&t.0,ProviderBinding::GitHub{config_dir:gh,expected_login:"reviewed-owner".into(),repository:"https://github.com/owner/repo.git".into(),branch:"main".into(),gh_executable:path.clone()});let plan=git_plan("https://github.com/owner/repo.git");let inv=binding.prepare_plan(&plan,Some(&path)).unwrap();assert_eq!(inv.env().keys().map(String::as_str).collect::<Vec<_>>(),vec!["GH_CONFIG_DIR","GH_HOST","GH_PROMPT_DISABLED","GIT_TERMINAL_PROMPT"]);assert!(!inv.env().contains_key("HOME"));assert!(inv.args().iter().any(|a|a=="credential.https://github.com.helper=!/usr/bin/gh auth git-credential"));let account=inv.account_check().unwrap();assert_eq!(account.tool(),"gh");assert!(account.matches_login("reviewed-owner\n"));assert!(!account.matches_login("wrong"));assert_eq!(account.args().last().unwrap(),".login");assert!(binding.recheck_plan(&plan,&inv).is_ok());assert!(binding.prepare_plan(&git_plan("https://github.com/other/repo.git"),Some(&path)).is_err());assert!(binding.prepare_plan(&plan,Some(Path::new("/tmp/fake"))).is_err());fs::write(&host,b"synthetic-rotated-value").unwrap();assert!(binding.recheck_plan(&plan,&inv).is_err());assert!(binding.prepare_plan(&plan,Some(&path)).is_ok());
 let moved=t.0.join("old-gh");fs::rename(t.0.join("gh"),&moved).unwrap();fs::DirBuilder::new().mode(0o700).create(t.0.join("gh")).unwrap();private(&t.0.join("gh/hosts.yml"),b"synthetic-other");assert!(OwnerCredentialScope::load(&binding.path,&binding.digest).is_err());fs::remove_dir_all(t.0.join("gh")).unwrap();fs::rename(moved,t.0.join("gh")).unwrap();
 private(&t.0.join(format!("credential-scope-revoked-{}",binding.digest)),b"revoked");assert!(binding.prepare_plan(&plan,Some(&path)).is_err());}
 #[test]fn clasp_exact_auth_and_deployment(){let t=fixture();let credential=t.0.join(".clasprc.json");private(&credential,b"synthetic-not-real");let binding=load(&t.0,ProviderBinding::Clasp{credential_file:credential.clone(),account_alias:"reviewed-user".into(),script_id:"reviewed-script".into(),deployment_id:"reviewed-deployment".into(),dialect:ClaspDialect::V3});let plan=|d:&str|ToolScope{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel,build_checkpoints:Default::default(),root_alias:"project-fixture".into(),profile_digest:"a".repeat(64),categories:[ToolCategory::ClaspDeploy].into_iter().collect(),git_destination:None,clasp_destination:Some(ClaspDestination{script_id:"reviewed-script".into(),deployment_id:d.into(),dialect:ClaspDialect::V3}),build_tasks:Default::default()}.plan(&ToolPlanRequest{id:"auto-clasp-test".into(),root_alias:"project-fixture".into(),operation:ToolOperation::ClaspDeploy{version:3,expected_current_version:2,expected_remote_sha256:"b".repeat(64),version_sha256:"c".repeat(64)}}).unwrap();let good=plan("reviewed-deployment");let inv=binding.prepare_plan(&good,None).unwrap();assert!(inv.env().is_empty());assert_eq!(inv.args()[..4],["--auth",credential.to_str().unwrap(),"--user","reviewed-user"]);assert!(binding.prepare_plan(&plan("other-deployment"),None).is_err());assert!(binding.recheck_plan(&good,&inv).is_ok());fs::set_permissions(&credential,fs::Permissions::from_mode(0o644)).unwrap();assert!(binding.prepare_plan(&good,None).is_err());}
}
