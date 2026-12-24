//! Local-only exact installed-tool staging. No Docs intake, arbitrary argv,
//! executable upload, shell construction, or production gate changes.
use crate::runtime_profile::{self,ProfileRunner,ToolRequest,ToolReceipt};
use crate::production_review::{RootPolicy,diagnostics::{DiagnosticRegistration,PublishedDiagnostic}};
use serde::{Serialize,Deserialize};
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum VersionTool{Git,Rustc,Cargo,Node,Clasp,Ffmpeg,Blender}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledVersionRequest{pub id:String,pub tool:VersionTool,pub profile_digest:String,pub timeout_seconds:u64}
impl InstalledVersionRequest{
 pub fn parse(raw:&str)->runtime_profile::Result<Self>{
  if raw.len()>2048{return Err(runtime_profile::Error::Capacity)}
  let v:Self=serde_json::from_str(raw).map_err(|_|runtime_profile::Error::InvalidRequest)?;
  v.bound_request()?.fingerprint()?;Ok(v)
 }
 fn bound_request(&self)->runtime_profile::Result<ToolRequest>{
  if !(1..=15).contains(&self.timeout_seconds){return Err(runtime_profile::Error::InvalidRequest)}
  let (alias,arg)=match self.tool{
   VersionTool::Git=>("git","--version"),VersionTool::Rustc=>("rustc","--version"),
   VersionTool::Cargo=>("cargo","--version"),VersionTool::Node=>("node","--version"),
   VersionTool::Clasp=>("clasp","--version"),VersionTool::Ffmpeg=>("ffmpeg","-version"),
   VersionTool::Blender=>("blender","--version"),
  };
  let t=ToolRequest{id:self.id.clone(),profile_digest:self.profile_digest.clone(),tool:alias.into(),args:vec![arg.into()],cwd:".".into(),timeout_seconds:self.timeout_seconds};
  t.fingerprint()?;Ok(t)
 }
 /// Explicit local operator approval ONLY; caller must review exact trusted
 /// installed tool profile, request, generated literal argv and expiry.
 /// This is not a remote approval method. The existing ProfileRunner binds
 /// profile+tool+argv+cwd+timeout and durably claims execution once.
 pub fn approve_local(&self,runner:&mut ProfileRunner,grant_id:&str,expires:u64)->runtime_profile::Result<()>{
  runner.approve_local(grant_id,&self.bound_request()?,expires)
 }
 pub fn execute_local(&self,runner:&mut ProfileRunner,document:&str)->runtime_profile::Result<ToolReceipt>{
  runner.execute(document,&self.bound_request()?)
 }
}
/// Reuse existing owner-local diagnostic publisher, exact enrolled RootPolicy,
/// and fixed atomic report. No generic diagnostic path or write from Docs.
pub fn publish_local_diagnostics(policy:&RootPolicy,registration:&DiagnosticRegistration)->Result<PublishedDiagnostic,crate::production_review::diagnostics::PublishError>{
 crate::production_review::diagnostics::publish_known_rehearsal(registration,policy)
}
#[cfg(test)]
mod tests{
 use super::*;
 use crate::runtime_profile::{ReviewedPath,ReviewedTool,RuntimeProfile,Stop,unix_now,Error};
 use std::{fs::{self,DirBuilder},os::unix::fs::DirBuilderExt,path::{Path,PathBuf},sync::atomic::{AtomicU64,Ordering}};
 static NEXT:AtomicU64=AtomicU64::new(0);
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn review(p:&Path)->ReviewedPath{ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()}}
 #[test]fn typed_installed_real_git_literal_argv_exact_grant_and_persisted_receipt(){
  // Free CI installs Git; explicitly review the actual local system tool.
  // No network, repository mutation, shell, or authenticated operation.
  let git=Path::new("/usr/bin/git");assert!(git.is_file());
  let root=Path::new("/tmp").canonicalize().unwrap().join(format!("rust-installed-task-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  DirBuilder::new().mode(0o700).create(&root).unwrap();let _t=Temp(root.clone());
  let p=RuntimeProfile::review_local("installed-version-fixture",&[review(Path::new("/usr/bin"))],&[],None,
       &[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
  let doc="synthetic-installed-task-doc";let runner_root=root.join("rust-runtime-installed-task");
  let mut r=ProfileRunner::create(&runner_root,doc,p).unwrap();
  let req=InstalledVersionRequest{id:"installed-git-fixture-01".into(),tool:VersionTool::Git,profile_digest:r.profile_digest().into(),timeout_seconds:5};
  assert_eq!(req.bound_request().unwrap().args,vec!["--version".to_owned()]);
  assert!(req.execute_local(&mut r,doc).is_err());
  req.approve_local(&mut r,"installed-git-grant-01",unix_now().unwrap()+60).unwrap();
  let mut changed=req.clone();changed.timeout_seconds=6;
  assert_eq!(changed.execute_local(&mut r,doc).unwrap_err(),Error::GrantMismatch);
  let receipt=req.execute_local(&mut r,doc).unwrap();
  assert_eq!(receipt.stop,Stop::Completed);assert_eq!(receipt.exit_code,Some(0));assert!(receipt.stdout.contains("git version"));
  assert_eq!(req.execute_local(&mut r,doc).unwrap_err(),Error::Consumed);
  let digest=r.profile_digest().to_owned();drop(r);
  let r=ProfileRunner::open(&runner_root,doc,&digest).unwrap();
  assert_eq!(r.receipt(&req.id).unwrap(),Some(receipt));
  let summaries=r.completed_receipts(8).unwrap();assert_eq!(summaries.len(),1);assert_eq!(summaries[0].id,req.id);
 }
 #[test]fn installed_version_parser_rejects_arbitrary_paths_and_argv(){
  let r=InstalledVersionRequest{id:"installed-parser-fixture".into(),tool:VersionTool::Git,profile_digest:"a".repeat(64),timeout_seconds:5};
  let text=serde_json::to_string(&r).unwrap();assert_eq!(InstalledVersionRequest::parse(&text).unwrap(),r);
  let bad=text.replace("\"tool\":\"git\"","\"tool\":\"git\",\"argv\":[\"status\"]");
  assert!(InstalledVersionRequest::parse(&bad).is_err());
 }
}
