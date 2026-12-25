//! Concrete trusted user-level reviewed-tool verifier and one-use runner.
//! This is NOT filesystem sandboxing. Confined or unimplemented checks refuse.
use crate::{capability_tool_adapters::{ToolOperation,RequiredCheck,ToolPlan},owner_capabilities::{CapabilityAdmission,CapabilityPolicy,CapabilityAction},provider_credential_scope::{OwnerCredentialScope,CredentialInvocation},production_review::{RootPolicy,LocalReviewRoutes,BackgroundProof},runtime_profile::{ProfileRunner,ToolRequest,ToolReceipt,Stop}};
use sha2::{Digest,Sha256};use std::{collections::BTreeMap,fs::{File,Metadata},io::Read,os::unix::{io::{AsRawFd,FromRawFd},fs::MetadataExt},time::Instant};
type R<T>=Result<T,crate::production_dispatch::Error>;
use crate::production_dispatch::Error;
fn sha(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
fn oid(s:&str)->bool{s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn stamp(m:&Metadata)->(u64,u64,u64,u64,u32,u32,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.nlink(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn owner()->u32{unsafe{libc::geteuid()}}
fn open_child(root:&File,name:&str,dir:bool)->R<File>{if name.contains('/')||name.is_empty()||name=="."||name==".."{return Err(Error::Root)}let n=std::ffi::CString::new(name).map_err(|_|Error::Root)?;
 let fd=unsafe{libc::openat(root.as_raw_fd(),n.as_ptr(),libc::O_RDONLY|libc::O_CLOEXEC|libc::O_NOFOLLOW|libc::O_NONBLOCK|if dir{libc::O_DIRECTORY}else{0})};if fd<0{return Err(Error::Root)}let f=unsafe{File::from_raw_fd(fd)};let m=f.metadata().map_err(|_|Error::Root)?;if m.uid()!=owner()||m.mode()&0o7022!=0||(if dir{!m.is_dir()}else{!m.is_file()||m.nlink()!=1}){return Err(Error::Root)}Ok(f)}
fn read_file(root:&File,name:&str,cap:u64)->R<Vec<u8>>{let f=open_child(root,name,false)?;let m=f.metadata().map_err(|_|Error::Root)?;if m.len()>cap{return Err(Error::Root)}let mut b=vec![];(&f).take(cap+1).read_to_end(&mut b).map_err(|_|Error::Root)?;if b.len()as u64!=m.len()||stamp(&f.metadata().map_err(|_|Error::Root)?)!=stamp(&m){return Err(Error::Root)}Ok(b)}
fn absent(root:&File,name:&str)->R<()> {let n=std::ffi::CString::new(name).map_err(|_|Error::Root)?;let mut m=std::mem::MaybeUninit::<libc::stat>::uninit();let rc=unsafe{libc::fstatat(root.as_raw_fd(),n.as_ptr(),m.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)};if rc==0||std::io::Error::last_os_error().raw_os_error()!=Some(libc::ENOENT){return Err(Error::Root)}Ok(())}
/// Conservative ordinary project config. No include, URL rewrites,
/// external filters, worktree/alternates or arbitrary helper directives.
fn ordinary_git(root:&File)->R<String>{let g=open_child(root,".git",true)?;absent(&g,"commondir")?;absent(&g,"config.worktree")?;
 let objects=open_child(&g,"objects",true)?;let info=open_child(&objects,"info",true)?;absent(&info,"alternates")?;absent(&info,"http-alternates")?;
 let raw=read_file(&g,"config",64*1024)?;let text=std::str::from_utf8(&raw).map_err(|_|Error::Root)?;let mut section=String::new();
 for line in text.lines(){let s=line.trim();if s.is_empty()||s.starts_with('#')||s.starts_with(';'){continue}if s.contains('\\')||s.chars().any(|c|c.is_control()&&c!='\t'){return Err(Error::Root)}
  if s.starts_with('[')&&s.ends_with(']'){let sec=s[1..s.len()-1].trim().to_ascii_lowercase();section=if sec=="core"||sec=="user"{sec}else if sec.starts_with("remote \"")&&sec.ends_with('"'){"remote".into()}else if sec.starts_with("branch \"")&&sec.ends_with('"'){"branch".into()}else{return Err(Error::Root)};continue}
  let(k,v)=s.split_once('=').ok_or(Error::Root)?;let k=k.trim().to_ascii_lowercase();let v=v.trim();
  let allowed=match section.as_str(){"core"=>match k.as_str(){"repositoryformatversion"=>v=="0","bare"=>v=="false","filemode"|"logallrefupdates"|"ignorecase"|"symlinks"|"precomposeunicode"=>matches!(v,"true"|"false"),_=>false},"user"=>matches!(k.as_str(),"name"|"email"),"remote"=>matches!(k.as_str(),"url"|"fetch"|"pushurl"),"branch"=>matches!(k.as_str(),"remote"|"merge"),_=>false};if !allowed{return Err(Error::Root)}
 }Ok(sha(&raw))}
fn safe_stage(root:&File,paths:&[String])->R<()> {for p in paths{let mut parts=p.split('/').peekable();let mut current=root.try_clone().map_err(|_|Error::Root)?;while let Some(n)=parts.next(){current=open_child(&current,n,parts.peek().is_some())?;}}Ok(())}
fn clasp_binding(root:&File,script_id:&str)->R<String>{let raw=read_file(root,".clasp.json",32*1024)?;let v:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|Error::Root)?;if v["scriptId"].as_str()!=Some(script_id){return Err(Error::Root)}
 if let Some(dir)=v.get("rootDir"){let p=dir.as_str().ok_or(Error::Root)?;if !p.is_empty()&&p!="."{let mut current=root.try_clone().map_err(|_|Error::Root)?;for n in p.split('/'){current=open_child(&current,n,true)?;}}}Ok(sha(&raw))}
fn git_env()->BTreeMap<String,String>{[("GIT_CONFIG_NOSYSTEM","1"),("GIT_CONFIG_GLOBAL","/dev/null"),("GIT_CONFIG_SYSTEM","/dev/null"),("GIT_TERMINAL_PROMPT","0")].into_iter().map(|(a,b)|(a.into(),b.into())).collect()}
pub(crate) enum PreflightKind{GitHead,GitHeadTree,GitHeadParent,GitObject(String),GitRemoteHead{repository:String,branch:String,credential_prefix:Vec<String>},ClaspVersion,GitHubAccount}
impl PreflightKind{pub(crate) fn command(self)->(&'static str,Vec<String>){let a=|v:&[&str]|v.iter().map(|s|(*s).into()).collect();match self{Self::GitHead=>("git",a(&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","rev-parse","--verify","HEAD"])),Self::GitHeadTree=>("git",a(&["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD^{tree}"])),Self::GitHeadParent=>("git",a(&["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD^"])),Self::GitObject(o)=>("git",a(&["--no-optional-locks","--no-pager","cat-file","-t",&o])),Self::GitRemoteHead{repository,branch,mut credential_prefix}=>{credential_prefix.extend(a(&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","-c","protocol.https.allow=always","ls-remote","--refs","--",&repository,&format!("refs/heads/{branch}")]));("git",credential_prefix)},Self::ClaspVersion=>("clasp",a(&["--version"])),Self::GitHubAccount=>("gh",a(&["api","--hostname","github.com","user","--jq",".login"]))}}}
/// No unsupported check may be represented as satisfied. Confined remains a
/// distinct unavailable route here. Additional write/build/deploy witnesses
/// require implementation before their categories can be admitted.
pub(crate) fn supports(admission:&CapabilityAdmission)->bool{let Some(p)=admission.tool_plan()else{return false};if !p.checks.contains(&RequiredCheck::TrustedUserLevelBoundary)||p.checks.contains(&RequiredCheck::ExecutionIsolation){return false}
 let CapabilityAction::ReviewedTool{operation}=&admission.request().action else{return matches!(admission.request().action,CapabilityAction::TrustedRustArtifact{..})&&p.category==crate::capability_tool_adapters::ToolCategory::TrustedRustArtifact||matches!(admission.request().action,CapabilityAction::ReviewedCheckpointBuild{..})&&p.category==crate::capability_tool_adapters::ToolCategory::ReviewedCheckpointBuild||matches!(admission.request().action,CapabilityAction::TrustedWorkspaceScript{..}|CapabilityAction::TrustedInlineWorkspaceScript{..})&&p.category==crate::capability_tool_adapters::ToolCategory::TrustedWorkspaceScript};
 matches!(operation,ToolOperation::GitHead{}|ToolOperation::GitStatus{}|ToolOperation::GitLog{..}|ToolOperation::GitDiffStat{..}|ToolOperation::GitStage{..}|ToolOperation::GitCommit{..}|ToolOperation::GitFetch{}|ToolOperation::GitStagingPush{..}|ToolOperation::ClaspStatus{}|ToolOperation::ClaspDeployments{})}
struct LocalReady{request:ToolRequest,plan_digest:String,binding:String,scope:String,cwd:File,env:BTreeMap<String,String>,config_sha:String,credentials:Option<(OwnerCredentialScope,CredentialInvocation)>,post_commit:Option<(String,String)>,post_staging_push:Option<(String,String,String,Vec<String>)>,checkpoint:Option<crate::checkpoint_guard::CheckedCheckpoint>,checkpoint_receipt:Option<serde_json::Value>,script:Option<(crate::trusted_workspace_script::Snapshot,String,crate::trusted_workspace_script::Limits)>,prepared_at:Instant}
fn workspace_script_snapshot(admission:&CapabilityAdmission,plan:&ToolPlan,policy:&RootPolicy)->R<Option<(crate::trusted_workspace_script::Snapshot,String,crate::trusted_workspace_script::Limits)>>{
 let mut found=None;
 for check in &plan.checks{if let RequiredCheck::TrustedWorkspaceScriptInput{relative_source,script_sha256,limits}=check{
  if found.is_some()||!limits.valid()||plan.category!=crate::capability_tool_adapters::ToolCategory::TrustedWorkspaceScript||admission.credential_ref().is_some(){return Err(Error::Approval)}
  let snapshot=match (&admission.request().action,relative_source){
   (CapabilityAction::TrustedWorkspaceScript{entrypoint,source_sha256,..},Some(path))if entrypoint==path&&source_sha256==script_sha256=>crate::trusted_workspace_script::Snapshot::from_owner_file(policy,&plan.root_alias,path,script_sha256),
   (CapabilityAction::TrustedInlineWorkspaceScript{script_text,script_sha256:want,..},None)if want==script_sha256=>crate::trusted_workspace_script::Snapshot::from_text(script_text,script_sha256,16*1024),
   _=>return Err(Error::Approval),
  }.map_err(|_|Error::Root)?;
  found=Some((snapshot,script_sha256.clone(),limits.clone()));
 }}
 if found.is_some()!=(plan.category==crate::capability_tool_adapters::ToolCategory::TrustedWorkspaceScript){return Err(Error::Approval)}Ok(found)
}
fn ready(admission:&CapabilityAdmission,runner:&ProfileRunner,policy:&RootPolicy)->R<LocalReady>{
 if !supports(admission){return Err(Error::Unsupported)}let p=admission.tool_plan().ok_or(Error::Unsupported)?;let plan_digest=p.fingerprint().map_err(|_|Error::Approval)?;let mut req=p.profile_request().map_err(|_|Error::Approval)?;
 if p.tool==crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS{admission.verify_fixed_github_artifact(runner).map_err(|_|Error::Approval)?;}else{runner.verify_reviewed_tool_hash(&p.tool).map_err(|_|Error::Profile)?;}
 let (scope,cwd)=runner.production_recipe_scope(policy,&p.root_alias,&req).map_err(|_|Error::Profile)?;
 let mut env=if p.tool=="git"{git_env()}else{BTreeMap::new()};let mut credentials=None;
 if let Some(reference)=admission.credential_ref(){let c=OwnerCredentialScope::load(&reference.path,&reference.sha256).map_err(|_|Error::Approval)?;let inv=c.prepare_admission(admission,runner).map_err(|_|Error::Approval)?;req.args=inv.args().to_vec();req.fingerprint().map_err(|_|Error::Profile)?;env.extend(inv.env().clone());credentials=Some((c,inv))}
 let mut checkpoint=None;let mut checkpoint_receipt=None;
 for check in &p.checks{if let RequiredCheck::ReviewedCheckpointBuild{manifest_file,manifest_sha256,lock_file,guard_artifact_sha256,task}=check{
  let cp=crate::checkpoint_guard::CheckpointManifest::read_owner_manifest(manifest_file,manifest_sha256).map_err(|_|Error::Root)?;
  if cp.profile_digest()!=runner.profile_digest()||cp.task_request(&p.id,task).map_err(|_|Error::Root)?!=req{return Err(Error::Conflict)}
  let raw=cp.canonical_bytes().map_err(|_|Error::Root)?;let value:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|Error::Root)?;if value["reviewed_guard_artifact_sha256"]!=*guard_artifact_sha256{return Err(Error::Conflict)}
  checkpoint_receipt=Some(serde_json::json!({"verified_checkpoint_sha256":manifest_sha256,"declared_source_commit":value["declared_source_commit"],"declared_source_commit_independently_verified":false,"task":task}));
  checkpoint=Some(cp.lock_and_verify_task(lock_file,task).map_err(|_|Error::Root)?);
 }}
 let script=workspace_script_snapshot(admission,p,policy)?;
 let config_sha=verify_checks(admission,p,runner,&cwd,&env,credentials.as_ref(),checkpoint.as_ref(),script.as_ref(),true)?;
 let cred=credentials.as_ref().map(|(_,v)|v.binding_digest()).unwrap_or("-");
 let binding=sha(&serde_json::to_vec(&("eclipse-trusted-tool-runtime-v1",admission.fingerprint(),&plan_digest,cred,&scope,&req,&env,&config_sha)).map_err(|_|Error::Approval)?);
 let post_commit=match &admission.request().action{CapabilityAction::ReviewedTool{operation:ToolOperation::GitCommit{expected_head,expected_index_tree,..}}=>Some((expected_head.clone(),expected_index_tree.clone())),_=>None};let post_staging_push=if let CapabilityAction::ReviewedTool{operation:ToolOperation::GitStagingPush{source_commit,..}}=&admission.request().action{let (repository,branch)=git_destination(p)?;let(_,inv)=credentials.as_ref().ok_or(Error::Approval)?;Some((repository,branch,source_commit.clone(),credential_prefix(inv)?))}else{None};Ok(LocalReady{request:req,plan_digest,binding,scope,cwd,env,config_sha,credentials,post_commit,post_staging_push,checkpoint,checkpoint_receipt,script,prepared_at:Instant::now()})
}

fn git_destination(plan:&ToolPlan)->R<(String,String)>{plan.checks.iter().find_map(|x|match x{RequiredCheck::ApprovedGitHttpsDestination{repository,branch}=>Some((repository.clone(),branch.clone())),_=>None}).ok_or(Error::Approval)}
fn credential_prefix(inv:&CredentialInvocation)->R<Vec<String>>{let a=inv.args();if a.len()<8||a[0]!="-c"||a[1]!="credential.helper="||a[2]!="-c"||!a[3].starts_with("credential.https://github.com.helper=!")||a[4]!="-c"||a[5]!="credential.useHttpPath=true"||a[6]!="-c"||a[7]!="credential.interactive=false"{return Err(Error::Approval)}Ok(a[..8].to_vec())}
fn parse_remote_head(raw:&str,branch:&str)->R<Option<String>>{if raw.is_empty(){return Ok(None)}let mut lines=raw.lines();let l=lines.next().ok_or(Error::Conflict)?;let(h,r)=l.split_once('\t').ok_or(Error::Conflict)?;if lines.next().is_some()||!oid(h)||r!=format!("refs/heads/{branch}"){return Err(Error::Conflict)}Ok(Some(h.into()))}
fn remote_head(runner:&ProfileRunner,cwd:&File,env:&BTreeMap<String,String>,repository:&str,branch:&str,prefix:&[String])->R<Option<String>>{let raw=runner.reviewed_tool_preflight(cwd,PreflightKind::GitRemoteHead{repository:repository.into(),branch:branch.into(),credential_prefix:prefix.to_vec()},env).map_err(|_|Error::Profile)?;parse_remote_head(&raw,branch)}
fn verify_checks(admission:&CapabilityAdmission,plan:&ToolPlan,runner:&ProfileRunner,cwd:&File,env:&BTreeMap<String,String>,credentials:Option<&(OwnerCredentialScope,CredentialInvocation)>,checkpoint:Option<&crate::checkpoint_guard::CheckedCheckpoint>,script:Option<&(crate::trusted_workspace_script::Snapshot,String,crate::trusted_workspace_script::Limits)>,initial:bool)->R<String>{
 let mut config=if plan.tool=="git"{ordinary_git(cwd)?}else{String::new()};for check in &plan.checks{match check{
 RequiredCheck::ProfileToolIdentity=>{if plan.tool==crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS{admission.verify_fixed_github_artifact(runner).map_err(|_|Error::Approval)?;}else{runner.verify_reviewed_tool_hash(&plan.tool).map_err(|_|Error::Profile)?;}},
 RequiredCheck::RootIdentity|RequiredCheck::OwnerGrantAndExpiry|RequiredCheck::TrustedUserLevelBoundary=>{},
 RequiredCheck::OrdinaryGitConfigAndNoExternalHooks=>{if config.is_empty(){return Err(Error::Root)}},
 RequiredCheck::ExactHead{oid:want}=>if runner.reviewed_tool_preflight(cwd,PreflightKind::GitHead,env).map_err(|_|Error::Profile)?!=*want{return Err(Error::Conflict)},
 RequiredCheck::SourceCommitInApprovedProject{oid:want}=>{if !oid(want)||runner.reviewed_tool_preflight(cwd,PreflightKind::GitObject(want.clone()),env).map_err(|_|Error::Profile)?!="commit"{return Err(Error::Conflict)}},
 RequiredCheck::SafeGitStagePaths{paths}=>safe_stage(cwd,paths)?,
 RequiredCheck::ExactIndexTree{oid:want}=>{let g=open_child(cwd,".git",true)?;let index=read_file(&g,"index",16*1024*1024)?;if crate::trusted_git_index::exact_index_tree(&index).map_err(|_|Error::Root)?!=*want{return Err(Error::Conflict)}},
 RequiredCheck::ApprovedGitHttpsDestination{..}=>{let(_,inv)=credentials.ok_or(Error::Approval)?;let account=inv.account_check().ok_or(Error::Approval)?;if initial{let who=runner.reviewed_tool_preflight(cwd,PreflightKind::GitHubAccount,env).map_err(|_|Error::Profile)?;if !account.matches_login(&who){return Err(Error::Approval)}}},
 RequiredCheck::ReviewedCheckpointBuild{manifest_sha256,..}=>{let checked=checkpoint.ok_or(Error::Approval)?;checked.verify_pinned_cwd(cwd).map_err(|_|Error::Root)?;config=manifest_sha256.clone();},
 RequiredCheck::TrustedWorkspaceScriptInput{script_sha256,limits,..}=>{let(snapshot,digest,bound)=script.ok_or(Error::Approval)?;if digest!=script_sha256||bound!=limits||!env.is_empty()||credentials.is_some(){return Err(Error::Approval)}snapshot.verify(script_sha256).map_err(|_|Error::Root)?;config=sha(&serde_json::to_vec(check).map_err(|_|Error::Approval)?);},
 RequiredCheck::TrustedRustArtifactIdentity{artifact_path,artifact_sha256,source_sha256}=>{if plan.tool==crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS{admission.verify_fixed_github_artifact(runner).map_err(|_|Error::Approval)?;}else{runner.verify_trusted_rust_artifact(&plan.tool,artifact_path,artifact_sha256).map_err(|_|Error::Profile)?;}config=sha(format!("{artifact_sha256}\n{source_sha256}").as_bytes());},
 RequiredCheck::SafeArtifactPaths{paths}=>safe_stage(cwd,paths)?,
 RequiredCheck::StagingRemoteHead{oid:expected}=>{if plan.category!=crate::capability_tool_adapters::ToolCategory::GitStagingPush{return Err(Error::Unsupported)}if initial{let(repository,branch)=git_destination(plan)?;let(_,inv)=credentials.ok_or(Error::Approval)?;if remote_head(runner,cwd,env,&repository,&branch,&credential_prefix(inv)?)?!=*expected{return Err(Error::Conflict)}}},
 RequiredCheck::ExternalReceiptNoReplay if plan.category==crate::capability_tool_adapters::ToolCategory::GitStagingPush=>{}, // actual shared post-claim one-use permit is mandatory below
 RequiredCheck::ClaspLocalScriptBinding{script_id,dialect}=>{if credentials.is_none(){return Err(Error::Approval)}config=clasp_binding(cwd,script_id)?;if initial{let v=runner.reviewed_tool_preflight(cwd,PreflightKind::ClaspVersion,&BTreeMap::new()).map_err(|_|Error::Profile)?;let major=v.trim_start_matches('v').split('.').next().unwrap_or("");if major!=match dialect{crate::capability_tool_adapters::ClaspDialect::V2=>"2",crate::capability_tool_adapters::ClaspDialect::V3=>"3"}{return Err(Error::Profile)}}},
 _=>return Err(Error::Unsupported)
 }}
 if let Some((c,inv))=credentials{c.recheck_admission(admission,inv).map_err(|_|Error::Approval)?}if config.is_empty(){return Err(Error::Unsupported)}Ok(config)
}
/// Read-only preflight before standing queue enrollment. Never starts a
/// mutating git/clasp command or creates a grant.
pub(crate) fn candidate(admission:&CapabilityAdmission,runner:&ProfileRunner,policy:&RootPolicy)->R<()>{if !supports(admission){return Err(Error::Unsupported)}let p=admission.tool_plan().ok_or(Error::Unsupported)?;if p.category==crate::capability_tool_adapters::ToolCategory::ReviewedCheckpointBuild{runner.verify_reviewed_tool_hash(&p.tool).map_err(|_|Error::Profile)?;let request=p.profile_request().map_err(|_|Error::Approval)?;runner.production_recipe_scope(policy,&p.root_alias,&request).map_err(|_|Error::Profile)?;return Ok(())}ready(admission,runner,policy).map(|_|())}
pub(crate) struct ReviewedExecutionResult{pub(crate) receipt:ToolReceipt,pub(crate) postcondition:Option<serde_json::Value>}
pub(crate) struct PreparedReviewedTool{runner:ProfileRunner,local:LocalReady,policy:RootPolicy,capabilities:CapabilityPolicy,grant:String,expires:u64,doc:String}
impl PreparedReviewedTool{
 pub(crate) fn prepare(proof:&BackgroundProof,routes:&LocalReviewRoutes,policy:&RootPolicy,capabilities:&CapabilityPolicy,mut runner:ProfileRunner)->R<Self>{
  let admission=capabilities.authorize_tool_extended(proof.request(),routes,policy).map_err(|_|Error::Approval)?;
  if proof.root_alias()!=admission.request().root_alias||proof.expires_at()!=admission.request().expires_at{return Err(Error::Conflict)}
  let local=ready(&admission,&runner,policy)?;if local.request.tool==crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS{runner.bind_fixed_github_artifact(&admission).map_err(|_|Error::Approval)?;}let grant=proof.grant_id().to_owned();let expires=proof.expires_at();let doc=proof.doc_id().to_owned();
  let cwd=local.cwd.try_clone().map_err(|_|Error::Root)?;
  if runner.approve_production_recipe(&grant,&local.request,expires,&local.binding,&local.scope,cwd).is_err(){runner.verify_scoped_recipe_approved(&doc,&grant,&local.request,&local.binding,&local.scope,expires).map_err(|_|Error::Approval)?}
  Ok(Self{runner,local,policy:policy.clone(),capabilities:capabilities.clone(),grant,expires,doc})
 }
 pub(crate) fn binding(&self)->&str{&self.local.binding}pub(crate) fn scope(&self)->&str{&self.local.scope}pub(crate) fn plan_digest(&self)->&str{&self.local.plan_digest}pub(crate) fn profile_digest(&self)->&str{&self.local.request.profile_digest}pub(crate) fn checkpoint_receipt(&self)->Option<&serde_json::Value>{self.local.checkpoint_receipt.as_ref()}
 pub(crate) fn recheck(&self,proof:&BackgroundProof,routes:&LocalReviewRoutes)->R<()>{
  if self.local.prepared_at.elapsed().as_secs()>30||proof.grant_id()!=self.grant||proof.expires_at()!=self.expires||proof.doc_id()!=self.doc{return Err(Error::PreparedExpired)}
  let a=self.capabilities.authorize_tool_extended(proof.request(),routes,&self.policy).map_err(|_|Error::Approval)?;let p=a.tool_plan().ok_or(Error::Approval)?;
  if p.fingerprint().map_err(|_|Error::Approval)?!=self.local.plan_digest{return Err(Error::Conflict)}
  let (s,cwd)=self.runner.production_recipe_scope(&self.policy,proof.root_alias(),&self.local.request).map_err(|_|Error::Profile)?;if s!=self.local.scope{return Err(Error::Conflict)}
  let before=self.local.cwd.metadata().map_err(|_|Error::Root)?;let after=cwd.metadata().map_err(|_|Error::Root)?;if (before.dev(),before.ino())!=(after.dev(),after.ino()){return Err(Error::Root)}
  let fresh=workspace_script_snapshot(&a,p,&self.policy)?;if fresh.is_some()!=self.local.script.is_some(){return Err(Error::Conflict)}
  if let (Some((_,d,l)),Some((sealed,old_d,old_l)))=(&fresh,&self.local.script){if d!=old_d||l!=old_l{return Err(Error::Conflict)}sealed.verify(old_d).map_err(|_|Error::Root)?;}
  if verify_checks(&a,p,&self.runner,&cwd,&self.local.env,self.local.credentials.as_ref(),self.local.checkpoint.as_ref(),self.local.script.as_ref(),false)?!=self.local.config_sha{return Err(Error::Conflict)}
  self.runner.verify_scoped_recipe_approved(&self.doc,&self.grant,&self.local.request,&self.local.binding,&self.local.scope,self.expires).map_err(|_|Error::Approval)
 }
 pub(crate) fn execute(mut self,permit:crate::production_dispatch::ReviewedToolRunPermit)->R<ReviewedExecutionResult>{
  let post_cwd=self.local.cwd.try_clone().map_err(|_|Error::Root)?;
  let (x,script_proof)=if let Some((snapshot,digest,limits))=self.local.script{
   let evidence=serde_json::json!({"verified_script_sha256":digest,"sealed_data_stdin":true,"filesystem_network_sandbox":false,"trusted_user_level":true,"interpreter":self.local.request.tool,"limits":limits});
   let ran=self.runner.execute_production_workspace_script(permit,&self.doc,&self.grant,&self.local.request,&self.local.binding,&self.local.scope,self.local.cwd,snapshot,&digest,limits).map_err(|_|Error::Held)?;
   (ran,Some(evidence))
  }else{(self.runner.execute_production_reviewed_tool(permit,&self.doc,&self.grant,&self.local.request,&self.local.binding,&self.local.scope,self.local.cwd,&self.local.env).map_err(|_|Error::Held)?,None)};
  let terminal=self.runner.verify_scoped_recipe_terminal(&self.doc,&self.grant,&self.local.request,&self.local.binding,&self.local.scope).map_err(|_|Error::Held)?;
  if x!=terminal||x.cleanup_incomplete||x.stop==Stop::SupervisionError{return Err(Error::Held)}if let Some(checked)=&self.local.checkpoint{checked.verify_after().map_err(|_|Error::Held)?;}let mut postcondition=script_proof;if let Some((head,tree))=self.local.post_commit{if x.stop!=Stop::Completed{return Err(Error::Held)}if x.exit_code==Some(0){let parent=self.runner.reviewed_tool_preflight(&post_cwd,PreflightKind::GitHeadParent,&self.local.env).map_err(|_|Error::Held)?;let actual_tree=self.runner.reviewed_tool_preflight(&post_cwd,PreflightKind::GitHeadTree,&self.local.env).map_err(|_|Error::Held)?;if parent!=head||actual_tree!=tree{return Err(Error::Held)}postcondition=Some(serde_json::json!({"verified_commit_parent":head,"verified_commit_tree":tree}));}}if let Some((repository,branch,source,prefix))=self.local.post_staging_push{if x.stop!=Stop::Completed||x.exit_code!=Some(0){return Err(Error::Held)}if remote_head(&self.runner,&post_cwd,&self.local.env,&repository,&branch,&prefix).map_err(|_|Error::Held)?!=Some(source.clone()){return Err(Error::Held)}postcondition=Some(serde_json::json!({"verified_remote_head":source,"verified_branch":branch,"nonforce":true,"atomic_compare_and_swap":false}));}Ok(ReviewedExecutionResult{receipt:x,postcondition})
 }
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn remote_head_requires_exact_single_ref_or_absence(){let oid="a".repeat(40);let raw=format!("{oid}\trefs/heads/experiment/fixture");assert_eq!(parse_remote_head(&raw,"experiment/fixture").unwrap(),Some(oid));assert_eq!(parse_remote_head("","experiment/fixture").unwrap(),None);assert!(parse_remote_head(&raw,"main").is_err());assert!(parse_remote_head(&(raw.clone()+"\n"+&raw),"experiment/fixture").is_err());}
 #[test]fn ordinary_config_refuses_include_filter_and_external_worktree(){use std::{fs,os::unix::fs::DirBuilderExt};let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let path=std::env::temp_dir().join(format!("trusted-git-config-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&path).unwrap();struct Cleanup(std::path::PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(path.clone());fs::create_dir_all(path.join(".git/objects/info")).unwrap();let f=File::open(&path).unwrap();let cfg=path.join(".git/config");fs::write(&cfg,"[core]\nrepositoryformatversion = 0\nbare = false\nfilemode = true\n").unwrap();assert!(ordinary_git(&f).is_ok());for bad in ["[include]\npath = /etc/secret\n","[filter \"bad\"]\nprocess = sh\n","[core]\nworktree = /etc\n"]{fs::write(&cfg,bad).unwrap();assert!(ordinary_git(&f).is_err());}fs::write(&cfg,"[core]\nrepositoryformatversion = 0\nbare = false\n").unwrap();fs::write(path.join(".git/objects/info/alternates"),"/other").unwrap();assert!(ordinary_git(&f).is_err());}
}
