//! Deterministic argument planning for reusable owner-reviewed project capabilities.
//! This module does not authorize a request, grant execution, or launch a tool.
//! The shared capability evaluator must bind the complete plan and verify every
//! required precondition before consuming its durable one-use production grant.
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::collections::BTreeSet;

#[derive(Clone,Copy,Debug,PartialEq,Eq,Ord,PartialOrd,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ToolCategory{GitHistory,GitFetch,GitStage,GitCommit,GitPush,GitStagingPush,ClaspInspect,ClaspReplace,ClaspVersion,ClaspDeploy,ReviewedBuild,TrustedRustArtifact,ReviewedCheckpointBuild,TrustedWorkspaceScript}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(rename_all="snake_case")]
pub enum ClaspDialect{V2,V3}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct GitDestination{pub https_repository:String,pub branch:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct ClaspDestination{pub script_id:String,pub deployment_id:String,pub dialect:ClaspDialect}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct ToolScope{
 pub execution_boundary:ExecutionBoundary,pub build_checkpoints:BTreeSet<BuildCheckpoint>,
 pub root_alias:String,pub profile_digest:String,pub categories:BTreeSet<ToolCategory>,
 pub git_destination:Option<GitDestination>,pub clasp_destination:Option<ClaspDestination>,
 pub build_tasks:BTreeSet<BuildTask>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(rename_all="snake_case")]
pub enum ExecutionBoundary{Confined,TrustedUserLevel}
#[derive(Clone,Debug,PartialEq,Eq,Ord,PartialOrd,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct BuildCheckpoint{pub source_commit:String,pub dependency_sha256:String}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Ord,PartialOrd,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum BuildTask{CargoCheck,CargoTest,CargoBuild,NpmBuild,NpmTest,NpmLint}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
pub enum ToolOperation{
 GitHead{},GitStatus{},GitLog{limit:u8},GitDiffStat{base_commit:String},
 GitFetch{},GitStage{paths:Vec<String>,expected_head:String},
 GitCommit{expected_head:String,expected_index_tree:String,message:String},
 GitPush{source_commit:String,expected_remote_head:String},
 GitStagingPush{source_commit:String,expected_remote_head:Option<String>},
 ClaspStatus{},ClaspDeployments{},
 ClaspReplace{source_sha256:String,expected_remote_sha256:String},
 ClaspVersion{source_sha256:String,expected_remote_sha256:String,description:String},
 ClaspDeploy{version:u32,expected_current_version:u32,expected_remote_sha256:String,version_sha256:String},
 ReviewedBuild{task:BuildTask,source_commit:String,dependency_sha256:String},
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct ToolPlanRequest{pub id:String,pub root_alias:String,pub operation:ToolOperation}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(rename_all="snake_case")]
pub enum Effect{ReadOnly,LocalMutation,ReviewedProjectCode,ExternalMutation}
/// Required witnesses are not optional hints. The execution adapter must
/// independently verify them at time of use, including existing tool/profile
/// identity, actual confinement, and fresh owner authority. Unsupported check
/// => deny. Remote expected state is a check, not an atomic CAS guarantee.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="check",rename_all="snake_case")]
pub enum RequiredCheck{
 ProfileToolIdentity,RootIdentity,OwnerGrantAndExpiry,ExecutionIsolation,TrustedUserLevelBoundary,
 OrdinaryGitConfigAndNoExternalHooks,ExactHead{oid:String},ExactIndexTree{oid:String},SafeGitStagePaths{paths:Vec<String>},
 ApprovedGitHttpsDestination{repository:String,branch:String},RemoteGitHead{oid:String},StagingRemoteHead{oid:Option<String>},SourceCommitInApprovedProject{oid:String},
 ClaspLocalScriptBinding{script_id:String,dialect:ClaspDialect},ClaspExactDeployment{deployment_id:String,current_version:u32},
 ClaspReviewedFileSet{sha256:String},ClaspRemoteContent{sha256:String},
 ClaspRequestedVersion{version:u32,sha256:String},VerifiedReleaseCheckpoint{sha256:String},VerifiedGitChangeGate{oid:String},TrustedReviewedProjectCode,DependencyCheckpoint{sha256:String},
 ExternalReceiptNoReplay,TrustedWorkspaceScriptInput{relative_source:Option<String>,script_sha256:String,limits:crate::trusted_workspace_script::Limits},TrustedRustArtifactIdentity{artifact_path:std::path::PathBuf,artifact_sha256:String,source_sha256:String},SafeArtifactPaths{paths:Vec<String>},ReviewedCheckpointBuild{manifest_file:std::path::PathBuf,manifest_sha256:String,lock_file:std::path::PathBuf,guard_artifact_sha256:String,task:crate::checkpoint_guard::FixedTask},
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct ToolPlan{
 pub id:String,pub root_alias:String,pub profile_digest:String,pub scope_sha256:String,
 pub category:ToolCategory,pub tool:String,pub args:Vec<String>,pub cwd:String,pub timeout_seconds:u64,
 pub effect:Effect,pub checks:Vec<RequiredCheck>,
}
impl ToolPlan{
 pub fn fingerprint(&self)->Result<String,Error>{hash(self)}
 /// Deterministic conversion only; does not confer a runtime/global permit.
 pub fn profile_request(&self)->Result<crate::runtime_profile::ToolRequest,Error>{let r=crate::runtime_profile::ToolRequest{id:self.id.clone(),profile_digest:self.profile_digest.clone(),tool:self.tool.clone(),args:self.args.clone(),cwd:self.cwd.clone(),timeout_seconds:self.timeout_seconds};r.fingerprint().map_err(|_|Error::InvalidRequest)?;Ok(r)}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Error{InvalidScope,InvalidRequest,CategoryDenied,DestinationDenied,CheckpointRequired}
fn hash<T:Serialize>(x:&T)->Result<String,Error>{let raw=serde_json::to_vec(x).map_err(|_|Error::InvalidRequest)?;Ok(format!("{:x}",Sha256::digest(raw)))}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))&&s.bytes().any(|x|x!=b'0')}
fn id(s:&str)->bool{(8..=64).contains(&s.len())&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|x|x.is_ascii_alphanumeric()||b"_-".contains(&x))}
fn alias(s:&str)->bool{(8..=64).contains(&s.len())&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|x|x.is_ascii_alphanumeric()||b"_-".contains(&x))}
fn token(s:&str)->bool{(5..=200).contains(&s.len())&&s.bytes().all(|x|x.is_ascii_alphanumeric()||b"_-".contains(&x))}
fn branch(s:&str)->bool{(1..=100).contains(&s.len())&&s.split('/').all(|x|!x.is_empty()&&!x.starts_with('.')&&!x.starts_with('-')&&!x.ends_with('.')&&!x.ends_with(".lock")&&!x.contains("..")&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))}
fn repository(s:&str)->bool{
 let Some(rest)=s.strip_prefix("https://github.com/")else{return false};let Some(path)=rest.strip_suffix(".git")else{return false};let Some((owner,name))=path.split_once('/')else{return false};
 [owner,name].into_iter().all(|x|(1..=100).contains(&x.len())&&x.as_bytes()[0].is_ascii_alphanumeric()&&!x.contains("..")&&x.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))
}
fn known_path(s:&str)->bool{
 // No pathspec magic, globbing, credential/dot entries, relative escapes or
 // options; actual component-by-component identity is a required witness.
 (1..=200).contains(&s.len())&&s.split('/').all(|p|!p.is_empty()&&!p.starts_with('.')&&!p.starts_with('-')&&
  !matches!(p.to_ascii_lowercase().as_str(),"token.json"|"credentials.json"|"id_rsa"|"id_ed25519"|"node_modules"|"target")&&
  p.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))
}
fn label(s:&str,limit:usize)->bool{!s.trim().is_empty()&&s.len()<=limit&&!s.chars().any(char::is_control)}
fn oid(s:&str)->Result<(),Error>{if hex(s,40){Ok(())}else{Err(Error::CheckpointRequired)}}
fn sha(s:&str)->Result<(),Error>{if hex(s,64){Ok(())}else{Err(Error::CheckpointRequired)}}
fn args(a:&[&str])->Vec<String>{a.iter().map(|x|(*x).to_owned()).collect()}
fn git_args()->Vec<String>{args(&["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","-c","protocol.https.allow=always","-c","submodule.recurse=false","-c","push.followTags=false","-c","push.pushOption="])}
fn category(op:&ToolOperation)->ToolCategory{use ToolOperation::*;match op{
 GitHead{}|GitStatus{}|GitLog{..}|GitDiffStat{..}=>ToolCategory::GitHistory,GitFetch{}=>ToolCategory::GitFetch,GitStage{..}=>ToolCategory::GitStage,GitCommit{..}=>ToolCategory::GitCommit,GitPush{..}=>ToolCategory::GitPush,GitStagingPush{..}=>ToolCategory::GitStagingPush,
 ClaspStatus{}|ClaspDeployments{}=>ToolCategory::ClaspInspect,ClaspReplace{..}=>ToolCategory::ClaspReplace,ClaspVersion{..}=>ToolCategory::ClaspVersion,ClaspDeploy{..}=>ToolCategory::ClaspDeploy,ReviewedBuild{..}=>ToolCategory::ReviewedBuild}}
impl ToolScope{
 pub fn validate(&self)->Result<(),Error>{
  if !alias(&self.root_alias)||!hex(&self.profile_digest,64)||self.categories.is_empty()||self.categories.contains(&ToolCategory::TrustedRustArtifact)||self.categories.contains(&ToolCategory::ReviewedCheckpointBuild)||self.categories.contains(&ToolCategory::TrustedWorkspaceScript){return Err(Error::InvalidScope)}
  let git=self.categories.contains(&ToolCategory::GitFetch)||self.categories.contains(&ToolCategory::GitPush)||self.categories.contains(&ToolCategory::GitStagingPush);
  if git!=self.git_destination.is_some()||self.git_destination.as_ref().is_some_and(|x|!repository(&x.https_repository)||!branch(&x.branch)){return Err(Error::InvalidScope)}
  if self.categories.contains(&ToolCategory::GitStagingPush)&&self.git_destination.as_ref().is_none_or(|x|!["experiment/","staging/","feature/","test/","dot/"].iter().any(|p|x.branch.starts_with(p))){return Err(Error::InvalidScope)}
  let clasp=self.categories.iter().any(|x|matches!(x,ToolCategory::ClaspInspect|ToolCategory::ClaspReplace|ToolCategory::ClaspVersion|ToolCategory::ClaspDeploy));
  if clasp!=self.clasp_destination.is_some()||self.clasp_destination.as_ref().is_some_and(|x|!token(&x.script_id)||!token(&x.deployment_id)){return Err(Error::InvalidScope)}
  if self.categories.contains(&ToolCategory::ReviewedBuild)==self.build_tasks.is_empty()||self.categories.contains(&ToolCategory::ReviewedBuild)==self.build_checkpoints.is_empty()||self.build_checkpoints.len()>32||self.build_checkpoints.iter().any(|c|!hex(&c.source_commit,40)||!hex(&c.dependency_sha256,64)){return Err(Error::InvalidScope)}
  Ok(())
 }
 pub fn plan(&self,request:&ToolPlanRequest)->Result<ToolPlan,Error>{
  self.validate()?;if !id(&request.id)||request.root_alias!=self.root_alias{return Err(Error::InvalidRequest)}
  let cat=category(&request.operation);if !self.categories.contains(&cat){return Err(Error::CategoryDenied)}
  let mut checks=vec![RequiredCheck::ProfileToolIdentity,RequiredCheck::RootIdentity,RequiredCheck::OwnerGrantAndExpiry,match self.execution_boundary{ExecutionBoundary::Confined=>RequiredCheck::ExecutionIsolation,ExecutionBoundary::TrustedUserLevel=>RequiredCheck::TrustedUserLevelBoundary}];
  let(mut tool,mut argv,mut effect,mut timeout)=(String::from("git"),git_args(),Effect::ReadOnly,15);
  use ToolOperation::*;
  match &request.operation{
   GitHead{}=>argv.extend(args(&["rev-parse","--verify","HEAD"])),
   GitStatus{}=>argv.extend(args(&["status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"])),
   GitLog{limit}=>{if !(1..=100).contains(limit){return Err(Error::InvalidRequest)}argv.extend(args(&["log","--format=%H %s","--no-show-signature"]));argv.push(format!("-{limit}"));argv.push("HEAD".into())}
   GitDiffStat{base_commit}=>{oid(base_commit)?;checks.push(RequiredCheck::SourceCommitInApprovedProject{oid:base_commit.clone()});argv.extend(args(&["diff","--no-ext-diff","--no-textconv","--stat"]));argv.push(base_commit.clone());argv.push("--".into())}
   GitFetch{}=>{let d=self.git_destination.as_ref().ok_or(Error::DestinationDenied)?;checks.push(RequiredCheck::ApprovedGitHttpsDestination{repository:d.https_repository.clone(),branch:d.branch.clone()});effect=Effect::LocalMutation;timeout=60;argv.extend(args(&["fetch","--no-tags","--no-recurse-submodules","--"]));argv.push(d.https_repository.clone());argv.push(format!("refs/heads/{}",d.branch));}
   GitStage{paths,expected_head}=>{oid(expected_head)?;if paths.is_empty()||paths.len()>12||paths.iter().any(|p|!known_path(p))||paths.iter().collect::<BTreeSet<_>>().len()!=paths.len(){return Err(Error::InvalidRequest)}checks.push(RequiredCheck::ExactHead{oid:expected_head.clone()});checks.push(RequiredCheck::SafeGitStagePaths{paths:paths.clone()});effect=Effect::LocalMutation;argv.extend(args(&["--literal-pathspecs","add","--"]));argv.extend(paths.clone());}
   GitCommit{expected_head,expected_index_tree,message}=>{oid(expected_head)?;oid(expected_index_tree)?;if !label(message,240){return Err(Error::InvalidRequest)}checks.push(RequiredCheck::ExactHead{oid:expected_head.clone()});checks.push(RequiredCheck::ExactIndexTree{oid:expected_index_tree.clone()});effect=Effect::LocalMutation;timeout=30;argv.extend(args(&["-c","commit.gpgsign=false","commit","--no-verify","--no-gpg-sign","-m"]));argv.push(message.clone());}
   GitPush{source_commit,expected_remote_head}=>{oid(source_commit)?;oid(expected_remote_head)?;let d=self.git_destination.as_ref().ok_or(Error::DestinationDenied)?;checks.push(RequiredCheck::ApprovedGitHttpsDestination{repository:d.https_repository.clone(),branch:d.branch.clone()});checks.push(RequiredCheck::SourceCommitInApprovedProject{oid:source_commit.clone()});checks.push(RequiredCheck::RemoteGitHead{oid:expected_remote_head.clone()});checks.push(RequiredCheck::VerifiedGitChangeGate{oid:source_commit.clone()});checks.push(RequiredCheck::ExternalReceiptNoReplay);effect=Effect::ExternalMutation;timeout=60;argv.extend(args(&["push","--porcelain","--no-verify","--no-recurse-submodules","--"]));argv.push(d.https_repository.clone());argv.push(format!("{source_commit}:refs/heads/{}",d.branch));}
   GitStagingPush{source_commit,expected_remote_head}=>{oid(source_commit)?;if let Some(h)=expected_remote_head{oid(h)?}let d=self.git_destination.as_ref().ok_or(Error::DestinationDenied)?;checks.push(RequiredCheck::ApprovedGitHttpsDestination{repository:d.https_repository.clone(),branch:d.branch.clone()});checks.push(RequiredCheck::SourceCommitInApprovedProject{oid:source_commit.clone()});checks.push(RequiredCheck::ExactHead{oid:source_commit.clone()});checks.push(RequiredCheck::StagingRemoteHead{oid:expected_remote_head.clone()});checks.push(RequiredCheck::ExternalReceiptNoReplay);effect=Effect::ExternalMutation;timeout=60;argv.extend(args(&["push","--porcelain","--no-verify","--no-recurse-submodules","--"]));argv.push(d.https_repository.clone());argv.push(format!("{source_commit}:refs/heads/{}",d.branch));}
   ClaspStatus{}|ClaspDeployments{}|ClaspReplace{..}|ClaspVersion{..}|ClaspDeploy{..}=>{
    let d=self.clasp_destination.as_ref().ok_or(Error::DestinationDenied)?;tool="clasp".into();timeout=45;checks.push(RequiredCheck::ClaspLocalScriptBinding{script_id:d.script_id.clone(),dialect:d.dialect});
    let legacy=d.dialect==ClaspDialect::V2;
    match &request.operation{
     ClaspStatus{}=>argv=args(&[if legacy{"status"}else{"show-file-status"}]),
     ClaspDeployments{}=>argv=args(&[if legacy{"deployments"}else{"list-deployments"}]),
     ClaspReplace{source_sha256,expected_remote_sha256}=>{sha(source_sha256)?;sha(expected_remote_sha256)?;checks.push(RequiredCheck::ClaspReviewedFileSet{sha256:source_sha256.clone()});checks.push(RequiredCheck::ClaspRemoteContent{sha256:expected_remote_sha256.clone()});checks.push(RequiredCheck::VerifiedReleaseCheckpoint{sha256:source_sha256.clone()});checks.push(RequiredCheck::ExternalReceiptNoReplay);effect=Effect::ExternalMutation;timeout=60;
      // Whole-project replacement is separately named, owner-enrolled and
      // requires preflight exact remote/content witnesses. No default force.
      argv=args(&["push"]);},
     ClaspVersion{source_sha256,expected_remote_sha256,description}=>{sha(source_sha256)?;sha(expected_remote_sha256)?;if source_sha256!=expected_remote_sha256||!label(description,120)||description.starts_with('-'){return Err(Error::InvalidRequest)}checks.push(RequiredCheck::ClaspReviewedFileSet{sha256:source_sha256.clone()});checks.push(RequiredCheck::ClaspRemoteContent{sha256:expected_remote_sha256.clone()});checks.push(RequiredCheck::ExternalReceiptNoReplay);effect=Effect::ExternalMutation;argv=args(&[if legacy{"version"}else{"create-version"},description]);}
     ClaspDeploy{version,expected_current_version,expected_remote_sha256,version_sha256}=>{sha(expected_remote_sha256)?;sha(version_sha256)?;if *version==0||*expected_current_version==0||version==expected_current_version{return Err(Error::InvalidRequest)}checks.push(RequiredCheck::ClaspExactDeployment{deployment_id:d.deployment_id.clone(),current_version:*expected_current_version});checks.push(RequiredCheck::ClaspRemoteContent{sha256:expected_remote_sha256.clone()});checks.push(RequiredCheck::ClaspRequestedVersion{version:*version,sha256:version_sha256.clone()});checks.push(RequiredCheck::VerifiedReleaseCheckpoint{sha256:version_sha256.clone()});checks.push(RequiredCheck::ExternalReceiptNoReplay);effect=Effect::ExternalMutation;argv=args(&[if legacy{"deploy"}else{"create-deployment"},"--deploymentId",&d.deployment_id,"--versionNumber",&version.to_string()]);}
     _=>return Err(Error::InvalidRequest)
    }}
   ReviewedBuild{task,source_commit,dependency_sha256}=>{oid(source_commit)?;sha(dependency_sha256)?;if !self.build_tasks.contains(task)||!self.build_checkpoints.contains(&BuildCheckpoint{source_commit:source_commit.clone(),dependency_sha256:dependency_sha256.clone()}){return Err(Error::CategoryDenied)}checks.push(RequiredCheck::SourceCommitInApprovedProject{oid:source_commit.clone()});checks.push(RequiredCheck::DependencyCheckpoint{sha256:dependency_sha256.clone()});checks.push(RequiredCheck::TrustedReviewedProjectCode);effect=Effect::ReviewedProjectCode;timeout=60;
    match task{BuildTask::CargoCheck|BuildTask::CargoTest|BuildTask::CargoBuild=>{tool="cargo".into();argv=args(&[match task{BuildTask::CargoCheck=>"check",BuildTask::CargoTest=>"test",_=>"build"},"--locked","--offline"])}
     BuildTask::NpmBuild|BuildTask::NpmTest|BuildTask::NpmLint=>{tool="npm".into();argv=args(&["--offline","--ignore-scripts","run",match task{BuildTask::NpmBuild=>"build",BuildTask::NpmTest=>"test",_=>"lint"}])}}
   }
  }
  if tool=="git"{checks.push(RequiredCheck::OrdinaryGitConfigAndNoExternalHooks)}
  let plan=ToolPlan{id:request.id.clone(),root_alias:self.root_alias.clone(),profile_digest:self.profile_digest.clone(),scope_sha256:hash(self)?,category:cat,tool,args:argv,cwd:".".into(),timeout_seconds:timeout,effect,checks};plan.profile_request()?;Ok(plan)
 }
}
#[cfg(test)]mod tests{use super::*;
 fn scope()->ToolScope{ToolScope{execution_boundary:ExecutionBoundary::TrustedUserLevel,build_checkpoints:[BuildCheckpoint{source_commit:"b".repeat(40),dependency_sha256:"d".repeat(64)}].into_iter().collect(),root_alias:"project-fixture".into(),profile_digest:"a".repeat(64),categories:[ToolCategory::GitHistory,ToolCategory::GitFetch,ToolCategory::GitStage,ToolCategory::GitCommit,ToolCategory::GitPush,ToolCategory::ClaspInspect,ToolCategory::ClaspReplace,ToolCategory::ClaspVersion,ToolCategory::ClaspDeploy,ToolCategory::ReviewedBuild].into_iter().collect(),git_destination:Some(GitDestination{https_repository:"https://github.com/owner/repo.git".into(),branch:"release/main".into()}),clasp_destination:Some(ClaspDestination{script_id:"reviewed-script".into(),deployment_id:"reviewed-deployment".into(),dialect:ClaspDialect::V3}),build_tasks:[BuildTask::CargoTest,BuildTask::NpmBuild].into_iter().collect()}}
 fn req(operation:ToolOperation)->ToolPlanRequest{ToolPlanRequest{id:"auto-capability-test".into(),root_alias:"project-fixture".into(),operation}}
 #[test]fn reusable_scope_exact_plan_and_fingerprint(){let s=scope();let a=s.plan(&req(ToolOperation::GitLog{limit:4})).unwrap();let b=s.plan(&req(ToolOperation::GitLog{limit:5})).unwrap();assert_eq!(a.scope_sha256,b.scope_sha256);assert_ne!(a.fingerprint(),b.fingerprint());assert_eq!(a.effect,Effect::ReadOnly);assert!(s.plan(&req(ToolOperation::GitLog{limit:101})).is_err());let mut r=req(ToolOperation::GitHead{});r.root_alias="other".into();assert!(s.plan(&r).is_err());}
 #[test]fn git_destination_and_path_injection_refused(){let mut s=scope();for x in ["https://github.com/owner/repo.git?x=1","https://user@github.com/owner/repo.git","ext::sh -c x","https://github.com.evil/owner/repo.git","https://github.com/a/b/c.git"]{s.git_destination.as_mut().unwrap().https_repository=x.into();assert!(s.validate().is_err());}let mut s=scope();for x in ["-f","main:refs/heads/other","main..other","../main","release/.hidden","main.lock"]{s.git_destination.as_mut().unwrap().branch=x.into();assert!(s.validate().is_err());}let s=scope();for x in ["../secret","/etc/passwd",".git/config","src/.env","src/*.rs",":(glob)src","--all","src/token.json"]{assert!(s.plan(&req(ToolOperation::GitStage{paths:vec![x.into()],expected_head:"b".repeat(40)})).is_err());}}
 #[test]fn exact_nonforce_push_and_clasp_destination(){let s=scope();let p=s.plan(&req(ToolOperation::GitPush{source_commit:"b".repeat(40),expected_remote_head:"c".repeat(40)})).unwrap();assert_eq!(p.args.last().unwrap(),&format!("{}:refs/heads/release/main","b".repeat(40)));assert!(!p.args.iter().any(|x|x=="--force"||x=="--all"||x=="--mirror"));assert!(p.checks.contains(&RequiredCheck::ExternalReceiptNoReplay));let p=s.plan(&req(ToolOperation::ClaspDeploy{version:4,expected_current_version:3,expected_remote_sha256:"d".repeat(64),version_sha256:"e".repeat(64)})).unwrap();assert_eq!(p.args,args(&["create-deployment","--deploymentId","reviewed-deployment","--versionNumber","4"]));assert!(s.plan(&req(ToolOperation::ClaspDeploy{version:3,expected_current_version:3,expected_remote_sha256:"d".repeat(64),version_sha256:"e".repeat(64)})).is_err());let p=s.plan(&req(ToolOperation::ClaspReplace{source_sha256:"d".repeat(64),expected_remote_sha256:"e".repeat(64)})).unwrap();assert_eq!(p.args,args(&["push"]));assert_eq!(p.effect,Effect::ExternalMutation);}
 #[test]fn build_is_reviewed_code_not_read_and_categories_revocable(){let mut s=scope();let r=req(ToolOperation::ReviewedBuild{task:BuildTask::NpmBuild,source_commit:"b".repeat(40),dependency_sha256:"d".repeat(64)});let p=s.plan(&r).unwrap();assert_eq!(p.args,args(&["--offline","--ignore-scripts","run","build"]));assert_eq!(p.effect,Effect::ReviewedProjectCode);assert!(p.checks.contains(&RequiredCheck::TrustedReviewedProjectCode));assert!(p.checks.contains(&RequiredCheck::TrustedUserLevelBoundary));assert!(!p.checks.contains(&RequiredCheck::ExecutionIsolation));let mut confined=s.clone();confined.execution_boundary=ExecutionBoundary::Confined;assert!(confined.plan(&r).unwrap().checks.contains(&RequiredCheck::ExecutionIsolation));assert!(s.plan(&req(ToolOperation::ReviewedBuild{task:BuildTask::NpmTest,source_commit:"b".repeat(40),dependency_sha256:"d".repeat(64)})).is_err());s.categories.remove(&ToolCategory::ReviewedBuild);s.build_tasks.clear();s.build_checkpoints.clear();assert_eq!(s.plan(&r),Err(Error::CategoryDenied));}
 #[test]fn actual_local_git_metadata_stage_commit_fixture(){
  use std::{fs,process::Command};
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let root=std::env::temp_dir().join(format!("typed-git-fixture-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()));
  fs::create_dir(&root).unwrap();struct Cleanup(std::path::PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let run=|a:&[String]|{let out=Command::new("git").current_dir(&root).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&root).args(a).output().expect("existing CI git");assert!(out.status.success(),"git fixture failed: {}",String::from_utf8_lossy(&out.stderr));String::from_utf8(out.stdout).unwrap()};
  run(&args(&["init","--quiet"]));run(&args(&["config","user.name","Synthetic Test"]));run(&args(&["config","user.email","synthetic@example.invalid"]));fs::write(root.join("example.txt"),"initial\n").unwrap();run(&args(&["add","example.txt"]));run(&args(&["commit","-qm","initial"]));
  let s=scope();let plan=s.plan(&req(ToolOperation::GitHead{})).unwrap();let head=run(&plan.profile_request().unwrap().args).trim().to_owned();assert!(hex(&head,40));
  fs::write(root.join("example.txt"),"changed\n").unwrap();let plan=s.plan(&req(ToolOperation::GitStatus{})).unwrap();assert!(run(&plan.args).contains("example.txt"));
  let plan=s.plan(&req(ToolOperation::GitStage{paths:vec!["example.txt".into()],expected_head:head.clone()})).unwrap();run(&plan.profile_request().unwrap().args);let index=run(&args(&["write-tree"])).trim().to_owned();assert!(hex(&index,40));
  let plan=s.plan(&req(ToolOperation::GitCommit{expected_head:head.clone(),expected_index_tree:index,message:"synthetic typed commit".into()})).unwrap();run(&plan.profile_request().unwrap().args);
  let new_head=run(&s.plan(&req(ToolOperation::GitHead{})).unwrap().args).trim().to_owned();assert_ne!(head,new_head);
 }
 #[test]fn real_profile_runner_consumes_exact_plan_once(){
  use crate::runtime_profile::{ProfileRunner,RuntimeProfile,ReviewedPath,ReviewedTool,unix_now};
  use std::{fs::{self,DirBuilder,OpenOptions},os::unix::fs::{DirBuilderExt,OpenOptionsExt},io::Write,path::Path,process::Command};
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let root=std::env::temp_dir().canonicalize().unwrap().join(format!("typed-tool-runner-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()));
  DirBuilder::new().mode(0o700).create(&root).unwrap();struct Cleanup(std::path::PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let review=|p:&Path|ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()};
  let git=Path::new("/usr/bin/git");let profile=RuntimeProfile::review_local("typed-tool-runner-fixture",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
  let doc="synthetic-typed-tool-fixture";let mut runner=ProfileRunner::create(&root.join("rust-runtime-typed-tool-fixture"),doc,profile).unwrap();
  assert!(Command::new(git).current_dir(runner.workspace()).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&root).args(["init","--quiet"]).status().unwrap().success());
  let rp=root.join("roots.json");OpenOptions::new().write(true).create_new(true).mode(0o600).open(&rp).unwrap().write_all(serde_json::json!({"schema_version":1,"roots":[{"alias":"project-fixture","path":runner.workspace(),"virtual_root":"/root/projects/project","profile_digests":[runner.profile_digest()]}]}).to_string().as_bytes()).unwrap();
  let policy=crate::production_review::RootPolicy::load_private(&rp).unwrap();let mut s=scope();s.profile_digest=runner.profile_digest().into();let plan=s.plan(&req(ToolOperation::GitStatus{})).unwrap();let request=plan.profile_request().unwrap();let bind=plan.fingerprint().unwrap();
  let scope=runner.scoped_recipe_binding(&policy,"project-fixture").unwrap();let grant="fixture-typed-tool-grant";assert!(runner.execute_scoped_recipe(doc,grant,&request,&bind,&scope).is_err());
  runner.approve_scoped_recipe(grant,&request,unix_now().unwrap()+60,&bind,&scope).unwrap();
  let mut altered=request.clone();altered.args.push("--short".into());assert!(runner.execute_scoped_recipe(doc,grant,&altered,&bind,&scope).is_err());
  let receipt=runner.execute_scoped_recipe(doc,grant,&request,&bind,&scope).unwrap();assert_eq!(receipt.exit_code,Some(0));assert_eq!(receipt.recipe_digest.as_deref(),Some(bind.as_str()));assert_eq!(runner.verify_scoped_recipe_terminal(doc,grant,&request,&bind,&scope).unwrap(),receipt);assert!(runner.execute_scoped_recipe(doc,grant,&request,&bind,&scope).is_err());
 }
 #[test]fn explicit_staging_publish_never_relaxes_production(){let mut s=scope();s.categories.insert(ToolCategory::GitStagingPush);assert!(s.validate().is_err());s.git_destination.as_mut().unwrap().branch="experiment/fixture".into();let p=s.plan(&req(ToolOperation::GitStagingPush{source_commit:"b".repeat(40),expected_remote_head:None})).unwrap();assert!(p.checks.contains(&RequiredCheck::StagingRemoteHead{oid:None}));assert!(p.checks.contains(&RequiredCheck::ExternalReceiptNoReplay));assert!(!p.args.iter().any(|x|x.contains("--force")));let production=s.plan(&req(ToolOperation::GitPush{source_commit:"b".repeat(40),expected_remote_head:"c".repeat(40)})).unwrap();assert!(production.checks.contains(&RequiredCheck::VerifiedGitChangeGate{oid:"b".repeat(40)}));}
 #[test]fn no_unknown_fields_or_raw_commands(){assert!(serde_json::from_str::<ToolPlanRequest>(r#"{"id":"auto-example","root_alias":"project-fixture","operation":{"operation":"git_head","script":"sh -c x"}}"#).is_err());assert!(serde_json::from_str::<ToolPlanRequest>(r#"{"id":"auto-example","root_alias":"project-fixture","operation":{"operation":"run","args":["sh"]}}"#).is_err());}
}
