//! Reusable owner-reviewed capability classes. No remote approval, shell,
//! execution or filesystem authority. A successful evaluation is only a
//! bounded proposal eligible for the existing exact local/global gate.
//! Every action still requires the typed native or reviewed-tool executor,
//! durable one-use dispatch permit and receipt verification.
use crate::{protocol::Protocol,production_review::{LocalReviewRoutes,RootPolicy}};
use serde::{Serialize,Deserialize};use sha2::{Sha256,Digest};use std::{collections::BTreeSet,fs::{self,OpenOptions,File},io::{Read,Write,IsTerminal},os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf}};
const MAX_POLICY:usize=128*1024;
const MAX_RULES:usize=32;
const MAX_TTL:u64=300;
const MAX_SCOPE:u64=7*86400;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Error{Scope,Expired,Revoked,Invalid,Storage,Approval}
type R<T>=Result<T,Error>;
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn provider(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn now()->R<u64>{crate::approved_runner::unix_now().map_err(|_|Error::Expired)}
fn valid_name(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn relative(p:&str,empty:bool)->bool{
 if p.is_empty(){return empty}
 if p.len()>1024||p.starts_with('/')||p.starts_with('~')||p.starts_with('-')||p.contains('\\')||p.chars().any(char::is_control)||p.trim()!=p{return false}
 p.split('/').all(|x|{let s=x.to_ascii_lowercase();!x.is_empty()&&x!="."&&x!=".."&&!x.starts_with('-')&&!s.starts_with(".env")&&!matches!(s.as_str(),".git"|".ssh"|".gnupg"|".aws"|".kube"|"credentials.json"|"token.json"|".clasprc.json"|"id_rsa"|"id_ed25519")})
}
fn prefix_matches(path:&str,prefix:&str)->bool{prefix.is_empty()||path==prefix||path.strip_prefix(prefix).is_some_and(|tail|tail.starts_with('/'))}
fn prefixes_valid(v:&[String],allow_empty:bool)->bool{!v.is_empty()&&v.len()<=16&&v.iter().all(|p|relative(p,allow_empty))&&v.iter().collect::<BTreeSet<_>>().len()==v.len()}
fn allowed_suffix(path:&str,exts:&[String])->bool{Path::new(path).extension().and_then(|s|s.to_str()).is_some_and(|s|exts.iter().any(|e|e==s))}
fn reviewed_rust_source_sha(path:&Path)->R<String>{
 let a=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;if path.canonicalize().map_err(|_|Error::Scope)?!=path||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.nlink()!=1||a.mode()&0o7022!=0||a.len()==0||a.len()>2*1024*1024{return Err(Error::Scope)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::Storage)?;
 let stamp=|m:&fs::Metadata|(m.dev(),m.ino(),m.len(),m.uid(),m.nlink(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
 if stamp(&a)!=stamp(&f.metadata().map_err(|_|Error::Storage)?){return Err(Error::Scope)}
 let mut b=vec![];(&f).take(2*1024*1024+1).read_to_end(&mut b).map_err(|_|Error::Storage)?;
 if b.len()as u64!=a.len()||stamp(&a)!=stamp(&f.metadata().map_err(|_|Error::Storage)?)||stamp(&a)!=stamp(&fs::symlink_metadata(path).map_err(|_|Error::Storage)?){return Err(Error::Scope)}Ok(sha(&b))
}
fn local_private_bytes(path:&Path,limit:usize)->R<Vec<u8>>{
 let a=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !path.is_absolute()||path.canonicalize().map_err(|_|Error::Scope)?!=path||!a.is_file()||a.mode()&0o777!=0o600||a.uid()!=unsafe{libc::geteuid()}||a.nlink()!=1||a.len()>limit as u64{return Err(Error::Scope)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::Storage)?;
 let same=|b:&fs::Metadata|(a.dev(),a.ino(),a.len(),a.mode(),a.nlink(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.dev(),b.ino(),b.len(),b.mode(),b.nlink(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec());
 if !same(&f.metadata().map_err(|_|Error::Storage)?){return Err(Error::Scope)}let mut raw=Vec::new();(&f).take(limit as u64+1).read_to_end(&mut raw).map_err(|_|Error::Storage)?;
 if raw.len() as u64!=a.len()||!same(&f.metadata().map_err(|_|Error::Storage)?)||!same(&fs::symlink_metadata(path).map_err(|_|Error::Storage)?){return Err(Error::Scope)}Ok(raw)
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(rename_all="snake_case")]
pub enum ReviewedTask{UnitTests,ModelTests,ViteBundle}
fn fixed_task(t:&ReviewedTask)->crate::checkpoint_guard::FixedTask{match t{ReviewedTask::UnitTests=>crate::checkpoint_guard::FixedTask::UnitTests,ReviewedTask::ModelTests=>crate::checkpoint_guard::FixedTask::ModelTests,ReviewedTask::ViteBundle=>crate::checkpoint_guard::FixedTask::ViteBundle}}
fn checkpoint_manifest(path:&Path,digest:&str,guard:&str,profile:&str)->R<crate::checkpoint_guard::CheckpointManifest>{
 let cp=crate::checkpoint_guard::CheckpointManifest::read_owner_manifest(path,digest).map_err(|_|Error::Scope)?;
 if cp.profile_digest()!=profile{return Err(Error::Scope)}
 // Existing canonical manifest binds its guard artifact; inspect only the
 // fixed digest from same exact bytes, never disclose its local paths.
 let raw=cp.canonical_bytes().map_err(|_|Error::Scope)?;let v:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
 if v["reviewed_guard_artifact_sha256"]!=guard{return Err(Error::Scope)}Ok(cp)
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
pub enum ArgumentBound{
 GitHubRepository,
 Sha256,
 Literal{choices:Vec<String>},
 Integer{min:i64,max:i64},
 RelativePath{prefixes:Vec<String>,extensions:Vec<String>},
}
impl ArgumentBound{
 fn valid(&self)->bool{match self{
 Self::GitHubRepository|Self::Sha256=>true,
 Self::Literal{choices}=>!choices.is_empty()&&choices.len()<=32&&choices.iter().all(|v|v.len()<=256&&!v.chars().any(char::is_control)),
 Self::Integer{min,max}=>min<=max,
 Self::RelativePath{prefixes,extensions}=>prefixes_valid(prefixes,false)&&!extensions.is_empty()&&extensions.len()<=16&&extensions.iter().all(|v|valid_name(v)),
 }}
 fn accepts(&self,s:&str)->bool{match self{
 Self::GitHubRepository=>s.split_once('/').is_some_and(|(o,r)|(1..=39).contains(&o.len())&&o.as_bytes()[0].is_ascii_alphanumeric()&&o.as_bytes()[o.len()-1].is_ascii_alphanumeric()&&o.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')&&(1..=100).contains(&r.len())&&r!="."&&r!=".."&&!r.starts_with('-')&&r.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))),
 Self::Sha256=>hex(s),
 Self::Literal{choices}=>choices.iter().any(|v|v==s),
 Self::Integer{min,max}=>s.parse::<i64>().ok().is_some_and(|n|n>=*min&&n<=*max&&n.to_string()==s),
 Self::RelativePath{prefixes,extensions}=>relative(s,false)&&prefixes.iter().any(|p|prefix_matches(s,p))&&allowed_suffix(s,extensions),
 }}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceScriptBinding{
 pub entrypoint:String,pub source_sha256:String,pub interpreter:crate::trusted_workspace_script::Interpreter,
 pub cwd_prefixes:Vec<String>,pub arguments:Vec<ArgumentBound>,pub timeout_seconds:u64,pub limits:crate::trusted_workspace_script::Limits,
}
impl WorkspaceScriptBinding{
 fn valid(&self)->bool{relative(&self.entrypoint,false)&&!self.entrypoint.starts_with('.')&&self.interpreter.accepts_path(&self.entrypoint)&&hex(&self.source_sha256)&&prefixes_valid(&self.cwd_prefixes,true)&&self.arguments.len()<=12&&self.arguments.iter().all(ArgumentBound::valid)&&(1..=60).contains(&self.timeout_seconds)&&self.limits.valid()}
 fn accepts(&self,cwd:&str,argv:&[String],seconds:u64)->bool{relative(cwd,true)&&self.cwd_prefixes.iter().any(|x|prefix_matches(cwd,x))&&(1..=self.timeout_seconds).contains(&seconds)&&argv.len()==self.arguments.len()&&argv.iter().zip(&self.arguments).all(|(arg,b)|arg.len()<=1024&&b.accepts(arg))}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="class",rename_all="snake_case",deny_unknown_fields)]
pub enum CapabilityClass{
 NativeRead{native_policy_sha256:String,prefixes:Vec<String>,max_lines:u64,max_output_bytes:u64},
 NativeList{native_policy_sha256:String,prefixes:Vec<String>,max_output_bytes:u64},
 NativeCreateNew{native_policy_sha256:String,prefixes:Vec<String>,extensions:Vec<String>,max_text_bytes:u64},
 ReviewedBuild{profile_digest:String,checkpoint_file:PathBuf,checkpoint_sha256:String,guard_artifact_sha256:String,tasks:BTreeSet<ReviewedTask>,timeout_seconds:u64,max_output_bytes:u64},
 TrustedArtifact{profile_digest:String,artifact:String,artifact_sha256:String,cwd_prefixes:Vec<String>,arguments:Vec<ArgumentBound>,timeout_seconds:u64,max_output_bytes:u64},
 ReviewedTool{scope:crate::capability_tool_adapters::ToolScope,credentials:crate::provider_credential_scope::CredentialRefs},
 TrustedRustArtifact{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary,profile_digest:String,artifact:String,artifact_path:PathBuf,artifact_sha256:String,source_file:PathBuf,source_sha256:String,cwd_prefixes:Vec<String>,arguments:Vec<ArgumentBound>,timeout_seconds:u64},
 TrustedWorkspaceScripts{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary,profile_digest:String,scripts:Vec<WorkspaceScriptBinding>},
 TrustedInlineWorkspaceScript{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary,trust_acknowledgement:String,profile_digest:String,interpreters:BTreeSet<crate::trusted_workspace_script::Interpreter>,cwd_prefixes:Vec<String>,arguments:Vec<ArgumentBound>,timeout_seconds:u64,max_script_bytes:u64,limits:crate::trusted_workspace_script::Limits},
 ReviewedCheckpointBuild{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary,profile_digest:String,checkpoint_file:PathBuf,checkpoint_sha256:String,lock_file:PathBuf,guard_artifact_sha256:String,tasks:BTreeSet<ReviewedTask>,timeout_seconds:u64},
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRule{pub capability_id:String,pub provider:String,pub root_alias:String,pub class:CapabilityClass}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Policy{schema_version:u32,route_digest:String,root_policy_digest:String,issued_at:u64,expires_at:u64,rules:Vec<CapabilityRule>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerPlan{schema_version:u32,duration_hours:u64,rules:Vec<CapabilityRule>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
pub enum CapabilityAction{
 NativeRead{relative:String,start_line:u64,line_count:u64},
 NativeList{relative:String},
 NativeCreateNew{relative:String,text:String,content_sha256:String},
 ReviewedBuild{task:ReviewedTask,timeout_seconds:u64},
 TrustedArtifact{relative_cwd:String,argv:Vec<String>,timeout_seconds:u64},
 ReviewedTool{operation:crate::capability_tool_adapters::ToolOperation},
 TrustedRustArtifact{relative_cwd:String,argv:Vec<String>,timeout_seconds:u64},
 TrustedWorkspaceScript{entrypoint:String,source_sha256:String,relative_cwd:String,argv:Vec<String>,timeout_seconds:u64},
 TrustedInlineWorkspaceScript{interpreter:crate::trusted_workspace_script::Interpreter,script_text:String,script_sha256:String,relative_cwd:String,argv:Vec<String>,timeout_seconds:u64},
 ReviewedCheckpointBuild{task:ReviewedTask},
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequest{
 pub schema_version:u32,pub id:String,pub provider:String,pub root_alias:String,pub policy_sha256:String,pub capability_id:String,pub issued_at:u64,pub expires_at:u64,pub action:CapabilityAction,
}
impl CapabilityRequest{
 pub fn parse(raw:&[u8])->R<Self>{if raw.len()>32768{return Err(Error::Invalid)}let r:Self=serde_json::from_slice(raw).map_err(|_|Error::Invalid)?;
  if serde_json::to_vec(&r).map_err(|_|Error::Invalid)?!=raw{return Err(Error::Invalid)}Ok(r)}
 pub fn fingerprint(&self)->R<String>{let raw=serde_json::to_vec(self).map_err(|_|Error::Invalid)?;if raw.len()>32768{return Err(Error::Invalid)}
  let mut d=Sha256::new();d.update(b"eclipse-owner-capability-request-v1\0");d.update(raw);Ok(format!("{:x}",d.finalize()))}
}
// The supplemental artifact is a narrowly named, fixed helper. Its base
// profile remains unchanged; the owner capability binds exact ELF/source,
// private configuration and all six argument bounds.
fn fixed_github_artifact_inputs(class:&CapabilityClass)->Option<(&str,&str)>{
 let CapabilityClass::TrustedRustArtifact{artifact,arguments,source_file,..}=class else{return None};
 if artifact!=crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS||source_file.file_name().and_then(|p|p.to_str())!=Some("trusted_rust_github_artifact_fetch.rs"){return None}
 let [ArgumentBound::Literal{choices:conf},ArgumentBound::Literal{choices:digest},ArgumentBound::GitHubRepository,ArgumentBound::Integer{min:1,max},ArgumentBound::Sha256,ArgumentBound::Integer{min:1,max:bytes}]=arguments.as_slice() else{return None};
 if *max!=i64::MAX||!(1..=64*1024*1024).contains(bytes)||conf.len()!=1||digest.len()!=1||!Path::new(&conf[0]).is_absolute()||!hex(&digest[0]){return None}
 Some((&conf[0],&digest[0]))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct FixedGithubOwnerConfig{schema_version:u32,gh_executable:PathBuf,gh_executable_sha256:String,gh_config_dir:PathBuf,expected_login:String}
fn validate_fixed_github_artifact(class:&CapabilityClass,runner:&crate::runtime_profile::ProfileRunner)->R<()>{
 let (path,digest)=fixed_github_artifact_inputs(class).ok_or(Error::Scope)?;
 let p=Path::new(path);let parent=p.parent().ok_or(Error::Scope)?;let m=fs::symlink_metadata(parent).map_err(|_|Error::Scope)?;
 if parent.canonicalize().map_err(|_|Error::Scope)?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err(Error::Scope)}
 let bytes=local_private_bytes(p,8192)?;if sha(&bytes)!=digest{return Err(Error::Scope)}
 let config:FixedGithubOwnerConfig=serde_json::from_slice(&bytes).map_err(|_|Error::Invalid)?;
 if config.schema_version!=1||config.gh_executable!=runner.verified_tool_canonical_path("gh").map_err(|_|Error::Scope)?||
 config.gh_executable_sha256!=runner.verified_tool_sha256("gh").map_err(|_|Error::Scope)?||
 !(1..=39).contains(&config.expected_login.len())||!config.expected_login.as_bytes()[0].is_ascii_alphanumeric()||
 !config.expected_login.as_bytes()[config.expected_login.len()-1].is_ascii_alphanumeric()||!config.expected_login.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||
 config.gh_config_dir.file_name().and_then(|p|p.to_str())!=Some("gh"){return Err(Error::Scope)}
 let dir=&config.gh_config_dir;let dm=fs::symlink_metadata(dir).map_err(|_|Error::Scope)?;
 if !dir.is_absolute()||dir.canonicalize().map_err(|_|Error::Scope)?!=*dir||!dm.is_dir()||dm.uid()!=unsafe{libc::geteuid()}||dm.mode()&0o7777!=0o700{return Err(Error::Scope)}
 let hosts=dir.join("hosts.yml");let hm=fs::symlink_metadata(&hosts).map_err(|_|Error::Scope)?;
 // Metadata only: staging and worker preflight NEVER read credential bytes.
 if hosts.canonicalize().map_err(|_|Error::Scope)?!=hosts||!hm.is_file()||hm.uid()!=unsafe{libc::geteuid()}||hm.mode()&0o7777!=0o600||hm.nlink()!=1||hm.len()==0||hm.len()>1024*1024{return Err(Error::Scope)}
 let CapabilityClass::TrustedRustArtifact{artifact_path,artifact_sha256,source_file,source_sha256,..}=class else{return Err(Error::Scope)};
 if reviewed_rust_source_sha(source_file)?!=*source_sha256{return Err(Error::Scope)}
 runner.verify_fixed_github_artifact(artifact_path,artifact_sha256).map_err(|_|Error::Scope)
}
impl CapabilityClass{
 fn validate(&self,profiles:&[String])->bool{
  match self{
   Self::NativeRead{native_policy_sha256,prefixes,max_lines,max_output_bytes}=>hex(native_policy_sha256)&&prefixes_valid(prefixes,true)&&(1..=2000).contains(max_lines)&&*max_output_bytes==2048,
   Self::NativeList{native_policy_sha256,prefixes,max_output_bytes}=>hex(native_policy_sha256)&&prefixes_valid(prefixes,true)&&*max_output_bytes==2048,
   Self::NativeCreateNew{native_policy_sha256,prefixes,extensions,max_text_bytes}=>hex(native_policy_sha256)&&prefixes_valid(prefixes,false)&&!extensions.is_empty()&&extensions.len()<=8&&extensions.iter().all(|v|matches!(v.as_str(),"txt"|"json"|"md"|"csv"|"yaml"|"yml"))&&(1..=8192).contains(max_text_bytes),
   Self::ReviewedBuild{profile_digest,checkpoint_file,checkpoint_sha256,guard_artifact_sha256,tasks,timeout_seconds,max_output_bytes}=>profiles.contains(profile_digest)&&hex(profile_digest)&&checkpoint_file.is_absolute()&&hex(checkpoint_sha256)&&hex(guard_artifact_sha256)&&!tasks.is_empty()&&(1..=60).contains(timeout_seconds)&&(1..=24000).contains(max_output_bytes),
   Self::TrustedArtifact{profile_digest,artifact,artifact_sha256,cwd_prefixes,arguments,timeout_seconds,max_output_bytes}=>profiles.contains(profile_digest)&&hex(profile_digest)&&valid_name(artifact)&&hex(artifact_sha256)&&prefixes_valid(cwd_prefixes,true)&&arguments.len()<=16&&arguments.iter().all(ArgumentBound::valid)&&(1..=60).contains(timeout_seconds)&&(1..=24000).contains(max_output_bytes),
   Self::TrustedWorkspaceScripts{execution_boundary,profile_digest,scripts}=>*execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel&&profiles.contains(profile_digest)&&hex(profile_digest)&&!scripts.is_empty()&&scripts.len()<=16&&scripts.iter().all(WorkspaceScriptBinding::valid)&&scripts.iter().map(|s|&s.entrypoint).collect::<BTreeSet<_>>().len()==scripts.len(),
   Self::TrustedInlineWorkspaceScript{execution_boundary,trust_acknowledgement,profile_digest,interpreters,cwd_prefixes,arguments,timeout_seconds,max_script_bytes,limits}=>*execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel&&trust_acknowledgement=="trusted_owner_uid_no_filesystem_or_network_sandbox"&&profiles.contains(profile_digest)&&hex(profile_digest)&&!interpreters.is_empty()&&prefixes_valid(cwd_prefixes,true)&&arguments.len()<=12&&arguments.iter().all(ArgumentBound::valid)&&(1..=60).contains(timeout_seconds)&&(1..=16*1024).contains(max_script_bytes)&&limits.valid(),
   Self::ReviewedCheckpointBuild{execution_boundary,profile_digest,checkpoint_file,checkpoint_sha256,lock_file,guard_artifact_sha256,tasks,timeout_seconds}=>*execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel&&profiles.contains(profile_digest)&&hex(profile_digest)&&checkpoint_file.is_absolute()&&lock_file.is_absolute()&&checkpoint_file!=lock_file&&checkpoint_file.parent()==lock_file.parent()&&hex(checkpoint_sha256)&&hex(guard_artifact_sha256)&&!tasks.is_empty()&&(1..=60).contains(timeout_seconds)&&tasks.iter().all(|t|fixed_task(t).timeout_secs()<=*timeout_seconds),
   Self::ReviewedTool{scope,credentials}=>profiles.contains(&scope.profile_digest)&&scope.validate().is_ok()&&credentials.valid_for(scope),
   Self::TrustedRustArtifact{execution_boundary,profile_digest,artifact,artifact_path,artifact_sha256,source_file,source_sha256,cwd_prefixes,arguments,timeout_seconds}=>*execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel&&profiles.contains(profile_digest)&&hex(profile_digest)&&valid_name(artifact)&&artifact.starts_with("trusted-rust-")&&artifact_path.is_absolute()&&source_file.is_absolute()&&source_file.extension().and_then(|x|x.to_str())==Some("rs")&&hex(artifact_sha256)&&hex(source_sha256)&&prefixes_valid(cwd_prefixes,true)&&arguments.len()<=16&&arguments.iter().all(ArgumentBound::valid)&&(1..=60).contains(timeout_seconds)&&(artifact!=crate::runtime_profile::FIXED_GITHUB_ARTIFACT_ALIAS||fixed_github_artifact_inputs(self).is_some()),
  }
 }
 fn accepts(&self,action:&CapabilityAction)->bool{match(self,action){
  (Self::NativeRead{prefixes,max_lines,..},CapabilityAction::NativeRead{relative:p,start_line,line_count})=>relative(p,false)&&prefixes.iter().any(|x|prefix_matches(p,x))&&(1..=2_000_000).contains(start_line)&&(1..=*max_lines).contains(line_count),
  (Self::NativeList{prefixes,..},CapabilityAction::NativeList{relative:p})=>relative(p,true)&&prefixes.iter().any(|x|prefix_matches(p,x)),
  (Self::NativeCreateNew{prefixes,extensions,max_text_bytes,..},CapabilityAction::NativeCreateNew{relative:p,text,content_sha256})=>relative(p,false)&&prefixes.iter().any(|x|prefix_matches(p,x))&&allowed_suffix(p,extensions)&&text.len() as u64<=*max_text_bytes&&sha(text.as_bytes())==*content_sha256,
  (Self::ReviewedBuild{tasks,timeout_seconds,..},CapabilityAction::ReviewedBuild{task,timeout_seconds:t})=>tasks.contains(task)&&(1..=*timeout_seconds).contains(t),
  (Self::TrustedArtifact{cwd_prefixes,arguments,timeout_seconds,..},CapabilityAction::TrustedArtifact{relative_cwd,argv,timeout_seconds:t})=>relative(relative_cwd,true)&&cwd_prefixes.iter().any(|x|prefix_matches(relative_cwd,x))&&(1..=*timeout_seconds).contains(t)&&argv.len()==arguments.len()&&argv.iter().zip(arguments).all(|(arg,b)|arg.len()<=1024&&b.accepts(arg)),
  (Self::ReviewedTool{..},CapabilityAction::ReviewedTool{..})=>true,
  (Self::TrustedWorkspaceScripts{scripts,..},CapabilityAction::TrustedWorkspaceScript{entrypoint,source_sha256,relative_cwd,argv,timeout_seconds})=>scripts.iter().any(|s|&s.entrypoint==entrypoint&&&s.source_sha256==source_sha256&&s.accepts(relative_cwd,argv,*timeout_seconds)),
  (Self::TrustedInlineWorkspaceScript{interpreters,cwd_prefixes,arguments,timeout_seconds,max_script_bytes,..},CapabilityAction::TrustedInlineWorkspaceScript{interpreter,script_text,script_sha256,relative_cwd,argv,timeout_seconds:t})=>interpreters.contains(interpreter)&&crate::trusted_workspace_script::valid_text(script_text,*max_script_bytes)&&crate::trusted_workspace_script::source_digest(script_text.as_bytes())==*script_sha256&&relative(relative_cwd,true)&&cwd_prefixes.iter().any(|x|prefix_matches(relative_cwd,x))&&(1..=*timeout_seconds).contains(t)&&argv.len()==arguments.len()&&argv.iter().zip(arguments).all(|(arg,b)|arg.len()<=1024&&b.accepts(arg)),
  (Self::ReviewedCheckpointBuild{tasks,..},CapabilityAction::ReviewedCheckpointBuild{task})=>tasks.contains(task),
  (Self::TrustedRustArtifact{cwd_prefixes,arguments,timeout_seconds,..},CapabilityAction::TrustedRustArtifact{relative_cwd,argv,timeout_seconds:t})=>relative(relative_cwd,true)&&cwd_prefixes.iter().any(|x|prefix_matches(relative_cwd,x))&&(1..=*timeout_seconds).contains(t)&&argv.len()==arguments.len()&&argv.iter().zip(arguments).all(|(arg,b)|arg.len()<=1024&&b.accepts(arg)),
  _=>false
 }}
}
/// Opaque authorization match, not an execution permit. Keep exact original
/// request fingerprint and local class so later dispatcher can revalidate.
pub struct CapabilityAdmission{request:CapabilityRequest,fingerprint:String,rule:CapabilityRule,policy_expiry:u64,tool_plan:Option<crate::capability_tool_adapters::ToolPlan>}
impl CapabilityAdmission{
 pub(crate) fn verify_fixed_github_artifact(&self,runner:&crate::runtime_profile::ProfileRunner)->R<()>{
   validate_fixed_github_artifact(&self.rule.class,runner)
 }

 pub fn request(&self)->&CapabilityRequest{&self.request}
 pub fn fingerprint(&self)->&str{&self.fingerprint}
 pub fn rule(&self)->&CapabilityRule{&self.rule}
 pub(crate) fn native_action(&self)->Option<(String,crate::production_native_fs::wire::Action)>{
  use crate::production_native_fs::wire::Action;
  match(&self.rule.class,&self.request.action){
   (CapabilityClass::NativeRead{native_policy_sha256,..},CapabilityAction::NativeRead{relative,start_line,line_count})=>Some((native_policy_sha256.clone(),Action::NativeRead{relative:relative.clone(),start_line:*start_line,line_count:*line_count})),
   (CapabilityClass::NativeList{native_policy_sha256,..},CapabilityAction::NativeList{relative})=>Some((native_policy_sha256.clone(),Action::NativeList{relative:relative.clone()})),
   (CapabilityClass::NativeCreateNew{native_policy_sha256,..},CapabilityAction::NativeCreateNew{relative,text,content_sha256})=>Some((native_policy_sha256.clone(),Action::NativeCreateNew{relative:relative.clone(),text:text.clone(),content_sha256:content_sha256.clone()})),
   _=>None
  }
 }
 pub fn policy_expires_at(&self)->u64{self.policy_expiry}
 pub fn tool_plan(&self)->Option<&crate::capability_tool_adapters::ToolPlan>{self.tool_plan.as_ref()}
 pub(crate) fn credential_ref(&self)->Option<&crate::provider_credential_scope::CredentialRef>{let plan=self.tool_plan.as_ref()?;match &self.rule.class{CapabilityClass::ReviewedTool{credentials,..}=>credentials.selected(plan.category),_=>None}}
}
#[derive(Clone)]pub struct CapabilityPolicy{path:PathBuf,digest:String,policy:Policy}
impl CapabilityPolicy{
 fn validate(p:&Policy,routes:&LocalReviewRoutes,roots:&RootPolicy,n:u64)->R<()>{
  if p.schema_version!=1||p.route_digest!=routes.route_digest()||p.root_policy_digest!=roots.digest()||p.issued_at>n||p.expires_at<=n||p.expires_at-p.issued_at>MAX_SCOPE||p.rules.is_empty()||p.rules.len()>MAX_RULES{return Err(Error::Scope)}
  let enrolled=roots.direct_transport_roots().map_err(|_|Error::Scope)?;let mut seen=BTreeSet::new();
  for r in &p.rules{
   if !valid_name(&r.capability_id)||!matches!(r.provider.as_str(),"chatgpt"|"gemini")||!seen.insert((r.provider.clone(),r.capability_id.clone())){return Err(Error::Scope)}
   let(_,profiles)=enrolled.iter().find(|(alias,_)|alias==&r.root_alias).ok_or(Error::Scope)?;
   if !r.class.validate(profiles){return Err(Error::Scope)}
   if matches!(&r.class,CapabilityClass::TrustedInlineWorkspaceScript{..}|CapabilityClass::TrustedWorkspaceScripts{..})&&r.root_alias=="chat-run-docs"{return Err(Error::Scope)}
   if let CapabilityClass::ReviewedTool{scope,..}=&r.class{if scope.root_alias!=r.root_alias{return Err(Error::Scope)}}
  }Ok(())
 }
 /// Explicit owner approval of reusable classes, not per-request commands.
 /// Existing registry and other grants are never changed by this operation.
 pub fn enroll_local(plan:&Path,destination:&Path,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<String>{
  if !std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){return Err(Error::Approval)}
  let raw=local_private_bytes(plan,MAX_POLICY)?;let plan:OwnerPlan=serde_json::from_slice(&raw).map_err(|_|Error::Invalid)?;
  if plan.schema_version!=1||!(1..=168).contains(&plan.duration_hours){return Err(Error::Invalid)}
  let n=now()?;let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+plan.duration_hours*3600,rules:plan.rules};
  Self::validate(&p,routes,roots,n)?;
  for r in &p.rules{if let CapabilityClass::ReviewedCheckpointBuild{profile_digest,checkpoint_file,checkpoint_sha256,guard_artifact_sha256,tasks,..}=&r.class{let cp=checkpoint_manifest(checkpoint_file,checkpoint_sha256,guard_artifact_sha256,profile_digest)?;for t in tasks{cp.task_request("owner-checkpoint-review",&fixed_task(t)).map_err(|_|Error::Scope)?;}println!("Trusted exact checkpoint build uses the device user's access; not a filesystem sandbox. Fixed source/dependency checkpoint and tasks reviewed.");}if let CapabilityClass::TrustedRustArtifact{source_file,source_sha256,..}=&r.class{if reviewed_rust_source_sha(source_file)?!=*source_sha256{return Err(Error::Scope)}println!("Trusted reviewed Rust artifact runs with the device user's access; not a filesystem sandbox.");}if let CapabilityClass::ReviewedTool{scope,credentials}=&r.class{if scope.execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel{println!("Trusted project/tool execution runs with the device user's access; it is not a filesystem sandbox.");}for label in credentials.review_for(scope,n).map_err(|_|Error::Scope)?{println!("Reviewed provider: {label}");}}}
  for r in &p.rules{
   if let CapabilityClass::TrustedWorkspaceScripts{scripts,..}=&r.class{for spec in scripts{crate::trusted_workspace_script::Snapshot::from_owner_file(roots,&r.root_alias,&spec.entrypoint,&spec.source_sha256).map_err(|_|Error::Scope)?;}println!("Owner-reviewed script inputs run through an installed interpreter with the device owner's user-level access; not a filesystem or network sandbox.");}
   if matches!(&r.class,CapabilityClass::TrustedInlineWorkspaceScript{..}){println!("WARNING: standing trusted inline code for provider '{}' starts in owner-selected workspace '{}' but can access ANY files and network reachable to the device user. PRoot provides no real confinement. Only approve if you trust this signed provider to author code and respect separate confirmations for sensitive, destructive or external actions. Do not submit credentials in script text or arguments. Encrypted request/receipt history retains exact source identity; output redaction is not a guarantee against malicious code.",r.provider,r.root_alias);}
  }
  let raw=serde_json::to_vec(&p).map_err(|_|Error::Invalid)?;let digest=sha(&raw);if raw.len()>MAX_POLICY{return Err(Error::Invalid)}
  let parent=destination.parent().ok_or(Error::Scope)?;let m=fs::symlink_metadata(parent).map_err(|_|Error::Scope)?;
  if !destination.is_absolute()||!parent.is_dir()||parent.canonicalize().map_err(|_|Error::Scope)?!=parent||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err(Error::Scope)}
  println!("Review reusable owner capability classes. Matching requests need no repeated local command enrollment; every request retains exact fingerprint, bounded scope, expiry and single-use dispatch. Only explicitly listed trusted script classes permit script execution; no unauthenticated or unrestricted transport command.\n{}\nType ENABLE CAPABILITY {digest} or Enter cancels.",serde_json::to_string_pretty(&p).map_err(|_|Error::Invalid)?);
  std::io::stdout().flush().map_err(|_|Error::Storage)?;let mut answer=String::new();std::io::stdin().read_line(&mut answer).map_err(|_|Error::Approval)?;
  if answer.trim_end_matches(['\r','\n'])!=format!("ENABLE CAPABILITY {digest}"){return Err(Error::Approval)}
  Self::validate(&p,routes,roots,now()?)?;
  let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(destination).map_err(|_|Error::Storage)?;
  file.write_all(&raw).and_then(|_|file.sync_all()).map_err(|_|Error::Storage)?;File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  Ok(digest)
 }
 pub fn load(path:&Path,expected_sha:&str,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<Self>{
  let raw=local_private_bytes(path,MAX_POLICY)?;if !hex(expected_sha)||sha(&raw)!=expected_sha{return Err(Error::Revoked)}
  let p:Policy=serde_json::from_slice(&raw).map_err(|_|Error::Invalid)?;
  if serde_json::to_vec(&p).map_err(|_|Error::Invalid)?!=raw{return Err(Error::Invalid)}
  Self::validate(&p,routes,roots,now()?)?;
  let this=Self{path:path.into(),digest:expected_sha.into(),policy:p};this.check_revoked()?;Ok(this)
 }
 pub fn digest(&self)->&str{&self.digest}
 pub fn expires_at(&self)->u64{self.policy.expires_at}
 /// Explicit additive script eligibility only. Every prior class remains
 /// byte-equivalent; new classes bind an existing trusted project/provider
 /// and profile. They are trusted user-level execution, not a sandbox.
 fn script_expansion_policy(&self,additions:&[CapabilityRule],routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path,issued:u64)->R<Policy>{
  use crate::capability_tool_adapters::ExecutionBoundary;use crate::protocol::Protocol;
  if additions.is_empty()||self.policy.rules.len()+additions.len()>MAX_RULES||issued<self.policy.issued_at||issued>=self.policy.expires_at{return Err(Error::Scope)}
  let mut out=self.policy.clone();out.issued_at=issued;
  let mut ids=out.rules.iter().map(|r|(r.provider.clone(),r.capability_id.clone())).collect::<BTreeSet<_>>();
  for r in additions{
   let profile=match &r.class{CapabilityClass::TrustedWorkspaceScripts{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest,..}|CapabilityClass::TrustedInlineWorkspaceScript{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest,..}=>profile_digest,CapabilityClass::TrustedRustArtifact{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest,..} if fixed_github_artifact_inputs(&r.class).is_some()=>profile_digest,_=>return Err(Error::Scope)};
   if !ids.insert((r.provider.clone(),r.capability_id.clone()))||!self.policy.rules.iter().any(|old|old.provider==r.provider&&old.root_alias==r.root_alias&&matches!(&old.class,CapabilityClass::ReviewedTool{scope,..} if scope.execution_boundary==ExecutionBoundary::TrustedUserLevel && &scope.profile_digest==profile)){return Err(Error::Scope)}
   let(provider,name)=match r.provider.as_str(){"chatgpt"=>(Protocol::Chatgpt,"chatgpt"),"gemini"=>(Protocol::Gemini,"gemini"),_=>return Err(Error::Scope)};
   let runner=crate::runtime_profile::ProfileRunner::open(&profiles.join(format!("rust-runtime-{name}")),routes.doc_for(provider),profile).map_err(|_|Error::Scope)?;
   match &r.class{
    CapabilityClass::TrustedWorkspaceScripts{scripts,..}=>{for spec in scripts{crate::trusted_workspace_script::Snapshot::from_owner_file(roots,&r.root_alias,&spec.entrypoint,&spec.source_sha256).map_err(|_|Error::Scope)?;runner.verify_reviewed_tool_hash(spec.interpreter.tool()).map_err(|_|Error::Scope)?;}},
    CapabilityClass::TrustedInlineWorkspaceScript{interpreters,..}=>{for interpreter in interpreters{runner.verify_reviewed_tool_hash(interpreter.tool()).map_err(|_|Error::Scope)?;if *interpreter==crate::trusted_workspace_script::Interpreter::Rustc&&runner.verified_tool_canonical_path("rustc").map_err(|_|Error::Scope)?.file_name().and_then(|n|n.to_str())!=Some("rustc"){return Err(Error::Scope)}}},
    CapabilityClass::TrustedRustArtifact{..} if fixed_github_artifact_inputs(&r.class).is_some()=>validate_fixed_github_artifact(&r.class,&runner)?,
    _=>return Err(Error::Scope)
   }
   out.rules.push(r.clone());
  }
  Self::validate(&out,routes,roots,now()?)?;Ok(out)
 }
 pub fn verify_script_scope_expansion(&self,candidate:&Self,routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path)->R<()>{
  let old=Self::load(&self.path,&self.digest,routes,roots)?;let new=Self::load(&candidate.path,&candidate.digest,routes,roots)?;
  if old.path==new.path||old.digest==new.digest||new.policy.expires_at!=old.policy.expires_at||!new.policy.rules.starts_with(&old.policy.rules)||new.policy.rules.len()<=old.policy.rules.len()||old.script_expansion_policy(&new.policy.rules[old.policy.rules.len()..],routes,roots,profiles,new.policy.issued_at)?!=new.policy{return Err(Error::Scope)}Ok(())
 }
 /// Candidate-only write, awaiting signed owner generation review.
 pub fn stage_script_scope_expansion(&self,destination:&Path,additions:&[CapabilityRule],routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path)->R<String>{
  use crate::{protocol::Protocol,trusted_workspace_script::Interpreter};
  self.script_expansion_policy(additions,routes,roots,profiles,now()?)?;
  let mut tested=BTreeSet::new();
  for r in additions{if let CapabilityClass::TrustedInlineWorkspaceScript{profile_digest,interpreters,..}=&r.class{
   if interpreters.contains(&Interpreter::Rustc)&&tested.insert((r.provider.clone(),profile_digest.clone())){
    let(p,name)=match r.provider.as_str(){"chatgpt"=>(Protocol::Chatgpt,"chatgpt"),"gemini"=>(Protocol::Gemini,"gemini"),_=>return Err(Error::Scope)};
    let runner=crate::runtime_profile::ProfileRunner::open(&profiles.join(format!("rust-runtime-{name}")),routes.doc_for(p),profile_digest).map_err(|_|Error::Scope)?;
    runner.verify_reviewed_rustc_fixture().map_err(|_|Error::Scope)?;println!("Reviewed real Rust compiler fixture PASS for {name}");
   }
  }}
  self.write_script_scope_expansion(destination,additions,routes,roots,profiles)
 }
 pub fn stage_default_script_scope_expansion(&self,destination:&Path,routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path)->R<(String,Vec<CapabilityRule>)>{
  let additions=self.script_expansion_candidates(routes,roots,profiles)?;
  let digest=self.write_script_scope_expansion(destination,&additions,routes,roots,profiles)?;Ok((digest,additions))
 }
 fn write_script_scope_expansion(&self,destination:&Path,additions:&[CapabilityRule],routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path)->R<String>{
  let old=Self::load(&self.path,&self.digest,routes,roots)?;let issued=now()?;if destination==old.path{return Err(Error::Scope)}
  let p=old.script_expansion_policy(additions,routes,roots,profiles,issued)?;
  let parent=destination.parent().ok_or(Error::Scope)?;let m=fs::symlink_metadata(parent).map_err(|_|Error::Scope)?;
  if !destination.is_absolute()||parent.canonicalize().map_err(|_|Error::Scope)?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err(Error::Scope)}
  let raw=serde_json::to_vec(&p).map_err(|_|Error::Invalid)?;if raw.len()>MAX_POLICY{return Err(Error::Invalid)}
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(destination).map_err(|_|Error::Storage)?;
  f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let digest=sha(&raw);let new=Self::load(destination,&digest,routes,roots)?;old.verify_script_scope_expansion(&new,routes,roots,profiles)?;Ok(digest)
 }
 /// Default review plan: only existing trusted tool provider/project/profile
 /// tuples and installed reviewed interpreter aliases. No guessed installation
 /// or new roots/account scopes; owner sees full exact candidate before review.
 pub fn script_expansion_candidates(&self,routes:&LocalReviewRoutes,roots:&RootPolicy,profiles:&Path)->R<Vec<CapabilityRule>>{
  use crate::{capability_tool_adapters::ExecutionBoundary,protocol::Protocol,trusted_workspace_script::{Interpreter,Limits}};
  let old=Self::load(&self.path,&self.digest,routes,roots)?;let mut seen=BTreeSet::new();let mut out=Vec::new();let mut rust_fixture=std::collections::BTreeMap::<(String,String),bool>::new();
  for r in &old.policy.rules{
   let CapabilityClass::ReviewedTool{scope,..}=&r.class else{continue};if scope.execution_boundary!=ExecutionBoundary::TrustedUserLevel||r.root_alias=="chat-run-docs"||!seen.insert((r.provider.clone(),r.root_alias.clone(),scope.profile_digest.clone())){continue}
   let(provider,name)=match r.provider.as_str(){"chatgpt"=>(Protocol::Chatgpt,"chatgpt"),"gemini"=>(Protocol::Gemini,"gemini"),_=>return Err(Error::Scope)};
   let runner=crate::runtime_profile::ProfileRunner::open(&profiles.join(format!("rust-runtime-{name}")),routes.doc_for(provider),&scope.profile_digest).map_err(|_|Error::Scope)?;
   let mut interpreters=[Interpreter::Bash,Interpreter::Sh,Interpreter::Python3,Interpreter::Python,Interpreter::Node].into_iter().filter(|i|runner.verify_reviewed_tool_hash(i.tool()).is_ok()).collect::<BTreeSet<_>>();
   let rust_ok=*rust_fixture.entry((r.provider.clone(),scope.profile_digest.clone())).or_insert_with(||{
    let ok=runner.verify_reviewed_rustc_fixture().is_ok();if ok{println!("Reviewed real Rust compiler fixture PASS for {name}")}else{println!("Rust compiler fixture unavailable for {name}; no Rust interpreter authority added")}ok
   });if rust_ok{interpreters.insert(Interpreter::Rustc);}
   if interpreters.is_empty(){continue}
   let capability_id=format!("{}-trusted-inline",r.root_alias);
   if old.policy.rules.iter().any(|v|v.provider==r.provider&&v.capability_id==capability_id){continue}
   out.push(CapabilityRule{capability_id,provider:r.provider.clone(),root_alias:r.root_alias.clone(),class:CapabilityClass::TrustedInlineWorkspaceScript{execution_boundary:ExecutionBoundary::TrustedUserLevel,trust_acknowledgement:"trusted_owner_uid_no_filesystem_or_network_sandbox".into(),profile_digest:scope.profile_digest.clone(),interpreters,cwd_prefixes:vec![String::new()],arguments:vec![],timeout_seconds:60,max_script_bytes:16384,limits:Limits{address_space_mib:4096,file_size_mib:64}}});
  }
  if out.is_empty(){return Err(Error::Scope)}old.script_expansion_policy(&out,routes,roots,profiles,now()?)?;Ok(out)
 }
 fn same_rights_native_rotation(&self,old_native:&str,new_native:&str,issued:u64,expiry:u64)->R<Policy>{
  if !hex(old_native)||!hex(new_native)||old_native==new_native||issued<self.policy.issued_at||expiry<=self.policy.expires_at||expiry.checked_sub(issued).is_none_or(|v|v>7*86400){return Err(Error::Scope)}
  let mut next=self.policy.clone();next.issued_at=issued;next.expires_at=expiry;let mut count=0;
  for r in &mut next.rules{
   let digest=match &mut r.class{CapabilityClass::NativeRead{native_policy_sha256,..}|CapabilityClass::NativeList{native_policy_sha256,..}|CapabilityClass::NativeCreateNew{native_policy_sha256,..}=>native_policy_sha256,_=>continue};
   if digest.as_str()!=old_native{return Err(Error::Scope)}*digest=new_native.into();count+=1;
  }
  if count==0{return Err(Error::Scope)}Ok(next)
 }
 /// Pure structural comparison, with live owner-private file/expiry checks.
 /// No changed capabilities, destinations, credential scope or trusted code.
 pub fn verify_same_rights_renewal(&self,candidate:&Self,old_native:&str,new_native:&str,routes:&LocalReviewRoutes,roots:&RootPolicy,expiry:u64)->R<()>{
  let old=Self::load(&self.path,&self.digest,routes,roots)?;let new=Self::load(&candidate.path,&candidate.digest,routes,roots)?;
  if old.path==new.path||old.digest==new.digest||new.policy.expires_at!=expiry||old.same_rights_native_rotation(old_native,new_native,new.policy.issued_at,expiry)?!=new.policy{return Err(Error::Scope)}Ok(())
 }
 pub fn stage_same_rights_renewal(&self,destination:&Path,old_native:&str,new_native:&str,routes:&LocalReviewRoutes,roots:&RootPolicy,issued:u64,expiry:u64)->R<String>{
  let old=Self::load(&self.path,&self.digest,routes,roots)?;let n=now()?;
  if issued>n||n.saturating_sub(issued)>300||expiry<=n||destination==old.path{return Err(Error::Scope)}
  let p=old.same_rights_native_rotation(old_native,new_native,issued,expiry)?;Self::validate(&p,routes,roots,n)?;
  let parent=destination.parent().ok_or(Error::Scope)?;let m=fs::symlink_metadata(parent).map_err(|_|Error::Scope)?;
  if !destination.is_absolute()||parent.canonicalize().map_err(|_|Error::Scope)?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err(Error::Scope)}
  let raw=serde_json::to_vec(&p).map_err(|_|Error::Invalid)?;if raw.len()>MAX_POLICY{return Err(Error::Invalid)}
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(destination).map_err(|_|Error::Storage)?;
  f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  let digest=sha(&raw);let new=Self::load(destination,&digest,routes,roots)?;old.verify_same_rights_renewal(&new,old_native,new_native,routes,roots,expiry)?;Ok(digest)
 }
 pub(crate) fn verify_native_transport(&self,issuer:&crate::production_native_fs::NativeFsIssuer,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<()>{
  self.native_bindings(routes,roots)?;
  for r in &self.policy.rules{use crate::production_native_fs::wire::Operation;
   let(sha,op)=match &r.class{CapabilityClass::NativeRead{native_policy_sha256,..}=>(native_policy_sha256,Operation::NativeRead),CapabilityClass::NativeList{native_policy_sha256,..}=>(native_policy_sha256,Operation::NativeList),CapabilityClass::NativeCreateNew{native_policy_sha256,..}=>(native_policy_sha256,Operation::NativeCreateNew),_=>continue};
   issuer.verify_capability_enrollment(&r.provider,&r.root_alias,op,sha,routes.route_digest(),roots.digest()).map_err(|_|Error::Scope)?;
   let(dev,ino)=roots.capability_native_root_identity(&r.root_alias).map_err(|_|Error::Scope)?;
   issuer.verify_native_root_identity(&r.root_alias,dev,ino).map_err(|_|Error::Scope)?;
  }Ok(())
 }
 pub(crate) fn native_bindings(&self,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<Vec<(String,String,String)>>{
  self.check_revoked()?;if sha(&local_private_bytes(&self.path,MAX_POLICY).map_err(|_|Error::Revoked)?)!=self.digest{return Err(Error::Revoked)}
  Self::validate(&self.policy,routes,roots,now()?)?;
  Ok(self.policy.rules.iter().filter(|r|matches!(r.class,CapabilityClass::NativeRead{..}|CapabilityClass::NativeList{..}|CapabilityClass::NativeCreateNew{..})).map(|r|(r.provider.clone(),r.root_alias.clone(),r.capability_id.clone())).collect())
 }
 pub(crate) fn reviewed_tool_bindings(&self,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<Vec<(String,String,String)>>{
  self.check_revoked()?;if sha(&local_private_bytes(&self.path,MAX_POLICY).map_err(|_|Error::Revoked)?)!=self.digest{return Err(Error::Revoked)}Self::validate(&self.policy,routes,roots,now()?)?;
  Ok(self.policy.rules.iter().filter(|r|matches!(&r.class,CapabilityClass::ReviewedTool{scope,..}if scope.execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel)||matches!(&r.class,CapabilityClass::TrustedRustArtifact{execution_boundary,..}|CapabilityClass::TrustedWorkspaceScripts{execution_boundary,..}|CapabilityClass::TrustedInlineWorkspaceScript{execution_boundary,..}|CapabilityClass::ReviewedCheckpointBuild{execution_boundary,..}if *execution_boundary==crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel)).map(|r|(r.provider.clone(),r.root_alias.clone(),r.capability_id.clone())).collect())
 }
 pub(crate) fn authorize_native_extended(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<CapabilityAdmission>{
  let crate::protocol::extended::ExtendedAction::RunCapability{capability_json}=&r.action else{return Err(Error::Scope)};
  let request=CapabilityRequest::parse(capability_json.as_bytes())?;
  let approved=self.authorize(r.protocol,&request,routes,roots)?;
  if approved.fingerprint()!=r.fingerprint||request.id!=r.id||approved.native_action().is_none(){return Err(Error::Scope)}Ok(approved)
 }
 pub(crate) fn authorize_tool_extended(&self,r:&crate::protocol::extended::ExtendedRequest,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<CapabilityAdmission>{
  let crate::protocol::extended::ExtendedAction::RunCapability{capability_json}=&r.action else{return Err(Error::Scope)};
  let request=CapabilityRequest::parse(capability_json.as_bytes())?;let approved=self.authorize(r.protocol,&request,routes,roots)?;if approved.fingerprint()!=r.fingerprint||request.id!=r.id||approved.tool_plan().is_none(){return Err(Error::Scope)}Ok(approved)
 }
 fn check_revoked(&self)->R<()>{
  let path=self.path.parent().ok_or(Error::Scope)?.join(format!("capability-revoked-{}",self.digest));
  match fs::symlink_metadata(path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),_=>Err(Error::Revoked)}
 }
 /// Independent authenticated provider is supplied by the existing encrypted
 /// transport/Docs review. No request string can select its own identity.
 pub fn authorize(&self,authenticated_provider:Protocol,r:&CapabilityRequest,routes:&LocalReviewRoutes,roots:&RootPolicy)->R<CapabilityAdmission>{self.authorize_at(authenticated_provider,r,routes,roots,now()?)}
 fn authorize_at(&self,authenticated_provider:Protocol,r:&CapabilityRequest,routes:&LocalReviewRoutes,roots:&RootPolicy,n:u64)->R<CapabilityAdmission>{
  self.check_revoked()?;
  if sha(&local_private_bytes(&self.path,MAX_POLICY).map_err(|_|Error::Revoked)?)!=self.digest{return Err(Error::Revoked)}
  Self::validate(&self.policy,routes,roots,n)?;
  if r.schema_version!=1||!crate::protocol::valid_id(&r.id)||r.provider!=provider(authenticated_provider)||r.policy_sha256!=self.digest||r.issued_at>n||r.expires_at<=n||r.expires_at<=r.issued_at||r.expires_at-r.issued_at>MAX_TTL||r.expires_at>self.policy.expires_at{return Err(Error::Scope)}
  let rule=self.policy.rules.iter().find(|rule|rule.provider==r.provider&&rule.capability_id==r.capability_id&&rule.root_alias==r.root_alias).ok_or(Error::Scope)?;
  if !rule.class.accepts(&r.action){return Err(Error::Scope)}
  // A build references exact reviewed bytes; existing checkpoint guard must
  // independently validate the full source/dependencies before actual run.
  if let CapabilityClass::ReviewedBuild{checkpoint_file,checkpoint_sha256,..}=&rule.class{if sha(&local_private_bytes(checkpoint_file,8*1024*1024)?)!=*checkpoint_sha256{return Err(Error::Scope)}}
  let tool_plan=match (&rule.class,&r.action){(CapabilityClass::ReviewedTool{scope,..},CapabilityAction::ReviewedTool{operation})=>Some(scope.plan(&crate::capability_tool_adapters::ToolPlanRequest{id:r.id.clone(),root_alias:r.root_alias.clone(),operation:operation.clone()}).map_err(|_|Error::Scope)?),
 (CapabilityClass::TrustedRustArtifact{profile_digest,artifact,artifact_path,artifact_sha256,source_file,source_sha256,arguments,..},CapabilityAction::TrustedRustArtifact{relative_cwd,argv,timeout_seconds})=>{
  if reviewed_rust_source_sha(source_file)?!=*source_sha256{return Err(Error::Scope)}
  use crate::capability_tool_adapters::{ToolPlan,ToolCategory,Effect,RequiredCheck};
  let paths=argv.iter().zip(arguments).filter_map(|(a,b)|matches!(b,ArgumentBound::RelativePath{..}).then_some(a.clone())).collect::<Vec<_>>();
  let mut checks=vec![RequiredCheck::ProfileToolIdentity,RequiredCheck::RootIdentity,RequiredCheck::OwnerGrantAndExpiry,RequiredCheck::TrustedUserLevelBoundary,RequiredCheck::TrustedRustArtifactIdentity{artifact_path:artifact_path.clone(),artifact_sha256:artifact_sha256.clone(),source_sha256:source_sha256.clone()}];if !paths.is_empty(){checks.push(RequiredCheck::SafeArtifactPaths{paths})}
  let plan=ToolPlan{id:r.id.clone(),root_alias:r.root_alias.clone(),profile_digest:profile_digest.clone(),scope_sha256:sha(&serde_json::to_vec(&rule.class).map_err(|_|Error::Invalid)?),category:ToolCategory::TrustedRustArtifact,tool:artifact.clone(),args:argv.clone(),cwd:if relative_cwd.is_empty(){".".into()}else{relative_cwd.clone()},timeout_seconds:*timeout_seconds,effect:Effect::ReviewedProjectCode,checks};plan.profile_request().map_err(|_|Error::Scope)?;Some(plan)
 },
 (CapabilityClass::TrustedWorkspaceScripts{profile_digest,scripts,..},CapabilityAction::TrustedWorkspaceScript{entrypoint,source_sha256,relative_cwd,argv,timeout_seconds})=>{
  let spec=scripts.iter().find(|s|&s.entrypoint==entrypoint&&&s.source_sha256==source_sha256).ok_or(Error::Scope)?;
  use crate::capability_tool_adapters::{ToolPlan,ToolCategory,Effect,RequiredCheck};
  let paths=argv.iter().zip(&spec.arguments).filter_map(|(a,b)|matches!(b,ArgumentBound::RelativePath{..}).then_some(a.clone())).collect::<Vec<_>>();
  let mut checks=vec![RequiredCheck::ProfileToolIdentity,RequiredCheck::RootIdentity,RequiredCheck::OwnerGrantAndExpiry,RequiredCheck::TrustedUserLevelBoundary,RequiredCheck::TrustedWorkspaceScriptInput{relative_source:Some(entrypoint.clone()),script_sha256:source_sha256.clone(),limits:spec.limits.clone()}];if !paths.is_empty(){checks.push(RequiredCheck::SafeArtifactPaths{paths})}
  let plan=ToolPlan{id:r.id.clone(),root_alias:r.root_alias.clone(),profile_digest:profile_digest.clone(),scope_sha256:sha(&serde_json::to_vec(&rule.class).map_err(|_|Error::Invalid)?),category:ToolCategory::TrustedWorkspaceScript,tool:spec.interpreter.tool().into(),args:spec.interpreter.arguments(argv),cwd:if relative_cwd.is_empty(){".".into()}else{relative_cwd.clone()},timeout_seconds:*timeout_seconds,effect:Effect::ReviewedProjectCode,checks};plan.profile_request().map_err(|_|Error::Scope)?;Some(plan)
 },
 (CapabilityClass::TrustedInlineWorkspaceScript{profile_digest,arguments,limits,..},CapabilityAction::TrustedInlineWorkspaceScript{interpreter,script_sha256,relative_cwd,argv,timeout_seconds,..})=>{
  use crate::capability_tool_adapters::{ToolPlan,ToolCategory,Effect,RequiredCheck};
  let paths=argv.iter().zip(arguments).filter_map(|(a,b)|matches!(b,ArgumentBound::RelativePath{..}).then_some(a.clone())).collect::<Vec<_>>();
  let mut checks=vec![RequiredCheck::ProfileToolIdentity,RequiredCheck::RootIdentity,RequiredCheck::OwnerGrantAndExpiry,RequiredCheck::TrustedUserLevelBoundary,RequiredCheck::TrustedWorkspaceScriptInput{relative_source:None,script_sha256:script_sha256.clone(),limits:limits.clone()}];if !paths.is_empty(){checks.push(RequiredCheck::SafeArtifactPaths{paths})}
  let plan=ToolPlan{id:r.id.clone(),root_alias:r.root_alias.clone(),profile_digest:profile_digest.clone(),scope_sha256:sha(&serde_json::to_vec(&rule.class).map_err(|_|Error::Invalid)?),category:ToolCategory::TrustedWorkspaceScript,tool:interpreter.tool().into(),args:interpreter.arguments(argv),cwd:if relative_cwd.is_empty(){".".into()}else{relative_cwd.clone()},timeout_seconds:*timeout_seconds,effect:Effect::ReviewedProjectCode,checks};plan.profile_request().map_err(|_|Error::Scope)?;Some(plan)
 },
 (CapabilityClass::ReviewedCheckpointBuild{profile_digest,checkpoint_file,checkpoint_sha256,lock_file,guard_artifact_sha256,..},CapabilityAction::ReviewedCheckpointBuild{task})=>{
  let cp=checkpoint_manifest(checkpoint_file,checkpoint_sha256,guard_artifact_sha256,profile_digest)?;let fixed=fixed_task(task);
  let request=cp.task_request(&r.id,&fixed).map_err(|_|Error::Scope)?;
  use crate::capability_tool_adapters::{ToolPlan,ToolCategory,Effect,RequiredCheck};
  let checks=vec![RequiredCheck::ProfileToolIdentity,RequiredCheck::RootIdentity,RequiredCheck::OwnerGrantAndExpiry,RequiredCheck::TrustedUserLevelBoundary,RequiredCheck::ReviewedCheckpointBuild{manifest_file:checkpoint_file.clone(),manifest_sha256:checkpoint_sha256.clone(),lock_file:lock_file.clone(),guard_artifact_sha256:guard_artifact_sha256.clone(),task:fixed}];
  let plan=ToolPlan{id:r.id.clone(),root_alias:r.root_alias.clone(),profile_digest:request.profile_digest,scope_sha256:sha(&serde_json::to_vec(&rule.class).map_err(|_|Error::Invalid)?),category:ToolCategory::ReviewedCheckpointBuild,tool:request.tool,args:request.args,cwd:request.cwd,timeout_seconds:request.timeout_seconds,effect:Effect::ReviewedProjectCode,checks};plan.profile_request().map_err(|_|Error::Scope)?;Some(plan)
 },_=>None};
  Ok(CapabilityAdmission{request:r.clone(),fingerprint:r.fingerprint()?,rule:rule.clone(),policy_expiry:self.policy.expires_at,tool_plan})
 }
}
#[cfg(test)]pub(crate) fn test_enroll(path:&Path,routes:&LocalReviewRoutes,roots:&RootPolicy,rules:Vec<CapabilityRule>)->CapabilityPolicy{
 let n=now().unwrap();let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+600,rules};let raw=serde_json::to_vec(&p).unwrap();
 OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap().write_all(&raw).unwrap();CapabilityPolicy::load(path,&sha(&raw),routes,roots).unwrap()
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn explicit_script_scope_expansion_preserves_old_rules_and_expiry(){
  use std::os::unix::fs::DirBuilderExt;use crate::{runtime_profile::{RuntimeProfile,ReviewedPath,ReviewedTool,ProfileRunner},capability_tool_adapters::{ExecutionBoundary,ToolCategory,ToolScope},trusted_workspace_script::Interpreter,protocol::Protocol};
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("script-expansion-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&base).unwrap();struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(base.clone());
  let root=base.join("project");fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let profiles=base.join("profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let path=|p:&str|ReviewedPath{path:PathBuf::from(p),canonical:PathBuf::from(p).canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("script-profile",&[path("/usr/bin")],&[],None,&[ReviewedTool{alias:"git".into(),executable:path("/usr/bin/git")},ReviewedTool{alias:"bash".into(),executable:path("/usr/bin/bash")}]).unwrap();
  let routes=LocalReviewRoutes::new("script-expansion-chat-doc","script-expansion-gemini-doc").unwrap();let runner=ProfileRunner::create(&profiles.join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt),profile).unwrap();let digest=runner.profile_digest().to_owned();drop(runner);
  let write=|p:&Path,raw:&[u8]|OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(raw).unwrap();
  let rp=base.join("roots.json");write(&rp,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"project-fixture","path":root,"virtual_root":"/root/projects/project","profile_digests":[digest.clone()]}]})).unwrap());
  let roots=RootPolicy::load_private(&rp).unwrap();let n=now().unwrap();
  let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+300,rules:vec![CapabilityRule{capability_id:"reviewed-tool".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),class:CapabilityClass::ReviewedTool{scope:ToolScope{execution_boundary:ExecutionBoundary::TrustedUserLevel,build_checkpoints:BTreeSet::new(),root_alias:"project-fixture".into(),profile_digest:digest,categories:[ToolCategory::GitHistory].into_iter().collect(),git_destination:None,clasp_destination:None,build_tasks:BTreeSet::new()},credentials:Default::default()}}]};
  let a=base.join("old.json");let raw=serde_json::to_vec(&p).unwrap();write(&a,&raw);let old=CapabilityPolicy::load(&a,&sha(&raw),&routes,&roots).unwrap();
  let additions=old.script_expansion_candidates(&routes,&roots,&profiles).unwrap();assert_eq!(additions.len(),1);
  if let CapabilityClass::TrustedInlineWorkspaceScript{interpreters,..}=&additions[0].class{assert_eq!(interpreters,&[Interpreter::Bash].into_iter().collect())}else{panic!("expected inline scope")}
  let b=base.join("new.json");let d=old.stage_script_scope_expansion(&b,&additions,&routes,&roots,&profiles).unwrap();let new=CapabilityPolicy::load(&b,&d,&routes,&roots).unwrap();assert!(old.verify_script_scope_expansion(&new,&routes,&roots,&profiles).is_ok());assert_eq!(new.policy.expires_at,p.expires_at);
  let mut bad=additions.clone();bad[0].provider="gemini".into();assert!(old.script_expansion_policy(&bad,&routes,&roots,&profiles,n).is_err());
  let mut bad=additions.clone();if let CapabilityClass::TrustedInlineWorkspaceScript{interpreters,..}=&mut bad[0].class{interpreters.insert(Interpreter::Node);}assert!(old.script_expansion_policy(&bad,&routes,&roots,&profiles,n).is_err());
  let mut altered=new.policy.clone();altered.rules[0].capability_id="changed-old-rule".into();let bad_path=base.join("altered.json");let raw=serde_json::to_vec(&altered).unwrap();write(&bad_path,&raw);let other=CapabilityPolicy::load(&bad_path,&sha(&raw),&routes,&roots).unwrap();assert!(old.verify_script_scope_expansion(&other,&routes,&roots,&profiles).is_err());
 }
 #[test]fn explicit_fixed_artifact_supplement_preserves_profile_rules_expiry_and_requires_exact_pin(){
  use std::os::unix::fs::{DirBuilderExt,PermissionsExt};use crate::{runtime_profile::{RuntimeProfile,ReviewedPath,ReviewedTool,ProfileRunner,FIXED_GITHUB_ARTIFACT_ALIAS},capability_tool_adapters::{ExecutionBoundary,ToolCategory,ToolScope},protocol::Protocol};
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("artifact-supplement-{}",sha(&nonce)));
  let mkdir=|p:&Path|fs::DirBuilder::new().mode(0o700).create(p).unwrap();mkdir(&base);struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(base.clone());
  let root=base.join("project");mkdir(&root);let profiles=base.join("profiles");mkdir(&profiles);let gh=base.join("gh");mkdir(&gh);
  let write=|p:&Path,b:&[u8]|OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(b).unwrap();
  write(&gh.join("hosts.yml"),b"synthetic account metadata; not a token");
  let path=|p:&str|ReviewedPath{path:PathBuf::from(p),canonical:PathBuf::from(p).canonicalize().unwrap()};
  let tool=path("/usr/bin/git");let profile=RuntimeProfile::review_local("artifact-profile",&[path("/usr/bin")],&[],None,&[ReviewedTool{alias:"git".into(),executable:tool.clone()},ReviewedTool{alias:"gh".into(),executable:tool.clone()}]).unwrap();
  let routes=LocalReviewRoutes::new("artifact-profile-chat-doc","artifact-profile-gemini-doc").unwrap();let runner_root=profiles.join("rust-runtime-chatgpt");
  let mut runner=ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap();let pd=runner.profile_digest().to_owned();
  let config=base.join("owner-config.json");let value=serde_json::json!({"schema_version":1,"gh_executable":tool.canonical,"gh_executable_sha256":runner.verified_tool_sha256("gh").unwrap(),"gh_config_dir":gh,"expected_login":"fixture-user"});
  let bytes=serde_json::to_vec(&value).unwrap();write(&config,&bytes);let cfg_sha=sha(&bytes);
  let artifact=base.join("trusted_rust_github_artifact_fetch");fs::copy("/usr/bin/true",&artifact).unwrap();fs::set_permissions(&artifact,fs::Permissions::from_mode(0o700)).unwrap();let artifact_sha=sha(&fs::read(&artifact).unwrap());
  let source=base.join("trusted_rust_github_artifact_fetch.rs");let source_raw=b"// synthetic pin evidence only";write(&source,source_raw);
  let rp=base.join("roots.json");write(&rp,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"project-fixture","path":root,"virtual_root":"/root/projects/project","profile_digests":[pd.clone()]}]})).unwrap());
  let roots=RootPolicy::load_private(&rp).unwrap();let n=now().unwrap();
  let old_rule=CapabilityRule{capability_id:"reviewed-tool".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),class:CapabilityClass::ReviewedTool{scope:ToolScope{execution_boundary:ExecutionBoundary::TrustedUserLevel,build_checkpoints:BTreeSet::new(),root_alias:"project-fixture".into(),profile_digest:pd.clone(),categories:[ToolCategory::GitHistory].into_iter().collect(),git_destination:None,clasp_destination:None,build_tasks:BTreeSet::new()},credentials:Default::default()}};
  let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+300,rules:vec![old_rule.clone()]};
  let oldp=base.join("old.json");let raw=serde_json::to_vec(&p).unwrap();write(&oldp,&raw);let old=CapabilityPolicy::load(&oldp,&sha(&raw),&routes,&roots).unwrap();
  let additions=vec![CapabilityRule{capability_id:"github-artifact-fetch".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),class:CapabilityClass::TrustedRustArtifact{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest:pd.clone(),artifact:FIXED_GITHUB_ARTIFACT_ALIAS.into(),artifact_path:artifact.clone(),artifact_sha256:artifact_sha,source_file:source,source_sha256:sha(source_raw),cwd_prefixes:vec![String::new()],arguments:vec![ArgumentBound::Literal{choices:vec![config.to_str().unwrap().into()]},ArgumentBound::Literal{choices:vec![cfg_sha.clone()]},ArgumentBound::GitHubRepository,ArgumentBound::Integer{min:1,max:i64::MAX},ArgumentBound::Sha256,ArgumentBound::Integer{min:1,max:64*1024*1024}],timeout_seconds:60}}];
  let candidate_path=base.join("new.json");let digest=old.stage_script_scope_expansion(&candidate_path,&additions,&routes,&roots,&profiles).unwrap();let new=CapabilityPolicy::load(&candidate_path,&digest,&routes,&roots).unwrap();
  assert!(old.verify_script_scope_expansion(&new,&routes,&roots,&profiles).is_ok());assert_eq!(new.policy.rules[0],old_rule);assert_eq!(new.policy.expires_at,p.expires_at);assert_eq!(runner.profile_digest(),pd);
  let mut bad=additions.clone();if let CapabilityClass::TrustedRustArtifact{arguments,..}=&mut bad[0].class{arguments[2]=ArgumentBound::Literal{choices:vec!["one/repo".into()]}}assert!(old.script_expansion_policy(&bad,&routes,&roots,&profiles,n).is_err());
  let request=CapabilityRequest{schema_version:1,id:"artifact-fixture-request".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),policy_sha256:digest,capability_id:"github-artifact-fetch".into(),issued_at:n,expires_at:n+60,action:CapabilityAction::TrustedRustArtifact{relative_cwd:String::new(),argv:vec![config.to_str().unwrap().into(),cfg_sha,"independent/repo".into(),"42".into(),"a".repeat(64),"1024".into()],timeout_seconds:60}};
  let admission=new.authorize(Protocol::Chatgpt,&request,&routes,&roots).unwrap();assert!(admission.verify_fixed_github_artifact(&runner).is_ok());
  assert!(runner.verify_reviewed_tool_hash(FIXED_GITHUB_ARTIFACT_ALIAS).is_err());runner.bind_fixed_github_artifact(&admission).unwrap();
  assert!(runner.verify_reviewed_tool_hash(FIXED_GITHUB_ARTIFACT_ALIAS).is_err());assert_eq!(runner.profile_digest(),pd);assert!(runner.bind_fixed_github_artifact(&admission).is_err());
  fs::write(&config,b"changed").unwrap();assert!(admission.verify_fixed_github_artifact(&runner).is_err());
 }
 #[test]fn same_rights_renewal_changes_only_native_policy_reference_and_expiry(){
  use std::os::unix::fs::DirBuilderExt;
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("renew-capability-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&base).unwrap();struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(base.clone());
  let root=base.join("project");fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let write=|p:&Path,raw:&[u8]|OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(raw).unwrap();
  let rp=base.join("roots.json");write(&rp,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":root,"virtual_root":"/root/projects/project","profile_digests":[]}]})).unwrap());
  let roots=RootPolicy::load_private(&rp).unwrap();let routes=LocalReviewRoutes::new("synthetic-renewal-chat-doc","synthetic-renewal-gemini-doc").unwrap();let n=now().unwrap();
  let old_native="a".repeat(64);let new_native="b".repeat(64);
  let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+300,rules:vec![CapabilityRule{capability_id:"read-fixture".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::NativeRead{native_policy_sha256:old_native.clone(),prefixes:vec!["approved".into()],max_lines:20,max_output_bytes:2048}}]};
  let a=base.join("old.json");let raw=serde_json::to_vec(&p).unwrap();write(&a,&raw);let prior=CapabilityPolicy::load(&a,&sha(&raw),&routes,&roots).unwrap();
  let b=base.join("new.json");let digest=prior.stage_same_rights_renewal(&b,&old_native,&new_native,&routes,&roots,n,n+900).unwrap();let candidate=CapabilityPolicy::load(&b,&digest,&routes,&roots).unwrap();assert!(prior.verify_same_rights_renewal(&candidate,&old_native,&new_native,&routes,&roots,n+900).is_ok());assert!(prior.verify_same_rights_renewal(&candidate,&"c".repeat(64),&new_native,&routes,&roots,n+900).is_err());
  let mut changed=candidate.policy.clone();if let CapabilityClass::NativeRead{prefixes,..}=&mut changed.rules[0].class{prefixes.push("extra".into());}let bad=base.join("bad.json");let raw=serde_json::to_vec(&changed).unwrap();write(&bad,&raw);let bad=CapabilityPolicy::load(&bad,&sha(&raw),&routes,&roots).unwrap();assert!(prior.verify_same_rights_renewal(&bad,&old_native,&new_native,&routes,&roots,n+900).is_err());
 }
 #[test]fn reusable_reviewed_tool_scope_authenticates_exact_plan(){
  use crate::capability_tool_adapters::{ToolScope,ToolCategory,ToolOperation};
  use std::os::unix::fs::DirBuilderExt;
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("tool-capability-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&base).unwrap();struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(base.clone());
  let root=base.join("project-fixture");fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let write=|p:&Path,raw:&[u8]|OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(raw).unwrap();
  let profile="a".repeat(64);let rp=base.join("roots.json");write(&rp,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"project-fixture","path":root,"virtual_root":"/root/projects/project","profile_digests":[profile.clone()]}]})).unwrap());
  let roots=RootPolicy::load_private(&rp).unwrap();let routes=LocalReviewRoutes::new("synthetic-tool-chat-doc","synthetic-tool-gemini-doc").unwrap();let n=now().unwrap();
  let scope=ToolScope{execution_boundary:crate::capability_tool_adapters::ExecutionBoundary::TrustedUserLevel,build_checkpoints:BTreeSet::new(),root_alias:"project-fixture".into(),profile_digest:profile,categories:[ToolCategory::GitHistory].into_iter().collect(),git_destination:None,clasp_destination:None,build_tasks:BTreeSet::new()};
  let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:roots.digest().into(),issued_at:n,expires_at:n+300,rules:vec![CapabilityRule{capability_id:"reviewed-tool".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),class:CapabilityClass::ReviewedTool{scope,credentials:Default::default()}}]};
  let file=base.join("capabilities.json");let raw=serde_json::to_vec(&p).unwrap();write(&file,&raw);let digest=sha(&raw);let policy=CapabilityPolicy::load(&file,&digest,&routes,&roots).unwrap();
  let mut req=CapabilityRequest{schema_version:1,id:"auto-tool-first".into(),provider:"chatgpt".into(),root_alias:"project-fixture".into(),policy_sha256:digest,capability_id:"reviewed-tool".into(),issued_at:n,expires_at:n+60,action:CapabilityAction::ReviewedTool{operation:ToolOperation::GitHead{}}};
  let a=policy.authorize_at(Protocol::Chatgpt,&req,&routes,&roots,n).unwrap();let ap=a.tool_plan().unwrap();assert_eq!(ap.profile_request().unwrap().id,req.id);
  req.id="auto-tool-second".into();req.action=CapabilityAction::ReviewedTool{operation:ToolOperation::GitLog{limit:4}};
  let b=policy.authorize_at(Protocol::Chatgpt,&req,&routes,&roots,n).unwrap();assert_ne!(a.fingerprint(),b.fingerprint());assert_eq!(ap.scope_sha256,b.tool_plan().unwrap().scope_sha256);assert_ne!(ap.fingerprint().unwrap(),b.tool_plan().unwrap().fingerprint().unwrap());
  assert!(policy.authorize_at(Protocol::Gemini,&req,&routes,&roots,n).is_err());
  req.action=CapabilityAction::ReviewedTool{operation:ToolOperation::GitFetch{}};assert!(policy.authorize_at(Protocol::Chatgpt,&req,&routes,&roots,n).is_err());
  req.action=CapabilityAction::NativeList{relative:String::new()};assert!(policy.authorize_at(Protocol::Chatgpt,&req,&routes,&roots,n).is_err());
 }
 #[test]fn bounded_class_reuses_actions_but_rejects_cross_class_or_escape(){
  let read=CapabilityClass::NativeRead{native_policy_sha256:"a".repeat(64),prefixes:vec!["approved/data".into()],max_lines:20,max_output_bytes:2048};assert!(read.validate(&[]));
  for name in ["approved/data/one.txt","approved/data/two.txt"]{assert!(read.accepts(&CapabilityAction::NativeRead{relative:name.into(),start_line:1,line_count:20}));}
  for bad in ["approved/data-other/file.txt","approved/data/../secret","approved/data/.env","/approved/data/x","approved/data/.git/token"]{assert!(!read.accepts(&CapabilityAction::NativeRead{relative:bad.into(),start_line:1,line_count:1}));}
  assert!(!read.accepts(&CapabilityAction::NativeList{relative:"approved/data".into()}));assert!(!read.accepts(&CapabilityAction::NativeRead{relative:"approved/data/a".into(),start_line:1,line_count:21}));
  let create=CapabilityClass::NativeCreateNew{native_policy_sha256:"b".repeat(64),prefixes:vec!["scratch".into()],extensions:vec!["txt".into()],max_text_bytes:4};
  assert!(create.accepts(&CapabilityAction::NativeCreateNew{relative:"scratch/a.txt".into(),text:"text".into(),content_sha256:sha(b"text")}));
  assert!(!create.accepts(&CapabilityAction::NativeCreateNew{relative:"scratch/a.sh".into(),text:"text".into(),content_sha256:sha(b"text")}));
  assert!(!create.accepts(&CapabilityAction::NativeCreateNew{relative:"scratch/a.txt".into(),text:"text".into(),content_sha256:"0".repeat(64)}));
 }
 #[test]fn capability_provider_root_expiry_revocation_and_request_fingerprint(){
  use std::os::unix::fs::DirBuilderExt;
  let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("capability-classes-{}",sha(&nonce)));fs::DirBuilder::new().mode(0o700).create(&base).unwrap();struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _c=Cleanup(base.clone());
  let a=base.join("a");let b=base.join("b");for p in [&a,&b]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  let write=|path:&Path,raw:&[u8]|{OpenOptions::new().create_new(true).write(true).mode(0o600).open(path).unwrap().write_all(raw).unwrap()};
  let roots=base.join("roots.json");write(&roots,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"project-a","path":a,"virtual_root":"/root/projects/project-a","profile_digests":[]},{"alias":"project-b","path":b,"virtual_root":"/root/projects/project-b","profile_digests":[]}]})).unwrap());
  let policy=RootPolicy::load_private(&roots).unwrap();let routes=LocalReviewRoutes::new("synthetic-capability-chat","synthetic-capability-gemini").unwrap();let n=now().unwrap();
  let class=CapabilityClass::NativeRead{native_policy_sha256:"a".repeat(64),prefixes:vec!["docs".into()],max_lines:10,max_output_bytes:2048};
  let p=Policy{schema_version:1,route_digest:routes.route_digest().into(),root_policy_digest:policy.digest().into(),issued_at:n,expires_at:n+300,rules:vec![CapabilityRule{capability_id:"project-read".into(),provider:"chatgpt".into(),root_alias:"project-a".into(),class}]};
  let file=base.join("capabilities.json");let raw=serde_json::to_vec(&p).unwrap();write(&file,&raw);let digest=sha(&raw);
  let loaded=CapabilityPolicy::load(&file,&digest,&routes,&policy).unwrap();
  let r=CapabilityRequest{schema_version:1,id:"capability-job-one".into(),provider:"chatgpt".into(),root_alias:"project-a".into(),policy_sha256:digest.clone(),capability_id:"project-read".into(),issued_at:n,expires_at:n+60,action:CapabilityAction::NativeRead{relative:"docs/one.txt".into(),start_line:1,line_count:5}};
  let first=loaded.authorize_at(Protocol::Chatgpt,&r,&routes,&policy,n).unwrap();let mut next=r.clone();next.id="capability-job-two".into();next.action=CapabilityAction::NativeRead{relative:"docs/two.txt".into(),start_line:1,line_count:5};assert_ne!(first.fingerprint(),loaded.authorize_at(Protocol::Chatgpt,&next,&routes,&policy,n).unwrap().fingerprint());
  let mut wrong=r.clone();wrong.root_alias="project-b".into();assert!(loaded.authorize_at(Protocol::Chatgpt,&wrong,&routes,&policy,n).is_err());assert!(loaded.authorize_at(Protocol::Gemini,&r,&routes,&policy,n).is_err());assert!(loaded.authorize_at(Protocol::Chatgpt,&r,&routes,&policy,n+61).is_err());
  write(&base.join(format!("capability-revoked-{digest}")),b"revoked");assert!(matches!(loaded.authorize_at(Protocol::Chatgpt,&r,&routes,&policy,n),Err(Error::Revoked)));
 }
 #[test]fn reviewed_artifact_argument_classes_are_bounded_not_shell(){
  let class=CapabilityClass::TrustedArtifact{profile_digest:"a".repeat(64),artifact:"reviewed-tool".into(),artifact_sha256:"b".repeat(64),cwd_prefixes:vec!["stage".into()],arguments:vec![ArgumentBound::Literal{choices:vec!["--count".into()]},ArgumentBound::Integer{min:1,max:8},ArgumentBound::RelativePath{prefixes:vec!["inputs".into()],extensions:vec!["txt".into()]}],timeout_seconds:30,max_output_bytes:1024};
  assert!(class.validate(&["a".repeat(64)]));let valid=|argv:Vec<&str>|CapabilityAction::TrustedArtifact{relative_cwd:"stage/run".into(),argv:argv.into_iter().map(str::to_owned).collect(),timeout_seconds:15};
  assert!(class.accepts(&valid(vec!["--count","4","inputs/file.txt"])));for a in [vec!["--count","9","inputs/file.txt"],vec!["--count","04","inputs/file.txt"],vec!["--count","4","../file.txt"],vec!["--count","4","inputs/file.sh"],vec!["--count","4","inputs/file.txt",";rm"]]{assert!(!class.accepts(&valid(a)));}
 }
}

#[cfg(test)]mod github_artifact_argument_tests{use super::*;#[test]fn arbitrary_github_repository_bound_without_urls(){let b=ArgumentBound::GitHubRepository;assert!(b.accepts("owner/repo"));assert!(b.accepts("third-party/.github"));for s in ["https://github.com/a/b","a/b/c","a/..","a/%2f","a/r?x","-a/r"]{assert!(!b.accepts(s));}assert!(ArgumentBound::Sha256.accepts(&"a".repeat(64)));assert!(!ArgumentBound::Sha256.accepts(&"X".repeat(64)));}}
