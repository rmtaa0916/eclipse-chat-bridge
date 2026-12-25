//! Fixed Coldwatch spatial input/dependency checkpoint verification.
//! No remote authorization, shell scripts, deployment, or OS sandbox claim.
//! Intended only for an independently owner-reviewed staging workspace with
//! cooperative exclusive writes; PRoot pathname checks are not kernel isolation.
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,fs::{self,File,OpenOptions,Metadata},io::{self,Read},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf,Component}};
const SPATIAL:&str="webapp/coldwatch/spatial";
const MAX_FILES:usize=16000;
const MAX_BYTES:u64=512*1024*1024;
const MAX_FILE:u64=128*1024*1024;
const MAX_DEPTH:usize=36;
const MAX_OUTPUT:u64=96*1024*1024;
type R<T>=Result<T,String>;
fn fail<T>(s:&str)->R<T>{Err(s.into())}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn owner()->u32{unsafe{libc::geteuid()}}
fn identity(a:&Metadata,b:&Metadata)->bool{a.dev()==b.dev()&&a.ino()==b.ino()&&a.uid()==b.uid()&&a.mode()==b.mode()&&a.nlink()==b.nlink()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()}
fn safe_rel(p:&Path)->bool{!p.as_os_str().is_empty()&&!p.is_absolute()&&p.components().all(|c|match c{Component::Normal(n)=>n.to_str().is_some_and(|s|{let x=s.to_ascii_lowercase();!x.starts_with(".env")&&!matches!(x.as_str(),".git"|".ssh"|".gnupg"|".aws"|".kube"|"credentials.json"|"token.json"|".clasprc.json")}),_=>false})&&p.to_str().is_some_and(|s|s.len()<=512&&!s.chars().any(char::is_control)&&!s.contains('\\')&&!s.contains("//"))}
fn clean_dir(p:&Path)->R<Metadata>{let m=fs::symlink_metadata(p).map_err(|_|"Checkpoint directory unavailable")?;if !p.is_absolute()||!m.is_dir()||m.uid()!=owner()||m.mode()&0o022!=0||p.canonicalize().map_err(|_|"Checkpoint canonical directory unavailable")?!=p{return fail("Checkpoint directory or ownership refused")}Ok(m)}
fn read_digest(p:&Path,max:u64,required_mode:Option<u32>)->R<(u64,String)>{
 let a=fs::symlink_metadata(p).map_err(|_|"Checkpoint file unavailable")?;
 if !p.is_absolute()||!a.is_file()||a.uid()!=owner()||a.nlink()!=1||a.mode()&0o022!=0||a.len()>max||required_mode.is_some_and(|m|a.mode()&0o777!=m)||p.canonicalize().map_err(|_|"Checkpoint canonical file unavailable")?!=p{return fail("Checkpoint file identity refused")}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Checkpoint file open refused")?;
 let b=f.metadata().map_err(|_|"Checkpoint descriptor unavailable")?;if !identity(&a,&b){return fail("Checkpoint file changed during open")}
 let mut stream=(&f).take(a.len()+1);let mut h=Sha256::new();let mut count=0u64;let mut buf=[0u8;65536];loop{let n=stream.read(&mut buf).map_err(|_|"Checkpoint file read refused")?;if n==0{break}count=count.saturating_add(n as u64);h.update(&buf[..n]);}
 if count!=a.len()||!identity(&b,&f.metadata().map_err(|_|"Checkpoint descriptor changed")?)||!identity(&a,&fs::symlink_metadata(p).map_err(|_|"Checkpoint path changed")?){return fail("Checkpoint file changed during verification")}
 Ok((count,format!("{:x}",h.finalize())))
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(rename_all="snake_case")]
pub enum FixedTask {UnitTests,ModelTests,ViteBundle}
impl FixedTask{
 pub fn literal_argv(&self)->Vec<String>{match self{
 Self::UnitTests=>vec!["--test","tests/unit.test.mjs","tests/deployment-shell.test.mjs"],
 Self::ModelTests=>vec!["--test","tests/sculta-door-dock.test.mjs"],
 Self::ViteBundle=>vec!["node_modules/vite/bin/vite.js","build"],
 }.into_iter().map(str::to_owned).collect()}
 pub fn timeout_secs(&self)->u64{match self{Self::UnitTests=>30,Self::ModelTests=>45,Self::ViteBundle=>55}}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum Entry{File{path:String,size:u64,sha256:String},BinLink{path:String,target:String}}
impl Entry{fn path(&self)->&str{match self{Self::File{path,..}|Self::BinLink{path,..}=>path}}}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointManifest{
 schema_version:u8,workspace:PathBuf,declared_source_commit:String,profile_digest:String,
 guard_source_sha256:String,reviewed_guard_artifact:PathBuf,reviewed_guard_artifact_sha256:String,
 package_lock_sha256:String,tasks:BTreeSet<FixedTask>,source:Vec<Entry>,dependencies:Vec<Entry>
}
#[derive(Clone,Copy)] enum Walk{Source,Deps,Output}
#[derive(Default)] struct Budget{files:usize,bytes:u64}
fn walk(root:&Path,relative:&Path,mode:Walk,dep_root:&Path,depth:usize,b:&mut Budget,out:&mut Vec<Entry>)->R<()>{
 if depth>MAX_DEPTH{return fail("Checkpoint depth bound exceeded")}
 let dir=root.join(relative);let before=clean_dir(&dir)?;
 let mut paths=Vec::new();for e in fs::read_dir(&dir).map_err(|_|"Checkpoint directory scan refused")?{paths.push(e.map_err(|_|"Checkpoint entry refused")?.path());if paths.len()>MAX_FILES{return fail("Checkpoint entry bound exceeded")}}
 paths.sort();
 for p in paths{
  let rel=p.strip_prefix(root).map_err(|_|"Checkpoint path escaped root")?;if !safe_rel(rel){return fail("Checkpoint relative path refused")}
  if matches!(mode,Walk::Source)&&relative.as_os_str().is_empty()&&matches!(rel.to_str(),Some("node_modules"|"dist"|"evidence")){continue}
  let m=fs::symlink_metadata(&p).map_err(|_|"Checkpoint entry unavailable")?;
  b.files=b.files.saturating_add(1);if b.files>MAX_FILES{return fail("Checkpoint file bound exceeded")}
  if m.is_dir(){walk(root,rel,mode,dep_root,depth+1,b,out)?;continue}
  let rels=rel.to_str().ok_or("Checkpoint Unicode path refused")?.to_owned();
  if m.file_type().is_symlink(){
   // Only npm's literal .bin links are accepted, never traversed as
   // directories. Fixed Node entry points do not invoke these links.
   if !matches!(mode,Walk::Deps)||rel.parent()!=Some(Path::new(".bin"))||m.uid()!=owner(){return fail("Checkpoint symlink refused")}
   let t=fs::read_link(&p).map_err(|_|"Dependency bin link refused")?;
   if t.is_absolute()||t.to_str().is_none_or(|s|s.len()>512||s.chars().any(char::is_control)){return fail("Dependency bin link target refused")}
   let resolved=p.canonicalize().map_err(|_|"Dependency bin target unavailable")?;
   if !resolved.starts_with(dep_root)||!fs::symlink_metadata(&resolved).map_err(|_|"Dependency bin target unavailable")?.is_file()||!identity(&m,&fs::symlink_metadata(&p).map_err(|_|"Dependency bin link changed")?){return fail("Dependency bin link escapes or changed")}
   out.push(Entry::BinLink{path:rels,target:t.to_str().unwrap_or("").to_owned()});continue
  }
  let limit=if matches!(mode,Walk::Output){MAX_OUTPUT}else{MAX_BYTES};
  let (size,digest)=read_digest(&p,MAX_FILE.min(limit),None)?;
  b.bytes=b.bytes.checked_add(size).ok_or("Checkpoint size bound exceeded")?;
  if b.bytes>limit{return fail("Checkpoint byte bound exceeded")}
  out.push(Entry::File{path:rels,size,sha256:digest});
 }
 if !identity(&before,&clean_dir(&dir)?){return fail("Checkpoint directory changed during scan")}Ok(())
}
fn collect(root:&Path,mode:Walk,b:&mut Budget)->R<Vec<Entry>>{
 let mut v=Vec::new();walk(root,Path::new(""),mode,root,0,b,&mut v)?;v.sort_by(|a,b|a.path().cmp(b.path()));
 if v.windows(2).any(|x|x[0].path()==x[1].path()){return fail("Duplicate checkpoint input")}
 Ok(v)
}
fn guard_version()->String{sha(include_bytes!("checkpoint_guard.rs"))}
fn spatial(work:&Path)->R<PathBuf>{
 clean_dir(work)?;if work==Path::new("/root/projects/Freezer-Monitor"){return fail("Use an independent staging workspace, never the normal Coldwatch checkout")}
 let mut p=work.to_path_buf();for c in Path::new(SPATIAL).components(){p.push(c.as_os_str());clean_dir(&p)?;}Ok(p)
}
fn output_check(work:&Path,root:&Path)->R<()>{
 let mut b=Budget::default();for out in ["dist","evidence"]{let p=root.join(out);match fs::symlink_metadata(&p){Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Ok(_)=>{collect(&p,Walk::Output,&mut b)?;},Err(_)=>return fail("Output location unavailable")}}
 let generated=work.join("webapp/coldwatch/Index.html");
 match fs::symlink_metadata(&generated){Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Ok(_)=>{let (n,_)=read_digest(&generated,MAX_OUTPUT,None)?;if b.bytes.checked_add(n).is_none_or(|v|v>MAX_OUTPUT){return fail("Output bound exceeded")}},Err(_)=>return fail("Generated output location unavailable")}Ok(())
}
impl CheckpointManifest{
 pub fn capture(workspace:&Path,declared_source_commit:&str,profile_digest:&str,guard_artifact:&Path,artifact_sha:&str,tasks:BTreeSet<FixedTask>)->R<Self>{
  if !hex(declared_source_commit,40)||!hex(profile_digest,64)||!hex(artifact_sha,64)||tasks.is_empty(){return fail("Checkpoint identity or task scope refused")}
  let root=spatial(workspace)?;let deps=root.join("node_modules");clean_dir(&deps)?;
  // Do not trust a source commit string or lock file alone. All actual
  // source/dependency bytes are captured separately and verified.
  let (_,actual_guard)=read_digest(guard_artifact,MAX_BYTES,Some(0o700))?;if actual_guard!=artifact_sha{return fail("Reviewed guard artifact differs")}
  output_check(workspace,&root)?;
  let mut b=Budget::default();let source=collect(&root,Walk::Source,&mut b)?;let dependencies=collect(&deps,Walk::Deps,&mut b)?;
  let lock=source.iter().find_map(|x|match x{Entry::File{path,sha256,..} if path=="package-lock.json"=>Some(sha256.clone()),_=>None}).ok_or("Package lock missing from checkpoint")?;
  for task in &tasks{for required in match task{FixedTask::UnitTests=>vec!["tests/unit.test.mjs","tests/deployment-shell.test.mjs"],FixedTask::ModelTests=>vec!["tests/sculta-door-dock.test.mjs"],FixedTask::ViteBundle=>vec!["vite.config.js","package.json"]}{if !source.iter().any(|e|matches!(e,Entry::File{path,..} if path==required)){return fail("Fixed task source missing")}}if *task==FixedTask::ViteBundle&&!dependencies.iter().any(|e|matches!(e,Entry::File{path,..} if path=="vite/bin/vite.js")){return fail("Installed pinned Vite entry point missing")}}
  Ok(Self{schema_version:1,workspace:workspace.into(),declared_source_commit:declared_source_commit.into(),profile_digest:profile_digest.into(),guard_source_sha256:guard_version(),reviewed_guard_artifact:guard_artifact.into(),reviewed_guard_artifact_sha256:artifact_sha.into(),package_lock_sha256:lock,tasks,source,dependencies})
 }
 pub fn profile_digest(&self)->&str{&self.profile_digest}
 pub fn task_request(&self,id:&str,task:&FixedTask)->R<crate::runtime_profile::ToolRequest>{
  if !crate::protocol::valid_id(id)||!self.tasks.contains(task){return fail("Task not in exact checkpoint scope")}
  let request=crate::runtime_profile::ToolRequest{id:id.into(),profile_digest:self.profile_digest.clone(),tool:"node".into(),args:task.literal_argv(),cwd:SPATIAL.into(),timeout_seconds:task.timeout_secs()};
  request.fingerprint().map_err(|_|"Fixed reviewed request refused")?;Ok(request)
 }
 pub fn read_owner_manifest(path:&Path,digest:&str)->R<Self>{
  let (len,actual)=read_digest(path,8*1024*1024,Some(0o600))?;if actual!=digest{return fail("Checkpoint digest refused")}
  let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Checkpoint open refused")?;
  let a=f.metadata().map_err(|_|"Checkpoint metadata refused")?;let mut raw=Vec::new();(&mut f).take(len+1).read_to_end(&mut raw).map_err(|_|"Checkpoint read refused")?;
  if !identity(&a,&f.metadata().map_err(|_|"Checkpoint changed")?)||!identity(&a,&fs::symlink_metadata(path).map_err(|_|"Checkpoint changed")?){return fail("Checkpoint changed")}
  Self::from_exact_bytes(&raw,digest)
 }
 pub fn workspace(&self)->&Path{&self.workspace}
 pub fn digest(&self)->R<String>{Ok(sha(&serde_json::to_vec(self).map_err(|_|"Checkpoint serialization refused")?))}
 pub fn canonical_bytes(&self)->R<Vec<u8>>{serde_json::to_vec(self).map_err(|_|"Checkpoint serialization refused".into())}
 pub fn from_exact_bytes(raw:&[u8],digest:&str)->R<Self>{
  if raw.len()>8*1024*1024||!hex(digest,64)||sha(raw)!=digest{return fail("Checkpoint digest refused")}
  let m:Self=serde_json::from_slice(raw).map_err(|_|"Checkpoint manifest refused")?;
  if m.schema_version!=1||m.guard_source_sha256!=guard_version()||m.canonical_bytes()?!=raw{return fail("Checkpoint manifest version or canonical bytes refused")}
  Ok(m)
 }
 pub fn verify(&self)->R<()>{
  let exact=Self::capture(&self.workspace,&self.declared_source_commit,&self.profile_digest,&self.reviewed_guard_artifact,&self.reviewed_guard_artifact_sha256,self.tasks.clone())?;
  if &exact!=self{return fail("Source/dependency checkpoint changed")}Ok(())
 }
 pub fn summary(&self)->serde_json::Value{
  let sizes=|v:&Vec<Entry>|v.iter().map(|e|match e{Entry::File{size,..}=>*size,_=>0}).sum::<u64>();
  serde_json::json!({"declared_source_commit":self.declared_source_commit,"source_entries":self.source.len(),"source_bytes":sizes(&self.source),"dependency_entries":self.dependencies.len(),"dependency_bytes":sizes(&self.dependencies),"package_lock_sha256":self.package_lock_sha256,"guard_source_sha256":self.guard_source_sha256,"tasks":self.tasks,"profile_digest":self.profile_digest})
 }
 /// Cooperative local workspace lock must remain held until the calling
 /// reviewed execution and post-verification complete. It does not provide
 /// kernel isolation from another same-owner process ignoring this lock.
 pub fn lock_and_verify(self,lock:&Path)->R<CheckedCheckpoint>{
  let parent=lock.parent().ok_or("Checkpoint lock parent missing")?;clean_dir(parent)?;
  let a=fs::symlink_metadata(lock).map_err(|_|"Existing owner checkpoint lock missing")?;
  if !a.is_file()||a.uid()!=owner()||a.mode()&0o777!=0o600||a.nlink()!=1||lock.canonicalize().map_err(|_|"Checkpoint lock path unavailable")?!=lock{return fail("Checkpoint lock identity refused")}
  let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(lock).map_err(|_|"Checkpoint lock unavailable")?;
  if !identity(&a,&f.metadata().map_err(|_|"Checkpoint lock descriptor unavailable")?)||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return fail("Checkpoint already in use")}
  self.verify()?;Ok(CheckedCheckpoint{manifest:self,lock:lock.into(),identity:a,file:f})
 }
}
pub struct CheckedCheckpoint{manifest:CheckpointManifest,lock:PathBuf,identity:Metadata,file:File}
impl CheckedCheckpoint{
 /// Fixed request only, never grants or invokes it. Existing exact
 /// local/global approval and reviewed installed tool runner still required.
 pub fn request(&self,id:&str,task:FixedTask)->R<crate::runtime_profile::ToolRequest>{
  if !crate::protocol::valid_id(id)||!self.manifest.tasks.contains(&task){return fail("Task not in exact checkpoint scope")}
  let request=crate::runtime_profile::ToolRequest{id:id.into(),profile_digest:self.manifest.profile_digest.clone(),tool:"node".into(),args:task.literal_argv(),cwd:SPATIAL.into(),timeout_seconds:task.timeout_secs()};
  request.fingerprint().map_err(|_|"Fixed reviewed request refused")?;Ok(request)
 }
 pub(crate) fn verify_pinned_cwd(&self,cwd:&File)->R<()>{
  let expected=clean_dir(&spatial(&self.manifest.workspace)?)?;let actual=cwd.metadata().map_err(|_|"Checkpoint working directory refused")?;
  if !actual.is_dir()||actual.dev()!=expected.dev()||actual.ino()!=expected.ino()||actual.uid()!=expected.uid(){return fail("Checkpoint working directory differs")}
  Ok(())
 }
 pub fn verify_after(&self)->R<()>{
  if !identity(&self.identity,&fs::symlink_metadata(&self.lock).map_err(|_|"Checkpoint lock changed")?)||!identity(&self.identity,&self.file.metadata().map_err(|_|"Checkpoint lock descriptor changed")?){return fail("Checkpoint lock changed")}
  self.manifest.verify()
 }
}
#[cfg(test)]mod tests{
 use super::*;use std::{fs::DirBuilder,io::Write,os::unix::fs::{DirBuilderExt,symlink}};
 struct Fixture(PathBuf);impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn put(p:&Path,b:&[u8],mode:u32){let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).open(p).unwrap();f.write_all(b).unwrap();}
 fn fixture()->(Fixture,PathBuf,PathBuf,PathBuf,CheckpointManifest){
  let mut nonce=[0u8;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("coldwatch-checkpoint-test-{}",sha(&nonce)));DirBuilder::new().mode(0o700).create(&base).unwrap();let f=Fixture(base.clone());let work=base.join("work");
  let root=work.join(SPATIAL);fs::create_dir_all(root.join("tests")).unwrap();fs::create_dir_all(root.join("node_modules/.bin")).unwrap();fs::create_dir_all(root.join("node_modules/vite/bin")).unwrap();put(&root.join("package-lock.json"),b"{}",0o600);put(&root.join("package.json"),b"{}",0o600);put(&root.join("vite.config.js"),b"export default {}",0o600);
  put(&root.join("tests/unit.test.mjs"),b"// unit",0o600);put(&root.join("tests/deployment-shell.test.mjs"),b"// deploy",0o600);put(&root.join("tests/sculta-door-dock.test.mjs"),b"// model",0o600);put(&root.join("node_modules/vite/bin/vite.js"),b"// vite",0o600);symlink("../vite/bin/vite.js",root.join("node_modules/.bin/vite")).unwrap();
  let exe=base.join("guard");put(&exe,b"test only",0o700);let lock=base.join("checkpoint.lock");put(&lock,b"",0o600);
  let m=CheckpointManifest::capture(&work,&"a".repeat(40),&"b".repeat(64),&exe,&sha(b"test only"),BTreeSet::from([FixedTask::UnitTests,FixedTask::ViteBundle])).unwrap();
  (f,work,root,lock,m)
 }
 #[test]fn exact_source_and_dependency_checkpoint(){
  let(_f,_work,root,lock,m)=fixture();let raw=m.canonical_bytes().unwrap();let checked=CheckpointManifest::from_exact_bytes(&raw,&m.digest().unwrap()).unwrap().lock_and_verify(&lock).unwrap();
  let r=checked.request("fixed-checkpoint-1",FixedTask::UnitTests).unwrap();assert_eq!(r.tool,"node");assert_eq!(r.args,vec!["--test","tests/unit.test.mjs","tests/deployment-shell.test.mjs"]);assert!(checked.request("fixed-checkpoint-2",FixedTask::ModelTests).is_err());assert!(checked.verify_after().is_ok());fs::write(root.join("node_modules/vite/bin/vite.js"),b"// bad!").unwrap();assert!(checked.verify_after().is_err());
 }
 #[test]fn output_symlink_and_unreviewed_source_refused(){
  let(f,_work,root,_lock,m)=fixture();symlink(&f.0,root.join("dist")).unwrap();assert!(m.verify().is_err());fs::remove_file(root.join("dist")).unwrap();put(&root.join("tests/new.test.mjs"),b"// extra",0o600);assert!(m.verify().is_err());
 }

 #[test]#[ignore="explicit existing Node runtime fixture; never uses real project or grants"]
 fn reviewed_node_fixed_test(){
  use crate::runtime_profile::{ProfileRunner,RuntimeProfile,ReviewedPath,ReviewedTool,Stop};
  let node_input=std::env::var_os("CHECKPOINT_TEST_NODE").expect("Provide existing Node executable path");
  let existing=PathBuf::from(node_input).canonicalize().unwrap();
  let mut nonce=[0u8;8];getrandom::getrandom(&mut nonce).unwrap();let base=std::env::temp_dir().canonicalize().unwrap().join(format!("coldwatch-node-checkpoint-{}",sha(&nonce)));DirBuilder::new().mode(0o700).create(&base).unwrap();let _f=Fixture(base.clone());
  // Some CI tool caches are group-writable and correctly fail the existing
  // runtime profile gate. Reuse the existing executable bytes in a private
  // *synthetic fixture* (not a production tool enrollment or package install).
  let dir=base.join("bin");DirBuilder::new().mode(0o700).create(&dir).unwrap();let node=dir.join("node");
  let size=fs::metadata(&existing).unwrap().len();assert!(size>0&&size<=MAX_BYTES);
  let file_sha=|p:&Path|{let mut f=File::open(p).unwrap();let mut h=Sha256::new();let mut b=[0u8;65536];loop{let n=f.read(&mut b).unwrap();if n==0{break}h.update(&b[..n]);}format!("{:x}",h.finalize())};
  assert_eq!(fs::copy(&existing,&node).unwrap(),size);fs::set_permissions(&node,std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();assert_eq!(file_sha(&existing),file_sha(&node));
  let reviewed=|p:&Path|ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("checkpoint-synthetic-node",&[reviewed(&dir)],&[],None,&[ReviewedTool{alias:"node".into(),executable:reviewed(&node)}]).unwrap();
  let doc="synthetic-checkpoint-node-doc";let mut runner=ProfileRunner::create(&base.join("rust-runtime-checkpoint"),doc,profile).unwrap();runner.verify_reviewed_tool_hash("node").unwrap();
  let work=runner.workspace();let root=work.join(SPATIAL);fs::create_dir_all(root.join("tests")).unwrap();fs::create_dir_all(root.join("node_modules")).unwrap();
  put(&root.join("package-lock.json"),b"{}",0o600);put(&root.join("package.json"),b"{}",0o600);
  let js=b"import test from 'node:test'; import assert from 'node:assert/strict'; test('fixed checkpoint fixture',()=>assert.equal(2+3,5));";
  put(&root.join("tests/unit.test.mjs"),js,0o600);put(&root.join("tests/deployment-shell.test.mjs"),js,0o600);put(&root.join("node_modules/fixture.txt"),b"reviewed",0o600);
  let exe=base.join("guard");put(&exe,b"synthetic guard identity",0o700);let lock=base.join("checkpoint.lock");put(&lock,b"",0o600);
  let m=CheckpointManifest::capture(&work,&"c".repeat(40),runner.profile_digest(),&exe,&sha(b"synthetic guard identity"),BTreeSet::from([FixedTask::UnitTests])).unwrap();
  let policy_path=base.join("roots.json");put(&policy_path,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"checkpoint-fixture","path":work,"virtual_root":"/root/projects/checkpoint-fixture","profile_digests":[runner.profile_digest()]}]})).unwrap(),0o600);
  let policy=crate::production_review::RootPolicy::load_private(&policy_path).unwrap();
  let checked=m.lock_and_verify(&lock).unwrap();let request=checked.request("checkpoint-fixed-node-fixture",FixedTask::UnitTests).unwrap();
  let digest="c".repeat(64);let (scope,cwd)=runner.production_recipe_scope(&policy,"checkpoint-fixture",&request).unwrap();
  let expires=crate::runtime_profile::unix_now().unwrap()+60;
  runner.approve_production_recipe("synthetic-checkpoint-grant",&request,expires,&digest,&scope,cwd.try_clone().unwrap()).unwrap();
  let receipt=runner.execute_checkpoint_production_recipe(doc,"synthetic-checkpoint-grant",&request,&digest,&scope,cwd,&checked).unwrap();
  assert_eq!(receipt.stop,Stop::Completed);assert_eq!(receipt.exit_code,Some(0));assert!(receipt.stdout.contains("fixed checkpoint fixture"));assert!(checked.verify_after().is_ok());
  assert_eq!(runner.verify_scoped_recipe_terminal(doc,"synthetic-checkpoint-grant",&request,&digest,&scope).unwrap().exit_code,Some(0));
  drop(checked);
  // Actual reviewed synthetic Node mutates a checkpoint input; even exit=0
  // must never persist a successful terminal receipt or allow a replay.
  fs::write(root.join("tests/unit.test.mjs"),b"import {writeFileSync} from 'node:fs';writeFileSync('node_modules/fixture.txt','mutated');").unwrap();
  let m=CheckpointManifest::capture(&work,&"c".repeat(40),runner.profile_digest(),&exe,&sha(b"synthetic guard identity"),BTreeSet::from([FixedTask::UnitTests])).unwrap();
  let checked=m.lock_and_verify(&lock).unwrap();let request=checked.request("checkpoint-mutating-node-fixture",FixedTask::UnitTests).unwrap();let (scope,cwd)=runner.production_recipe_scope(&policy,"checkpoint-fixture",&request).unwrap();
  runner.approve_production_recipe("synthetic-mutating-grant",&request,crate::runtime_profile::unix_now().unwrap()+60,&digest,&scope,cwd.try_clone().unwrap()).unwrap();
  assert_eq!(runner.execute_checkpoint_production_recipe(doc,"synthetic-mutating-grant",&request,&digest,&scope,cwd,&checked).unwrap_err(),crate::runtime_profile::Error::Uncertain);
  assert!(runner.verify_scoped_recipe_terminal(doc,"synthetic-mutating-grant",&request,&digest,&scope).is_err());
  let (_scope,cwd)=runner.production_recipe_scope(&policy,"checkpoint-fixture",&request).unwrap();
  assert!(runner.execute_checkpoint_production_recipe(doc,"synthetic-mutating-grant",&request,&digest,&scope,cwd,&checked).is_err());
 }
 #[test]fn sensitive_input_is_not_hashed(){let(_f,_work,root,_lock,m)=fixture();put(&root.join(".env"),b"synthetic-not-a-secret",0o600);assert!(m.verify().is_err());}
 #[test]fn dependency_external_link_refused(){
  let(f,_work,root,_lock,m)=fixture();fs::remove_file(root.join("node_modules/.bin/vite")).unwrap();symlink(f.0.join("guard"),root.join("node_modules/.bin/vite")).unwrap();assert!(m.verify().is_err());
 }
}
