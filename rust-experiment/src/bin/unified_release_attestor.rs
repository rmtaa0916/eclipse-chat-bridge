//! Owner-scoped GitHub release attestor. Separate key from transport signer.
//! No deploy, remote command, branch write, or generic sign operation is exposed.
//! A native owner-enrolled policy and independent native validation are still required.
use serde::{Serialize,Deserialize};use serde_json::{Value,json};use sha2::{Digest,Sha256};use base64::{Engine as _,engine::general_purpose::STANDARD};
use std::{path::{Path,PathBuf},fs::{self,File,OpenOptions,DirBuilder},io::{Read,Write},os::unix::{fs::{MetadataExt,OpenOptionsExt,DirBuilderExt},process::CommandExt},process::{Command,Stdio},time::{SystemTime,UNIX_EPOCH},thread};
type R<T>=Result<T,String>;
const ROOT:&str="/root/.local/state/eclipse-release-controller";
const NATIVE_HOME:&str="/data/data/com.termux/files/home";
const GH:(&str,&str)=("/usr/bin/gh","e220a46cff9091f8e47deef65473737d427825a8a77a314699e3757ac7f39f9b");
const GIT:(&str,&str)=("/usr/bin/git","a0e562e4bd3c4c79379e91d8c07a10104b2cefe8fac966dc6bd4874a57a807f3");
const TIMEOUT:(&str,&str)=("/usr/bin/timeout","bd653cdde85e17eafc0dbb0478f41598b87f24ae26f20a10f2366f1df8d5eb43");
const OPENSSL:(&str,&str)=("/usr/bin/openssl","00bb32da712af5e39120c4085e36e57936a62ccf25be7c6230fcf6d27132ba39");
const PYTHON:(&str,&str)=("/usr/bin/python3","bd241b38381974ae27d7d5098a6d0e6dda0a744b5e9fdd6fe3a1ae632588961e");
const DOMAIN:&str="ECLIPSE_UNIFIED_GITHUB_RELEASE_V1";
const FILES:&[&str]=&["tv_mcp.py","native_wake_adapter.py","remote_wake.py","wake_providers.py","mcp_adapter.py","play_native.py","smarttube_native.py","checkpoint.py","tv_ready.py","observe_native.py","verification.py","identity.py","parallel_ready.py","catalog.py","cache.py","player_route.py","series_index.py","transactional_install.py"];
fn e(x:impl std::fmt::Display)->String{x.to_string()}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn now()->R<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(e)?.as_secs())}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn component(s:&str)->bool{!s.is_empty()&&s!="."&&s!=".."&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))}
fn repo(s:&str)->bool{s.len()<=240&&s.split_once('/').is_some_and(|(a,b)|component(a)&&component(b))}
fn reference(s:&str)->bool{s.len()<=240&&s.strip_prefix("refs/heads/").is_some_and(|r|!r.contains("..")&&r.split('/').all(component))}
fn workflow(s:&str)->bool{s.strip_prefix(".github/workflows/").is_some_and(|p|component(p)&&(p.ends_with(".yml")||p.ends_with(".yaml")))}
fn valid_id(s:&str)->bool{s.len()>=8&&s.len()<=96&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))}
fn read(path:&Path,cap:u64,private:bool)->R<Vec<u8>>{
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|"required artifact unavailable")?;
 let m=f.metadata().map_err(e)?;if !m.is_file()||m.len()>cap||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&(if private{0o077}else{0o022})!=0{return Err("unsafe artifact binding".into())}
 let mut b=vec![];f.take(cap+1).read_to_end(&mut b).map_err(e)?;if b.len() as u64>cap{return Err("artifact bound exceeded".into())}Ok(b)
}
fn dir(p:&Path,create:bool)->R<()>{
 if create&&!p.exists(){DirBuilder::new().mode(0o700).create(p).map_err(e)?;}
 let m=fs::symlink_metadata(p).map_err(e)?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||p.canonicalize().map_err(e)?!=p{return Err("private attestor directory refused".into())}Ok(())
}
fn put(p:&Path,b:&[u8])->R<()>{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(e)?;f.write_all(b).and_then(|_|f.sync_all()).map_err(e)}
struct Scratch(PathBuf);impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn scratch(root:&Path)->R<Scratch>{let mut r=[0u8;16];getrandom::getrandom(&mut r).map_err(|_|"entropy unavailable")?;let p=root.join(format!(".scratch-{}",hash(&r)));dir(&p,true)?;Ok(Scratch(p))}
fn pin(tool:(&str,&str))->R<()>{let m=fs::metadata(tool.0).map_err(|_|"reviewed tool unavailable")?;if !m.is_file()||m.len()>128*1024*1024||hash(&fs::read(tool.0).map_err(e)?)!=tool.1{return Err(format!("PIN_MISMATCH {}",tool.0))}Ok(())}
fn output(tool:(&str,&str),args:&[&str],cwd:Option<&Path>,seconds:u64,cap:usize,vars:&[(&str,&str)])->R<Vec<u8>>{
 pin(tool)?;pin(TIMEOUT)?;
 let mut c=Command::new(TIMEOUT.0);unsafe{c.pre_exec(||{libc::umask(0o077);Ok(())});}c.args(["--kill-after=3s",&format!("{seconds}s"),tool.0]).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
 c.env("GH_PROMPT_DISABLED","1").env("GIT_TERMINAL_PROMPT","0").env("GH_NO_UPDATE_NOTIFIER","1").env("PYTHONDONTWRITEBYTECODE","1");for(k,v)in vars{c.env(k,v);}if let Some(p)=cwd{c.current_dir(p);}
 let mut child=c.spawn().map_err(|_|"reviewed subprocess unavailable")?;let mut out=child.stdout.take().ok_or("missing output")?;
 let handle=thread::spawn(move ||{let mut b=vec![];let mut buf=[0u8;4096];let mut overflow=false;loop{match out.read(&mut buf){Ok(0)=>break,Ok(n)=>{let keep=n.min(cap.saturating_sub(b.len()));b.extend_from_slice(&buf[..keep]);if keep<n{overflow=true;}},Err(_)=>{overflow=true;break}}}(b,overflow)});
 let result=child.wait().map_err(e)?;let(data,overflow)=handle.join().map_err(|_|"output worker failed")?;if !result.success(){return Err(format!("REVIEWED_COMMAND_STOPPED {}",result.code().unwrap_or(-1)))}if overflow{return Err("bounded subprocess output exceeded".into())}Ok(data)
}
fn string(tool:(&str,&str),args:&[&str],cwd:Option<&Path>,seconds:u64)->R<String>{String::from_utf8(output(tool,args,cwd,seconds,1024*1024,&[])?).map(|s|s.trim().to_owned()).map_err(e)}
fn api(path:&str,jq:&str)->R<Value>{serde_json::from_slice(&output(GH,&["api",path,"--jq",jq],None,15,1024*1024,&[])?).map_err(e)}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum ReleaseAdapter{FastpathV3Original,Vu3Controller,DualTvGateway,EclipseLocal,BridgeCore,Coldwatch,Sculta,AppsScript,Render}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct UnifiedPolicy{
 version:u32,project:String,adapter:ReleaseAdapter,repository:String,source_ref:String,
 workflow_path:String,workflow_sha256:String,attestor_public_key_pem:String,
 grant_sha256:String,initial_predecessor_sha256:String,issued_at:u64,expires_at:u64,max_releases:u32,
 #[serde(default,skip_serializing_if="Option::is_none")] target_identity_sha256:Option<String>
}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingBody{
 version:u32,policy_sha256:String,project:String,sequence:u32,request_id:String,grant_sha256:String,
 adapter:ReleaseAdapter,repository:String,source_ref:String,source_sha:String,workflow_path:String,
 workflow_sha256:String,run_id:u64,run_attempt:u32,conclusion:String,ci_receipt_sha256:String,
 manifest_sha256:String,predecessor_sha256:String,issued_at:u64,expires_at:u64
}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestorConfig{policy:UnifiedPolicy,checkout:String}
#[derive(Debug,Clone)]
struct CiQuery{repository:String,source_ref:String,source_sha:String,run_id:u64,run_attempt:u32,workflow_path:String}
fn check_ci_fields(q:&CiQuery,r:&Value,head:&Value)->R<()>{
 if r["id"].as_u64()!=Some(q.run_id)||r["run_attempt"].as_u64()!=Some(q.run_attempt as u64)||r["head_sha"]!=q.source_sha||r["head_branch"]!=q.source_ref.strip_prefix("refs/heads/").unwrap_or("")||r["path"]!=q.workflow_path||r["repository"]!=q.repository||r["head_repository"]!=q.repository||r["status"]!="completed"||r["conclusion"]!="success"||!matches!(r["event"].as_str(),Some("push"|"pull_request"|"workflow_dispatch"))||head["ref"]!=q.source_ref||head["object_type"]!="commit"||head["sha"]!=q.source_sha{return Err("CI_RUN_OR_EXACT_SOURCE_REF_NOT_VERIFIED".into())}Ok(())
}
fn ci_query(q:&CiQuery)->R<Value>{
 if !repo(&q.repository)||!reference(&q.source_ref)||!hex(&q.source_sha,40)||!workflow(&q.workflow_path)||q.run_id==0||q.run_attempt==0{return Err("typed GitHub release CI query refused".into())}
 let owner=q.repository.split_once('/').ok_or("invalid repo")?.0;
 if string(GH,&["api","user","--jq",".login"],None,12)?!=owner{return Err("authenticated GitHub owner mismatch".into())}
 let run=api(&format!("repos/{}/actions/runs/{}",q.repository,q.run_id),"{id,run_attempt,head_sha,head_branch,path,status,conclusion,event,repository:.repository.full_name,head_repository:.head_repository.full_name}")?;
 let head=api(&format!("repos/{}/git/ref/heads/{}",q.repository,q.source_ref.strip_prefix("refs/heads/").unwrap()),"{ref,sha:.object.sha,object_type:.object.type}")?;
 check_ci_fields(q,&run,&head)?;
 let file=api(&format!("repos/{}/contents/{}?ref={}",q.repository,q.workflow_path,q.source_sha),"{type,encoding,content,sha}")?;
 if file["type"]!="file"||file["encoding"]!="base64"{return Err("workflow file evidence refused".into())}
 let b64=file["content"].as_str().ok_or("workflow content missing")?.chars().filter(|c|!c.is_ascii_whitespace()).collect::<String>();let body=STANDARD.decode(b64).map_err(e)?;
 if body.len()>256*1024{return Err("workflow evidence exceeds bound".into())}
 Ok(json!({"schema_version":1,"run":run,"head":head,"workflow_blob_sha":file["sha"],"workflow_sha256":hash(&body),"source_sha":q.source_sha,"repository":q.repository,"scope":"authenticated_read_only_GitHub_CI_exact_ref"}))
}
fn config_for(project:&str)->R<AttestorConfig>{
 if !component(project){return Err("invalid project".into())}
 let root=Path::new(ROOT);dir(root,false)?;let policies=root.join("policies");dir(&policies,false)?;
 let raw=read(&policies.join(format!("{project}.json")),65536,true)?;let c:AttestorConfig=serde_json::from_slice(&raw).map_err(e)?;
 if c.policy.project!=project||c.policy.version!=1||!repo(&c.policy.repository)||!reference(&c.policy.source_ref)||!workflow(&c.policy.workflow_path)||!hex(&c.policy.workflow_sha256,64)||!hex(&c.policy.grant_sha256,64){return Err("policy config mismatch".into())}Ok(c)
}
fn exact_checkout(c:&AttestorConfig,source:&str)->R<PathBuf>{
 let p=PathBuf::from(&c.checkout);if !p.starts_with("/root/projects")||p==Path::new("/root/projects")||p.canonicalize().map_err(e)?!=p{return Err("exact project checkout required".into())}
 if string(GIT,&["rev-parse","--show-toplevel"],Some(&p),5)?!=c.checkout||string(GIT,&["rev-parse","HEAD"],Some(&p),5)?!=source||!string(GIT,&["status","--porcelain","--untracked-files=no"],Some(&p),8)?.is_empty(){return Err("checkout not clean exact source".into())}
 let remote=string(GIT,&["remote","get-url","origin"],Some(&p),5)?;
 let a=format!("https://github.com/{}",c.policy.repository);let b=format!("git@github.com:{}",c.policy.repository);
 if remote!=a&&remote!=format!("{a}.git")&&remote!=b&&remote!=format!("{b}.git"){return Err("checkout repository identity mismatch".into())}Ok(p)
}

const VU3_FORMAT:&str="ECLIPSE_VU3_VERSIONED_CONTROLLER_V1";
fn vu3_identity(live:&Path,original:&Path)->R<String>{
 dir(live,false)?;dir(original,false)?;
 let mut material=Vec::new();
 for (name,limit) in [("client.pem",8192u64),("pair.state",128),("python.path",512)]{
  let b=read(&live.join(name),limit,true)?;
  if name=="pair.state"&&std::str::from_utf8(&b).map_err(e)?.trim()!="CONNECTED"{return Err("VU3 pairing not reviewed".into())}
  if name=="client.pem"{
   let x=fs::symlink_metadata(live.join(name)).map_err(e)?;let y=fs::symlink_metadata(original.join(name)).map_err(e)?;
   if (x.dev()==y.dev()&&x.ino()==y.ino())||hash(&b)==hash(&read(&original.join(name),8192,true)?){return Err("VU3 certificate aliases original TV".into())}
  }
  material.extend_from_slice(format!("{name}:{}\n",hash(&b)).as_bytes());
 }
 let k=fs::symlink_metadata(live.join("client.key")).map_err(e)?;let old=fs::symlink_metadata(original.join("client.key")).map_err(e)?;
 if !k.is_file()||k.uid()!=unsafe{libc::geteuid()}||k.mode()&0o077!=0||k.nlink()!=1||(k.dev()==old.dev()&&k.ino()==old.ino()){return Err("unsafe/shared VU3 key metadata".into())}
 Ok(hash(&material))
}
fn vu3_current(live:&Path)->R<Vec<u8>>{
 match fs::symlink_metadata(live.join("tvctl-release.py")){
  Ok(_)=>read(&live.join("tvctl-release.py"),65536,true),
  Err(x) if x.kind()==std::io::ErrorKind::NotFound=>read(&live.join("tvctl.py"),65536,true),
  Err(x)=>Err(e(x))
 }
}
fn vu3_manifest(c:&AttestorConfig,source:&str,predecessor:&str)->R<(Vec<u8>,Vec<u8>)>{
 if c.policy.adapter!=ReleaseAdapter::Vu3Controller||c.policy.project!="vu3-new"||!hex(source,40)||!hex(predecessor,64){return Err("VU3 project binding refused".into())}
 let checkout=exact_checkout(c,source)?;let src=checkout.join("tv-vu3/tvctl.py");
 if src.canonicalize().map_err(e)?!=src{return Err("VU3 source path refused".into())}
 let b=read(&src,65536,false)?;
 let live=Path::new("/root/.local/opt/eclipse-tv-vu3");let orig=Path::new("/root/.local/opt/eclipse-tv-v1");
 let target=vu3_identity(live,orig)?;
 if c.policy.target_identity_sha256.as_deref()!=Some(target.as_str()){return Err("VU3 separately enrolled target identity differs".into())}
 let old=vu3_current(live)?;if hash(&old)!=predecessor{return Err("VU3 actual predecessor changed".into())}
 let baseline=read(&live.join("tvctl.py"),65536,true)?;
 for prefix in ["HOST=","TV_SERIAL="]{
  let line=|b:&[u8]|->R<String>{let t=std::str::from_utf8(b).map_err(e)?;let ls:Vec<_>=t.lines().filter(|x|x.starts_with(prefix)).collect();if ls.len()!=1{return Err("VU3 endpoint binding missing".into())}Ok(ls[0].into())};
  if line(&b)?!=line(&baseline)?||line(&b)?!=line(&old)?{return Err("VU3 endpoint change refused".into())}
 }
 let doc=json!({"format":VU3_FORMAT,"target":"VU3","target_identity_sha256":target,"source_commit":source,"predecessor_sha256":predecessor,"activation":"VERSIONED_CONTROLLER_ONLY","files":{"tvctl.py":hash(&b)}});
 Ok((serde_json::to_vec(&doc).map_err(e)?,b))
}
fn vu3_preflight(c:&AttestorConfig,source:&str,manifest:&str,predecessor:&str)->R<Value>{
 let (expected,bytes)=vu3_manifest(c,source,predecessor)?;
 let cand=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/vu3-controller/incoming").join(source);dir(&cand,false)?;
 let raw=read(&cand.join("manifest.json"),65536,true)?;
 if raw!=expected||hash(&raw)!=manifest||read(&cand.join("tvctl.py"),65536,true)?!=bytes{return Err("VU3 staged exact artifact mismatch".into())}
 Ok(json!({"source_sha":source,"predecessor":predecessor,"manifest":manifest,"verified_files":1,"artifact_read_only":true,"deterministic_manifest":true,"target":"VU3"}))
}
fn prepare_vu3(c:&AttestorConfig,q:&CiQuery,predecessor:&str)->R<String>{
 let (manifest,source)=vu3_manifest(c,&q.source_sha,predecessor)?;
 let incoming=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/vu3-controller/incoming");dir(&incoming,false)?;
 let destination=incoming.join(&q.source_sha);
 if !destination.exists(){
  let scratch=scratch(&incoming)?;let staged=scratch.0.join("candidate");dir(&staged,true)?;
  put(&staged.join("tvctl.py"),&source)?;put(&staged.join("manifest.json"),&manifest)?;
  let file=staged.join("tvctl.py");
  let check:Value=serde_json::from_slice(&output(PYTHON,&[file.to_str().ok_or("VU3 path invalid")?,"build-info"],None,12,4096,&[])?).map_err(e)?;
  if check!=json!({"target":"VU3","controller_sha256":hash(&source),"versioned_controller":true,"tv_command_sent":false}){return Err("VU3 native non-actuating smoke identity refused".into())}
  File::open(&staged).and_then(|f|f.sync_all()).map_err(e)?;
  if vu3_manifest(c,&q.source_sha,predecessor)?!=(manifest.clone(),source.clone()){return Err("VU3 candidate changed during staging".into())}
  use std::ffi::CString;use std::os::unix::ffi::OsStrExt;
  let a=CString::new(staged.as_os_str().as_bytes()).map_err(e)?;let b=CString::new(destination.as_os_str().as_bytes()).map_err(e)?;
  if unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),1u32)}!=0{return Err("VU3 no-clobber stage refused".into())}
  File::open(&incoming).and_then(|f|f.sync_all()).map_err(e)?;
 }
 let digest=hash(&manifest);vu3_preflight(c,&q.source_sha,&digest,predecessor)?;Ok(digest)
}
fn artifact_preflight(c:&AttestorConfig,source:&str,manifest:&str,predecessor:&str)->R<Value>{
 if c.policy.adapter==ReleaseAdapter::Vu3Controller{return vu3_preflight(c,source,manifest,predecessor)}
 if c.policy.adapter==ReleaseAdapter::DualTvGateway{if dual_tv_combined_policy(&c.policy){return dual_tv_combined_preflight(c,source,manifest,predecessor)}return dual_tv_preflight(c,source,manifest,predecessor)}
 if c.policy.adapter!=ReleaseAdapter::FastpathV3Original{return Err("project-specific artifact adapter not enrolled".into())}
 if !hex(manifest,64)||!hex(predecessor,64)||!hex(source,40){return Err("artifact binding invalid".into())}
 let p=exact_checkout(c,source)?;let src=p.join("tv-fast");if src.canonicalize().map_err(e)?!=src{return Err("source path refused".into())}
 let cand=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/fastpath-v3/incoming").join(source);
 dir(&cand,false)?;let live=Path::new("/root/.local/opt/eclipse-tv-v1/tv_mcp.py");
 let original=read(live,2*1024*1024,false)?;if hash(&original)!=predecessor{return Err("actual deployed predecessor mismatch".into())}
 let raw=read(&cand.join("manifest.json"),65536,true)?;if hash(&raw)!=manifest{return Err("candidate manifest digest mismatch".into())}
 let m:Value=serde_json::from_slice(&raw).map_err(e)?;
 if m["source_commit"]!=source||m["source_host_sha256"]!=predecessor||m["format"]!="ECLIPSE_FASTPATH_V3_CANDIDATE"||m["standing_release_contract"]!="ECLIPSE_UNIFIED_RELEASE_V1"||m["runtime_exposure"]!="LOOPBACK_BEARER_ONLY"{return Err("candidate missing exact standing adapter contract".into())}
 let files=m["files"].as_object().ok_or("artifact map missing")?;if files.len()!=FILES.len(){return Err("artifact inventory mismatch".into())}
 for name in FILES{let expected=files[*name].as_str().filter(|x|hex(x,64)).ok_or("artifact hash missing")?;let b=read(&cand.join(name),2*1024*1024,false)?;if hash(&b)!=expected{return Err("staged candidate bytes differ".into())}if *name!="tv_mcp.py"&&read(&src.join(name),2*1024*1024,false)?!=b{return Err("staged module does not match clean exact source".into())}}
 // Deterministically regenerate the host into scratch from the pinned current
 // predecessor and the exact reviewed checkout, without installing anything.
 let root=Path::new(ROOT);dir(root,false)?;let scratch=scratch(root)?;let generated=scratch.0.join("candidate");let builder=src.join("prepare_integrated_host.py");
 output(PYTHON,&[builder.to_str().ok_or("builder path")?,live.to_str().unwrap(),generated.to_str().unwrap(),"--expected-sha256",predecessor],Some(&src),30,65536,&[("ECLIPSE_FASTPATH_SOURCE_COMMIT",source)])?;
 let regenerated=read(&generated.join("manifest.json"),65536,false)?;
 if regenerated!=raw||read(&generated.join("tv_mcp.py"),2*1024*1024,false)?!=read(&cand.join("tv_mcp.py"),2*1024*1024,true)?{return Err("generated host does not reproduce exact staged manifest".into())}
 if read(live,2*1024*1024,false)?!=original{return Err("predecessor changed during verification".into())}
 Ok(json!({"manifest":manifest,"predecessor":predecessor,"source_sha":source,"verified_files":FILES.len(),"deterministic_host":true,"artifact_read_only":true}))
}
fn key_path(project:&str,create:bool)->R<PathBuf>{
 if !component(project){return Err("invalid project key".into())}
 let root=Path::new(ROOT);dir(root,create)?;let keys=root.join("attestors");dir(&keys,create)?;
 let p=keys.join(format!("{project}.pem"));
 if create&&!p.exists(){let t=scratch(&keys)?;let st=t.0.join("key.pem");output(OPENSSL,&["genpkey","-algorithm","ED25519","-out",st.to_str().unwrap()],None,10,4096,&[])?;use std::os::unix::fs::PermissionsExt;fs::set_permissions(&st,fs::Permissions::from_mode(0o600)).map_err(e)?;let b=read(&st,65536,true)?;put(&p,&b)?;File::open(&keys).and_then(|f|f.sync_all()).map_err(e)?;}
 read(&p,65536,true)?;Ok(p)
}
fn public_pin(key:&Path)->R<String>{string(OPENSSL,&["pkey","-in",key.to_str().ok_or("key path")?,"-pubout"],None,10).map(|s|s+"\n")}
fn attest(project:&str,id:&str,sequence:u32,q:&CiQuery,manifest:&str,predecessor:&str)->R<Value>{
 let c=config_for(project)?;let p=&c.policy;let t=now()?;
 if !valid_id(id)||sequence==0||sequence>p.max_releases||t<p.issued_at||t>=p.expires_at||q.repository!=p.repository||q.source_ref!=p.source_ref||q.workflow_path!=p.workflow_path{return Err("standing policy project/range/ref mismatch".into())}
 if dual_tv_combined_policy(p)&&(sequence!=2||q.source_sha!=DUAL_TV_COMBINED_SOURCE||manifest!=DUAL_TV_COMBINED_MANIFEST||predecessor!=DUAL_TV_RELEASE_SHA||q.run_id!=53321931789||q.run_attempt!=1){return Err("combined exact signed tuple required".into())}
 let key=key_path(project,false)?;if public_pin(&key)?!=p.attestor_public_key_pem{return Err("attestor key does not match exact enrolled policy pin".into())}
 let ci=ci_query(q)?;if ci["workflow_sha256"]!=p.workflow_sha256{return Err("reviewed workflow changed; new policy required".into())}
 let art=artifact_preflight(&c,&q.source_sha,manifest,predecessor)?;
 let evidence=json!({"ci":ci,"artifact":art});
 let now=now()?;let expiry=now.saturating_add(180).min(p.expires_at);if expiry<=now{return Err("policy expired".into())}
 let body=StandingBody{version:1,policy_sha256:hash(&serde_json::to_vec(p).map_err(e)?),project:project.into(),sequence,request_id:id.into(),grant_sha256:p.grant_sha256.clone(),adapter:p.adapter.clone(),repository:q.repository.clone(),source_ref:q.source_ref.clone(),source_sha:q.source_sha.clone(),workflow_path:q.workflow_path.clone(),workflow_sha256:p.workflow_sha256.clone(),run_id:q.run_id,run_attempt:q.run_attempt,conclusion:"success".into(),ci_receipt_sha256:hash(&serde_json::to_vec(&evidence).map_err(e)?),manifest_sha256:manifest.into(),predecessor_sha256:predecessor.into(),issued_at:now,expires_at:expiry};
 let mut bytes=DOMAIN.as_bytes().to_vec();bytes.push(b'\n');bytes.extend(serde_json::to_vec(&body).map_err(e)?);bytes.push(b'\n');
 let scratch=scratch(Path::new(ROOT))?;let msg=scratch.0.join("message");let sig=scratch.0.join("sig");put(&msg,&bytes)?;
 output(OPENSSL,&["pkeyutl","-sign","-rawin","-inkey",key.to_str().unwrap(),"-in",msg.to_str().unwrap(),"-out",sig.to_str().unwrap()],None,10,4096,&[])?;
 let signature=fs::read(&sig).map_err(e)?;if signature.len()!=64{return Err("signature length mismatch".into())}
 Ok(json!({"state":"EXACT_CI_AND_ARTIFACT_ATTESTED","standing_release":{"body":body,"signature_base64":STANDARD.encode(signature)},"evidence":evidence,"activation_performed":false}))
}

fn prepare(project:&str,id:&str,sequence:u32,q:&CiQuery,predecessor:&str)->R<Value>{
 let c=config_for(project)?;let p=&c.policy;let t=now()?;
 if !valid_id(id)||sequence==0||sequence>p.max_releases||t<p.issued_at||t>=p.expires_at||q.repository!=p.repository||q.source_ref!=p.source_ref||q.workflow_path!=p.workflow_path||!matches!(p.adapter,ReleaseAdapter::FastpathV3Original|ReleaseAdapter::Vu3Controller|ReleaseAdapter::DualTvGateway)||!hex(predecessor,64){return Err("unified prepare policy/adapter mismatch".into())}
 let ci=ci_query(q)?;if ci["workflow_sha256"]!=p.workflow_sha256{return Err("reviewed CI changed; new policy required".into())}
 if p.adapter==ReleaseAdapter::Vu3Controller{let manifest=prepare_vu3(&c,q,predecessor)?;return attest(project,id,sequence,q,&manifest,predecessor)}
 if p.adapter==ReleaseAdapter::DualTvGateway{let manifest=if dual_tv_combined_policy(p){if sequence!=2{return Err("combined exact sequence required".into())}prepare_dual_tv_combined(&c,q,predecessor)?}else{prepare_dual_tv(&c,q,predecessor)?};return attest(project,id,sequence,q,&manifest,predecessor)}
 let checkout=exact_checkout(&c,&q.source_sha)?;let source=checkout.join("tv-fast");
 let live=Path::new("/root/.local/opt/eclipse-tv-v1/tv_mcp.py");
 if hash(&read(live,2*1024*1024,false)?)!=predecessor{return Err("current deployed predecessor mismatch".into())}
 let incoming=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/fastpath-v3/incoming");dir(&incoming,false)?;
 let destination=incoming.join(&q.source_sha);
 if !destination.exists(){
  // Fixed reviewed adapter only. GitHub CI is already verified; run the
  // registered local critical suite, then deterministic staging. No arbitrary
  // project command, no deployment, no mutable approval file.
  output(PYTHON,&["-m","unittest","discover","-q"],Some(&source),35,65536,&[])?;
  let scratch=scratch(&incoming)?;let generated=scratch.0.join("candidate");let builder=source.join("prepare_integrated_host.py");
  output(PYTHON,&[builder.to_str().ok_or("builder path")?,live.to_str().unwrap(),generated.to_str().unwrap(),"--expected-sha256",predecessor],Some(&source),30,65536,&[("ECLIPSE_FASTPATH_SOURCE_COMMIT",&q.source_sha)])?;
  let raw=read(&generated.join("manifest.json"),65536,false)?;let m:Value=serde_json::from_slice(&raw).map_err(e)?;
  if m["source_commit"]!=q.source_sha||m["source_host_sha256"]!=predecessor||m["standing_release_contract"]!="ECLIPSE_UNIFIED_RELEASE_V1"{return Err("prepared candidate refused".into())}
  let files=m["files"].as_object().ok_or("artifact inventory unavailable")?;
  if files.len()!=FILES.len(){return Err("prepared artifact inventory differs".into())}
  for name in FILES{let b=read(&generated.join(name),2*1024*1024,false)?;if files[*name]!=hash(&b){return Err("prepared artifact digest mismatch".into())}File::open(generated.join(name)).and_then(|f|f.sync_all()).map_err(e)?;}
  File::open(generated.join("manifest.json")).and_then(|f|f.sync_all()).map_err(e)?;
  File::open(&generated).and_then(|f|f.sync_all()).map_err(e)?;
  if hash(&read(live,2*1024*1024,false)?)!=predecessor{return Err("predecessor changed during preparation".into())}
  use std::ffi::CString;use std::os::unix::ffi::OsStrExt;
  let a=CString::new(generated.as_os_str().as_bytes()).map_err(e)?;let b=CString::new(destination.as_os_str().as_bytes()).map_err(e)?;
  if unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),1u32)}!=0{return Err("atomic no-clobber release stage refused".into())}
  File::open(&incoming).and_then(|f|f.sync_all()).map_err(e)?;
 }
 let manifest=hash(&read(&destination.join("manifest.json"),65536,false)?);
 // Existing exact staged candidates are reverified, never overwritten or rebuilt.
 attest(project,id,sequence,q,&manifest,predecessor)
}

fn vu3_observe()->R<Value>{
 use rusqlite::{Connection,OpenFlags};
 let root=Path::new(NATIVE_HOME).join(".local/state/eclipse-native-release-runner");dir(&root,false)?;
 let dbpath=root.join("journal.sqlite");let m=fs::symlink_metadata(&dbpath).map_err(e)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe native ledger identity".into())}
 let db=Connection::open_with_flags(dbpath,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(e)?;
 let (ph,body,next,head,pending,revoked):(String,String,u32,String,Option<String>,u32)=db.query_row("SELECT sha,body,next_sequence,head,pending_id,revoked FROM unified_release_policies WHERE project='vu3-new'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(e)?;
 let p:UnifiedPolicy=serde_json::from_str(&body).map_err(e)?;
 if p.project!="vu3-new"||p.adapter!=ReleaseAdapter::Vu3Controller||hash(body.as_bytes())!=ph||next<2||pending.is_some()||revoked!=0{return Err("VU3 verified active release not available".into())}
 let (id,state,receipt):(String,String,String)=db.query_row("SELECT c.id,r.state,r.receipt FROM unified_release_claims c JOIN requests r ON c.id=r.id WHERE c.project='vu3-new' AND c.policy_sha=?1 AND c.sequence=?2 AND c.state='VERIFIED'",rusqlite::params![ph,next-1],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(e)?;
 let result:Value=serde_json::from_str(&receipt).map_err(e)?;
 let live=Path::new("/root/.local/opt/eclipse-tv-vu3");let orig=Path::new("/root/.local/opt/eclipse-tv-v1");let target=vu3_identity(live,orig)?;
 let alias=live.join("tvctl-release.py");
 if state!="VERIFIED"||result["id"]!=id||result["state"]!="VERIFIED"||result["result"]["target"]!="VU3"||result["result"]["target_identity_sha256"]!=target||result["result"]["host_sha256"]!=head||result["result"]["standing_policy_sha256"]!=ph||result["result"]["standing_sequence"]!=next-1||p.target_identity_sha256.as_deref()!=Some(target.as_str())||hash(&read(&alias,65536,true)?)!=head{return Err("VU3 live entrypoint and ledger do not agree".into())}
 const VENV:(&str,&str)=("/root/.local/opt/eclipse-tv-v1/venv/bin/python","bd241b38381974ae27d7d5098a6d0e6dda0a744b5e9fdd6fe3a1ae632588961e");
 if std::str::from_utf8(&read(&live.join("python.path"),512,true)?).map_err(e)?.trim()!=VENV.0{return Err("VU3 reviewed interpreter path changed".into())}
 if hash(&read(&orig.join("venv/pyvenv.cfg"),8192,false)?)!="3a0570937ff85bc2b39c81219e405465cb3651238ed577ef55aa236009068250"{return Err("VU3 reviewed environment changed".into())}
 let info:Value=serde_json::from_slice(&output(PYTHON,&[alias.to_str().ok_or("VU3 path invalid")?,"build-info"],None,10,4096,&[])?).map_err(e)?;
 if info!=json!({"target":"VU3","controller_sha256":head,"versioned_controller":true,"tv_command_sent":false}){return Err("VU3 installed native controller smoke refused".into())}
 let status=output(VENV,&[alias.to_str().unwrap(),"status"],None,20,4096,&[("ADB_SERVER_SOCKET","tcp:127.0.0.1:5037"),("PATH","/usr/bin:/bin")]);
 let mut answer=json!({"state":"VU3_INSTALLED_CONTROLLER_VERIFIED","target":"VU3","controller_sha256":head,"native_receipt":id,"live_read_only_status":"NOT_OBSERVED","tv_control_sent":false});
 if let Ok(raw)=status{let v:Value=serde_json::from_slice(&raw).map_err(e)?;if v["target"]=="VU3"&&v["command"]=="status"&&v["connected"]==true&&v["tv_on_before"].is_boolean()&&v.get("sent").is_none(){answer["live_read_only_status"]="OBSERVED".into();answer["tv_on"]=v["tv_on_before"].clone();}}
 if hash(&read(&alias,65536,true)?)!=head||vu3_identity(live,orig)?!=target{return Err("VU3 identity changed during observation".into())}
 Ok(answer)
}

#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentDelegation{version:u32,grant_sha256:String,repository_owner:String,adapters:Vec<ReleaseAdapter>,registry_attestor_public_key_pem:String,issued_at:u64,expires_at:u64,max_registrations:u32,max_releases_per_project:u32}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentBody{version:u32,delegation_sha256:String,request_id:String,policy:UnifiedPolicy,source_sha:String,run_id:u64,run_attempt:u32,conclusion:String,ci_receipt_sha256:String,issued_at:u64,expires_at:u64}
const ENROLL_DOMAIN:&str="ECLIPSE_UNIFIED_PROJECT_ENROLLMENT_V1";
fn native_ledger()->R<rusqlite::Connection>{
 let root=Path::new(NATIVE_HOME).join(".local/state/eclipse-native-release-runner");dir(&root,false)?;
 let p=root.join("journal.sqlite");let m=fs::symlink_metadata(&p).map_err(e)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe native ledger".into())}
 rusqlite::Connection::open_with_flags(p,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(e)
}
// Exact binary and source-bound dual-TV Gateway release attestor.
// This is the existing Rust release controller, not an extra signing service.
const DUAL_TV_PROJECT:&str="dual-tv-gateway";
const DUAL_TV_RELEASE:&str="/root/projects/eclipse-dual-tv-release-bbdb06d88149";
const DUAL_TV_ACTIVE:&str="/root/.local/state/eclipse-https-reconnect-v1/status-admission-20261230/owner_run";
const DUAL_TV_SOURCE_SHA:&str="bbdb06d88149da58cee8c942e527ee20e993c8d7";
const DUAL_TV_RELEASE_SHA:&str="7fd045e6d3f7e3d6b48b9bb5b0b7560db15c1aff406f007c03d5569f80989506";
const DUAL_TV_TOOLS_SHA:&str="d2b510322b7b79bde558f42a731cbf204ae731d16b8239725274c45ce7d65e70";
const DUAL_TV_PREDECESSOR_SHA:&str="06421c8f398d7d271d821de16ca0fb519f7f9fcf4f0e4f1719b305b5de3c7091";
const DUAL_TV_BF1_SHA:&str="2e60c9313bbd86e8163fb55b09ee35460ed7437e327c0be66381db8707af4dd8";
const DUAL_TV_VU3_SHA:&str="3832d5be89bf01b8d214a1d6ab4414ab482eb1427b0235bb956c7c28d836f21c";
const DUAL_TV_FORMAT:&str="ECLIPSE_DUAL_TV_MCP_RELEASE_CANDIDATE_V1";
const DUAL_TV_SECOND_SOURCE:&str="d70a114e9efe51477e08e26a62cf9dddc8cd361f";
const DUAL_TV_SECOND_SHA:&str="fda5cdde803150ee434483e0ff61be317127e2eca3dca18d4fb557fc61eea2e8";
const DUAL_TV_SECOND_STAGE_MANIFEST:&str="678789bcfdcdbda748f798db867ce49954a86a96ed06da1e5e645756d60ee590";
const DUAL_TV_SECOND_STAGE:&str="/root/projects/eclipse-dual-tv-bf1-relative-candidate-d70a114e9efe";
const DUAL_TV_SECOND_CHECKOUT:&str="/root/projects/eclipse-dual-tv-source-d70a114e";
fn dual_tv_second_relation(max:u32,source:&str,predecessor:&str)->bool{max==2&&source==DUAL_TV_SECOND_SOURCE&&predecessor==DUAL_TV_RELEASE_SHA}
fn dual_tv_second_policy(old:&UnifiedPolicy,p:&UnifiedPolicy)->bool{
 old.adapter==ReleaseAdapter::DualTvGateway&&p.adapter==old.adapter&&old.project==DUAL_TV_PROJECT&&p.project==old.project&&old.max_releases==1&&p.max_releases==2&&
 old.initial_predecessor_sha256==DUAL_TV_PREDECESSOR_SHA&&p.initial_predecessor_sha256==DUAL_TV_RELEASE_SHA&&
 p.repository==old.repository&&p.source_ref==old.source_ref&&p.workflow_path==old.workflow_path&&p.workflow_sha256==old.workflow_sha256&&
 p.grant_sha256==old.grant_sha256&&p.attestor_public_key_pem==old.attestor_public_key_pem&&p.target_identity_sha256==old.target_identity_sha256&&
 p.issued_at>=old.issued_at&&p.expires_at<=old.expires_at
}

fn dual_tv_identity()->R<String>{
 let base=Path::new("/root/projects/eclipse-bf1-browser-v1-source/gemini-stage-observer/target/release");
 let bf=read(&base.join("bf1-browser"),32*1024*1024,false)?;
 let vu=read(&base.join("vu3-browser"),32*1024*1024,false)?;
 if hash(&bf)!=DUAL_TV_BF1_SHA||hash(&vu)!=DUAL_TV_VU3_SHA{return Err("dual-TV exact native controller hashes changed".into())}
 Ok(hash(format!("ECLIPSE_DUAL_TV_GATEWAY_V1\nBF1=192.168.68.108:5555\nVU3=192.168.68.105:5555\nBF1_SHA256={DUAL_TV_BF1_SHA}\nVU3_SHA256={DUAL_TV_VU3_SHA}\n").as_bytes()))
}
fn dual_tv_artifact(c:&AttestorConfig,source:&str,predecessor:&str)->R<(Vec<u8>,Vec<u8>,Vec<u8>)>{
 if c.policy.adapter!=ReleaseAdapter::DualTvGateway||c.policy.project!=DUAL_TV_PROJECT||
    c.policy.repository!="rmtaa0916/eclipse-transport"||
    c.policy.source_ref!="refs/heads/development/realtime-vu3-browser"||
    !hex(source,40)||!((c.policy.max_releases==1&&predecessor==DUAL_TV_PREDECESSOR_SHA)||dual_tv_second_relation(c.policy.max_releases,source,predecessor))||
    c.policy.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV exact project, source and target policy refused".into())}
 let checkout=exact_checkout(c,source)?;
 // Newer documentation commits are permitted ONLY if the actual integrated
 // dispatcher source remains byte-identical to the reviewed native build.
 let blob=string(GIT,&["rev-parse","HEAD:gemini-stage-observer/integration/extend-native-dual-tv-dispatch.py"],Some(&checkout),5)?;
 if dual_tv_second_relation(c.policy.max_releases,source,predecessor){
  if blob!="c93be1759d5ecf5e5e46d5da08b332e240553f8b"{return Err("exact BF1 relative dispatcher source changed".into())}
  let stage=Path::new(DUAL_TV_SECOND_STAGE);dir(stage,false)?;
  let raw=read(&stage.join("candidate-manifest.json"),65536,false)?;
  if hash(&raw)!=DUAL_TV_SECOND_STAGE_MANIFEST{return Err("exact BF1 candidate manifest changed".into())}
  let m:Value=serde_json::from_slice(&raw).map_err(e)?;
  let listener=read(&stage.join("owner_run"),32*1024*1024,false)?;let registry=read(&stage.join("tv/tools.json"),65536,false)?;
  if m["format"]!="ECLIPSE_DUAL_TV_BF1_RELATIVE_CANDIDATE_ONLY_V1"||m["source_commit"]!=source||m["predecessor_sha256"]!=predecessor||
   m["candidate_listener_sha256"]!=DUAL_TV_SECOND_SHA||m["registry_sha256"]!=DUAL_TV_TOOLS_SHA||m["activation"]!="NOT_PERFORMED"||
   m["controller_sha256"]["bf1"]!=DUAL_TV_BF1_SHA||m["controller_sha256"]["vu3"]!=DUAL_TV_VU3_SHA||
   hash(&listener)!=DUAL_TV_SECOND_SHA||hash(&registry)!=DUAL_TV_TOOLS_SHA||hash(&read(Path::new(DUAL_TV_ACTIVE),32*1024*1024,false)?)!=predecessor{return Err("exact BF1 staged successor or live predecessor changed".into())}
  let manifest=json!({"format":DUAL_TV_FORMAT,"source_commit":source,"activation":"NOT_PERFORMED","owner_grant":"REQUIRED","rollback":"EXACT_ACTIVE_PREDECESSOR","site_publish":"NOT_PERFORMED","active_predecessor_sha256":predecessor,"candidate_listener_sha256":DUAL_TV_SECOND_SHA,"candidate_registry_sha256":DUAL_TV_TOOLS_SHA,"standing_release_contract":"ECLIPSE_UNIFIED_RELEASE_V1","target":{"bf1":"192.168.68.108:5555","vu3":"192.168.68.105:5555"},"controller_sha256":{"bf1":DUAL_TV_BF1_SHA,"vu3":DUAL_TV_VU3_SHA},"source_candidate_manifest_sha256":DUAL_TV_SECOND_STAGE_MANIFEST,"native_proot_probe":"OWNER_POLICY_VERIFIED_REQUIRED"});
  return Ok((serde_json::to_vec(&manifest).map_err(e)?,listener,registry))
 }
 if blob!="caff33a448536db8ce80dd0d3e2e3ede6a5bbbe0"{return Err("dual-TV reviewed dispatcher source changed; rebuild required".into())}
 let original=Path::new(DUAL_TV_RELEASE);
 let source_manifest=read(&original.join("release-manifest.json"),65536,false)?;
 if hash(&source_manifest)!="e0cf5bd15018bd46d778fe6b1d2d26c2c928aa563f45a8588c4ea9623a0b2b8b"{return Err("dual-TV original manifest changed".into())}
 let mut m:Value=serde_json::from_slice(&source_manifest).map_err(e)?;
 let listener=read(&original.join("owner_run"),32*1024*1024,false)?;
 let registry=read(&original.join("tv/tools.json"),65536,false)?;
 if hash(&listener)!=DUAL_TV_RELEASE_SHA||hash(&registry)!=DUAL_TV_TOOLS_SHA||
    hash(&read(Path::new(DUAL_TV_ACTIVE),32*1024*1024,false)?)!=predecessor||
    m["format"]!=DUAL_TV_FORMAT||m["source_commit"]!=DUAL_TV_SOURCE_SHA||
    m["candidate_listener_sha256"]!=DUAL_TV_RELEASE_SHA||
    m["candidate_registry_sha256"]!=DUAL_TV_TOOLS_SHA||
    m["active_predecessor_sha256"]!=predecessor||
    m["activation"]!="NOT_PERFORMED"||m["owner_grant"]!="REQUIRED"||
    m["rollback"]!="EXACT_ACTIVE_PREDECESSOR"||
    m["target"]["bf1"]!="192.168.68.108:5555"||
    m["target"]["vu3"]!="192.168.68.105:5555"||
    m["controller_sha256"]["bf1"]!=DUAL_TV_BF1_SHA||
    m["controller_sha256"]["vu3"]!=DUAL_TV_VU3_SHA{return Err("dual-TV reviewed signed listener candidate changed".into())}
 m["source_commit"]=source.into();
 m["standing_release_contract"]="ECLIPSE_UNIFIED_RELEASE_V1".into();
 Ok((serde_json::to_vec(&m).map_err(e)?,listener,registry))
}
fn dual_tv_preflight(c:&AttestorConfig,source:&str,manifest:&str,predecessor:&str)->R<Value>{
 let (expected,listener,registry)=dual_tv_artifact(c,source,predecessor)?;
 let incoming=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/dual-tv-gateway/incoming").join(source);
 dir(&incoming,false)?;dir(&incoming.join("tv"),false)?;
 let raw=read(&incoming.join("manifest.json"),65536,true)?;
 let stored_listener=read(&incoming.join("owner_run"),32*1024*1024,true)?;
 let stored_registry=read(&incoming.join("tv/tools.json"),65536,true)?;
 if raw!=expected||hash(&raw)!=manifest||stored_listener!=listener||stored_registry!=registry{return Err("dual-TV staged exact artifact differs from reviewed source".into())}
 Ok(json!({"target":"DUAL_TV_GATEWAY","source_sha":source,"predecessor":predecessor,"manifest":manifest,"binary_sha256":hash(&listener),"registry_sha256":DUAL_TV_TOOLS_SHA,"verified_files":3,"artifact_read_only":true,"activation_performed":false}))
}
fn prepare_dual_tv(c:&AttestorConfig,q:&CiQuery,predecessor:&str)->R<String>{
 let (manifest,listener,registry)=dual_tv_artifact(c,&q.source_sha,predecessor)?;
 let base=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/dual-tv-gateway");
 dir(&base,true)?;
 let incoming=base.join("incoming");dir(&incoming,true)?;
 let destination=incoming.join(&q.source_sha);
 if !destination.exists(){
  let scratch=scratch(&incoming)?;let staged=scratch.0.join("candidate");dir(&staged,true)?;
  let tv=staged.join("tv");dir(&tv,true)?;
  put(&staged.join("manifest.json"),&manifest)?;
  put(&staged.join("owner_run"),&listener)?;
  put(&tv.join("tools.json"),&registry)?;
  File::open(&staged).and_then(|f|f.sync_all()).map_err(e)?;
  if dual_tv_artifact(c,&q.source_sha,predecessor)?!=(manifest.clone(),listener.clone(),registry.clone()){return Err("dual-TV candidate changed during staging".into())}
  use std::ffi::CString;use std::os::unix::ffi::OsStrExt;
  let a=CString::new(staged.as_os_str().as_bytes()).map_err(e)?;
  let b=CString::new(destination.as_os_str().as_bytes()).map_err(e)?;
  if unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),1u32)}!=0{return Err("dual-TV atomic no-clobber stage refused".into())}
  File::open(&incoming).and_then(|f|f.sync_all()).map_err(e)?;
 }
 let digest=hash(&manifest);dual_tv_preflight(c,&q.source_sha,&digest,predecessor)?;Ok(digest)
}
// Review-only combined transition preflight. This deliberately cannot write a policy,
// sign a request, stage a privileged incoming package or install either artifact.
// A separate exact combined policy is required before invoking the staged pair adapter.
const DUAL_TV_COMBINED_SOURCE:&str="57703fa6af5f235965616771e1a313d47839ce79";
const DUAL_TV_COMBINED_STAGE:&str="/root/projects/eclipse-dual-tv-relative-candidate-57703fa6";
const DUAL_TV_COMBINED_MANIFEST:&str="b0f01fe023ee807c38c50c5f5a29104866383dafd7013d69de6b902c2a99d02a";
const DUAL_TV_COMBINED_LISTENER:&str="d4e406e194fb5f1d7d853de8d8d48bc0cc81c7c56de756e569ee3ed221b1462f";
const DUAL_TV_COMBINED_VU3:&str="ba4fd5e3e90252676d67d533bb2720284aade491ebbedba381d04ce069223f27";
const DUAL_TV_COMBINED_VU3_PATH:&str="/root/projects/eclipse-vu3-page-selector-57703fa6/target/release/vu3-browser";
const DUAL_TV_COMBINED_CHECKOUT:&str="/root/projects/eclipse-dual-tv-source-57703fa6";
const DUAL_TV_COMBINED_SCULTA:&str="2d506a0ed478a2ec20a57e730b20cea73a9702f8c8d179e0cf5fcf6c8acfbc70";
const DUAL_TV_COMBINED_OLD_POLICY:&str="82966653db193e3e2178a5e52c661a5e0bd29afbd6ef5b65821119dabac5acc9";

fn dual_tv_combined_identity()->String{
 hash(format!("ECLIPSE_DUAL_TV_EXACT_PAIR_TRANSITION_V1\n{DUAL_TV_COMBINED_SOURCE}\n{DUAL_TV_COMBINED_MANIFEST}\nBF1={DUAL_TV_BF1_SHA}\nVU3={DUAL_TV_VU3_SHA}->{DUAL_TV_COMBINED_VU3}\nLISTENER={DUAL_TV_RELEASE_SHA}->{DUAL_TV_COMBINED_LISTENER}\n").as_bytes())
}
fn dual_tv_combined_policy(p:&UnifiedPolicy)->bool{
 p.adapter==ReleaseAdapter::DualTvGateway&&p.project==DUAL_TV_PROJECT&&p.max_releases==2&&p.initial_predecessor_sha256==DUAL_TV_RELEASE_SHA&&p.target_identity_sha256.as_deref()==Some(dual_tv_combined_identity().as_str())
}
fn dual_tv_combined_policy_relation(old:&UnifiedPolicy,p:&UnifiedPolicy)->bool{
 if hash(&serde_json::to_vec(old).unwrap_or_default())!=DUAL_TV_COMBINED_OLD_POLICY||!dual_tv_combined_policy(p)||p.expires_at!=old.expires_at{return false}
 let mut prior=p.clone();prior.target_identity_sha256=old.target_identity_sha256.clone();dual_tv_second_policy(old,&prior)
}
#[derive(PartialEq,Eq)]
struct DualTvCombinedArtifacts{manifest:Vec<u8>,listener:Vec<u8>,worker:Vec<u8>,tv:Vec<u8>,sculta:Vec<u8>}
fn dual_tv_combined_artifacts(c:&AttestorConfig,source:&str,predecessor:&str)->R<DualTvCombinedArtifacts>{
 if !dual_tv_combined_policy(&c.policy)||source!=DUAL_TV_COMBINED_SOURCE||predecessor!=DUAL_TV_RELEASE_SHA||c.checkout!=DUAL_TV_COMBINED_CHECKOUT{return Err("exact combined project policy required".into())}
 exact_checkout(c,source)?;
 let base=Path::new("/root/projects/eclipse-bf1-browser-v1-source/gemini-stage-observer/target/release");
 let listener=hash(&read(Path::new(DUAL_TV_ACTIVE),32*1024*1024,false)?);
 let bf=hash(&read(&base.join("bf1-browser"),32*1024*1024,false)?);let vu=hash(&read(&base.join("vu3-browser"),32*1024*1024,false)?);
 if dual_tv_pair_state(&listener,&bf,&vu)?!="EXACT_PREDECESSORS"{return Err("combined exact predecessor pair required".into())}
 let stage=Path::new(DUAL_TV_COMBINED_STAGE);dir(stage,false)?;
 let manifest=read(&stage.join("candidate-manifest.json"),65536,false)?;
 if hash(&manifest)!=DUAL_TV_COMBINED_MANIFEST||!dual_tv_combined_manifest_fields(&serde_json::from_slice(&manifest).map_err(e)?){return Err("exact combined stage manifest refused".into())}
 let listener=read(&stage.join("owner_run"),32*1024*1024,false)?;let worker=read(Path::new(DUAL_TV_COMBINED_VU3_PATH),32*1024*1024,false)?;
 let tv=read(&stage.join("tv/tools.json"),65536,false)?;let sculta=read(&stage.join("sculta/tools.json"),65536,false)?;
 if hash(&listener)!=DUAL_TV_COMBINED_LISTENER||hash(&worker)!=DUAL_TV_COMBINED_VU3||hash(&tv)!=DUAL_TV_TOOLS_SHA||hash(&sculta)!=DUAL_TV_COMBINED_SCULTA{return Err("combined exact candidate bytes changed".into())}
 Ok(DualTvCombinedArtifacts{manifest,listener,worker,tv,sculta})
}
fn dual_tv_combined_preflight(c:&AttestorConfig,source:&str,manifest:&str,predecessor:&str)->R<Value>{
 let x=dual_tv_combined_artifacts(c,source,predecessor)?;
 let incoming=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/dual-tv-gateway/incoming").join(source);
 dir(&incoming,false)?;dir(&incoming.join("tv"),false)?;dir(&incoming.join("sculta"),false)?;
 if manifest!=DUAL_TV_COMBINED_MANIFEST||read(&incoming.join("manifest.json"),65536,true)?!=x.manifest||read(&incoming.join("owner_run"),32*1024*1024,true)?!=x.listener||
 read(&incoming.join("vu3-browser"),32*1024*1024,true)?!=x.worker||read(&incoming.join("tv/tools.json"),65536,true)?!=x.tv||read(&incoming.join("sculta/tools.json"),65536,true)?!=x.sculta{return Err("combined incoming artifact differs".into())}
 Ok(json!({"target":"DUAL_TV_GATEWAY","source_sha":source,"predecessor":predecessor,"manifest":manifest,"binary_sha256":DUAL_TV_COMBINED_LISTENER,"vu3_worker_sha256":DUAL_TV_COMBINED_VU3,"bf1_unchanged_sha256":DUAL_TV_BF1_SHA,"registry_sha256":DUAL_TV_TOOLS_SHA,"sculta_registry_sha256":DUAL_TV_COMBINED_SCULTA,"verified_files":5,"artifact_read_only":true,"activation_performed":false}))
}
fn prepare_dual_tv_combined(c:&AttestorConfig,q:&CiQuery,predecessor:&str)->R<String>{
 if q.run_id!=53321931789||q.run_attempt!=1{return Err("combined exact CI run required".into())}
 let x=dual_tv_combined_artifacts(c,&q.source_sha,predecessor)?;
 let base=Path::new(NATIVE_HOME).join(".local/share/eclipse-local/dual-tv-gateway");dir(&base,true)?;
 let incoming=base.join("incoming");dir(&incoming,true)?;let destination=incoming.join(&q.source_sha);
 if !destination.exists(){
  let scratch=scratch(&incoming)?;let staged=scratch.0.join("candidate");dir(&staged,true)?;dir(&staged.join("tv"),true)?;dir(&staged.join("sculta"),true)?;
  for(name,b) in [("manifest.json",x.manifest.as_slice()),("owner_run",x.listener.as_slice()),("vu3-browser",x.worker.as_slice()),("tv/tools.json",x.tv.as_slice()),("sculta/tools.json",x.sculta.as_slice())]{put(&staged.join(name),b)?;}
  for p in [staged.join("tv"),staged.join("sculta"),staged.clone()]{File::open(&p).and_then(|f|f.sync_all()).map_err(e)?;}
  if dual_tv_combined_artifacts(c,&q.source_sha,predecessor)?!=x{return Err("combined stage inputs changed".into())}
  use std::ffi::CString;use std::os::unix::ffi::OsStrExt;
  let a=CString::new(staged.as_os_str().as_bytes()).map_err(e)?;let b=CString::new(destination.as_os_str().as_bytes()).map_err(e)?;
  if unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),1u32)}!=0{return Err("combined no-clobber stage refused".into())}
  File::open(&incoming).and_then(|f|f.sync_all()).map_err(e)?;
 }
 dual_tv_combined_preflight(c,&q.source_sha,DUAL_TV_COMBINED_MANIFEST,predecessor)?;Ok(DUAL_TV_COMBINED_MANIFEST.into())
}
fn dual_tv_combined_policy_preview()->R<Value>{
 let v=dual_tv_combined_review()?;
 if v["state"]!="COMBINED_ARTIFACTS_VERIFIED_AUTHORITY_BLOCKED"||v["attestor_matches_enrolled_pin"]!=true||v["exact_release_checkout_verified"]!=true{return Err("combined exact enrolled signer/checkout unavailable; no policy candidate written".into())}
 let old=config_for(DUAL_TV_PROJECT)?;let mut p=old.policy.clone();p.max_releases=2;p.initial_predecessor_sha256=DUAL_TV_RELEASE_SHA.into();p.target_identity_sha256=Some(dual_tv_combined_identity());p.issued_at=now()?;
 if !dual_tv_combined_policy_relation(&old.policy,&p){return Err("combined owner-reviewed transition relation refused".into())}
 let c=AttestorConfig{policy:p.clone(),checkout:DUAL_TV_COMBINED_CHECKOUT.into()};
 dual_tv_combined_artifacts(&c,DUAL_TV_COMBINED_SOURCE,DUAL_TV_RELEASE_SHA)?;
 let policies=Path::new(ROOT).join("policies");dir(&policies,false)?;
 let d=policies.join("dual-tv-gateway-combined-57703fa6-policy-review.json");let cfg=policies.join("dual-tv-gateway-combined-57703fa6-config-review.json");
 if d.exists()||cfg.exists(){return Err("combined review already staged; reconcile only".into())}
 let raw=serde_json::to_vec(&p).map_err(e)?;let config=serde_json::to_vec(&c).map_err(e)?;
 put(&d,&raw)?;put(&cfg,&config)?;File::open(&policies).and_then(|f|f.sync_all()).map_err(e)?;
 Ok(json!({"state":"EXACT_COMBINED_POLICY_CANDIDATE_ONLY","policy_sha256":hash(&raw),"policy_path":d,"sequence":2,"expires_at":p.expires_at,"genuine_native_owner_review_required":true,"no_signing":true,"activation_performed":false}))
}
fn dual_tv_combined_policy_publish()->R<Value>{
 let db=native_ledger()?;let policies=Path::new(ROOT).join("policies");dir(&policies,false)?;
 let raw=read(&policies.join("dual-tv-gateway-combined-57703fa6-policy-review.json"),65536,true)?;
 let cfg=read(&policies.join("dual-tv-gateway-combined-57703fa6-config-review.json"),65536,true)?;
 let candidate:AttestorConfig=serde_json::from_slice(&cfg).map_err(e)?;
 let(sha,body,head,seq,pending,revoked):(String,String,String,u32,Option<String>,u32)=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[DUAL_TV_PROJECT],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(e)?;
 if hash(&raw)!=sha||body.as_bytes()!=raw||serde_json::to_vec(&candidate.policy).map_err(e)?!=raw||!dual_tv_combined_policy(&candidate.policy)||head!=DUAL_TV_RELEASE_SHA||seq!=2||pending.is_some()||revoked!=0||now()? >=candidate.policy.expires_at||public_pin(&key_path(DUAL_TV_PROJECT,false)?)?!=candidate.policy.attestor_public_key_pem{return Err("genuine exact combined owner policy not verified".into())}
 let n:u64=db.query_row("SELECT count(*) FROM unified_release_policy_history WHERE project=?1 AND sha=?2 AND head=?3 AND next_sequence=2 AND revoked=0",rusqlite::params![DUAL_TV_PROJECT,DUAL_TV_COMBINED_OLD_POLICY,DUAL_TV_RELEASE_SHA],|r|r.get(0)).map_err(e)?;
 if n!=1{return Err("combined historical owner policy missing".into())}
 dual_tv_combined_artifacts(&candidate,DUAL_TV_COMBINED_SOURCE,DUAL_TV_RELEASE_SHA)?;
 let path=policies.join("dual-tv-gateway.json");let old_raw=read(&path,65536,true)?;
 if old_raw==cfg{return Ok(json!({"state":"COMBINED_CONFIG_ALREADY_VERIFIED","policy_sha256":sha}))}
 let old:AttestorConfig=serde_json::from_slice(&old_raw).map_err(e)?;
 if !dual_tv_combined_policy_relation(&old.policy,&candidate.policy){return Err("combined original configuration differs".into())}
 let backup=policies.join(format!("dual-tv-gateway-before-combined-{DUAL_TV_COMBINED_OLD_POLICY}.json"));
 if backup.exists(){if read(&backup,65536,true)?!=old_raw{return Err("combined old configuration backup changed".into())}}else{put(&backup,&old_raw)?}
 let tmp=scratch(&policies)?;let next=tmp.0.join("next.json");put(&next,&cfg)?;
 if read(&path,65536,true)?!=old_raw{return Err("combined configuration changed".into())}
 fs::rename(next,&path).map_err(e)?;File::open(&policies).and_then(|f|f.sync_all()).map_err(e)?;
 if read(&path,65536,true)?!=cfg{return Err("combined config readback failed".into())}
 Ok(json!({"state":"EXACT_COMBINED_CONFIG_PUBLISHED_AFTER_NATIVE_REVIEW","policy_sha256":sha,"sequence":2,"no_signing":true,"activation_performed":false}))
}
fn dual_tv_pair_identity_for(vu3:&str)->String{
 hash(format!("ECLIPSE_DUAL_TV_GATEWAY_V1\nBF1=192.168.68.108:5555\nVU3=192.168.68.105:5555\nBF1_SHA256={DUAL_TV_BF1_SHA}\nVU3_SHA256={vu3}\n").as_bytes())
}
fn dual_tv_combined_manifest_fields(m:&Value)->bool{
 m["kind"]=="DUAL_TV_CANDIDATE_ONLY_UNSIGNED"&&m["revision"]==DUAL_TV_COMBINED_SOURCE&&
 m["listener_sha256"]==DUAL_TV_COMBINED_LISTENER&&m["listener_predecessor_sha256"]==DUAL_TV_RELEASE_SHA&&
 m["prior_bf1_candidate_sha256"]==DUAL_TV_SECOND_SHA&&m["prior_bf1_candidate_manifest_sha256"]==DUAL_TV_SECOND_STAGE_MANIFEST&&
 m["bf1_controller_unchanged_sha256"]==DUAL_TV_BF1_SHA&&m["vu3_controller_predecessor_sha256"]==DUAL_TV_VU3_SHA&&
 m["vu3_controller_candidate_sha256"]==DUAL_TV_COMBINED_VU3&&m["tv_registry_sha256"]==DUAL_TV_TOOLS_SHA&&
 m["sculta_registry_sha256"]==DUAL_TV_COMBINED_SCULTA&&m["activation"]=="NOT_AUTHORIZED"&&
 m["live_qualification"]=="PENDING_NATIVE_PROOT_AND_VU3_FOREGROUND"
}
fn dual_tv_pair_state(listener:&str,bf1:&str,vu3:&str)->R<&'static str>{
 if bf1!=DUAL_TV_BF1_SHA{return Err("BF1 exact immutable predecessor changed".into())}
 match (listener,vu3){
  (DUAL_TV_RELEASE_SHA,DUAL_TV_VU3_SHA)=>Ok("EXACT_PREDECESSORS"),
  (DUAL_TV_COMBINED_LISTENER,DUAL_TV_COMBINED_VU3)=>Ok("CANDIDATE_PAIR_STATUS_ONLY"),
  (DUAL_TV_COMBINED_LISTENER,DUAL_TV_VU3_SHA)|(DUAL_TV_RELEASE_SHA,DUAL_TV_COMBINED_VU3)=>Ok("PARTIAL_PAIR_STATUS_ONLY"),
  _=>Err("unrelated artifact identity; no restore or release guessed".into())
 }
}
fn dual_tv_combined_review()->R<Value>{
 let old=config_for(DUAL_TV_PROJECT)?;let db=native_ledger()?;
 let(sha,body,head,seq,pending,revoked):(String,String,String,u32,Option<String>,u32)=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[DUAL_TV_PROJECT],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(e)?;
 let p=&old.policy;
 if sha!=DUAL_TV_COMBINED_OLD_POLICY||hash(body.as_bytes())!=sha||serde_json::to_vec(p).map_err(e)?!=body.as_bytes()||
  p.adapter!=ReleaseAdapter::DualTvGateway||p.project!=DUAL_TV_PROJECT||p.repository!="rmtaa0916/eclipse-transport"||
  p.source_ref!="refs/heads/development/realtime-vu3-browser"||p.max_releases!=1||p.initial_predecessor_sha256!=DUAL_TV_PREDECESSOR_SHA||
  p.target_identity_sha256.as_deref()!=Some(dual_tv_pair_identity_for(DUAL_TV_VU3_SHA).as_str())||seq!=2||head!=DUAL_TV_RELEASE_SHA||pending.is_some()||revoked!=0||now()? >=p.expires_at{return Err("exact exhausted owner policy changed; status only".into())}
 let stage=Path::new(DUAL_TV_COMBINED_STAGE);dir(stage,false)?;
 let raw=read(&stage.join("candidate-manifest.json"),65536,false)?;
 if hash(&raw)!=DUAL_TV_COMBINED_MANIFEST||!dual_tv_combined_manifest_fields(&serde_json::from_slice(&raw).map_err(e)?){return Err("exact unsigned combined manifest refused".into())}
 for (path,want,limit) in [(stage.join("owner_run"),DUAL_TV_COMBINED_LISTENER,32*1024*1024),(PathBuf::from(DUAL_TV_COMBINED_VU3_PATH),DUAL_TV_COMBINED_VU3,32*1024*1024),(stage.join("tv/tools.json"),DUAL_TV_TOOLS_SHA,65536),(stage.join("sculta/tools.json"),DUAL_TV_COMBINED_SCULTA,65536)]{
  if hash(&read(&path,limit,false)?)!=want{return Err("exact combined candidate artifact changed".into())}
 }
 let base=Path::new("/root/projects/eclipse-bf1-browser-v1-source/gemini-stage-observer/target/release");
 let listener=hash(&read(Path::new(DUAL_TV_ACTIVE),32*1024*1024,false)?);
 let bf=hash(&read(&base.join("bf1-browser"),32*1024*1024,false)?);let vu=hash(&read(&base.join("vu3-browser"),32*1024*1024,false)?);
 let pair=dual_tv_pair_state(&listener,&bf,&vu)?;
 if pair!="EXACT_PREDECESSORS"{return Ok(json!({"state":pair,"activation_performed":false,"no_signing":true,"status_only":true}))}
 let signer_matches=key_path(DUAL_TV_PROJECT,false).and_then(|key|public_pin(&key)).is_ok_and(|pin|pin==p.attestor_public_key_pem);
 let q=CiQuery{repository:p.repository.clone(),source_ref:p.source_ref.clone(),source_sha:DUAL_TV_COMBINED_SOURCE.into(),run_id:53321931789,run_attempt:1,workflow_path:p.workflow_path.clone()};
 let ci=ci_query(&q)?;
 if ci["workflow_sha256"]!=p.workflow_sha256{return Err("reviewed workflow pin changed; status only".into())}
 let mut c=old;c.checkout=DUAL_TV_COMBINED_CHECKOUT.into();
 let checkout_verified=exact_checkout(&c,DUAL_TV_COMBINED_SOURCE).is_ok();
 let mut blockers=vec!["OWNER_EXACT_COMBINED_PAIR_SCOPE_REQUIRED","CANDIDATE_RUNNER_NOT_ACTIVATED","NATIVE_PROOT_NO_FRAME_PROOF_REQUIRED","VU3_WORKER_IDLE_LIFECYCLE_AND_RECOVERY_REQUIRED"];
 if !signer_matches{blockers.push("ATTESTOR_PUBLIC_PIN_MISMATCH_OR_UNAVAILABLE")}
 if !checkout_verified{blockers.push("EXACT_RELEASE_CHECKOUT_REMOTE_IDENTITY_REQUIRED")}
 Ok(json!({"state":"COMBINED_ARTIFACTS_VERIFIED_AUTHORITY_BLOCKED","source_sha":DUAL_TV_COMBINED_SOURCE,"stage_manifest_sha256":DUAL_TV_COMBINED_MANIFEST,"old_policy_sha256":sha,"next_sequence":seq,"expires_at":c.policy.expires_at,"old_target_identity_sha256":dual_tv_pair_identity_for(DUAL_TV_VU3_SHA),"proposed_target_identity_sha256":dual_tv_combined_identity(),"listener_predecessor_sha256":listener,"listener_candidate_sha256":DUAL_TV_COMBINED_LISTENER,"bf1_controller_unchanged_sha256":bf,"vu3_predecessor_sha256":vu,"vu3_candidate_sha256":DUAL_TV_COMBINED_VU3,"attestor_matches_enrolled_pin":signer_matches,"exact_release_checkout_verified":checkout_verified,"blockers":blockers,"no_signing":true,"activation_performed":false,"authority_enrolled":false}))
}
fn dual_tv_successor_policy_preview()->R<Value>{
 let old=config_for(DUAL_TV_PROJECT)?;let db=native_ledger()?;
 let(sha,body,head,seq,pending,revoked):(String,String,String,u32,Option<String>,u32)=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[DUAL_TV_PROJECT],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(e)?;
 let t=now()?;let old_bytes=serde_json::to_vec(&old.policy).map_err(e)?;
 if hash(body.as_bytes())!=sha||old_bytes!=body.as_bytes()||old.policy.max_releases!=1||seq!=2||head!=DUAL_TV_RELEASE_SHA||pending.is_some()||revoked!=0||t>=old.policy.expires_at||
  public_pin(&key_path(DUAL_TV_PROJECT,false)?)?!=old.policy.attestor_public_key_pem{return Err("exact native exhausted policy or current attestor refused".into())}
 let mut p=old.policy.clone();p.max_releases=2;p.initial_predecessor_sha256=DUAL_TV_RELEASE_SHA.into();p.issued_at=t;
 if !dual_tv_second_policy(&old.policy,&p){return Err("exact same-scope policy successor refused".into())}
 let config=AttestorConfig{policy:p.clone(),checkout:DUAL_TV_SECOND_CHECKOUT.into()};
 let q=CiQuery{repository:p.repository.clone(),source_ref:p.source_ref.clone(),source_sha:DUAL_TV_SECOND_SOURCE.into(),run_id:53309048472,run_attempt:1,workflow_path:p.workflow_path.clone()};
 let ci=ci_query(&q)?;if ci["workflow_sha256"]!=p.workflow_sha256{return Err("exact existing workflow changed".into())}
 dual_tv_artifact(&config,DUAL_TV_SECOND_SOURCE,DUAL_TV_RELEASE_SHA)?;
 let root=Path::new(ROOT);dir(root,false)?;let policies=root.join("policies");dir(&policies,false)?;
 let policy_path=policies.join("dual-tv-gateway-bf1-second-policy-review.json");
 let config_path=policies.join("dual-tv-gateway-bf1-second-config-review.json");
 let raw=serde_json::to_vec(&p).map_err(e)?;let cfg=serde_json::to_vec(&config).map_err(e)?;
 if policy_path.exists()||config_path.exists(){return Err("existing exact owner review candidate; reconcile only".into())}
 put(&policy_path,&raw)?;put(&config_path,&cfg)?;File::open(&policies).and_then(|f|f.sync_all()).map_err(e)?;
 Ok(json!({"state":"BF1_SECOND_POLICY_CANDIDATE_ONLY","policy_sha256":hash(&raw),"policy_path":policy_path,"sequence":2,"expires_at":p.expires_at,"old_policy_sha256":sha,"native_owner_review_required":true,"no_signing":true,"no_activation":true}))
}
fn dual_tv_successor_policy_publish()->R<Value>{
 let db=native_ledger()?;let root=Path::new(ROOT);dir(root,false)?;let policies=root.join("policies");dir(&policies,false)?;
 let review=read(&policies.join("dual-tv-gateway-bf1-second-policy-review.json"),65536,true)?;
 let cfg=read(&policies.join("dual-tv-gateway-bf1-second-config-review.json"),65536,true)?;
 let candidate:AttestorConfig=serde_json::from_slice(&cfg).map_err(e)?;
 let(sha,body,head,seq,pending,revoked):(String,String,String,u32,Option<String>,u32)=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[DUAL_TV_PROJECT],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(e)?;
 if hash(&review)!=sha||body.as_bytes()!=review||serde_json::to_vec(&candidate.policy).map_err(e)?!=review||
  head!=DUAL_TV_RELEASE_SHA||seq!=2||pending.is_some()||revoked!=0||now()? >=candidate.policy.expires_at||
  public_pin(&key_path(DUAL_TV_PROJECT,false)?)?!=candidate.policy.attestor_public_key_pem||candidate.checkout!=DUAL_TV_SECOND_CHECKOUT{return Err("genuine native exact successor policy not verified".into())}
 let path=policies.join("dual-tv-gateway.json");let old_raw=read(&path,65536,true)?;
 if old_raw==cfg{return Ok(json!({"state":"BF1_SECOND_CONFIG_ALREADY_VERIFIED","policy_sha256":sha}))}
 let old:AttestorConfig=serde_json::from_slice(&old_raw).map_err(e)?;
 if !dual_tv_second_policy(&old.policy,&candidate.policy){return Err("existing owner configuration differs".into())}
 let old_sha=hash(&serde_json::to_vec(&old.policy).map_err(e)?);
 let n:u64=db.query_row("SELECT count(*) FROM unified_release_policy_history WHERE project=?1 AND sha=?2 AND head=?3 AND next_sequence=2 AND revoked=0",rusqlite::params![DUAL_TV_PROJECT,old_sha,DUAL_TV_RELEASE_SHA],|r|r.get(0)).map_err(e)?;
 if n!=1{return Err("original policy history not verified".into())}
 dual_tv_artifact(&candidate,DUAL_TV_SECOND_SOURCE,DUAL_TV_RELEASE_SHA)?;
 let backup=policies.join(format!("dual-tv-gateway-before-bf1-second-{old_sha}.json"));
 if backup.exists(){if read(&backup,65536,true)?!=old_raw{return Err("prior config backup changed".into())}}else{put(&backup,&old_raw)?;}
 let temp=scratch(&policies)?;let new=temp.0.join("next.json");put(&new,&cfg)?;
 if read(&path,65536,true)?!=old_raw{return Err("existing config changed".into())}
 fs::rename(new,&path).map_err(e)?;File::open(&policies).and_then(|f|f.sync_all()).map_err(e)?;
 if read(&path,65536,true)?!=cfg{return Err("exact config readback refused".into())}
 Ok(json!({"state":"BF1_SECOND_CONFIG_PUBLISHED_AFTER_NATIVE_REVIEW","policy_sha256":sha,"next_sequence":2,"no_signing":true,"no_activation":true}))
}
fn registration_target(project:&str)->R<(ReleaseAdapter,String,String,Option<String>)>{
 match project{
  "fastpath-original"=>{let p=Path::new("/root/.local/opt/eclipse-tv-v1/tv_mcp.py");Ok((ReleaseAdapter::FastpathV3Original,"/root/projects/eclipse-unified-fastpath-release".into(),hash(&read(p,2*1024*1024,false)?),None))},
  "vu3-new"=>{let p=Path::new("/root/.local/opt/eclipse-tv-vu3");Ok((ReleaseAdapter::Vu3Controller,"/root/projects/eclipse-unified-vu3-release".into(),hash(&vu3_current(p)?),Some(vu3_identity(p,Path::new("/root/.local/opt/eclipse-tv-v1"))?)))},
  DUAL_TV_PROJECT=>{let old=read(Path::new(DUAL_TV_ACTIVE),32*1024*1024,false)?;if hash(&old)!=DUAL_TV_PREDECESSOR_SHA{return Err("dual-TV native predecessor changed before enrollment".into())}Ok((ReleaseAdapter::DualTvGateway,"/root/projects/eclipse-dual-tv-source-f7153671".into(),hash(&old),Some(dual_tv_identity()?)))},
  _=>Err("no registered protected target; ordinary projects use direct authorized deployment".into())
 }
}
fn enrollment_prepare(project:&str,id:&str,q:&CiQuery,predecessor:&str,max:u32)->R<Value>{
 use rusqlite::OptionalExtension;
 let db=native_ledger()?;
 let(dh,body,used,revoked):(String,String,u32,u32)=db.query_row("SELECT sha,body,used,revoked FROM enrollment_delegation WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|"one-time native enrollment delegation not installed")?;
 let d:EnrollmentDelegation=serde_json::from_str(&body).map_err(e)?;let t=now()?;
 let grant=read(&Path::new(NATIVE_HOME).join(".local/state/eclipse-native-release-runner/grant.json"),65536,true)?;let gd=hash(&grant);
 let grant_record:Value=serde_json::from_slice(&grant).map_err(e)?;
 let (active,global_revoked):(String,u32)=db.query_row("SELECT grant,revoked FROM policy",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(e)?;
 if !valid_id(id)||hash(body.as_bytes())!=dh||d.version!=1||d.grant_sha256!=gd||active!=gd||global_revoked!=0||revoked!=0||used>=d.max_registrations||t<d.issued_at||t>=d.expires_at||grant_record["expires_at"].as_u64().unwrap_or(0)<d.expires_at||max==0||max>d.max_releases_per_project||q.repository.split_once('/').map(|x|x.0)!=Some(d.repository_owner.as_str()){return Err("delegated enrollment scope refused".into())}
 let (adapter,checkout,actual,target)=registration_target(project)?;
 if !d.adapters.contains(&adapter)||actual!=predecessor{return Err("registered target or predecessor mismatch".into())}
 let registry=key_path("enrollment-registry",false)?;
 if public_pin(&registry)?!=d.registry_attestor_public_key_pem{return Err("registry attestor pin mismatch".into())}
 let key=key_path(project,true)?;let pin=public_pin(&key)?;
 if pin==d.registry_attestor_public_key_pem||grant_record["public_key_pem"]==pin{return Err("project attestor not distinct".into())}
 let ci=ci_query(q)?;let wf=ci["workflow_sha256"].as_str().ok_or("CI workflow digest missing")?.to_owned();
 let p=UnifiedPolicy{version:1,project:project.into(),adapter,repository:q.repository.clone(),source_ref:q.source_ref.clone(),workflow_path:q.workflow_path.clone(),workflow_sha256:wf,attestor_public_key_pem:pin,grant_sha256:gd,initial_predecessor_sha256:actual,issued_at:t,expires_at:d.expires_at,max_releases:max,target_identity_sha256:target};
 let config=AttestorConfig{policy:p.clone(),checkout};exact_checkout(&config,&q.source_sha)?;
 let old:Option<(String,String,String,u32,Option<String>,u32)>=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[project],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(e)?;
 if let Some((sha,body,head,next,pending,revoked))=old{
  let o:UnifiedPolicy=serde_json::from_str(&body).map_err(e)?;
  if hash(body.as_bytes())!=sha||pending.is_some()||revoked!=0||(t<o.expires_at&&next<=o.max_releases)||head!=p.initial_predecessor_sha256||o.adapter!=p.adapter||o.repository!=p.repository||o.source_ref!=p.source_ref||o.workflow_path!=p.workflow_path||o.workflow_sha256!=p.workflow_sha256||o.attestor_public_key_pem!=p.attestor_public_key_pem||o.target_identity_sha256!=p.target_identity_sha256{return Err("existing project active, changed, revoked or unresolved".into())}
 }
 let now=now()?;let expiry=(now+180).min(d.expires_at);if expiry<=now{return Err("delegation expired".into())}
 let b=EnrollmentBody{version:1,delegation_sha256:dh,request_id:id.into(),policy:p,source_sha:q.source_sha.clone(),run_id:q.run_id,run_attempt:q.run_attempt,conclusion:"success".into(),ci_receipt_sha256:hash(&serde_json::to_vec(&ci).map_err(e)?),issued_at:now,expires_at:expiry};
 let mut bytes=ENROLL_DOMAIN.as_bytes().to_vec();bytes.push(b'\n');bytes.extend(serde_json::to_vec(&b).map_err(e)?);bytes.push(b'\n');
 let tmp=scratch(Path::new(ROOT))?;let msg=tmp.0.join("message");let sig=tmp.0.join("sig");put(&msg,&bytes)?;
 output(OPENSSL,&["pkeyutl","-sign","-rawin","-inkey",registry.to_str().unwrap(),"-in",msg.to_str().unwrap(),"-out",sig.to_str().unwrap()],None,10,4096,&[])?;
 let signature=fs::read(&sig).map_err(e)?;if signature.len()!=64{return Err("registry signature length refused".into())}
 Ok(json!({"state":"EXACT_PROJECT_ENROLLMENT_ATTESTED","enrollment_evidence":{"body":b,"signature_base64":STANDARD.encode(signature)},"ci_evidence":ci,"authority_enrolled":false}))
}
fn enrollment_publish(project:&str,id:&str)->R<Value>{
 // Publish only after the exact independent native atomic registration receipt.
 let db=native_ledger()?;let(sha,body,_,_,pending,revoked):(String,String,String,u32,Option<String>,u32)=db.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[project],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?))).map_err(e)?;
 let p:UnifiedPolicy=serde_json::from_str(&body).map_err(e)?;
 let(state,record):(String,String)=db.query_row("SELECT r.state,r.receipt FROM enrollment_receipts e JOIN requests r ON e.id=r.id WHERE e.id=?1 AND e.project=?2 AND e.policy_sha=?3",rusqlite::params![id,project,sha],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 let v:Value=serde_json::from_str(&record).map_err(e)?;
 if hash(body.as_bytes())!=sha||state!="VERIFIED"||v["state"]!="VERIFIED"||v["id"]!=id||v["result"]["verified"]!="signed_delegated_project_enrollment"||v["result"]["policy_sha256"]!=sha||p.project!=project||pending.is_some()||revoked!=0{return Err("native enrollment not verified".into())}
 let(adapter,checkout,_,target)=registration_target(project)?;
 if p.adapter!=adapter||p.target_identity_sha256!=target||public_pin(&key_path(project,false)?)?!=p.attestor_public_key_pem{return Err("enrolled local configuration mismatch".into())}
 let config=AttestorConfig{policy:p,checkout};let data=serde_json::to_vec(&config).map_err(e)?;
 let root=Path::new(ROOT);dir(root,false)?;let policies=root.join("policies");dir(&policies,true)?;
 let path=policies.join(format!("{project}.json"));
 if path.exists(){
  let old=read(&path,65536,true)?;if old==data{return Ok(json!({"state":"PROJECT_CONFIG_ALREADY_VERIFIED","project":project,"policy_sha256":sha}))}
  let previous:AttestorConfig=serde_json::from_slice(&old).map_err(e)?;let prior_sha=hash(&serde_json::to_vec(&previous.policy).map_err(e)?);
  let n:u64=db.query_row("SELECT count(*) FROM unified_release_policy_history WHERE project=?1 AND sha=?2",rusqlite::params![project,prior_sha],|x|x.get(0)).map_err(e)?;
  if n!=1||previous.checkout!=config.checkout{return Err("existing project configuration is not verified history".into())}
  let tmp=scratch(&policies)?;let st=tmp.0.join("next.json");put(&st,&data)?;
  if read(&path,65536,true)?!=old{return Err("existing config changed".into())}
  fs::rename(st,&path).map_err(e)?;
 }else{put(&path,&data)?}
 File::open(&policies).and_then(|f|f.sync_all()).map_err(e)?;
 if read(&path,65536,true)?!=data{return Err("project config readback failed".into())}
 Ok(json!({"state":"PROJECT_CONFIG_PUBLISHED","project":project,"policy_sha256":sha,"native_enrollment_receipt":id}))
}
fn query(a:&[String])->R<CiQuery>{if a.len()!=6{return Err("audit-ci requires REPO REF SHA RUN ATTEMPT WORKFLOW".into())}Ok(CiQuery{repository:a[0].clone(),source_ref:a[1].clone(),source_sha:a[2].clone(),run_id:a[3].parse().map_err(e)?,run_attempt:a[4].parse().map_err(e)?,workflow_path:a[5].clone()})}
fn run()->R<()>{let a=std::env::args().skip(1).collect::<Vec<_>>();match a.first().map(String::as_str){
 Some("enrollment-prepare") if a.len()==11=>{let q=query(&a[3..9])?;let max=a[10].parse().map_err(e)?;println!("{}",enrollment_prepare(&a[1],&a[2],&q,&a[9],max)?);},
 Some("enrollment-publish") if a.len()==3=>println!("{}",enrollment_publish(&a[1],&a[2])?),
 Some("dual-tv-combined-review") if a.len()==1=>println!("{}",dual_tv_combined_review()?),
 Some("dual-tv-combined-policy-preview") if a.len()==1=>println!("{}",dual_tv_combined_policy_preview()?),
 Some("dual-tv-combined-policy-publish") if a.len()==1=>println!("{}",dual_tv_combined_policy_publish()?),
 Some("dual-tv-second-policy-preview") if a.len()==1=>println!("{}",dual_tv_successor_policy_preview()?),
 Some("dual-tv-second-policy-publish") if a.len()==1=>println!("{}",dual_tv_successor_policy_publish()?),
 Some("vu3-observe") if a.len()==1=>println!("{}",vu3_observe()?),
 Some("audit-ci")=>{let q=query(&a[1..])?;println!("{}",ci_query(&q)?);},
 Some("prepare-key") if a.len()==2=>{let p=key_path(&a[1],true)?;println!("{}",json!({"project":a[1],"attestor_public_key_pem":public_pin(&p)?,"state":"PUBLIC_ATTESTOR_PIN_PREPARED","authority_enrolled":false}));},
 Some("prepare") if a.len()==11=>{let q=query(&a[4..10])?;let n=a[3].parse().map_err(e)?;println!("{}",prepare(&a[1],&a[2],n,&q,&a[10])?);},
 Some("attest") if a.len()==12=>{let q=query(&a[4..10])?;let n=a[3].parse().map_err(e)?;println!("{}",attest(&a[1],&a[2],n,&q,&a[10],&a[11])?);},
 Some("--help")=>println!("unified_release_attestor dual-tv-combined-review | dual-tv-combined-policy-preview | dual-tv-combined-policy-publish | enrollment-prepare PROJECT ID REPO REF SHA RUN ATTEMPT WORKFLOW PREDECESSOR MAX_RELEASES | enrollment-publish PROJECT ID | vu3-observe | audit-ci REPO REF SHA RUN ATTEMPT WORKFLOW | prepare-key PROJECT | prepare PROJECT REQUEST_ID SEQUENCE REPO REF SHA RUN ATTEMPT WORKFLOW PREDECESSOR | attest PROJECT REQUEST_ID SEQUENCE REPO REF SHA RUN ATTEMPT WORKFLOW MANIFEST PREDECESSOR. No deployment or generic signing."),
 _=>return Err("exact typed operation required; use --help".into())}Ok(())}
fn main(){if let Err(err)=run(){eprintln!("UNIFIED_ATTESTOR_STOPPED: {err}");std::process::exit(1)}}
#[cfg(test)]
mod tests{use super::*;
 fn fixture()->(CiQuery,Value,Value){let q=CiQuery{repository:"owner/repo".into(),source_ref:"refs/heads/development/release".into(),source_sha:"a".repeat(40),run_id:12,run_attempt:2,workflow_path:".github/workflows/test.yml".into()};let r=json!({"id":12,"run_attempt":2,"head_sha":q.source_sha,"head_branch":"development/release","path":q.workflow_path,"repository":q.repository,"head_repository":q.repository,"status":"completed","conclusion":"success","event":"pull_request"});let h=json!({"ref":q.source_ref,"object_type":"commit","sha":q.source_sha});(q,r,h)}
 #[test]fn actual_result_must_bind_source_run_ref_workflow(){let(q,mut r,h)=fixture();assert!(check_ci_fields(&q,&r,&h).is_ok());r["run_attempt"]=1.into();assert!(check_ci_fields(&q,&r,&h).is_err());}
 #[test]fn refuse_failed_fork_or_stale_head(){let(q,mut r,mut h)=fixture();r["conclusion"]="failure".into();assert!(check_ci_fields(&q,&r,&h).is_err());r["conclusion"]="success".into();r["head_repository"]="fork/repo".into();assert!(check_ci_fields(&q,&r,&h).is_err());r["head_repository"]=q.repository.clone().into();h["sha"]="b".repeat(40).into();assert!(check_ci_fields(&q,&r,&h).is_err());}
 #[test]fn dual_tv_cannot_use_generic_adapter(){assert_eq!(DUAL_TV_PROJECT,"dual-tv-gateway");assert_ne!(DUAL_TV_PREDECESSOR_SHA,DUAL_TV_RELEASE_SHA);assert!(!reference("refs/heads/../evil"));}
 #[test]fn noncanonical_repo_workflow_ref_refused(){assert!(!repo("owner/repo?token=x"));assert!(!reference("refs/heads/../bad"));assert!(!workflow(".github/workflows/../a.yml"));assert!(reference("refs/heads/development/release"));}
 #[test]fn dual_tv_second_attestor_exact_relation(){
  assert!(dual_tv_second_relation(2,DUAL_TV_SECOND_SOURCE,DUAL_TV_RELEASE_SHA));
  assert!(!dual_tv_second_relation(1,DUAL_TV_SECOND_SOURCE,DUAL_TV_RELEASE_SHA));
  assert!(!dual_tv_second_relation(2,&"a".repeat(40),DUAL_TV_RELEASE_SHA));
  assert!(!dual_tv_second_relation(2,DUAL_TV_SECOND_SOURCE,DUAL_TV_PREDECESSOR_SHA));
 }


 #[test]fn combined_pair_never_treats_partial_install_as_success(){
  assert_eq!(dual_tv_pair_state(DUAL_TV_RELEASE_SHA,DUAL_TV_BF1_SHA,DUAL_TV_VU3_SHA).unwrap(),"EXACT_PREDECESSORS");
  assert_eq!(dual_tv_pair_state(DUAL_TV_COMBINED_LISTENER,DUAL_TV_BF1_SHA,DUAL_TV_COMBINED_VU3).unwrap(),"CANDIDATE_PAIR_STATUS_ONLY");
  assert_eq!(dual_tv_pair_state(DUAL_TV_COMBINED_LISTENER,DUAL_TV_BF1_SHA,DUAL_TV_VU3_SHA).unwrap(),"PARTIAL_PAIR_STATUS_ONLY");
  assert_eq!(dual_tv_pair_state(DUAL_TV_RELEASE_SHA,DUAL_TV_BF1_SHA,DUAL_TV_COMBINED_VU3).unwrap(),"PARTIAL_PAIR_STATUS_ONLY");
  assert!(dual_tv_pair_state(DUAL_TV_RELEASE_SHA,DUAL_TV_COMBINED_VU3,DUAL_TV_VU3_SHA).is_err());
  assert!(dual_tv_pair_state(DUAL_TV_SECOND_SHA,DUAL_TV_BF1_SHA,DUAL_TV_VU3_SHA).is_err());
  assert_ne!(dual_tv_pair_identity_for(DUAL_TV_VU3_SHA),dual_tv_pair_identity_for(DUAL_TV_COMBINED_VU3));
 }
 #[test]fn combined_review_manifest_exact_only(){
  let m=json!({"kind":"DUAL_TV_CANDIDATE_ONLY_UNSIGNED","revision":DUAL_TV_COMBINED_SOURCE,"listener_sha256":DUAL_TV_COMBINED_LISTENER,"listener_predecessor_sha256":DUAL_TV_RELEASE_SHA,"prior_bf1_candidate_sha256":DUAL_TV_SECOND_SHA,"prior_bf1_candidate_manifest_sha256":DUAL_TV_SECOND_STAGE_MANIFEST,"bf1_controller_unchanged_sha256":DUAL_TV_BF1_SHA,"vu3_controller_predecessor_sha256":DUAL_TV_VU3_SHA,"vu3_controller_candidate_sha256":DUAL_TV_COMBINED_VU3,"tv_registry_sha256":DUAL_TV_TOOLS_SHA,"sculta_registry_sha256":DUAL_TV_COMBINED_SCULTA,"activation":"NOT_AUTHORIZED","live_qualification":"PENDING_NATIVE_PROOT_AND_VU3_FOREGROUND"});
  assert!(dual_tv_combined_manifest_fields(&m));
  for key in m.as_object().unwrap().keys(){let mut wrong=m.clone();wrong[key.as_str()]=json!("changed");assert!(!dual_tv_combined_manifest_fields(&wrong));}
 }
}
