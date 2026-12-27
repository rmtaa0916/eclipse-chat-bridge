//! Owner-local artifact-only installation, Exact signed owner review and atomic successor commit.
//! Exact current signed authority and all durable execution state remain unchanged.
use crate::{production_controller::{self,WorkerPaths},production_review::{LocalReviewRoutes,RootPolicy},global_admission::{HistoryBinding,Scope},protocol::Protocol,production_drain::DrainGuard,production_interlock::{self,Interlock},https_ingress::{self,Ingress},tunnel_discovery_state,approved_runner::unix_now};
#[path="core_artifact_successor_verify.rs"] mod successor;
#[path="standing_artifact_release.rs"] mod standing_release;
#[path="core_maintenance.rs"] pub mod maintenance;
use successor::{Authority,ArtifactIdentity,Observed};
use crate::runtime_profile::profile_timestamp_rebind as profile_rebind;
use serde_json::{Value,json};use serde::{Serialize,Deserialize};use ring::{signature::{Ed25519KeyPair,UnparsedPublicKey,ED25519,KeyPair},rand::{SecureRandom,SystemRandom}};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};
type R<T>=Result<T,String>;
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(v:&str,n:usize)->bool{v.len()==n&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn safe_path(p:&Path)->bool{p.is_absolute()&&p.to_str().is_some_and(|s|s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/_.-".contains(&b)))&&p.components().all(|c|matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_)))}
fn same(a:&Metadata,b:&Metadata)->bool{(a.uid(),a.mode(),a.dev(),a.ino(),a.nlink(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.uid(),b.mode(),b.dev(),b.ino(),b.nlink(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec())}
fn pinned(path:&Path,cap:u64,keep:bool)->R<(String,Vec<u8>)>{pinned_mode(path,cap,keep,0o700)}
fn pinned_mode(path:&Path,cap:u64,keep:bool,mode:u32)->R<(String,Vec<u8>)>{
 if !safe_path(path)||path.canonicalize().map_err(|_|"Artifact canonical path refused")?!=path{return Err("Artifact path refused".into())}
 let m=fs::symlink_metadata(path).map_err(|_|"Artifact metadata unavailable")?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=mode||m.nlink()!=1||m.len()==0||m.len()>cap{return Err("Artifact owner700 identity refused".into())}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|"Artifact open refused")?;
 if !same(&m,&f.metadata().map_err(|_|"Artifact descriptor unavailable")?){return Err("Artifact descriptor differs".into())}
 let mut h=Sha256::new();let mut raw=Vec::new();let mut buf=[0u8;32768];let mut total=0u64;
 loop{let n=f.read(&mut buf).map_err(|_|"Artifact read refused")?;if n==0{break}total+=n as u64;if total>m.len(){return Err("Artifact changed length".into())}h.update(&buf[..n]);if keep{raw.extend_from_slice(&buf[..n]);}}
 if total!=m.len()||!same(&m,&f.metadata().map_err(|_|"Artifact descriptor unavailable")?)||!same(&m,&fs::symlink_metadata(path).map_err(|_|"Artifact path changed")?)||path.canonicalize().map_err(|_|"Artifact path changed")?!=path{return Err("Artifact changed during verification".into())}
 Ok((format!("{:x}",h.finalize()),raw))
}
fn private(path:&Path,cap:u64)->R<Vec<u8>>{tunnel_discovery_state::read_private(path,cap.try_into().map_err(|_|"Private bound refused")?).map_err(|_|format!("Private evidence unavailable: {}",path.file_name().and_then(|v|v.to_str()).unwrap_or("record")))}
fn canonical(path:&Path,cap:u64)->R<(Value,String,usize)>{
 let raw=private(path,cap)?;let v:Value=serde_json::from_slice(&raw).map_err(|_|"Evidence JSON invalid")?;if serde_json::to_vec(&v).map_err(|_|"Evidence encoding refused")?!=raw{return Err("Evidence not canonical".into())}Ok((v,hash(&raw),raw.len()))
}
fn field<'a>(v:&'a Value,k:&str)->R<&'a str>{v[k].as_str().ok_or_else(||format!("Missing exact evidence field {k}"))}
fn path_field(v:&Value,k:&str)->R<PathBuf>{let p=PathBuf::from(field(v,k)?);if !safe_path(&p){return Err(format!("Evidence path refused: {k}"))}Ok(p)}
fn create(path:&Path,raw:&[u8],mode:u32)->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Existing artifact retained; no overwrite")?;f.write_all(raw).and_then(|_|f.sync_all()).map_err(|_|"Artifact write refused".into())
}
fn sync_dir(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(|_|"Directory sync refused".into())}
fn absent(p:&Path)->bool{matches!(fs::symlink_metadata(p),Err(e)if e.kind()==io::ErrorKind::NotFound)}
fn launcher_binary(raw:&[u8])->R<PathBuf>{
 let text=std::str::from_utf8(raw).map_err(|_|"Launcher invalid")?;let names=text.lines().filter_map(|l|l.strip_prefix("B=")).collect::<Vec<_>>();
 if names.len()!=1{return Err("Exact launcher B assignment required".into())}let p=PathBuf::from(names[0]);if !safe_path(&p)||p.file_name().and_then(|f|f.to_str())!=Some("production_bridge_visual"){return Err("Launcher binary path invalid".into())}Ok(p)
}
fn assignment(raw:&str,key:&str)->R<String>{
 let prefix=format!("{key}=");let vals=raw.lines().filter_map(|l|l.strip_prefix(&prefix)).collect::<Vec<_>>();if vals.len()!=1||!safe_path(Path::new(vals[0])){return Err("Exact launcher path assignment required".into())}Ok(vals[0].into())
}
/// Literal expansion of only the canonical signed launcher template; never shell evaluation.
fn parsed_launcher_args(raw:&[u8],history_sha:&str,fence_sha:&str)->R<(Vec<String>,Vec<String>)>{
 let text=std::str::from_utf8(raw).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let w=assignment(text,"W")?;let h=assignment(text,"H")?;
 let run=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" resume-generation ")).collect::<Vec<_>>();
 let status=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" status-watch-generation ")).collect::<Vec<_>>();
 if run.len()!=1||status.len()!=1{return Err("Exact signed launcher resume/status lines missing".into())}
 let parse=|s:&str|->R<Vec<String>>{let mut out=vec!["review-generation".into()];for token in s.split_ascii_whitespace(){let literal=if token.starts_with('"')&&token.ends_with('"')&&token.len()>2{&token[1..token.len()-1]}else{token};let v=match literal{"$W"=>w.clone(),"$H"=>h.clone(),"$HASH"=>history_sha.into(),"$M"=>fence_sha.into(),v if v.starts_with("$C/")=>format!("{c}/{}", &v[3..]),v=>v.into()};if v.contains('$')||v.contains('"')||v.bytes().any(|b|!b.is_ascii_alphanumeric()&&!b"/_.-".contains(&b)){return Err("Unexpected signed launcher argument".into())}out.push(v)}Ok(out)};
 let res=parse(run[0])?;let stat=parse(status[0])?;
 if stat.len()!=19||res.len()<19||res[..19]!=stat[..]{return Err("Signed launcher resume/status scope differs".into())}
 if res.len()>19&&(res.len()!=26||res[19]!="--native-fs"||res[23]!="--capability-policy"){return Err("Unexpected native capability flags".into())}
 Ok((stat,res))
}
fn review_args(raw:&[u8],history_sha:&str,fence_sha:&str)->R<Vec<String>>{Ok(parsed_launcher_args(raw,history_sha,fence_sha)?.0)}
struct Lock{file:File,path:PathBuf,stamp:Metadata}
impl Lock{fn take(path:&Path,devino:Option<(u64,u64)>)->R<Self>{
 let m=fs::symlink_metadata(path).map_err(|_|"Existing native lock unavailable")?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o600||path.canonicalize().map_err(|_|"Lock canonical path unavailable")?!=path||devino.is_some_and(|v|v!=(m.dev(),m.ino())){return Err("Native lock identity refused".into())}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Native lock open refused")?;
 if !same(&m,&f.metadata().map_err(|_|"Native lock descriptor unavailable")?)||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("Native worker/cutover not idle".into())}Ok(Self{file:f,path:path.into(),stamp:m})
 }fn check(&self)->R<()>{if !same(&self.stamp,&self.file.metadata().map_err(|_|"Native lock changed")?)||!same(&self.stamp,&fs::symlink_metadata(&self.path).map_err(|_|"Native lock changed")?){return Err("Native lock identity changed".into())}Ok(())}}

fn req(v:&Value,k:&str)->R<u64>{v[k].as_u64().filter(|n|*n>0).ok_or_else(||format!("Missing exact {k}"))}
fn same_field(a:&Value,b:&Value,k:&str)->R<()>{
 if !a.get(k).is_some_and(|x|b.get(k)==Some(x)){return Err(format!("Signed evidence differs: {k}"))}Ok(())
}
fn raw_json(path:&Path,cap:u64)->R<(Value,Vec<u8>)>{
 let raw=private(path,cap)?;let v=serde_json::from_slice(&raw).map_err(|_|"Evidence JSON invalid")?;Ok((v,raw))
}
fn native_active(review:&Value,commit:&Value,stage:&Path)->R<String>{
 let p=&review["v3_plan"];let cb=&commit["body"];let ph=hash(&serde_json::to_vec(p).map_err(|_|"V3 plan encode refused")?);
 if cb["v3_plan_sha256"]!=ph||review["v3_plan_sha256"]!=ph||path_field(p,"activation_commit_path")?!=stage.join("activation-commit.json"){return Err("Signed V3 plan refused".into())}
 let release=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release");
 let token=field(p,"new_deployment")?;let prior=field(p,"old_deployment")?;if !hex(token,64)||!hex(prior,64)||token==prior{return Err("V3 deployment identity refused".into())}
 let dp=release.join(format!("deployment-{token}"));let rp=dp.join("rebind-receipt.json");
 if path_field(p,"native_receipt_path")?!=rp||path_field(p,"native_pending_path")?!=release.join("rebind-pending")||!absent(&release.join("rebind-pending")){return Err("Active V3 deployment or pending state refused".into())}
 let (plan,plan_raw)=raw_json(&dp.join("rebind-plan.json"),128*1024)?;let plan_sha=hash(&plan_raw);
 for k in ["old_deployment","new_deployment","old_config_path","old_config_sha256","new_config_path","new_config_sha256","candidate_binary_path","candidate_binary_sha256","activation_commit_path","new_setup_path","new_marker_path","native_pending_path","native_receipt_path","old_run_sha256","new_run_sha256","worker_lock_path","native_lock_path","worker_lock_dev","worker_lock_ino","native_helper_sha256","managed_old_launcher_sha256"]{same_field(p,&plan,k)?}
 let plan_path=path_field(&plan,"v3_plan_path")?;
 if hash(&private(&plan_path,128*1024)?)!=ph||plan["v3_plan_sha256"]!=ph||path_field(&plan,"approval_path")?!=stage.join("activation-review.approved.json")||path_field(&plan,"review_path")?!=stage.join("activation-review.unapproved.json"){return Err("Native plan witness refused".into())}
 let (receipt,receipt_raw)=raw_json(&rp,128*1024)?;
 // This is the retained, transaction-bound staged receipt, *not* a live
 // publication receipt. Pending must now be absent and the active run exact.
 let pending=format!("schema=1\nold_deployment={prior}\nnew_deployment={token}\nv3_plan_sha256={ph}\nnative_plan_sha256={plan_sha}\n");
 if receipt["schema_version"]!=1||receipt["state"]!="v3-staged"||receipt["native_plan_sha256"]!=plan_sha||receipt["native_pending_sha256"]!=hash(pending.as_bytes())||receipt["v3_plan_sha256"]!=ph||path_field(&receipt,"v3_plan_path")?!=plan_path||path_field(&receipt,"approval_path")?!=stage.join("activation-review.approved.json")||receipt["approval_sha256"]!=cb["approval_sha256"]{return Err("Retained native rebind receipt refused".into())}
 for k in ["old_deployment","new_deployment","old_config_path","old_config_sha256","new_config_path","new_config_sha256","candidate_binary_path","candidate_binary_sha256","activation_commit_path","native_pending_path","old_run_sha256","new_run_sha256","worker_lock_path","worker_lock_dev","worker_lock_ino","managed_old_launcher_sha256"]{same_field(p,&receipt,k)?}
 for (path_key,commit_key,receipt_key) in [("new_config_path","v3_config_sha256","new_config_sha256"),("new_setup_path","generation_setup_sha256","new_setup_sha256"),("new_marker_path","v3_marker_sha256","new_marker_sha256")]{
  let d=hash(&private(&path_field(p,path_key)?,256*1024)?);
  if cb[commit_key]!=d||receipt[receipt_key]!=d{return Err("Active signed V3 config/setup/marker differs".into())}
 }
 let active=Path::new("/data/data/com.termux/files/home/.eclipse-services/eclipse-execution/run");
 let (active_sha,active_raw)=pinned(active,32768,true)?;
 let (new_sha,new_raw)=pinned(&dp.join("new-run"),32768,true)?;
 if p["new_run_sha256"]!=active_sha||active_sha!=new_sha||active_raw!=new_raw{return Err("Active V3 entrypoint differs".into())}

 let wp=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock");
 let wm=fs::symlink_metadata(wp).map_err(|_|"Native worker lock unavailable")?;
 if path_field(p,"worker_lock_path")?!=wp||!wm.is_file()||wm.nlink()!=1||wm.mode()&0o7777!=0o600||wm.uid()!=unsafe{libc::geteuid()}||(wm.dev(),wm.ino())!=(req(p,"worker_lock_dev")?,req(p,"worker_lock_ino")?){return Err("Native worker identity changed".into())}
 let native_helper_sha=pinned(&release.join("github_v3_release"),512*1024*1024,false)?.0;
 if p["native_helper_sha256"]!=native_helper_sha{return Err("Native helper differs from signed deployment; reviewed maintenance adapter needed".into())}
 if pinned(&path_field(p,"candidate_binary_path")?,512*1024*1024,false)?.0!=field(p,"candidate_binary_sha256")?{return Err("Signed native candidate changed".into())}
 let snapshot=json!({"plan_sha256":plan_sha,"v3_plan_sha256":ph,"receipt_sha256":hash(&receipt_raw),"active_run_sha256":active_sha,"native_helper_sha256":native_helper_sha,"config_sha256":cb["v3_config_sha256"],"setup_sha256":cb["generation_setup_sha256"],"marker_sha256":cb["v3_marker_sha256"],"pending_absent":true,"worker_lock_dev":p["worker_lock_dev"],"worker_lock_ino":p["worker_lock_ino"]});
 Ok(hash(&serde_json::to_vec(&snapshot).map_err(|_|"Native evidence encode refused")?))
}
fn owner_confirm(expected:&str)->R<bool>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local TTY required".into())}
 let mut tty=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/dev/tty").map_err(|_|"Owner terminal unavailable")?;if !tty.is_terminal(){return Err("Owner local TTY required".into())}
 let fd=tty.as_raw_fd();let poll=|ms|{let mut p=libc::pollfd{fd,events:libc::POLLIN,revents:0};let n=unsafe{libc::poll(&mut p,1,ms)};if n<0{Err("Owner terminal unavailable")}else{Ok(n>0)}};
 if poll(0)?&&unsafe{libc::tcflush(fd,libc::TCIFLUSH)}!=0{return Err("Cannot clear prior owner input".into())}
 write!(tty,"\nType this exact confirmation (Enter cancels; 120 seconds):\n{expected}\n> ").and_then(|_|tty.flush()).map_err(|_|"Owner terminal unavailable")?;
 if !poll(120_000)?{return Ok(false)}
 let mut b=[0;192];let n=tty.read(&mut b).map_err(|_|"Owner terminal unavailable")?;if n==0||n==192||poll(120)?{return Ok(false)}
 let line=std::str::from_utf8(&b[..n]).map_err(|_|"Owner terminal input refused")?;let Some(line)=line.strip_suffix('\n').or_else(||line.strip_suffix('\r'))else{return Ok(false)};let mut line=line.trim_matches([' ','\t','\r']);
 if line.starts_with("\x1b[200~")||line.ends_with("\x1b[201~"){let Some(v)=line.strip_prefix("\x1b[200~").and_then(|v|v.strip_suffix("\x1b[201~"))else{return Ok(false)};line=v.trim_matches([' ','\t']);}Ok(line==expected)
}
fn measure_authority(args:&[String],review:&Value,commit:&Value,setup:&Value,setup_raw:&[u8],native_sha:String)->R<Authority>{
 let cb=&commit["body"];
 let transport=&setup["scope"];let registered=&transport["registered_only"];let input=&review["generation_review"]["native_generation_input"];
 let native_policy=path_field(input,"native_policy_path")?;let (_,native_policy_raw)=raw_json(&native_policy,128*1024)?;
 let native_policy_sha=hash(&native_policy_raw);if input["native_policy_sha256"]!=native_policy_sha{return Err("Native owner policy differs".into())}
 let cap_path=path_field(input,"capability_policy_path")?;let(cap,cap_raw)=raw_json(&cap_path,128*1024)?;let cap_sha=hash(&cap_raw);
 if input["capability_policy_sha256"]!=cap_sha||registered["capability_scope"]["policy_digest"]!=cap_sha{return Err("Capability policy differs".into())}
 let(reg,reg_raw)=raw_json(Path::new(&args[17]),128*1024)?;let reg_sha=hash(&reg_raw);
 if registered["registry_digest"]!=reg_sha{return Err("Registry differs".into())}
 let native_json:Value=serde_json::from_slice(&native_policy_raw).map_err(|_|"Native policy invalid")?;
 let profile_parent=Path::new(&args[10]);let mut profile=Vec::new();
 for provider in ["chatgpt","gemini"]{let root=profile_parent.join(format!("rust-runtime-{provider}"));for f in ["profile.json","identity"]{profile.push(hash(&private(&root.join(f),256*1024)?));}}
 let profile_parent_sha=hash(&serde_json::to_vec(&(profile_parent,profile)).map_err(|_|"Profile parent evidence invalid")?);
 let standing=setup["transport_renewal"]["body"]["standing_expires_at"].as_u64().or_else(||transport["expires_at"].as_u64()).ok_or("Standing expiry unavailable")?;
 let authority=Authority{scope_digest:field(&setup,"transport_scope_digest")?.into(),server_public_key:field(&setup,"server_public_key")?.into(),client_pins_sha256:successor::client_pins_digest(transport).map_err(|e|format!("Client pins refused: {e:?}"))?,
 root_policy_sha256:field(transport,"root_policy_digest")?.into(),registry_sha256:reg_sha,capability_policy_sha256:cap_sha,native_policy_sha256:native_policy_sha,routes_sha256:field(transport,"route_digest")?.into(),profile_parent_sha256:profile_parent_sha,ingress_setup_sha256:hash(setup_raw),
 v3_config_sha256:field(cb,"v3_config_sha256")?.into(),v3_marker_sha256:field(cb,"v3_marker_sha256")?.into(),v3_plan_sha256:field(cb,"v3_plan_sha256")?.into(),native_v3_state_sha256:native_sha,
 standing_expires_at:standing,transport_lease_expires_at:req(transport,"expires_at")?,registry_expires_at:req(&reg,"expires_at")?,capability_expires_at:req(&cap,"expires_at")?,native_policy_expires_at:req(&native_json,"expires_at")?};
 Ok(authority)
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRecord{review:successor::SignedReview,commit:successor::SignedCommit}
fn signed<T:Serialize>(key:&Ed25519KeyPair,domain:&str,body:&T)->R<String>{
 let raw=serde_json::to_vec(body).map_err(|_|"Signed successor body encode refused")?;
 if raw.len()>16*1024{return Err("Signed successor body exceeds bound".into())}
 let mut m=domain.as_bytes().to_vec();m.push(b'\n');m.extend(raw);m.push(b'\n');
 Ok(key.sign(&m).as_ref().iter().map(|b|format!("{b:02x}")).collect())
}

const MAX_CHAIN:u64=32;
fn record_path(stage:&Path,seq:u64)->PathBuf{if seq==1{stage.join("direct-core-install.json")}else{stage.join(format!("direct-core-install-{seq}.json"))}}
fn build_path(stage:&Path,seq:u64)->PathBuf{if seq==1{stage.join("direct-core-install.build-receipt")}else{stage.join(format!("direct-core-install-{seq}.build-receipt"))}}
fn archive_path(stage:&Path,seq:u64)->PathBuf{stage.join(format!("direct-core-install-{seq}.launcher"))}
fn profile_rebind_path(stage:&Path,seq:u64)->PathBuf{stage.join(format!("profile-timestamp-rebind-{seq}.json"))}
fn pending_proof(stage:&Path,seq:u64)->PathBuf{if seq==1{stage.join("direct-core-install.pending")}else{stage.join(format!("direct-core-install-{seq}.pending"))}}
fn pending_launcher(active:&Path,seq:u64)->PathBuf{if seq==1{active.with_file_name("bridge-launch.direct-install.pending")}else{active.with_file_name(format!("bridge-launch.direct-install-{seq}.pending"))}}
fn chain_tail(stage:&Path)->R<u64>{
 let mut tail=0;let mut gap=false;
 for seq in 1..=MAX_CHAIN{
  if absent(&record_path(stage,seq)){gap=true;}else{if gap{return Err("Direct core successor chain gap".into())}tail=seq;}
 }
 // Refuse stray numbered record names, including beyond the bounded chain.
 for e in fs::read_dir(stage).map_err(|_|"Successor stage inventory unavailable")?{
  let e=e.map_err(|_|"Successor stage inventory unavailable")?;
  let name=e.file_name();let name=name.to_str().ok_or("Successor stage filename refused")?;
  if let Some(n)=name.strip_prefix("direct-core-install-").and_then(|s|s.strip_suffix(".json")){
   // Recovery attestations are separate from signed successor records.
   if let Some((n,digest))=n.split_once(".recovery-"){
    let seq=n.parse::<u64>().map_err(|_|"Recovery sequence refused")?;
    if seq==0||seq>tail||seq.to_string()!=n||!hex(digest,64){return Err("Recovery sequence not retained".into())}
   }else{
    let seq=n.parse::<u64>().map_err(|_|"Successor sequence name refused")?;
    if seq<2||seq>tail||seq.to_string()!=n{return Err("Unexpected successor sequence".into())}
   }
  }
 }
 Ok(tail)
}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPlan{schema_version:u32,sequence:u64,record_sha256:String,attempt_id:String,prior_artifact:ArtifactIdentity,candidate_artifact:ArtifactIdentity,authority_sha256:String,build_receipt_sha256:String,history_sha256:String,ledger_sha256:String,quiescence_sha256:String,approved_at:u64,expires_at:u64}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBody{plan:RecoveryPlan,committed_at:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRecovery{body:RecoveryBody,signature:String}
const RECOVERY_DOMAIN:&str="ECLIPSE_CORE_ARTIFACT_SUCCESSOR_RECOVERY_V1";
fn authority_expiry(a:&Authority)->u64{a.standing_expires_at.min(a.transport_lease_expires_at).min(a.registry_expires_at).min(a.capability_expires_at).min(a.native_policy_expires_at)}
fn rebind_anchor(args:&[String],activation_sha:&str,authority:&Authority)->profile_rebind::Anchor{
 profile_rebind::Anchor{activation_commit_sha256:activation_sha.into(),generation_manifest_sha256:args[14].clone(),scope_digest:authority.scope_digest.clone(),history_sha256:args[5].clone(),profile_parent_sha256:authority.profile_parent_sha256.clone(),profile_parent:PathBuf::from(&args[10]),server_public_key:authority.server_public_key.clone(),existing_expires_at:authority_expiry(authority)}
}
fn authority_hash(a:&Authority)->R<String>{Ok(hash(&serde_json::to_vec(a).map_err(|_|"Authority digest refused")?))}
fn decode<const N:usize>(s:&str)->R<[u8;N]>{
 if !hex(s,N*2){return Err("Signature digest encoding refused".into())}
 let mut out=[0;N];for(i,x)in out.iter_mut().enumerate(){*x=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_|"Signature digest encoding refused")?;}Ok(out)
}
fn recovery_inventory(stage:&Path,seq:u64)->R<Vec<PathBuf>>{
 let prefix=format!("direct-core-install-{seq}.recovery-");let mut out=Vec::new();
 for e in fs::read_dir(stage).map_err(|_|"Recovery inventory unavailable")?{
  let e=e.map_err(|_|"Recovery inventory unavailable")?;let nm=e.file_name();let nm=nm.to_str().ok_or("Recovery filename refused")?;
  if let Some(d)=nm.strip_prefix(&prefix).and_then(|s|s.strip_suffix(".json")){
   if !hex(d,64)||out.len()>=8{return Err("Recovery record bound refused".into())}out.push(e.path());
  }
 }
 Ok(out)
}
fn verify_recoveries(stage:&Path,seq:u64,head:&successor::ChainHead,prior:&ArtifactIdentity,observed:&Observed,record_time:u64,now:u64)->R<()>{
 let a=&observed.authority;
 for rp in recovery_inventory(stage,seq)?{
  let raw=private(&rp,16384)?;
  if rp.file_name().and_then(|x|x.to_str())!=Some(format!("direct-core-install-{seq}.recovery-{}.json",hash(&raw)).as_str()){return Err("Recovery record filename digest refused".into())}
  let signed:SignedRecovery=serde_json::from_slice(&raw).map_err(|_|"Recovery record invalid")?;
  if serde_json::to_vec(&signed).map_err(|_|"Recovery record encode refused")?!=raw{return Err("Noncanonical recovery record".into())}
  let p=&signed.body.plan;
  if p.schema_version!=1||p.sequence!=seq||p.record_sha256!=head.record_sha256()||p.prior_artifact!=*prior||p.candidate_artifact!=observed.candidate_artifact||p.authority_sha256!=authority_hash(a)?||p.build_receipt_sha256!=observed.candidate_build_sha256||p.history_sha256!=observed.history_sha256||
    !hex(&p.attempt_id,64)||!hex(&p.ledger_sha256,64)||!hex(&p.quiescence_sha256,64)||p.approved_at<record_time||p.expires_at<=p.approved_at||p.expires_at-p.approved_at>300||p.expires_at>authority_expiry(a)||signed.body.committed_at<p.approved_at||signed.body.committed_at>=p.expires_at||signed.body.committed_at>now{return Err("Recovery attestation scope/time differs".into())}
  let mut msg=RECOVERY_DOMAIN.as_bytes().to_vec();msg.push(b'\n');msg.extend(serde_json::to_vec(&signed.body).map_err(|_|"Recovery body encode refused")?);msg.push(b'\n');
  UnparsedPublicKey::new(&ED25519,decode::<32>(&a.server_public_key)?).verify(&msg,&decode::<64>(&signed.signature)?).map_err(|_|"Recovery signature refused")?;
 }
 Ok(())
}
struct ChainState{head:successor::ChainHead,authority:Authority,selected:ArtifactIdentity,selected_seq:u64,selected_raw:Vec<u8>,head_raw:Vec<u8>,interrupted:bool,selected_rebind:Option<profile_rebind::VerifiedCommittedReview>,heads:Vec<String>,standing_ids:std::collections::BTreeSet<String>}
fn exact_record(stage:&Path,seq:u64)->R<InstallRecord>{
 let raw=private(&record_path(stage,seq),32768)?;
 let r:InstallRecord=serde_json::from_slice(&raw).map_err(|_|"Successor record invalid")?;
 if serde_json::to_vec(&r).map_err(|_|"Record encoding refused")?!=raw||r.review.body.sequence!=seq||r.commit.body.sequence!=seq{return Err("Noncanonical or misnumbered successor record".into())}
 Ok(r)
}
/// Each retained record is verified against the actual immutable launcher,
/// executable and build receipt. The active launcher may be the immediately
/// preceding signed artifact only if an exact already-committed pending
/// launcher demonstrates the final switch did not complete. In that case
/// the prior artifact remains authorised, and explicit owner recovery is
/// required before activating the new artifact. No implicit rollback.
fn verify_chain(args:&[String])->R<ChainState>{
 if args.len()!=19{return Err("Exact generation arguments required".into())}
 let manifest=Path::new(&args[13]);let stage=manifest.parent().ok_or("Generation stage refused")?;
 for name in ["generation-artifact-recovery.json","generation-artifact-recovery-2.json"]{
  if !absent(&stage.join(name)){return Err("Original activation anchor required; separate historic repair adapter needed".into())}
 }
 let tail=chain_tail(stage)?;
 let(commit,commit_raw)=raw_json(&stage.join("activation-commit.json"),8192)?;
 let(_,approval_raw)=raw_json(&stage.join("activation-review.approved.json"),8192)?;
 let(review,review_raw)=raw_json(&stage.join("activation-review.unapproved.json"),65536)?;
 let(m,mraw)=raw_json(manifest,128*1024)?;let cb=&commit["body"];
 if hash(&mraw)!=args[14]||cb["generation_manifest_sha256"]!=args[14]||m["preview"]["history_digest"]!=args[5]{return Err("Original manifest/history refused".into())}
 let active=path_field(&review["generation_review"],"active_launcher")?;
 if active!=Path::new(&args[2]).parent().ok_or("Routes parent refused")?.join("bridge-launch.sh"){return Err("Exact active launcher path refused".into())}
 let(ol,original_raw)=pinned(&stage.join("bridge-launch.generation-final.sh"),32768,true)?;
 let ob=launcher_binary(&original_raw)?;let obh=pinned(&ob,512*1024*1024,false)?.0;
 if ob!=path_field(&review["generation_review"],"candidate_binary_path")?{return Err("Original core binary path differs".into())}
 let(al,active_raw)=pinned(&active,32768,true)?;
 let(setup,setup_raw)=raw_json(&Path::new(&args[12]).join("generation-public-setup.json"),128*1024)?;
 let native_sha=native_active(&review,&commit,stage)?;
 let authority=measure_authority(args,&review,&commit,&setup,&setup_raw,native_sha)?;
 let original_artifact=ArtifactIdentity{launcher_sha256:ol,binary_sha256:obh,source_sha:field(cb,"candidate_source_sha")?.into()};
 let mut head=successor::verified_anchor(&commit_raw,&approval_raw,&review_raw,&mraw,&setup_raw,&authority,&authority.server_public_key,&original_artifact).map_err(|e|format!("Original signed successor anchor refused: {e:?}"))?;
 let mut selected=if active_raw==original_raw{Some((0,original_artifact))}else{None};
 let mut head_raw=original_raw.clone();
 let profile_anchor=rebind_anchor(args,&hash(&commit_raw),&authority);
 let mut latest_rebind=None;let mut selected_rebind=None;
 let mut heads=vec![head.record_sha256().to_owned()];let mut standing_ids=std::collections::BTreeSet::new();
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 for seq in 1..=tail{
  let r=exact_record(stage,seq)?;
  let ap=archive_path(stage,seq);
  // Retained first-hop legacy deployments did not archive their active
  // launcher. Accept its exact active launcher only while it is the tail;
  // the following install archives it before any successor is published.
  let(lh,raw)=if absent(&ap){
   if seq!=tail{return Err("Intermediate successor launcher archive missing".into())}
   if al==r.review.body.candidate_artifact.launcher_sha256{(al.clone(),active_raw.clone())}else{pinned(&pending_launcher(&active,seq),32768,true)?}
  }else{pinned(&ap,32768,true)?};
  let b=launcher_binary(&raw)?;
  if crate::production_controller::artifact_repair_launcher(&original_raw,&b).map_err(|e|format!("Successor launcher refused: {e:?}"))?!=raw{return Err("Only exact signed binary path may change".into())}
  let art=ArtifactIdentity{launcher_sha256:lh,binary_sha256:pinned(&b,512*1024*1024,false)?.0,source_sha:r.review.body.candidate_artifact.source_sha.clone()};
  let br=private(&build_path(stage,seq),8192)?;let build:Value=serde_json::from_slice(&br).map_err(|_|"Archived build receipt invalid")?;
  if build["schema_version"]!=1||build["compiled"]!=true||build["source_sha"]!=art.source_sha||build["binary_sha256"]!=art.binary_sha256{return Err("Archived successor build receipt differs".into())}
  let observed=Observed{authority:authority.clone(),prior_artifact:head.artifact().clone(),candidate_artifact:art.clone(),candidate_build_sha256:hash(&br),quiescence_witness_sha256:r.review.body.quiescence_witness_sha256.clone(),history_sha256:args[5].clone(),ledger_sha256:r.review.body.ledger_sha256.clone()};
  let rv=serde_json::to_vec(&r.review).map_err(|_|"Review encode refused")?;let cv=serde_json::to_vec(&r.commit).map_err(|_|"Commit encode refused")?;
  if let Some(id)=standing_release::verify_archived(stage,&authority,&hash(&commit_raw),&args[14],&heads,head.record_sha256(),seq,&art,&br,r.review.body.approved_at,r.commit.body.committed_at)?{
   if !standing_ids.insert(id){return Err("Standing release request ID replay refused".into())}
  }
  let prior=head.artifact().clone();
  head=successor::verify_committed_successor(&head,&rv,&cv,&observed,now).map_err(|e|format!("Signed artifact successor {seq} refused: {e:?}"))?;
  verify_recoveries(stage,seq,&head,&prior,&observed,r.commit.body.committed_at,now)?;
  heads.push(head.record_sha256().to_owned());
  let sidecar=profile_rebind_path(stage,seq);
  match build.get("profile_rebind_review_sha256"){
   Some(value)=>{
    let expected=value.as_str().filter(|d|hex(d,64)).ok_or("Profile rebind build receipt digest refused")?;
    if build["original_build_receipt_sha256"].as_str().is_none_or(|d|!hex(d,64))||
       serde_json::to_vec(&build).map_err(|_|"Augmented build receipt encoding refused")?!=br{return Err("Noncanonical profile rebind build evidence".into())}
    let raw=private(&sidecar,2*1024*1024)?;
    let verified=profile_rebind::verify_committed_review(&raw,&profile_anchor,expected,r.review.body.approved_at,r.commit.body.committed_at)
      .map_err(|e|format!("Signed profile rebind successor {seq} refused: {e:?}"))?;
    latest_rebind=Some(verified);
   },
   None=>{if build.get("original_build_receipt_sha256").is_some()||!absent(&sidecar){return Err("Unbound profile rebind sidecar refused".into())}},
  }
  if active_raw==raw{selected=Some((seq,art));selected_rebind=latest_rebind.clone();}
  head_raw=raw;
 }
 let(selected_seq,selected)=selected.ok_or("Active launcher does not match a retained signed artifact")?;
 let interrupted=selected_seq!=tail;
 if interrupted{
  if selected_seq.checked_add(1)!=Some(tail)||pinned(&pending_launcher(&active,tail),32768,true)?.1!=head_raw||!absent(&pending_proof(stage,tail)){return Err("Active artifact is not exact retained predecessor of an interrupted switch".into())}
 }else if tail>0&&(!absent(&pending_launcher(&active,tail))||!absent(&pending_proof(stage,tail))){return Err("Ambiguous completed direct core switch".into())}
 Ok(ChainState{head,authority,selected,selected_seq,selected_raw:active_raw,head_raw,interrupted,selected_rebind,heads,standing_ids})
}
pub(crate) fn verify_committed_marker(args:&[String])->R<()>{
 profile_rebind::clear_standing().map_err(|_|"Standing profile refresh state refused")?;
 let state=verify_chain(args)?;
 if state.head.sequence()==0{return Err("Missing committed direct core record".into())}
 if state.interrupted{eprintln!("Direct core installation interrupted before launcher switch; exact previous signed artifact retained. Owner-local recovery required.");}
 // Only the selected committed launcher ancestry can supply an effective
 // execution identity. A standalone or pending sidecar is never consulted.
 if let Some(rebind)=state.selected_rebind.as_ref(){
  let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|_|"Profile rebind route refused")?;
  if routes.route_digest()!=state.authority.routes_sha256{return Err("Profile rebind route changed".into())}
  let n=unix_now().map_err(|_|"Clock unavailable")?;
  let ready=profile_rebind::activate_verified_review(rebind,routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini),n).map_err(|e|format!("Exact committed profile rebind refused: {e:?}"))?;
  let stage=Path::new(&args[13]).parent().ok_or("Profile refresh stage refused")?;
  match profile_rebind::activate_standing(stage,rebind,routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini),n){
   Ok(true)=>{if !ready{eprintln!("Signed timestamp refresh policy loaded; exact live measurement required before profile-bound execution.");}},
   Ok(false)=>{if !ready{eprintln!("Execution profile timestamp attestation no longer matches; affected requests remain blocked.");}},
   Err(e)=>{eprintln!("Standing timestamp refresh held: {e:?}. Existing exact profile approval unchanged.");}
  }
 }else{profile_rebind::clear_effective().map_err(|_|"Profile rebind state refused")?;}
 Ok(())
}
/// Owner-local signed Docs enrollment handoff. Parse only literal reviewed
/// launcher tokens, verify the selected committed artifact, then invoke its
/// exact local review command; no shell, replay, launch or policy mutation.
fn enroll_docs_chatgpt(stage:&Path)->R<()>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Exact owner local TTY required for Docs enrollment".into())}
 if !safe_path(stage)||stage.canonicalize().map_err(|_|"Stage refused")?!=stage{return Err("Exact private stage required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;
 if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage required".into())}
 let (commit,_)=raw_json(&stage.join("activation-commit.json"),8192)?;
 let (m,mraw)=raw_json(&stage.join("generation-manifest.json"),128*1024)?;
 let mh=hash(&mraw);if commit["body"]["generation_manifest_sha256"]!=mh{return Err("Exact signed generation manifest changed".into())}
 let (original_sha,original_raw)=pinned(&stage.join("bridge-launch.generation-final.sh"),32768,true)?;
 if commit["body"]["launcher_sha256"]!=original_sha{return Err("Original signed launcher changed".into())}
 let text=std::str::from_utf8(&original_raw).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let hs=field(&m["preview"],"history_digest")?;
 let fence=Path::new(&c).join("fence-manifest.json");let fs_sha=hash(&private(&fence,128*1024)?);
 let (args,resume)=parsed_launcher_args(&original_raw,hs,&fs_sha)?;
 if Path::new(&args[13])!=stage.join("generation-manifest.json")||args[14]!=mh||resume.len()!=26{return Err("Exact active capability launch arguments required".into())}
 let state=verify_chain(&args)?;
 if state.interrupted||state.head.sequence()==0||state.selected_rebind.is_none(){return Err("Finish signed profile rebind before Docs enrollment".into())}
 let active=Path::new(&c).join("bridge-launch.sh");
 let (active_sha,active_raw)=pinned(&active,32768,true)?;
 if active_raw!=state.selected_raw||active_sha!=state.selected.launcher_sha256{return Err("Active signed launcher changed".into())}
 let binary=launcher_binary(&active_raw)?;
 if pinned(&binary,512*1024*1024,false)?.0!=state.selected.binary_sha256{return Err("Active signed binary changed".into())}
 let (_,active_resume)=parsed_launcher_args(&active_raw,hs,&fs_sha)?;
 if active_resume!=resume{return Err("Active signed scope arguments changed".into())}
 let mut local=args;
 local.push("docs-enroll-chatgpt".into());local.extend(resume[19..].iter().cloned());
 let status=std::process::Command::new(&binary).args(&local).status().map_err(|_|"Exact local Docs review invocation failed")?;
 if !status.success(){return Err("Docs enrollment not completed; current signed generation retained".into())}
 Ok(())
}

fn current_installer_identity()->R<(String,String)>{
 let p=std::env::current_exe().map_err(|_|"Current maintenance helper identity refused")?.canonicalize().map_err(|_|"Current maintenance helper path refused")?;
 if p.file_name().and_then(|f|f.to_str())!=Some("core_artifact_install_preflight"){return Err("Exact enrolled maintenance helper basename required".into())}
 let sha=pinned(&p,512*1024*1024,false)?.0;Ok((p.to_str().ok_or("Maintenance helper path encoding refused")?.into(),sha))
}
fn standing_lock(stage:&Path,create_if_missing:bool)->R<Lock>{
 let p=stage.join(standing_release::LOCK_FILE);
 if create_if_missing&&absent(&p){create(&p,b"standing-core-release-lock-v1\n",0o600)?;sync_dir(stage)?}
 let lock=Lock::take(&p,None)?;
 if private(&p,128)?!=b"standing-core-release-lock-v1\n"{return Err("Standing release lock identity refused".into())}Ok(lock)
}
fn standing_context(stage:&Path)->R<(Vec<String>,ChainState,Ingress,String)>{
 if !safe_path(stage)||stage.canonicalize().map_err(|_|"Standing policy stage refused")?!=stage{return Err("Exact private stage required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;
 if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage required".into())}
 let(commit,commit_raw)=raw_json(&stage.join("activation-commit.json"),8192)?;
 let(m,mraw)=raw_json(&stage.join("generation-manifest.json"),128*1024)?;
 let mh=hash(&mraw);if commit["body"]["generation_manifest_sha256"]!=mh{return Err("Signed manifest differs".into())}
 let(ol,original)=pinned(&stage.join("bridge-launch.generation-final.sh"),32768,true)?;
 if commit["body"]["launcher_sha256"]!=ol{return Err("Original signed launcher differs".into())}
 let text=std::str::from_utf8(&original).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let hs=field(&m["preview"],"history_digest")?;
 let fence=Path::new(&c).join("fence-manifest.json");let fs_sha=hash(&private(&fence,128*1024)?);
 let mut args=review_args(&original,hs,&fs_sha)?;args[0]="resume-generation".into();
 if Path::new(&args[13])!=stage.join("generation-manifest.json")||args[14]!=mh{return Err("Standing policy stage differs".into())}
 let paths=WorkerPaths::under(Path::new(&args[1])).map_err(|_|"Worker paths refused")?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|_|"Routes refused")?;
 let roots=RootPolicy::load_private(Path::new(&args[3])).map_err(|_|"Roots refused")?;
 let history=HistoryBinding::new(Path::new(&args[4]),&args[5]).map_err(|_|"History refused")?;
 let scope=Scope::new(&args[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
 loop{
  match production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&roots,&args){
   Ok(_)=>break,
   Err(production_controller::Error::StorageBusy) if std::time::Instant::now()<deadline=>std::thread::sleep(std::time::Duration::from_millis(100)),
   Err(e)=>return Err(format!("Current signed generation refused: {e:?}")),
  }
 }
 let state=verify_chain(&args)?;if state.interrupted{return Err("Finish exact interrupted release recovery before standing enrollment".into())}
 let ingress=Ingress::open(Path::new(&args[12]),&routes,&roots).map_err(|_|"Active ingress refused")?;
 let live=ingress.registered_only_public_setup().map_err(|_|"Active signed setup unavailable")?;
 if live["transport_scope_digest"]!=state.authority.scope_digest||live["server_public_key"]!=state.authority.server_public_key{return Err("Current standing release signer/scope differs".into())}
 Ok((args,state,ingress,hash(&commit_raw)))
}
// Independent optional standing timestamp-only refresh. No artifact,
// runtime profile, grant, scope, registry or native policy is rewritten.
fn enroll_profile_refresh(a:&[String])->R<()>{
 if a.len()!=2{return Err("Usage: --enroll-profile-refresh PRIVATE_STAGE EXPIRY_UNIX".into())}
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Exact owner local TTY required for standing profile enrollment".into())}
 let stage=Path::new(&a[0]);let(args,state,ingress,activation)=standing_context(stage)?;
 let lock=standing_lock(stage,true)?;
 let path=stage.join(profile_rebind::STANDING_FILE);let revoked=stage.join(profile_rebind::STANDING_REVOKED);
 if !absent(&path)||!absent(&revoked){return Err("Existing profile refresh enrollment or revocation retained".into())}
 let review=state.selected_rebind.as_ref().ok_or("Exact prior committed profile timestamp review required")?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|_|"Profile refresh routes refused")?;
 let c=routes.doc_for(Protocol::Chatgpt);let g=routes.doc_for(Protocol::Gemini);
 let issued=unix_now().map_err(|_|"Clock unavailable")?;
 let expiry=a[1].parse().map_err(|_|"Exact expiry required")?;
 let body=profile_rebind::prepare_standing(review,c,g,issued,expiry).map_err(|e|format!("Profile refresh evidence refused: {e:?}"))?;
 let digest=profile_rebind::standing_digest(&body).map_err(|_|"Profile refresh digest refused")?;
 println!("Authorize future content-metadata refresh of the exact reviewed owner-private /root/.local/bin directory. Directory size/link count may change for unrelated, non-shadowing owner-owned eclipse- regular files without group or other write access and the private __pycache__ directory; device/inode/owner/mode and all approved tool bytes/aliases/first hits remain exact. No new command, scope, profile digest, expiry or grant. Revocable.\n{}",serde_json::to_string_pretty(&body).map_err(|_|"Profile refresh review display refused")?);
 if !owner_confirm(&format!("ENROLL PROFILE REFRESH {digest}"))?{return Err("Cancelled; no profile refresh policy written".into())}
 lock.check()?;
 let(_,next,_,act)=standing_context(stage)?;
 let next_review=next.selected_rebind.as_ref().ok_or("Prior profile review changed")?;
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 if now>=expiry||now.saturating_sub(issued)>300||act!=activation||next.head.record_sha256()!=state.head.record_sha256()||next.authority!=state.authority||
    profile_rebind::prepare_standing(next_review,c,g,issued,expiry).map_err(|e|format!("Profile refresh evidence changed: {e:?}"))?!=body||
    !absent(&path)||!absent(&revoked){return Err("Profile refresh enrollment evidence changed".into())}
 let key=ingress.server_key().map_err(|_|"Owner signer unavailable")?;
 let signature=signed(&key,profile_rebind::STANDING_DOMAIN,&body)?;
 let raw=serde_json::to_vec(&profile_rebind::SignedStanding{body,signature}).map_err(|_|"Profile refresh policy encode refused")?;
 if raw.len()>128*1024{return Err("Profile refresh policy capacity refused".into())}
 create(&path,&raw,0o600)?;sync_dir(stage)?;
 if private(&path,128*1024)?!=raw||!profile_rebind::activate_standing(stage,next_review,c,g,now).map_err(|e|format!("Profile refresh readback refused: {e:?}"))?{return Err("Profile refresh policy readback refused; no execution".into())}
 println!("STANDING_PROFILE_TIMESTAMP_REFRESH_ENROLLED {}. Existing signed profile and grants unchanged; future matching drift may be freshly measured without another local prompt.",hash(&raw));
 Ok(())
}
fn revoke_profile_refresh(stage:&Path)->R<()>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Exact owner local TTY required for profile refresh revocation".into())}
 let(_,_,ingress,_)=standing_context(stage)?;let lock=standing_lock(stage,false)?;
 let path=stage.join(profile_rebind::STANDING_FILE);let revoked=stage.join(profile_rebind::STANDING_REVOKED);
 let raw=private(&path,128*1024)?;
 if !absent(&revoked){return Err("Profile refresh revocation retained".into())}
 let body=json!({"schema_version":1,"policy_sha256":hash(&raw),"revoked_at":unix_now().map_err(|_|"Clock unavailable")?});
 if !owner_confirm(&format!("REVOKE PROFILE REFRESH {}",hash(&serde_json::to_vec(&body).map_err(|_|"Profile refresh revoke digest refused")?)))?{return Err("Cancelled; no change".into())}
 lock.check()?;if private(&path,128*1024)?!=raw||!absent(&revoked){return Err("Profile refresh policy changed".into())}
 let key=ingress.server_key().map_err(|_|"Owner signer unavailable")?;
 let signature=signed(&key,"ECLIPSE_STANDING_PROFILE_TIMESTAMP_REFRESH_REVOKE_V1",&body)?;
 create(&revoked,&serde_json::to_vec(&json!({"body":body,"signature":signature})).map_err(|_|"Profile refresh revoke encode refused")?,0o600)?;sync_dir(stage)?;
 profile_rebind::clear_standing().map_err(|_|"Profile refresh state refused")?;
 println!("STANDING_PROFILE_TIMESTAMP_REFRESH_REVOKED. Future automatic refresh refused; existing exact approval unchanged.");Ok(())
}

fn enroll_standing(a:&[String])->R<()>{
 if a.len()!=8{return Err("Usage: core_artifact_install_preflight --enroll-release-policy PRIVATE_STAGE RELEASE_CLIENT_PUBLIC_KEY OWNER/REPO REFS/HEADS/BRANCH .github/workflows/BUILD.yml WORKFLOW_SHA256 EXPIRY_UNIX LAST_SEQUENCE".into())}
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("One genuine owner-local TTY enrollment is required".into())}
 let stage=Path::new(&a[0]);let(args,state,ingress,activation)=standing_context(stage)?;
 let lock=standing_lock(stage,true)?;
 let path=stage.join(standing_release::POLICY_FILE);
 if !absent(&path)||!absent(&stage.join(standing_release::REVOKED_FILE)){return Err("Existing standing policy or revocation retained; one policy per signed generation".into())}
 let first=state.head.sequence().checked_add(1).ok_or("Chain capacity refused")?;
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 let(installer_path,installer_sha256)=current_installer_identity()?;
 let body=standing_release::PolicyBody{schema_version:1,activation_commit_sha256:activation.clone(),generation_manifest_sha256:args[14].clone(),scope_digest:state.authority.scope_digest.clone(),authority_sha256:authority_hash(&state.authority)?,server_public_key:state.authority.server_public_key.clone(),enrolled_head_sha256:state.head.record_sha256().into(),first_sequence:first,last_sequence:a[7].parse().map_err(|_|"Exact last sequence required")?,issued_at:now,expires_at:a[6].parse().map_err(|_|"Exact expiry required")?,release_client_public_key:a[1].clone(),repository:a[2].clone(),source_ref:a[3].clone(),workflow_path:a[4].clone(),workflow_sha256:a[5].clone(),target:standing_release::TARGET.into(),installer_path,installer_sha256};
 standing_release::validate_policy_body(&body,&state.authority,&activation,&args[14],&state.heads)?;
 let digest=hash(&serde_json::to_vec(&body).map_err(|_|"Standing policy review encode refused")?);
 println!("Standing release authority: owner permits only exact artifacts authenticated by this enrolled external release signer; existing scope, expiry, privileges, native state, profile and execution approvals stay unchanged. No unsigned code install.\n{}",serde_json::to_string_pretty(&body).map_err(|_|"Standing policy display refused")?);
 if !owner_confirm(&format!("ENROLL CORE RELEASE {digest}"))?{return Err("Cancelled; standing policy not written".into())}
 lock.check()?;let(_,next,_,act)=standing_context(stage)?;
 if current_installer_identity()?!=(body.installer_path.clone(),body.installer_sha256.clone())||act!=activation||next.head.record_sha256()!=state.head.record_sha256()||next.authority!=state.authority||unix_now().map_err(|_|"Clock unavailable")?>=body.expires_at||!absent(&path)||!absent(&stage.join(standing_release::REVOKED_FILE)){return Err("Standing enrollment evidence changed".into())}
 let key=ingress.server_key().map_err(|_|"Owner signer unavailable")?;
 let signature=signed(&key,standing_release::POLICY_DOMAIN,&body)?;
 let policy=standing_release::SignedPolicy{body,signature};
 standing_release::verify_policy(&policy,&state.authority,&activation,&args[14],&state.heads)?;
 let raw=serde_json::to_vec(&policy).map_err(|_|"Standing policy encode refused")?;
 create(&path,&raw,0o600)?;sync_dir(stage)?;
 if private(&path,8192)?!=raw{return Err("Standing policy readback refused".into())}
 println!("STANDING_CORE_RELEASE_ENROLLED {}\nSigner must authenticate exact requests; subsequent signed same-scope installations need no new local signature prompt until bounded expiry or revocation. No worker or scope change.",hash(&raw));Ok(())
}
/// Owner-local release-client recovery; no launcher, worker, grant, or V3
/// mutation. Only a fresh, independently reviewed core/helper may publish it.
fn replace_release_client(a:&[String])->R<()>{
 if a.len()!=5{return Err("Usage: --replace-release-client PRIVATE_STAGE EXPECTED_SCOPE EXPECTED_EXPIRY REVIEWED_ACTIVE_CORE_SHA256 REVIEWED_HELPER_SHA256".into())}
 if !cfg!(target_arch="aarch64")||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Tablet ARM64 owner-local TTY required; no key generated".into())}
 let stage=Path::new(&a[0]);let(args,state,ingress,activation)=standing_context(stage)?;let lock=standing_lock(stage,false)?;
 let(p,original)=standing_release::load_policy(stage,&state.authority,&activation,&args[14],&state.heads)?;
 let expiry=a[2].parse::<u64>().map_err(|_|"Exact expiry required")?;
 let helper=current_installer_identity()?;
 if a[1]!=state.authority.scope_digest||expiry!=p.body.expires_at||expiry!=state.authority.standing_expires_at||state.selected.binary_sha256!=a[3]||helper.1!=a[4]||!hex(&a[3],64)||!hex(&a[4],64)||helper.1==p.body.installer_sha256{return Err("Exact independently reviewed scope, expiry, active core and successor verifier required".into())}
 let first=state.head.sequence().checked_add(1).ok_or("Chain capacity refused")?;
 if first>p.body.last_sequence||!absent(&pending_proof(stage,first)){return Err("No remaining idle release sequence".into())}
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 if now>=expiry{return Err("Original release authority expired".into())}
 maintenance::signer_replacement_idle(stage,first,now)?;
 let final_path=stage.join(standing_release::SUCCESSOR_FILE);let pending=stage.join(standing_release::SUCCESSOR_PENDING);let revoked=stage.join(standing_release::REVOKED_FILE);
 if !absent(&final_path)||!absent(&stage.join(standing_release::SUCCESSOR_REVOKED)){return Err("Release-client successor already consumed; no replacement replay".into())}
 let key_path=stage.join(standing_release::SUCCESSOR_KEY);
 // Generate on the exact owner-private tablet stage only. Never display or return secret bytes.
 if absent(&key_path)&&!absent(&pending){return Err("Pending successor private key missing; no replacement replay".into())}
 if absent(&key_path){let pk=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"Release-client entropy unavailable")?;create(&key_path,pk.as_ref(),0o600)?;sync_dir(stage)?;}
 let mut raw=private(&key_path,4096)?;let result=Ed25519KeyPair::from_pkcs8(&raw);raw.fill(0);let replacement=result.map_err(|_|"Private release-client key refused")?;
 let pin=replacement.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 if pin==p.body.release_client_public_key||pin==state.authority.server_public_key{return Err("Distinct release-client identity required".into())}
 let (record,record_raw)=if !absent(&pending){
  let raw=private(&pending,8192)?;let r=standing_release::verify_successor_record(&original,&raw,&state.heads)?;
  if r.body.first_sequence!=first||r.body.predecessor_record_sha256!=state.head.record_sha256()||r.body.replacement_release_client_public_key!=pin||r.body.reviewed_core_sha256!=a[3]||r.body.verifier_path!=helper.0||r.body.verifier_sha256!=helper.1{return Err("Interrupted exact successor differs; no replay or overwrite".into())}
  let d=hash(&raw);if !owner_confirm(&format!("RECOVER RELEASE CLIENT SUCCESSOR {d}"))?{return Err("Cancelled; exact pending authority retained".into())}(r,raw)
 }else{
  if !absent(&revoked){return Err("Original release policy already revoked; no re-enrollment".into())}
  let mut nonce=[0u8;32];SystemRandom::new().fill(&mut nonce).map_err(|_|"Release replacement nonce entropy unavailable")?;
  // Sign the original policy retirement, but do not publish it before genuine owner review.
  let owner=ingress.server_key().map_err(|_|"Existing owner authorization signer unavailable")?;
  let rb=json!({"schema_version":1,"policy_sha256":hash(&original),"activation_commit_sha256":activation,"scope_digest":p.body.scope_digest,"revoked_at":now});
  let rs=signed(&owner,standing_release::REVOKE_DOMAIN,&rb)?;let old_revocation=json!({"body":rb,"signature":rs});
  let body=standing_release::ClientSuccessorBody{schema_version:1,predecessor_policy_sha256:hash(&original),activation_commit_sha256:activation.clone(),generation_manifest_sha256:args[14].clone(),scope_digest:p.body.scope_digest.clone(),authority_sha256:p.body.authority_sha256.clone(),prior_release_client_public_key:p.body.release_client_public_key.clone(),replacement_release_client_public_key:pin,predecessor_record_sha256:state.head.record_sha256().into(),first_sequence:first,nonce:nonce.iter().map(|b|format!("{b:02x}")).collect(),activated_at:now,expires_at:expiry,old_revocation_sha256:hash(&serde_json::to_vec(&old_revocation).map_err(|_|"Retirement encode refused")?),reviewed_core_sha256:a[3].clone(),verifier_path:helper.0.clone(),verifier_sha256:helper.1.clone()};
  let proof=signed(&replacement,standing_release::POSSESSION_DOMAIN,&body)?;
  let digest=hash(&serde_json::to_vec(&body).map_err(|_|"Successor review encode refused")?);
  println!("One-use release-client signer replacement; original policy and archives retained. Existing scope, expiry, V3 and execution authority remain unchanged.
{}",serde_json::to_string_pretty(&body).map_err(|_|"Successor review display refused")?);
  if !owner_confirm(&format!("REPLACE RELEASE CLIENT {digest}"))?{return Err("Cancelled; no successor or retirement published; private unapproved key retained".into())}
  let owner_signature=signed(&owner,standing_release::SUCCESSOR_DOMAIN,&body)?;
  let record=standing_release::ClientSuccessor{body,possession_signature:proof,owner_signature,old_revocation};let raw=serde_json::to_vec(&record).map_err(|_|"Successor encode refused")?;
  standing_release::verify_successor_record(&original,&raw,&state.heads)?;(record,raw)
 };
 lock.check()?;let(_,again,_,act)=standing_context(stage)?;let t=unix_now().map_err(|_|"Clock unavailable")?;
 if t>=expiry||t<record.body.activated_at||act!=activation||again.head.record_sha256()!=state.head.record_sha256()||again.authority!=state.authority||again.selected!=state.selected||current_installer_identity()?!=helper||private(&stage.join(standing_release::POLICY_FILE),8192)?!=original||!absent(&final_path){return Err("Exact release-client replacement evidence changed".into())}
 maintenance::signer_replacement_idle(stage,first,t)?;
 let retirement=standing_release::verified_retirement(&record)?;
 // Existing helper must refuse the old signer even if it cannot understand the successor.
 // Stage signed record before retirement; interrupted transitions fail closed and can be resumed only exactly.
 if absent(&pending){create(&pending,&record_raw,0o600)?;sync_dir(stage)?;}else if private(&pending,8192)?!=record_raw{return Err("Pending successor differs".into())}
 if absent(&revoked){create(&revoked,&retirement,0o600)?;sync_dir(stage)?;}else if private(&revoked,8192)?!=retirement{return Err("Original retirement differs".into())}
 if private(&pending,8192)?!=record_raw||private(&revoked,8192)?!=retirement||!absent(&final_path){return Err("Release-client successor publication evidence differs".into())}
 fs::rename(&pending,&final_path).map_err(|_|"Exact pending successor retained; owner-local recovery required")?;sync_dir(stage)?;
 if private(&final_path,8192)?!=record_raw{return Err("Successor readback refused".into())}
 standing_release::active_policy_identity(stage,&again.authority,&activation,&args[14],&again.heads,first,t)?;
 println!("STANDING_RELEASE_CLIENT_SUCCESSOR_COMMITTED {}\nOriginal policy/receipts retained; no service change or execution.",hash(&record_raw));Ok(())
}
fn revoke_standing(stage:&Path)->R<()>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner-local TTY required for revocation".into())}
 let(args,state,ingress,activation)=standing_context(stage)?;let lock=standing_lock(stage,false)?;
 let(_,raw)=standing_release::load_policy(stage,&state.authority,&activation,&args[14],&state.heads)?;
 let successor_path=stage.join(standing_release::SUCCESSOR_FILE);
 if !absent(&successor_path){
  let sr=private(&successor_path,8192)?;let sc=standing_release::verify_successor_record(&raw,&sr,&state.heads)?;
  let d=hash(&sr);if !owner_confirm(&format!("REVOKE RELEASE CLIENT SUCCESSOR {d}"))?{return Err("Cancelled; successor unchanged".into())}
  lock.check()?;if private(&successor_path,8192)?!=sr{return Err("Release-client successor changed".into())}
  let key=ingress.server_key().map_err(|_|"Owner signer unavailable")?;
  let rr=standing_release::successor_revocation(stage,&sr,&sc,&key,unix_now().map_err(|_|"Clock unavailable")?)?;let path=stage.join(standing_release::SUCCESSOR_REVOKED);create(&path,&rr,0o600)?;sync_dir(stage)?;
  if private(&path,8192)?!=rr{return Err("Successor revocation readback refused".into())}println!("RELEASE_CLIENT_SUCCESSOR_REVOKED; history retained");return Ok(())
 }
 let path=stage.join(standing_release::REVOKED_FILE);if !absent(&path){return Err("Standing revocation already retained".into())}
 let body=json!({"schema_version":1,"policy_sha256":hash(&raw),"activation_commit_sha256":activation,"scope_digest":state.authority.scope_digest,"revoked_at":unix_now().map_err(|_|"Clock unavailable")?});
 let digest=hash(&serde_json::to_vec(&body).map_err(|_|"Revocation review encode refused")?);
 if !owner_confirm(&format!("REVOKE CORE RELEASE {digest}"))?{return Err("Cancelled; standing policy unchanged".into())}
 lock.check()?;if private(&stage.join(standing_release::POLICY_FILE),8192)?!=raw||!absent(&path){return Err("Standing policy changed before revocation".into())}
 let key=ingress.server_key().map_err(|_|"Owner signer unavailable")?;
 let signature=signed(&key,standing_release::REVOKE_DOMAIN,&body)?;
 let receipt=serde_json::to_vec(&json!({"body":body,"signature":signature})).map_err(|_|"Revocation encode refused")?;
 create(&path,&receipt,0o600)?;sync_dir(stage)?;
 if private(&path,8192)?!=receipt{return Err("Revocation readback refused".into())}
 println!("STANDING_CORE_RELEASE_REVOKED. Historical installed records remain valid; future standing installs refused.");Ok(())
}

/// Independent trigger contract: this read-only request authentication command
/// is callable while the current workers run. It neither executes the
/// candidate nor stops/restarts a service. An separately authorised local
/// maintenance supervisor must perform exact drain/stop/start outside both
/// workers, then call --install-standing using this pinned enrolled helper.
fn verify_standing_request(a:&[String],publish_maintenance:bool)->R<()>{
 if a.len()!=7{return Err("Usage: --verify-standing-request PRIVATE_STAGE NEW_BINARY NEW_BINARY_SHA256 NEW_SOURCE_SHA PRIVATE_BUILD_RECEIPT SIGNED_RELEASE_REQUEST ARTIFACT_ARCHIVE".into())}
 let stage=Path::new(&a[0]);let new=Path::new(&a[1]);
 if !hex(&a[2],64)||!hex(&a[3],40){return Err("Exact candidate source/binary digest required".into())}
 let(args,state,_,activation)=standing_context(stage)?;
 let lock=standing_lock(stage,false)?;
 if state.interrupted||state.head.sequence()>=MAX_CHAIN{return Err("Current chain unavailable for next standing release".into())}
 let sequence=state.head.sequence().checked_add(1).ok_or("Chain capacity refused")?;
 let (_,original)=pinned(&stage.join("bridge-launch.generation-final.sh"),32768,true)?;
 if pinned(new,512*1024*1024,false)?.0!=a[2]{return Err("Candidate executable differs".into())}
 let launcher=production_controller::artifact_repair_launcher(&original,new).map_err(|e|format!("One-line replacement refused: {e:?}"))?;
 let art=ArtifactIdentity{launcher_sha256:hash(&launcher),binary_sha256:a[2].clone(),source_sha:a[3].clone()};
 if art.binary_sha256==state.selected.binary_sha256||art.source_sha==state.selected.source_sha{return Err("Distinct exact next artifact required".into())}
 let base=private(Path::new(&a[4]),8192)?;let request=private(Path::new(&a[5]),8192)?;let archive=pinned_mode(Path::new(&a[6]),512*1024*1024,false,0o600)?.0;
 let attested=standing_release::authorize(stage,&state.authority,&activation,&args[14],&state.heads,state.head.record_sha256(),sequence,&art,&base,&request,&archive,unix_now().map_err(|_|"Clock unavailable")?)?;
 if state.standing_ids.contains(&attested.request_id){return Err("Standing request already installed".into())}
 lock.check()?;let(_,again,_,act)=standing_context(stage)?;
 if act!=activation||again.head.record_sha256()!=state.head.record_sha256()||again.authority!=state.authority||!standing_release::authority_present(stage){return Err("Standing request scope changed".into())}
 if publish_maintenance{
  let trigger=maintenance::Trigger{schema_version:1,sequence,request_id:attested.request_id.clone(),policy_sha256:attested.policy_sha256.clone(),previous_record_sha256:state.head.record_sha256().into(),request_sha256:hash(&request),candidate_path:new.into(),source_sha:a[3].clone(),binary_sha256:a[2].clone(),build_receipt_path:PathBuf::from(&a[4]),signed_request_path:PathBuf::from(&a[5]),archive_path:PathBuf::from(&a[6])};
  maintenance::publish_trigger(stage,&trigger)?;
  println!("STANDING_MAINTENANCE_REQUEST_PUBLISHED {}\nLive core must independently authenticate and drain before yielding its locks. No stop, restart or execution performed by this command.",attested.request_id);
 }else{println!("STANDING_RELEASE_REQUEST_VERIFIED\nPolicy: {}\nRequest: {}\nAnchor: {}\nSequence: {}\nExpires: {}\nNo installation or worker change. Invoke --install-standing only after independently authorised exact worker quiescence.",attested.policy_sha256,attested.request_id,state.head.record_sha256(),sequence,attested.expires_at);}
 Ok(())
}

fn sign_standing_release(a:&[String],successor:bool)->R<()>{
 if a.len()!=(if successor{9}else{8}){return Err("Usage: --sign-standing-release OWNER_PUBLIC_KEY SIGNED_POLICY PRIVATE_CLIENT_KEY PREPARED_RELEASE_BODY_JSON BASE_BUILD_RECEIPT CANDIDATE_BINARY ARTIFACT_ARCHIVE OUTPUT_REQUEST; --sign-successor-release appends the signed successor record".into())}
 if successor{
  let record=Path::new(&a[8]);let stage=record.parent().ok_or("Exact tablet stage required")?;
  if !cfg!(target_arch="aarch64")||record!=stage.join(standing_release::SUCCESSOR_FILE)||Path::new(&a[1])!=stage.join(standing_release::POLICY_FILE)||Path::new(&a[2])!=stage.join(standing_release::SUCCESSOR_KEY)||!standing_release::authority_present(stage){return Err("Successor signing requires exact committed tablet-local private stage".into())}
 }
 let policy=private(Path::new(&a[1]),8192)?;let mut key_raw=private(Path::new(&a[2]),8192)?;
 let parsed=Ed25519KeyPair::from_pkcs8(&key_raw);key_raw.fill(0);let key=parsed.map_err(|_|"Enrolled release client key refused")?;
 let body=private(Path::new(&a[3]),8192)?;let base=private(Path::new(&a[4]),8192)?;
 let binary=Path::new(&a[5]);let mode=fs::symlink_metadata(binary).map_err(|_|"Candidate binary unavailable")?.mode()&0o7777;
 if mode!=0o600&&mode!=0o700{return Err("Private candidate file required".into())}
 let bsha=pinned_mode(binary,512*1024*1024,false,mode)?.0;
 let asha=pinned_mode(Path::new(&a[6]),512*1024*1024,false,0o600)?.0;
 let out=Path::new(&a[7]);let parent=out.parent().ok_or("Request output parent required")?;
 if !safe_path(out)||parent.canonicalize().map_err(|_|"Request parent unavailable")?!=parent{return Err("Exact request output path required".into())}
 let m=fs::symlink_metadata(parent).map_err(|_|"Request parent unavailable")?;
 if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err("Private request output directory required".into())}
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 let raw=if successor{let sr=private(Path::new(&a[8]),8192)?;standing_release::sign_client_successor_request(&key,&a[0],&policy,&sr,&body,&base,&bsha,&asha,now)?}else{standing_release::sign_client_request(&key,&a[0],&policy,&body,&base,&bsha,&asha,now)?};
 create(out,&raw,0o600)?;sync_dir(parent)?;
 if private(out,8192)?!=raw{return Err("Signed request readback refused".into())}
 println!("STANDING_RELEASE_REQUEST_SIGNED {}\nTrusted client attested exact candidate and supplied CI identity. This does not install or execute anything.",hash(&raw));Ok(())
}
pub fn run_cli()->R<()>{
 let mut a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.first().is_some_and(|v|v=="--enroll-docs-chatgpt"){if a.len()!=2{return Err("Usage: core_artifact_install_preflight --enroll-docs-chatgpt PRIVATE_STAGE".into())}return enroll_docs_chatgpt(Path::new(&a[1]))}
 if a.first().is_some_and(|v|v=="--replace-release-client"){return replace_release_client(&a[1..])}
 if a.first().is_some_and(|v|v=="--sign-standing-release"||v=="--sign-successor-release"){return sign_standing_release(&a[1..],a[0]=="--sign-successor-release")}
 if a.first().is_some_and(|v|v=="--verify-standing-request"||v=="--request-maintenance"){return verify_standing_request(&a[1..],a[0]=="--request-maintenance")}
 if a.first().is_some_and(|v|v=="--maintenance-status"){if a.len()!=3{return Err("Usage: --maintenance-status PRIVATE_STAGE REQUEST_ID".into())}let(args,_,_,_)=standing_context(Path::new(&a[1]))?;let state=maintenance::status(&args,&a[2])?;println!("{}",serde_json::to_string(&state).map_err(|_|"Maintenance status encode refused")?);return Ok(())}
 if a.first().is_some_and(|v|v=="--enroll-profile-refresh"){return enroll_profile_refresh(&a[1..])}
 if a.first().is_some_and(|v|v=="--revoke-profile-refresh"){if a.len()!=2{return Err("Usage: --revoke-profile-refresh PRIVATE_STAGE".into())}return revoke_profile_refresh(Path::new(&a[1]))}
 if a.first().is_some_and(|v|v=="--enroll-release-policy"){return enroll_standing(&a[1..])}
 if a.first().is_some_and(|v|v=="--revoke-release-policy"){if a.len()!=2{return Err("Usage: --revoke-release-policy PRIVATE_STAGE".into())}return revoke_standing(Path::new(&a[1]))}
 let standing=a.first().is_some_and(|s|s=="--install-standing");
 let recover=a.first().is_some_and(|s|s=="--recover");
 let rebind_profile=a.first().is_some_and(|s|s=="--install-profile-rebind");
 let install=standing||recover||rebind_profile||a.first().is_some_and(|s|s=="--install");if install{a.remove(0);}
 if a.len()!=(if standing{7}else{5}){return Err("Usage: core_artifact_install_preflight [--install|--install-profile-rebind|--recover|--install-standing] PRIVATE_STAGE NEW_BINARY NEW_BINARY_SHA256 NEW_SOURCE_SHA PRIVATE_BUILD_RECEIPT [SIGNED_RELEASE_REQUEST ARTIFACT_ARCHIVE for --install-standing]".into())}
 let stage=Path::new(&a[0]);let new=Path::new(&a[1]);let build=Path::new(&a[4]);
 if install&&!standing&&(!io::stdin().is_terminal()||!io::stdout().is_terminal()){return Err("Exact owner local TTY required for installation".into())}
 if !hex(&a[2],64)||!hex(&a[3],40)||!safe_path(stage)||stage.canonicalize().map_err(|_|"Stage refused")?!=stage{return Err("Exact owner-local inputs required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;
 if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage required".into())}
 let standing_guard=if standing{Some(standing_lock(stage,false)?)}else{None};
 for name in ["generation-artifact-recovery.json","generation-artifact-recovery-2.json"]{if !absent(&stage.join(name)){return Err("Original generation anchor required; historic repair adapter separate".into())}}
 let (commit,commit_raw)=raw_json(&stage.join("activation-commit.json"),8192)?;
 let (approval,approval_raw)=raw_json(&stage.join("activation-review.approved.json"),8192)?;
 let (review,review_raw)=raw_json(&stage.join("activation-review.unapproved.json"),65536)?;
 let cb=&commit["body"];
 if cb["review_sha256"]!=hash(&review_raw)||cb["approval_sha256"]!=hash(&approval_raw){return Err("Signed review evidence differs".into())}
 let g=&review["generation_review"];let active=path_field(g,"active_launcher")?;let original=stage.join("bridge-launch.generation-final.sh");
 let(original_sha,original_raw)=pinned(&original,32768,true)?;
 if original_sha!=field(cb,"launcher_sha256")?{return Err("Original signed launcher differs".into())}
 let original_binary=launcher_binary(&original_raw)?;
 if pinned(&original_binary,512*1024*1024,false)?.0!=field(cb,"candidate_binary_sha256")?||original_binary!=path_field(g,"candidate_binary_path")?{return Err("Original signed binary differs".into())}
 let(_,old_raw)=pinned(&active,32768,true)?;let old_binary=launcher_binary(&old_raw)?;
 if pinned(new,512*1024*1024,false)?.0!=a[2]{return Err("New binary identity refused".into())}
 let new_raw=production_controller::artifact_repair_launcher(&original_raw,new).map_err(|e|format!("One-line artifact replacement refused: {e:?}"))?;
 let manifest=stage.join("generation-manifest.json");let(m,mraw)=raw_json(&manifest,128*1024)?;let mh=hash(&mraw);
 if cb["generation_manifest_sha256"]!=mh{return Err("Original manifest changed".into())}
 let text=std::str::from_utf8(&original_raw).map_err(|_|"Launcher invalid")?;let c=assignment(text,"C")?;let h=PathBuf::from(assignment(text,"H")?);
 let hs=field(&m["preview"],"history_digest")?;let fence=Path::new(&c).join("fence-manifest.json");let fs_sha=hash(&private(&fence,128*1024)?);
 let mut args=review_args(&original_raw,hs,&fs_sha)?;args[0]="resume-generation".into();
 if Path::new(&args[13])!=manifest||args[14]!=mh||active!=Path::new(&c).join("bridge-launch.sh"){return Err("Signed launcher stage differs".into())}
 let paths=WorkerPaths::under(Path::new(&args[1])).map_err(|e|format!("Worker paths refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&args[3])).map_err(|e|format!("Current policy refused: {e:?}"))?;
 let history=HistoryBinding::new(&h,hs).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&args[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Scope refused: {e:?}"))?;
 let selected=(if rebind_profile{production_controller::generation_from_launch_args_for_worker(&paths,&routes,&scope,&history,&roots,&args)}else{production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&roots,&args)})
  .map_err(|e|format!("Current signed generation refused: {e:?}"))?;
 let witness=selected.resume_witness(&paths,&scope,&history).map_err(|e|format!("Current resume witness refused: {e:?}"))?;
 let drain=DrainGuard::acquire_resume(&fence,&fs_sha,&witness,routes.route_digest()).map_err(|e|e.code())?;
 if !drain.matches_history(&history){return Err("History witness differs".into())}
 let n=unix_now().map_err(|_|"Clock unavailable")?;let binding=drain.review_binding(n,n.checked_add(300).ok_or("Clock overflow")?).map_err(|e|e.code())?;let binding_sha=binding.digest().map_err(|_|"Drain witness refused")?;
 let guard=Interlock::acquire_production(&binding,&binding_sha,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 // One active transport guard holds the shared listener and discovery owner.
 // Acquiring a second prior-root guard would self-conflict on the same port.
 let _active_idle=crate::managed_transport::acquire_generation_transport_idle(Path::new(&args[12]),&routes,&roots)?;
 let vp=&review["v3_plan"];let release=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release");
 let cutlock=release.join("cutover.lock");let worker=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock");
 if path_field(vp,"native_lock_path")?!=cutlock||path_field(vp,"worker_lock_path")?!=worker{return Err("Native lock path differs".into())}
 let cut=Lock::take(&cutlock,None)?;let work=Lock::take(worker,Some((req(vp,"worker_lock_dev")?,req(vp,"worker_lock_ino")?)))?;
 cut.check()?;work.check()?;
 let native_sha=native_active(&review,&commit,stage)?;
 let ingress=Ingress::open(Path::new(&args[12]),&routes,&roots).map_err(|_|"Active ingress refused")?;
 let setup_path=Path::new(&args[12]).join("generation-public-setup.json");let(setup,setup_raw)=raw_json(&setup_path,128*1024)?;
 let live=ingress.registered_only_public_setup().map_err(|_|"Signed scope unavailable")?;
 for k in ["scope","transport_scope_digest","server_public_key"]{same_field(&setup,&live,k)?}
 let authority=measure_authority(&args,&review,&commit,&setup,&setup_raw,native_sha)?;
 if !selected.capability_generation_authorized(&authority.capability_policy_sha256){return Err("Current signed capability generation refused".into())}

 let state=verify_chain(&args)?;
 if state.authority!=authority||state.selected_raw!=old_raw{return Err("Current signed chain or authority changed".into())}
 if state.interrupted!=recover{return Err(if state.interrupted{"Interrupted committed successor: use --recover with its exact candidate"}else{"No interrupted committed successor to recover"}.into())}
 let prior_artifact=state.selected.clone();
 let candidate_artifact=ArtifactIdentity{launcher_sha256:hash(&new_raw),binary_sha256:a[2].clone(),source_sha:a[3].clone()};
 if recover{
  if state.head.artifact()!=&candidate_artifact||state.head_raw!=new_raw{return Err("Exact committed pending candidate differs".into())}
 }else if prior_artifact.binary_sha256==candidate_artifact.binary_sha256||prior_artifact.source_sha==candidate_artifact.source_sha||state.head.sequence()>=MAX_CHAIN{return Err("Distinct next artifact and remaining chain capacity required".into())}
 let heads=state.heads.clone();let standing_ids=state.standing_ids.clone();
 let anchor=state.head;
 let sequence=if recover{anchor.sequence()}else{anchor.sequence().checked_add(1).ok_or("Chain capacity refused")?};
 let (build_v,build_input_raw)=raw_json(build,8192)?;
 if build_v["schema_version"]!=1||build_v["source_sha"]!=a[3]||build_v["binary_sha256"]!=a[2]||build_v["compiled"]!=true{return Err("Candidate build receipt binding refused".into())}
 if !recover&&(build_v.get("profile_rebind_review_sha256").is_some()||build_v.get("original_build_receipt_sha256").is_some()||standing_release::RESERVED.iter().any(|k|build_v.get(*k).is_some())){return Err("Candidate build receipt already contains reserved owner/profile/standing augmentation".into())}
 let approved_at=unix_now().map_err(|_|"Clock unavailable")?;
 // Prepare the exact rebind BEFORE hashing the archived build receipt; the
 // existing artifact review signs that byte hash. Its schema is unchanged,
 // so the previous binary can verify a committed-but-not-switched record.
 let prepared_rebind=if rebind_profile{
  let anchor=rebind_anchor(&args,&hash(&commit_raw),&authority);
  let chatgpt_doc=routes.doc_for(Protocol::Chatgpt);let gemini_doc=routes.doc_for(Protocol::Gemini);
  let chatgpt_digest=profile_rebind::logical_digest(&anchor.profile_parent.join("rust-runtime-chatgpt"),chatgpt_doc).map_err(|e|format!("ChatGPT logical profile refused: {e:?}"))?;
  let gemini_digest=profile_rebind::logical_digest(&anchor.profile_parent.join("rust-runtime-gemini"),gemini_doc).map_err(|e|format!("Gemini logical profile refused: {e:?}"))?;
  let review=profile_rebind::prepare_review(&anchor,chatgpt_doc,&chatgpt_digest,gemini_doc,&gemini_digest,approved_at)
    .map_err(|e|format!("Exact timestamp rebind candidate refused: {e:?}"))?;
  Some((anchor,chatgpt_digest,gemini_digest,review))
 }else{None};
 let standing_raw=if standing{Some((private(Path::new(&a[5]),8192)?,pinned_mode(Path::new(&a[6]),512*1024*1024,false,0o600)?.0))}else{None};
 let standing_auth=if let Some((request,archive))=&standing_raw{let auth=standing_release::authorize(stage,&authority,&hash(&commit_raw),&mh,&heads,anchor.record_sha256(),sequence,&candidate_artifact,&build_input_raw,request,archive,approved_at)?;if standing_ids.contains(&auth.request_id){return Err("Standing release request already consumed".into())}Some(auth)}else{None};
 let build_raw=if let Some(auth)=&standing_auth{auth.augmented.clone()}else if let Some((_,_,_,r))=&prepared_rebind{
  let mut augmented=build_v.clone();
  let o=augmented.as_object_mut().ok_or("Candidate build receipt object required")?;
  o.insert("profile_rebind_review_sha256".into(),json!(profile_rebind::review_digest(r).map_err(|e|format!("Profile review digest refused: {e:?}"))?));
  o.insert("original_build_receipt_sha256".into(),json!(hash(&build_input_raw)));
  serde_json::to_vec(&augmented).map_err(|_|"Augmented build receipt encoding refused")?
 }else{build_input_raw.clone()};
 if build_raw.len()>8192{return Err("Augmented build receipt bound refused".into())}
 let ledger_sha256=selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Globally drained inventory refused: {e:?}"))?;
 guard.assert_production_intact().map_err(|_|"Core production lock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;
 if native_active(&review,&commit,stage)?!=authority.native_v3_state_sha256||pinned(&active,32768,true)?.1!=old_raw||pinned(new,512*1024*1024,false)?.0!=a[2]||selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Core drain recheck refused: {e:?}"))?!=ledger_sha256{return Err("Exact preflight evidence changed".into())}
 let observed=Observed{authority,prior_artifact,candidate_artifact,candidate_build_sha256:hash(&build_raw),quiescence_witness_sha256:binding_sha,history_sha256:history.sha256.clone(),ledger_sha256};
 let auth=&observed.authority;let expiry=auth.standing_expires_at.min(auth.transport_lease_expires_at).min(auth.registry_expires_at).min(auth.capability_expires_at).min(auth.native_policy_expires_at);
 if unix_now().map_err(|_|"Clock unavailable")?>=expiry{return Err("Signed authority expired".into())}
 println!("DIRECT_CORE_INSTALL_PREFLIGHT_PASS\nAnchor: {}\nCandidate launcher: {}\nCandidate binary: {}\nCandidate source: {}\nBuild receipt: {}\nDrained inventory: {}\nCurrent scope: {}\nAuthority expiry unchanged: {}\nObserved current signed state only; no signature, installation, worker start, job replay or grant. Preview is not durable transaction authority.",anchor.record_sha256(),observed.candidate_artifact.launcher_sha256,observed.candidate_artifact.binary_sha256,observed.candidate_artifact.source_sha,observed.candidate_build_sha256,observed.ledger_sha256,auth.scope_digest,expiry);

 if !install{return Ok(())}

 if recover{
  let marker=record_path(stage,sequence);let build_dst=build_path(stage,sequence);let tmp=pending_launcher(&active,sequence);
  let pending_record=private(&marker,32768)?;
  if recovery_inventory(stage,sequence)?.len()>=8||private(&build_dst,8192)?!=build_raw||pinned(&tmp,32768,true)?.1!=new_raw||!absent(&pending_proof(stage,sequence)){return Err("Interrupted committed successor exact staged evidence refused".into())}
  let approved_at=unix_now().map_err(|_|"Clock unavailable")?;
  let expires=approved_at.checked_add(300).ok_or("Clock overflow")?.min(expiry);
  if expires<=approved_at{return Err("Authority expired".into())}
  let mut id=[0u8;32];SystemRandom::new().fill(&mut id).map_err(|_|"Recovery entropy unavailable")?;
  let attempt_id=id.iter().map(|b|format!("{b:02x}")).collect::<String>();
  let plan=RecoveryPlan{schema_version:1,sequence,record_sha256:anchor.record_sha256().into(),attempt_id,prior_artifact:observed.prior_artifact.clone(),candidate_artifact:observed.candidate_artifact.clone(),authority_sha256:authority_hash(auth)?,build_receipt_sha256:observed.candidate_build_sha256.clone(),history_sha256:observed.history_sha256.clone(),ledger_sha256:observed.ledger_sha256.clone(),quiescence_sha256:observed.quiescence_witness_sha256.clone(),approved_at,expires_at:expires};
  let review_sha=hash(&serde_json::to_vec(&plan).map_err(|_|"Recovery review encode refused")?);
  println!("Recover only the interrupted launcher switch to the already signed exact successor. Current active predecessor and all previous records are retained. Fresh current drain verified, no replay, no grants.");
  if !owner_confirm(&format!("RECOVER CORE {review_sha}"))?{return Err("Cancelled; previous signed launcher retained".into())}
  let recheck=||->R<()>{
   guard.assert_production_intact().map_err(|_|"Core lock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;cut.check()?;work.check()?;
   if unix_now().map_err(|_|"Clock unavailable")?>=expires||private(&marker,32768)?!=pending_record||private(&build_dst,8192)?!=build_raw||pinned(&tmp,32768,true)?.1!=new_raw||!absent(&pending_proof(stage,sequence))||pinned(new,512*1024*1024,false)?.0!=a[2]{return Err("Recovery candidate/deadline changed".into())}
   let state=verify_chain(&args)?;
   if !state.interrupted||state.head.record_sha256()!=anchor.record_sha256()||state.authority!=*auth||state.selected!=observed.prior_artifact||state.head.artifact()!=&observed.candidate_artifact||state.selected_raw!=old_raw||state.head_raw!=new_raw{return Err("Verified interrupted chain changed".into())}
   if selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Recovery drain changed: {e:?}"))?!=observed.ledger_sha256{return Err("Recovery current ledger changed".into())}Ok(())
  };
  recheck()?;
  let key=ingress.server_key().map_err(|_|"Owner server signer unavailable")?;
  let body=RecoveryBody{plan,committed_at:unix_now().map_err(|_|"Clock unavailable")?};
  let signature=signed(&key,RECOVERY_DOMAIN,&body)?;
  let raw=serde_json::to_vec(&SignedRecovery{body,signature}).map_err(|_|"Signed recovery encode refused")?;
  let path=stage.join(format!("direct-core-install-{sequence}.recovery-{}.json",hash(&raw)));
  if recovery_inventory(stage,sequence)?.len()>=8{return Err("Recovery record bound reached".into())}
  create(&path,&raw,0o600)?;sync_dir(stage)?;
  recheck()?;
  if private(&path,16384)?!=raw{return Err("Signed recovery readback refused".into())}
  fs::rename(&tmp,&active).map_err(|_|"Interrupted successor switch refused; prior signed launcher retained")?;
  sync_dir(active.parent().ok_or("Launcher parent unavailable")?)?;
  verify_committed_marker(&args)?;
  println!("DIRECT_CORE_INSTALL_RECOVERY_COMMITTED {}\nHistorical signed records retained; no V3 or execution authority changed.",hash(&raw));
  return Ok(())
 }

 // Append only the next bounded signed successor. Every previous record,
 // build receipt, launcher and executable remain immutable.
 let mut id=[0u8;32];SystemRandom::new().fill(&mut id).map_err(|_|"Successor entropy unavailable")?;
 let successor_id=id.iter().map(|b|format!("{b:02x}")).collect::<String>();
 let approved_at=if prepared_rebind.is_some(){approved_at}else{unix_now().map_err(|_|"Clock unavailable")?};
 let expires=approved_at.checked_add(300).ok_or("Clock overflow")?.min(expiry).min(standing_auth.as_ref().map_or(u64::MAX,|x|x.expires_at));
 if expires<=approved_at{return Err("Authority expired".into())}
 let body=successor::ReviewBody{schema_version:1,original_activation_sha256:hash(&commit_raw),original_approval_sha256:hash(&approval_raw),generation_manifest_sha256:mh.clone(),previous_record_sha256:anchor.record_sha256().into(),successor_id:successor_id.clone(),sequence,prior_artifact:observed.prior_artifact.clone(),candidate_artifact:observed.candidate_artifact.clone(),authority:auth.clone(),candidate_build_sha256:observed.candidate_build_sha256.clone(),quiescence_witness_sha256:observed.quiescence_witness_sha256.clone(),history_sha256:observed.history_sha256.clone(),ledger_sha256:observed.ledger_sha256.clone(),approved_at,review_expires_at:expires};
 let body_hash=hash(&serde_json::to_vec(&body).map_err(|_|"Owner review body encode refused")?);
 println!("Install only the exact new core executable and launcher B assignment. Existing scope, expiry, V3 config/marker/run, profile definitions, queue, history and receipts are retained. No new grants, no execution. Original launcher and artifact retained.");
 if let Some((_,_,_,r))=&prepared_rebind{
  println!("Additionally rebind ONLY exact reviewed PATH timestamp metadata. Original logical profiles and grants remain unchanged. Review full changed-directory inventory:\n{}",serde_json::to_string_pretty(r).map_err(|_|"Profile review display refused")?);
 }
 if let Some(s)=&standing_auth{println!("Authenticated owner-enrolled standing release policy {} request {} accepted for exact artifact; no new owner prompt.",s.policy_sha256,s.request_id);}else if !owner_confirm(&format!("INSTALL CORE {body_hash}"))?{return Err("Cancelled; no activation file written".into())}
 let marker=record_path(stage,sequence);let proof_pending=pending_proof(stage,sequence);
 let build_dst=build_path(stage,sequence);let tmp=pending_launcher(&active,sequence);
 let recheck=||->R<()>{
  guard.assert_production_intact().map_err(|_|"Core production lock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;cut.check()?;work.check()?;
  if unix_now().map_err(|_|"Clock unavailable")?>=expires||native_active(&review,&commit,stage)?!=auth.native_v3_state_sha256||pinned(&active,32768,true)?.1!=old_raw||pinned(&original,32768,true)?.1!=original_raw||pinned(&old_binary,512*1024*1024,false)?.0!=observed.prior_artifact.binary_sha256||pinned(new,512*1024*1024,false)?.0!=a[2]||private(build,8192)?!=build_input_raw{return Err("Artifact or native witness changed after owner review".into())}
  if private(&stage.join("activation-commit.json"),8192)?!=commit_raw||private(&stage.join("activation-review.approved.json"),8192)?!=approval_raw||private(&stage.join("activation-review.unapproved.json"),65536)?!=review_raw||private(&manifest,128*1024)?!=mraw||private(&setup_path,128*1024)?!=setup_raw||!absent(&marker){return Err("Original signed authority changed after owner review".into())}
  if let Some((anchor,chatgpt_digest,gemini_digest,r))=&prepared_rebind{
   let measured=profile_rebind::prepare_review(anchor,routes.doc_for(Protocol::Chatgpt),chatgpt_digest,routes.doc_for(Protocol::Gemini),gemini_digest,approved_at)
     .map_err(|e|format!("Exact profile rebind changed after owner review: {e:?}"))?;
   if measured!=*r{return Err("Exact profile timestamp review changed".into())}
  }
  if let (Some(attested),Some((request,archive)),Some(lock))=(&standing_auth,&standing_raw,&standing_guard){
   lock.check()?;if private(Path::new(&a[5]),8192)?!=*request||pinned_mode(Path::new(&a[6]),512*1024*1024,false,0o600)?.0!=*archive{return Err("Standing release archive/request changed".into())}
   let fresh=standing_release::authorize(stage,auth,&hash(&commit_raw),&mh,&heads,anchor.record_sha256(),sequence,&observed.candidate_artifact,&build_input_raw,request,archive,unix_now().map_err(|_|"Clock unavailable")?)?;
   if fresh.augmented!=attested.augmented||fresh.policy_sha256!=attested.policy_sha256||fresh.request_id!=attested.request_id{return Err("Standing release authority changed".into())}
  }
  let prior_chain=verify_chain(&args)?;
  if prior_chain.interrupted||prior_chain.head.record_sha256()!=anchor.record_sha256()||prior_chain.authority!=*auth||prior_chain.selected!=observed.prior_artifact||selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Core drain changed: {e:?}"))?!=observed.ledger_sha256{return Err("Exact owner scope or durable drained inventory changed".into())}
  Ok(())
 };
 recheck()?;
 if !absent(&proof_pending)||!absent(&tmp)||!absent(&build_dst){return Err("Prior incomplete staged install retained; review recovery required".into())}
 let key=ingress.server_key().map_err(|_|"Exact current owner server signer unavailable")?;
 let rebind_raw=if let Some((anchor,_,_,r))=&prepared_rebind{
  let message=profile_rebind::signature_message(r).map_err(|e|format!("Profile review signature message refused: {e:?}"))?;
  let signature=key.sign(&message).as_ref().iter().map(|b|format!("{b:02x}")).collect();
  let signed=profile_rebind::SignedReview{body:r.clone(),signature};
  let raw=serde_json::to_vec(&signed).map_err(|_|"Signed profile review encoding refused")?;
  // Full profile bytes were just remeasured by recheck(); verify the
  // canonical signature here, then remeasure again immediately before publication.
  profile_rebind::verify_committed_review(&raw,anchor,&profile_rebind::review_digest(r).map_err(|_|"Profile review digest refused")?,
     approved_at,unix_now().map_err(|_|"Clock unavailable")?)
    .map_err(|e|format!("Signed profile rebind review refused: {e:?}"))?;
  Some(raw)
 }else{None};
 let rsig=signed(&key,"ECLIPSE_CORE_ARTIFACT_SUCCESSOR_REVIEW_V1",&body)?;
 let sr=successor::SignedReview{body,signature:rsig};
 let rv=serde_json::to_vec(&sr).map_err(|_|"Signed review encode refused")?;
 successor::verify_fresh_review(&anchor,&rv,&observed,unix_now().map_err(|_|"Clock unavailable")?).map_err(|e|format!("Signed owner review refused: {e:?}"))?;
 let cb=successor::CommitBody{schema_version:1,review_sha256:hash(&rv),previous_record_sha256:anchor.record_sha256().into(),successor_id,sequence,committed_at:unix_now().map_err(|_|"Clock unavailable")?};
 let csig=signed(&key,"ECLIPSE_CORE_ARTIFACT_SUCCESSOR_COMMIT_V1",&cb)?;
 let sc=successor::SignedCommit{body:cb,signature:csig};
 let cv=serde_json::to_vec(&sc).map_err(|_|"Signed commit encode refused")?;
 successor::verify_committed_successor(&anchor,&rv,&cv,&observed,unix_now().map_err(|_|"Clock unavailable")?).map_err(|e|format!("Signed artifact commit refused: {e:?}"))?;
 let raw=serde_json::to_vec(&InstallRecord{review:sr,commit:sc}).map_err(|_|"Core successor record encode refused")?;
 if anchor.sequence()>0{let archive=archive_path(stage,anchor.sequence());if absent(&archive){create(&archive,&old_raw,0o700)?;}else if pinned(&archive,32768,true)?.1!=old_raw{return Err("Prior signed launcher archive differs".into())}}
 let candidate_archive=archive_path(stage,sequence);
 let rebind_sidecar=profile_rebind_path(stage,sequence);
 if !absent(&candidate_archive)||!absent(&rebind_sidecar){return Err("Prior incomplete candidate archive/profile rebind retained; review recovery required".into())}
 // The profile sidecar is inert until the exact signed artifact record
 // naming its body digest is committed AND that launcher is selected.
 if let Some(raw)=&rebind_raw{create(&rebind_sidecar,raw,0o600)?;}
 create(&candidate_archive,&new_raw,0o700)?;create(&build_dst,&build_raw,0o600)?;create(&proof_pending,&raw,0o600)?;create(&tmp,&new_raw,0o700)?;
 sync_dir(stage)?;sync_dir(active.parent().ok_or("Launcher parent unavailable")?)?;
 recheck()?;
 if private(&build_dst,8192)?!=build_raw||private(&proof_pending,32768)?!=raw||pinned(&candidate_archive,32768,true)?.1!=new_raw||pinned(&tmp,32768,true)?.1!=new_raw{return Err("Staged successor readback refused; original launcher retained".into())}
 match &rebind_raw{Some(expected)=>if private(&rebind_sidecar,2*1024*1024)?!=*expected{return Err("Staged exact profile sidecar changed".into())},None=>if !absent(&rebind_sidecar){return Err("Unbound profile sidecar appeared".into())}}
 // Publish complete signed authority FIRST. If interrupted before the
 // launcher rename, the exact prior signed worker remains selected.
 // Private stage/interlocks held; no normal competing writer may publish.
 if !absent(&marker){return Err("Existing successor marker retained".into())}
 fs::rename(&proof_pending,&marker).map_err(|_|"Signed successor publication refused; original launcher retained")?;sync_dir(stage)?;
 if private(&marker,32768)?!=raw||unix_now().map_err(|_|"Clock unavailable")?>=expires||pinned(&active,32768,true)?.1!=old_raw||pinned(&tmp,32768,true)?.1!=new_raw{return Err("Signed successor staged; original launcher retained; reviewed recovery needed".into())}
 fs::rename(&tmp,&active).map_err(|_|"Core launcher switch refused; original launcher retained; signed successor retained")?;
 sync_dir(active.parent().ok_or("Launcher parent unavailable")?)?;
 // The same startup verifier that the installed binary uses must pass
 // while all writer locks are still held. No worker is spawned here.
 verify_committed_marker(&args)?;
 if rebind_profile{
  if profile_rebind::verified_effective_ready().map_err(|_|"Profile rebind readiness unavailable")?{
   println!("PROFILE_TIMESTAMP_REBIND_COMMITTED_METADATA_VERIFIED");
  }else{
   println!("PROFILE_TIMESTAMP_REBIND_COMMITTED_PROFILE_HELD");
  }
 }
 println!("DIRECT_CORE_INSTALL_COMMITTED {}\nSequence: {sequence}\nOriginal and intermediate signed core artifacts and launchers retained. No V3 or authority change; no execution performed. Resume the exact existing service and Bridge normally for live qualification.",hash(&raw));
 Ok(())
}

