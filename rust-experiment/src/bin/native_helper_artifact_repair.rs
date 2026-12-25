//! Owner-local signed replacement approval for the exact pending V3 helper only.
//! Never stops the healthy managed HTTPS worker or alters prior activation.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{production_controller::{self},production_review::{LocalReviewRoutes,RootPolicy},https_ingress::{self,Ingress},tunnel_discovery_state,approved_runner::unix_now};
use serde_json::{Value,json};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};
type R<T>=Result<T,String>;
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(v:&str,n:usize)->bool{v.len()==n&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn safe_path(p:&Path)->bool{p.is_absolute()&&p.to_str().is_some_and(|s|s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/_.-".contains(&b)))&&p.components().all(|c|matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_)))}
fn same(a:&Metadata,b:&Metadata)->bool{(a.uid(),a.mode(),a.dev(),a.ino(),a.nlink(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.uid(),b.mode(),b.dev(),b.ino(),b.nlink(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec())}
fn pinned(path:&Path,cap:u64,keep:bool)->R<(String,Vec<u8>)>{
 if !safe_path(path)||path.canonicalize().map_err(|_|"Artifact canonical path refused")?!=path{return Err("Artifact path refused".into())}
 let m=fs::symlink_metadata(path).map_err(|_|"Artifact metadata unavailable")?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700||m.nlink()!=1||m.len()==0||m.len()>cap{return Err("Artifact owner700 identity refused".into())}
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
fn review_args(raw:&[u8],history_sha:&str,fence_sha:&str)->R<Vec<String>>{
 let text=std::str::from_utf8(raw).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let w=assignment(text,"W")?;let h=assignment(text,"H")?;
 let run=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" resume-generation ")).collect::<Vec<_>>();
 let status=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" status-watch-generation ")).collect::<Vec<_>>();
 if run.len()!=1||status.len()!=1{return Err("Exact signed launcher resume/status lines missing".into())}
 let parse=|s:&str|->R<Vec<String>>{let mut out=vec!["review-generation".into()];for token in s.split_ascii_whitespace(){let literal=if token.starts_with('"')&&token.ends_with('"')&&token.len()>2{&token[1..token.len()-1]}else{token};let v=match literal{"$W"=>w.clone(),"$H"=>h.clone(),"$HASH"=>history_sha.into(),"$M"=>fence_sha.into(),v if v.starts_with("$C/")=>format!("{c}/{}", &v[3..]),v=>v.into()};if v.contains('$')||v.contains('"')||v.bytes().any(|b|!b.is_ascii_alphanumeric()&&!b"/_.-".contains(&b)){return Err("Unexpected signed launcher argument".into())}out.push(v)}Ok(out)};
 let res=parse(run[0])?;let stat=parse(status[0])?;
 if stat.len()!=19||res.len()<19||res[..19]!=stat[..]{return Err("Signed launcher resume/status scope differs".into())}
 if res.len()>19&&(res.len()!=26||res[19]!="--native-fs"||res[23]!="--capability-policy"){return Err("Unexpected native capability flags".into())}
 Ok(stat)
}
struct Lock{file:File,path:PathBuf,stamp:Metadata}
impl Lock{fn take(path:&Path,devino:Option<(u64,u64)>)->R<Self>{
 let m=fs::symlink_metadata(path).map_err(|_|"Existing native lock unavailable")?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o600||path.canonicalize().map_err(|_|"Lock canonical path unavailable")?!=path||devino.is_some_and(|v|v!=(m.dev(),m.ino())){return Err("Native lock identity refused".into())}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Native lock open refused")?;
 if !same(&m,&f.metadata().map_err(|_|"Native lock descriptor unavailable")?)||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("Native worker/cutover not idle".into())}Ok(Self{file:f,path:path.into(),stamp:m})
 }fn check(&self)->R<()>{if !same(&self.stamp,&self.file.metadata().map_err(|_|"Native lock changed")?)||!same(&self.stamp,&fs::symlink_metadata(&self.path).map_err(|_|"Native lock changed")?){return Err("Native lock identity changed".into())}Ok(())}}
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
fn run()->R<()>{
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.len()!=3{return Err("Usage: native_helper_artifact_repair PRIVATE_STAGE NATIVE_DEPLOYMENT_TOKEN NEW_HELPER_SHA256".into())}
 let stage=Path::new(&a[0]);let tok=&a[1];let wanted=&a[2];
 if !hex(tok,64)||!hex(wanted,64)||!safe_path(stage)||stage.canonicalize().map_err(|_|"Stage canonical path unavailable")?!=stage{return Err("Exact private stage, deployment and new helper SHA required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage refused".into())}
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local TTY required".into())}
 let cp=stage.join("activation-commit.json");let ap=stage.join("activation-review.approved.json");let rp=stage.join("activation-review.unapproved.json");let mp=stage.join("generation-artifact-recovery.json");let marker=stage.join("native-helper-artifact-repair.json");
 if !absent(&marker){return Err("Existing native helper repair proof retained; never overwrite".into())}
 let(commit,csha,_)=canonical(&cp,8192)?;let(approval,asha,_)=canonical(&ap,8192)?;let(review,rsha,_)=canonical(&rp,65536)?;let(managed,msha,_)=canonical(&mp,8192)?;
 let cb=&commit["body"];if field(cb,"review_sha256")?!=rsha||field(cb,"approval_sha256")?!=asha{return Err("Original signed review digest differs".into())}
 let g=&review["generation_review"];let active=path_field(g,"active_launcher")?;let original=stage.join("bridge-launch.generation-final.sh");let(old_launch,old_raw)=pinned(&original,32768,true)?;
 if old_launch!=field(cb,"launcher_sha256")?||pinned(&launcher_binary(&old_raw)?,512*1024*1024,false)?.0!=field(cb,"candidate_binary_sha256")?{return Err("Original managed artifact changed".into())}
 let(managed_launcher_sha,active_raw)=pinned(&active,32768,true)?;
 let mb=&managed["body"];let active_binary=launcher_binary(&active_raw)?;
 if managed_launcher_sha!=field(mb,"new_launcher_sha256")?||pinned(&active_binary,512*1024*1024,false)?.0!=field(mb,"new_binary_sha256")?||production_controller::artifact_repair_launcher(&old_raw,&active_binary).map_err(|e|format!("Managed repair launcher refused: {e:?}"))?!=active_raw{return Err("Managed repair artifact mismatch".into())}
 let manifest=stage.join("generation-manifest.json");if hash(&private(&manifest,128*1024)?)!=field(cb,"generation_manifest_sha256")?{return Err("Original generation manifest changed".into())}
 let launcher_text=std::str::from_utf8(&old_raw).map_err(|_|"Launcher invalid")?;let c=assignment(launcher_text,"C")?;
 let mf:Value=serde_json::from_slice(&private(&manifest,128*1024)?).map_err(|_|"Manifest invalid")?;let h=field(&mf["preview"],"history_digest")?;let fence=Path::new(&c).join("fence-manifest.json");let fsha=hash(&private(&fence,128*1024)?);
 let args=review_args(&old_raw,h,&fsha)?;
 if Path::new(&args[13])!=manifest||args[14]!=field(cb,"generation_manifest_sha256")?||active!=Path::new(&c).join("bridge-launch.sh"){return Err("Original launcher stage differs".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let prior_policy=RootPolicy::load_private(Path::new(&args[15])).map_err(|e|format!("Prior root policy refused: {e:?}"))?;
 let prior=Ingress::open(Path::new(&args[18]),&routes,&prior_policy).map_err(|e|format!("Prior ingress refused: {e:?}"))?;
 let pin=field(&prior.registered_only_public_setup().map_err(|e|format!("Prior server pin refused: {e:?}"))?,"server_public_key")?.to_owned();
 https_ingress::verify_generation_activation_commit(&commit,&approval,&pin).map_err(|e|format!("Original activation signature refused: {e:?}"))?;
 https_ingress::verify_generation_artifact_repair(&managed,&commit,&approval,&pin).map_err(|e|format!("Managed repair signature refused: {e:?}"))?;
 let vp=&review["v3_plan"];let vp_sha=hash(&serde_json::to_vec(vp).map_err(|_|"V3 plan encoding refused")?);
 if vp_sha!=field(cb,"v3_plan_sha256")?||vp_sha!=field(&review,"v3_plan_sha256")?||path_field(vp,"activation_commit_path")?!=cp||field(vp,"new_deployment")?!=tok{return Err("Exact original V3 plan differs".into())}
 let native=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release");let cutlock=native.join("cutover.lock");let worklock=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock");
 if path_field(vp,"native_lock_path")?!=cutlock||path_field(vp,"worker_lock_path")?!=worklock{return Err("Native lock path differs".into())}
 let lock=Lock::take(&cutlock,None)?;let worker=Lock::take(worklock,Some((vp["worker_lock_dev"].as_u64().ok_or("Worker device missing")?,vp["worker_lock_ino"].as_u64().ok_or("Worker inode missing")?)))?;
 let dep=native.join(format!("deployment-{tok}"));let np=dep.join("rebind-plan.json");let pending=native.join("rebind-pending");let np_bytes=private(&np,128*1024)?;let np_sha=hash(&np_bytes);let native_plan:Value=serde_json::from_slice(&np_bytes).map_err(|_|"Native plan JSON refused")?;
 if path_field(vp,"native_pending_path")?!=pending||field(&native_plan,"v3_plan_sha256")?!=vp_sha||path_field(&native_plan,"approval_path")?!=ap||path_field(&native_plan,"review_path")?!=rp{return Err("Native pending plan scope differs".into())}
 for k in ["old_deployment","new_deployment","old_config_path","old_config_sha256","new_config_path","new_config_sha256","candidate_binary_path","candidate_binary_sha256","activation_commit_path","new_setup_path","new_marker_path","native_pending_path","native_receipt_path","old_run_sha256","new_run_sha256","worker_lock_path","native_lock_path","worker_lock_dev","worker_lock_ino","native_helper_sha256","managed_old_launcher_sha256"]{if !vp.get(k).is_some_and(|v|native_plan.get(k)==Some(v)){return Err(format!("Native pending plan differs at {k}"))}}
 let old_token=field(vp,"old_deployment")?;if !hex(old_token,64)||old_token==tok{return Err("Old deployment token refused".into())}
 let pending_expected=format!("schema=1\nold_deployment={old_token}\nnew_deployment={tok}\nv3_plan_sha256={vp_sha}\nnative_plan_sha256={np_sha}\n");
 let pending_sha=hash(pending_expected.as_bytes());let old_sha=field(vp,"native_helper_sha256")?;
 let helper=native.join("github_v3_release");let backup=dep.join("native-helper.prior");let next=native.join("github_v3_release.next");
 let verify=||->R<()>{
  lock.check()?;worker.check()?;
  if !absent(&marker)||hash(&private(&cp,8192)?)!=csha||hash(&private(&ap,8192)?)!=asha||hash(&private(&rp,65536)?)!=rsha||hash(&private(&mp,8192)?)!=msha||hash(&private(&manifest,128*1024)?)!=field(cb,"generation_manifest_sha256")?||pinned(&active,32768,true)?.1!=active_raw||pinned(&active_binary,512*1024*1024,false)?.0!=field(mb,"new_binary_sha256")?{return Err("Original or repaired managed evidence changed".into())}
  if private(&pending,8192)?!=pending_expected.as_bytes()||hash(&private(&np,128*1024)?)!=np_sha||hash(&private(&path_field(&native_plan,"v3_plan_path")?,128*1024)?)!=vp_sha{return Err("Native pending plan changed".into())}
  for(path_key,sha_key)in [("new_config_path","v3_config_sha256"),("new_setup_path","generation_setup_sha256"),("new_marker_path","v3_marker_sha256")]{if hash(&private(&path_field(vp,path_key)?,256*1024)?)!=field(cb,sha_key)?{return Err("Signed native evidence differs".into())}}
  if pinned(Path::new("/data/data/com.termux/files/home/.eclipse-services/eclipse-execution/run"),32768,true)?.0!=field(vp,"new_run_sha256")?||pinned(&path_field(vp,"candidate_binary_path")?,512*1024*1024,false)?.0!=field(vp,"candidate_binary_sha256")?{return Err("Signed native run or candidate changed".into())}
  if pinned(&helper,512*1024*1024,false)?.0!=old_sha||pinned(&backup,512*1024*1024,false)?.0!=old_sha||pinned(&next,512*1024*1024,false)?.0!=*wanted||old_sha==wanted{return Err("Old, backup or new native helper digest differs".into())}Ok(())
 };verify()?;
 let approved_at=unix_now().map_err(|_|"Clock unavailable")?;let expires_at=approved_at+300;
 let mut body=json!({"schema_version":1,"reason":"native_preflight_config_argument","original_commit_sha256":csha,"original_approval_sha256":asha,"original_review_sha256":rsha,"generation_manifest_sha256":cb["generation_manifest_sha256"],"prior_scope_digest":cb["prior_scope_digest"],"new_scope_digest":cb["new_scope_digest"],"server_public_key":pin,"v3_plan_sha256":vp_sha,"native_plan_sha256":np_sha,"native_pending_sha256":pending_sha,"native_deployment":tok,"new_run_sha256":vp["new_run_sha256"],"original_helper_sha256":old_sha,"backup_helper_sha256":old_sha,"new_helper_sha256":wanted,"managed_recovery_sha256":msha,"approved_at":approved_at,"expires_at":expires_at});
 let digest=hash(&serde_json::to_vec(&body).map_err(|_|"Native helper review encoding refused")?);
 println!("Review only native V3 helper CONFIG-argument correction. Managed HTTPS remains running. Original signed scope, authorization, deployment plan, pending marker, run and config unchanged.\nOld native helper SHA: {old_sha}\nNew native helper SHA: {wanted}\nInstall window ends: {expires_at}");
 if !owner_confirm(&format!("REPAIR NATIVE HELPER {digest}"))?{return Err("Cancelled; no native helper proof written".into())}
 verify()?;let committed=unix_now().map_err(|_|"Clock unavailable")?;if committed>expires_at{return Err("Owner repair review expired".into())}
 body["owner_review_sha256"]=digest.into();body["committed_at"]=committed.into();
 let signed=prior.sign_native_helper_artifact_repair(&body,&commit,&approval,&managed).map_err(|e|format!("Native helper proof signing refused: {e:?}"))?;
 https_ingress::verify_native_helper_artifact_repair(&signed,&commit,&approval,&managed,&pin).map_err(|e|format!("Native helper proof verification refused: {e:?}"))?;
 let bytes=serde_json::to_vec(&signed).map_err(|_|"Proof encode refused")?;let tmp=stage.join("native-helper-artifact-repair.pending");
 if !absent(&tmp){return Err("Previous pending proof retained".into())}create(&tmp,&bytes,0o600)?;sync_dir(stage)?;verify()?;
 if unix_now().map_err(|_|"Clock unavailable")?>expires_at||private(&tmp,8192)?!=bytes||!absent(&marker){return Err("Final proof evidence or review window changed".into())}
 fs::rename(&tmp,&marker).map_err(|_|"Native helper proof publication refused")?;sync_dir(stage)?;
 let m=fs::symlink_metadata(&marker).map_err(|_|"Native helper proof metadata unavailable")?;if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o600||private(&marker,8192)?!=bytes{return Err("Native helper proof readback refused".into())}
 println!("NATIVE_HELPER_REPAIR_PROOF {}\nOriginal artifacts retained; helper not installed. Use reviewed native installer before expiry.",hash(&bytes));Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
