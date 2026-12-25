//! Owner-local second exact artifact-only correction; original generation and first repair retained.
//! No original authorization, signed commit, scope, queue, V3 config or expiry changes.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{LocalReviewRoutes,RootPolicy},global_admission::{HistoryBinding,Scope},protocol::Protocol,production_drain::DrainGuard,production_interlock::{self,Interlock},https_ingress::{self,Ingress},tunnel_discovery_state,approved_runner::unix_now};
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
 let mut a=std::env::args().skip(1).collect::<Vec<_>>();let inspect=a.first().is_some_and(|v|v=="--inspect");if inspect{a.remove(0);}
 if a.len()!=4{return Err("Usage: generation_artifact_repair2 [--inspect] PRIVATE_STAGE NEW_BINARY NEW_BINARY_SHA256 NEW_SOURCE_SHA".into())}
 const PREPARED_CORE_SOURCE:&str="e95a83f90b89371b2f04a3ddb9e7f2cffc571340";
 if a[3]!=PREPARED_CORE_SOURCE{return Err("Require exact already prepared production core source; do not rebuild or substitute it".into())}
 let stage=Path::new(&a[0]);let new=Path::new(&a[1]);if !hex(&a[2],64)||!hex(&a[3],40)||!safe_path(stage)||stage.canonicalize().map_err(|_|"Stage canonical path unavailable")?!=stage{return Err("Exact owner repair inputs required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage required".into())}
 if !inspect&&(!io::stdin().is_terminal()||!io::stdout().is_terminal()){return Err("Owner local TTY required".into())}
 if inspect{println!("REPAIR2_INSPECT original signed artifacts and exact candidate");}
 let commit_path=stage.join("activation-commit.json");let approval_path=stage.join("activation-review.approved.json");let review_path=stage.join("activation-review.unapproved.json");let first_path=stage.join("generation-artifact-recovery.json");let marker=stage.join("generation-artifact-recovery-2.json");
 if !absent(&marker){return Err("Existing second repair marker retained; no further repair".into())}
 let(commit,commit_sha,_)=canonical(&commit_path,8192)?;let(approval,approval_sha,_)=canonical(&approval_path,8192)?;let(review,review_sha,review_len)=canonical(&review_path,65536)?;let(first,first_sha,_)=canonical(&first_path,8192)?;
 let cb=&commit["body"];let fb=&first["body"];if !(24001..=65536).contains(&review_len)||field(cb,"review_sha256")?!=review_sha||field(cb,"approval_sha256")?!=approval_sha||fb["review_bytes"].as_u64()!=Some(review_len as u64){return Err("Original signed review size or digest differs".into())}
 let g=&review["generation_review"];let active=path_field(g,"active_launcher")?;let original=stage.join("bridge-launch.generation-final.sh");let first_witness=stage.join("bridge-launch.artifact-recovery-1.sh");
 let(original_sha,original_raw)=pinned(&original,32768,true)?;let(old_sha,old_raw)=pinned(&active,32768,true)?;
 if original_sha!=field(cb,"launcher_sha256")?||old_sha!=field(fb,"new_launcher_sha256")?{return Err("Original/first signed launcher differs".into())}
 let original_binary=launcher_binary(&original_raw)?;let old_binary=launcher_binary(&old_raw)?;
 if pinned(&original_binary,512*1024*1024,false)?.0!=field(cb,"candidate_binary_sha256")?||original_binary!=path_field(g,"candidate_binary_path")?||pinned(&old_binary,512*1024*1024,false)?.0!=field(fb,"new_binary_sha256")?||production_controller::artifact_repair_launcher(&original_raw,&old_binary).map_err(|e|format!("First repair launcher refused: {e:?}"))?!=old_raw||pinned(new,512*1024*1024,false)?.0!=a[2]||a[2]==field(cb,"candidate_binary_sha256")?||a[2]==field(fb,"new_binary_sha256")?||a[3]==field(cb,"candidate_source_sha")?||a[3]==field(fb,"new_source_sha")?{return Err("Original/first/new exact binary identity refused".into())}
 if !absent(&first_witness)&&pinned(&first_witness,32768,true)?.1!=old_raw{return Err("First repair launcher history differs".into())}
 let new_raw=production_controller::artifact_repair_launcher(&old_raw,new).map_err(|e|format!("Second exact launcher repair refused: {e:?}"))?;let new_sha=hash(&new_raw);
 let manifest=stage.join("generation-manifest.json");if hash(&private(&manifest,128*1024)?)!=field(cb,"generation_manifest_sha256")?{return Err("Original manifest changed".into())}
 let launcher_text=std::str::from_utf8(&old_raw).map_err(|_|"Launcher invalid")?;let c=assignment(launcher_text,"C")?;let history_path=PathBuf::from(assignment(launcher_text,"H")?);let history_sha=field(&serde_json::from_slice::<Value>(&private(&manifest,128*1024)?).map_err(|_|"Manifest invalid")?["preview"],"history_digest")?.to_owned();
 let fence=Path::new(&c).join("fence-manifest.json");let fence_sha=hash(&private(&fence,128*1024)?);
 let args=review_args(&old_raw,&history_sha,&fence_sha)?;
 if Path::new(&args[13])!=manifest||args[14]!=field(cb,"generation_manifest_sha256")?||active!=Path::new(&c).join("bridge-launch.sh"){return Err("Signed launcher points to different stage".into())}
 let paths=WorkerPaths::under(Path::new(&args[1])).map_err(|e|format!("Worker paths refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let current=RootPolicy::load_private(Path::new(&args[3])).map_err(|e|format!("Current policy refused: {e:?}"))?;
 let prior_policy=RootPolicy::load_private(Path::new(&args[15])).map_err(|e|format!("Prior policy refused: {e:?}"))?;
 let history=HistoryBinding::new(&history_path,&history_sha).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&args[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Scope refused: {e:?}"))?;
 let prior_ingress=Ingress::open(Path::new(&args[18]),&routes,&prior_policy).map_err(|e|format!("Prior ingress refused: {e:?}"))?;
 let pin=field(&prior_ingress.registered_only_public_setup().map_err(|e|format!("Prior pin refused: {e:?}"))?,"server_public_key")?.to_owned();
 https_ingress::verify_generation_activation_commit(&commit,&approval,&pin).map_err(|e|format!("Original commit verification refused: {e:?}"))?;https_ingress::verify_generation_artifact_repair(&first,&commit,&approval,&pin).map_err(|e|format!("First signed repair verification refused: {e:?}"))?;
 if inspect{println!("REPAIR2_INSPECT prior history and production drain");}
 let witness=production_controller::resume_witness(&paths,&routes,&scope,&history,&prior_policy).map_err(|e|format!("Prior drain witness refused: {e:?}"))?;
 let drain=DrainGuard::acquire_resume(&fence,&fence_sha,&witness,routes.route_digest()).map_err(|e|e.code())?;
 if !drain.matches_history(&history){return Err("History changed".into())}let n=unix_now().map_err(|_|"Clock unavailable")?;let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;let digest=binding.digest().map_err(|_|"Drain digest unavailable")?;
 let guard=Interlock::acquire_production(&binding,&digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 // The existing owner root retains the discovery publisher state and
 // loopback listener lock shared by all sibling generations. The helper
 // intentionally accepts only this original owner root, not a sibling.
 if inspect{println!("REPAIR2_INSPECT original discovery owner and loopback idle");}
 let _transport_idle=eclipse_bridge_rust_experiment::managed_transport::acquire_generation_transport_idle(Path::new(&args[18]),&routes,&prior_policy)?;
 let vp=&review["v3_plan"];let vp_raw=serde_json::to_vec(vp).map_err(|_|"V3 plan encoding refused")?;let vp_sha=hash(&vp_raw);
 if vp_sha!=field(cb,"v3_plan_sha256")?||field(&review,"v3_plan_sha256")?!=vp_sha||path_field(vp,"activation_commit_path")?!=commit_path{return Err("Original V3 plan differs".into())}
 let native=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release");let cutlock=native.join("cutover.lock");let worker=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock");
 if path_field(vp,"native_lock_path")?!=cutlock||path_field(vp,"worker_lock_path")?!=worker{return Err("Native lock path differs".into())}
 if inspect{println!("REPAIR2_INSPECT native cutover and worker locks");}
 let lock=Lock::take(&cutlock,None)?;let worker_lock=Lock::take(worker,Some((vp["worker_lock_dev"].as_u64().ok_or("Native worker dev")?,vp["worker_lock_ino"].as_u64().ok_or("Native worker ino")?)))?;
 let deployment=field(vp,"new_deployment")?;let old_deploy=field(vp,"old_deployment")?;if !hex(deployment,64)||!hex(old_deploy,64)||deployment==old_deploy{return Err("Native token refused".into())}
 let pending=native.join("rebind-pending");
 if path_field(vp,"native_pending_path")?!=pending||!absent(&pending){return Err("Native rebind still pending, refuse second core repair".into())}
 // The existing V3 carrier is stopped and exact worker lock held. Its
 // independent held request/receipt slots are untouched by this core-only
 // correction; only original signed config/setup/marker/run identities matter.
 let native_readback=||->R<()>{lock.check()?;worker_lock.check()?;
  if !absent(&pending){return Err("Native rebind became pending".into())}
  for(path_key,sha_key)in [("new_config_path","v3_config_sha256"),("new_setup_path","generation_setup_sha256"),("new_marker_path","v3_marker_sha256")]{if hash(&private(&path_field(vp,path_key)?,256*1024)?)!=field(cb,sha_key)?{return Err("Signed native evidence differs".into())}}
  if pinned(Path::new("/data/data/com.termux/files/home/.eclipse-services/eclipse-execution/run"),32768,true)?.0!=field(vp,"new_run_sha256")?{return Err("Native signed run changed".into())}Ok(())
 };native_readback()?;
 let verify=||->R<()>{guard.assert_production_intact().map_err(|_|"Production lock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;native_readback()?;
  if pinned(&active,32768,true)?.1!=old_raw||pinned(&original,32768,true)?.1!=original_raw||pinned(&original_binary,512*1024*1024,false)?.0!=field(cb,"candidate_binary_sha256")?||pinned(&old_binary,512*1024*1024,false)?.0!=field(fb,"new_binary_sha256")?||hash(&private(&first_path,8192)?)!=first_sha||(!absent(&first_witness)&&pinned(&first_witness,32768,true)?.1!=old_raw)||pinned(new,512*1024*1024,false)?.0!=a[2]||hash(&private(&review_path,65536)?)!=review_sha||hash(&private(&approval_path,8192)?)!=approval_sha||hash(&private(&commit_path,8192)?)!=commit_sha||!absent(&marker){return Err("Exact signed repair evidence changed".into())}
  production_controller::verify_generation_artifact_repair_v2_preflight(&paths,&routes,&scope,&history,&current,&args).map_err(|e|format!("Corrected generation preflight refused: {e:?}"))?;Ok(())
 };
 if inspect{println!("REPAIR2_INSPECT active generation signed scope and strict drained state");}
 verify()?;
 if inspect{println!("REPAIR2_PREFLIGHT_PASS; no owner prompt, signature, launcher or repair marker written");return Ok(())}
 let approved_at=unix_now().map_err(|_|"Clock unavailable")?;let expires_at=approved_at+300;
 let mut body=json!({"schema_version":2,"reason":"native_ipc_regular_publication_and_hold_continuity","original_commit_sha256":commit_sha,"original_approval_sha256":approval_sha,"original_review_sha256":review_sha,"generation_manifest_sha256":cb["generation_manifest_sha256"],"ingress_setup_sha256":cb["ingress_setup_sha256"],"prior_scope_digest":cb["prior_scope_digest"],"new_scope_digest":cb["new_scope_digest"],"server_public_key":pin,"previous_repair_sha256":first_sha,"previous_launcher_sha256":old_sha,"previous_binary_sha256":fb["new_binary_sha256"],"previous_source_sha":fb["new_source_sha"],"new_launcher_sha256":new_sha,"new_binary_sha256":a[2],"new_source_sha":a[3],"review_bytes":review_len,"approved_at":approved_at,"expires_at":expires_at});
 let owner_sha=hash(&serde_json::to_vec(&body).map_err(|_|"Repair review encoding refused")?);
 println!("Original signed authorization, first repair and drained active generation verified. Second artifact-only correction: regular native IPC no-replace publication and receipt-only continuity on hold. All scopes, grants, history, V3 configuration/held slots and expiry unchanged.\nOld core: {}\nNew core: {}\nOld binary SHA: {}\nNew binary SHA: {}\nNew launcher SHA: {}",field(fb,"new_source_sha")?,a[3],field(fb,"new_binary_sha256")?,a[2],new_sha);
 if !owner_confirm(&format!("REPAIR GENERATION ARTIFACT 2 {owner_sha}"))?{return Err("Cancelled; no repair state written".into())}
 verify()?;let committed_at=unix_now().map_err(|_|"Clock unavailable")?;if committed_at>expires_at{return Err("Owner repair review expired".into())}
 body["owner_review_sha256"]=owner_sha.into();body["committed_at"]=committed_at.into();
 let proof=prior_ingress.sign_generation_artifact_repair_v2(&body,&first,&commit,&approval).map_err(|e|format!("Second artifact repair signature refused: {e:?}"))?;
 https_ingress::verify_generation_artifact_repair_v2(&proof,&first,&commit,&approval,&pin).map_err(|e|format!("Second artifact repair proof refused: {e:?}"))?;
 if absent(&first_witness){create(&first_witness,&old_raw,0o700)?;sync_dir(stage)?;}if pinned(&first_witness,32768,true)?.1!=old_raw{return Err("First repaired launcher history readback refused".into())}
 let raw=serde_json::to_vec(&proof).map_err(|_|"Repair signature encoding refused")?;
 let pending_proof=stage.join("generation-artifact-recovery-2.pending");let tmp=active.with_file_name("bridge-launch.artifact-repair-2.pending");
 if !absent(&pending_proof)||!absent(&tmp){return Err("Prior pending repair artifacts retained; review recovery required".into())}
 create(&pending_proof,&raw,0o600)?;create(&tmp,&new_raw,0o700)?;sync_dir(stage)?;sync_dir(active.parent().ok_or("Launcher parent unavailable")?)?;
 verify()?;if unix_now().map_err(|_|"Clock unavailable")?>expires_at||pinned(&tmp,32768,true)?.1!=new_raw||private(&pending_proof,8192)?!=raw{return Err("Final repair evidence changed; original launcher retained".into())}
 fs::rename(&tmp,&active).map_err(|_|"Launcher atomic repair refused")?;sync_dir(active.parent().ok_or("Launcher parent unavailable")?)?;
 if pinned(&active,32768,true)?.1!=new_raw||private(&pending_proof,8192)?!=raw||!absent(&marker){return Err("Repair incomplete; launcher blocked until reviewed recovery".into())}
 // Exclusive production/native/transport guards and the private stage are
 // still held; no other normal writer may enter. Rename the complete synced
 // proof last, never expose a partial record or rely on Android hard links.
 if !absent(&marker){return Err("Repair marker already present; refuse replacement".into())}
 fs::rename(&pending_proof,&marker).map_err(|_|"Repair marker publication failed; launcher blocked")?;sync_dir(stage)?;
 let final_meta=fs::symlink_metadata(&marker).map_err(|_|"Repair proof metadata unavailable")?;
 if !final_meta.is_file()||final_meta.nlink()!=1||final_meta.uid()!=unsafe{libc::geteuid()}||final_meta.mode()&0o7777!=0o600||!absent(&pending_proof)||private(&marker,8192)?!=raw{return Err("Repair proof readback refused".into())}
 println!("GENERATION_ARTIFACT_REPAIR_2_COMMITTED {}\nOriginal approval, commit and first repair retained; no worker started. Native V3 state unchanged.",hash(&raw));Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
#[cfg(test)]mod tests{use super::*;
 #[test]fn replaces_only_single_binary_line(){let raw=b"#!/bin/bash\nB=/old/production_bridge_visual\nexec \"$B\" status\n";let new=production_controller::artifact_repair_launcher(raw,Path::new("/new/production_bridge_visual")).unwrap();assert_eq!(new,b"#!/bin/bash\nB=/new/production_bridge_visual\nexec \"$B\" status\n");assert!(production_controller::artifact_repair_launcher(b"B=/one/production_bridge_visual\nB=/two/production_bridge_visual\n",Path::new("/new/production_bridge_visual")).is_err());assert!(production_controller::artifact_repair_launcher(raw,Path::new("/new/$(bad)/production_bridge_visual")).is_err());}
 #[test]fn never_evaluates_shell(){let mut raw=String::from("C=/root/cut\nW=/root/state\nH=/root/history\n");let a="\"$W\" \"$C/routes.json\" /root/policy \"$H\" \"$HASH\" epoch /root/auth \"$C/fence-manifest.json\" \"$M\" /root/profile - /root/ingress /root/manifest ab /root/oldpolicy /root/oldregistry /root/newregistry /root/oldingress";raw.push_str(&format!(" exec \"$B\" resume-generation {a}\n exec \"$B\" status-watch-generation {a}\n"));assert_eq!(review_args(raw.as_bytes(),"hh","ff").unwrap().len(),19);assert!(review_args(raw.replace("epoch","$(touch)").as_bytes(),"hh","ff").is_err());}
}