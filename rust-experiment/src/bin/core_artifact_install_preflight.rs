//! Owner-local artifact-only installation preflight. Does not sign, install, or execute.
//! Exact current signed authority and all durable execution state remain unchanged.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{LocalReviewRoutes,RootPolicy},global_admission::{HistoryBinding,Scope},protocol::Protocol,production_drain::DrainGuard,production_interlock::{self,Interlock},https_ingress::{self,Ingress},tunnel_discovery_state,approved_runner::unix_now};
#[path="../core_artifact_successor_verify.rs"] mod successor;
use eclipse_bridge_rust_experiment::approved_runner;
use successor::{Authority,ArtifactIdentity,Observed};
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

fn req(v:&Value,k:&str)->R<u64>{v[k].as_u64().filter(|n|*n>0).ok_or_else(||format!("Missing exact {k}"))}
fn same_field(a:&Value,b:&Value,k:&str)->R<()>{
 if !a.get(k).is_some_and(|x|b.get(k)==Some(x)){return Err(format!("Signed evidence differs: {k}"))}Ok(())
}
fn raw_json(path:&Path,cap:u64)->R<(Value,Vec<u8>)>{
 let raw=private(path,cap)?;let v=serde_json::from_slice(&raw).map_err(|_|"Evidence JSON invalid")?;Ok((v,raw))
}
fn native_active(review:&Value,commit:&Value,stage:&Path,cut:&Lock,work:&Lock)->R<String>{
 cut.check()?;work.check()?;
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
 let native_helper_sha=pinned(&release.join("github_v3_release"),512*1024*1024,false)?.0;
 if p["native_helper_sha256"]!=native_helper_sha{return Err("Native helper differs from signed deployment; reviewed maintenance adapter needed".into())}
 if pinned(&path_field(p,"candidate_binary_path")?,512*1024*1024,false)?.0!=field(p,"candidate_binary_sha256")?{return Err("Signed native candidate changed".into())}
 let snapshot=json!({"plan_sha256":plan_sha,"v3_plan_sha256":ph,"receipt_sha256":hash(&receipt_raw),"active_run_sha256":active_sha,"native_helper_sha256":native_helper_sha,"config_sha256":cb["v3_config_sha256"],"setup_sha256":cb["generation_setup_sha256"],"marker_sha256":cb["v3_marker_sha256"],"pending_absent":true,"worker_lock_dev":p["worker_lock_dev"],"worker_lock_ino":p["worker_lock_ino"]});
 Ok(hash(&serde_json::to_vec(&snapshot).map_err(|_|"Native evidence encode refused")?))
}
fn run()->R<()>{
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.len()!=5{return Err("Usage: core_artifact_install_preflight PRIVATE_STAGE NEW_BINARY NEW_BINARY_SHA256 NEW_SOURCE_SHA PRIVATE_BUILD_RECEIPT".into())}
 let stage=Path::new(&a[0]);let new=Path::new(&a[1]);let build=Path::new(&a[4]);
 if !hex(&a[2],64)||!hex(&a[3],40)||!safe_path(stage)||stage.canonicalize().map_err(|_|"Stage refused")?!=stage{return Err("Exact owner-local inputs required".into())}
 let sm=fs::symlink_metadata(stage).map_err(|_|"Stage unavailable")?;
 if !sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o7777!=0o700{return Err("Private stage required".into())}
 for name in ["generation-artifact-recovery.json","generation-artifact-recovery-2.json","direct-core-install.json","direct-core-install.pending"]{
  if !absent(&stage.join(name)){return Err("Original artifact anchor only; existing repair/successor requires a separate adapter".into())}
 }
 let (commit,commit_raw)=raw_json(&stage.join("activation-commit.json"),8192)?;
 let (approval,approval_raw)=raw_json(&stage.join("activation-review.approved.json"),8192)?;
 let (review,review_raw)=raw_json(&stage.join("activation-review.unapproved.json"),65536)?;
 let cb=&commit["body"];
 if cb["review_sha256"]!=hash(&review_raw)||cb["approval_sha256"]!=hash(&approval_raw){return Err("Signed review evidence differs".into())}
 let g=&review["generation_review"];let active=path_field(g,"active_launcher")?;let original=stage.join("bridge-launch.generation-final.sh");
 let(old_sha,old_raw)=pinned(&original,32768,true)?;
 if old_sha!=field(cb,"launcher_sha256")?||pinned(&active,32768,true)?.1!=old_raw{return Err("Original active launcher differs".into())}
 let old_binary=launcher_binary(&old_raw)?;
 if pinned(&old_binary,512*1024*1024,false)?.0!=field(cb,"candidate_binary_sha256")?||old_binary!=path_field(g,"candidate_binary_path")?||pinned(new,512*1024*1024,false)?.0!=a[2]||a[2]==field(cb,"candidate_binary_sha256")?||a[3]==field(cb,"candidate_source_sha")?{return Err("Old/new binary identity refused".into())}
 let new_raw=production_controller::artifact_repair_launcher(&old_raw,new).map_err(|e|format!("One-line artifact replacement refused: {e:?}"))?;
 let manifest=stage.join("generation-manifest.json");let(m,mraw)=raw_json(&manifest,128*1024)?;let mh=hash(&mraw);
 if cb["generation_manifest_sha256"]!=mh{return Err("Original manifest changed".into())}
 let text=std::str::from_utf8(&old_raw).map_err(|_|"Launcher invalid")?;let c=assignment(text,"C")?;let h=PathBuf::from(assignment(text,"H")?);
 let hs=field(&m["preview"],"history_digest")?;let fence=Path::new(&c).join("fence-manifest.json");let fs_sha=hash(&private(&fence,128*1024)?);
 let mut args=review_args(&old_raw,hs,&fs_sha)?;args[0]="resume-generation".into();
 if Path::new(&args[13])!=manifest||args[14]!=mh||active!=Path::new(&c).join("bridge-launch.sh"){return Err("Signed launcher stage differs".into())}
 let paths=WorkerPaths::under(Path::new(&args[1])).map_err(|e|format!("Worker paths refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&args[3])).map_err(|e|format!("Current policy refused: {e:?}"))?;
 let prior_policy=RootPolicy::load_private(Path::new(&args[15])).map_err(|e|format!("Prior policy refused: {e:?}"))?;
 let history=HistoryBinding::new(&h,hs).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&args[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Scope refused: {e:?}"))?;
 let selected=production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&roots,&args).map_err(|e|format!("Current signed generation refused: {e:?}"))?;
 let witness=selected.resume_witness(&paths,&scope,&history).map_err(|e|format!("Current resume witness refused: {e:?}"))?;
 let drain=DrainGuard::acquire_resume(&fence,&fs_sha,&witness,routes.route_digest()).map_err(|e|e.code())?;
 if !drain.matches_history(&history){return Err("History witness differs".into())}
 let n=unix_now().map_err(|_|"Clock unavailable")?;let binding=drain.review_binding(n,n.checked_add(300).ok_or("Clock overflow")?).map_err(|e|e.code())?;let binding_sha=binding.digest().map_err(|_|"Drain witness refused")?;
 let guard=Interlock::acquire_production(&binding,&binding_sha,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 let _prior_idle=eclipse_bridge_rust_experiment::managed_transport::acquire_generation_transport_idle(Path::new(&args[18]),&routes,&prior_policy)?;
 let _active_idle=eclipse_bridge_rust_experiment::managed_transport::acquire_generation_transport_idle(Path::new(&args[12]),&routes,&roots)?;
 let vp=&review["v3_plan"];let release=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release");
 let cutlock=release.join("cutover.lock");let worker=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock");
 if path_field(vp,"native_lock_path")?!=cutlock||path_field(vp,"worker_lock_path")?!=worker{return Err("Native lock path differs".into())}
 let cut=Lock::take(&cutlock,None)?;let work=Lock::take(worker,Some((req(vp,"worker_lock_dev")?,req(vp,"worker_lock_ino")?)))?;
 let native_sha=native_active(&review,&commit,stage,&cut,&work)?;
 let ingress=Ingress::open(Path::new(&args[12]),&routes,&roots).map_err(|_|"Active ingress refused")?;
 let setup_path=Path::new(&args[12]).join("generation-public-setup.json");let(setup,setup_raw)=raw_json(&setup_path,128*1024)?;
 let live=ingress.registered_only_public_setup().map_err(|_|"Signed scope unavailable")?;
 for k in ["scope","transport_scope_digest","server_public_key"]{same_field(&setup,&live,k)?}
 let transport=&setup["scope"];let registered=&transport["registered_only"];let input=&g["native_generation_input"];
 let native_policy=path_field(input,"native_policy_path")?;let (_,native_policy_raw)=raw_json(&native_policy,128*1024)?;
 let native_policy_sha=hash(&native_policy_raw);if input["native_policy_sha256"]!=native_policy_sha{return Err("Native owner policy differs".into())}
 let cap_path=path_field(input,"capability_policy_path")?;let(cap,cap_raw)=raw_json(&cap_path,128*1024)?;let cap_sha=hash(&cap_raw);
 if input["capability_policy_sha256"]!=cap_sha||registered["capability_scope"]["policy_digest"]!=cap_sha||!selected.capability_generation_authorized(&cap_sha){return Err("Capability policy differs".into())}
 let(reg,reg_raw)=raw_json(Path::new(&args[17]),128*1024)?;let reg_sha=hash(&reg_raw);
 if registered["registry_digest"]!=reg_sha{return Err("Registry differs".into())}
 let native_json:Value=serde_json::from_slice(&native_policy_raw).map_err(|_|"Native policy invalid")?;
 let profile_parent=Path::new(&args[10]);let mut profile=Vec::new();
 for provider in ["chatgpt","gemini"]{let root=profile_parent.join(format!("rust-runtime-{provider}"));for f in ["profile.json","identity"]{profile.push(hash(&private(&root.join(f),256*1024)?));}}
 let profile_parent_sha=hash(&serde_json::to_vec(&(profile_parent,profile)).map_err(|_|"Profile parent evidence invalid")?);
 let standing=setup["transport_renewal"]["body"]["standing_expires_at"].as_u64().or_else(||transport["expires_at"].as_u64()).ok_or("Standing expiry unavailable")?;
 let authority=Authority{scope_digest:field(&setup,"transport_scope_digest")?.into(),server_public_key:field(&setup,"server_public_key")?.into(),client_pins_sha256:successor::client_pins_digest(transport).map_err(|e|format!("Client pins refused: {e:?}"))?,
 root_policy_sha256:field(transport,"root_policy_digest")?.into(),registry_sha256:reg_sha,capability_policy_sha256:cap_sha,native_policy_sha256:native_policy_sha,routes_sha256:field(transport,"route_digest")?.into(),profile_parent_sha256:profile_parent_sha,ingress_setup_sha256:hash(&setup_raw),
 v3_config_sha256:field(cb,"v3_config_sha256")?.into(),v3_marker_sha256:field(cb,"v3_marker_sha256")?.into(),v3_plan_sha256:field(cb,"v3_plan_sha256")?.into(),native_v3_state_sha256:native_sha,
 standing_expires_at:standing,transport_lease_expires_at:req(transport,"expires_at")?,registry_expires_at:req(&reg,"expires_at")?,capability_expires_at:req(&cap,"expires_at")?,native_policy_expires_at:req(&native_json,"expires_at")?};
 let prior_artifact=ArtifactIdentity{launcher_sha256:old_sha,binary_sha256:field(cb,"candidate_binary_sha256")?.into(),source_sha:field(cb,"candidate_source_sha")?.into()};
 let candidate_artifact=ArtifactIdentity{launcher_sha256:hash(&new_raw),binary_sha256:a[2].clone(),source_sha:a[3].clone()};
 let anchor=successor::verified_anchor(&commit_raw,&approval_raw,&review_raw,&mraw,&setup_raw,&authority,&authority.server_public_key,&prior_artifact).map_err(|e|format!("Artifact successor anchor refused: {e:?}"))?;
 let (build_v,build_raw)=raw_json(build,8192)?;
 if build_v["schema_version"]!=1||build_v["source_sha"]!=a[3]||build_v["binary_sha256"]!=a[2]||build_v["compiled"]!=true{return Err("Candidate build receipt binding refused".into())}
 let ledger_sha256=selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Globally drained inventory refused: {e:?}"))?;
 guard.assert_production_intact().map_err(|_|"Core production lock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;
 if native_active(&review,&commit,stage,&cut,&work)?!=authority.native_v3_state_sha256||pinned(&active,32768,true)?.1!=old_raw||pinned(new,512*1024*1024,false)?.0!=a[2]||selected.direct_core_install_inventory(&paths,&scope,&history,&ingress).map_err(|e|format!("Core drain recheck refused: {e:?}"))?!=ledger_sha256{return Err("Exact preflight evidence changed".into())}
 let observed=Observed{authority,prior_artifact,candidate_artifact,candidate_build_sha256:hash(&build_raw),quiescence_witness_sha256:binding_sha,history_sha256:history.sha256.clone(),ledger_sha256};
 let auth=&observed.authority;let expiry=auth.standing_expires_at.min(auth.transport_lease_expires_at).min(auth.registry_expires_at).min(auth.capability_expires_at).min(auth.native_policy_expires_at);
 if unix_now().map_err(|_|"Clock unavailable")?>=expiry{return Err("Signed authority expired".into())}
 println!("DIRECT_CORE_INSTALL_PREFLIGHT_PASS\nAnchor: {}\nCandidate launcher: {}\nCandidate binary: {}\nCandidate source: {}\nBuild receipt: {}\nDrained inventory: {}\nCurrent scope: {}\nAuthority expiry unchanged: {}\nObserved current signed state only; no signature, installation, worker start, job replay or grant. Preview is not durable transaction authority.",anchor.record_sha256(),observed.candidate_artifact.launcher_sha256,observed.candidate_artifact.binary_sha256,observed.candidate_artifact.source_sha,observed.candidate_build_sha256,observed.ledger_sha256,auth.scope_digest,expiry);
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
