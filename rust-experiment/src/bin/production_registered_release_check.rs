//! Local release/compatibility rollback check and one explicitly reviewed incident classification. An external owner
//! updater holds the original legacy launch lock for the entire transition.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{RootPolicy,LocalReviewRoutes},global_admission::{Scope,HistoryBinding},protocol::Protocol};
 use std::{env,path::Path,io::{self,IsTerminal,BufRead,Read,Write}};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_release_check activate|rollback ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\\nreconcile-prepermit-incident ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT\nreview-abandoned-registered ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT ID FINGERPRINT\npreview-coldwatch-generation ROOT ROUTES OLD_POLICY HISTORY_DB HISTORY_SHA EPOCH DRAIN_MANIFEST DRAIN_SHA PROFILE_PARENT OLD_REGISTRY CANDIDATE_POLICY CANDIDATE_REGISTRY OLD_INGRESS NEW_INGRESS PRIVATE_STAGE ACTIVE_REVIEW_ROOT ACTIVE_LAUNCHER LAUNCHER_TEMPLATE OLD_LAUNCHER_SHA SOURCE_SHA DURATION_HOURS EXPECTED_NEW_BINARY_SHA");return Ok(())}
 if !((a.len()==23&&a[0]=="preview-coldwatch-generation")||(a.len()==7&&matches!(a[0].as_str(),"activate"|"rollback"))||(a.len()==10&&a[0]=="reconcile-prepermit-incident")||(a.len()==12&&a[0]=="review-abandoned-registered")){return Err("Explicit local release configuration required.".into())}
 let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|e|format!("Worker path refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|e|format!("Roots refused: {e:?}"))?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Epoch refused: {e:?}"))?;
 if a[0]=="preview-coldwatch-generation"{return preview_coldwatch_generation(&a,&paths,&routes,&policy,&history,&scope)}
 if matches!(a[0].as_str(),"reconcile-prepermit-incident"|"review-abandoned-registered"){
  use eclipse_bridge_rust_experiment::{production_drain::DrainGuard,production_interlock::{self,Interlock},approved_runner::unix_now};
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner terminal required; no changes".into())}
  let witness=production_controller::resume_witness(&paths,&routes,&scope,&history,&policy).map_err(|e|format!("Prior installation refused: {e:?}"))?;
  let drain=DrainGuard::acquire_resume(Path::new(&a[7]),&a[8],&witness,routes.route_digest()).map_err(|e|e.code())?;
  if !drain.matches_history(&history){return Err("History differs; no changes".into())}
  let n=unix_now().map_err(|_|"Clock unavailable")?;
  let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;
  let digest=binding.digest().map_err(|_|"Drain binding unavailable")?;
  let guard=Interlock::acquire_production(&binding,&digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
  if a[0]=="review-abandoned-registered"{
   let id=&a[10];let fp=&a[11];
   let(review,already)=production_controller::review_abandoned_registered(&paths,&routes,&scope,&history,&policy,&guard,Path::new(&a[9]),id,fp,None).map_err(|e|format!("Exact abandoned incident review refused: {e:?}"))?;
   if already{println!("ABANDONED_HOLD already independently verified for exact ID. Consumed permit and original records retained; no replay.");return Ok(())}
   println!("Review exact expired registered Git job {id}. Independently verified consumed permit, exact original reserved proof, no dispatcher/runtime start or receipt, no publication. Classify ABANDONED_HOLD only; not completed and never replay. Type ABANDON {id} {review} or Enter cancels.");
   if !owner_confirm(&format!("ABANDON {id} {review}"))?{return Err("Cancelled; no classification".into())}
   drain.assert_fence_intact().map_err(|e|e.code())?;
   let(_,done)=production_controller::review_abandoned_registered(&paths,&routes,&scope,&history,&policy,&guard,Path::new(&a[9]),id,fp,Some(&review)).map_err(|e|format!("Exact abandoned incident classification refused: {e:?}"))?;
   if !done{return Err("Exact classification not confirmed".into())}
   println!("ABANDONED_HOLD confirmed. Existing consumed permit and all history retained. No receipt or replay; other uncertain jobs untouched. Legacy fence retained.");return Ok(())
  }
  let id=production_controller::REGISTERED_PREPERMIT_INCIDENT;
  println!("Review exact expired Gemini job {id}. Classify NOT EXECUTED only if all local proofs agree and no permit or receipt exists. No replay, no result, no external execution. Type CLASSIFY {id} or press Enter to cancel.");
  print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
  let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Terminal unavailable")?;
  if line.trim_end_matches(['\r','\n'])!=format!("CLASSIFY {id}"){return Err("Cancelled; no classification".into())}
  drain.assert_fence_intact().map_err(|e|e.code())?;
  production_controller::reconcile_registered_prepermit_incident(&paths,&routes,&scope,&history,&policy,&guard,Path::new(&a[9])).map_err(|e|format!("Exact reconciliation refused: {e:?}"))?;
  println!("NOT_EXECUTED_HOLD confirmed by durable evidence. Original records retained; no replay. Legacy fence retained.");
  return Ok(())
 }
 production_controller::verify_drained_release(&paths,&routes,&scope,&history,&policy,a[0]=="rollback").map_err(|e|format!("Release stopped safely: {e:?}. Active/uncertain or unconfirmed receipt evidence must be resolved first."))?;
 println!("Existing worker state drained. Verified receipt history retained. {} compatibility gate passed.",a[0]);Ok(())
}

#[cfg(target_os="linux")]
fn generation_safe_path(p:&std::path::Path)->bool{p.is_absolute()&&p.to_str().is_some_and(|s|s.starts_with("/")&&!s.ends_with("/")&&!s.contains("//")&&!s[1..].split("/").any(|x|x=="."||x=="..")&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-".contains(&b)))}
#[cfg(target_os="linux")]
fn render_generation_plan(plan:&[u8],manifest:&std::path::Path,digest:&str)->Result<Vec<u8>,String>{if !generation_safe_path(manifest)||digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Generation placeholder input invalid".into())}let raw=std::str::from_utf8(plan).map_err(|_|"Launcher plan must be UTF8")?;if raw.matches("@GENERATION_MANIFEST_PATH@").count()!=2||raw.matches("@GENERATION_MANIFEST_SHA@").count()!=2{return Err("Expected exact two launcher generation placeholders".into())}let x=raw.replace("@GENERATION_MANIFEST_PATH@",manifest.to_str().ok_or("Manifest path refused")?).replace("@GENERATION_MANIFEST_SHA@",digest);if x.contains("@GENERATION_"){return Err("Unknown generation placeholder".into())}Ok(x.into_bytes())}

#[cfg(target_os="linux")]
fn canonical_generation_launcher(c:&std::path::Path,b:&std::path::Path,w:&std::path::Path,h:&std::path::Path,epoch:&str,candidate_policy:&std::path::Path,candidate_registry:&std::path::Path,new_ingress:&std::path::Path,old_ingress:&std::path::Path)->Result<Vec<u8>,String>{
 if [c,b,w,h,candidate_policy,candidate_registry,new_ingress,old_ingress].iter().any(|p|!generation_safe_path(p))||!epoch.bytes().all(|v|v.is_ascii_alphanumeric()||b"-_".contains(&v))||epoch.is_empty()||b.file_name().and_then(|n|n.to_str())!=Some("production_bridge_visual"){return Err("Generation launcher inputs invalid".into())}
 let args=format!("\"$W\" \"$C/routes.json\" \"{}\" \"$H\" \"$HASH\" {} /root/.local/state/rust-stage-auth \"$C/fence-manifest.json\" \"$M\" \"$C/rust-production-profiles-main\" - \"{}\" \"@GENERATION_MANIFEST_PATH@\" \"@GENERATION_MANIFEST_SHA@\" \"$C/roots.json\" \"$C/rust-production-profiles-main/registered-recipes.json\" \"{}\" \"{}\"",candidate_policy.display(),epoch,new_ingress.display(),candidate_registry.display(),old_ingress.display());
 let s=format!("#!/bin/bash\nset -euo pipefail\nC={}\nB={}\nW={}\nO=/root/.local/state/eclipse-chat-bridge\nH={}\nHASH=$(sha256sum \"$H\"|cut -d' ' -f1)\nM=$(sha256sum \"$C/fence-manifest.json\"|cut -d' ' -f1)\ntest -f \"$O/legacy-launch.lock\"\nexec 9<>\"$O/legacy-launch.lock\"\nif flock -n 9; then\n flock -u 9; exec 9>&-\n exec \"$B\" resume-generation {args}\nelse\n exec 9>&-\n exec \"$B\" status-watch-generation {args}\nfi\n",c.display(),b.display(),w.display(),h.display());Ok(s.into_bytes())
}
#[cfg(all(target_os="linux",test))]
mod generation_preview_tests{
 use super::*;
 #[test]fn canonical_launcher_refuses_nonbinary_target_and_has_exact_modes(){let p=std::path::Path::new("/root/private");let b=p.join("production_bridge_visual");let v=canonical_generation_launcher(p,&b,p,p,"production-demo",p,p,p,p).unwrap();let txt=std::str::from_utf8(&v).unwrap();assert_eq!(txt.matches(" resume-generation ").count(),1);assert_eq!(txt.matches(" status-watch-generation ").count(),1);assert_eq!(txt.matches("@GENERATION_MANIFEST_PATH@").count(),2);assert!(canonical_generation_launcher(p,p,p,p,"production-demo",p,p,p,p).is_err());}
 #[test]fn exact_placeholder_counts_and_paths(){let raw=b"@GENERATION_MANIFEST_PATH@ @GENERATION_MANIFEST_SHA@\n@GENERATION_MANIFEST_PATH@ @GENERATION_MANIFEST_SHA@";
 assert!(render_generation_plan(raw,std::path::Path::new("/root/project/manifest.json"),&"a".repeat(64)).is_ok());
 assert!(render_generation_plan(raw,std::path::Path::new("/root/../escape"),&"a".repeat(64)).is_err());
 assert!(render_generation_plan(raw,std::path::Path::new("/root/$(bad)"),&"a".repeat(64)).is_err());
 assert!(render_generation_plan(raw,std::path::Path::new("/root/project"),&"A".repeat(64)).is_err());
 assert!(render_generation_plan(b"@GENERATION_MANIFEST_PATH@",std::path::Path::new("/root/project"),&"a".repeat(64)).is_err());
 }
}
#[cfg(target_os="linux")]
fn preview_coldwatch_generation(a:&[String],paths:&eclipse_bridge_rust_experiment::production_controller::WorkerPaths,routes:&eclipse_bridge_rust_experiment::production_review::LocalReviewRoutes,old_policy:&eclipse_bridge_rust_experiment::production_review::RootPolicy,history:&eclipse_bridge_rust_experiment::global_admission::HistoryBinding,scope:&eclipse_bridge_rust_experiment::global_admission::Scope)->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,GenerationReviewSelection},production_review::{RootPolicy,ApprovalQueue},installed_recipes::RegisteredRegistry,production_drain::DrainGuard,production_interlock::{self,Interlock},approved_runner::unix_now,https_ingress::Ingress,tunnel_discovery_state};
 use std::{path::Path,fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write,IsTerminal},os::unix::fs::{MetadataExt,OpenOptionsExt}};
 use sha2::{Digest,Sha256};use serde_json::json;
 fn hash(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
 fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}

 fn same(a:&Metadata,b:&Metadata)->bool{a.uid()==b.uid()&&a.mode()==b.mode()&&a.dev()==b.dev()&&a.ino()==b.ino()&&a.nlink()==b.nlink()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()}
 fn owned_script(p:&Path)->Result<Vec<u8>,String>{let a=fs::symlink_metadata(p).map_err(|_|"Local launcher unavailable")?;if !generation_safe_path(p)||p.canonicalize().map_err(|_|"Launcher canonical path unavailable")?!=p||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o700||a.nlink()!=1||a.len()>32768{return Err("Owner launcher identity invalid".into())}let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Owner launcher unreadable")?;let b=f.metadata().map_err(|_|"Launcher descriptor unavailable")?;if !same(&a,&b){return Err("Launcher changed during open".into())}let mut raw=Vec::new();(&f).take(32769).read_to_end(&mut raw).map_err(|_|"Launcher read refused")?;if raw.len()>32768||!same(&b,&f.metadata().map_err(|_|"Launcher metadata unavailable")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"Launcher path changed")?){return Err("Launcher changed during read".into())}Ok(raw)}

 fn binary_hash(p:&Path)->Result<String,String>{let a=fs::symlink_metadata(p).map_err(|_|"Candidate binary unavailable")?;if !generation_safe_path(p)||p.canonicalize().map_err(|_|"Candidate binary path unavailable")?!=p||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o700||a.nlink()!=1||a.len()==0||a.len()>512*1024*1024{return Err("Candidate binary identity invalid".into())}let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Candidate binary unreadable")?;let b=f.metadata().map_err(|_|"Binary descriptor unavailable")?;if !same(&a,&b){return Err("Candidate binary changed during open".into())}let mut h=Sha256::new();let n=io::copy(&mut (&mut f).take(a.len()+1),&mut DigestWriter(&mut h)).map_err(|_|"Candidate binary hash read refused")?;if n!=a.len()||!same(&b,&f.metadata().map_err(|_|"Binary metadata unavailable")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"Binary path changed")?){return Err("Candidate binary changed during verification".into())}Ok(format!("{:x}",h.finalize()))}
 struct DigestWriter<'a>(&'a mut Sha256);impl Write for DigestWriter<'_>{fn write(&mut self,b:&[u8])->io::Result<usize>{self.0.update(b);Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
 fn create(path:&Path,raw:&[u8],mode:u32)->Result<(),String>{let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Existing generation draft retained; no overwrite")?;f.write_all(raw).and_then(|_|f.sync_all()).map_err(|_|"Generation draft write refused".into())}

 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required; no generation state written".into())}
 let stage=Path::new(&a[15]);let sm=fs::symlink_metadata(stage).map_err(|_|"Private candidate stage missing")?;if !generation_safe_path(stage)||stage.canonicalize().map_err(|_|"Private candidate stage unavailable")?!=stage||!sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o777!=0o700{return Err("Private candidate stage refused".into())}
 let candidate_policy_path=Path::new(&a[11]);let candidate_registry_path=Path::new(&a[12]);
 if candidate_policy_path!=stage.join("roots.candidate.json")||candidate_registry_path!=stage.join("registered-recipes.unapproved-candidate.json"){return Err("Require exact nonactive candidate policy+registry within private stage".into())}
 let active_launcher=Path::new(&a[17]);let launch_plan=Path::new(&a[18]);let prior_launcher=owned_script(active_launcher)?;let plan=owned_script(launch_plan)?;
 if active_launcher.file_name().and_then(|n|n.to_str())!=Some("bridge-launch.sh")||launch_plan!=stage.join("bridge-launch.generation-plan.sh")||!hex(&a[19],64)||hash(&prior_launcher)!=a[19]||!hex(&a[20],40){return Err("Existing launcher hash or exact candidate source refused".into())}
 let duration=a[21].parse::<u64>().ok().filter(|v|(1..=168).contains(v)).ok_or("Transport duration refused")?;
 let old_registry_path=Path::new(&a[10]);let prior=RegisteredRegistry::load(old_registry_path,routes,old_policy).map_err(|e|format!("Prior registry refused: {e:?}"))?;
 let candidate_policy=RootPolicy::load_private(candidate_policy_path).map_err(|e|format!("Candidate roots refused: {e:?}"))?;
 let candidate=RegisteredRegistry::load(candidate_registry_path,routes,&candidate_policy).map_err(|e|format!("Candidate registry refused: {e:?}"))?;
 let prior_ingress=Ingress::open(Path::new(&a[13]),routes,old_policy).map_err(|e|format!("Prior ingress refused: {e:?}"))?;
 let new_ingress=Path::new(&a[14]);if !generation_safe_path(new_ingress)||new_ingress==Path::new(&a[13])||new_ingress.parent()!=Path::new(&a[13]).parent()||!new_ingress.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-"))||!matches!(fs::symlink_metadata(new_ingress),Err(e) if e.kind()==io::ErrorKind::NotFound){return Err("New ingress must be distinct and unused".into())}

 let cut=active_launcher.parent().ok_or("Launcher parent missing")?;
 if Path::new(&a[2])!=cut.join("routes.json")||Path::new(&a[3])!=cut.join("roots.json")||Path::new(&a[7])!=cut.join("fence-manifest.json")||Path::new(&a[9])!=cut.join("rust-production-profiles-main")||old_registry_path!=cut.join("rust-production-profiles-main/registered-recipes.json"){return Err("Existing launcher paths do not match current cutover".into())}
 let plan_text=std::str::from_utf8(&plan).map_err(|_|"Launcher plan not UTF8")?;
 let candidate_binary=std::path::PathBuf::from(plan_text.lines().find_map(|l|l.strip_prefix("B=")).ok_or("Candidate binary missing in exact template")?);
 let canonical=canonical_generation_launcher(cut,&candidate_binary,Path::new(&a[1]),Path::new(&a[4]),&a[6],candidate_policy_path,candidate_registry_path,new_ingress,Path::new(&a[13]))?;
 if canonical!=plan{return Err("Launcher template differs from exact fixed generation entry point".into())}
 let candidate_binary_sha=binary_hash(&candidate_binary)?;if !hex(&a[22],64)||candidate_binary_sha!=a[22]{return Err("Candidate binary does not match verified installer artifact".into())}
 let queue=Path::new(&a[16]);if !generation_safe_path(queue)||queue==paths.review||queue.parent()!=paths.review.parent()||!queue.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-prod-review-generation-")){return Err("Generation queue path refused".into())}
 // The actual legacy lock, drained worker state and interlock are mandatory.
 let witness=production_controller::resume_witness(paths,routes,scope,history,old_policy).map_err(|e|format!("Prior installation refused: {e:?}"))?;
 let drain=DrainGuard::acquire_resume(Path::new(&a[7]),&a[8],&witness,routes.route_digest()).map_err(|e|e.code())?;
 if !drain.matches_history(history){return Err("History differs; no changes".into())}
 let n=unix_now().map_err(|_|"Clock unavailable")?;let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;
 let lock_digest=binding.digest().map_err(|_|"Drain binding unavailable")?;
 let guard=Interlock::acquire_production(&binding,&lock_digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 // Check old history/drain before any candidate state is created. Existing
 // production state and source authorization are untouched by preparation.
 production_controller::verify_drained_release(paths,routes,scope,history,old_policy,false).map_err(|e|format!("Current worker is not safely drained: {e:?}"))?;
 production_controller::preview_coldwatch_scope_generation(paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate).map_err(|e|format!("Exact additive scope refused: {e:?}"))?;
 match fs::symlink_metadata(queue){Err(e) if e.kind()==io::ErrorKind::NotFound=>{ApprovalQueue::create_generation_candidate(queue,routes,&candidate_policy).map_err(|e|format!("Empty candidate approval queue refused: {e:?}"))?;},Ok(_)=>(),Err(_)=>return Err("Candidate queue path unavailable".into())}
 let(manifest,manifest_sha)=production_controller::prepare_coldwatch_generation_manifest(paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate,&prior_ingress,queue,&guard).map_err(|e|format!("Generation manifest refused: {e:?}"))?;
 let mb=serde_json::to_vec(&manifest).map_err(|_|"Generation manifest encoding refused")?;
 if hash(&mb)!=manifest_sha{return Err("Generation manifest bytes disagree".into())}
 let manifest_path=stage.join("generation-manifest.json");create(&manifest_path,&mb,0o600)?;
 let _selection=GenerationReviewSelection::load(&manifest_path,&manifest_sha,paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate,&prior_ingress).map_err(|e|format!("Generation selector readback refused: {e:?}"))?;
 let transport=prior_ingress.preview_registered_generation(&candidate_policy,&prior,&candidate,Path::new(&a[9]),Path::new(&a[2]),candidate_policy_path,&manifest_sha,duration).map_err(|e|format!("Signed scope generation preview refused: {e:?}"))?;
 let final_plan=render_generation_plan(&plan,&manifest_path,&manifest_sha)?;let final_plan_path=stage.join("bridge-launch.generation-final.sh");create(&final_plan_path,&final_plan,0o700)?;
 let candidate_summary=tunnel_discovery_state::read_private(&stage.join("candidate-review.json"),128*1024).map_err(|_|"Candidate summary unavailable")?;
 let candidate_measured=serde_json::from_slice::<serde_json::Value>(&candidate_summary).map_err(|_|"Candidate summary invalid")?;
 let review=json!({"schema_version":1,"candidate_only":true,"source_commit":a[20],"candidate_binary_path":candidate_binary,"candidate_binary_sha256":candidate_binary_sha,"previous_policy_digest":old_policy.digest(),"candidate_policy_digest":candidate_policy.digest(),"previous_registry_digest":prior.digest(),"candidate_registry_digest":candidate.digest(),"manifest_sha256":manifest_sha,"manifest_path":manifest_path,"old_launcher_sha256":hash(&prior_launcher),"new_launcher_sha256":hash(&final_plan),"launcher_plan_path":final_plan_path,"active_launcher":active_launcher,"new_ingress_root":new_ingress,"transport":transport,"candidate":candidate_measured,"activation_requires_v3_rebind":true});
 let rb=serde_json::to_vec(&review).map_err(|_|"Generation review encoding refused")?;
 create(&stage.join("generation-review.unapproved.json"),&rb,0o600)?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Generation draft sync refused")?;
 guard.assert_production_intact().map_err(|_|"Production interlock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;
 if hash(&owned_script(active_launcher)?)!=a[19]||binary_hash(&candidate_binary)?!=candidate_binary_sha{return Err("Original launcher or candidate binary changed; no activation".into())}
 println!("COLDWATCH_GENERATION_PREVIEW {}\nExact drained history retained, empty new approval queue staged. No owner activation approval, new ingress materialization, launcher change or command execution. V3-compatible rebind must pass before switch.",hash(&rb));Ok(())
}
#[cfg(target_os="linux")]
fn owner_confirm(expected:&str)->Result<bool,String>{
 use std::{fs::OpenOptions,io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::OpenOptionsExt}};
 let mut tty=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/dev/tty").map_err(|_|"Owner terminal unavailable")?;
 if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!tty.is_terminal(){return Err("Owner local terminal required".into())}
 let pending=|ms|{let mut p=libc::pollfd{fd:tty.as_raw_fd(),events:libc::POLLIN,revents:0};let n=unsafe{libc::poll(&mut p,1,ms)};if n<0{Err("Owner terminal unavailable")}else{Ok(n>0)}};
 // The digest is newly displayed. No buffered pre-approval or extra lines.
 if pending(0)?{if unsafe{libc::tcflush(tty.as_raw_fd(),libc::TCIFLUSH)}!=0{return Err("Cannot clear queued owner input".into())}}
 write!(tty,"> ").and_then(|_|tty.flush()).map_err(|_|"Owner terminal unavailable")?;
 let mut raw=Vec::new();let mut b=[0u8;192];
 while raw.len()<192{let n=tty.read(&mut b[..192-raw.len()]).map_err(|_|"Owner terminal unavailable")?;if n==0{break}raw.extend_from_slice(&b[..n]);if raw.contains(&b'\n')||raw.contains(&b'\r'){break}}
 let mut p=libc::pollfd{fd:tty.as_raw_fd(),events:libc::POLLIN,revents:0};
 if raw.len()>=192||unsafe{libc::poll(&mut p,1,120)}>0{unsafe{libc::tcflush(tty.as_raw_fd(),libc::TCIFLUSH)};return Ok(false)}
 let line=if let Some(v)=raw.strip_suffix(b"\n"){v.strip_suffix(b"\r").unwrap_or(v)}else if let Some(v)=raw.strip_suffix(b"\r"){v}else{return Ok(false)};
 let trim=|v:&[u8]|->(usize,usize){let first=v.iter().position(|x|!matches!(*x,b' '|b'\t')).unwrap_or(v.len());let last=v.iter().rposition(|x|!matches!(*x,b' '|b'\t')).map_or(first,|v|v+1);(first,last)};
 let(a,b)=trim(line);let mut line=&line[a..b];if line.starts_with(b"\x1b[200~")||line.ends_with(b"\x1b[201~"){
  let Some(v)=line.strip_prefix(b"\x1b[200~").and_then(|x|x.strip_suffix(b"\x1b[201~"))else{return Ok(false)};let(a,b)=trim(v);line=&v[a..b];
 }
 Ok(line==expected.as_bytes())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
