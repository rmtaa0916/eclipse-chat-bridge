//! Local release/compatibility rollback check and one explicitly reviewed incident classification. An external owner
//! updater holds the original legacy launch lock for the entire transition.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{RootPolicy,LocalReviewRoutes},global_admission::{Scope,HistoryBinding},protocol::Protocol};
 use std::{env,path::Path,io::{self,IsTerminal,BufRead,Read,Write}};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_release_check activate|rollback ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\\nreconcile-prepermit-incident ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT\nreview-abandoned-registered ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT ID FINGERPRINT\npreview-coldwatch-generation ROOT ROUTES OLD_POLICY HISTORY_DB HISTORY_SHA EPOCH DRAIN_MANIFEST DRAIN_SHA PROFILE_PARENT OLD_REGISTRY CANDIDATE_POLICY CANDIDATE_REGISTRY OLD_INGRESS NEW_INGRESS PRIVATE_STAGE ACTIVE_REVIEW_ROOT ACTIVE_LAUNCHER LAUNCHER_TEMPLATE OLD_LAUNCHER_SHA SOURCE_SHA DURATION_HOURS EXPECTED_NEW_BINARY_SHA\nrender-coldwatch-generation-template ROOT ROUTES HISTORY_DB EPOCH CANDIDATE_POLICY CANDIDATE_REGISTRY OLD_INGRESS NEW_INGRESS PRIVATE_STAGE CANDIDATE_BINARY_PATH\napprove-coldwatch-generation SAME_PREVIEW_ARGUMENTS V3_PLAN\ncommit-coldwatch-generation SAME_PREVIEW_ARGUMENTS V3_PLAN V3_RECEIPT");return Ok(())}
 if matches!(a.first().map(String::as_str),Some("render-coldwatch-generation-template"|"render-capability-generation-template"|"render-initial-capability-generation-template"|"render-renewal-generation-template"|"render-script-expansion-generation-template"|"render-client-pin-replacement-generation-template")){return render_coldwatch_generation_template(&a)}
 if !(((a.len()==23&&matches!(a[0].as_str(),"preview-coldwatch-generation"|"preview-capability-generation"|"preview-initial-capability-generation"|"preview-renewal-generation"|"preview-script-expansion-generation"|"preview-client-pin-replacement-generation"))||(a.len()==24&&matches!(a[0].as_str(),"approve-coldwatch-generation"|"approve-capability-generation"|"approve-initial-capability-generation"|"approve-renewal-generation"|"approve-script-expansion-generation"|"approve-client-pin-replacement-generation"))||(a.len()==25&&matches!(a[0].as_str(),"commit-coldwatch-generation"|"commit-capability-generation"|"commit-initial-capability-generation"|"commit-renewal-generation"|"commit-script-expansion-generation"|"commit-client-pin-replacement-generation")))||(a.len()==7&&matches!(a[0].as_str(),"activate"|"rollback"))||(a.len()==10&&a[0]=="reconcile-prepermit-incident")||(a.len()==12&&a[0]=="review-abandoned-registered")){return Err("Explicit local release configuration required.".into())}
 let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|e|format!("Worker path refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|e|format!("Roots refused: {e:?}"))?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Epoch refused: {e:?}"))?;
 if matches!(a[0].as_str(),"preview-coldwatch-generation"|"approve-coldwatch-generation"|"commit-coldwatch-generation"|"preview-capability-generation"|"preview-initial-capability-generation"|"preview-renewal-generation"|"preview-script-expansion-generation"|"preview-client-pin-replacement-generation"|"approve-capability-generation"|"approve-initial-capability-generation"|"approve-renewal-generation"|"approve-script-expansion-generation"|"approve-client-pin-replacement-generation"|"commit-capability-generation"|"commit-initial-capability-generation"|"commit-renewal-generation"|"commit-script-expansion-generation"|"commit-client-pin-replacement-generation"){return preview_coldwatch_generation(&a,&paths,&routes,&policy,&history,&scope)}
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
   println!("Review exact expired registered Git job {id}. Independently verified consumed permit, exact original reserved proof, no dispatcher/runtime start or receipt, no publication. Classify ABANDONED_HOLD only; not completed and never replay.");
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

#[cfg(target_os="linux")]
struct ProfileRefreshSelection{active_parent:std::path::PathBuf,receipt:serde_json::Value,receipt_sha256:String}
#[cfg(target_os="linux")]
fn select_profile_refresh(stage:&std::path::Path,prior_parent:&std::path::Path)->Result<Option<ProfileRefreshSelection>,String>{
 use eclipse_bridge_rust_experiment::tunnel_discovery_state;use std::{fs,path::Path};use sha2::{Digest,Sha256};
 let p=stage.join("profile-refresh-review.json");match fs::symlink_metadata(&p){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err("Profile refresh receipt unavailable".into()),Ok(_)=>{}}
 let bytes=tunnel_discovery_state::read_private(&p,128*1024).map_err(|_|"Owner profile refresh receipt unavailable")?;
 let v:serde_json::Value=serde_json::from_slice(&bytes).map_err(|_|"Profile refresh receipt malformed")?;
 let review=&v["review"];let active_parent=stage.join("rust-production-profiles-generation");
 if serde_json::to_vec(&v).map_err(|_|"Profile receipt encoding refused")?!=bytes||v.as_object().is_none_or(|x|x.len()!=3)||review["schema_version"]!=1||review["prior_parent"]!=prior_parent.to_str().ok_or("Prior profile path invalid")?||review["candidate_parent"]!=active_parent.to_str().ok_or("Candidate profile path invalid")?||review["old_grants_reused"]!=false||review["candidate_only"]!=true||!generation_safe_path(&active_parent)||tunnel_discovery_state::private_dir(&active_parent).is_err(){return Err("Exact owner-reviewed fresh profile parent refused".into())}
 let raw=serde_json::to_vec(review).map_err(|_|"Profile review encoding refused")?;
 if v["review_sha256"]!=format!("{:x}",Sha256::digest(&raw)){return Err("Owner profile review digest differs".into())}
 Ok(Some(ProfileRefreshSelection{active_parent,receipt:v,receipt_sha256:format!("{:x}",Sha256::digest(&bytes))}))
}
#[cfg(target_os="linux")]
fn profile_generation_launcher(plan:&[u8],profile:Option<&ProfileRefreshSelection>)->Result<Vec<u8>,String>{
 let Some(p)=profile else{return Ok(plan.to_vec())};let text=std::str::from_utf8(plan).map_err(|_|"Generation launcher text refused")?;
 let needle="\"$C/rust-production-profiles-main\" -";if text.matches(needle).count()!=2{return Err("Exact active profile launcher selectors unavailable".into())}
 Ok(text.replace(needle,&format!("\"{}\" -",p.active_parent.display())).into_bytes())
}
#[cfg(target_os="linux")]
fn verify_profile_refresh(selection:&ProfileRefreshSelection,prior_parent:&std::path::Path,routes:&eclipse_bridge_rust_experiment::production_review::LocalReviewRoutes,old_policy:&eclipse_bridge_rust_experiment::production_review::RootPolicy,candidate_policy:&eclipse_bridge_rust_experiment::production_review::RootPolicy,prior:&eclipse_bridge_rust_experiment::installed_recipes::RegisteredRegistry,candidate:&eclipse_bridge_rust_experiment::installed_recipes::RegisteredRegistry,old_registry_path:&std::path::Path,candidate_registry_path:&std::path::Path)->Result<(),String>{
 use eclipse_bridge_rust_experiment::{runtime_profile::{RuntimeProfile,ProfileRunner},protocol::Protocol,tunnel_discovery_state};use serde_json::{Value,json};use std::collections::BTreeMap;
 let r=&selection.receipt["review"];if r["prior_root_policy"]!=old_policy.digest()||r["prior_registry"]!=prior.digest(){return Err("Prior profile receipt not bound to exact roots and registry".into())}
 prior.verify_coldwatch_successor_profile_refresh(candidate,routes,old_policy,candidate_policy).map_err(|e|format!("Structural same-tool refresh refused: {e:?}"))?;
 let old:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(old_registry_path,128*1024).map_err(|_|"Old registry unavailable")?).map_err(|_|"Old registry malformed")?;
 let new:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(candidate_registry_path,128*1024).map_err(|_|"New registry unavailable")?).map_err(|_|"New registry malformed")?;
 if old["expires_at"]!=new["expires_at"]||r["expiry_unchanged"]!=old["expires_at"]{return Err("Profile rotation cannot change prior expiry".into())}
 let mut reports=vec![];let mut map=BTreeMap::new();
 for(name,p)in [("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)]{
  let old_root=prior_parent.join(format!("rust-runtime-{name}"));let new_root=selection.active_parent.join(format!("rust-runtime-{name}"));
  let(_,report)=RuntimeProfile::prepare_exact_gemini_refresh(&old_root,routes.doc_for(p)).map_err(|e|format!("Exact original {name} profile refresh drift: {e:?}"))?;
  let od=report["prior_profile_digest"].as_str().ok_or("Old profile digest missing")?;let nd=report["candidate_profile_digest"].as_str().ok_or("Fresh profile digest missing")?;
  let bind=|v:&Value,d:&str|v["rules"].as_array().is_some_and(|rules|rules.iter().filter(|r|r["provider"]==name&&r["recipe_id"]=="registered-git-version"&&r["profile_digest"]==d).count()==1);
  if !bind(&old,od)||!bind(&new,nd)||map.insert(od.to_owned(),nd.to_owned()).is_some_and(|existing|existing!=nd){return Err("Exact provider profile mapping differs from retained recipe".into())}
  let fresh=ProfileRunner::open(&new_root,routes.doc_for(p),nd).map_err(|e|format!("Fresh {name} profile pin refused: {e:?}"))?;
  fresh.verify_empty_generation_profile().map_err(|e|format!("Fresh profile journal is not empty: {e:?}"))?;
  fresh.verify_reviewed_tool_hash("git").map_err(|e|format!("Fresh Git pin refused: {e:?}"))?;if name=="chatgpt"{fresh.verify_reviewed_tool_hash("node").map_err(|e|format!("Fresh Node pin refused: {e:?}"))?;}
  reports.push(json!({"provider":name,"review":report}));
 }
 if r["profiles"]!=json!(reports)||selection.receipt["profile_digest_map"]!=json!(map){return Err("Exact owner-reviewed profile report/map changed".into())}
 Ok(())
}
#[cfg(target_os="linux")]
#[derive(serde::Deserialize,serde::Serialize,Clone)]
#[serde(deny_unknown_fields)]
struct CapabilityGenerationInput{schema_version:u32,current_args:Vec<String>,native_policy_path:String,native_policy_sha256:String,native_issuer_key_path:String,capability_policy_path:String,capability_policy_sha256:String}
#[cfg(target_os="linux")]
impl CapabilityGenerationInput{
 fn load(stage:&std::path::Path)->Result<Self,String>{
  use eclipse_bridge_rust_experiment::tunnel_discovery_state;use std::path::Path;
  let raw=tunnel_discovery_state::read_private(&stage.join("native-generation-input.json"),32*1024).map_err(|_|"Exact owner-local native configuration unavailable")?;
  let v:Self=serde_json::from_slice(&raw).map_err(|_|"Native generation input malformed")?;
  if serde_json::to_vec(&v).map_err(|_|"Native input encoding refused")?!=raw||v.schema_version!=1||(!v.current_args.is_empty()&&(v.current_args.len()!=19||v.current_args[0]!="resume-generation"||v.current_args[11]!="-"))||
  [&v.native_policy_path,&v.native_issuer_key_path,&v.capability_policy_path].iter().any(|p|!generation_safe_path(Path::new(p)))||(!v.current_args.is_empty()&&[&v.current_args[3],&v.current_args[17]].iter().any(|p|!generation_safe_path(Path::new(p))))||
  [&v.native_policy_sha256,&v.capability_policy_sha256].iter().any(|s|s.len()!=64||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))){return Err("Native input refused".into())}Ok(v)
 }
 fn launcher(&self,base:&[u8])->Result<Vec<u8>,String>{
  let p=std::str::from_utf8(base).map_err(|_|"Template UTF8 refused")?;
  let old="\"$C/roots.json\" \"$C/rust-production-profiles-main/registered-recipes.json\"";
  if p.matches(old).count()!=2{return Err("Expected exact previous scope selectors".into())}
  let next=if self.current_args.is_empty(){p.to_owned()}else{p.replace(old,&format!("\"{}\" \"{}\"",self.current_args[3],self.current_args[17]))};
  let next=if self.current_args.is_empty(){next}else{let needle="\"$C/rust-production-profiles-main\" -";if !generation_safe_path(std::path::Path::new(&self.current_args[10]))||next.matches(needle).count()!=2{return Err("Exact inherited active profile parent unavailable".into())}next.replace(needle,&format!("\"{}\" -",self.current_args[10]))};
  let mut output=String::new();let mut count=0;
  for l in next.lines(){output.push_str(l);if l.starts_with(" exec \"$B\" resume-generation "){count+=1;output.push_str(&format!(" --native-fs \"{}\" {} \"{}\" --capability-policy \"{}\" {}",self.native_policy_path,self.native_policy_sha256,self.native_issuer_key_path,self.capability_policy_path,self.capability_policy_sha256));}output.push('\n');}
  if count!=1{return Err("Exact capability resume line unavailable".into())}Ok(output.into_bytes())
 }
}
#[cfg(target_os="linux")]
fn render_coldwatch_generation_template(a:&[String])->Result<(),String>{
 use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};use sha2::{Digest,Sha256};
 if a.len()!=11{return Err("Explicit template inputs required".into())}
 let root=Path::new(&a[1]);let routes=Path::new(&a[2]);let history=Path::new(&a[3]);let epoch=&a[4];let policy=Path::new(&a[5]);let registry=Path::new(&a[6]);let old=Path::new(&a[7]);let new=Path::new(&a[8]);let stage=Path::new(&a[9]);let binary=Path::new(&a[10]);
 let c=routes.parent().ok_or("Routes parent unavailable")?;let m=fs::symlink_metadata(stage).map_err(|_|"Private stage missing")?;
 if !generation_safe_path(stage)||stage.canonicalize().map_err(|_|"Stage canonical path unavailable")?!=stage||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700||routes!=c.join("routes.json")||policy!=stage.join("roots.candidate.json")||registry!=stage.join("registered-recipes.unapproved-candidate.json")||new.parent()!=old.parent()||new==old||!new.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-")){return Err("Exact staged launcher inputs refused".into())}
 let bytes=canonical_generation_launcher(c,binary,root,history,epoch,policy,registry,new,old)?;let profile=select_profile_refresh(stage,&c.join("rust-production-profiles-main"))?;let bytes=profile_generation_launcher(&bytes,profile.as_ref())?;let bytes=if matches!(a[0].as_str(),"render-capability-generation-template"|"render-initial-capability-generation-template"|"render-renewal-generation-template"|"render-script-expansion-generation-template"|"render-client-pin-replacement-generation-template"){let n=CapabilityGenerationInput::load(stage)?;if n.current_args.is_empty()!=(a[0]=="render-initial-capability-generation-template"){return Err("Generation template predecessor mismatch".into())}n.launcher(&bytes)?}else{bytes};
 let p=stage.join("bridge-launch.generation-plan.sh");let mut out=OpenOptions::new().write(true).create_new(true).mode(0o700).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&p).map_err(|_|"Existing launcher candidate retained")?;out.write_all(&bytes).and_then(|_|out.sync_all()).map_err(|_|"Stage launcher write refused")?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Stage launcher sync refused")?;
 println!("COLDWATCH_GENERATION_TEMPLATE_PREPARED {:x}\nCandidate only; no launcher or worker changed.",Sha256::digest(&bytes));Ok(())
}

#[cfg(target_os="linux")]
fn validate_successor_checkpoint_bindings<'a>(recipes:&'a [serde_json::Value],stage:&std::path::Path)->Result<&'a serde_json::Value,String>{
 use std::path::Path;
let bindings=recipes.iter().filter_map(|v|v.get("checkpoint")).collect::<Vec<_>>();
let first=bindings.first().ok_or("Checkpoint binding missing")?;
let file=Path::new(first["manifest_file"].as_str().ok_or("Checkpoint manifest missing")?);let lock=Path::new(first["lock_file"].as_str().ok_or("Checkpoint lock missing")?);
let tasks=bindings.iter().map(|b|b["task"].as_str()).collect::<Option<std::collections::BTreeSet<_>>>().ok_or("Checkpoint task missing")?;
let expected=["git_head","git_status","git_files","unit_tests","model_tests","vite_bundle"].into_iter().collect::<std::collections::BTreeSet<_>>();
if file.parent()!=Some(stage)||lock.parent()!=Some(stage)||bindings.len()!=6||tasks!=expected||bindings.iter().any(|b|b["manifest_file"]!=first["manifest_file"]||b["manifest_sha256"]!=first["manifest_sha256"]||b["lock_file"]!=first["lock_file"]){return Err("Six exact spatial checkpoint bindings must share one owner stage manifest and lock".into())}
 Ok(*first)
}
#[cfg(target_os="linux")]
const NATIVE_RECEIPT_FIELDS:&[&str]=&["old_deployment","new_deployment","old_config_path","old_config_sha256","new_config_path","new_config_sha256","candidate_binary_path","candidate_binary_sha256","activation_commit_path","native_pending_path","old_run_sha256","new_run_sha256","worker_lock_path","worker_lock_dev","worker_lock_ino","managed_old_launcher_sha256"];
#[cfg(target_os="linux")]
fn verify_prior_native_helper_proof(signed:&serde_json::Value,commit:&serde_json::Value,approval:&serde_json::Value,managed:&serde_json::Value,pin:&str)->Result<(),String>{
 use ring::signature::{UnparsedPublicKey,ED25519};use sha2::{Digest,Sha256};
 let hash=|v:&serde_json::Value|serde_json::to_vec(v).map(|b|format!("{:x}",Sha256::digest(b))).map_err(|_|"Prior proof encoding refused");
 fn decode<const N:usize>(s:&str)->Result<[u8;N],String>{if s.len()!=2*N||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Prior proof hex refused".into())}let mut a=[0u8;N];for(i,x)in a.iter_mut().enumerate(){*x=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|"Prior proof hex refused")?;}Ok(a)}
 const KEYS:&[&str]=&["schema_version","reason","original_commit_sha256","original_approval_sha256","original_review_sha256","generation_manifest_sha256","prior_scope_digest","new_scope_digest","server_public_key","v3_plan_sha256","native_plan_sha256","native_pending_sha256","native_deployment","new_run_sha256","original_helper_sha256","backup_helper_sha256","new_helper_sha256","managed_recovery_sha256","approved_at","expires_at","owner_review_sha256","committed_at"];
 if signed.as_object().is_none_or(|v|v.len()!=2){return Err("Prior native helper repair envelope malformed".into())}
 let b=&signed["body"];let mut plan=b.as_object().ok_or("Prior native helper repair body malformed")?.clone();
 if plan.len()!=KEYS.len()||KEYS.iter().any(|k|!plan.contains_key(*k))||b["schema_version"]!=1||b["reason"]!="native_preflight_config_argument"{return Err("Prior native helper repair schema refused".into())}
 eclipse_bridge_rust_experiment::https_ingress::verify_generation_activation_commit(commit,approval,pin).map_err(|_|"Prior activation signature refused")?;
 eclipse_bridge_rust_experiment::https_ingress::verify_generation_artifact_repair(managed,commit,approval,pin).map_err(|_|"Prior managed repair signature refused")?;
 let original=&commit["body"];
 if b["original_commit_sha256"]!=hash(commit)?||b["original_approval_sha256"]!=hash(approval)?||b["managed_recovery_sha256"]!=hash(managed)?||b["server_public_key"]!=pin{return Err("Prior native helper repair signature binding differs".into())}
 for(k,v)in [("original_review_sha256","review_sha256"),("generation_manifest_sha256","generation_manifest_sha256"),("prior_scope_digest","prior_scope_digest"),("new_scope_digest","new_scope_digest"),("v3_plan_sha256","v3_plan_sha256")]{if b[k]!=original[v]{return Err("Prior helper repair differs from original activation".into())}}
 for k in KEYS.iter().filter(|k|!matches!(**k,"schema_version"|"reason"|"approved_at"|"expires_at"|"committed_at")){decode::<32>(b[*k].as_str().ok_or("Prior repair hex missing")?)?;}
 if b["original_helper_sha256"]!=b["backup_helper_sha256"]||b["new_helper_sha256"]==b["original_helper_sha256"]{return Err("Prior helper repair identity differs".into())}
 let a=b["approved_at"].as_u64().ok_or("Prior repair approved time missing")?;let e=b["expires_at"].as_u64().ok_or("Prior repair expiry missing")?;let t=b["committed_at"].as_u64().ok_or("Prior repair commit time missing")?;
 let now=eclipse_bridge_rust_experiment::approved_runner::unix_now().map_err(|_|"Clock unavailable")?;
 if a<managed["body"]["committed_at"].as_u64().ok_or("Prior managed repair commit missing")?||e<=a||e-a>300||t<a||t>e||t>now{return Err("Prior repair historical review window refused".into())}
 plan.remove("owner_review_sha256");plan.remove("committed_at");if b["owner_review_sha256"]!=hash(&serde_json::Value::Object(plan))?{return Err("Prior repair owner-review digest differs".into())}
 let raw=serde_json::to_string(b).map_err(|_|"Prior repair signature encoding refused")?;let msg=format!("ECLIPSE_NATIVE_HELPER_ARTIFACT_REPAIR_V1\n{raw}\n");
 UnparsedPublicKey::new(&ED25519,decode::<32>(pin)?).verify(msg.as_bytes(),&decode::<64>(signed["signature"].as_str().ok_or("Prior proof signature missing")?)?).map_err(|_|"Prior native helper repair signature refused".into())
}
#[cfg(target_os="linux")]
fn verify_renewal_hold_witness(plan:&serde_json::Value,prior_commit_sha:&str)->Result<(),String>{verify_successor_hold_witness(plan,prior_commit_sha,"same_rights_renewal")}
#[cfg(target_os="linux")]
fn verify_successor_hold_witness(plan:&serde_json::Value,prior_commit_sha:&str,flag:&str)->Result<(),String>{
 use sha2::{Digest,Sha256};
 let held=plan["retained_delivery_holds"].as_array().ok_or("Exact retained V3 HOLD inventory missing")?;
 let digest=format!("{:x}",Sha256::digest(serde_json::to_vec(held).map_err(|_|"V3 HOLD inventory encoding refused")?));
 if !matches!(flag,"same_rights_renewal"|"script_scope_expansion"|"client_pin_replacement")||["same_rights_renewal","script_scope_expansion","client_pin_replacement"].iter().filter(|k|plan[**k]==true).count()!=1||plan[flag]!=true||plan["prior_activation_commit_sha256"].as_str()!=Some(prior_commit_sha)||prior_commit_sha.len()!=64||!prior_commit_sha.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||held.len()>4||plan["retained_hold_count"].as_u64()!=Some(held.len()as u64)||plan["retained_hold_witness_sha256"].as_str()!=Some(digest.as_str()){return Err("V3 same-rights renewal does not bind exact prior activation and retained HOLD inventory".into())}Ok(())
}
#[cfg(target_os="linux")]
fn verify_native_receipt_fields(receipt:&serde_json::Value,plan:&serde_json::Value)->Result<(),String>{
 for key in NATIVE_RECEIPT_FIELDS{if !plan.get(*key).is_some_and(|v|receipt.get(*key)==Some(v)){return Err(format!("Native staged receipt differs at {key}"))}}Ok(())
}
#[cfg(target_os="linux")]
fn publish_activation_commit(temp:&std::path::Path,final_path:&std::path::Path,expected:&[u8])->Result<(),String>{
 use eclipse_bridge_rust_experiment::tunnel_discovery_state;use std::{fs::{self,File},io};
 let parent=final_path.parent().ok_or("Activation commit parent missing")?;
 if temp.parent()!=Some(parent)||temp==final_path||!generation_safe_path(temp)||!generation_safe_path(final_path)||tunnel_discovery_state::private_dir(parent).is_err(){return Err("Activation commit staging refused".into())}
 if !matches!(fs::symlink_metadata(final_path),Err(e) if e.kind()==io::ErrorKind::NotFound){return Err("Activation commit already exists; never overwrite".into())}
 if tunnel_discovery_state::read_private(temp,32*1024).map_err(|_|"Staged signed commit unavailable")?!=expected{return Err("Staged signed commit changed; no final marker".into())}
 fs::hard_link(temp,final_path).map_err(|_|"Activation marker refused; launcher remains fail-closed")?;
 fs::remove_file(temp).map_err(|_|"Activation marker exists; verify exact commit before restart")?;
 File::open(parent).and_then(|f|f.sync_all()).map_err(|_|"Activation marker exists; verify exact durable commit before restart")?;
 if tunnel_discovery_state::read_private(final_path,32*1024).map_err(|_|"Activation marker exists; exact readback unavailable")?!=expected{return Err("Activation marker exists; do not retry or rollback without receipt reconciliation".into())}Ok(())
}
#[cfg(all(target_os="linux",test))]
mod generation_preview_tests{
 use super::*;

 #[test]fn profile_refresh_launcher_changes_only_the_active_profile_parent(){
  use std::path::Path;
  let root=Path::new("/root/owner");let bin=root.join("production_bridge_visual");
  let plan=canonical_generation_launcher(root,&bin,root,root,"epoch",root,root,root,root).unwrap();
  let fresh=ProfileRefreshSelection{active_parent:root.join("stage/rust-production-profiles-generation"),receipt:serde_json::Value::Null,receipt_sha256:"a".repeat(64)};
  let output=profile_generation_launcher(&plan,Some(&fresh)).unwrap();let text=std::str::from_utf8(&output).unwrap();
  assert_eq!(text.matches("\"/root/owner/stage/rust-production-profiles-generation\" -").count(),2);
  assert_eq!(text.matches("\"$C/rust-production-profiles-main/registered-recipes.json\"").count(),2);
  assert!(!text.contains("\"$C/rust-production-profiles-main\" -"));
  assert_eq!(profile_generation_launcher(&plan,None).unwrap(),plan);
  assert!(profile_generation_launcher(b"missing selectors",Some(&fresh)).is_err());
 }
 #[test]fn six_successor_spatial_checkpoint_bindings_mandatory(){
  let stage=std::path::Path::new("/root/private/stage");
  let mut recipes=vec![serde_json::json!({"recipe_id":"capture-head"}),serde_json::json!({"recipe_id":"capture-status"})];
  for task in ["git_head","git_status","git_files","unit_tests","model_tests","vite_bundle"]{recipes.push(serde_json::json!({"checkpoint":{"task":task,"manifest_file":stage.join("manifest.json"),"lock_file":stage.join("lock"),"manifest_sha256":"a".repeat(64)}}));}
  assert!(validate_successor_checkpoint_bindings(&recipes,stage).is_ok());
  let mut three=recipes.clone();for r in &mut three[2..5]{r.as_object_mut().unwrap().remove("checkpoint");}assert!(validate_successor_checkpoint_bindings(&three,stage).is_err());
  let mut bad=recipes.clone();bad[7]["checkpoint"]["manifest_sha256"]=serde_json::json!("b".repeat(64));assert!(validate_successor_checkpoint_bindings(&bad,stage).is_err());
  let mut dupe=recipes;dupe[7]["checkpoint"]["task"]=serde_json::json!("unit_tests");assert!(validate_successor_checkpoint_bindings(&dupe,stage).is_err());
 }
 #[test]fn prior_native_helper_repair_requires_exact_historic_owner_signature(){
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};use sha2::{Digest,Sha256};use serde_json::json;
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let key=Ed25519KeyPair::from_pkcs8(raw.as_ref()).unwrap();
  let hex=|b:&[u8]|b.iter().map(|x|format!("{x:02x}")).collect::<String>();let pin=hex(key.public_key().as_ref());let n=eclipse_bridge_rust_experiment::approved_runner::unix_now().unwrap();
  let hash=|v:&serde_json::Value|format!("{:x}",Sha256::digest(serde_json::to_vec(v).unwrap()));
  let sign=|domain:&str,body:&serde_json::Value|json!({"body":body,"signature":hex(key.sign(format!("{domain}\n{}\n",serde_json::to_string(body).unwrap()).as_bytes()).as_ref())});
  let old=json!({"schema_version":1,"review_sha256":"a".repeat(64),"generation_manifest_sha256":"b".repeat(64),"prior_scope_digest":"c".repeat(64),"new_scope_digest":"d".repeat(64),"server_public_key":pin,"v3_plan_sha256":"e".repeat(64),"launcher_sha256":"f".repeat(64),"candidate_binary_sha256":"1".repeat(64),"candidate_source_sha":"2".repeat(40),"approved_at":n-30,"expires_at":n+120});
  let approval=sign("ECLIPSE_GENERATION_OWNER_REVIEW_V1",&old);let mut original=old.clone();for k in ["generation_setup_sha256","ingress_setup_sha256","v3_config_sha256","v3_marker_sha256"]{original[k]="3".repeat(64).into();}original["approval_sha256"]=hash(&approval).into();original["committed_at"]=(n-20).into();
  let commit=sign("ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1",&original);
  let mut managed_body=json!({"schema_version":1,"reason":"activation_review_size_bound","original_commit_sha256":hash(&commit),"original_approval_sha256":hash(&approval),"original_review_sha256":old["review_sha256"],"generation_manifest_sha256":old["generation_manifest_sha256"],"ingress_setup_sha256":original["ingress_setup_sha256"],"prior_scope_digest":old["prior_scope_digest"],"new_scope_digest":old["new_scope_digest"],"server_public_key":pin,"original_launcher_sha256":old["launcher_sha256"],"original_binary_sha256":old["candidate_binary_sha256"],"original_source_sha":old["candidate_source_sha"],"new_launcher_sha256":"4".repeat(64),"new_binary_sha256":"5".repeat(64),"new_source_sha":"6".repeat(40),"review_bytes":45348,"approved_at":n-10,"expires_at":n+120});
  managed_body["owner_review_sha256"]=hash(&managed_body).into();managed_body["committed_at"]=(n-9).into();let managed=sign("ECLIPSE_GENERATION_ARTIFACT_REPAIR_V1",&managed_body);
  let plan=json!({"schema_version":1,"reason":"native_preflight_config_argument","original_commit_sha256":hash(&commit),"original_approval_sha256":hash(&approval),"original_review_sha256":old["review_sha256"],"generation_manifest_sha256":old["generation_manifest_sha256"],"prior_scope_digest":old["prior_scope_digest"],"new_scope_digest":old["new_scope_digest"],"server_public_key":pin,"v3_plan_sha256":old["v3_plan_sha256"],"native_plan_sha256":"7".repeat(64),"native_pending_sha256":"8".repeat(64),"native_deployment":"9".repeat(64),"new_run_sha256":"a".repeat(64),"original_helper_sha256":"b".repeat(64),"backup_helper_sha256":"b".repeat(64),"new_helper_sha256":"c".repeat(64),"managed_recovery_sha256":hash(&managed),"approved_at":n-8,"expires_at":n-1});
  let finish=|mut body:serde_json::Value|{body["owner_review_sha256"]=hash(&body).into();body["committed_at"]=(n-2).into();sign("ECLIPSE_NATIVE_HELPER_ARTIFACT_REPAIR_V1",&body)};
  let proof=finish(plan.clone());assert!(verify_prior_native_helper_proof(&proof,&commit,&approval,&managed,&pin).is_ok());
  let mut tampered=proof;tampered["body"]["new_helper_sha256"]="0".repeat(64).into();assert!(verify_prior_native_helper_proof(&tampered,&commit,&approval,&managed,&pin).is_err());
  let mut bad=plan;bad["backup_helper_sha256"]="0".repeat(64).into();assert!(verify_prior_native_helper_proof(&finish(bad),&commit,&approval,&managed,&pin).is_err());
 }
 #[test]fn renewal_hold_witness_binds_exact_inventory_and_prior_commit(){
  use sha2::{Digest,Sha256};let prior="a".repeat(64);let held=serde_json::json!([{"id":"synthetic-held","fingerprint":"b".repeat(64),"request_state":"HOLD"}]);let digest=format!("{:x}",Sha256::digest(serde_json::to_vec(&held).unwrap()));
  let plan=serde_json::json!({"same_rights_renewal":true,"prior_activation_commit_sha256":prior,"retained_delivery_holds":held,"retained_hold_count":1,"retained_hold_witness_sha256":digest});
  assert!(verify_renewal_hold_witness(&plan,&prior).is_ok());
  let mut bad=plan.clone();bad["retained_hold_count"]=0.into();assert!(verify_renewal_hold_witness(&bad,&prior).is_err());
  let mut bad=plan.clone();bad["retained_delivery_holds"][0]["request_state"]="COMPLETED".into();assert!(verify_renewal_hold_witness(&bad,&prior).is_err());
  assert!(verify_renewal_hold_witness(&plan,&"c".repeat(64)).is_err());
 }
 #[test]fn native_receipt_critical_fields_exact(){
  let mut p=serde_json::Map::new();for k in NATIVE_RECEIPT_FIELDS{p.insert((*k).into(),serde_json::json!(k));}
  let p=serde_json::Value::Object(p);let mut r=p.clone();assert!(verify_native_receipt_fields(&r,&p).is_ok());r["new_run_sha256"]=serde_json::json!("substituted");assert!(verify_native_receipt_fields(&r,&p).is_err());let mut r=p.clone();r.as_object_mut().unwrap().remove("old_config_path");assert!(verify_native_receipt_fields(&r,&p).is_err());
 }
 #[test]fn signed_commit_create_new_no_overwrite(){
  use std::{fs::{self,OpenOptions},io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt}};
  let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).unwrap();
  let mut name=String::from("generation-commit-test-");for x in nonce{name.push_str(&format!("{x:02x}"));}
  let root=std::env::temp_dir().canonicalize().unwrap().join(name);fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Remove(std::path::PathBuf);impl Drop for Remove{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Remove(root.clone());
  let tmp=root.join("pending.json");let final_path=root.join("activation-commit.json");
  let put=|p:&std::path::Path,b:&[u8]|{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap();f.write_all(b).unwrap();f.sync_all().unwrap();};
  put(&tmp,b"exact");assert!(!final_path.exists());assert!(publish_activation_commit(&tmp,&final_path,b"wrong").is_err());assert!(!final_path.exists());
  publish_activation_commit(&tmp,&final_path,b"exact").unwrap();assert_eq!(fs::read(&final_path).unwrap(),b"exact");assert!(!tmp.exists());put(&tmp,b"other");assert!(publish_activation_commit(&tmp,&final_path,b"other").is_err());assert_eq!(fs::read(&final_path).unwrap(),b"exact");
 }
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
 use std::{path::Path,fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}}};
 use sha2::{Digest,Sha256};use serde_json::{json,Value};
 let renewal_mode=a[0].ends_with("-renewal-generation");let script_expansion_mode=a[0].ends_with("-script-expansion-generation");let rotation_mode=a[0].ends_with("-client-pin-replacement-generation");let successor_mode=renewal_mode||script_expansion_mode||rotation_mode;let successor_flag=if rotation_mode{"client_pin_replacement"}else if script_expansion_mode{"script_scope_expansion"}else{"same_rights_renewal"};let cap_mode=a[0].ends_with("-capability-generation")||successor_mode;let first_cap=a[0].contains("-initial-capability-generation");let chain_cap=cap_mode&&!first_cap;let is_preview=a[0].starts_with("preview-");let is_approve=a[0].starts_with("approve-");let is_commit=a[0].starts_with("commit-");
 fn hash(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
 fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}

 fn same(a:&Metadata,b:&Metadata)->bool{a.uid()==b.uid()&&a.mode()==b.mode()&&a.dev()==b.dev()&&a.ino()==b.ino()&&a.nlink()==b.nlink()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()}
 fn owned_script(p:&Path)->Result<Vec<u8>,String>{let a=fs::symlink_metadata(p).map_err(|_|"Local launcher unavailable")?;if !generation_safe_path(p)||p.canonicalize().map_err(|_|"Launcher canonical path unavailable")?!=p||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o700||a.nlink()!=1||a.len()>32768{return Err("Owner launcher identity invalid".into())}let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Owner launcher unreadable")?;let b=f.metadata().map_err(|_|"Launcher descriptor unavailable")?;if !same(&a,&b){return Err("Launcher changed during open".into())}let mut raw=Vec::new();(&f).take(32769).read_to_end(&mut raw).map_err(|_|"Launcher read refused")?;if raw.len()>32768||!same(&b,&f.metadata().map_err(|_|"Launcher metadata unavailable")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"Launcher path changed")?){return Err("Launcher changed during read".into())}Ok(raw)}

 fn binary_hash(p:&Path)->Result<String,String>{let a=fs::symlink_metadata(p).map_err(|_|"Candidate binary unavailable")?;if !generation_safe_path(p)||p.canonicalize().map_err(|_|"Candidate binary path unavailable")?!=p||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o700||a.nlink()!=1||a.len()==0||a.len()>512*1024*1024{return Err("Candidate binary identity invalid".into())}let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Candidate binary unreadable")?;let b=f.metadata().map_err(|_|"Binary descriptor unavailable")?;if !same(&a,&b){return Err("Candidate binary changed during open".into())}let mut h=Sha256::new();let n=io::copy(&mut (&mut f).take(a.len()+1),&mut DigestWriter(&mut h)).map_err(|_|"Candidate binary hash read refused")?;if n!=a.len()||!same(&b,&f.metadata().map_err(|_|"Binary metadata unavailable")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"Binary path changed")?){return Err("Candidate binary changed during verification".into())}Ok(format!("{:x}",h.finalize()))}
 struct DigestWriter<'a>(&'a mut Sha256);impl Write for DigestWriter<'_>{fn write(&mut self,b:&[u8])->io::Result<usize>{self.0.update(b);Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
 fn create(path:&Path,raw:&[u8],mode:u32)->Result<(),String>{let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Existing generation draft retained; no overwrite")?;f.write_all(raw).and_then(|_|f.sync_all()).map_err(|_|"Generation draft write refused".into())}

 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required; no generation state written".into())}
 let stage=Path::new(&a[15]);let sm=fs::symlink_metadata(stage).map_err(|_|"Private candidate stage missing")?;if !generation_safe_path(stage)||stage.canonicalize().map_err(|_|"Private candidate stage unavailable")?!=stage||!sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o777!=0o700{return Err("Private candidate stage refused".into())}
 let native_input=if cap_mode{let n=CapabilityGenerationInput::load(stage)?;if n.current_args.is_empty()!=first_cap{return Err("Explicit predecessor mismatch".into())}Some(n)}else{None};
 let candidate_policy_path=Path::new(&a[11]);let candidate_registry_path=Path::new(&a[12]);
 if candidate_policy_path!=stage.join("roots.candidate.json")||candidate_registry_path!=stage.join("registered-recipes.unapproved-candidate.json"){return Err("Require exact nonactive candidate policy+registry within private stage".into())}
 let active_launcher=Path::new(&a[17]);let launch_plan=Path::new(&a[18]);let prior_launcher=owned_script(active_launcher)?;let plan=owned_script(launch_plan)?;
 if active_launcher.file_name().and_then(|n|n.to_str())!=Some("bridge-launch.sh")||launch_plan!=stage.join("bridge-launch.generation-plan.sh")||!hex(&a[19],64)||hash(&prior_launcher)!=a[19]||!hex(&a[20],40){return Err("Existing launcher hash or exact candidate source refused".into())}
 let duration=a[21].parse::<u64>().ok().filter(|v|(1..=168).contains(v)).ok_or("Transport duration refused")?;
 let old_registry_path=Path::new(&a[10]);let prior=RegisteredRegistry::load(old_registry_path,routes,old_policy).map_err(|e|format!("Prior registry refused: {e:?}"))?;
 let candidate_policy=RootPolicy::load_private(candidate_policy_path).map_err(|e|format!("Candidate roots refused: {e:?}"))?;
 let candidate=RegisteredRegistry::load(candidate_registry_path,routes,&candidate_policy).map_err(|e|format!("Candidate registry refused: {e:?}"))?;
 let profile_refresh=select_profile_refresh(stage,Path::new(&a[9]))?;
 if let Some(p)=&profile_refresh{if chain_cap{return Err("Profile refresh belongs to first owner generation only".into())}verify_profile_refresh(p,Path::new(&a[9]),routes,old_policy,&candidate_policy,&prior,&candidate,old_registry_path,candidate_registry_path)?;}
 let active_profile_parent=if chain_cap{Path::new(&native_input.as_ref().ok_or("Exact prior generation unavailable")?.current_args[10])}else{profile_refresh.as_ref().map(|p|p.active_parent.as_path()).unwrap_or(Path::new(&a[9]))};
 let recheck_profile=||->Result<(),String>{
  let current=select_profile_refresh(stage,Path::new(&a[9]))?;
  match (&profile_refresh,current){(Some(p),Some(q))if p.receipt_sha256==q.receipt_sha256=>verify_profile_refresh(&q,Path::new(&a[9]),routes,old_policy,&candidate_policy,&prior,&candidate,old_registry_path,candidate_registry_path),(None,None)=>Ok(()),_=>Err("Owner profile refresh receipt changed".into())}
 };
 if profile_refresh.is_none()&&!chain_cap{
  let old:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(old_registry_path,128*1024).map_err(|_|"Prior registry unavailable")?).map_err(|_|"Prior registry malformed")?;
  let next:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(candidate_registry_path,128*1024).map_err(|_|"Candidate registry unavailable")?).map_err(|_|"Candidate registry malformed")?;
  let rules=next["rules"].as_array().ok_or("Candidate registry rules missing")?;
  if !old["rules"].as_array().ok_or("Old registry rules missing")?.iter().all(|r|rules.contains(r)){return Err("Changed profile rules require exact owner refresh receipt".into())}
 }

 let prior_ingress=Ingress::open(Path::new(&a[13]),routes,old_policy).map_err(|e|format!("Prior ingress refused: {e:?}"))?;
 let new_ingress=Path::new(&a[14]);if !generation_safe_path(new_ingress)||new_ingress==Path::new(&a[13])||new_ingress.parent()!=Path::new(&a[13]).parent()||!new_ingress.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-"))||(!is_commit&&!matches!(fs::symlink_metadata(new_ingress),Err(e) if e.kind()==io::ErrorKind::NotFound)){return Err("New ingress must be distinct and unused before approval".into())}

 let cut=active_launcher.parent().ok_or("Launcher parent missing")?;
 if Path::new(&a[2])!=cut.join("routes.json")||(!chain_cap&&Path::new(&a[3])!=cut.join("roots.json"))||Path::new(&a[7])!=cut.join("fence-manifest.json")||Path::new(&a[9])!=cut.join("rust-production-profiles-main")||(!chain_cap&&old_registry_path!=cut.join("rust-production-profiles-main/registered-recipes.json")){return Err("Existing launcher paths do not match current cutover".into())}
 let plan_text=std::str::from_utf8(&plan).map_err(|_|"Launcher plan not UTF8")?;
 let candidate_binary=std::path::PathBuf::from(plan_text.lines().find_map(|l|l.strip_prefix("B=")).ok_or("Candidate binary missing in exact template")?);
 let canonical=canonical_generation_launcher(cut,&candidate_binary,Path::new(&a[1]),Path::new(&a[4]),&a[6],candidate_policy_path,candidate_registry_path,new_ingress,Path::new(&a[13]))?;
 let canonical=profile_generation_launcher(&canonical,profile_refresh.as_ref())?;
 let canonical=if let Some(n)=&native_input{n.launcher(&canonical)?}else{canonical};
 if canonical!=plan{return Err("Launcher template differs from exact fixed generation entry point".into())}
 let candidate_binary_sha=binary_hash(&candidate_binary)?;if !hex(&a[22],64)||candidate_binary_sha!=a[22]{return Err("Candidate binary does not match verified installer artifact".into())}
 let queue=Path::new(&a[16]);if !generation_safe_path(queue)||queue==paths.review||queue.parent()!=paths.review.parent()||!queue.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-prod-review-generation-")){return Err("Generation queue path refused".into())}
 // The actual legacy lock, drained worker state and interlock are mandatory.
 let old_selection=if let Some(n)=native_input.as_ref().filter(|_|chain_cap){
  for (i,j) in [(1,1),(2,2),(3,3),(4,4),(5,5),(6,6),(8,7),(9,8),(12,13),(17,10)]{if n.current_args[i]!=a[j]{return Err("Prior current generation configuration differs".into())}}
  if candidate_policy.digest()!=old_policy.digest()||(!renewal_mode&&candidate.digest()!=prior.digest()){return Err("Capability generation cannot alter existing roots or registry".into())}
  Some(production_controller::generation_from_launch_args(paths,routes,scope,history,old_policy,&n.current_args).map_err(|e|format!("Prior active generation refused: {e:?}"))?)
 }else{None};
 let native_context=if let Some(n)=&native_input{
  let issuer=eclipse_bridge_rust_experiment::production_native_fs::NativeFsIssuer::load(Path::new(&n.native_policy_path),&n.native_policy_sha256,Path::new(&n.native_issuer_key_path)).map_err(|e|format!("Native issuer refused: {e:?}"))?;
  let capabilities=eclipse_bridge_rust_experiment::owner_capabilities::CapabilityPolicy::load(Path::new(&n.capability_policy_path),&n.capability_policy_sha256,routes,&candidate_policy).map_err(|e|format!("Owner capability scope refused: {e:?}"))?;
  Some((issuer,capabilities))
 }else{None};
 let renewal_context=if successor_mode{
  let n=native_input.as_ref().ok_or("Renewal native input missing")?;let prior_stage=Path::new(&n.current_args[13]).parent().ok_or("Prior stage missing")?;
  let raw=tunnel_discovery_state::read_private(&prior_stage.join("activation-review.unapproved.json"),64*1024).map_err(|_|"Prior signed review unavailable")?;
  let v:Value=serde_json::from_slice(&raw).map_err(|_|"Prior signed review malformed")?;
  let old_input:CapabilityGenerationInput=serde_json::from_value(v["generation_review"]["native_generation_input"].clone()).map_err(|_|"Prior native scope missing")?;
  let selected=old_selection.as_ref().ok_or("Prior generation selection missing")?;
  if !selected.capability_generation_authorized(&old_input.capability_policy_sha256){return Err("Prior capability policy not authorized".into())}
  let old_issuer=eclipse_bridge_rust_experiment::production_native_fs::NativeFsIssuer::load(Path::new(&old_input.native_policy_path),&old_input.native_policy_sha256,Path::new(&old_input.native_issuer_key_path)).map_err(|_|"Prior native issuer refused")?;
  let old_cap=eclipse_bridge_rust_experiment::owner_capabilities::CapabilityPolicy::load(Path::new(&old_input.capability_policy_path),&old_input.capability_policy_sha256,routes,old_policy).map_err(|_|"Prior capability policy refused")?;
  let (new_issuer,new_cap)=native_context.as_ref().ok_or("Candidate native scope missing")?;
  let expiry=new_cap.expires_at();
  if rotation_mode{
   if prior.digest()!=candidate.digest()||old_cap.digest()!=new_cap.digest()||old_issuer.policy_digest()!=new_issuer.policy_digest()||old_input.native_policy_path!=n.native_policy_path||old_input.native_issuer_key_path!=n.native_issuer_key_path||expiry!=old_cap.expires_at(){return Err("Client replacement cannot change existing registry, native key/policy, capabilities or expiry".into())}
   prior_ingress.verify_client_replacement_native_scope(&old_cap,&old_issuer).map_err(|_|"Exact unchanged native scope refused")?;
  }else if script_expansion_mode{
   if prior.digest()!=candidate.digest()||old_issuer.policy_digest()!=new_issuer.policy_digest()||old_input.native_policy_path!=n.native_policy_path||old_input.native_issuer_key_path!=n.native_issuer_key_path||expiry!=old_cap.expires_at(){return Err("Script expansion cannot change registry, native policy/key or expiry".into())}
   old_cap.verify_script_scope_expansion(new_cap,routes,old_policy,active_profile_parent).map_err(|_|"Exact owner-reviewed script expansion refused")?;
  }else{
   prior.verify_same_rights_renewal(&candidate,routes,old_policy,expiry).map_err(|_|"Exact same-rights registry renewal refused")?;
   old_issuer.verify_same_rights_renewal(new_issuer,expiry).map_err(|_|"Exact same-rights native renewal refused")?;
   old_cap.verify_same_rights_renewal(new_cap,old_issuer.policy_digest(),new_issuer.policy_digest(),routes,old_policy,expiry).map_err(|_|"Exact same-rights capability renewal refused")?;
  }
  Some((old_issuer,old_cap,expiry))
 }else{None};
 let witness=if let Some(selected)=&old_selection{selected.resume_witness(paths,scope,history)}else{production_controller::resume_witness(paths,routes,scope,history,old_policy)}.map_err(|e|format!("Prior installation refused: {e:?}"))?;
 let drain=DrainGuard::acquire_resume(Path::new(&a[7]),&a[8],&witness,routes.route_digest()).map_err(|e|e.code())?;
 if !drain.matches_history(history){return Err("History differs; no changes".into())}
 let n=unix_now().map_err(|_|"Clock unavailable")?;let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;
 let lock_digest=binding.digest().map_err(|_|"Drain binding unavailable")?;
 let guard=Interlock::acquire_production(&binding,&lock_digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 let _transport_idle=eclipse_bridge_rust_experiment::managed_transport::acquire_generation_transport_idle(Path::new(&a[13]),routes,old_policy)?;
 // Check old history/drain before any candidate state is created. Existing
 // production state and source authorization are untouched by preparation.
 if let Some(selected)=&old_selection{production_controller::verify_generation_drained_release(paths,routes,scope,history,selected).map_err(|e|format!("Current generation not safely drained: {e:?}"))?;}else{
 production_controller::verify_drained_release(paths,routes,scope,history,old_policy,false).map_err(|e|format!("Current worker is not safely drained: {e:?}"))?;
 production_controller::preview_coldwatch_scope_generation(paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate).map_err(|e|format!("Exact additive scope refused: {e:?}"))?;}
 match fs::symlink_metadata(queue){Err(e) if e.kind()==io::ErrorKind::NotFound=>{ApprovalQueue::create_generation_candidate(queue,routes,&candidate_policy).map_err(|e|format!("Empty candidate approval queue refused: {e:?}"))?;},Ok(_)=>(),Err(_)=>return Err("Candidate queue path unavailable".into())}
 let(manifest,manifest_sha,archive_chain_sha)=if let (Some(n),Some(selected),Some((issuer,capabilities)))=(&native_input,&old_selection,&native_context){
  let(m,d,chain,chain_sha)=if rotation_mode{production_controller::prepare_capability_chain_successor(paths,routes,scope,history,selected,&n.current_args,old_policy,&prior,&candidate,capabilities,issuer,&prior_ingress,new_ingress,queue,&stage.join("generation-manifest.json"),&guard)}else if let Some((old_issuer,old_cap,expiry))=&renewal_context{if script_expansion_mode{production_controller::prepare_script_scope_expansion_successor(paths,routes,scope,history,selected,&n.current_args,old_policy,&prior,&candidate,old_cap,capabilities,issuer,active_profile_parent,&prior_ingress,new_ingress,queue,&stage.join("generation-manifest.json"),&guard)}else{production_controller::prepare_same_rights_renewal_successor(paths,routes,scope,history,selected,&n.current_args,old_policy,&prior,&candidate,old_cap,capabilities,old_issuer,issuer,*expiry,&prior_ingress,new_ingress,queue,&stage.join("generation-manifest.json"),&guard)}}else{production_controller::prepare_capability_chain_successor(paths,routes,scope,history,selected,&n.current_args,old_policy,&prior,&candidate,capabilities,issuer,&prior_ingress,new_ingress,queue,&stage.join("generation-manifest.json"),&guard)}.map_err(|e|format!("Successor manifest refused: {e:?}"))?;
  let raw=serde_json::to_vec(&chain).map_err(|_|"Archive chain encoding refused")?;if hash(&raw)!=chain_sha{return Err("Archive chain digest mismatch".into())}let path=stage.join("archive-chain.json");
  if is_preview{create(&path,&raw,0o600)?;}else if tunnel_discovery_state::read_private(&path,128*1024).map_err(|_|"Retained archive chain unavailable")?!=raw{return Err("Historical generation evidence changed".into())}
  (m,d,Some(chain_sha))
 }else{
  let(m,d)=production_controller::prepare_coldwatch_generation_manifest(paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate,&prior_ingress,queue,&guard).map_err(|e|format!("Generation manifest refused: {e:?}"))?;(m,d,None)
 };
 let mb=serde_json::to_vec(&manifest).map_err(|_|"Generation manifest encoding refused")?;
 if hash(&mb)!=manifest_sha{return Err("Generation manifest bytes disagree".into())}
 let manifest_path=stage.join("generation-manifest.json");if is_preview{create(&manifest_path,&mb,0o600)?;}else if tunnel_discovery_state::read_private(&manifest_path,128*1024).map_err(|_|"Existing generation manifest unavailable")?!=mb{return Err("Generation review no longer matches exact retained state".into())}
 if !chain_cap{GenerationReviewSelection::load(&manifest_path,&manifest_sha,paths,routes,scope,history,old_policy,&candidate_policy,&prior,&candidate,&prior_ingress).map_err(|e|format!("Generation selector readback refused: {e:?}"))?;}
 let old_review_path=stage.join("generation-review.unapproved.json");
 let prior_review_raw=if is_preview{Vec::new()}else{tunnel_discovery_state::read_private(&old_review_path,256*1024).map_err(|_|"Generation review unavailable")?};
 let prior_review:Value=if is_preview{Value::Null}else{serde_json::from_slice(&prior_review_raw).map_err(|_|"Generation review JSON refused")?};
 let rotation_evidence=if rotation_mode{
  let native=native_input.as_ref().ok_or("Client replacement predecessor missing")?;
  let prior_stage=Path::new(&native.current_args[13]).parent().ok_or("Prior activation stage missing")?;
  let commit=tunnel_discovery_state::read_private(&prior_stage.join("activation-commit.json"),32*1024).map_err(|_|"Prior signed activation unavailable")?;
  let approval:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(&prior_stage.join("activation-review.approved.json"),32*1024).map_err(|_|"Prior signed approval unavailable")?).map_err(|_|"Prior approval malformed")?;
  let candidate:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(&stage.join("client-replacement-candidate.json"),64*1024).map_err(|_|"Exact replacement candidate unavailable")?).map_err(|_|"Replacement candidate malformed")?;
  Some((commit,approval,candidate))
 }else{None};
 let transport=if let Some((commit,approval,replacement))=&rotation_evidence{
  if is_preview{prior_ingress.preview_client_pin_replacement(&candidate,commit,approval,replacement).map_err(|e|format!("Client replacement preview refused: {e:?}"))?}
  else{let v=prior_review["transport"].clone();if v["replacement_candidate"]!=*replacement||v["prior_activation_commit_sha256"]!=hash(commit){return Err("Replacement candidate changed".into())}
   if !is_commit&&prior_ingress.preview_client_pin_replacement(&candidate,commit,approval,replacement).map_err(|e|format!("Client replacement recheck refused: {e:?}"))?!=v{return Err("Exact replacement preview changed".into())}v}
 }else if let Some((old_issuer,old_cap,expiry))=&renewal_context{
  let (issuer,capabilities)=native_context.as_ref().ok_or("Candidate renewal scope unavailable")?;
  if script_expansion_mode{if is_preview{prior_ingress.preview_script_scope_expansion(&candidate,old_cap,capabilities,issuer,active_profile_parent).map_err(|e|format!("Script scope preview refused: {e:?}"))?}else{let v=prior_review["transport"].clone();if !is_commit{prior_ingress.validate_script_scope_expansion(&candidate,old_cap,capabilities,issuer,active_profile_parent,&v).map_err(|e|format!("Exact script scope preview changed: {e:?}"))?;}v}}else{if is_preview{prior_ingress.preview_same_rights_renewal(&prior,&candidate,old_cap,capabilities,old_issuer,issuer,*expiry).map_err(|e|format!("Same-rights renewal preview refused: {e:?}"))?}else{let v=prior_review["transport"].clone();if !is_commit{prior_ingress.validate_same_rights_renewal(&prior,&candidate,old_cap,capabilities,old_issuer,issuer,&v).map_err(|e|format!("Exact renewal preview changed: {e:?}"))?;}v}}
 }else if let Some((issuer,capabilities))=native_context.as_ref().filter(|_|first_cap){if is_preview{prior_ingress.preview_initial_capability_generation(&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,duration,capabilities,issuer).map_err(|e|format!("Initial capability scope preview refused: {e:?}"))?}else{let v=prior_review["transport"].clone();if !is_commit{prior_ingress.validate_initial_capability_generation(&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,capabilities,issuer,&v).map_err(|e|format!("Recorded initial capability preview changed: {e:?}"))?;}v}}else if let Some((issuer,capabilities))=&native_context{if is_preview{prior_ingress.preview_capability_scope(&prior,capabilities,issuer).map_err(|e|format!("Native capability preview refused: {e:?}"))?}else{let v=prior_review["transport"].clone();if !is_commit{prior_ingress.validate_capability_scope_preview(&prior,capabilities,issuer,&v).map_err(|e|format!("Recorded native scope preview changed: {e:?}"))?;}v}}else if is_preview{prior_ingress.preview_registered_generation(&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,duration).map_err(|e|format!("Signed scope generation preview refused: {e:?}"))?}else{let v=prior_review["transport"].clone();if !is_commit{prior_ingress.validate_registered_generation_preview(&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,&v).map_err(|e|format!("Recorded scope preview changed: {e:?}"))?;}v};

 let final_plan=render_generation_plan(&plan,&manifest_path,&manifest_sha)?;let final_plan_path=stage.join("bridge-launch.generation-final.sh");if is_preview{create(&final_plan_path,&final_plan,0o700)?;}else if owned_script(&final_plan_path)?!=final_plan{return Err("Final launcher plan changed".into())}
 let candidate_summary=tunnel_discovery_state::read_private(&stage.join("candidate-review.json"),128*1024).map_err(|_|"Candidate summary unavailable")?;
 let candidate_measured=serde_json::from_slice::<serde_json::Value>(&candidate_summary).map_err(|_|"Candidate summary invalid")?;
 if let Some(p)=&profile_refresh{if candidate_measured["profile_refresh"]!=p.receipt{return Err("Candidate summary omits exact profile refresh receipt".into())}}else if !candidate_measured["profile_refresh"].is_null(){return Err("Unbound profile refresh summary refused".into())}
 let mut review=json!({"schema_version":1,"candidate_only":true,"source_commit":a[20],"candidate_binary_path":candidate_binary,"candidate_binary_sha256":candidate_binary_sha,"previous_policy_digest":old_policy.digest(),"candidate_policy_digest":candidate_policy.digest(),"previous_registry_digest":prior.digest(),"candidate_registry_digest":candidate.digest(),"manifest_sha256":manifest_sha,"manifest_path":manifest_path,"old_launcher_sha256":hash(&prior_launcher),"new_launcher_sha256":hash(&final_plan),"launcher_plan_path":final_plan_path,"active_launcher":active_launcher,"new_ingress_root":new_ingress,"transport":transport,"candidate":candidate_measured,"activation_requires_v3_rebind":true});
 if let Some(p)=&profile_refresh{review["profile_refresh_receipt_sha256"]=json!(p.receipt_sha256);review["active_profile_parent"]=json!(p.active_parent);review["profile_refresh_review"]=p.receipt.clone();}
 if let Some(chain_sha)=&archive_chain_sha{review["archive_chain_sha256"]=json!(chain_sha);}if let Some(n)=&native_input{review["native_generation_input"]=json!(n);}
 let rb=serde_json::to_vec(&review).map_err(|_|"Generation review encoding refused")?;
 if is_preview{create(&old_review_path,&rb,0o600)?;}else if rb!=prior_review_raw{return Err("Prior review does not match current verified generation".into())}File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Generation draft sync refused")?;
 guard.assert_production_intact().map_err(|_|"Production interlock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;
 if hash(&owned_script(active_launcher)?)!=a[19]||binary_hash(&candidate_binary)?!=candidate_binary_sha{return Err("Original launcher or candidate binary changed; no activation".into())}

 if is_preview{println!("COLDWATCH_GENERATION_PREVIEW {}\nExact drained history retained, empty new approval queue staged. No owner activation approval, new ingress materialization, launcher change or command execution. V3-compatible rebind must pass before switch.",hash(&rb));return Ok(())}
 // The native coordinator has stopped the old V3 worker, retained its
 // original configuration, and supplied a canonical identity-only plan.
 // Never invoke native proot helpers from within Debian.
 let v3_plan_path=Path::new(&a[23]);
 let v3_plan_raw=tunnel_discovery_state::read_private(v3_plan_path,32*1024).map_err(|_|"Native V3 plan unavailable")?;
 let v3_plan:Value=serde_json::from_slice(&v3_plan_raw).map_err(|_|"Native V3 plan JSON refused")?;
 let v3_plan_sha=hash(&v3_plan_raw);
 let field=|key:&str|->Result<&str,String>{v3_plan[key].as_str().ok_or_else(||format!("Missing exact V3 plan field {key}"))};
 let old_scope=transport["prior_scope_digest"].as_str().ok_or("Prior transport scope unavailable")?;
 let new_scope=transport["transport_scope_digest"].as_str().ok_or("Candidate transport scope unavailable")?;
 let server=transport["server_public_key"].as_str().ok_or("Existing server pin unavailable")?;
 if v3_plan["schema_version"]!=1||field("generation_manifest_sha256")?!=manifest_sha||field("new_scope_digest")?!=new_scope||field("server_public_key")?!=server||field("managed_old_launcher_sha256")?!=a[19]{return Err("V3 plan does not bind exact candidate scope and launcher".into())}
 if successor_mode{
  let n=native_input.as_ref().ok_or("Successor predecessor unavailable")?;let prior_stage=Path::new(&n.current_args[13]).parent().ok_or("Prior activation stage missing")?;
  let prior_commit=tunnel_discovery_state::read_private(&prior_stage.join("activation-commit.json"),32*1024).map_err(|_|"Prior signed activation commit unavailable")?;
  if transport[successor_flag]!=true{return Err("Exact successor transport preview missing".into())}verify_successor_hold_witness(&v3_plan,&hash(&prior_commit),successor_flag)?;
 }else if v3_plan["same_rights_renewal"]==true||v3_plan["script_scope_expansion"]==true||v3_plan["client_pin_replacement"]==true{return Err("Successor V3 witness belongs only to explicit successor mode".into())}

 let commit_path=stage.join("activation-commit.json");
 if Path::new(field("activation_commit_path")?)!=commit_path||!matches!(fs::symlink_metadata(&commit_path),Err(e) if e.kind()==io::ErrorKind::NotFound){return Err("V3 activation commit path invalid or already active".into())}
 for (path_key,sha_key) in [("old_config_path","old_config_sha256"),("old_setup_path","old_setup_sha256"),("old_marker_path","old_marker_sha256"),("new_config_path","new_config_sha256")]{
  let p=Path::new(field(path_key)?);if !generation_safe_path(p)||hash(&tunnel_discovery_state::read_private(p,256*1024).map_err(|_|"V3 plan file unavailable")?)!=field(sha_key)?{return Err("V3 plan file hash changed".into())}
 }

 // Native helper paths are fixed to the existing Termux service, not
 // supplied as arbitrary executables by the plan.
 let pilot=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot");
 let native_release=pilot.join("rust-v3-release");
 let cutover_lock_path=native_release.join("cutover.lock");
 if Path::new(field("native_lock_path")?)!=cutover_lock_path{return Err("Unexpected native cutover lock".into())}
 let cm=fs::symlink_metadata(&cutover_lock_path).map_err(|_|"Native cutover lock unavailable")?;
 if !cm.is_file()||cm.nlink()!=1||cm.uid()!=unsafe{libc::geteuid()}||cm.mode()&0o777!=0o600||cutover_lock_path.canonicalize().map_err(|_|"Native lock path unavailable")?!=cutover_lock_path{return Err("Native cutover lock identity invalid".into())}
 let _native_lock=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&cutover_lock_path).map_err(|_|"Native cutover lock refused")?;
 if !same(&cm,&_native_lock.metadata().map_err(|_|"Native cutover lock descriptor unavailable")?)||unsafe{libc::flock(_native_lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("Native cutover still active; no generation activation".into())}
 let lock_path=Path::new(field("worker_lock_path")?);if lock_path!=Path::new("/data/data/com.termux/files/home/.eclipse-execution-pilot/worker.lock"){return Err("Unexpected native worker lock".into())}
 let lm=fs::symlink_metadata(lock_path).map_err(|_|"Native worker lock unavailable")?;
 if !lm.is_file()||lm.nlink()!=1||lm.dev()!=v3_plan["worker_lock_dev"].as_u64().ok_or("V3 lock device missing")?||lm.ino()!=v3_plan["worker_lock_ino"].as_u64().ok_or("V3 lock inode missing")?{return Err("Native worker lock identity differs in Debian".into())}
 let v3_lock=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(lock_path).map_err(|_|"Native worker lock unreadable")?;
 if !same(&lm,&v3_lock.metadata().map_err(|_|"Native lock descriptor unavailable")?)||unsafe{libc::flock(v3_lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("Native worker not safely idle; no generation activation".into())}

 if !hex(field("old_deployment")?,64)||!hex(field("new_deployment")?,64)||field("old_deployment")?==field("new_deployment")?{return Err("Native deployment tokens refused".into())}
 let deployment=native_release.join(format!("deployment-{}",field("new_deployment")?));
 let native_plan_path=deployment.join("rebind-plan.json");let native_receipt_path=deployment.join("rebind-receipt.json");
 if Path::new(field("native_receipt_path")?)!=native_receipt_path||Path::new(field("native_pending_path")?)!=native_release.join("rebind-pending"){return Err("Native plan paths do not match exact deployment".into())}
 let native_plan_raw=tunnel_discovery_state::read_private(&native_plan_path,128*1024).map_err(|_|"Native identity plan unavailable")?;
 let native_plan_sha=hash(&native_plan_raw);let native_plan:Value=serde_json::from_slice(&native_plan_raw).map_err(|_|"Native identity plan malformed")?;
 if native_plan["v3_plan_sha256"]!=v3_plan_sha||native_plan["v3_plan_path"]!=v3_plan_path.to_str().ok_or("V3 plan path refused")?||native_plan["approval_path"]!=stage.join("activation-review.approved.json").to_str().ok_or("Approval path refused")?||native_plan["review_path"]!=stage.join("activation-review.unapproved.json").to_str().ok_or("Review path refused")?{return Err("Native and core V3 plans differ".into())}
 for key in ["old_deployment","new_deployment","old_config_path","old_config_sha256","new_config_path","new_config_sha256","candidate_binary_path","candidate_binary_sha256","activation_commit_path","new_setup_path","new_marker_path","native_pending_path","native_receipt_path","old_run_sha256","new_run_sha256","worker_lock_path","native_lock_path","worker_lock_dev","worker_lock_ino","native_helper_sha256","managed_old_launcher_sha256"]{if !v3_plan.get(key).is_some_and(|v|native_plan.get(key)==Some(v)){return Err(format!("Native plan differs at {key}"))}}
 if successor_mode{for k in [successor_flag,"prior_activation_commit_sha256","retained_delivery_holds","retained_hold_count","retained_hold_witness_sha256"]{if !v3_plan.get(k).is_some_and(|v|native_plan.get(k)==Some(v)){return Err(format!("Native plan renewal witness differs at {k}"))}}}
 let pending_path=Path::new(field("native_pending_path")?);
 let pending_raw=tunnel_discovery_state::read_private(pending_path,8192).map_err(|_|"Native fail-closed pending marker unavailable")?;
 let pending_expected=format!("schema=1\nold_deployment={}\nnew_deployment={}\nv3_plan_sha256={}\nnative_plan_sha256={}\n",field("old_deployment")?,field("new_deployment")?,v3_plan_sha,native_plan_sha);
 if pending_raw!=pending_expected.as_bytes(){return Err("Native pending marker differs from exact plan".into())}
 let active_run=Path::new("/data/data/com.termux/files/home/.eclipse-services/eclipse-execution/run");
 if hash(&owned_script(&deployment.join("old-run"))?)!=field("old_run_sha256")?||hash(&owned_script(&deployment.join("new-run"))?)!=field("new_run_sha256")?||hash(&owned_script(active_run)?)!=field(if is_approve{"old_run_sha256"}else{"new_run_sha256"})?{return Err("Native run plan/current launcher differs".into())}
 let native_binding_review=if let Some(n)=&native_input{
  let binding_path=deployment.join("native-adapter.binding");
  let binding=tunnel_discovery_state::read_private(&binding_path,8192).map_err(|_|"Native adapter binding unavailable")?;
  let txt=std::str::from_utf8(&binding).map_err(|_|"Native adapter binding malformed")?;
  let v=txt.lines().collect::<Vec<_>>();if v.len()!=12||!txt.ends_with('\n')||v[0]!="schema=1"||v[1]!=field("new_deployment")?||v[4]!=n.native_policy_path||v[5]!=n.native_policy_sha256||!hex(v[3],64)||!hex(v[7],64){return Err("Native adapter binding differs from requested owner scope".into())}
  let run=owned_script(&deployment.join("new-run"))?;
  let run_txt=std::str::from_utf8(&run).map_err(|_|"Native run malformed")?;
  let expected=format!("exec /data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release run-worker-native {} {}",v[1],hash(&binding));
  if run_txt.lines().filter(|line|*line==expected).count()!=1{return Err("Exact signed new native run does not bind the adapter".into())}
  let adapter=Path::new(v[2]);let policy_file=Path::new(v[4]);let receipt_key=Path::new(v[6]);
  if !generation_safe_path(adapter)||!generation_safe_path(policy_file)||!generation_safe_path(receipt_key)||receipt_key!=policy_file.parent().ok_or("Native policy parent missing")?.join("receipt-key.pkcs8")||binary_hash(adapter)?!=v[3]{return Err("Native adapter executable or key identity differs".into())}
  if hash(&tunnel_discovery_state::read_private(receipt_key,8192).map_err(|_|"Native receipt key unavailable")?)!=v[7]{return Err("Native receipt key digest differs".into())}
  let raw=tunnel_discovery_state::read_private(policy_file,128*1024).map_err(|_|"Native owner policy unavailable")?;
  if hash(&raw)!=v[5]{return Err("Native owner policy digest differs".into())}
  let policy:Value=serde_json::from_slice(&raw).map_err(|_|"Native owner policy malformed")?;
  let ipc=Path::new(v[8]);let im=fs::symlink_metadata(ipc).map_err(|_|"Native IPC root unavailable")?;
  if !generation_safe_path(ipc)||!im.is_dir()||im.mode()&0o777!=0o700||im.dev()!=v[9].parse::<u64>().map_err(|_|"IPC dev invalid")?||im.ino()!=v[10].parse::<u64>().map_err(|_|"IPC ino invalid")?||im.uid()!=unsafe{libc::geteuid()}||policy["ipc"]["physical"]!=v[8]||policy["ipc"]["dev"]!=im.dev()||policy["ipc"]["ino"]!=im.ino()||policy["ipc"]["uid"]!=v[11].parse::<u32>().map_err(|_|"Native IPC uid invalid")?{return Err("Native IPC identity differs from native owner policy".into())}
  Some(json!({"binding_sha256":hash(&binding),"adapter_binary_sha256":v[3],"native_policy_sha256":v[5],"native_owner_policy":policy,"ipc":{"path":v[8],"dev":im.dev(),"ino":im.ino(),"native_uid":v[11].parse::<u32>().map_err(|_|"Native IPC uid invalid")?}}))
 }else{None};
 if binary_hash(Path::new(field("candidate_binary_path")?))?!=field("candidate_binary_sha256")?{return Err("Native candidate artifact differs".into())}
 let prior_native_helper_sha=if successor_mode{
  let old_stage=Path::new(&native_input.as_ref().ok_or("Renewal predecessor unavailable")?.current_args[13]).parent().ok_or("Prior helper stage unavailable")?;
  let read_exact=|path:&Path,cap:u64|->Result<Value,String>{let raw=tunnel_discovery_state::read_private(path,cap).map_err(|_|"Prior signed helper evidence unavailable")?;let value:Value=serde_json::from_slice(&raw).map_err(|_|"Prior signed helper evidence malformed")?;if serde_json::to_vec(&value).map_err(|_|"Prior helper evidence encode refused")?!=raw{return Err("Prior helper evidence not canonical".into())}Ok(value)};
  let prior_commit=read_exact(&old_stage.join("activation-commit.json"),32*1024)?;let prior_approval=read_exact(&old_stage.join("activation-review.approved.json"),32*1024)?;
  let prior_review=read_exact(&old_stage.join("activation-review.unapproved.json"),64*1024)?;
  let prior_v3=&prior_review["v3_plan"];let prior_helper=prior_v3["native_helper_sha256"].as_str().filter(|s|hex(s,64)).ok_or("Prior signed native helper digest unavailable")?;
  if hash(&serde_json::to_vec(&prior_review).map_err(|_|"Prior review encoding refused")?)!=prior_commit["body"]["review_sha256"].as_str().ok_or("Prior review hash unavailable")?||prior_v3["new_deployment"]!=v3_plan["old_deployment"]||prior_v3["new_run_sha256"]!=v3_plan["old_run_sha256"]||prior_v3["new_config_sha256"]!=v3_plan["old_config_sha256"]{return Err("Prior signed V3 generation differs".into())}
  let pin=prior_commit["body"]["server_public_key"].as_str().ok_or("Prior signed pin unavailable")?;
  if pin!=server{return Err("Prior native helper server pin changed".into())}
  eclipse_bridge_rust_experiment::https_ingress::verify_generation_activation_commit(&prior_commit,&prior_approval,pin).map_err(|_|"Prior native activation signature refused")?;
  let backup=deployment.join("native-helper.previous-generation");let prior_hash=binary_hash(&backup)?;if native_plan["prior_native_helper_sha256"].as_str()!=Some(prior_hash.as_str()){return Err("Native plan prior helper digest differs from exact backup".into())}
  let proof_path=old_stage.join("native-helper-artifact-repair.json");
  if prior_hash!=prior_helper{
   let proof=read_exact(&proof_path,8192)?;let managed=read_exact(&old_stage.join("generation-artifact-recovery.json"),8192)?;
   verify_prior_native_helper_proof(&proof,&prior_commit,&prior_approval,&managed,pin)?;
   let b=&proof["body"];let old_token=field("old_deployment")?;
   if b["native_deployment"]!=old_token||b["new_run_sha256"]!=prior_v3["new_run_sha256"]||b["original_helper_sha256"]!=prior_helper||b["new_helper_sha256"]!=prior_hash||binary_hash(&native_release.join(format!("deployment-{old_token}/native-helper.prior")))?!=prior_helper{return Err("Prior signed native helper repair artifact mismatch".into())}
  }else if fs::symlink_metadata(&proof_path).is_ok(){return Err("Prior repair proof exists but prior helper backup is original".into())}
  let installed=native_release.join("github_v3_release");
  if is_approve{if binary_hash(&installed)?!=prior_hash||binary_hash(&native_release.join("github_v3_release.next"))?!=field("native_helper_sha256")?{return Err("Renewal requires original installed helper and exact staged candidate".into())}}
  else if is_commit{if binary_hash(&installed)?!=field("native_helper_sha256")?{return Err("Renewal native helper was not installed under signed approval".into())}}
  else{return Err("Unexpected native helper renewal stage".into())}
  Some(prior_hash)
 }else{if binary_hash(&native_release.join("github_v3_release"))?!=field("native_helper_sha256")?{return Err("Native helper artifact differs".into())}None};


 let native_helper_artifacts_unchanged=||->Result<(),String>{
  let installed=native_release.join("github_v3_release");
  if let Some(prior_hash)=&prior_native_helper_sha{
   if binary_hash(&deployment.join("native-helper.previous-generation"))?!=*prior_hash||native_plan["prior_native_helper_sha256"].as_str()!=Some(prior_hash.as_str()){return Err("Prior native helper backup changed".into())}
   if is_approve{if binary_hash(&installed)?!=*prior_hash||binary_hash(&native_release.join("github_v3_release.next"))?!=field("native_helper_sha256")?{return Err("Native helper changed before owner review".into())}}else if binary_hash(&installed)?!=field("native_helper_sha256")?{return Err("Installed renewal helper differs".into())}
  }else if binary_hash(&installed)?!=field("native_helper_sha256")?{return Err("Native helper artifact changed".into())}Ok(())
 };
 let native_ui_review=if cap_mode{
  let ui=Path::new("/data/data/com.termux/files/home/.local/bin/eclipse-rust-ui");
  let old_ui=b"#!/data/data/com.termux/files/usr/bin/bash\nexec proot-distro login debian -- bash /root/.local/state/rust-production-cutover-20261224-1934/bridge-launch.sh\n";
  let wrapper=|token:&str|format!("#!/data/data/com.termux/files/usr/bin/sh\nexec /data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release launch {token} \"$@\"\n");
  let new=wrapper(field("new_deployment")?);
  let old=owned_script(ui).ok();
  let prior_backup=native_release.join(format!("deployment-{}/old-ui",field("old_deployment")?));let linked=wrapper(field("old_deployment")?);
  let link=old.as_ref().is_some_and(|b|b==old_ui||(b==linked.as_bytes()&&owned_script(&prior_backup).ok().as_deref()==Some(old_ui.as_slice())));
  Some(json!({"path":ui,"link_native_bridge":link,"old_ui_sha256":old.as_ref().map(|b|hash(b)),"new_ui_sha256":if link{Some(hash(new.as_bytes()))}else{None}}))
 }else{None};
 let original_registry:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(old_registry_path,128*1024).map_err(|_|"Original registry unavailable")?).map_err(|_|"Original registry malformed")?;
 let staged_registry:Value=serde_json::from_slice(&tunnel_discovery_state::read_private(candidate_registry_path,128*1024).map_err(|_|"Staged registry unavailable")?).map_err(|_|"Staged registry malformed")?;
 let original_rules=original_registry["rules"].as_array().ok_or("Original rules unavailable")?;
 let mut exact_added_recipes=Vec::new();for rule in staged_registry["rules"].as_array().ok_or("Staged rules unavailable")?.iter().filter(|r|!original_rules.iter().any(|old|old["provider"]==r["provider"]&&old["recipe_id"]==r["recipe_id"])){
  let p=Path::new(rule["recipe_file"].as_str().ok_or("Added recipe file missing")?);if p.parent()!=Some(stage){return Err("Added recipe path outside stage".into())}
  let checked=eclipse_bridge_rust_experiment::installed_recipes::OwnerRecipe::load_private(p).map_err(|e|format!("Exact added recipe unavailable: {e:?}"))?;
  if rule["recipe_digest"]!=checked.digest()||!matches!(rule["root_alias"].as_str(),Some("coldwatch"|"coldwatch-capture"|"coldwatch-spatial")){return Err("Added recipe rule binding changed".into())}
  let raw=tunnel_discovery_state::read_private(p,128*1024).map_err(|_|"Added recipe unavailable")?;let recipe:Value=serde_json::from_slice(&raw).map_err(|_|"Added recipe malformed")?;exact_added_recipes.push(recipe);
 }
 if chain_cap&&!exact_added_recipes.is_empty(){return Err("Capability generation must not add exact recipes".into())}
 if !chain_cap&&exact_added_recipes.len()!=3&&exact_added_recipes.len()!=eclipse_bridge_rust_experiment::installed_recipes::COLDWATCH_SUCCESSOR_IDS.len(){return Err("Exact reviewed successor recipe count changed".into())}
 if exact_added_recipes.len()==eclipse_bridge_rust_experiment::installed_recipes::COLDWATCH_SUCCESSOR_IDS.len(){
  let first=validate_successor_checkpoint_bindings(&exact_added_recipes,stage)?;
  let file=Path::new(first["manifest_file"].as_str().ok_or("Checkpoint manifest missing")?);let lock=Path::new(first["lock_file"].as_str().ok_or("Checkpoint lock missing")?);
  let m=eclipse_bridge_rust_experiment::checkpoint_guard::CheckpointManifest::read_owner_manifest(file,first["manifest_sha256"].as_str().ok_or("Checkpoint digest missing")?)?;
  if is_approve||is_commit{let _verified=m.lock_and_verify(lock)?;}
 }
 let native_locks_unchanged=||->Result<(),String>{
  if !same(&cm,&fs::symlink_metadata(&cutover_lock_path).map_err(|_|"Native cutover lock changed")?)||!same(&cm,&_native_lock.metadata().map_err(|_|"Native cutover lock descriptor changed")?)||!same(&lm,&fs::symlink_metadata(lock_path).map_err(|_|"Native worker lock changed")?)||!same(&lm,&v3_lock.metadata().map_err(|_|"Native worker lock descriptor changed")?){return Err("Native lock identity changed; no activation".into())}
  Ok(())
 };
 let mut activation_review=json!({"schema_version":1,"generation_review":review,"generation_review_sha256":hash(&rb),"exact_added_recipes":exact_added_recipes,"v3_plan":v3_plan,"v3_plan_sha256":v3_plan_sha});
 if let Some(sha)=&prior_native_helper_sha{activation_review["prior_native_helper_sha256"]=json!(sha);}
 if let Some(p)=&profile_refresh{activation_review["profile_refresh_receipt_sha256"]=json!(p.receipt_sha256);activation_review["active_profile_parent"]=json!(p.active_parent);activation_review["profile_refresh_review"]=p.receipt.clone();}
 if let Some(chain_sha)=&archive_chain_sha{activation_review["archive_chain_sha256"]=json!(chain_sha);}if let Some(n)=&native_input{activation_review["capability_scope_preview"]=transport.clone();activation_review["capability_policy_sha256"]=json!(n.capability_policy_sha256);let cp=tunnel_discovery_state::read_private(Path::new(&n.capability_policy_path),128*1024).map_err(|_|"Exact owner capability policy unavailable")?;if hash(&cp)!=n.capability_policy_sha256{return Err("Capability file digest changed".into())}activation_review["exact_capability_policy"]=serde_json::from_slice(&cp).map_err(|_|"Capability policy review malformed")?;}
 if let Some(native_binding)=&native_binding_review{activation_review["native_adapter_binding"]=native_binding.clone();}
 if let Some(native_ui)=&native_ui_review{activation_review["native_ui"]=native_ui.clone();}
 let ar=serde_json::to_vec(&activation_review).map_err(|_|"Combined review encoding refused")?;if ar.len()>64*1024{return Err("Combined review exceeds native verifier bound".into())}let review_sha=hash(&ar);
 let ar_path=stage.join("activation-review.unapproved.json");let approval_path=stage.join("activation-review.approved.json");
 if is_approve{
  let v3_setup_path=Path::new(field("new_setup_path")?);if v3_setup_path!=stage.join("v3-generation-public-setup.json"){return Err("Expected distinct exact new V3 descriptor path".into())}
  let old_wrapper_raw=tunnel_discovery_state::read_private(Path::new(field("old_setup_path")?),64*1024).map_err(|_|"Existing V3 setup unavailable")?;let old_wrapper:Value=serde_json::from_slice(&old_wrapper_raw).map_err(|_|"Existing V3 setup invalid")?;let discovery_pin=old_wrapper["discovery_owner_public_key"].as_str().filter(|p|hex(p,64)).ok_or("Existing discovery owner pin unavailable")?;
  if old_wrapper["transport_mode"]!="registered-only"||old_wrapper["setup"]["transport_scope_digest"]!=old_scope||old_wrapper["setup"]["server_public_key"]!=server||transport["renewal_horizon"].as_u64().is_none_or(|v|v<=unix_now().unwrap_or(u64::MAX)){return Err("Existing V3/renewal scope differs; no owner review extended".into())}
  if fs::symlink_metadata(field("new_setup_path")?).is_ok()||fs::symlink_metadata(field("new_marker_path")?).is_ok(){return Err("Native candidate descriptor/marker already present before approval".into())}
  create(&ar_path,&ar,0o600)?;
  if script_expansion_mode{println!("TRUSTED RUST / APPLICATION SCRIPTS: selected interpreters run under the device owner UID; this is not a filesystem or network sandbox. Only approve the listed provider/project/interpreter scopes if trusted. Separate sensitive/destructive/external action approvals still apply. Prior authority expiry unchanged.");}
  println!("Review exact candidate scope below. All listed recipes and any reusable native capability scope require owner approval. Prior expiry, authorizations, history and both existing transports retained. No arbitrary shell grants. Exact managed launcher, V3 plan, new signed scope and manifest are bound below. Successful deterministic guarded activation will switch both existing entry points; any incomplete transition remains blocked.\n{}",serde_json::to_string_pretty(&activation_review).map_err(|_|"Combined review display refused")?);
  if !owner_confirm(&format!("ACTIVATE COLDWATCH GENERATION {review_sha}"))?{return Err("Cancelled; no activation authority or ingress created".into())}
  guard.assert_production_intact().map_err(|_|"Production interlock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;native_locks_unchanged()?;native_helper_artifacts_unchanged()?;recheck_profile()?;
  if hash(&owned_script(active_launcher)?)!=a[19]||binary_hash(&candidate_binary)?!=candidate_binary_sha||hash(&tunnel_discovery_state::read_private(v3_plan_path,128*1024).map_err(|_|"V3 plan unavailable")?)!=v3_plan_sha{return Err("Reviewed artifacts changed; no activation".into())}
  if let Some(selected)=&old_selection{production_controller::verify_generation_drained_release(paths,routes,scope,history,selected)}else{production_controller::verify_drained_release(paths,routes,scope,history,old_policy,false)}.map_err(|e|format!("Old state changed after review: {e:?}"))?;
  let approved_at=unix_now().map_err(|_|"Clock unavailable")?;let expires_at=approved_at.saturating_add(300).min(transport["scope"]["expires_at"].as_u64().ok_or("Scope expiry unavailable")?);
  if expires_at<=approved_at{return Err("Owner review expiry unavailable".into())}
  let body=json!({"schema_version":1,"review_sha256":review_sha,"generation_manifest_sha256":manifest_sha,"prior_scope_digest":old_scope,"new_scope_digest":new_scope,"server_public_key":server,"v3_plan_sha256":v3_plan_sha,"launcher_sha256":hash(&final_plan),"candidate_binary_sha256":candidate_binary_sha,"candidate_source_sha":a[20],"approved_at":approved_at,"expires_at":expires_at});
  let approval=prior_ingress.sign_generation_owner_review(&body).map_err(|e|format!("Signed owner review refused: {e:?}"))?;
  let approval_raw=serde_json::to_vec(&approval).map_err(|_|"Signed approval encoding refused")?;create(&approval_path,&approval_raw,0o600)?;
  let setup=if let Some((commit,prior_approval,_))=&rotation_evidence{let chain_sha=archive_chain_sha.as_ref().ok_or("Client replacement archive chain missing")?;prior_ingress.materialize_client_pin_replacement(new_ingress,&candidate,Path::new(&a[2]),candidate_policy_path,&manifest_sha,chain_sha,commit,prior_approval,&transport,&activation_review,&approval)}else if let Some((old_issuer,old_cap,_))=&renewal_context{let(issuer,capabilities)=native_context.as_ref().ok_or("Candidate renewal scope unavailable")?;let chain_sha=archive_chain_sha.as_ref().ok_or("Renewal archive chain missing")?;if script_expansion_mode{prior_ingress.materialize_script_scope_expansion(new_ingress,&candidate,old_cap,capabilities,issuer,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,chain_sha,&transport,&activation_review,&approval)}else{prior_ingress.materialize_same_rights_renewal(new_ingress,&prior,&candidate,old_cap,capabilities,old_issuer,issuer,Path::new(&a[2]),candidate_policy_path,&manifest_sha,chain_sha,&transport,&activation_review,&approval)}}else if let Some((issuer,capabilities))=native_context.as_ref().filter(|_|first_cap){prior_ingress.materialize_initial_capability_generation(new_ingress,&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,capabilities,issuer,&transport,&activation_review,&approval)}else if let (Some((issuer,capabilities)),Some(chain_sha))=(&native_context,&archive_chain_sha){prior_ingress.materialize_capability_scope_generation(new_ingress,&candidate,capabilities,issuer,Path::new(&a[2]),candidate_policy_path,&manifest_sha,chain_sha,&transport,&activation_review,&approval)}else{prior_ingress.materialize_registered_generation(new_ingress,&candidate_policy,&prior,&candidate,active_profile_parent,Path::new(&a[2]),candidate_policy_path,&manifest_sha,&transport)}.map_err(|e|format!("Generation ingress materialization refused: {e:?}"))?;
  eclipse_bridge_rust_experiment::https_ingress::verify_generation_rebind(&prior_ingress.registered_only_public_setup().map_err(|_|"Prior setup refused")?,&setup,&manifest_sha).map_err(|e|format!("Signed generation descriptor refused: {e:?}"))?;
  if renewal_mode{eclipse_bridge_rust_experiment::managed_transport::materialize_same_rights_renewal_autostart(Path::new(&a[13]),new_ingress,routes,old_policy,&manifest_sha,&candidate,&transport,&activation_review,&approval)?;}else{eclipse_bridge_rust_experiment::managed_transport::materialize_generation_autostart(Path::new(&a[13]),new_ingress,routes,old_policy,&candidate_policy,&manifest_sha,&candidate)?;}
  let setup_raw=serde_json::to_vec(&setup).map_err(|_|"Generation setup encoding refused")?;create(&stage.join("generation-public-setup.json"),&setup_raw,0o600)?;
  let active=Ingress::open(new_ingress,routes,&candidate_policy).map_err(|e|format!("New ingress readback refused: {e:?}"))?;active.verify_active_generation(&prior_ingress,&manifest_sha,&candidate).map_err(|e|format!("Signed active generation preflight refused: {e:?}"))?;
  let renewal=active.transport_renewal_status().map_err(|e|format!("New renewal status refused: {e:?}"))?;if renewal["enabled"]!=true||renewal["revoked"]!=false||renewal["server_public_key"]!=server||renewal["transport_scope_digest"]!=new_scope{return Err("New V3 transport renewal unavailable; no activation".into())}
  let wrapper=json!({"setup":setup,"renewal_status":renewal,"transport_mode":"registered-only","discovery_owner_public_key":discovery_pin});let wrapper_raw=serde_json::to_vec(&wrapper).map_err(|_|"V3 setup wrapper refused")?;if wrapper_raw.len()>64*1024{return Err("V3 setup wrapper exceeds bound".into())}create(v3_setup_path,&wrapper_raw,0o600)?;
  File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Generation approval sync refused")?;
  println!("COLDWATCH_GENERATION_APPROVED_NONACTIVE {}\nOnly signed candidate materialized. Existing shared launcher untouched; native V3 marker and fail-closed pending handoff still required.",hash(&approval_raw));return Ok(())
 }
 if !is_commit{return Err("Unsupported generation phase".into())}

 // Native installation is complete only as a fail-closed staged handoff.
 // The shared startup commit marker is still absent.
 let review_read=tunnel_discovery_state::read_private(&ar_path,512*1024).map_err(|_|"Exact owner review unavailable")?;
 if review_read!=ar{return Err("Combined owner review changed".into())}
 let approval_raw=tunnel_discovery_state::read_private(&approval_path,32*1024).map_err(|_|"Signed owner approval unavailable")?;
 let approval:Value=serde_json::from_slice(&approval_raw).map_err(|_|"Signed owner approval JSON refused")?;
 eclipse_bridge_rust_experiment::https_ingress::verify_generation_owner_review(&approval,server,unix_now().map_err(|_|"Clock unavailable")?,true).map_err(|e|format!("Exact signed owner approval refused: {e:?}"))?;
 let ap=&approval["body"];
 if ap["review_sha256"]!=review_sha||ap["generation_manifest_sha256"]!=manifest_sha||ap["prior_scope_digest"]!=old_scope||ap["new_scope_digest"]!=new_scope||ap["v3_plan_sha256"]!=v3_plan_sha||ap["launcher_sha256"]!=hash(&final_plan)||ap["candidate_binary_sha256"]!=candidate_binary_sha||ap["candidate_source_sha"]!=a[20]{return Err("Signed owner approval does not bind exact current artifacts".into())}
 let receipt_path=Path::new(&a[24]);if receipt_path!=native_receipt_path{return Err("Wrong native staged receipt".into())}
 let receipt_raw=tunnel_discovery_state::read_private(receipt_path,128*1024).map_err(|_|"Native staged receipt unavailable")?;
 let receipt:Value=serde_json::from_slice(&receipt_raw).map_err(|_|"Native staged receipt malformed")?;
 if receipt["schema_version"]!=1||receipt["state"]!="v3-staged"||receipt["native_plan_sha256"]!=native_plan_sha||receipt["native_pending_sha256"]!=hash(&pending_raw)||receipt["v3_plan_path"]!=v3_plan_path.to_str().ok_or("V3 plan path refused")?||receipt["v3_plan_sha256"]!=v3_plan_sha||receipt["approval_path"]!=approval_path.to_str().ok_or("Approval path refused")?||receipt["approval_sha256"]!=hash(&approval_raw){return Err("Native staged receipt does not bind pending exact approval".into())}
 verify_native_receipt_fields(&receipt,&v3_plan)?;
 if successor_mode{for k in [successor_flag,"prior_activation_commit_sha256","retained_hold_count","retained_hold_witness_sha256"]{if !v3_plan.get(k).is_some_and(|v|receipt.get(k)==Some(v)){return Err(format!("Native staged receipt renewal witness differs at {k}"))}}if receipt["prior_native_helper_sha256"].as_str()!=prior_native_helper_sha.as_deref(){return Err("Native staged receipt prior helper digest differs".into())}}
 let new_setup_raw=tunnel_discovery_state::read_private(Path::new(field("new_setup_path")?),128*1024).map_err(|_|"New V3 setup unavailable")?;
 let new_marker_raw=tunnel_discovery_state::read_private(Path::new(field("new_marker_path")?),32*1024).map_err(|_|"New V3 marker unavailable")?;
 let new_config_raw=tunnel_discovery_state::read_private(Path::new(field("new_config_path")?),32*1024).map_err(|_|"New V3 config unavailable")?;
 if receipt["new_setup_sha256"]!=hash(&new_setup_raw)||receipt["new_marker_sha256"]!=hash(&new_marker_raw)||receipt["new_config_sha256"]!=hash(&new_config_raw){return Err("Native staged setup, marker or config changed".into())}
 let v3_setup:Value=serde_json::from_slice(&new_setup_raw).map_err(|_|"New V3 setup invalid")?;let inner=v3_setup.get("setup").unwrap_or(&v3_setup);
 let prior_setup=prior_ingress.registered_only_public_setup().map_err(|_|"Prior setup unavailable")?;
 eclipse_bridge_rust_experiment::https_ingress::verify_generation_rebind(&prior_setup,inner,&manifest_sha).map_err(|e|format!("New V3 signed scope rebind refused: {e:?}"))?;
 let active=Ingress::open(new_ingress,routes,&candidate_policy).map_err(|e|format!("New ingress unavailable: {e:?}"))?;active.verify_active_generation(&prior_ingress,&manifest_sha,&candidate).map_err(|e|format!("New ingress generation witness refused: {e:?}"))?;
 let ingress_setup_raw=tunnel_discovery_state::read_private(&new_ingress.join("generation-public-setup.json"),128*1024).map_err(|_|"Raw new ingress setup unavailable")?;
 if tunnel_discovery_state::read_private(&stage.join("generation-public-setup.json"),128*1024).map_err(|_|"Stage new ingress setup unavailable")?!=ingress_setup_raw{return Err("Stage and actual signed ingress descriptor differ".into())}
 let now=unix_now().map_err(|_|"Clock unavailable")?;
 let mut body=ap.clone();body["approval_sha256"]=json!(hash(&approval_raw));body["generation_setup_sha256"]=json!(hash(&new_setup_raw));body["ingress_setup_sha256"]=json!(hash(&ingress_setup_raw));body["v3_config_sha256"]=json!(hash(&new_config_raw));body["v3_marker_sha256"]=json!(hash(&new_marker_raw));body["committed_at"]=json!(now);
 let commit=prior_ingress.sign_generation_activation_commit(&body,&approval).map_err(|e|format!("Signed activation commit refused: {e:?}"))?;
 eclipse_bridge_rust_experiment::https_ingress::verify_generation_activation_commit(&commit,&approval,server).map_err(|e|format!("Exact activation commit readback refused: {e:?}"))?;
 let commit_raw=serde_json::to_vec(&commit).map_err(|_|"Commit encoding refused")?;
 // Retain original launcher and durable signed commit temp before switching.
 // Both new entry points fail closed until the final commit marker appears.
 let backup=stage.join("bridge-launch.prior.sh");create(&backup,&prior_launcher,0o700)?;
 let candidate_tmp=cut.join("bridge-launch.generation.pending");create(&candidate_tmp,&final_plan,0o700)?;
 let commit_tmp=stage.join("activation-commit.pending.json");create(&commit_tmp,&commit_raw,0o600)?;
 guard.assert_production_intact().map_err(|_|"Production interlock changed")?;drain.assert_fence_intact().map_err(|e|e.code())?;native_locks_unchanged()?;native_helper_artifacts_unchanged()?;recheck_profile()?;
 for (p,expected) in [(v3_plan_path,&v3_plan_raw),(receipt_path,&receipt_raw),(pending_path,&pending_raw),(&native_plan_path,&native_plan_raw),(Path::new(field("new_setup_path")?),&new_setup_raw),(Path::new(field("new_marker_path")?),&new_marker_raw),(Path::new(field("new_config_path")?),&new_config_raw),(&new_ingress.join("generation-public-setup.json"),&ingress_setup_raw)]{
  if tunnel_discovery_state::read_private(p,256*1024).map_err(|_|"Final staged artifact unavailable")?!=*expected{return Err("Final staged artifact changed; no launcher swap".into())}
 }
 if hash(&owned_script(active_launcher)?)!=a[19]||owned_script(&candidate_tmp)?!=final_plan||owned_script(&backup)?!=prior_launcher||hash(&owned_script(active_run)?)!=field("new_run_sha256")?||binary_hash(&candidate_binary)?!=candidate_binary_sha||unix_now().map_err(|_|"Clock unavailable")?>ap["expires_at"].as_u64().ok_or("Signed approval expiry missing")?{return Err("Final commit preflight changed; old shared launcher retained".into())}
 if !matches!(fs::symlink_metadata(&commit_path),Err(e) if e.kind()==io::ErrorKind::NotFound){return Err("Commit already exists or invalid; no launcher swap".into())}
 // Atomic launcher replace under retained existing locks. An interruption
 // before the one final marker cannot permit generation startup.
 fs::rename(&candidate_tmp,active_launcher).map_err(|_|"Exact launcher swap refused; no commit")?;
 File::open(cut).and_then(|f|f.sync_all()).map_err(|_|"Launcher sync failed; no commit; startup must remain blocked")?;
 native_locks_unchanged()?;native_helper_artifacts_unchanged()?;if owned_script(active_launcher)?!=final_plan||hash(&owned_script(active_run)?)!=field("new_run_sha256")?||unix_now().map_err(|_|"Clock unavailable")?>ap["expires_at"].as_u64().ok_or("Signed approval expiry missing")?{return Err("Launcher readback or approval expiry failed; no commit; do not start generation".into())}
 // create-new final marker via hard link; remove temporary link before
 // any startup can verify single-link private record. No overwrite.
 publish_activation_commit(&commit_tmp,&commit_path,&commit_raw)?;
 println!("COLDWATCH_GENERATION_COMMIT_INSTALLED {}\nBoth startup paths now require this exact signed marker. No worker started by this command; native coordinator must verify ingress readiness and live receipt.",hash(&commit_raw));Ok(())

}
#[cfg(target_os="linux")]
fn owner_confirm(expected:&str)->Result<bool,String>{
 use std::{fs::OpenOptions,io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::OpenOptionsExt}};
 let mut tty=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/dev/tty").map_err(|_|"Owner terminal unavailable")?;
 if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!tty.is_terminal(){return Err("Owner local terminal required".into())}
 let tty_fd=tty.as_raw_fd();let pending=|ms|{let mut p=libc::pollfd{fd:tty_fd,events:libc::POLLIN,revents:0};let n=unsafe{libc::poll(&mut p,1,ms)};if n<0{Err("Owner terminal unavailable")}else{Ok(n>0)}};
 // The digest is newly displayed. No buffered pre-approval or extra lines.
 if pending(0)?{if unsafe{libc::tcflush(tty.as_raw_fd(),libc::TCIFLUSH)}!=0{return Err("Cannot clear queued owner input".into())}}
 write!(tty,"\nType this exact confirmation (Enter cancels; 120 seconds):\n{expected}\n> ").and_then(|_|tty.flush()).map_err(|_|"Owner terminal unavailable")?;
 if !pending(120_000)?{return Ok(false)}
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
