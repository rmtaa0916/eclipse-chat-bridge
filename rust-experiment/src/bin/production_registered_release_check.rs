//! Local release/compatibility rollback check and one explicitly reviewed incident classification. An external owner
//! updater holds the original legacy launch lock for the entire transition.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{RootPolicy,LocalReviewRoutes},global_admission::{Scope,HistoryBinding},protocol::Protocol};
 use std::{env,path::Path,io::{self,IsTerminal,BufRead,Read,Write}};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_release_check activate|rollback ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\\nreconcile-prepermit-incident ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT");return Ok(())}
 if !((a.len()==7&&matches!(a[0].as_str(),"activate"|"rollback"))||(a.len()==10&&a[0]=="reconcile-prepermit-incident")){return Err("Explicit local release configuration required.".into())}
 let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|e|format!("Worker path refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|e|format!("Roots refused: {e:?}"))?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Epoch refused: {e:?}"))?;
 if a[0]=="reconcile-prepermit-incident"{
  use eclipse_bridge_rust_experiment::{production_drain::DrainGuard,production_interlock::{self,Interlock},approved_runner::unix_now};
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner terminal required; no changes".into())}
  let witness=production_controller::resume_witness(&paths,&routes,&scope,&history,&policy).map_err(|e|format!("Prior installation refused: {e:?}"))?;
  let drain=DrainGuard::acquire_resume(Path::new(&a[7]),&a[8],&witness,routes.route_digest()).map_err(|e|e.code())?;
  if !drain.matches_history(&history){return Err("History differs; no changes".into())}
  let n=unix_now().map_err(|_|"Clock unavailable")?;
  let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;
  let digest=binding.digest().map_err(|_|"Drain binding unavailable")?;
  let guard=Interlock::acquire_production(&binding,&digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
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
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
