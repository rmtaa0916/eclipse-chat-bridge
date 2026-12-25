//! Local release/compatibility rollback check and one explicitly reviewed incident classification. An external owner
//! updater holds the original legacy launch lock for the entire transition.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{RootPolicy,LocalReviewRoutes},global_admission::{Scope,HistoryBinding},protocol::Protocol};
 use std::{env,path::Path,io::{self,IsTerminal,BufRead,Read,Write}};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_release_check activate|rollback ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\\nreconcile-prepermit-incident ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT\nreview-abandoned-registered ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH MANIFEST MANIFEST_SHA PROFILE_PARENT ID FINGERPRINT");return Ok(())}
 if !((a.len()==7&&matches!(a[0].as_str(),"activate"|"rollback"))||(a.len()==10&&a[0]=="reconcile-prepermit-incident")||(a.len()==12&&a[0]=="review-abandoned-registered")){return Err("Explicit local release configuration required.".into())}
 let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|e|format!("Worker path refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|e|format!("Roots refused: {e:?}"))?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Epoch refused: {e:?}"))?;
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
