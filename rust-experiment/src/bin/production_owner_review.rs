//! Explicit local review only. No Docs/network/device/tool execution.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::production_review::{ApprovalQueue,RootPolicy,LocalReviewRoutes,confirm_local_tty,confirm_local_tty_batch};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if !((a.first().map(String::as_str)==Some("init")&&a.len()==4)||(a.first().map(String::as_str)==Some("review")&&a.len()==5)||(a.first().map(String::as_str)==Some("review-batch")&&(6..=12).contains(&a.len()))){return Err("Usage: init QUEUE ROUTE_FILE ROOT_POLICY_FILE | review QUEUE ROUTE_FILE ROOT_POLICY_FILE REQUEST_FILE | review-batch QUEUE ROUTE_FILE ROOT_POLICY_FILE REQUEST_FILES...".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"private route config denied".to_owned())?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"private root policy denied".to_owned())?;
 let root=Path::new(&a[1]);
 if a[0]=="init"{ApprovalQueue::create(root,&routes,&policy).map_err(|e|format!("local queue setup refused: {e:?}"))?;println!("Local background review queue prepared. Nothing is running.");return Ok(())}
 let queue=ApprovalQueue::open(root,&routes,&policy).map_err(|e|format!("local review queue unavailable: {e:?}"))?;
 let candidates=a[4..].iter().map(|p|queue.review_file(Path::new(p))).collect::<Result<Vec<_>,_>>().map_err(|e|format!("exact local request refused: {e:?}"))?;
 drop(queue);
 let approvals=if candidates.len()==1{vec![confirm_local_tty(&candidates[0]).map_err(|e|format!("review not approved: {e:?}"))?]}else{confirm_local_tty_batch(&candidates).map_err(|e|format!("review not approved: {e:?}"))?};
 let mut queue=ApprovalQueue::open(root,&routes,&policy).map_err(|e|format!("local review queue unavailable after confirmation: {e:?}"))?;
 let mut saved=0;
 for (candidate,approval) in candidates.iter().zip(approvals){queue.approve_local(candidate,approval).map_err(|e|format!("{saved} exact approvals saved; next approval refused: {e:?}"))?;saved+=1;}
 println!("{saved} exact background requests approved locally. No action executed.");
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux local review only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
