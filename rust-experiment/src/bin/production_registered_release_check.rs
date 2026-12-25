//! Local read-only release/compatibility rollback check. An external owner
//! updater holds the original legacy launch lock for the entire transition.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{RootPolicy,LocalReviewRoutes},global_admission::{Scope,HistoryBinding},protocol::Protocol};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_release_check activate|rollback ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH");return Ok(())}
 if a.len()!=7||!matches!(a[0].as_str(),"activate"|"rollback"){return Err("Explicit local release configuration required.".into())}
 let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|e|format!("Worker path refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|e|format!("Roots refused: {e:?}"))?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Epoch refused: {e:?}"))?;
 production_controller::verify_drained_release(&paths,&routes,&scope,&history,&policy,a[0]=="rollback").map_err(|e|format!("Release stopped safely: {e:?}. Active/uncertain or unconfirmed receipt evidence must be resolved first."))?;
 println!("Existing worker state drained. Verified receipt history retained. {} compatibility gate passed.",a[0]);Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
