//! Explicit owner-local preparation of a sealed rollback package. No install.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{global_admission::{Scope,HistoryBinding},production_review::LocalReviewRoutes,production_rollback_prepare::{self,Plan},protocol::Protocol};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{
  println!("prepare WORKER_ROOT PRIVATE_ROUTES HISTORY_DB HISTORY_SHA EPOCH NATIVE_GATE_SHA NEW_OUTPUT_ROOT\nRequires owner-local TTY drain confirmation. No marker installation or service startup.");return Ok(())
 }
 if a.len()!=8||a[0]!="prepare"{return Err("Use --help; explicit private local paths required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Private routes refused")?;
 let history=HistoryBinding::new(Path::new(&a[3]),&a[4]).map_err(|_|"Pinned historical index refused")?;
 let scope=Scope::new(&a[5],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let plan=Plan::new(Path::new(&a[1]),&routes,&scope,&history,&a[6],Path::new(&a[7])).map_err(|e|format!("Rollback plan refused: {e:?}"))?;
 let confirmation=production_rollback_prepare::confirm_local_tty(&plan).map_err(|_|"Local drain confirmation refused")?;
 // CLI has no dispatcher/authorization context. Terminal evidence stays
 // unverified HOLD, never guessed or reconstructed; library supports opaque
 // production witnesses supplied from an independently verified local store.
 let result=production_rollback_prepare::prepare(&plan,confirmation,&routes,&scope,&history,&[]).map_err(|e|format!("Preparation refused: {e:?}"))?;
 println!("{}",serde_json::to_string_pretty(&result).map_err(|_|"Summary unavailable")?);
 println!("Prepared hold-only package. No marker installed or service started.");Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only.".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
