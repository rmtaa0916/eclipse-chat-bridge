//! Local initialization and bounded marker-checked private rehearsal.
//! The production controller requires a separately verified real Interlock;
//! this CLI cannot acquire it or switch the existing service.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},global_admission::{HistoryBinding,Scope},
 production_controller::{self,WorkerPaths,NativeMode,Cycle,Error},production_review::{LocalReviewRoutes,RootPolicy},runtime_profile::ProfileRunner};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("init ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\nfixture ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT OLD_ROUTES CLEAN_ROUTES [PROFILE_ROOT]\nNo command here switches the live service.");return Ok(())}
 if !((a.first().map(String::as_str)==Some("init")&&a.len()==7)||(a.first().map(String::as_str)==Some("fixture")&&(a.len()==10||a.len()==11))){return Err("Use --help. Explicit private local paths are required.".into())}
 let root=Path::new(&a[1]);let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Private routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Working root policy refused")?;
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|_|"Historical index unavailable")?;
 let scope=Scope::new(&a[6],routes.doc_for(eclipse_bridge_rust_experiment::protocol::Protocol::Chatgpt),routes.doc_for(eclipse_bridge_rust_experiment::protocol::Protocol::Gemini)).map_err(|_|"Scope refused")?;
 if a[0]=="init"{WorkerPaths::initialize(root,&routes,&scope,&history,&policy).map_err(|e|format!("Local initialization refused: {e:?}"))?;println!("Local worker state initialized. No jobs executed.");return Ok(())}
 let paths=WorkerPaths::under(root).map_err(|_|"Worker state unavailable")?;
 let old=LocalReviewRoutes::load_private(Path::new(&a[8])).map_err(|_|"Original route deny list unavailable")?;
 let clean=LocalReviewRoutes::load_private(Path::new(&a[9])).map_err(|_|"Clean production route deny list unavailable")?;
 let mode=NativeMode::PrivateFixture{original:&old,clean_release:&clean};
 let mut auth=AuthProvider::open(Path::new(&a[7]),GoogleRefresh::default()).map_err(|_|"OAuth unavailable")?;
 let mut delivered=0;
 for _ in 0..4{
  let c=production_controller::cycle(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,|proof|{
   match proof.profile_digest(){None=>Ok(None),Some(d)=>{let p=a.get(10).ok_or(Error::Profile)?;ProfileRunner::open(Path::new(p),proof.doc_id(),d).and_then(|v|v.reviewed_profile()).map(Some).map_err(|_|Error::Profile)}}
  }).map_err(|e|format!("Private fixture held: {e:?}"))?;
  match c{Cycle::Delivered|Cycle::Recovered=>{delivered+=1;println!("Verified result delivered.");},Cycle::Idle=>break,Cycle::Deferred=>{println!("Waiting for exact reviewed request.");break;},_=>return Err(format!("Private fixture held: {c:?}"))}
 }
 println!("Private fixture cycle returned. Verified deliveries: {delivered}.");
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only.".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
