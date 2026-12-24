//! One exact owner-reviewed request through the explicitly isolated Docs route.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},global_admission::{HistoryBinding,Scope},production_controller::{self,WorkerPaths,Cycle},production_review::{LocalReviewRoutes,RootPolicy},protocol::Protocol};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("registered_fixture_worker ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT ORIGINAL_ROUTES CLEAN_ROUTES PROFILE_ROOT RECIPE_FILE PROVIDER REQUEST_ID");return Ok(())}
 if a.len()!=13{return Err("Use --help. All arguments are owner-local and explicit.".into())}
 let root=Path::new(&a[0]);if !root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-background-worker-registered-fixture-")){return Err("Explicit registered fixture state required; production root refused.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Fixture routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Root policy refused")?;
 let history=HistoryBinding::new(Path::new(&a[3]),&a[4]).map_err(|_|"History binding unavailable")?;
 let scope=Scope::new(&a[5],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let paths=WorkerPaths::under(root).map_err(|_|"Fixture state unavailable")?;
 let original=LocalReviewRoutes::load_private(Path::new(&a[7])).map_err(|_|"Original route deny set unavailable")?;
 let clean=LocalReviewRoutes::load_private(Path::new(&a[8])).map_err(|_|"Clean route deny set unavailable")?;
 let provider=match a[11].as_str(){"chatgpt"=>Protocol::Chatgpt,"gemini"=>Protocol::Gemini,_=>return Err("Unknown provider".into())};
 let mut auth=AuthProvider::open(Path::new(&a[6]),GoogleRefresh::default()).map_err(|_|"OAuth unavailable")?;
 let c=production_controller::cycle_registered_fixture(&paths,&routes,&scope,&history,&policy,&original,&clean,&mut auth,provider,&a[12],Path::new(&a[9]),Path::new(&a[10])).map_err(|e|format!("Registered fixture stopped: {e:?}"))?;
 match c{
 Cycle::Delivered=>println!("Registered fixture result verified and delivered. Request: {}",a[12]),
 Cycle::Recovered=>println!("Registered fixture receipt recovered and verified. Request: {}",a[12]),
 Cycle::Idle=>println!("No unconsumed exact approved request. No action taken."),
 Cycle::Deferred=>return Err("Registered fixture not ready. No new execution verified.".into()),
 _=>return Err(format!("Registered fixture held: {c:?}; never replay automatically")),
 }
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux-only staging transport; native Android compatibility not validated.".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
