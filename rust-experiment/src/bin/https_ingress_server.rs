//! Separate HTTPS ingress transport: no subprocess, worker, or execution gate.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{https_ingress::Ingress,https_ingress_wire as wire,https_ingress_service::IngressService,production_review::{LocalReviewRoutes,RootPolicy},installed_recipes::RegisteredRegistry,production_controller::WorkerPaths,global_admission::{HistoryBinding,Scope},protocol::Protocol};
 
 use std::{path::Path,io::{self,IsTerminal},sync::atomic::{AtomicBool,Ordering}};
 let a:Vec<String>=std::env::args().skip(1).collect();
 if a.first().is_some_and(|s|s=="registered-only-public-setup"){
  if a.len()!=4{return Err("registered-only-public-setup ROOT ROUTES ROOT_POLICY".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress root refused")?;
  let result=ingress.registered_only_public_setup().map_err(|_|"Restricted public setup unavailable")?;
  println!("{}",serde_json::to_string(&result).map_err(|_|"Public setup encoding refused")?);return Ok(())
 }
 if a.first().is_some_and(|s|matches!(s.as_str(),"renewal-enable"|"renewal-status"|"renewal-revoke")){
  let enable=a[0]=="renewal-enable";
  if (enable&&a.len()!=5)||(!enable&&a.len()!=4){return Err("renewal-enable ROOT ROUTES ROOT_POLICY STANDING_HOURS(1..2160) | renewal-status ROOT ROUTES ROOT_POLICY | renewal-revoke ROOT ROUTES ROOT_POLICY".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress root refused")?;
  let result=match a[0].as_str(){
   "renewal-enable"=>ingress.enable_transport_renewal(Path::new(&a[2]),Path::new(&a[3]),a[4].parse().map_err(|_|"Standing duration invalid")?),
   "renewal-status"=>ingress.transport_renewal_status(),
   _=>ingress.revoke_transport_renewal()
  }.map_err(|e|format!("Transport renewal refused: {e:?}"))?;
  println!("{}",serde_json::to_string(&result).map_err(|_|"Status encoding refused")?);return Ok(())
 }
 if a.first().is_some_and(|s|s=="enroll-registered-only"){
  if !(a.len()==8||a.len()==10)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("enroll-registered-only NEW_ROOT ROUTES ROOT_POLICY PROFILE_PARENT TRANSPORT_HOURS PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let profiles=Path::new(&a[4]);let registry=RegisteredRegistry::load(&profiles.join("registered-recipes.json"),&routes,&policy).map_err(|_|"Existing registered registry unavailable")?;
  let hours=a[5].parse().map_err(|_|"Transport duration invalid")?;
  let clients=a[6..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
  let setup=Ingress::enroll_registered_only(Path::new(&a[1]),&routes,&policy,&registry,profiles,&clients,hours).map_err(|e|format!("Registered-only enrollment refused: {e:?}"))?;
  println!("{}",serde_json::to_string(&setup).map_err(|_|"Public setup encoding refused")?);return Ok(())
 }
 if a.first().is_some_and(|s|s=="enroll"){
  if !(a.len()==7||a.len()==9)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("enroll ROOT ROUTES ROOT_POLICY PROFILE_PARENT PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let profiles=Path::new(&a[4]);let registry=RegisteredRegistry::load(&profiles.join("registered-recipes.json"),&routes,&policy).map_err(|_|"Existing registered registry unavailable")?;
  let clients=a[5..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
  return Ingress::enroll(Path::new(&a[1]),&routes,&policy,&registry,profiles,&clients).map_err(|e|format!("HTTPS enrollment refused: {e:?}"))
 }
 if a.len()!=9||!matches!(a[0].as_str(),"serve"|"serve-registered-only")||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("serve-registered-only|serve ROOT ROUTES ROOT_POLICY WORKER_ROOT HISTORY_DB HISTORY_SHA EPOCH PROFILE_PARENT (owner local, staged only)".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
 let paths=WorkerPaths::under(Path::new(&a[4])).map_err(|_|"Worker state refused")?;
 let history=HistoryBinding::new(Path::new(&a[5]),&a[6]).map_err(|_|"History refused")?;
 let scope=Scope::new(&a[7],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let profile_parent=Path::new(&a[8]);let registry_path=profile_parent.join("registered-recipes.json");
 // Require an existing exact owner-local configuration. This server can
 // persist only signed proposals; the worker must separately opt in.
 let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress root refused")?;
 if RegisteredRegistry::load(&registry_path,&routes,&policy).is_err()&&!ingress.parity_enrolled(){return Err("No current registered or encrypted transport enrollment".into())}
 if a[0]=="serve-registered-only"&&!ingress.registered_only_mode().map_err(|_|"Registered-only anchor refused")?{return Err("Refusing broader transport anchor in registered-only mode".into())}
 let mode=if ingress.registered_only_mode().unwrap_or(false){"REGISTERED-ONLY"}else{"other existing enrolled scope"};
 let maintenance=ingress.clone();let mut service=IngressService::new(ingress,routes,policy,paths,scope,history,registry_path)?;
 let listener=wire::bind().map_err(|_|"Loopback ingress bind refused")?;
 static STOP:AtomicBool=AtomicBool::new(false);
 extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release);}
 unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);}
 println!("Staged HTTPS ingress ({mode}) listening on loopback {}. Server PUBLIC key {}. Only existing owner-local enrolled transport scopes; no execution or implicit approval in this process.",wire::PORT,service.public_key());
 let renewer=std::thread::spawn(move||{let mut prior=None;while !STOP.load(Ordering::Acquire){
   let status=maintenance.maintain_transport_renewal();if prior.as_ref()!=Some(&status){if let Err(ref e)=status{eprintln!("Transport renewal inactive/refused: {e:?}");}prior=Some(status);}
   for _ in 0..60{if STOP.load(Ordering::Acquire){break}std::thread::sleep(std::time::Duration::from_secs(1));}
  }});
 let outcome=wire::serve(listener,&STOP,|method,path,body|service.handle(method,path,body)).map_err(|_|"Ingress transport stopped".into());
 STOP.store(true,Ordering::Release);let _=renewer.join();outcome

}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
