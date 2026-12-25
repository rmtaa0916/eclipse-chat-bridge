//! Separate HTTPS ingress transport: no subprocess, worker, or execution gate.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{https_ingress::{self,Ingress,Envelope,Operation},https_ingress_wire as wire,production_review::{LocalReviewRoutes,RootPolicy},installed_recipes::RegisteredRegistry,production_controller::{self,WorkerPaths},global_admission::{HistoryBinding,Scope},protocol::Protocol};
 use serde::Deserialize;
 use std::{path::Path,io::{self,IsTerminal},sync::atomic::{AtomicBool,Ordering}};
 let a:Vec<String>=std::env::args().skip(1).collect();
 if a.first().is_some_and(|s|s=="enroll"){
  if !(a.len()==7||a.len()==9)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("enroll ROOT ROUTES ROOT_POLICY PROFILE_PARENT PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let profiles=Path::new(&a[4]);let registry=RegisteredRegistry::load(&profiles.join("registered-recipes.json"),&routes,&policy).map_err(|_|"Existing registered registry unavailable")?;
  let clients=a[5..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
  return Ingress::enroll(Path::new(&a[1]),&routes,&policy,&registry,profiles,&clients).map_err(|e|format!("HTTPS enrollment refused: {e:?}"))
 }
 if a.len()!=9||a[0]!="serve"||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("serve ROOT ROUTES ROOT_POLICY WORKER_ROOT HISTORY_DB HISTORY_SHA EPOCH PROFILE_PARENT (owner local, staged only)".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
 let paths=WorkerPaths::under(Path::new(&a[4])).map_err(|_|"Worker state refused")?;
 let history=HistoryBinding::new(Path::new(&a[5]),&a[6]).map_err(|_|"History refused")?;
 let scope=Scope::new(&a[7],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let profile_parent=Path::new(&a[8]);let registry_path=profile_parent.join("registered-recipes.json");
 // Require an existing exact owner-local configuration. This server can
 // persist only signed proposals; the worker must separately opt in.
 let _registry=RegisteredRegistry::load(&registry_path,&routes,&policy).map_err(|_|"Registry unavailable")?;
 let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress root refused")?;
 let key=ingress.server_key().map_err(|_|"Server identity refused")?;let public=https_ingress::public_key(&key);
 let listener=wire::bind().map_err(|_|"Loopback ingress bind refused")?;
 static STOP:AtomicBool=AtomicBool::new(false);
 extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release);}
 unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);}
 #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Challenge{nonce:String}
 let denied=|code,status:&str|(code,serde_json::json!({"status":status}));
 println!("Staged HTTPS ingress listening on loopback {}. Server PUBLIC key {}. Only existing enrolled Git-version recipe; no execution in this process.",wire::PORT,public);
 wire::serve(listener,&STOP,|method,path,body|{
  if method=="GET"&&path=="/health"{return (200,serde_json::json!({"status":"ok","service":"eclipse-https-ingress","protocol":1,"server_public_key":public}))}
  if method=="POST"&&path=="/v1/challenge"{
   let c:Challenge=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_challenge")};
   return match https_ingress::challenge(&key,&c.nonce){Ok(v)=>(200,v),Err(_)=>denied(400,"invalid_challenge")}
  }
  let op=match(method,path){("POST","/v1/submit")=>Operation::Submit,("POST","/v1/status")=>Operation::Status,_=>return denied(404,"not_found")};
  let envelope:Envelope=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_request")};
  let registry=match RegisteredRegistry::load(&registry_path,&routes,&policy){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
  let validated=match op{Operation::Submit=>ingress.submit(&registry,&envelope),Operation::Status=>ingress.authenticate(&registry,op,&envelope)};
  let v=match validated{
   Ok(v)=>v,Err(https_ingress::Error::Conflict)=>return denied(409,"request_conflict"),
   Err(https_ingress::Error::Capacity)=>return denied(429,"inbox_capacity"),
   Err(https_ingress::Error::Storage|https_ingress::Error::Busy)=>return denied(503,"inbox_unavailable"),
   Err(_)=>return denied(403,"authorization_refused")
  };
  let state=match production_controller::https_status(&paths,&routes,&scope,&history,&policy,&ingress,&v){Ok(v)=>v,Err(_)=>serde_json::json!({"status":"review_required","id":v.request().id,"fingerprint":v.request().fingerprint})};
  let code=match state["status"].as_str(){Some("busy")=>503,Some("review_required")=>409,_=>200};
  match https_ingress::signed_result(&key,&state){Ok(v)=>(code,v),Err(_)=>denied(503,"receipt_unavailable")}
 }).map_err(|_|"Ingress transport stopped".into())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
