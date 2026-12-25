//! Owner-local continuous best-effort staging entrypoint. No production deployment or automatic
//! enrollment. Only exact dedicated discovery document and ingress keys.
#[cfg(target_os="linux")]
fn run()->std::result::Result<(),String>{
 use eclipse_bridge_rust_experiment::{tunnel_discovery::{self,Error,SignedRecord},tunnel_discovery_docs::DocsPublisher,tunnel_discovery_state::{self,PublisherState,VerifierState},tunnel_supervisor};
 use serde::Deserialize;use std::{env,path::{Path,PathBuf},io::{self,BufRead,Read,IsTerminal,Write},sync::atomic::{AtomicBool,Ordering},time::{SystemTime,UNIX_EPOCH}};
 #[derive(Deserialize)]#[serde(deny_unknown_fields)]
 struct Config{schema:u8,state_dir:PathBuf,discovery_doc:String,denied_production_docs:Vec<String>,auth_dir:PathBuf,server_public_key:String,cloudflared:PathBuf,cloudflared_sha256:String}
 fn read_config(path:&Path)->std::result::Result<Config,String>{
  let raw=tunnel_discovery_state::read_private(path,8192).map_err(|e|format!("Private config refused: {e:?}"))?;
  let c:Config=serde_json::from_slice(&raw).map_err(|_|"Invalid configuration")?;
  let valid=|v:&str|!v.is_empty()&&v.len()<=128&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-');
  if c.schema!=1||!valid(&c.discovery_doc)||c.denied_production_docs.len()!=2||c.denied_production_docs[0]==c.denied_production_docs[1]||c.denied_production_docs.iter().any(|v|!valid(v)||v==&c.discovery_doc)||!c.state_dir.is_absolute()||!c.auth_dir.is_absolute()||!c.cloudflared.is_absolute(){return Err("Explicit isolated configuration refused".into())}
  tunnel_discovery::bytes::<32>(&c.server_public_key).map_err(|_|"Server pin refused")?;tunnel_discovery::bytes::<32>(&c.cloudflared_sha256).map_err(|_|"Binary pin refused")?;Ok(c)
 }
 fn consent(line:&str)->std::result::Result<(),String>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
  println!("Type {line} to approve this isolated action, or Enter to cancel.");print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
  let mut input=String::new();io::stdin().lock().take(160).read_line(&mut input).map_err(|_|"Terminal unavailable")?;
  if input.trim_end_matches(['\r','\n'])!=line{return Err("Cancelled; no action taken".into())}Ok(())
 }
 fn report(e:Error)->String{format!("Staging discovery stopped safely: {e:?}")}
 unsafe{libc::umask(0o077);}
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("tunnel_discovery_stage init|serve|revoke CONFIG\nverify-init PRIVATE_STATE OWNER_PIN SERVER_PIN\nverify PRIVATE_STATE PRIVATE_RECORD_FILE\nOnly a dedicated staging discovery document and exact loopback ingress 8767. No production launch.");return Ok(())}
 if a.len()==4&&a[0]=="verify-init"{consent("PIN DISCOVERY")?;VerifierState::initialize(Path::new(&a[1]),&a[2],&a[3]).map_err(report)?;println!("Owner trust pins saved locally. No network request.");return Ok(())}
 if a.len()==3&&a[0]=="verify"{
  let raw=tunnel_discovery_state::read_private(Path::new(&a[2]),2048).map_err(report)?;
  let signed=SignedRecord::parse(std::str::from_utf8(&raw).map_err(|_|"Invalid record")?).map_err(report)?;
  let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"Clock unavailable")?.as_secs();
  let mut v=VerifierState::open(Path::new(&a[1])).map_err(report)?;
  match v.verify_and_persist(&signed,now).map_err(report)?{Some(origin)=>println!("Verified origin: {origin}\nGeneration: {}\nExpires Unix: {}\nThis is endpoint data only. Independent network authorization and signed ingress request still required.",signed.record.generation,signed.record.expires_at),None=>println!("No active endpoint; generation {}",signed.record.generation)}return Ok(())
 }
 if a.len()!=2||!matches!(a[0].as_str(),"init"|"serve"|"revoke"){return Err("Use --help. No action taken.".into())}
 let cfg=read_config(Path::new(&a[1]))?;
 if a[0]=="init"{
  consent("INIT STAGE DISCOVERY")?;
  let pin=PublisherState::initialize(&cfg.state_dir,&cfg.discovery_doc,&cfg.server_public_key).map_err(report)?;
  println!("Discovery public trust pin: {pin}\nNo tunnel or Docs write started.");return Ok(())
 }
 consent(if a[0]=="serve"{"START STAGE TUNNEL"}else{"REVOKE STAGE TUNNEL"})?;
 let mut state=PublisherState::open(&cfg.state_dir,&cfg.discovery_doc,&cfg.server_public_key).map_err(report)?;
 let pin=tunnel_discovery::public_key(&state.key);
 let mut doc=DocsPublisher::open(&cfg.discovery_doc,&cfg.denied_production_docs,&cfg.auth_dir,&pin,&cfg.server_public_key).map_err(report)?;
 if a[0]=="revoke"{tunnel_supervisor::revoke(&mut state,&mut doc,&cfg.server_public_key).map_err(report)?;println!("Revoked. Existing active Docs Bridge untouched.");return Ok(())}
 static STOP:AtomicBool=AtomicBool::new(false);
 extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Relaxed)}
 unsafe{libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);}
 println!("Starting best-effort renewable Quick Tunnel; press Ctrl+C to stop. No uptime guarantee. Public key pin: {pin}");
 tunnel_supervisor::serve(&mut state,&mut doc,&cfg.cloudflared,&cfg.cloudflared_sha256,&cfg.state_dir,&cfg.server_public_key,&STOP).map_err(report)
}
#[cfg(not(target_os="linux"))]
fn run()->std::result::Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
