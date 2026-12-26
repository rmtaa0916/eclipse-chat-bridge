//! Owner-reviewed automatic start of the existing encrypted registered-only transport.
//! No new capability, recipe, identity, document, or authorization is created.
use crate::{https_ingress::{self,Ingress},production_review::{LocalReviewRoutes,RootPolicy},global_admission::{HistoryBinding,Scope},production_controller::WorkerPaths,protocol::Protocol,tunnel_discovery::{self},tunnel_discovery_state::{self,PublisherState},tunnel_discovery_docs::DocsPublisher,https_ingress_wire as wire,https_ingress_service::IngressService,tunnel_supervisor};
use ring::signature::{Ed25519KeyPair,UnparsedPublicKey,ED25519};
use serde::{Serialize,Deserialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,BufRead},os::unix::{fs::{OpenOptionsExt,MetadataExt},process::CommandExt},path::{Path,PathBuf},process::{Child,Command,Stdio},sync::{Arc,atomic::{AtomicBool,AtomicU8,Ordering}},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const MARKER:&str="bridge-transport-autostart.json";
const REVOKED:&str="bridge-transport-autostart-revoked";
const DOMAIN:&str="ECLIPSE_REGISTERED_TRANSPORT_AUTOSTART_V1";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config{schema:u8,state_dir:PathBuf,discovery_doc:String,denied_production_docs:Vec<String>,auth_dir:PathBuf,server_public_key:String,cloudflared:PathBuf,cloudflared_sha256:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Binding{schema:u8,transport_scope_digest:String,config_sha256:String,server_public_key:String,standing_expires_at:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedBinding{body:Binding,signature:String}
fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|n|n.as_secs()).map_err(|_|"Clock unavailable".into())}
fn sha(data:&[u8])->String{format!("{:x}",Sha256::digest(data))}
fn encode(b:&Binding)->Result<Vec<u8>,String>{let mut raw=format!("{DOMAIN}\n").into_bytes();raw.extend(serde_json::to_vec(b).map_err(|_|"Autostart binding refused")?);Ok(raw)}
fn sign(b:Binding,k:&Ed25519KeyPair)->Result<SignedBinding,String>{let sig=k.sign(&encode(&b)?);Ok(SignedBinding{body:b,signature:sig.as_ref().iter().map(|v|format!("{v:02x}")).collect()})}
fn verify(s:&SignedBinding,b:&Binding)->Result<(),String>{
 if &s.body!=b||b.schema!=1||b.standing_expires_at<=now()?{return Err("Exact transport autostart scope or horizon differs".into())}
 let pin=tunnel_discovery::bytes::<32>(&b.server_public_key).map_err(|_|"Server pin invalid")?;
 let sig=tunnel_discovery::bytes::<64>(&s.signature).map_err(|_|"Autostart signature invalid")?;
 UnparsedPublicKey::new(&ED25519,pin).verify(&encode(b)?,&sig).map_err(|_|"Autostart signature refused".into())
}
fn private_new(path:&Path,bytes:&[u8])->Result<(),String>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Autostart marker already exists or storage refused")?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|"Autostart marker write refused")?;
 File::open(path.parent().ok_or("Autostart parent refused")?).and_then(|v|v.sync_all()).map_err(|_|"Autostart parent sync refused".into())
}
fn exists(path:&Path)->Result<bool,String>{match fs::symlink_metadata(path){Ok(_)=>Ok(true),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(_)=>Err("Autostart marker state unavailable".into())}}
fn generation_root(root:&Path)->bool{root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-https-ingress-generation-"))}
fn revoked(owner:&Path)->Result<bool,String>{Ok(exists(&owner.join(REVOKED))?||(generation_root(owner)&&exists(&owner.parent().ok_or("Owner root missing")?.join(REVOKED))?))}
fn context(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<(Ingress,Config,Binding,PathBuf),String>{
 let owner=root.parent().ok_or("Registered owner root refused")?;
 tunnel_discovery_state::private_dir(owner).map_err(|_|"Owner root refused")?;
 if root!=owner.join("rust-https-ingress-owner")&&!generation_root(root){return Err("Only existing exact registered ingress root allowed".into())}
 let ingress=Ingress::open(root,routes,policy).map_err(|_|"Ingress root refused")?;
 let setup=ingress.registered_only_public_setup().map_err(|_|"Registered-only encrypted anchor refused")?;
 let renewal=ingress.transport_renewal_status().map_err(|_|"Transport renewal scope refused")?;
 if renewal["enabled"]!=true||renewal["transport_mode"]!="registered-only"||setup["transport_scope_digest"]!=renewal["transport_scope_digest"]||setup["server_public_key"]!=renewal["server_public_key"]{return Err("Existing exact registered-only transport renewal unavailable".into())}
 let raw=tunnel_discovery_state::read_private(&owner.join("discovery.json"),8192).map_err(|_|"Existing exact discovery config refused")?;
 let cfg:Config=serde_json::from_slice(&raw).map_err(|_|"Discovery config invalid")?;
 let valid=|v:&str|!v.is_empty()&&v.len()<=128&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_');
 let denied=[routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)];
 if cfg.schema!=1||cfg.state_dir!=owner.join("discovery-state")||!valid(&cfg.discovery_doc)||cfg.denied_production_docs.iter().map(String::as_str).collect::<Vec<_>>()!=denied||denied.contains(&cfg.discovery_doc.as_str())||cfg.server_public_key!=setup["server_public_key"].as_str().ok_or("Server pin missing")?||!cfg.auth_dir.is_absolute()||!cfg.cloudflared.is_absolute(){return Err("Discovery config no longer matches exact existing route and server".into())}
 tunnel_discovery::bytes::<32>(&cfg.cloudflared_sha256).map_err(|_|"Cloudflared pin invalid")?;
 let binding=Binding{schema:1,transport_scope_digest:setup["transport_scope_digest"].as_str().ok_or("Scope missing")?.into(),config_sha256:sha(&raw),server_public_key:cfg.server_public_key.clone(),standing_expires_at:renewal["standing_expires_at"].as_u64().ok_or("Renewal expiry missing")?};
 Ok((ingress,cfg,binding,if generation_root(root){root.to_path_buf()}else{owner.to_path_buf()}))
}
fn enabled(owner:&Path,b:&Binding)->Result<bool,String>{
 if revoked(owner)?{return Ok(false)}
 let path=owner.join(MARKER);if !exists(&path)?{return Ok(false)}
 let raw=tunnel_discovery_state::read_private(&path,4096).map_err(|_|"Autostart marker refused")?;
 let signed:SignedBinding=serde_json::from_slice(&raw).map_err(|_|"Autostart marker invalid")?;
 verify(&signed,b)?;Ok(true)
}
fn consent(expect:&str)->Result<(),String>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
 println!("Type {expect} to confirm, or Enter to cancel.");print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
 let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Terminal unavailable")?;
 if line.trim_end_matches(['\r','\n'])!=expect{return Err("Cancelled; no setting changed".into())}Ok(())
}
pub fn owner_command(mode:&str,root:&Path,routes_path:&Path,policy_path:&Path)->Result<(),String>{
 let owner=root.parent().ok_or("Owner root missing")?;
 tunnel_discovery_state::private_dir(owner).map_err(|_|"Owner root refused")?;
 if root!=owner.join("rust-https-ingress-owner"){return Err("Exact owner ingress root refused".into())}
 if mode=="transport-autostart-disable"{
  if !exists(&owner.join(MARKER))?{println!("Automatic HTTPS startup is already inactive.");return Ok(())}
  if exists(&owner.join(REVOKED))?{println!("Automatic HTTPS startup revoked; manual transport remains separately reviewed.");return Ok(())}
  consent("DISABLE AUTOSTART")?;
  private_new(&owner.join(REVOKED),b"revoked\n")?;
  println!("Automatic registered HTTPS startup revoked. Running managed transport stops; ordinary Docs worker unchanged. This does not renew or revoke command permissions.");return Ok(())
 }
 // Revocation above remains available even if the old enrollment expired or
 // a route/config is corrupt. Enable and status still require exact scope.
 let routes=LocalReviewRoutes::load_private(routes_path).map_err(|_|"Existing routes refused")?;
 let policy=RootPolicy::load_private(policy_path).map_err(|_|"Existing roots refused")?;
 let(ingress,_cfg,b,owner)=context(root,&routes,&policy)?;
 if mode=="transport-autostart-status"{println!("Registered HTTPS autostart: {} | existing transport horizon Unix {}",if enabled(&owner,&b)?{"enabled"}else{"disabled"},b.standing_expires_at);return Ok(())}
 if mode!="transport-autostart-enable"{return Err("Unknown owner setting".into())}
 if exists(&owner.join(REVOKED))?{return Err("Autostart was revoked. No implicit re-enrollment; manual reviewed transport remains available".into())}
 if enabled(&owner,&b)?{println!("Exact registered HTTPS automatic startup already authorized; no change.");return Ok(())}
 let digest=sha(&encode(&b)?);
 println!("Automatic BRIDGE startup: only existing registered HTTPS transport, current signed server and discovery configuration, standing expiration Unix {}. No action authority, new recipe, client, endpoint, or lease extension. Ctrl+C stops both; local revoke disables future auto starts.",b.standing_expires_at);
 consent(&format!("ENABLE AUTOSTART {digest}"))?;
 let(ingress2,_cfg,current,owner2)=context(root,&routes,&policy)?;
 if current!=b||owner2!=owner||exists(&owner.join(REVOKED))?{return Err("Exact transport binding changed during owner review".into())}
 let key=ingress2.server_key().map_err(|_|"Existing server key refused")?;
 let signed=sign(b.clone(),&key)?;verify(&signed,&b)?;
 if ingress.registered_only_public_setup().is_err(){return Err("Original scope no longer available".into())}
 private_new(&owner.join(MARKER),&serde_json::to_vec(&signed).map_err(|_|"Autostart encoding refused")?)?;
 println!("Registered-only HTTPS autostart enabled for normal BRIDGE. No services started by this command.");Ok(())
}

 /// Rebind existing automatic transport only after the combined exact
 /// owner-local generation approval. Preserve old config, keys and marker,
 /// use a fresh signed generation-specific marker, no service start.
 
 /// Owner-local release guard. Reuse exact existing discovery owner lock
 /// and the actual production loopback listener; no tunnel or service starts.
 pub struct GenerationTransportIdleGuard{_publisher:PublisherState,_listener:std::net::TcpListener}
 pub fn acquire_generation_transport_idle(prior_root:&Path,routes:&LocalReviewRoutes,prior_policy:&RootPolicy)->Result<GenerationTransportIdleGuard,String>{
  let owner=prior_root.parent().ok_or("Prior owner root missing")?;
  if prior_root!=owner.join("rust-https-ingress-owner")&&!generation_root(prior_root){return Err("Exact existing ingress root required".into())}
  let(_ingress,cfg,b,marker)=context(prior_root,routes,prior_policy)?;
  // The lock/port protects even an explicitly disabled automatic startup;
  // never reinterpret that state as authorization to start a new service.
  let _=enabled(&marker,&b)?;
  let publisher=PublisherState::open(&cfg.state_dir,&cfg.discovery_doc,&cfg.server_public_key).map_err(|_|"Existing discovery owner is active or unavailable")?;
  let listener=wire::bind().map_err(|_|"Existing loopback ingress is active or unavailable")?;
  Ok(GenerationTransportIdleGuard{_publisher:publisher,_listener:listener})
 }
pub fn materialize_generation_autostart(prior_root:&Path,active_root:&Path,routes:&LocalReviewRoutes,prior_policy:&RootPolicy,candidate_policy:&RootPolicy,manifest_sha:&str,candidate_registry:&crate::installed_recipes::RegisteredRegistry)->Result<(),String>{
  let parent=prior_root.parent().ok_or("Prior transport parent missing")?;
  if (prior_root!=parent.join("rust-https-ingress-owner")&&!generation_root(prior_root))||active_root.parent()!=Some(parent)||prior_root==active_root||!generation_root(active_root){return Err("Distinct exact sibling generation required".into())}
  if revoked(parent)?||!exists(&parent.join(MARKER))?{return Ok(())}
  let(prior,_,old,old_marker)=context(prior_root,routes,prior_policy)?;
  if !enabled(&old_marker,&old)?{return Ok(())}
  let(active,_,new,new_marker)=context(active_root,routes,candidate_policy)?;
  active.verify_active_generation(&prior,manifest_sha,candidate_registry).map_err(|_|"Generation signature or lease refused")?;
  if old.config_sha256!=new.config_sha256||old.server_public_key!=new.server_public_key||old.transport_scope_digest==new.transport_scope_digest||new.standing_expires_at>old.standing_expires_at||revoked(&new_marker)?{return Err("Generation autostart binding differs".into())}
  let signed=sign(new.clone(),&active.server_key().map_err(|_|"Server key refused")?)?;
  verify(&signed,&new)?;
  private_new(&new_marker.join(MARKER),&serde_json::to_vec(&signed).map_err(|_|"Generation marker encoding refused")?)?;
  Ok(())
 }
/// Existing owner-enabled autostart only. Explicit signed same-rights
/// renewal review is the sole exception to the old lease horizon ceiling.
pub fn materialize_same_rights_renewal_autostart(prior_root:&Path,active_root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,manifest_sha:&str,candidate_registry:&crate::installed_recipes::RegisteredRegistry,preview:&serde_json::Value,review:&serde_json::Value,approval:&serde_json::Value)->Result<(),String>{
 let parent=prior_root.parent().ok_or("Prior transport parent missing")?;
 if !generation_root(prior_root)||active_root.parent()!=Some(parent)||prior_root==active_root||!generation_root(active_root){return Err("Distinct exact sibling renewal generation required".into())}
 if revoked(parent)?||!exists(&parent.join(MARKER))?{return Ok(())}
 let(prior,_,old,old_marker)=context(prior_root,routes,policy)?;if !enabled(&old_marker,&old)?{return Ok(())}
 let(active,_,new,new_marker)=context(active_root,routes,policy)?;
 active.verify_active_generation(&prior,manifest_sha,candidate_registry).map_err(|_|"Renewal generation signature or lease refused")?;
 let pin=old.server_public_key.as_str();crate::https_ingress::verify_generation_owner_review(approval,pin,crate::approved_runner::unix_now().map_err(|_|"Clock unavailable")?,true).map_err(|_|"Exact renewal approval refused")?;
 let review_sha=sha(&serde_json::to_vec(review).map_err(|_|"Renewal review encoding refused")?);
 if preview["same_rights_renewal"]!=true||review["capability_scope_preview"]!=*preview||approval["body"]["review_sha256"]!=review_sha||approval["body"]["generation_manifest_sha256"]!=manifest_sha||approval["body"]["prior_scope_digest"]!=old.transport_scope_digest||approval["body"]["new_scope_digest"]!=new.transport_scope_digest||preview["expiry"].as_u64()!=Some(new.standing_expires_at)||new.standing_expires_at<=old.standing_expires_at||old.config_sha256!=new.config_sha256||old.server_public_key!=new.server_public_key||revoked(&new_marker)?{return Err("Exact same-rights autostart renewal binding differs".into())}
 let signed=sign(new.clone(),&active.server_key().map_err(|_|"Server key refused")?)?;
 verify(&signed,&new)?;private_new(&new_marker.join(MARKER),&serde_json::to_vec(&signed).map_err(|_|"Renewal marker encoding refused")?)?;Ok(())
}
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum TransportState{Off,Starting,Online,Reconnecting,Unavailable}
impl TransportState{
 pub fn label(self)->&'static str{match self{Self::Off=>"HTTPS off | Docs fallback",Self::Starting=>"HTTPS starting | Docs fallback",Self::Online=>"HTTPS online | Docs fallback",Self::Reconnecting=>"HTTPS reconnecting | Docs fallback",Self::Unavailable=>"HTTPS unavailable | Docs fallback"}}
 fn from(v:u8)->Self{match v{1=>Self::Starting,2=>Self::Online,3=>Self::Reconnecting,4=>Self::Unavailable,_=>Self::Off}}
}
fn classify(line:&[u8])->Option<TransportState>{
 if line==b"MANAGED_TRANSPORT=STARTING"{Some(TransportState::Starting)}
 else if line.strip_prefix(b"signed_tunnel_available; generation=").is_some_and(|v|!v.is_empty()&&v.iter().all(u8::is_ascii_digit)){Some(TransportState::Online)}
 else if line==b"owned_tunnel_closed; bounded reconnect"||line.starts_with(b"staging_tunnel_cooldown=")||line.starts_with(b"discovery_offline")||line==b"discovery_network_unavailable"||line.starts_with(b"local_ingress_unavailable"){Some(TransportState::Reconnecting)}
 else if line==b"MANAGED_TRANSPORT=STOPPED"{Some(TransportState::Off)}
 else{None}
}
fn set_parent_death(cmd:&mut Command){
 let parent=unsafe{libc::getpid()};
 unsafe{cmd.pre_exec(move||{if libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGTERM,0,0,0)!=0{return Err(io::Error::last_os_error())}if libc::getppid()!=parent{return Err(io::Error::from_raw_os_error(libc::ECHILD))}Ok(())});}
}

// Fixed reason labels only. No raw child stderr, arguments, credentials or
// remote response bodies are propagated to the owner terminal.
fn failure_code(e:&str)->&'static str{
 match e{
  "Clock unavailable"=>"CLOCK",
  "Autostart marker state unavailable"=>"MARKER_STORAGE",
  "Owner root missing"|"Registered owner root refused"|"Owner root refused"=>"OWNER_ROOT",
  "Only existing exact registered ingress root allowed"|"Managed generation root differs"=>"INGRESS_ROOT",
  "Ingress root refused"=>"INGRESS_OPEN",
  "Registered-only encrypted anchor refused"=>"REGISTERED_ANCHOR",
  "Transport renewal scope refused"|"Existing exact registered-only transport renewal unavailable"=>"RENEWAL_SCOPE",
  "Existing exact discovery config refused"|"Discovery config invalid"|"Discovery config no longer matches exact existing route and server"|"Server pin missing"|"Cloudflared pin invalid"=>"DISCOVERY_CONFIG",
  "Scope missing"|"Renewal expiry missing"|"Exact transport autostart scope or horizon differs"=>"AUTOSTART_SCOPE",
  "Autostart marker refused"|"Autostart marker invalid"|"Server pin invalid"|"Autostart signature invalid"|"Autostart signature refused"|"Autostart binding refused"=>"AUTOSTART_SIGNATURE",
  "Exact production resume binding refused"|"Exact managed worker invocation required"=>"RESUME_BINDING",
  "Current launcher unavailable"|"Current launcher refused"|"Exact private current launcher refused"=>"LAUNCHER_IDENTITY",
  "Managed HTTPS child launch refused"=>"SPAWN",
  "Managed status pipe refused"|"Managed status reader refused"=>"STATUS_PIPE",
  "Parent refused"|"Managed worker parent missing"=>"PARENT_IDENTITY",
  "Legacy lock unavailable"|"Production worker lock unavailable"=>"CORE_LOCK",
  "Routes refused"|"Roots refused"=>"ROUTE_ROOT",
  "Existing reviewed autostart no longer active"=>"AUTOSTART_INACTIVE",
  "Worker state refused"|"History refused"|"Scope refused"=>"WORKER_STATE",
  "Managed generation manifest refused"=>"GENERATION_MANIFEST",
  "Existing discovery lock/state refused"=>"DISCOVERY_LOCK_STATE",
  "Discovery publisher refused"=>"DISCOVERY_PUBLISHER",
  "Server identity refused"=>"SERVER_IDENTITY",
  "Active status snapshot refused"=>"STATUS_SNAPSHOT",
  "Exact generation maintenance context required"=>"MAINTENANCE_CONTEXT",
  "Existing ingress port busy or unavailable"=>"INGRESS_PORT",
  "Managed ingress thread stopped unexpectedly"=>"INGRESS_THREAD",
  "Managed HTTPS stopped safely; Docs worker unchanged"=>"TUNNEL_OR_INGRESS_STOPPED",
  _=>"UNCLASSIFIED"
 }
}
fn child_failure(line:&[u8])->Option<String>{
 let raw=line.strip_prefix(b"MANAGED_TRANSPORT_ERROR=")?;
 let code=std::str::from_utf8(raw).ok()?;
 if !matches!(code,"CLOCK"|"MARKER_STORAGE"|"OWNER_ROOT"|"INGRESS_ROOT"|"INGRESS_OPEN"|"REGISTERED_ANCHOR"|"RENEWAL_SCOPE"|"DISCOVERY_CONFIG"|"AUTOSTART_SCOPE"|"AUTOSTART_SIGNATURE"|"RESUME_BINDING"|"LAUNCHER_IDENTITY"|"SPAWN"|"STATUS_PIPE"|"PARENT_IDENTITY"|"CORE_LOCK"|"ROUTE_ROOT"|"AUTOSTART_INACTIVE"|"WORKER_STATE"|"GENERATION_MANIFEST"|"DISCOVERY_LOCK_STATE"|"DISCOVERY_PUBLISHER"|"SERVER_IDENTITY"|"STATUS_SNAPSHOT"|"MAINTENANCE_CONTEXT"|"INGRESS_PORT"|"INGRESS_THREAD"|"TUNNEL_OR_INGRESS_STOPPED"|"UNCLASSIFIED"){return None}
 Some(code.to_owned())
}
pub struct ManagedChild{child:Child,state:Arc<AtomicU8>,reader:Option<thread::JoinHandle<()>>,failure:Arc<std::sync::Mutex<Option<String>>>}
impl ManagedChild{
 fn start(cmd:&mut Command)->Result<Self,String>{
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());set_parent_death(cmd);
  let mut child=cmd.spawn().map_err(|_|"Managed HTTPS child launch refused")?;
  let state=Arc::new(AtomicU8::new(TransportState::Starting as u8));let shared=state.clone();let failure=Arc::new(std::sync::Mutex::new(None));let reason=failure.clone();
  let mut stdout=match child.stdout.take(){Some(v)=>v,None=>{let _=child.kill();let _=child.wait();return Err("Managed status pipe refused".into())}};
  let reader=match thread::Builder::new().name("managed-https-status".into()).spawn(move||{
   let mut line=Vec::with_capacity(256);let mut overflow=false;let mut buf=[0u8;256];
   while let Ok(n)=stdout.read(&mut buf){if n==0{break}for &v in &buf[..n]{if v==b'\n'{if !overflow{if let Some(s)=classify(&line){shared.store(s as u8,Ordering::Release)}else if let Some(code)=child_failure(&line){if let Ok(mut v)=reason.lock(){*v=Some(code)}}}line.clear();overflow=false;}else if line.len()<256{line.push(v)}else{overflow=true}}}
  }){Ok(v)=>v,Err(_)=>{let _=child.kill();let _=child.wait();return Err("Managed status reader refused".into())}};
  Ok(Self{child,state,reader:Some(reader),failure})
 }
 pub fn launch(root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,args:&[String])->Result<Option<Self>,String>{
  let owner=if generation_root(root){root}else{root.parent().ok_or("Owner root missing")?};
  // Docs-only default, no automatic application of previously granted tunnel start.
  if !exists(&owner.join(MARKER))?||revoked(owner)?{return Ok(None)}
  let(_i,cfg,b,owner)=context(root,routes,policy)?;if !enabled(&owner,&b)?{return Ok(None)}
  let generation=generation_root(root);
  if (!(args.len()==13&&args[0]=="resume"&&!generation)&&!(args.len()==19&&args[0]=="resume-generation"&&generation))||Path::new(&args[7])!=cfg.auth_dir{return Err("Exact production resume binding refused".into())}
  let executable=std::env::args_os().next().ok_or("Current launcher unavailable")?;let path=Path::new(&executable);
  let m=fs::symlink_metadata(path).map_err(|_|"Current launcher unavailable")?;
  if !path.is_absolute()||path.canonicalize().map_err(|_|"Current launcher refused")?!=path||!m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.nlink()!=1||m.mode()&0o7777!=0o700{return Err("Exact private current launcher refused".into())}
  let mut cmd=Command::new(path);cmd.arg(if generation{"managed-transport-generation"}else{"managed-transport"}).arg(std::process::id().to_string()).args(&args[1..]);
  Self::start(&mut cmd).map(Some)
 }
 pub fn state(&mut self)->TransportState{
  match self.child.try_wait(){Ok(None)=>TransportState::from(self.state.load(Ordering::Acquire)),Ok(Some(_))=>{let s=TransportState::from(self.state.load(Ordering::Acquire));if s==TransportState::Off{TransportState::Off}else{TransportState::Unavailable}},Err(_)=>TransportState::Unavailable}
 }
 fn reaped(&mut self)->Result<bool,()>{
  self.child.try_wait().map(|v|v.is_some()).map_err(|_|())
 }
 fn failure_after_reap(&mut self)->String{
  // Bounded wait for final fixed status line; a leaked descendant pipe
  // cannot block restart/stop, and unverified process cleanup never spawns.
  let until=Instant::now()+Duration::from_millis(100);
  while self.reader.as_ref().is_some_and(|r|!r.is_finished())&&Instant::now()<until{thread::sleep(Duration::from_millis(10))}
  if self.reader.as_ref().is_some_and(|r|r.is_finished()){if let Some(r)=self.reader.take(){let _=r.join();}}
  self.failure.lock().ok().and_then(|v|v.clone()).unwrap_or_else(||if self.state.load(Ordering::Acquire)==TransportState::Off as u8{"CLEAN_EXIT".into()}else{"CHILD_EXIT".into()})
 }
 fn stop(&mut self,grace:Duration){
  if matches!(self.child.try_wait(),Ok(None)){unsafe{libc::kill(self.child.id() as i32,libc::SIGTERM)};let until=Instant::now()+grace;
   while Instant::now()<until&&matches!(self.child.try_wait(),Ok(None)){thread::sleep(Duration::from_millis(50))}
   if matches!(self.child.try_wait(),Ok(None)){let _=self.child.kill();let until=Instant::now()+Duration::from_secs(2);while Instant::now()<until&&matches!(self.child.try_wait(),Ok(None)){thread::sleep(Duration::from_millis(50))}}
  }
  if matches!(self.child.try_wait(),Ok(Some(_))){let _=self.failure_after_reap();self.reader.take();}else{eprintln!("Managed HTTPS child cleanup not confirmed; parent-death guard remains. Do not restart blindly.");self.reader.take();}
 }
}
impl Drop for ManagedChild{fn drop(&mut self){self.stop(Duration::from_secs(25));}}
/// One managed child per current core. Only a positively reaped child can
/// be replaced. Every attempt reruns signed autostart, exact config, current
/// executable and scope checks. Retry delay is bounded, not a permission grant.
pub struct ManagedSupervisor{
 child:Option<ManagedChild>,next:Instant,failures:u8,disabled:bool,reason:Option<String>
}
impl ManagedSupervisor{
 pub fn new()->Self{Self{child:None,next:Instant::now(),failures:0,disabled:false,reason:None}}
 fn failure(&mut self,reason:String){
  self.failures=self.failures.saturating_add(1);
  self.next=Instant::now()+Duration::from_secs((2u64<<self.failures.saturating_sub(1).min(5)).min(60));
  if self.reason.as_deref()!=Some(reason.as_str()){eprintln!("HTTPS_MANAGED_UNAVAILABLE reason={reason}");self.reason=Some(reason);}
 }
 /// Poll existing child without starting anything. Reaping is required
 /// before allowing a new attempt; unknown process state stays unavailable.
 pub fn poll(&mut self)->TransportState{
  let observed=self.child.as_mut().map(|v|(v.reaped(),v.state()));
  match observed{
   Some((Ok(true),_))=>{if let Some(mut child)=self.child.take(){let reason=child.failure_after_reap();drop(child);self.failure(reason);}TransportState::Unavailable},
   Some((Err(_),_))=>{if self.reason.as_deref()!=Some("CHILD_STATE_UNKNOWN"){eprintln!("HTTPS_MANAGED_UNAVAILABLE reason=CHILD_STATE_UNKNOWN");self.reason=Some("CHILD_STATE_UNKNOWN".into());}TransportState::Unavailable},
   Some((Ok(false),state))=>{if state==TransportState::Online{self.failures=0;self.reason=None;}state},
   None if self.disabled=>TransportState::Off,
   None=>TransportState::Unavailable
  }
 }
 pub fn retry_due(&self)->bool{!self.disabled&&self.child.is_none()&&Instant::now()>=self.next}
 pub fn tick(&mut self,root:&Path,routes:&LocalReviewRoutes,policy:&RootPolicy,args:&[String],allow_start:bool)->TransportState{
  let state=self.poll();if !allow_start||!self.retry_due(){return state}
  match ManagedChild::launch(root,routes,policy,args){
   Ok(Some(child))=>{self.child=Some(child);TransportState::Starting},
   Ok(None)=>{self.disabled=true;self.reason=None;TransportState::Off},
   Err(e)=>{self.failure(failure_code(&e).into());TransportState::Unavailable}
  }
 }
}
pub fn child(args:&[String])->Result<(),String>{
 let result=child_inner(args);
 if let Err(ref e)=result{println!("MANAGED_TRANSPORT_ERROR={}",failure_code(e));}
 result
}
fn child_inner(args:&[String])->Result<(),String>{
 let generation=args.len()==20&&args[0]=="managed-transport-generation";
 if !generation&&(args.len()!=14||args[0]!="managed-transport"){return Err("Exact managed worker invocation required".into())}
 let parent=args[1].parse::<i32>().map_err(|_|"Parent refused")?;
 if parent<=1||unsafe{libc::getppid()}!=parent{return Err("Managed worker parent missing".into())}
 // Validate the same already-held production launch lock, never acquire it.
 use std::os::fd::AsRawFd;
 let lock=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/root/.local/state/eclipse-chat-bridge/legacy-launch.lock").map_err(|_|"Legacy lock unavailable")?;
 if unsafe{libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0||io::Error::last_os_error().kind()!=io::ErrorKind::WouldBlock{return Err("Production worker lock unavailable".into())}drop(lock);
 let routes=LocalReviewRoutes::load_private(Path::new(&args[3])).map_err(|_|"Routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&args[4])).map_err(|_|"Roots refused")?;
 let root=Path::new(&args[13]);if generation_root(root)!=generation{return Err("Managed generation root differs".into())}let(ingress,cfg,b,owner)=context(root,&routes,&policy)?;
 if !enabled(&owner,&b)?||cfg.auth_dir!=Path::new(&args[8]){return Err("Existing reviewed autostart no longer active".into())}
 let paths=WorkerPaths::under(Path::new(&args[2])).map_err(|_|"Worker state refused")?;
 let history=HistoryBinding::new(Path::new(&args[5]),&args[6]).map_err(|_|"History refused")?;
 let scope=Scope::new(&args[7],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 let registry=if generation{PathBuf::from(&args[18])}else{Path::new(&args[11]).join("registered-recipes.json")};
 let maintenance_args=if generation{let mut a=vec!["resume-generation".into()];a.extend_from_slice(&args[2..]);Some(a)}else{None};
 let selection=if let Some(a)=maintenance_args.as_ref(){Some(crate::production_controller::generation_from_launch_args_for_worker(&paths,&routes,&scope,&history,&policy,a).map_err(|_|"Managed generation manifest refused")?)}else{None};
 let mut state=PublisherState::open(&cfg.state_dir,&cfg.discovery_doc,&cfg.server_public_key).map_err(|_|"Existing discovery lock/state refused")?;
 let pin=tunnel_discovery::public_key(&state.key);
 let mut publisher=DocsPublisher::open(&cfg.discovery_doc,&cfg.denied_production_docs,&cfg.auth_dir,&pin,&cfg.server_public_key).map_err(|_|"Discovery publisher refused")?;
 let maintenance=ingress.clone();let mut service=IngressService::new(ingress,routes.clone(),policy.clone(),paths,scope,history,registry)?;
 if let Some(s)=selection{service=service.with_generation(s)?;}
 if let Some(a)=maintenance_args{service=service.with_maintenance(a,parent as u32)?;}
 let listener=wire::bind().map_err(|_|"Existing ingress port busy or unavailable")?;
 static SIGNAL:AtomicBool=AtomicBool::new(false);
 extern "C" fn stop_signal(_:libc::c_int){SIGNAL.store(true,Ordering::Release)}
 unsafe{libc::signal(libc::SIGTERM,stop_signal as *const () as libc::sighandler_t);libc::signal(libc::SIGINT,stop_signal as *const () as libc::sighandler_t);}
 let stop=Arc::new(AtomicBool::new(false));let wire_stop=stop.clone();let monitor_stop=stop.clone();
 let route=routes;let roots=policy;let root=root.to_path_buf();
 let monitor=thread::spawn(move||{let mut last=Instant::now();let mut marker_check=Instant::now();while !monitor_stop.load(Ordering::Acquire){
  if SIGNAL.load(Ordering::Acquire)||unsafe{libc::getppid()}!=parent||revoked(&owner).unwrap_or(true)||!exists(&owner.join(MARKER)).unwrap_or(false){monitor_stop.store(true,Ordering::Release);break}
  if marker_check.elapsed()>=Duration::from_secs(1){if !enabled(&owner,&b).unwrap_or(false){monitor_stop.store(true,Ordering::Release);break}marker_check=Instant::now();}
  if last.elapsed()>=Duration::from_secs(30){if maintenance.maintain_transport_renewal().is_err()||context(&root,&route,&roots).map_or(true,|(_,_,current,_)|current!=b){monitor_stop.store(true,Ordering::Release);break}last=Instant::now();}
  thread::sleep(Duration::from_millis(250));}});
 let wire=thread::spawn(move||{let result=wire::serve(listener,&wire_stop,|method,path,body|service.handle(method,path,body));wire_stop.store(true,Ordering::Release);result});
 println!("MANAGED_TRANSPORT=STARTING");
 let result=tunnel_supervisor::serve(&mut state,&mut publisher,&cfg.cloudflared,&cfg.cloudflared_sha256,&cfg.state_dir,&cfg.server_public_key,&stop);
 stop.store(true,Ordering::Release);let _=monitor.join();let wire_result=wire.join().map_err(|_|"Managed ingress thread stopped unexpectedly")?;
 if result.is_ok()&&wire_result.is_ok(){println!("MANAGED_TRANSPORT=STOPPED");Ok(())}else{Err("Managed HTTPS stopped safely; Docs worker unchanged".into())}
}
#[cfg(test)]mod tests{
 use super::*;
 fn key()->Ed25519KeyPair{let p=Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();Ed25519KeyPair::from_pkcs8(p.as_ref()).unwrap()}
 fn binding(k:&Ed25519KeyPair)->Binding{Binding{schema:1,transport_scope_digest:"ab".repeat(32),config_sha256:"cd".repeat(32),server_public_key:https_ingress::public_key(k),standing_expires_at:now().unwrap()+100}}
 #[test]fn signed_binding_scope_and_expiry(){let k=key();let b=binding(&k);let s=sign(b.clone(),&k).unwrap();verify(&s,&b).unwrap();let mut c=b.clone();c.config_sha256="ef".repeat(32);assert!(verify(&s,&c).is_err());let mut c=b.clone();c.standing_expires_at=1;assert!(verify(&sign(c.clone(),&k).unwrap(),&c).is_err());let mut t=s;t.signature="00".repeat(64);assert!(verify(&t,&b).is_err());}
 #[test]fn disabled_by_missing_marker_and_revocation(){let p=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-managed-marker-{}",std::process::id()));{use std::os::unix::fs::DirBuilderExt;std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();}let k=key();let b=binding(&k);assert!(!enabled(&p,&b).unwrap());let s=sign(b.clone(),&k).unwrap();private_new(&p.join(MARKER),&serde_json::to_vec(&s).unwrap()).unwrap();assert!(enabled(&p,&b).unwrap());assert!(private_new(&p.join(MARKER),b"new").is_err());private_new(&p.join(REVOKED),b"revoked\n").unwrap();assert!(!enabled(&p,&b).unwrap());std::fs::remove_dir_all(p).unwrap();}
 #[test]fn own_child_stop_and_no_unrelated_process(){let mut a=Command::new("/bin/sleep");a.arg("60");let mut child=ManagedChild::start(&mut a).unwrap();let mut other=Command::new("/bin/sleep").arg("60").spawn().unwrap();child.stop(Duration::from_millis(150));assert!(child.child.try_wait().unwrap().is_some());assert!(other.try_wait().unwrap().is_none());other.kill().unwrap();other.wait().unwrap();}
 #[test]fn managed_death_fixture(){
  if std::env::var_os("ECLIPSE_MANAGED_DEATH_FIXTURE").is_none(){return}
  let mut cmd=Command::new("/bin/sleep");cmd.arg("60");let child=ManagedChild::start(&mut cmd).unwrap();
  println!("MANAGED_FIXTURE_PID={}",child.child.id());io::stdout().flush().unwrap();
  thread::sleep(Duration::from_secs(30));drop(child);
 }
 #[test]fn parent_death_cleans_only_owned_child(){
  let exe=std::env::current_exe().unwrap();
  let mut helper=Command::new(exe).args(["--exact","managed_transport::tests::managed_death_fixture","--nocapture"]).env("ECLIPSE_MANAGED_DEATH_FIXTURE","1").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
  let output=helper.stdout.take().unwrap();let(tx,rx)=std::sync::mpsc::sync_channel(1);
  let r=thread::spawn(move||{for line in io::BufReader::new(output).lines().map_while(Result::ok){if let Some((_,v))=line.split_once("MANAGED_FIXTURE_PID="){if let Ok(pid)=v.trim().parse::<u32>(){let _=tx.send(pid);break}}}});
  let pid=match rx.recv_timeout(Duration::from_secs(5)){Ok(v)=>v,Err(e)=>{let _=helper.kill();let _=helper.wait();let _=r.join();panic!("Managed child fixture unavailable: {e}")}};
  helper.kill().unwrap();helper.wait().unwrap();let _=r.join();
  let until=Instant::now()+Duration::from_secs(3);loop{
   let alive=std::fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|s|s.rsplit_once(") ").map(|(_,tail)|!tail.starts_with('Z')&&!tail.starts_with('X'))).unwrap_or(false);
   if !alive{break}if Instant::now()>=until{panic!("Managed child survived parent-death signal")}thread::sleep(Duration::from_millis(50));
  }
 }
 #[test]fn duplicate_discovery_owner_lock_refused(){
  let p=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-managed-lock-{}",std::process::id()));
  {use std::os::unix::fs::DirBuilderExt;std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();}
  let state=p.join("state");let server="ab".repeat(32);PublisherState::initialize(&state,"synthetic-discovery-doc",&server).unwrap();
  let one=PublisherState::open(&state,"synthetic-discovery-doc",&server).unwrap();assert!(PublisherState::open(&state,"synthetic-discovery-doc",&server).is_err());drop(one);
  drop(PublisherState::open(&state,"synthetic-discovery-doc",&server).unwrap());std::fs::remove_dir_all(p).unwrap();
 }
 #[test]fn bounded_status_labels(){assert!(classify(b"signed_tunnel_available; generation=4")==Some(TransportState::Online));assert!(classify(b"owned_tunnel_closed; bounded reconnect")==Some(TransportState::Reconnecting));assert!(classify(b"https://other.invalid")==None);assert!(classify(b"MANAGED_TRANSPORT=STOPPED")==Some(TransportState::Off));}
}
