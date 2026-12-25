//! Owner-local configuration preparation only. No tunnel, Docs write,
//! execution, production launcher or registry changes.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{https_ingress::{self,Ingress},installed_recipes::RegisteredRegistry,production_review::LocalReviewRoutes,production_review::RootPolicy,protocol::Protocol,tunnel_discovery_state::{self,PublisherState}};
 use sha2::{Digest,Sha256};
 use std::{path::{Path,PathBuf},fs::{self,OpenOptions,File},os::unix::fs::{MetadataExt,OpenOptionsExt},io::{self,Read,Write,IsTerminal}};
 fn digest(path:&Path)->Result<String,String>{
  let m=fs::symlink_metadata(path).map_err(|_|"Cloudflared binary unavailable")?;
  if !path.is_absolute()||path.canonicalize().map_err(|_|"Cloudflared path refused")?!=path||!m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7022!=0||m.mode()&0o100==0||m.len()>256*1024*1024{return Err("Cloudflared executable refused".into())}
  let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Cloudflared open refused")?;
  let identity=|v:&fs::Metadata|(v.dev(),v.ino(),v.mode(),v.len(),v.uid(),v.mtime(),v.mtime_nsec(),v.ctime(),v.ctime_nsec());
  let before=f.metadata().map_err(|_|"Cloudflared descriptor refused")?;
  if identity(&m)!=identity(&before){return Err("Cloudflared identity changed".into())}
  let mut hash=Sha256::new();let mut buf=[0u8;65536];let mut count=0;
  loop{let n=f.read(&mut buf).map_err(|_|"Cloudflared read refused")?;if n==0{break}count+=n as u64;if count>m.len(){return Err("Cloudflared size changed".into())}hash.update(&buf[..n]);}
  let after=f.metadata().map_err(|_|"Cloudflared descriptor refused")?;let current=fs::symlink_metadata(path).map_err(|_|"Cloudflared path changed")?;
  if count!=m.len()||identity(&m)!=identity(&after)||identity(&m)!=identity(&current){return Err("Cloudflared metadata changed".into())}
  Ok(format!("{:x}",hash.finalize()))
 }
 let a:Vec<String>=std::env::args().skip(1).collect();
 // Separate registered-only setup inherits only exact existing local auth and
 // cloudflared integrity pin. It NEVER reuses or resets previous discovery state.
 if a.first().is_some_and(|v|v=="prepare-registered-only"){
  if !(a.len()==11||a.len()==13)||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("prepare-registered-only NEW_STATE ROUTES ROOT_POLICY PROFILE_PARENT OLD_DISCOVERY_CONFIG NEW_DOC TRANSPORT_HOURS STANDING_HOURS PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let state=Path::new(&a[1]);tunnel_discovery_state::private_dir(state).map_err(|_|"Private setup state refused")?;
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Existing routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Existing root policy refused")?;
  let profiles=Path::new(&a[4]);let registry=RegisteredRegistry::load(&profiles.join("registered-recipes.json"),&routes,&policy).map_err(|_|"Existing registry unavailable or expired; no scope renewal")?;
  let original=tunnel_discovery_state::read_private(Path::new(&a[5]),8192).map_err(|_|"Old discovery config refused")?;
  let original:serde_json::Value=serde_json::from_slice(&original).map_err(|_|"Old discovery config refused")?;
  let old_doc=original["discovery_doc"].as_str().ok_or("Existing discovery document unavailable")?;
  let doc=&a[6];let denied=[routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)];
  if doc==old_doc||doc.is_empty()||doc.len()>128||!doc.bytes().all(|v|v.is_ascii_alphanumeric()||v==b'-'||v==b'_')||denied.contains(&doc.as_str()){return Err("A distinct owner-authorized discovery Doc is required; no old state re-pin or reset".into())}
  if original["denied_production_docs"]!=serde_json::json!(denied){return Err("Prior discovery routes do not match exact production routes".into())}
  let auth_dir=Path::new(original["auth_dir"].as_str().ok_or("Existing auth path missing")?);tunnel_discovery_state::private_dir(auth_dir).map_err(|_|"Existing private auth refused")?;
  let cloudflared=Path::new(original["cloudflared"].as_str().ok_or("Prior cloudflared path missing")?);let hash=digest(cloudflared)?;
  if original["cloudflared_sha256"].as_str()!=Some(&hash){return Err("Existing cloudflared pin differs; no reinstall or route change".into())}
  let hours=a[7].parse().map_err(|_|"Transport hours invalid")?;let standing=a[8].parse().map_err(|_|"Renewal standing hours invalid")?;
  if !(1..=168).contains(&hours)||!(1..=2160).contains(&standing){return Err("Exact transport/renewal duration refused".into())}
  let clients=a[9..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
  let ingress_root=state.join("rust-https-ingress-owner");let discovery_state=state.join("discovery-state");let config=state.join("discovery.json");let public_path=state.join("public-setup.json");
  if [&ingress_root,&discovery_state,&config,&public_path].iter().any(|p|p.exists()){return Err("Partial or existing restricted setup; no overwrite or new keys. Review exact setup locally.".into())}
  println!("Separate REGISTERED-ONLY encrypted transport, new discovery identity, unchanged existing registered authority. Review the following exact local enrollment and transport-only renewal. No tunnel or live worker change.");
  let setup=Ingress::enroll_registered_only(&ingress_root,&routes,&policy,&registry,profiles,&clients,hours).map_err(|e|format!("Registered-only enrollment refused: {e:?}"))?;
  let ingress=Ingress::open(&ingress_root,&routes,&policy).map_err(|_|"Restricted ingress refused")?;
  if setup!=ingress.registered_only_public_setup().map_err(|_|"Exact setup readback refused")?{return Err("Exact setup differs".into())}
  let renewal=ingress.enable_transport_renewal(Path::new(&a[2]),Path::new(&a[3]),standing).map_err(|e|format!("Transport-only renewal refused: {e:?}"))?;
  let cert=&renewal["transport_renewal"];let bound=https_ingress::bind_transport_renewal(&setup,cert).map_err(|_|"Public signed renewal binding refused")?;
  let public=setup["server_public_key"].as_str().ok_or("Server pin missing")?;
  let pin=PublisherState::initialize(&discovery_state,doc,public).map_err(|e|format!("New discovery state refused: {e:?}"))?;
  let bytes=serde_json::to_vec(&serde_json::json!({"schema":1,"state_dir":discovery_state,"discovery_doc":doc,"denied_production_docs":denied,"auth_dir":auth_dir,"server_public_key":public,"cloudflared":cloudflared,"cloudflared_sha256":hash})).map_err(|_|"New discovery config refused")?;
  let public_report=serde_json::to_vec(&serde_json::json!({"transport_mode":"registered-only","discovery_owner_public_key":pin,"setup":bound,"renewal_status":renewal})).map_err(|_|"Public setup encoding refused")?;
  for(p,v)in [(&config,&bytes),(&public_path,&public_report)]{
   let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Private setup file refused")?;
   f.write_all(v).and_then(|_|f.sync_all()).map_err(|_|"Private setup write refused")?;
  }
  File::open(state).and_then(|f|f.sync_all()).map_err(|_|"Private state sync refused")?;
  println!("REGISTERED_ONLY_SETUP=PASS\nPublic setup descriptor: {}\nOriginal registry expiry unchanged (shown during registered enrollment). Existing worker and old discovery untouched.",std::str::from_utf8(&public_report).map_err(|_|"Public report refused")?);
  return Ok(())
 }

 if !(a.len()==10||a.len()==12)||a[0]!="prepare"||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("prepare STATE ROUTES ROOT_POLICY PROFILE_PARENT AUTH_DIR DISCOVERY_DOC CLOUDFLARED PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
 let state=Path::new(&a[1]);tunnel_discovery_state::private_dir(state).map_err(|_|"Private setup state refused")?;
 let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Existing routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Existing root policy refused")?;
 let profiles=Path::new(&a[4]);let registry=RegisteredRegistry::load(&profiles.join("registered-recipes.json"),&routes,&policy).map_err(|_|"Existing registry unavailable")?;
 let auth_dir=Path::new(&a[5]);tunnel_discovery_state::private_dir(auth_dir).map_err(|_|"Existing private OAuth folder refused")?;
 let doc=&a[6];let denied=[routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)];
 if doc.is_empty()||doc.len()>128||!doc.bytes().all(|v|v.is_ascii_alphanumeric()||v==b'-'||v==b'_')||denied.contains(&doc.as_str()){return Err("Dedicated isolated discovery Doc required".into())}
 let cloudflared=Path::new(&a[7]);let digest=digest(cloudflared)?;
 let clients=a[8..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
 let ingress_root=state.join("rust-https-ingress-owner");let discovery_state=state.join("discovery-state");let config=state.join("discovery.json");
 if [&ingress_root,&discovery_state,&config].iter().any(|p|p.exists()){return Err("Setup state exists; no overwrite or key reuse. Review prior setup locally.".into())}
 println!("Preparing separate local transport identity and one dedicated discovery document. No live launcher change, tunnel, Docs write or action.");
 Ingress::enroll(&ingress_root,&routes,&policy,&registry,profiles,&clients).map_err(|e|format!("Restricted ingress enrollment refused: {e:?}"))?;
 let ingress=Ingress::open(&ingress_root,&routes,&policy).map_err(|_|"Ingress root refused")?;
 let public=https_ingress::public_key(&ingress.server_key().map_err(|_|"Server identity refused")?);
 let pin=PublisherState::initialize(&discovery_state,doc,&public).map_err(|e|format!("Discovery local state refused: {e:?}"))?;
 let bytes=serde_json::to_vec(&serde_json::json!({"schema":1,"state_dir":discovery_state,"discovery_doc":doc,"denied_production_docs":denied,"auth_dir":auth_dir,"server_public_key":public,"cloudflared":cloudflared,"cloudflared_sha256":digest})).map_err(|_|"Discovery config encoding refused")?;
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&config).map_err(|_|"Private discovery config refused")?;
 f.write_all(&bytes).and_then(|_|f.sync_all()).map_err(|_|"Private discovery config write refused")?;
 File::open(state).and_then(|f|f.sync_all()).map_err(|_|"Private state sync refused")?;
 // The owner policy contains only registered scope digests/alias and public
 // client keys; it is generated locally above, not an arbitrary secret file.
 let scope_bytes=tunnel_discovery_state::read_private(&ingress_root.join("owner.json"),8192).map_err(|_|"Public scope descriptor refused")?;
 let scope:serde_json::Value=serde_json::from_slice(&scope_bytes).map_err(|_|"Public scope encoding refused")?;
 let public_report=serde_json::to_vec(&serde_json::json!({"server_public_key":public,"discovery_owner_public_key":pin,"scope":scope})).map_err(|_|"Public report encoding refused")?;
 let mut output=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(state.join("public-setup.json")).map_err(|_|"Public setup report refused")?;
 output.write_all(&public_report).and_then(|_|output.sync_all()).map_err(|_|"Public setup report write refused")?;
 File::open(state).and_then(|f|f.sync_all()).map_err(|_|"Private state sync refused")?;
 let report=format!("HTTPS_ADAPTER_PREPARED\nPublic setup descriptor: {}\nNo tunnel or worker activation performed.\n",std::str::from_utf8(&public_report).map_err(|_|"Public report refused")?);
 print!("{report}");
 let helper=PathBuf::from("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
 if helper.is_file(){use std::process::{Command,Stdio};use std::time::{Instant,Duration};if let Ok(mut c)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
  if let Some(mut p)=c.stdin.take(){let _=p.write_all(report.as_bytes());}
  let until=Instant::now()+Duration::from_secs(2);loop{match c.try_wait(){Ok(Some(_))=>break,Ok(None)if Instant::now()<until=>std::thread::sleep(Duration::from_millis(30)),_=>{let _=c.kill();let _=c.wait();break}}}
 }}
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
