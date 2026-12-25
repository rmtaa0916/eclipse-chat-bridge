//! Explicit local owner enrollment and read-only policy preflight.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{owner_capabilities::CapabilityPolicy,production_review::{LocalReviewRoutes,RootPolicy}};
 use std::path::Path;
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.first().map(String::as_str)==Some("issuer-prepare"){return issuer_prepare(&a)}
 if a.first().map(String::as_str)==Some("stage-initial"){return stage_initial(&a)}
 if a.as_slice()==["--help"]{println!("owner_capabilities enroll ROUTES ROOTS OWNER_PRIVATE_PLAN NEW_PRIVATE_POLICY\nowner_capabilities preflight ROUTES ROOTS POLICY SHA256\nowner_capabilities issuer-prepare ROUTES ROOTS PRIVATE_STAGE\nowner_capabilities stage-initial ROUTES ROOTS PRIVATE_STAGE NATIVE_POLICY NATIVE_SHA CAPABILITY_POLICY CAP_SHA");return Ok(())}
 if a.len()!=5{return Err("Use --help. Explicit private local paths required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|e|format!("Root policy refused: {e:?}"))?;
 match a[0].as_str(){
 "enroll"=>{let d=CapabilityPolicy::enroll_local(Path::new(&a[3]),Path::new(&a[4]),&routes,&roots).map_err(|e|format!("Owner capability enrollment stopped: {e:?}"))?;println!("CAPABILITY_POLICY_STAGED {d}\nExisting active registry, transport and grants unchanged. Separate signed scope release required.");}
 "preflight"=>{CapabilityPolicy::load(Path::new(&a[3]),&a[4],&routes,&roots).map_err(|e|format!("Capability policy refused: {e:?}"))?;println!("CAPABILITY_POLICY_VALID_NONACTIVE");}
 _=>return Err("Use --help".into())
 }Ok(())
}
#[cfg(target_os="linux")]
fn issuer_prepare(a:&[String])->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::{LocalReviewRoutes,RootPolicy},tunnel_discovery_state};
 use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
 use std::{fs::{self,File,OpenOptions},io::{self,Write},os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
 if a.len()!=4{return Err("Explicit candidate routes/roots and stage required".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Candidate routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let stage=Path::new(&a[3]);let m=fs::symlink_metadata(stage).map_err(|_|"Private stage unavailable")?;
 if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Private stage canonical path unavailable")?!=stage||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("Owner-only candidate stage required".into())}
 let key=stage.join("native-issuer-key.pkcs8");
 if matches!(fs::symlink_metadata(&key),Err(e) if e.kind()==io::ErrorKind::NotFound){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"Issuer key generation refused")?;
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&key).map_err(|_|"Issuer key creation refused")?;
  f.write_all(raw.as_ref()).and_then(|_|f.sync_all()).map_err(|_|"Issuer key write refused")?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Issuer stage sync refused")?;
 }
 let raw=tunnel_discovery_state::read_private(&key,8192).map_err(|_|"Exact local issuer key unavailable")?;
 let kp=Ed25519KeyPair::from_pkcs8(&raw).map_err(|_|"Existing issuer key is invalid")?;
 let pk=kp.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 println!("{}",serde_json::json!({"schema_version":1,"issuer_public_key":pk,"route_digest":routes.route_digest(),"bridge_root_policy_digest":roots.digest()}));
 Ok(())
}
#[cfg(target_os="linux")]
fn stage_initial(a:&[String])->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::{LocalReviewRoutes,RootPolicy},production_native_fs::NativeFsIssuer,owner_capabilities::CapabilityPolicy};
 use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
 if a.len()!=8{return Err("Explicit candidate policy and separately owner-reviewed native/capability scopes required".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Candidate routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let stage=Path::new(&a[3]);let m=fs::symlink_metadata(stage).map_err(|_|"Private stage unavailable")?;
 if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Private stage canonical path unavailable")?!=stage||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("Owner-only candidate stage required".into())}
 let key=stage.join("native-issuer-key.pkcs8");let _issuer=NativeFsIssuer::load(Path::new(&a[4]),&a[5],&key).map_err(|_|"Native issuer policy refused")?;
 CapabilityPolicy::load(Path::new(&a[6]),&a[7],&routes,&roots).map_err(|_|"Owner capability policy refused")?;
 #[derive(serde::Serialize)]struct Inputs<'a>{schema_version:u32,current_args:Vec<String>,native_policy_path:&'a str,native_policy_sha256:&'a str,native_issuer_key_path:&'a str,capability_policy_path:&'a str,capability_policy_sha256:&'a str}
 let body=serde_json::to_vec(&Inputs{schema_version:1,current_args:vec![],native_policy_path:&a[4],native_policy_sha256:&a[5],native_issuer_key_path:key.to_str().ok_or("Issuer key path refused")?,capability_policy_path:&a[6],capability_policy_sha256:&a[7]}).map_err(|_|"Native generation input encoding refused")?;
 let out=stage.join("native-generation-input.json");let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&out).map_err(|_|"Existing native generation input retained")?;
 f.write_all(&body).and_then(|_|f.sync_all()).map_err(|_|"Native generation input write refused")?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Native generation stage sync refused")?;
 println!("INITIAL_CAPABILITY_INPUT_STAGED; no active change");Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
