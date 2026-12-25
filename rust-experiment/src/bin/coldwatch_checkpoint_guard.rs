//! Owner-local checkpoint preparation and verification only. No grant,
//! command execution, deployment, or remote registration.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{checkpoint_guard::{CheckpointManifest,FixedTask},production_review::LocalReviewRoutes,protocol::Protocol,runtime_profile::ProfileRunner,tunnel_discovery_state};
 use serde_json::json;use std::{collections::BTreeSet,fs::{self,File,OpenOptions},io::{self,Write},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::Path};
 fn task(v:&str)->Result<FixedTask,String>{match v{"unit-tests"=>Ok(FixedTask::UnitTests),"model-tests"=>Ok(FixedTask::ModelTests),"vite-bundle"=>Ok(FixedTask::ViteBundle),_=>Err("Unknown fixed checkpoint task".into())}}
 fn private_parent(p:&Path)->Result<(),String>{tunnel_discovery_state::private_dir(p.parent().ok_or("Private parent missing")?).map_err(|_|"Owner private checkpoint parent required".into())}
 fn create(p:&Path,b:&[u8])->Result<(),String>{private_parent(p)?;let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Existing private checkpoint retained; no overwrite")?;f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"Private checkpoint write refused".into())}
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.as_slice()==["--help"]{println!("coldwatch_checkpoint_guard preflight ROUTES PROFILE_PARENT\nprepare ROUTES PROFILE_PARENT STAGING_WORKSPACE DECLARED_SOURCE_COMMIT REVIEWED_GUARD_ARTIFACT ARTIFACT_SHA256 PRIVATE_MANIFEST PRIVATE_LOCK TASK [TASK...]\nverify ROUTES PROFILE_PARENT PRIVATE_MANIFEST MANIFEST_SHA256 PRIVATE_LOCK FIXED_TASK REQUEST_ID\nFixed tasks: unit-tests, model-tests, vite-bundle. This tool only verifies; no existing grants or worker changed.");return Ok(())}
 if !((a.len()==3&&a[0]=="preflight")||((10..=12).contains(&a.len())&&a[0]=="prepare")||(a.len()==8&&a[0]=="verify")){return Err("Exact local checkpoint arguments required".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Existing local routes refused: {e:?}"))?;
 let runner=ProfileRunner::open_existing(&Path::new(&a[2]).join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt)).map_err(|e|format!("Existing profile refused: {e:?}"))?;
 let node=runner.verify_reviewed_tool_hash("node").is_ok();
 if a[0]=="preflight"{println!("{}",json!({"profile_digest":runner.profile_digest(),"node_reviewed":node,"existing_profile_unchanged":true,"execution_enabled":false}));return Ok(())}
 if !node{return Err("Existing active profile has no independently verified Node alias. New owner-reviewed versioned profile is required; no action or enrollment attempted.".into())}
 if a[0]=="prepare"{
  let manifest=Path::new(&a[7]);let lock=Path::new(&a[8]);let work=Path::new(&a[3]);
  private_parent(manifest)?;private_parent(lock)?;
  if manifest==lock||manifest.parent()!=lock.parent()||manifest.starts_with(work)||lock.starts_with(work){return Err("Use independent private checkpoint directory".into())}
  let mut tasks=BTreeSet::new();for x in &a[9..]{if !tasks.insert(task(x)?){return Err("Duplicate fixed task refused".into())}}
  match fs::symlink_metadata(lock){Err(e)if e.kind()==io::ErrorKind::NotFound=>create(lock,b"")?,Ok(_)=>(),Err(_)=>return Err("Checkpoint lock unavailable".into())}
  let m=fs::symlink_metadata(lock).map_err(|_|"Checkpoint lock unavailable")?;
  if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.nlink()!=1||m.mode()&0o777!=0o600||lock.canonicalize().map_err(|_|"Checkpoint lock invalid")?!=lock{return Err("Checkpoint lock identity refused".into())}
  let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(lock).map_err(|_|"Checkpoint lock unavailable")?;
  let fm=f.metadata().map_err(|_|"Checkpoint lock descriptor refused")?;
  if fm.dev()!=m.dev()||fm.ino()!=m.ino()||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("Checkpoint already in use".into())}
  let checkpoint=CheckpointManifest::capture(work,&a[4],runner.profile_digest(),Path::new(&a[5]),&a[6],tasks)?;
  let raw=checkpoint.canonical_bytes()?;create(manifest,&raw)?;File::open(manifest.parent().ok_or("Checkpoint parent missing")?).and_then(|f|f.sync_all()).map_err(|_|"Checkpoint directory sync refused")?;
  println!("{}",json!({"checkpoint_prepared":true,"manifest_sha256":checkpoint.digest()?,"summary":checkpoint.summary(),"declared_commit_not_independently_verified":true,"execution_enabled":false}));return Ok(())
 }
 let manifest=Path::new(&a[3]);let lock=Path::new(&a[5]);
 private_parent(manifest)?;private_parent(lock)?;
 if manifest.parent()!=lock.parent()||manifest==lock{return Err("Use same independent private manifest/lock parent".into())}
 let bytes=tunnel_discovery_state::read_private(manifest,8*1024*1024).map_err(|_|"Exact checkpoint manifest unavailable")?;
 let cp=CheckpointManifest::from_exact_bytes(&bytes,&a[4])?;
 if cp.profile_digest()!=runner.profile_digest(){return Err("Active reviewed profile does not match checkpoint".into())}
 let verified=cp.lock_and_verify(lock)?;let request=verified.request(&a[7],task(&a[6])?)?;
 println!("{}",json!({"checkpoint_verified":true,"request_preview":request,"execution_enabled":false,"requires_exact_owner_review_and_registered_scope":true,"lock_released_on_exit":true}));Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
