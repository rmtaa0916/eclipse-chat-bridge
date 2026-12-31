//! Owner-local CLI for the existing GitHub V3 service.
//! Existing gh authentication is reused; token remains in private process memory.
#[cfg(target_os="linux")]
mod cli{
use eclipse_bridge_rust_experiment::{github_v3_broker::{self,BrokerConfig},github_v3_execution::{self,Carrier,ActivationBinding}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use serde_json::{Value,json};
use std::{fs::{self,OpenOptions},io::{Read,Write,ErrorKind},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf},process::{Command,Stdio},sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant}};
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Config{broker:BrokerConfig,setup_path:PathBuf,marker_path:PathBuf,gh_path:PathBuf,#[serde(default)]activation:Option<ActivationBinding>}
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Relaxed)}
fn same(a:&fs::Metadata,b:&fs::Metadata)->bool{a.dev()==b.dev()&&a.ino()==b.ino()&&a.mode()==b.mode()&&a.uid()==b.uid()&&a.len()==b.len()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()}
fn read_private_cap(p:&Path,cap:usize)->Result<Vec<u8>,String>{
 let d=p.parent().ok_or("CONFIG_PARENT_REFUSED")?;
 let m=fs::symlink_metadata(d).map_err(|_|"CONFIG_PARENT_REFUSED")?;
 if !p.is_absolute()||d.canonicalize().ok().as_deref()!=Some(d)||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("CONFIG_PARENT_REFUSED".into())}
 let a=fs::symlink_metadata(p).map_err(|_|"CONFIG_REFUSED")?;
 if !a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o600||a.len()>cap as u64{return Err("CONFIG_REFUSED".into())}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"CONFIG_REFUSED")?;
 let b=f.metadata().map_err(|_|"CONFIG_REFUSED")?;
 if !same(&a,&b){return Err("CONFIG_CHANGED".into())}
 let mut raw=Vec::new();(&f).take((cap+1) as u64).read_to_end(&mut raw).map_err(|_|"CONFIG_REFUSED")?;
 if raw.len()>cap||!same(&b,&f.metadata().map_err(|_|"CONFIG_REFUSED")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"CONFIG_CHANGED")?){return Err("CONFIG_CHANGED".into())}
 Ok(raw)
}
fn load(p:&Path)->Result<Config,String>{serde_json::from_slice(&read_private_cap(p,16*1024)?).map_err(|_|"CONFIG_JSON_REFUSED".into())}
fn gh_token(p:&Path)->Result<String,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"EXISTING_GH_UNAVAILABLE")?;
 if !p.is_absolute()||p.canonicalize().ok().as_deref()!=Some(p)||!m.is_file()||m.mode()&0o111==0||m.mode()&0o022!=0{return Err("EXISTING_GH_PATH_REFUSED".into())}
 let mut child=Command::new(p).args(["auth","token","--hostname","github.com"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|"EXISTING_GH_AUTH_REFUSED")?;
 let Some(mut out)=child.stdout.take()else{let _=child.kill();let _=child.wait();return Err("EXISTING_GH_AUTH_REFUSED".into())};
 let fd=out.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
 if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{let _=child.kill();let _=child.wait();return Err("EXISTING_GH_AUTH_REFUSED".into())}
 let t=Instant::now();let mut buf=Vec::new();let mut eof=false;let mut b=[0u8;512];
 let rc=loop{
  match out.read(&mut b){
   Ok(0)=>eof=true,Ok(n)=>buf.extend_from_slice(&b[..n]),
   Err(e) if e.kind()==ErrorKind::WouldBlock||e.kind()==ErrorKind::Interrupted=>(),
   Err(_)=>{let _=child.kill();let _=child.wait();return Err("EXISTING_GH_AUTH_REFUSED".into())}
  }
  if buf.len()>4096||t.elapsed()>Duration::from_secs(8){let _=child.kill();let _=child.wait();return Err("EXISTING_GH_AUTH_BOUND".into())}
  if let Some(status)=child.try_wait().map_err(|_|"GH_STATUS_UNAVAILABLE")?{if eof{break status}}
  thread::sleep(Duration::from_millis(10));
 };
 if !rc.success(){return Err("EXISTING_GH_AUTH_REFUSED".into())}
 let token=String::from_utf8(buf).map_err(|_|"EXISTING_GH_AUTH_REFUSED")?;
 let token=token.trim_end_matches(['\r','\n']);
 if token.is_empty()||token.bytes().any(|b|b.is_ascii_control()||b.is_ascii_whitespace()){return Err("EXISTING_GH_AUTH_REFUSED".into())}
 Ok(token.to_owned())
}

// Read-only compatibility check; never authorizes a new scope or activates a worker.
// The owner-reviewed signed generation proof is checked by the outer release helper.
// Actual switch must repeat this check under the stopped worker's exclusive lock.

fn carrier_for(path:&Path,c:&Config)->Result<Carrier,String>{
 let b=&c.broker;if let Some(a)=&c.activation{Carrier::load_generation(path,a,&c.setup_path,&c.marker_path,b.owner_id,b.issue,&b.session,b.slots)}else{Carrier::load(&c.setup_path,&c.marker_path,b.owner_id,b.issue,&b.session,b.slots)}
}


fn verify_rebind_prior(path:&Path,c:&Config)->Result<(),String>{let b=&c.broker;if let Some(a)=&c.activation{Carrier::verify_prior_generation(path,a,&c.setup_path,&c.marker_path,b.owner_id,b.issue,&b.session,b.slots)}else{let _=carrier_for(path,c)?;Ok(())}}

fn renewal_witness(held:&Value)->Result<(String,usize),String>{let count=held.as_array().ok_or("RETAINED_HOLD_WITNESS_REFUSED")?.len();if count>4{return Err("RETAINED_HOLD_COUNT_REFUSED".into())}Ok((sha(&serde_json::to_vec(held).map_err(|_|"RETAINED_HOLD_WITNESS_REFUSED")?),count))}
fn print_renewal_witness(held:&Value)->Result<(),String>{let(hash,count)=renewal_witness(held)?;println!("V3_RETAINED_HOLD_WITNESS {hash} {count}");Ok(())}

fn rebind_plan_check(old_path:&Path,old:&Config,new:&Config,allow_staged_marker:bool)->Result<(),String>{
 rebind_identity(old,new)?;
 let a=new.activation.as_ref().ok_or("GENERATION_ACTIVATION_REQUIRED")?;
 let hex=|s:&str|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
 if !a.commit_path.is_absolute()||a.commit_path.file_name().and_then(|s|s.to_str())!=Some("activation-commit.json")||a.commit_path.exists()||!hex(&a.manifest_sha256)||!hex(&a.prior_server_pin){return Err("V3_PENDING_ACTIVATION_PATH_REFUSED".into())}
 if old.activation.as_ref().is_some_and(|p|p.commit_path==a.commit_path){return Err("DISTINCT_RENEWAL_COMMIT_REQUIRED".into())}
 if (!allow_staged_marker&&new.marker_path.exists())||!new.broker.journal.is_file()||!new.broker.scheduler.is_file(){return Err("V3_PENDING_MARKER_OR_DURABLE_STATE_REFUSED".into())}
 verify_rebind_prior(old_path,old)?;
 if old.activation.is_some(){let held=github_v3_broker::renewal_retained_delivery_holds(&old.broker)?;print_renewal_witness(&held)?;}else{github_v3_broker::rollback_check(&old.broker)?;}
 github_v3_broker::preflight(&old.broker,gh_token(&old.gh_path)?)?;
 println!("V3_REBIND_PLAN_COMPATIBILITY_PASS; observational only; signed review and exclusive cutover lock required");
 Ok(())
}

fn rebind_identity(old:&Config,new:&Config)->Result<(),String>{
 if serde_json::to_value(&old.broker).map_err(|_|"BROKER_IDENTITY_REFUSED")?!=serde_json::to_value(&new.broker).map_err(|_|"BROKER_IDENTITY_REFUSED")?
  ||old.gh_path!=new.gh_path{return Err("V3_REBIND_BROKER_IDENTITY_CHANGED".into())}
 let paths=[&old.setup_path,&old.marker_path,&new.setup_path,&new.marker_path];
 if paths.iter().any(|p|!p.is_absolute())||paths.iter().collect::<std::collections::BTreeSet<_>>().len()!=4{return Err("V3_REBIND_REQUIRES_DISTINCT_GENERATION_FILES".into())}
 Ok(())
}
fn rebind_compatibility(old_path:&Path,new_path:&Path,old:&Config,new:&Config)->Result<(),String>{
 rebind_identity(old,new)?;
 let b=&new.broker;
 if !b.journal.is_file()||!b.scheduler.is_file(){return Err("V3_EXISTING_DURABLE_STATE_REQUIRED".into())}
 verify_rebind_prior(old_path,old)?;
 let _=carrier_for(new_path,new)?;
 if old.activation.is_some(){let held=github_v3_broker::renewal_retained_delivery_holds(b)?;print_renewal_witness(&held)?;}else{github_v3_broker::rollback_check(b)?;}
 github_v3_broker::preflight(b,gh_token(&new.gh_path)?)?;
 println!("V3_REBIND_COMPATIBILITY_PASS; observational only; require signed generation proof and repeat under exclusive cutover lock");
 Ok(())
}
#[cfg(test)]mod rebind_tests{
 use super::*;
 fn config()->Config{Config{broker:BrokerConfig{issue:5,owner_id:1,session:"fixture-session".into(),slots:[1,2,3,4],journal:"/fixture/journal".into(),scheduler:"/fixture/scheduler".into(),worker_lock:"/fixture/worker".into(),legacy_db:"/fixture/legacy".into()},setup_path:"/fixture/setup-old".into(),marker_path:"/fixture/marker-old".into(),gh_path:"/fixture/gh".into(),activation:None}}
 fn next()->Config{let mut c=config();c.setup_path="/fixture/setup-new".into();c.marker_path="/fixture/marker-new".into();c}
 #[test]fn rebind_compatibility_exact_identity_only(){
  let old=config();assert!(rebind_identity(&old,&next()).is_ok());
  let mut n=next();n.broker.slots.swap(0,1);assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.broker.journal="/fixture/other".into();assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.broker.worker_lock="/fixture/other".into();assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.broker.session="changed-session".into();assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.gh_path="/fixture/another-gh".into();assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.marker_path=old.marker_path.clone();assert!(rebind_identity(&old,&n).is_err());
  let mut n=next();n.setup_path=n.marker_path.clone();assert!(rebind_identity(&old,&n).is_err());
 }
}


fn private_target(p:&Path)->Result<(),String>{
 let d=p.parent().ok_or("PRIVATE_STAGE_PARENT_REFUSED")?;let m=fs::symlink_metadata(d).map_err(|_|"PRIVATE_STAGE_PARENT_REFUSED")?;
 if !p.is_absolute()||d.canonicalize().ok().as_deref()!=Some(d)||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("PRIVATE_STAGE_PARENT_REFUSED".into())}
 match fs::symlink_metadata(p){Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),_=>Err("PRIVATE_STAGE_TARGET_ALREADY_EXISTS".into())}
}
fn create_stage(p:&Path,data:&[u8])->Result<(),String>{
 private_target(p)?;let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"PRIVATE_STAGE_CREATE_REFUSED")?;
 f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"PRIVATE_STAGE_WRITE_REFUSED")?;
 fs::File::open(p.parent().ok_or("PRIVATE_STAGE_PARENT_REFUSED")?).and_then(|d|d.sync_all()).map_err(|_|"PRIVATE_STAGE_SYNC_REFUSED")?;
 if read_private_cap(p,64*1024)?!=data{return Err("PRIVATE_STAGE_READBACK_REFUSED".into())}Ok(())
}
fn sha(data:&[u8])->String{format!("{:x}",Sha256::digest(data))}
fn valid_hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn field<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().filter(|s|valid_hex(s)).ok_or("PREVIEW_DIGEST_REFUSED".into())}
fn prepare_rebind_files(args:&[String])->Result<(),String>{
 if args.len()!=19{return Err("REQUIRE_EXACT_REBIND_PREPARATION_ARGUMENTS".into())}
 let op=Path::new(&args[1]);let np=Path::new(&args[2]);let preview=Path::new(&args[3]);let plan=Path::new(&args[4]);let setup=Path::new(&args[5]);let marker=Path::new(&args[6]);let commit=Path::new(&args[7]);
 let old=load(op)?;
 let paths=[np,plan,setup,marker,commit];if paths.iter().collect::<std::collections::BTreeSet<_>>().len()!=paths.len(){return Err("DISTINCT_STAGE_TARGETS_REQUIRED".into())}
 for p in paths{private_target(p)?}
 let binary=Path::new(&args[11]);let pending=Path::new(&args[15]);let receipt=Path::new(&args[16]);let native_lock=Path::new(&args[17]);
 if [binary,pending,receipt,native_lock].iter().any(|p|!p.is_absolute())||[8,9,10,12,13,14,18].iter().any(|i|!valid_hex(&args[*i]))||args[8]==args[9]||args[12]==args[13]{return Err("EXACT_NATIVE_WITNESS_REFUSED".into())}
 let prior_raw=read_private_cap(op,16*1024)?;let old_setup=read_private_cap(&old.setup_path,64*1024)?;let old_marker=read_private_cap(&old.marker_path,8192)?;
 let prev:Value=serde_json::from_slice(&read_private_cap(preview,64*1024)?).map_err(|_|"CORE_PREVIEW_JSON_REFUSED")?;
 let manifest=field(&prev,"manifest_sha256")?;let old_launcher=field(&prev,"old_launcher_sha256")?;let new_launcher=field(&prev,"new_launcher_sha256")?;
 let transport=&prev["transport"];let renewal=transport["same_rights_renewal"]==true;let scripts=transport["script_scope_expansion"]==true;let rotation=transport["client_pin_replacement"]==true;let modes=u8::from(renewal)+u8::from(scripts)+u8::from(rotation);if modes>1||(modes==1)!=old.activation.is_some(){return Err("EXACT_SIGNED_SUCCESSOR_MODE_REQUIRED".into())}let new_scope=field(transport,"transport_scope_digest")?;let prior_scope=field(transport,"prior_scope_digest")?;let pin=field(transport,"server_public_key")?;
 let prior:Value=serde_json::from_slice(&old_setup).map_err(|_|"OLD_SETUP_JSON_REFUSED")?;
 if prior["setup"]["server_public_key"].as_str()!=Some(pin)||prior["setup"]["transport_scope_digest"].as_str()!=Some(prior_scope)||new_scope==prior_scope||old_launcher!=args[18]||old_launcher==new_launcher{return Err("PREVIEW_PRIOR_BINDING_REFUSED".into())}
 let new=Config{broker:old.broker.clone(),setup_path:setup.into(),marker_path:marker.into(),gh_path:old.gh_path.clone(),activation:Some(ActivationBinding{commit_path:commit.into(),manifest_sha256:manifest.into(),prior_server_pin:pin.into()})};
 rebind_plan_check(op,&old,&new,false)?;
 let new_raw=serde_json::to_vec(&new).map_err(|_|"NEW_CONFIG_SERIALIZE_REFUSED")?;
 let lock=fs::symlink_metadata(&old.broker.worker_lock).map_err(|_|"EXISTING_WORKER_LOCK_REFUSED")?;if !lock.is_file()||lock.ino()==0{return Err("EXISTING_WORKER_LOCK_REFUSED".into())}
 let mut v=json!({"schema_version":1,"old_config_sha256":sha(&prior_raw),"old_config_path":op,"old_setup_path":old.setup_path,"old_marker_path":old.marker_path,"new_config_sha256":sha(&new_raw),"old_setup_sha256":sha(&old_setup),"old_marker_sha256":sha(&old_marker),"new_scope_digest":new_scope,"server_public_key":pin,"generation_manifest_sha256":manifest,"new_setup_path":setup,"new_marker_path":marker,"new_config_path":np,"activation_commit_path":commit,"old_run_sha256":args[12],"new_run_sha256":args[13],"native_pending_path":pending,"native_lock_path":native_lock,"native_helper_sha256":args[14],"candidate_binary_path":binary,"candidate_binary_sha256":args[10],"native_receipt_path":receipt,"worker_lock_path":old.broker.worker_lock,"worker_lock_dev":lock.dev(),"worker_lock_ino":lock.ino(),"managed_old_launcher_sha256":args[18],"old_deployment":args[8],"new_deployment":args[9]});
 if let Some(prior_activation)=&old.activation{
  let held=github_v3_broker::renewal_retained_delivery_holds(&old.broker)?;
  let (hash,count)=renewal_witness(&held)?;
  if renewal{v["same_rights_renewal"]=json!(true);}else if scripts{v["script_scope_expansion"]=json!(true);}else if rotation{v["client_pin_replacement"]=json!(true);}v["prior_activation_commit_sha256"]=json!(sha(&read_private_cap(&prior_activation.commit_path,32*1024)?));if rotation&&transport["prior_activation_commit_sha256"]!=v["prior_activation_commit_sha256"]{return Err("CLIENT_REPLACEMENT_PRIOR_GENERATION_DIFFERS".into())}v["retained_hold_witness_sha256"]=json!(hash);v["retained_hold_count"]=json!(count);v["retained_delivery_holds"]=held;
 }
 let raw=serde_json::to_vec(&v).map_err(|_|"V3_PLAN_SERIALIZE_REFUSED")?;
 // No marker, grant or active swap. Interrupted preparation fails closed;
 // owner can select a fresh staging destination, never overwrite evidence.
 create_stage(np,&new_raw)?;create_stage(plan,&raw)?;
 println!("V3_REBIND_FILES_PREPARED");Ok(())
}


fn held_core_guard_fds()->Result<Vec<fs::File>,String>{
 use std::os::fd::FromRawFd;
 let raw=std::env::var("ECLIPSE_V3_CORE_GUARD_FDS").map_err(|_|"LIVE_CORE_GUARD_FDS_REQUIRED")?;
 let parts:Vec<_>=raw.split(',').collect();
 if parts.len()!=3{return Err("EXACT_THREE_CORE_GUARD_FDS_REQUIRED".into())}
 let mut seen=std::collections::BTreeSet::new();let mut files=vec![];
 for p in parts{
  let fd:i32=p.parse().map_err(|_|"CORE_GUARD_FD_REFUSED")?;
  if fd<3||p!=fd.to_string()||!seen.insert(fd){return Err("CORE_GUARD_FD_REFUSED".into())}
  let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
  if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err("CORE_GUARD_FD_REFUSED".into())}
  // The parent duplicated the already locked open-file descriptions. Do not
  // reopen, relock or unlock them. Their descriptor lifetimes extend all
  // authoritative flocks across parent death and the exact child commit.
  let f=unsafe{fs::File::from_raw_fd(fd)};
  let m=f.metadata().map_err(|_|"CORE_GUARD_FD_REFUSED")?;
  if !m.is_file()||m.ino()==0||m.mode()&0o022!=0||m.uid()!=unsafe{libc::geteuid()}{return Err("CORE_GUARD_FD_IDENTITY_REFUSED".into())}
  files.push(f);
 }
 let mut identity=std::collections::BTreeSet::new();
 for f in &files{let m=f.metadata().map_err(|_|"CORE_GUARD_FD_REFUSED")?;if !identity.insert((m.dev(),m.ino())){return Err("CORE_GUARD_FD_IDENTITY_REFUSED".into())}}
 Ok(files)
}

pub fn go()->Result<(),String>{
 unsafe{libc::umask(0o077);}
 let args:Vec<_>=std::env::args().skip(1).collect();
 if args.len()==5&&args[0]=="outer-retirement-evidence"{let p=Path::new(&args[1]);let c=load(p)?;let carrier=carrier_for(p,&c)?;let comment:u64=args[3].parse().map_err(|_|"COMMENT_ID_REFUSED")?;let raw=github_v3_broker::outer_retirement_evidence(&c.broker,gh_token(&c.gh_path)?,&carrier,&args[2],comment)?;create_stage(Path::new(&args[4]),&raw)?;println!("V3_OUTER_RETIREMENT_EVIDENCE {}",sha(&raw));return Ok(())}
 if args.len()==6&&args[0]=="retire-outer-under-core-guard"{let _held_core_guard_fds=held_core_guard_fds()?;let p=Path::new(&args[1]);let c=load(p)?;let a=c.activation.as_ref().ok_or("CURRENT_SIGNED_GENERATION_REQUIRED")?;let carrier=carrier_for(p,&c)?;let raw=read_private_cap(&c.setup_path,64*1024)?;let v:Value=serde_json::from_slice(&raw).map_err(|_|"CURRENT_SCOPE_REFUSED")?;let scope=field(&v["setup"],"transport_scope_digest")?;let pin=field(&v["setup"],"server_public_key")?;if pin!=a.prior_server_pin{return Err("CURRENT_SCOPE_PIN_REFUSED".into())}let comment:u64=args[3].parse().map_err(|_|"COMMENT_ID_REFUSED")?;return github_v3_broker::retire_outer_under_core_guard(&c.broker,gh_token(&c.gh_path)?,&carrier,&args[2],comment,&read_private_cap(Path::new(&args[4]),8192)?,&args[5],pin,scope,&a.manifest_sha256)}
 if args.first().is_some_and(|a|a=="prepare-rebind-files"){return prepare_rebind_files(&args)}
 if args.len()==3&&args[0]=="rebind-compatibility-check"{let op=Path::new(&args[1]);let np=Path::new(&args[2]);let old=load(op)?;let new=load(np)?;return rebind_compatibility(op,np,&old,&new)}
 if args.len()==3&&args[0]=="rebind-plan-check"{let op=Path::new(&args[1]);let np=Path::new(&args[2]);return rebind_plan_check(op,&load(op)?,&load(np)?,false)}
 if args.len()==6&&args[0]=="materialize-generation-marker"{let op=Path::new(&args[1]);let np=Path::new(&args[2]);let old=load(op)?;let new=load(np)?;rebind_plan_check(op,&old,&new,true)?;let b=&new.broker;let retained=if old.activation.is_some(){Some(github_v3_broker::renewal_retained_delivery_holds(b)?)}else{None};return github_v3_execution::materialize_generation_marker(op,np,&old.setup_path,&old.marker_path,&new.setup_path,&new.marker_path,&new.broker.worker_lock,old.activation.as_ref(),retained.as_ref(),new.activation.as_ref().ok_or("GENERATION_ACTIVATION_REQUIRED")?,Path::new(&args[3]),Path::new(&args[4]),Path::new(&args[5]),b.owner_id,b.issue,&b.session,b.slots)}
 if args.len()==4&&args[0]=="native-run-preflight"{let p=Path::new(&args[1]);let c=load(p)?;let b=&c.broker;return github_v3_execution::native_run_preflight(p,c.activation.as_ref().ok_or("GENERATION_ACTIVATION_REQUIRED")?,&c.setup_path,&c.marker_path,&b.worker_lock,b.owner_id,b.issue,&b.session,b.slots,Path::new(&args[2]),&args[3])}
 if args.len()!=2&&!(args.len()==4&&matches!(args[0].as_str(),"abandon-expired-status-hello"|"status-envelope-maintenance-preflight"|"abandon-expired-status-envelope"|"outer-retirement-preflight")){return Err("usage: github_production_v3 preflight|enroll|serve|rollback-check CONFIG; abandon-expired-status-hello CONFIG ID COMMENT_ID".into())}
 let c=load(Path::new(&args[1]))?;let b=&c.broker;
 match args[0].as_str(){
  "enroll"=>{if c.activation.is_some(){return Err("GENERATION_SIGNED_APPROVAL_REQUIRED".into())}github_v3_execution::enroll(&c.setup_path,&c.marker_path,b.owner_id,b.issue,&b.session,b.slots)},
  "preflight"=>{let _=carrier_for(Path::new(&args[1]),&c)?;github_v3_broker::preflight(b,gh_token(&c.gh_path)?)},
  "rollback-check"=>github_v3_broker::rollback_check(b),
  "delivery-queue-status"=>github_v3_broker::delivery_queue_status(b),
  "renewal-hold-witness"=>{if c.activation.is_none(){return Err("PRIOR_SIGNED_GENERATION_REQUIRED".into())}verify_rebind_prior(Path::new(&args[1]),&c)?;print_renewal_witness(&github_v3_broker::renewal_retained_delivery_holds(b)?)},
  "abandon-expired-status-hello"=>{if args.len()!=4{return Err("EXACT_ID_AND_COMMENT_REQUIRED".into())}let carrier=carrier_for(Path::new(&args[1]),&c)?;let comment:u64=args[3].parse().map_err(|_|"COMMENT_ID_REFUSED")?;github_v3_broker::abandon_expired_status_hello(b,gh_token(&c.gh_path)?,&carrier,&args[2],comment)},
  "status-envelope-maintenance-preflight"|"abandon-expired-status-envelope"=>{if args.len()!=4{return Err("EXACT_ID_AND_COMMENT_REQUIRED".into())}let carrier=carrier_for(Path::new(&args[1]),&c)?;let comment:u64=args[3].parse().map_err(|_|"COMMENT_ID_REFUSED")?;let token=gh_token(&c.gh_path)?;if args[0]=="status-envelope-maintenance-preflight"{github_v3_broker::status_envelope_maintenance_preflight(b,token,&carrier,&args[2],comment)}else{github_v3_broker::abandon_expired_status_envelope(b,token,&carrier,&args[2],comment)}},
  "outer-retirement-preflight"=>{if args.len()!=4{return Err("EXACT_ID_AND_COMMENT_REQUIRED".into())}let carrier=carrier_for(Path::new(&args[1]),&c)?;let comment:u64=args[3].parse().map_err(|_|"COMMENT_ID_REFUSED")?;let raw=github_v3_broker::outer_retirement_evidence(b,gh_token(&c.gh_path)?,&carrier,&args[2],comment)?;println!("V3_OUTER_RETIREMENT_PREFLIGHT_PASS evidence_sha256={} outcome_unknown=true no_replay=true",sha(&raw));Ok(())},
  "serve"=>{let carrier=carrier_for(Path::new(&args[1]),&c)?;let token=gh_token(&c.gh_path)?;
   unsafe{libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);}
   github_v3_broker::serve(c.broker,token,&carrier,&STOP)},
  _=>Err("UNKNOWN_OWNER_LOCAL_COMMAND".into())
 }
}
}
#[cfg(target_os="linux")]fn main(){if let Err(e)=cli::go(){eprintln!("{e}");std::process::exit(2)}}
#[cfg(not(target_os="linux"))]fn main(){eprintln!("Linux only; no action");std::process::exit(2)}
