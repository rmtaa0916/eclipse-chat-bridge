//! Owner-local fixed Coldwatch service preflight/health/start request.
//! Runs no arbitrary remote command. Persistent watch is a separate reviewed
//! runit service, never a detached child of a bounded Bridge ToolRequest.
#![cfg(target_os="linux")]
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use ring::digest::{Context,SHA1_FOR_LEGACY_USE_ONLY};
use std::{fs::{self,File,OpenOptions,Metadata},io::{self,Read,Seek,SeekFrom},os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},io::AsRawFd,process::CommandExt},path::{Path,PathBuf},process::{Command,Stdio,Child},sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const CHECKPOINT:&str="efbe8e2d4b526d1572309ca7e2f8317f518f46d9";
const APP_FILES:[(&str,&str);11]=[
 ("cloud/ha_shadow_worker.py","ef92ededb52159be23e2a48b14029f3f4aabec58"),
 ("cloud/ha_hls_reuse.py","67203c48af98e1f07c86e5d1e2606327602ee748"),
 ("cloud/ha_capture_trace.py","a0c4a127735e14b2ca4c5a86401ddd361ed4f915"),
 ("cloud/ha_vendor_action_metadata.py","529c3a5f37cc720f65e22157614fcd4b441d300d"),
 ("cloud/ha_event_notify.py","f1da2b34d0909cf9ab09672b844bb78ba7c2be70"),
 ("cloud/reflection_shadow.py","28a1ba2bdf2ceeccfdb141e9e19fda04c16a0727"),
 ("cloud/capture_metadata.py","8d22c99909d0443b18f1faaf71c1868c07b31d8d"),
 ("cloud/digit_candidate.py","d3ea492cbdef80b3c4258d12becf41127fd3dfba"),
 ("cloud/segment_reflected.py","18e54339698de8ba3fdf628abcc33651b5369ea5"),
 ("cloud/segment_reader.py","681747946590d0f0045ff393ec1ec632d9eab1eb"),
 ("cloud/requirements.txt","03f68aa10c33326b0a2b7a7430604339132b7fc8")
];
const RELEASE_CAP:u64=128*1024*1024;
const SRC_CAP:u64=512*1024;
const LOG_TAIL:u64=4*1024*1024;
type R<T>=Result<T,&'static str>;
#[derive(Deserialize,Serialize,Debug,Clone,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Pin{path:PathBuf,sha256:String}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest{
 schema_version:u32,checkpoint:String,home:PathBuf,project:PathBuf,
 python:Pin,git:Pin,ffmpeg:Pin,ha_python:Pin,ha_helper:Pin,sv:Pin,
 service_dir:PathBuf,service_run_sha256:String,cold_policy:String,warm_policy:String
}
fn now()->R<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|"clock_unavailable")}
fn digest_ok(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn stamp(m:&Metadata)->(u64,u64,u64,u64,u32,u32,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.nlink(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn uid()->u32{unsafe{libc::geteuid()}}
fn canonical(path:&Path)->R<()>{if !path.is_absolute()||path.canonicalize().map_err(|_|"path_unavailable")?!=path{return Err("noncanonical_path")}Ok(())}
fn private_dir(path:&Path)->R<()>{canonical(path)?;let m=fs::symlink_metadata(path).map_err(|_|"directory_unavailable")?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o7777!=0o700{return Err("private_directory_mode")}Ok(())}
fn reviewed_dir(path:&Path)->R<()>{canonical(path)?;let m=fs::symlink_metadata(path).map_err(|_|"directory_unavailable")?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0{return Err("reviewed_directory_mode")}Ok(())}
fn owner_file(path:&Path,private:bool,cap:u64)->R<(File,Metadata)>{
 canonical(path)?;let a=fs::symlink_metadata(path).map_err(|_|"file_unavailable")?;
 if !a.is_file()||a.uid()!=uid()||a.nlink()!=1||a.len()>cap||a.mode()&0o7000!=0||(if private{a.mode()&0o777!=0o600}else{a.mode()&0o022!=0}){return Err("file_identity")}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|"file_open")?;
 let b=f.metadata().map_err(|_|"file_stat")?;if stamp(&a)!=stamp(&b){return Err("file_changed")}Ok((f,b))
}
fn stable(path:&Path,f:&File,b:&Metadata)->R<()>{
 let a=fs::symlink_metadata(path).map_err(|_|"file_changed")?;let actual=f.metadata().map_err(|_|"file_changed")?;
 if stamp(&a)!=stamp(b)||stamp(&actual)!=stamp(b){return Err("file_changed")}canonical(path)
}
fn read_exact(path:&Path,private:bool,cap:u64)->R<Vec<u8>>{let(mut f,b)=owner_file(path,private,cap)?;let mut out=vec![];(&mut f).take(cap+1).read_to_end(&mut out).map_err(|_|"file_read")?;if out.len()as u64!=b.len(){return Err("file_changed")}stable(path,&f,&b)?;Ok(out)}
fn hash_pin(pin:&Pin)->R<()>{
 if !digest_ok(&pin.sha256){return Err("manifest_digest")}
 let(mut f,b)=owner_file(&pin.path,false,RELEASE_CAP)?;
 if b.mode()&0o100==0||b.len()==0{return Err("executable_mode")}
 let mut h=Sha256::new();let mut buf=[0u8;32768];let mut count=0u64;
 loop{let n=f.read(&mut buf).map_err(|_|"file_read")?;if n==0{break}count=count.checked_add(n as u64).ok_or("file_size")?;if count>b.len(){return Err("file_changed")}h.update(&buf[..n]);}
 if count!=b.len()||format!("{:x}",h.finalize())!=pin.sha256{return Err("executable_hash")}stable(&pin.path,&f,&b)
}
fn hash_source_pin(pin:&Pin)->R<()>{let raw=read_exact(&pin.path,false,SRC_CAP)?;if !digest_ok(&pin.sha256)||format!("{:x}",Sha256::digest(&raw))!=pin.sha256{return Err("dependency_hash")}Ok(())}
fn blob_sha1(bytes:&[u8])->String{let mut h=Context::new(&SHA1_FOR_LEGACY_USE_ONLY);h.update(format!("blob {}\0",bytes.len()).as_bytes());h.update(bytes);hex(h.finish().as_ref())}
fn policies(c:&str,w:&str)->bool{matches!(c,"baseline"|"one_get"|"initial404_cooldown10"|"cooldown10"|"one_get_cooldown5")&&matches!(w,"baseline"|"bounded_fifth")}
fn load_manifest(path:&Path,sha:&str)->R<Manifest>{
 if !digest_ok(sha){return Err("manifest_digest")}private_dir(path.parent().ok_or("manifest_path")?)?;
 let raw=read_exact(path,true,32*1024)?;
 if format!("{:x}",Sha256::digest(&raw))!=sha{return Err("manifest_changed")}
 let m:Manifest=serde_json::from_slice(&raw).map_err(|_|"manifest_invalid")?;
 if m.schema_version!=1||m.checkpoint!=CHECKPOINT||!policies(&m.cold_policy,&m.warm_policy)||!digest_ok(&m.service_run_sha256){return Err("manifest_scope")}Ok(m)
}
fn validate_config_metadata(path:&Path)->R<()>{
 let m=fs::symlink_metadata(path).map_err(|_|"config_missing")?;canonical(path)?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600||m.len()==0||m.len()>200_000{return Err("config_metadata")}Ok(())
}
fn config_dir(m:&Manifest)->PathBuf{m.home.join(".config/freezer-monitor")}
fn tail(path:&Path,max:u64)->R<Vec<u8>>{
 let(mut f,b)=owner_file(path,true,u64::MAX)?;let n=b.len().min(max);f.seek(SeekFrom::End(-(n as i64))).map_err(|_|"log_seek")?;
 let mut out=vec![];(&mut f).take(n).read_to_end(&mut out).map_err(|_|"log_read")?;if out.len()as u64!=n{return Err("log_changed")}
 // Do not require stable log timestamps (the existing worker may append);
 // do not display its contents. The opened inode must remain the same.
 let a=fs::symlink_metadata(path).map_err(|_|"log_changed")?;if (a.dev(),a.ino())!=(b.dev(),b.ino()){return Err("log_changed")}
 if n<b.len(){if let Some(pos)=out.iter().position(|v|*v==b'\n'){out.drain(..=pos);}else{return Err("log_boundary")}}
 Ok(out)
}
fn last_banner(raw:&[u8])->R<(String,String)>{
 let mut reuse=false;let mut cold=None;let mut warm="baseline";
 for line in raw.split(|v|*v==b'\n'){
  let Ok(s)=std::str::from_utf8(line)else{continue};
  if s.starts_with("HA_HLS_REUSE_ENABLED "){reuse=true;cold=None;warm="baseline";continue}
  if !reuse{continue}
  if let Some(s)=s.strip_prefix("HA_HLS_COLD_POLICY="){cold=s.split_ascii_whitespace().next();}
  if let Some(s)=s.strip_prefix("HA_HLS_WARM_POLICY="){warm=s.split_ascii_whitespace().next().ok_or("policy_banner_invalid")?}
 }
 let c=cold.ok_or("prior_policy_banner_unavailable")?;
 if !policies(c,warm){return Err("policy_banner_invalid")}Ok((c.to_owned(),warm.to_owned()))
}
fn read_prior_settings(m:&Manifest)->R<(String,String)>{
 let dir=config_dir(m);let paths=[dir.join("ha-shadow-worker.out"),dir.join("ha-shadow-worker.log")];
 let mut newest:Option<(i64,i64,(String,String))>=None;
 for p in &paths{
  let info=match fs::symlink_metadata(p){Ok(i)=>i,Err(e)if e.kind()==io::ErrorKind::NotFound=>continue,Err(_)=>return Err("prior_log_unavailable")};
  let raw=tail(p,LOG_TAIL)?;
  let policy=match last_banner(&raw){Ok(v)=>v,Err("prior_policy_banner_unavailable")=>continue,Err(e)=>return Err(e)};
  let at=(info.mtime(),info.mtime_nsec());
  if newest.as_ref().is_some_and(|old|(old.0,old.1)==at&&old.2!=policy){return Err("prior_policy_conflict")}
  if newest.as_ref().is_none_or(|old|at>(old.0,old.1)){newest=Some((at.0,at.1,policy))}
 }
 Ok(newest.ok_or("prior_policy_banner_unavailable")?.2)
}

fn prior_settings(m:&Manifest)->R<()>{if read_prior_settings(m)?!=(m.cold_policy.clone(),m.warm_policy.clone()){return Err("prior_policy_mismatch")}Ok(())}
fn fixed_env(command:&mut Command,m:&Manifest){command.env_clear().env("HOME",&m.home).env("PATH","/usr/bin:/bin").env("LC_ALL","C");}
fn wait_bounded(child:&mut Child,seconds:u64)->R<std::process::ExitStatus>{
 let until=Instant::now()+Duration::from_secs(seconds);
 loop{if let Some(s)=child.try_wait().map_err(|_|"command_wait")?{return Ok(s)}if Instant::now()>=until{let _=child.kill();let _=child.wait();return Err("command_timeout")}std::thread::sleep(Duration::from_millis(25));}
}
fn verify_source(m:&Manifest)->R<()>{
 reviewed_dir(&m.project)?;private_dir(&m.home)?;private_dir(&config_dir(m))?;
 for (path,want) in APP_FILES{let raw=read_exact(&m.project.join(path),false,SRC_CAP)?;if blob_sha1(&raw)!=want{return Err("checkpoint_blob_mismatch")}}
 for pin in [&m.python,&m.git,&m.ffmpeg,&m.ha_python]{hash_pin(pin)?}
 hash_source_pin(&m.ha_helper)?;
 // Fixed source uses these existing tools. No PATH override or added tool.
 let ha=m.home.join("projects/mi360-homeassistant");
 if Path::new("/usr/bin/python3").canonicalize().map_err(|_|"python_missing")?!=m.python.path||
    Path::new("/usr/bin/git").canonicalize().map_err(|_|"git_missing")?!=m.git.path||
    Path::new("/usr/bin/ffmpeg").canonicalize().map_err(|_|"ffmpeg_missing")?!=m.ffmpeg.path||
    ha.join("venv/bin/python").canonicalize().map_err(|_|"ha_python_missing")?!=m.ha_python.path||
    ha.join("tools/refresh_mi360_stream.py").canonicalize().map_err(|_|"ha_helper_missing")?!=m.ha_helper.path{return Err("dependency_path")}
 validate_config_metadata(&config_dir(m).join("ha-shadow.json"))?;
 // Git output is a fixed 40-hex commit, not a general log. Bound read and
 // time; independently verified exact approved source/dependency blobs above.
 let mut command=Command::new(&m.git.path);fixed_env(&mut command,m);
 command.current_dir(&m.project).args(["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
 let mut child=command.spawn().map_err(|_|"git_unavailable")?;
 let status=wait_bounded(&mut child,3)?;let mut bytes=vec![];
 child.stdout.take().ok_or("git_output")?.take(128).read_to_end(&mut bytes).map_err(|_|"git_output")?;
 if !status.success()||std::str::from_utf8(&bytes).ok().map(str::trim)!=Some(CHECKPOINT){return Err("checkpoint_head_mismatch")}
 prior_settings(m)
}
struct Locks{_restart:File,_watch:File}
fn acquire_lock(path:&Path)->R<File>{
 // Existing lock files are preserved; no unlink/recreate or force unlock.
 let parent=path.parent().ok_or("lock_path")?;private_dir(parent)?;
 let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|"lock_open")?;
 let b=f.metadata().map_err(|_|"lock_stat")?;
 let a=fs::symlink_metadata(path).map_err(|_|"lock_stat")?;if !b.is_file()||b.uid()!=uid()||b.nlink()!=1||b.mode()&0o7777!=0o600||stamp(&a)!=stamp(&b){return Err("lock_identity")}canonical(path)?;
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("lock_held")}Ok(f)
}
fn locks(dir:&Path)->R<Locks>{let a=acquire_lock(&dir.join("ha-shadow-restart.lock"))?;let b=acquire_lock(&dir.join("ha-shadow-watch.lock"))?;Ok(Locks{_restart:a,_watch:b})}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum ProcKind{Other,Exact,UnknownWatch}
fn classify(args:&[&[u8]],cwd_matches:bool,python:&Path)->ProcKind{
 use std::os::unix::ffi::OsStrExt;
 let has_watch=args.iter().any(|a|a.windows(b"ha_shadow_worker.py".len()).any(|w|w==b"ha_shadow_worker.py"))&&args.iter().any(|a|a.windows(5).any(|w|w==b"watch"));
 if !has_watch{return ProcKind::Other}
 if cwd_matches&&args.len()==4&&args[0]==python.as_os_str().as_bytes()&&args[1]==b"-B"&&args[2]==b"cloud/ha_shadow_worker.py"&&args[3]==b"watch"{ProcKind::Exact}else{ProcKind::UnknownWatch}
}
fn processes(m:&Manifest)->R<(usize,usize)>{
 let mut exact=0;let mut unknown=0;let mut count=0;
 for entry in fs::read_dir("/proc").map_err(|_|"process_inventory_unavailable")?{
  let e=entry.map_err(|_|"process_inventory_unavailable")?;if !e.file_name().to_string_lossy().bytes().all(|b|b.is_ascii_digit()){continue}
  count+=1;if count>4096{return Err("process_inventory_limit")}
  let meta=match e.metadata(){Ok(v)=>v,Err(err)if err.kind()==io::ErrorKind::NotFound=>continue,Err(_)=>return Err("process_inventory_unavailable")};if meta.uid()!=uid(){continue}
  let raw=match File::open(e.path().join("cmdline")){Ok(f)=>{let mut x=vec![];f.take(65537).read_to_end(&mut x).map_err(|_|"process_inventory_unavailable")?;x},Err(err)if err.kind()==io::ErrorKind::NotFound=>continue,Err(_)=>return Err("process_inventory_unavailable")};
  if raw.len()>65536{return Err("process_inventory_limit")}let args=raw.split(|b|*b==0).filter(|v|!v.is_empty()).collect::<Vec<_>>();
  let cwd=fs::read_link(e.path().join("cwd")).ok();
  match classify(&args,cwd.as_deref()==Some(&m.project),&m.python.path){ProcKind::Exact=>exact+=1,ProcKind::UnknownWatch=>unknown+=1,_=>{}}
 }
 Ok((exact,unknown))
}
fn last_upload_age(dir:&Path)->Option<u64>{
 let raw=tail(&dir.join("ha-shadow.jsonl"),256*1024).ok()?;let n=now().ok()?;
 raw.split(|b|*b==b'\n').filter_map(|line|serde_json::from_slice::<serde_json::Value>(line).ok()).filter(|v|v["status"]=="FRAME_STORED").filter_map(|v|v["captured_at"].as_u64()).filter(|v|*v>0&&*v<=n).max().map(|t|n-t)
}
fn health(m:&Manifest)->R<(usize,usize)>{
 let(exact,unknown)=processes(m)?;println!("Coldwatch process exact={exact} other_watch={unknown}");
 if let Some(age)=last_upload_age(&config_dir(m)){println!("Last successful upload age seconds={age}")}else{println!("Last successful upload not verified")}
 Ok((exact,unknown))
}
fn verify_service(m:&Manifest)->R<()>{
 // Existing Termux runit root only. This command never installs a service.
 let expected=Path::new("/data/data/com.termux/files/usr/var/service/coldwatch-capture");
 if m.service_dir!=expected||Path::new("/data/data/com.termux/files/usr/bin/sv").canonicalize().map_err(|_|"service_unavailable")?!=m.sv.path{return Err("service_scope")}
 hash_pin(&m.sv)?;
 reviewed_dir(&m.service_dir)?;
 let entry=Pin{path:m.service_dir.join("run"),sha256:m.service_run_sha256.clone()};hash_pin(&entry)?;
 Ok(())
}
fn start_service(m:&Manifest)->R<()>{
 verify_source(m)?;verify_service(m)?;
 let (exact,unknown)=health(m)?;
 if exact==1&&unknown==0{println!("Already running; no new worker started");return Ok(())}
 if exact!=0||unknown!=0{return Err("other_capture_process")}
 {let _held=locks(&config_dir(m))?;if processes(m)?!=(0,0){return Err("other_capture_process")}}
 // Idempotent request to separately owner-reviewed existing runit service.
 // Persistent process stays under runit, never Bridge subprocess group.
 let mut cmd=Command::new(&m.sv.path);cmd.env_clear().arg("up").arg(&m.service_dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
 let mut child=cmd.spawn().map_err(|_|"service_unavailable")?;if !wait_bounded(&mut child,4)?.success(){return Err("service_start_rejected")}
 let until=Instant::now()+Duration::from_secs(8);
 loop{let(exact,unknown)=processes(m)?;if exact==1&&unknown==0{println!("One reviewed capture worker started; new upload not yet verified");return Ok(())}
  if exact>1||unknown>0{return Err("other_capture_process")}if Instant::now()>=until{return Err("start_not_verified")}std::thread::sleep(Duration::from_millis(200));}
}
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release)}
fn serve(m:&Manifest,bootstrap:bool)->R<()>{
 verify_source(m)?;if !bootstrap{verify_service(m)?;}let _held=locks(&config_dir(m))?;if processes(m)?!=(0,0){return Err("other_capture_process")}
 unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);}
 let mut command=Command::new(&m.python.path);fixed_env(&mut command,m);command.current_dir(&m.project).args(["-B","cloud/ha_shadow_worker.py","watch"])
  .env("FREEZER_HLS_REUSE","1").env("FREEZER_HLS_COLD_POLICY",&m.cold_policy).env("FREEZER_HLS_WARM_POLICY",&m.warm_policy)
  .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
 // Graceful parent-death signal; neither an arbitrary detached daemon nor
 // a Bridge ToolRequest. If supervisor exits, child requested to close lease.
 let parent=std::process::id();
 unsafe{command.pre_exec(move||{if libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGTERM)!=0||libc::getppid()!=parent as i32{return Err(io::Error::last_os_error())}Ok(())});}
 let mut child=command.spawn().map_err(|_|"worker_spawn_failed")?;
 println!("Coldwatch supervised capture started");
 let mut sent=false;
 loop{if let Some(status)=child.try_wait().map_err(|_|"worker_wait")?{if !status.success(){return Err("worker_exited")}return Ok(())}
  if STOP.load(Ordering::Acquire)&&!sent{let _=unsafe{libc::kill(child.id()as i32,libc::SIGTERM)};sent=true;println!("Coldwatch graceful stop requested");}
  // Continue holding both locks until the actual child exits. Do not force
  // kill a camera owner if external STOP is still pending.
  std::thread::sleep(Duration::from_millis(200));
 }
}

fn bootstrap_pin(path:&Path,exe:bool)->R<Pin>{
 let p=path.canonicalize().map_err(|_|"bootstrap_dependency_unavailable")?;
 let(mut f,b)=owner_file(&p,false,if exe{RELEASE_CAP}else{SRC_CAP})?;
 if exe&&b.mode()&0o100==0{return Err("executable_mode")}
 let mut h=Sha256::new();let mut buf=[0u8;32768];let mut count=0u64;
 loop{let n=f.read(&mut buf).map_err(|_|"file_read")?;if n==0{break}count+=n as u64;if count>b.len(){return Err("file_changed")}h.update(&buf[..n]);}
 if count!=b.len(){return Err("file_changed")}stable(&p,&f,&b)?;
 Ok(Pin{path:p,sha256:format!("{:x}",h.finalize())})
}
fn bootstrap_stage(path:&Path)->R<()>{
 private_dir(path.parent().ok_or("manifest_path")?)?;
 let home=PathBuf::from("/root");let ha=home.join("projects/mi360-homeassistant");
 let mut m=Manifest{schema_version:1,checkpoint:CHECKPOINT.into(),home:home.clone(),project:home.join("projects/cw-vendor-action-diagnostics-20261223"),
 python:bootstrap_pin(Path::new("/usr/bin/python3"),true)?,git:bootstrap_pin(Path::new("/usr/bin/git"),true)?,ffmpeg:bootstrap_pin(Path::new("/usr/bin/ffmpeg"),true)?,
 ha_python:bootstrap_pin(&ha.join("venv/bin/python"),true)?,ha_helper:bootstrap_pin(&ha.join("tools/refresh_mi360_stream.py"),false)?,
 // Native service ownership/entry is validated independently in Termux.
 sv:Pin{path:"/data/data/com.termux/files/usr/bin/sv".into(),sha256:"0".repeat(64)},
 service_dir:"/data/data/com.termux/files/usr/var/service/coldwatch-capture".into(),service_run_sha256:"0".repeat(64),cold_policy:"baseline".into(),warm_policy:"baseline".into()};
 let (c,w)=read_prior_settings(&m)?;m.cold_policy=c;m.warm_policy=w;verify_source(&m)?;
 let(exact,unknown)=health(&m)?;if exact!=0||unknown!=0{return Err("capture_already_present_or_unknown")}
 {let _locks=locks(&config_dir(&m))?;if processes(&m)?!=(0,0){return Err("capture_already_present_or_unknown")}}
 let bytes=serde_json::to_vec(&m).map_err(|_|"manifest_encode")?;
 let sha=format!("{:x}",Sha256::digest(&bytes));
 // The private manifest is preparation only. The native owner-review step
 // binds exact digest before publishing the service run entry.
 match fs::symlink_metadata(path){Ok(_)=>{if read_exact(path,true,32*1024)?!=bytes{return Err("existing_manifest_conflict")}},Err(e)if e.kind()==io::ErrorKind::NotFound=>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|_|"manifest_create")?;
 use std::io::Write;f.write_all(&bytes).and_then(|_|f.sync_all()).map_err(|_|"manifest_write")?;File::open(path.parent().ok_or("manifest_path")?).and_then(|f|f.sync_all()).map_err(|_|"manifest_sync")?;
 },Err(_)=>return Err("manifest_path")}
 println!("Prepared exact source {}; settings cold={} warm={}",CHECKPOINT,m.cold_policy,m.warm_policy);
 println!("MANIFEST_SHA={sha}");Ok(())
}
fn run()->R<()>{let a=std::env::args().skip(1).collect::<Vec<_>>();if a.len()==2&&a[0]=="prepare-bootstrap"{return bootstrap_stage(Path::new(&a[1]))}if a.len()!=3{return Err("usage_health_start_service_serve_manifest_sha")}
 let m=load_manifest(Path::new(&a[1]),&a[2])?;
 match a[0].as_str(){"health"=>{verify_source(&m)?;health(&m)?;Ok(())},"start-service"=>start_service(&m),"serve"=>serve(&m,false),"serve-bootstrap"=>{if m.service_run_sha256!="0".repeat(64){return Err("bootstrap_manifest_scope")}serve(&m,true)},_=>Err("unsupported_operation")}
}
fn main(){if let Err(e)=run(){eprintln!("Coldwatch maintenance refused: {e}");std::process::exit(2)}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn policy_parser_requires_explicit_prior_banner(){
  assert!(last_banner(b"HA_HLS_COLD_POLICY=baseline\n").is_err());
  assert_eq!(last_banner(b"HA_HLS_REUSE_ENABLED max_age_seconds=200\nHA_HLS_COLD_POLICY=one_get max_gets=1\nHA_HLS_WARM_POLICY=bounded_fifth max_age_seconds=100\n").unwrap(),("one_get".into(),"bounded_fifth".into()));
  assert_eq!(last_banner(b"HA_HLS_REUSE_ENABLED max_age_seconds=200\nHA_HLS_COLD_POLICY=one_get max_gets=1\nHA_HLS_WARM_POLICY=bounded_fifth max_age_seconds=100\nHA_HLS_REUSE_ENABLED max_age_seconds=100\nHA_HLS_COLD_POLICY=baseline max_gets=2\n").unwrap(),("baseline".into(),"baseline".into()));
  assert!(last_banner(b"HA_HLS_REUSE_ENABLED x\nHA_HLS_COLD_POLICY=bad\n").is_err());
 }
 #[test]fn exact_process_or_unknown_refuses_duplicate(){
  let p=Path::new("/usr/bin/python3.11");
  assert_eq!(classify(&[b"/usr/bin/python3.11",b"-B",b"cloud/ha_shadow_worker.py",b"watch"],true,p),ProcKind::Exact);
  assert_eq!(classify(&[b"/usr/bin/python3.11",b"-B",b"cloud/ha_shadow_worker.py",b"watch"],false,p),ProcKind::UnknownWatch);
  assert_eq!(classify(&[b"bash",b"-lc",b"python3 -B cloud/ha_shadow_worker.py watch"],false,p),ProcKind::UnknownWatch);
  assert_eq!(classify(&[b"/usr/bin/python3.11",b"other.py",b"watch"],true,p),ProcKind::Other);
 }
 #[test]fn git_blob_hash_known_and_two_locks_block_second(){
  assert_eq!(blob_sha1(b"test\n"),"9daeafb9864cf43055ae93beb0afd6c7d144bfa4");
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("coldwatch-maint-fixture-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let held=locks(&root).unwrap();assert!(locks(&root).is_err());drop(held);assert!(locks(&root).is_ok());
  fs::remove_file(root.join("ha-shadow-watch.lock")).unwrap();std::os::unix::fs::symlink(root.join("ha-shadow-restart.lock"),root.join("ha-shadow-watch.lock")).unwrap();assert!(locks(&root).is_err());
 }
}
