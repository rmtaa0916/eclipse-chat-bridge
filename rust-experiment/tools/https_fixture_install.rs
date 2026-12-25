//! Owner-local bootstrap for a separate temporary HTTPS fixture.
//! Uses existing Debian Rust toolchain, Git, Cargo cache and optional existing
//! native Termux cloudflared. Never accesses production Bridge state or tunnels.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,Seek,SeekFrom,BufRead,BufReader},os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::{Child,Command,Stdio},sync::{atomic::{AtomicBool,Ordering},mpsc},thread,time::{Instant,Duration}};
unsafe extern "C"{fn geteuid()->u32;fn signal(sig:i32,handler:usize)->usize;}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="e8b8503136c1f3e329aec25ae1a173d899718c7d";
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const STATE:&str="/root/.local/state/eclipse-https-fixture-20261225";
const SOURCE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
const PORT:u16=8766;
const CLOUDFLARED:&str="/data/data/com.termux/files/usr/bin/cloudflared";
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:i32){STOP.store(true,Ordering::Release);}
fn uid()->u32{unsafe{geteuid()}}
fn run(c:&mut Command,label:&str)->Result<(),String>{
 let status=c.status().map_err(|e|format!("{label}: {:?}",e.kind()))?;
 if status.success(){Ok(())}else{Err(format!("{label} refused ({status})"))}
}
fn capture(c:&mut Command,label:&str)->Result<String,String>{
 let out=c.output().map_err(|e|format!("{label}: {:?}",e.kind()))?;
 if !out.status.success()||out.stdout.len()>8192{return Err(format!("{label} stopped safely"))}
 String::from_utf8(out.stdout).map(|s|s.trim().into()).map_err(|_|format!("{label} invalid output"))
}
fn canonical_dir(p:&Path)->Result<(),String>{
 if !p.is_dir()||p.canonicalize().map_err(|_|"Existing directory unavailable")?!=p{return Err("Existing directory unavailable or replaced".into())}
 Ok(())
}
fn private_dir(p:&Path)->Result<(),String>{
 canonical_dir(p)?;let m=fs::symlink_metadata(p).map_err(|_|"Private directory unavailable")?;
 if m.uid()!=uid()||m.mode()&0o777!=0o700{return Err("Private directory mode or owner refused".into())}Ok(())
}
fn private_file(p:&Path,max:u64)->Result<fs::Metadata,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"Private file unavailable")?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=uid()||m.mode()&0o077!=0||m.len()>max||p.canonicalize().map_err(|_|"Private file refused")?!=p{return Err("Private file identity refused".into())}
 Ok(m)
}
fn read_private(p:&Path,max:u64)->Result<Vec<u8>,String>{
 let m=private_file(p,max)?;
 let f=OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(p).map_err(|_|"Private file open refused")?;
 let a=f.metadata().map_err(|_|"Private descriptor refused")?;
 if (m.dev(),m.ino(),m.len(),m.mode())!=(a.dev(),a.ino(),a.len(),a.mode()){return Err("Private file changed".into())}
 let mut bytes=Vec::new();f.take(max+1).read_to_end(&mut bytes).map_err(|_|"Private file read refused")?;
 let b=private_file(p,max)?;if bytes.len() as u64!=m.len()||(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec())!=(b.dev(),b.ino(),b.len(),b.mtime(),b.mtime_nsec()){return Err("Private file changed".into())}Ok(bytes)
}
fn digest(p:&Path)->Result<String,String>{
 let value=capture(Command::new("/usr/bin/sha256sum").arg(p),"SHA-256")?;
 let h=value.split_whitespace().next().ok_or("Invalid digest")?;
 if h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Invalid digest".into())}Ok(h.into())
}
fn clipboard(text:&str){
 let helper=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
 if helper.is_file(){if let Ok(mut child)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
  if let Some(mut input)=child.stdin.take(){let _=input.write_all(text.as_bytes());}
  let deadline=Instant::now()+Duration::from_secs(2);loop{match child.try_wait(){Ok(Some(_))=>break,Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(40)),_=>{let _=child.kill();let _=child.wait();break}}}
 }}
}
fn write_new(p:&Path,data:&[u8],mode:u32)->Result<(),String>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(SAFE_OPEN).open(p).map_err(|_|"New private file refused")?;
 f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"New private file sync refused".into())
}
fn sync_dir(p:&Path)->Result<(),String>{File::open(p).and_then(|f|f.sync_all()).map_err(|_|"Private directory sync refused".into())}
fn executable_mode(mode:u32)->bool{mode&0o7777==0o700}
fn metadata_difference(a:&fs::Metadata,b:&fs::Metadata)->Vec<&'static str>{
 let mut fields=Vec::new();
 if a.dev()!=b.dev(){fields.push("dev")} if a.ino()!=b.ino(){fields.push("ino")}
 if a.len()!=b.len(){fields.push("len")} if a.mode()!=b.mode(){fields.push("mode")}
 if a.uid()!=b.uid(){fields.push("uid")} if a.gid()!=b.gid(){fields.push("gid")}
 if a.nlink()!=b.nlink(){fields.push("nlink")}
 if a.mtime()!=b.mtime(){fields.push("mtime")} if a.mtime_nsec()!=b.mtime_nsec(){fields.push("mtime_ns")}
 if a.ctime()!=b.ctime(){fields.push("ctime")} if a.ctime_nsec()!=b.ctime_nsec(){fields.push("ctime_ns")}
 fields
}
fn exact_exec_identity(path:&fs::Metadata,fd:&fs::Metadata)->Result<(),String>{
 if !path.is_file()||!fd.is_file()||path.uid()!=uid()||fd.uid()!=uid()||path.nlink()!=1||fd.nlink()!=1||!executable_mode(path.mode())||!executable_mode(fd.mode()){
  return Err(format!("Staged executable identity/mode refused: path={:04o}, descriptor={:04o}",path.mode()&0o7777,fd.mode()&0o7777))
 }
 let difference=metadata_difference(path,fd);if !difference.is_empty(){return Err(format!("Staged executable path/descriptor differs: {}",difference.join(",")))}
 Ok(())
}
fn verify_exec_stable(before:&fs::Metadata,after:&fs::Metadata,fd:&fs::Metadata,fd_after:&fs::Metadata)->Result<(),String>{
 exact_exec_identity(before,fd)?;exact_exec_identity(after,fd_after)?;
 let changed=metadata_difference(fd,fd_after);
 if !changed.is_empty(){return Err(format!("Staged executable pinned descriptor changed during SHA-256: {}",changed.join(",")))}
 let path_changed=metadata_difference(before,after);
 if !path_changed.is_empty(){return Err(format!("Staged executable path replaced/changed: {}",path_changed.join(",")))}
 Ok(())
}
fn pinned_digest(file:&mut File,len:u64)->Result<String,String>{
 file.seek(SeekFrom::Start(0)).map_err(|_|"Pinned executable seek failed")?;
 // The cloned descriptor is sent as stdin, not reopened through its path
 // or /proc/self/fd. Both FDs refer to the same open file description.
 let clone=file.try_clone().map_err(|_|"Pinned executable duplication refused")?;
 let value=capture(Command::new("/usr/bin/sha256sum").arg("-").stdin(Stdio::from(clone)),"Pinned executable SHA-256")?;
 let h=value.split_whitespace().next().ok_or("Invalid pinned digest")?;
 if h.len()!=64||!h.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Invalid pinned digest".into())}
 let pos=file.stream_position().map_err(|_|"Pinned executable read position unavailable")?;
 if pos!=len{return Err(format!("Pinned executable byte count mismatch: {pos}/{len}"))}
 Ok(h.into())
}
/// Owner-private 0700 avoids PRoot fake_id0 temporarily adding owner
/// read/write permission and restoring it, which changes inode ctime.
/// No metadata exception: path and descriptor identities must match.
fn verified_exec_digest(p:&Path)->Result<String,String>{
 let observed=fs::symlink_metadata(p).map_err(|_|"Staged executable unavailable")?;
 if !executable_mode(observed.mode()){return Err(format!("Staged executable mode refused: path={:04o}; expected owner-private 0700",observed.mode()&0o7777))}
 let before=private_file(p,256*1024*1024)?;
 let mut file=OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(p).map_err(|_|"Staged executable descriptor refused")?;
 let fd=file.metadata().map_err(|_|"Staged executable descriptor unavailable")?;
 exact_exec_identity(&before,&fd)?;
 let hash=pinned_digest(&mut file,fd.len())?;
 let after=private_file(p,256*1024*1024)?;let fd_after=file.metadata().map_err(|_|"Staged executable descriptor unavailable after hashing")?;
 verify_exec_stable(&before,&after,&fd,&fd_after)?;
 Ok(hash)
}
fn source_metadata(p:&Path)->Result<fs::Metadata,String>{
 let m=fs::symlink_metadata(p).map_err(|_|"Candidate source unavailable")?;
 // Cargo can hardlink its trusted build artifact to target/debug/deps.
 // It may have read/execute permission for others, never group/world
 // write or special mode bits; owner read/write/execute already set.
 if !m.is_file()||m.uid()!=uid()||m.nlink()==0||m.mode()&0o700!=0o700||m.mode()&0o7022!=0||m.len()>256*1024*1024||p.canonicalize().map_err(|_|"Candidate source canonical path refused")?!=p{
  return Err(format!("Candidate source identity/mode refused: {:04o}",m.mode()&0o7777))
 }Ok(m)
}
fn source_stable(p:&Path,file:&File,baseline:&fs::Metadata)->Result<(),String>{
 let after=source_metadata(p)?;let fd=file.metadata().map_err(|_|"Candidate source descriptor unavailable")?;
 for (label,other) in [("path",&after),("descriptor",&fd)]{
  let changed=metadata_difference(baseline,other);
  if !changed.is_empty(){return Err(format!("Candidate source {label} changed: {}",changed.join(",")))}
 }Ok(())
}
fn stage_binary(source:&Path,dest:&Path)->Result<(),String>{
 let baseline=source_metadata(source)?;
 let mut input=OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(source).map_err(|_|"Candidate source descriptor refused")?;
 source_stable(source,&input,&baseline)?;
 let expected=pinned_digest(&mut input,baseline.len())?;
 source_stable(source,&input,&baseline)?;
 if dest.exists(){
  if verified_exec_digest(dest)?!=expected{return Err("Existing staged binary differs; no overwrite".into())}
  source_stable(source,&input,&baseline)?;
  return Ok(())
 }
 input.seek(SeekFrom::Start(0)).map_err(|_|"Candidate source seek refused")?;
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o700).custom_flags(SAFE_OPEN).open(dest).map_err(|_|"Release binary refused")?;
 let copied=io::copy(&mut input,&mut f).map_err(|_|"Release binary copy refused")?;
 f.sync_all().map_err(|_|"Release binary sync refused")?;drop(f);
 if copied!=baseline.len(){return Err("Candidate source copy length mismatch".into())}
 source_stable(source,&input,&baseline)?;
 if verified_exec_digest(dest)?!=expected{return Err("Candidate binary digest mismatch".into())}Ok(())
}

fn valid_epoch(s:&str)->bool{(1..=48).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn valid_key(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s.bytes().any(|b|b!=b'0')}
fn build(state:&Path)->Result<PathBuf,String>{
 let trial=Path::new(TRIAL);let existing=trial.join("repo");let target=trial.join("target");let cache=trial.join("cargo-home");let tool=Path::new(TOOL);
 for p in [trial,existing.as_path(),target.as_path(),cache.as_path(),tool]{canonical_dir(p)?;}
 if !existing.join(".git").is_dir(){return Err("Existing isolated checkout unavailable".into())}
 let repo=state.join(format!("candidate-{}",&EXACT[..12]));
 let git=|p:&Path|{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(p);c};
 if !repo.exists(){
  // Fetch exact object into the existing isolated trial repository. No checkout,
  // production tree, launcher, or worker binary is changed.
  run(git(&existing).args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"Exact HTTPS candidate fetch")?;
  run(git(&existing).args(["worktree","add","--detach"]).arg(&repo).arg(EXACT),"Isolated HTTPS worktree")?;
 }
 canonical_dir(&repo)?;
 if capture(git(&repo).args(["rev-parse","HEAD"]),"HTTPS candidate HEAD")?!=EXACT||!capture(git(&repo).args(["status","--porcelain","--untracked-files=no"]),"HTTPS tracked status")?.is_empty(){return Err("Exact candidate source refused".into())}
 let tc=tool.join("rustup/toolchains");canonical_dir(&tc)?;
 let candidates=fs::read_dir(&tc).map_err(|_|"Toolchain inventory unavailable")?.filter_map(|e|e.ok().map(|x|x.path().join("bin"))).filter(|p|p.join("cargo").is_file()&&p.join("rustc").is_file()&&p.join("rustdoc").is_file()).collect::<Vec<_>>();
 if candidates.len()!=1{return Err("Exactly one existing complete Rust toolchain required".into())}
 let bin=&candidates[0];let inherited=env::var_os("PATH").unwrap_or_default();
 let path=env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&inherited))).map_err(|_|"Invalid existing PATH")?;
 let cargo=||{let mut c=Command::new(bin.join("cargo"));c.current_dir(repo.join("rust-experiment")).env("RUSTUP_HOME",tool.join("rustup")).env("CARGO_HOME",&cache).env("PATH",&path).env("RUSTC",bin.join("rustc")).env("RUSTDOC",bin.join("rustdoc")).env("CARGO_NET_OFFLINE","true").env("CARGO_TARGET_DIR",&target).env("CARGO_BUILD_JOBS","2").env("CARGO_INCREMENTAL","0").env("CARGO_PROFILE_DEV_DEBUG","0").stdin(Stdio::null());c};
 println!("Checking isolated HTTPS fixture using existing offline Rust dependencies.");
 run(cargo().args(["test","--locked","--offline","--bin","https_fixture_gateway"]),"Native tablet fixture checks")?;
 run(cargo().args(["build","--locked","--offline","--bin","https_fixture_gateway"]),"Native HTTPS build")?;
 let release=state.join(format!("release-{}",&EXACT[..12]));
 if !release.exists(){fs::DirBuilder::new().mode(0o700).create(&release).map_err(|_|"Private release directory refused")?;}
 private_dir(&release)?;
 let dest=release.join("https_fixture_gateway");stage_binary(&target.join("debug/https_fixture_gateway"),&dest)?;
 let hash=verified_exec_digest(&dest)?;let manifest=release.join("manifest.txt");let expected=format!("source={EXACT}\nsha256={hash}\n");
 if manifest.exists(){if read_private(&manifest,4096)?!=expected.as_bytes(){return Err("Fixture release manifest differs".into())}}else{write_new(&manifest,expected.as_bytes(),0o600)?;}
 sync_dir(&release)?;Ok(dest)
}
struct OwnedChild(Child);
impl Drop for OwnedChild{fn drop(&mut self){if matches!(self.0.try_wait(),Ok(None)){let _=self.0.kill();let _=self.0.wait();}}}
fn tunnel_url(line:&str)->Option<String>{
 for word in line.split_whitespace(){
  let word=word.trim_matches(|c:char|matches!(c,'|'|'"'|'\''|','|';'|'(' |')'));
  let host=word.strip_prefix("https://").and_then(|s|s.strip_suffix(".trycloudflare.com"));
  if let Some(h)=host{if (1..=128).contains(&h.len())&&h.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'){return Some(word.to_owned())}}
 }
 None
}
fn inspect_public(trial:&Path)->Result<String,String>{
 let bytes=read_private(&trial.join("enrollment.json"),4096)?;
 let text=std::str::from_utf8(&bytes).map_err(|_|"Enrollment metadata unavailable")?;
 let prefix="\"server_public_key\":\"";
 let (_,rest)=text.split_once(prefix).ok_or("Enrollment public key unavailable")?;
 let (key,_)=rest.split_once('"').ok_or("Enrollment public key invalid")?;
 if !valid_key(key){return Err("Enrollment public key invalid".into())}Ok(key.to_owned())
}
fn reader<R:Read+Send+'static>(r:R,sender:mpsc::SyncSender<String>){
 thread::spawn(move||{
  let mut input=BufReader::new(r);let mut line=Vec::new();
  loop{
   line.clear();
   // Only retain one bounded line. Trusted cloudflared diagnostics are not
   // persisted or sent; extract only a valid public Quick Tunnel URL.
   let result=(&mut input).take(4096).read_until(b'\n',&mut line);
   match result{Ok(0)|Err(_)=>break,Ok(_)=>{if let Ok(t)=std::str::from_utf8(&line){if let Some(url)=tunnel_url(t){let _=sender.try_send(url);}}}}
  }
 });
}
fn go()->Result<(),String>{
 let a:Vec<_>=env::args().skip(1).collect();
 if a.len()!=3||a[0]!="start"||!io::stdin().is_terminal()||!io::stdout().is_terminal()||!valid_epoch(&a[1])||!valid_key(&a[2]){return Err("Usage: start EPOCH CLIENT_PUBLIC_HEX (owner-local terminal only)".into())}
 let state=Path::new(STATE);if !state.exists(){fs::DirBuilder::new().mode(0o700).create(state).map_err(|_|"Private state creation refused")?;}private_dir(state)?;
 let trials=state.join("trials");if !trials.exists(){fs::DirBuilder::new().mode(0o700).create(&trials).map_err(|_|"Private trial root refused")?;}private_dir(&trials)?;
 let trial=trials.join(&a[1]);if trial.exists(){return Err("Trial epoch already used; no replay or overwrite".into())}
 let dest=build(state)?;
 // Recheck exact staged digest immediately before execution.
 let _=verified_exec_digest(&dest)?;
 unsafe{signal(2,stop as *const () as usize);signal(15,stop as *const () as usize);}
 let mut gateway=OwnedChild(Command::new(&dest).arg("serve").arg(&trial).arg(&a[1]).arg(&a[2]).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().map_err(|_|"Isolated gateway start refused")?);
 let deadline=Instant::now()+Duration::from_secs(10);let public=loop{
  if STOP.load(Ordering::Acquire){return Err("Owner stopped trial".into())}
  if gateway.0.try_wait().map_err(|_|"Gateway unavailable")?.is_some(){return Err("Isolated gateway stopped before enrollment".into())}
  if let Ok(k)=inspect_public(&trial){break k}
  if Instant::now()>=deadline{return Err("Isolated gateway startup timed out".into())}
  thread::sleep(Duration::from_millis(100));
 };
 // Do not reuse or stop any existing tunnel. Try to launch a new native
 // Termux cloudflared child, using an isolated HOME. A PRoot Android linker
 // incompatibility is not a reason to install another package.
 let (tx,rx)=mpsc::sync_channel(4);
 let command=Path::new(CLOUDFLARED);
 let mut tunnel=if command.is_file(){
  match Command::new(command).env("HOME",&trial).env("XDG_CONFIG_HOME",&trial).args(["tunnel","--url",&format!("http://127.0.0.1:{PORT}")]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn(){
   Ok(mut c)=>{if let Some(r)=c.stdout.take(){reader(r,tx.clone())}if let Some(r)=c.stderr.take(){reader(r,tx.clone())}Some(OwnedChild(c))},Err(_)=>None
  }
 }else{None};
 drop(tx);let until=Instant::now()+Duration::from_secs(30);let mut announced=false;let mut fallback=false;
 while !STOP.load(Ordering::Acquire){
  if let Some(status)=gateway.0.try_wait().map_err(|_|"Gateway status refused")?{println!("Isolated gateway exited ({status}); stopping only our new tunnel.");break}
  if !announced{
   if let Ok(url)=rx.try_recv(){
    let report=format!("ECLIPSE_HTTPS_FIXTURE_READY\nURL: {url}\nEpoch: {}\nServer public key: {public}\nScope: registered-git-version\nTrial expires automatically after 15 minutes.\n",a[1]);print!("{report}");clipboard(&report);announced=true;
   }
  }
  let stopped=if let Some(c)=&mut tunnel{c.0.try_wait().map_err(|_|"Tunnel status refused")?.is_some()}else{true};
  if !announced&&!fallback&&(stopped||Instant::now()>=until){
   // Only stop the child started by this helper if it failed to announce.
   tunnel=None;fallback=true;
   let report=format!("ECLIPSE_HTTPS_FIXTURE_LOCAL_READY\nEpoch: {}\nServer public key: {public}\nOpen a separate native Termux session, run:\ncloudflared tunnel --url http://127.0.0.1:{PORT}\nPaste its temporary HTTPS URL. Leave this session running during trial.\n",a[1]);print!("{report}");clipboard(&report);
  }
  if announced&&stopped{println!("Our new tunnel stopped; isolated gateway remains until owner stops it or trial expires.");announced=false;fallback=false;tunnel=None;}
  thread::sleep(Duration::from_millis(100));
 }
 drop(tunnel);drop(gateway);
 println!("Isolated HTTPS trial stopped. Existing probe and production Bridge unchanged.");Ok(())
}
fn main(){if let Err(e)=go(){let report=format!("HTTPS_FIXTURE_STOPPED\n{e}\nExisting probe and production Bridge unchanged.\n");eprint!("{report}");clipboard(&report);std::process::exit(2)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn only_plain_temporary_hostname_is_accepted(){
  assert_eq!(tunnel_url("INF | https://small-test.trycloudflare.com |"),Some("https://small-test.trycloudflare.com".into()));
  for s in ["http://small.trycloudflare.com","https://other.example.com","https://small.trycloudflare.com/secret","https://small.trycloudflare.com?token=x","https://a.b.trycloudflare.com","https://user@small.trycloudflare.com"]{assert_eq!(tunnel_url(s),None)}
 }
 #[test]fn public_scope_is_strict(){assert!(valid_epoch("eclipse-https-20261225-a1"));assert!(!valid_epoch("../escape"));assert!(valid_key(&"aa".repeat(32)));assert!(!valid_key(&"00".repeat(32)));assert!(!valid_key(&"AA".repeat(32)));}
 #[test]fn private_staged_binary_mode_and_complete_hash(){
  let p=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-https-installer-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&p).unwrap();let source=p.join("source");let dest=p.join("dest");
  write_new(&source,b"abc",0o755).unwrap();stage_binary(&source,&dest).unwrap();assert_eq!(verified_exec_digest(&dest).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert_eq!(fs::metadata(&dest).unwrap().mode()&0o777,0o700);fs::write(&dest,b"tampered").unwrap();assert!(stage_binary(&source,&dest).is_err());fs::remove_dir_all(p).unwrap();
 }
}
