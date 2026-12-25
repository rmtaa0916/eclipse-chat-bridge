//! Owner-local explicit HTTPS adapter activation and separate transport start.
//! Never run automatically. No legacy restart or unreviewed rollback.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,BufRead,Seek,SeekFrom},os::fd::AsRawFd,os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::{Child,Command,Stdio},time::{Instant,Duration}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;fn geteuid()->u32;fn kill(pid:i32,sig:i32)->i32;}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="07b809dff0bcf1be482eac5f234f835bc93aad57";
const PRIOR:&str="951a1a48cedbec8c7b6c20eb939bf59c493aeaa3";
const STATE:&str="/root/.local/state/eclipse-https-adapter-staging-20261225";
const CUT:&str="/root/.local/state/rust-production-cutover-20261224-1934";
const WORK:&str="/root/.local/state/rust-background-worker-production-62aad0f";
const LEGACY:&str="/root/.local/state/eclipse-chat-bridge";
const HIST:&str="/root/.local/state/rust-stage-history-rehearsal-production-final-62aad0f/history-rehearsal.sqlite";
const EPOCH:&str="rust-background-production-62aad0f";
const OLD_BIN:&str="/root/projects/eclipse-rust-background-read-d96eb67/rust-experiment/target/debug/production_bridge_visual";
const STAGED:[&str;7]=["production_bridge_visual","production_background_worker","production_registered_release_check","production_registered_enroll","https_ingress_server","tunnel_discovery_stage","https_owner_setup"];
const OLD_LAUNCH:&str=r#"#!/bin/bash
set -euo pipefail
C=/root/.local/state/rust-production-cutover-20261224-1934
B=/root/projects/eclipse-rust-background-read-d96eb67/rust-experiment/target/debug/production_bridge_visual
W=/root/.local/state/rust-background-worker-production-62aad0f
O=/root/.local/state/eclipse-chat-bridge
H=/root/.local/state/rust-stage-history-rehearsal-production-final-62aad0f/history-rehearsal.sqlite
HASH=$(sha256sum "$H"|cut -d' ' -f1)
M=$(sha256sum "$C/fence-manifest.json"|cut -d' ' -f1)
test -f "$O/legacy-launch.lock"
exec 9<>"$O/legacy-launch.lock"
if flock -n 9; then
 flock -u 9; exec 9>&-
 exec "$B" resume "$W" "$C/routes.json" "$C/roots.json" "$H" "$HASH" rust-background-production-62aad0f /root/.local/state/rust-stage-auth "$C/fence-manifest.json" "$M" "$C/rust-production-profiles-main" "$C/standing-policy.json"
else
 exec 9>&-
 exec "$B" status-watch "$W" "$C/routes.json" "$C/roots.json" "$H" "$HASH" rust-background-production-62aad0f "$C/standing-policy.json"
fi
"#;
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
fn acquire_idle_lock()->Result<File,String>{
 let path=Path::new(LEGACY).join("legacy-launch.lock");
 let m=private_file(&path,4096)?;
 let file=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(&path).map_err(|_|"Legacy lock open refused")?;
 let a=file.metadata().map_err(|_|"Legacy lock descriptor unavailable")?;
 if (m.dev(),m.ino())!=(a.dev(),a.ino()){return Err("Legacy lock replaced".into())}
 let until=Instant::now()+Duration::from_secs(120);let mut told=false;
 loop{
  if unsafe{flock(file.as_raw_fd(),2|4)}==0{
   let live=private_file(&path,4096)?;if (live.dev(),live.ino())!=(a.dev(),a.ino()){return Err("Legacy lock replaced".into())}return Ok(file)
  }
  if io::Error::last_os_error().kind()!=io::ErrorKind::WouldBlock{return Err("Legacy lock refused".into())}
  if !told{println!("Candidate ready. Stop the existing Bridge worker safely in its original Termux session (Ctrl+C). Waiting at most two minutes. Do not start Python.");told=true;}
  if Instant::now()>until{return Err("Existing worker still owns the lock; launcher unchanged".into())}
  std::thread::sleep(Duration::from_millis(400));
 }
}
fn replace_launch(c:&Path,path:&Path,expected:&[u8],replacement:&[u8])->Result<(),String>{
 if read_private(path,16384)?!=expected{return Err("Launcher does not match the exact reviewed prior version".into())}
 let temporary=c.join(format!("bridge-launch.registered-tmp-{}",std::process::id()));
 write_new(&temporary,replacement,0o700)?;
 if let Err(e)=run(Command::new("/bin/bash").arg("-n").arg(&temporary),"Launcher syntax"){let _=fs::remove_file(&temporary);return Err(e)}
 if read_private(path,16384)?!=expected{let _=fs::remove_file(&temporary);return Err("Launcher changed concurrently".into())}
 fs::rename(&temporary,path).map_err(|_|"Atomic launcher switch refused")?;
 sync_dir(c)
}
fn check_drained(release:&Path,mode:&str)->Result<(),String>{
 let cut=Path::new(CUT);let hash=digest(Path::new(HIST))?;
 run(Command::new(release.join("production_registered_release_check")).arg(mode).arg(WORK).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(HIST).arg(hash).arg(EPOCH),"Drained receipt check")
}

fn release()->PathBuf{Path::new(STATE).join(format!("release-{}-owner700",&EXACT[..12]))}
fn owner()->PathBuf{Path::new(STATE).join("owner-config")}
fn ingress()->PathBuf{owner().join("rust-https-ingress-owner")}
fn prior()->PathBuf{Path::new(CUT).join(format!("registered-release-{}-owner700",&PRIOR[..12]))}
fn verify_staged(release:&Path)->Result<(),String>{
 private_dir(release)?;let mut expected=format!("source={EXACT}\n");
 for n in STAGED{expected.push_str(&format!("{n}={}\n",verified_exec_digest(&release.join(n))?));}
 if read_private(&release.join("manifest.txt"),8192)?!=expected.as_bytes(){return Err("Prepared release manifest changed".into())}Ok(())
}
fn verify_prior(release:&Path)->Result<(),String>{
 private_dir(release)?;let mut expected=format!("source={PRIOR}\n");
 for n in ["production_bridge_visual","production_registered_enroll","production_registered_release_check"]{expected.push_str(&format!("{n}={}\n",verified_exec_digest(&release.join(n))?));}
 if read_private(&release.join("release-manifest.txt"),4096)?!=expected.as_bytes(){return Err("Prior production release manifest differs".into())}Ok(())
}
fn old_launcher()->Result<String,String>{
 if OLD_LAUNCH.matches(OLD_BIN).count()!=1{return Err("Original launcher template changed".into())}
 Ok(OLD_LAUNCH.replace(OLD_BIN,prior().join("production_bridge_visual").to_str().ok_or("Prior launcher path refused")?))
}
fn new_launcher()->Result<String,String>{
 let old=old_launcher()?;let old_bin=prior().join("production_bridge_visual");let new_bin=release().join("production_bridge_visual");
 let changed=old.replace(old_bin.to_str().ok_or("Old binary path")?,new_bin.to_str().ok_or("New binary path")?);
 if changed.matches("exec \"$B\" resume ").count()!=1{return Err("Resume launcher template changed".into())}
 let path=ingress();let path=path.to_str().ok_or("Direct root path")?;
 if !path.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'/'|b'-'|b'_'|b'.')){return Err("Direct root path refused".into())}
 let mut out=String::new();
 for line in changed.lines(){out.push_str(line);if line.contains("exec \"$B\" resume "){out.push_str(&format!(" \"{path}\""));}out.push('\n');}
 Ok(out)
}
fn registry_bytes()->Result<Vec<u8>,String>{
 private_dir(&owner())?;private_dir(&ingress())?;
 let raw=read_private(&ingress().join("owner.json"),8192)?;
 let text=std::str::from_utf8(&raw).map_err(|_|"Owner scope refused")?;
 let registry=Path::new(CUT).join("rust-production-profiles-main/registered-recipes.json");
 let hash=digest(&registry)?;
 if !text.contains(&format!("\"registry_digest\":\"{hash}\"")){return Err("Owner HTTPS scope no longer matches existing registered registry".into())}
 let _=read_private(&owner().join("discovery.json"),8192)?;
 read_private(&registry,65536)
}
fn consent(message:&str)->Result<(),String>{
 println!("{message}");print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
 let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Terminal unavailable")?;
 if line.trim_end_matches(['\r','\n'])!="ACTIVATE HTTPS ADAPTER"{return Err("Cancelled; existing worker unchanged".into())}Ok(())
}
fn activate()->Result<(),String>{
 let cut=Path::new(CUT);private_dir(cut)?;
 let old=old_launcher()?;let new=new_launcher()?;let launcher=cut.join("bridge-launch.sh");
 let existing=read_private(&launcher,16384)?;
 let candidate=release();verify_staged(&candidate)?;
 if existing==new.as_bytes(){println!("Exact adapter launcher already installed. Run BRIDGE to resume; no changes made.");return Ok(())}
 if existing!=old.as_bytes(){return Err("Existing launcher differs from exact reviewed prior version; no change".into())}
 verify_prior(&prior())?;let registry=registry_bytes()?;
 let enroll=candidate.join("production_registered_enroll");
 run(Command::new(enroll).arg("preflight").arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(cut.join("rust-production-profiles-main")),"Existing exact registry preflight")?;
 consent("Reviewed restricted Git-version HTTPS adapter. Existing registry, history, Docs fallback and legacy fence retained. Type ACTIVATE HTTPS ADAPTER to install the exact tested worker; Enter cancels.")?;
 let fence=acquire_idle_lock()?;
 check_drained(&candidate,"activate")?;
 verify_prior(&prior())?;verify_staged(&candidate)?;
 if registry_bytes()?!=registry{return Err("Existing registry or scope changed; launcher unchanged".into())}
 let backup=cut.join(format!("bridge-launch.before-https-{}.sh",&EXACT[..12]));
 if backup.exists(){if read_private(&backup,16384)?!=old.as_bytes(){return Err("Prior launcher backup differs".into())}}else{write_new(&backup,old.as_bytes(),0o700)?;sync_dir(cut)?;}
 replace_launch(cut,&launcher,old.as_bytes(),new.as_bytes())?;drop(fence);
 let report="HTTPS_ADAPTER_WORKER_INSTALLED\nExact launcher installed, existing worker ledger/registry and Docs fallback retained. Starting animated BRIDGE. Start transport in a separate Termux session only after dashboard is ready.\n";
 print!("{report}");clipboard(report);
 run(Command::new("/bin/bash").arg(&launcher),"Live HTTPS-capable worker launcher")
}
struct ChildGuard(Child);
impl Drop for ChildGuard{fn drop(&mut self){
 if matches!(self.0.try_wait(),Ok(None)){unsafe{kill(self.0.id() as i32,15)};let end=Instant::now()+Duration::from_secs(2);
  while Instant::now()<end&&matches!(self.0.try_wait(),Ok(None)){std::thread::sleep(Duration::from_millis(50));}
  if matches!(self.0.try_wait(),Ok(None)){let _=self.0.kill();}
 }let _=self.0.wait();
}}
fn active_worker_lock()->Result<(),String>{
 let path=Path::new(LEGACY).join("legacy-launch.lock");let m=private_file(&path,4096)?;
 let file=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(path).map_err(|_|"Legacy lock unavailable")?;
 let fd=file.metadata().map_err(|_|"Legacy lock unavailable")?;
 if (m.dev(),m.ino())!=(fd.dev(),fd.ino()){return Err("Legacy lock identity changed".into())}
 if unsafe{flock(file.as_raw_fd(),2|4)}==0{return Err("No active worker owns the reviewed lock; start BRIDGE first".into())}
 if io::Error::last_os_error().kind()!=io::ErrorKind::WouldBlock{return Err("Worker lock status unavailable".into())}Ok(())
}
fn transport()->Result<(),String>{
 let cut=Path::new(CUT);let candidate=release();verify_staged(&candidate)?;let _=registry_bytes()?;
 if read_private(&cut.join("bridge-launch.sh"),16384)?!=new_launcher()?.as_bytes(){return Err("Exact reviewed HTTPS-capable worker launcher not installed".into())}
 active_worker_lock()?;
 let history=digest(Path::new(HIST))?;
 let mut gateway=ChildGuard(Command::new(candidate.join("https_ingress_server")).arg("serve").arg(ingress()).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(WORK).arg(HIST).arg(history).arg(EPOCH).arg(cut.join("rust-production-profiles-main")).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().map_err(|_|"Local ingress start refused")?);
 let until=Instant::now()+Duration::from_secs(5);
 loop{
  if gateway.0.try_wait().map_err(|_|"Gateway unavailable")?.is_some(){return Err("Local ingress stopped before tunnel start".into())}
  if let Ok(mut conn)=std::net::TcpStream::connect_timeout(&"127.0.0.1:8767".parse().map_err(|_|"Loopback address")?,Duration::from_millis(250)){
   conn.set_read_timeout(Some(Duration::from_millis(500))).ok();
   if conn.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").is_ok(){
    let mut response=String::new();let _=conn.take(4096).read_to_string(&mut response);
    if response.starts_with("HTTP/1.1 200")&&response.contains("eclipse-https-ingress"){break}
   }
  }
  if Instant::now()>=until{return Err("Local ingress did not become ready".into())}std::thread::sleep(Duration::from_millis(100));
 }
 println!("Local ingress is ready. The supervisor now asks for explicit START STAGE TUNNEL consent and verifies the signed challenge. The animated BRIDGE remains in its other session.");
 let result=run(Command::new(candidate.join("tunnel_discovery_stage")).arg("serve").arg(owner().join("discovery.json")),"Owned tunnel/discovery supervisor");
 drop(gateway);println!("Own HTTPS transport stopped. Existing Docs Bridge remains running.");result
}
fn go()->Result<(),String>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
 let a:Vec<_>=env::args().skip(1).collect();
 match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){["activate"]=>activate(),["transport"]=>transport(),_=>Err("activate | transport (separate owner-local sessions; no action taken)".into())}
}
fn main(){if let Err(e)=go(){let report=format!("HTTPS_ADAPTER_STOPPED\n{e}\nNo automatic rollback, Python restart or unrelated tunnel stop. Inspect exact launcher before resuming.\n");eprint!("{report}");clipboard(&report);std::process::exit(2)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn exact_launcher_only_binary_and_resume_arg_change(){
  let old=old_launcher().unwrap();let new=new_launcher().unwrap();
  assert!(old.contains("registered-release-951a1a48cedb-owner700"));
  assert!(new.contains(&format!("release-{}-owner700",&EXACT[..12])));
  let old_lines:Vec<_>=old.lines().collect();let new_lines:Vec<_>=new.lines().collect();assert_eq!(old_lines.len(),new_lines.len());
  let mut changed=0;
  for (a,b) in old_lines.iter().zip(new_lines.iter()){
   if a!=b{changed+=1;assert!(a.starts_with("B=")||a.contains("exec \"$B\" resume "));if a.contains(" resume "){assert!(b.ends_with(&format!(" \"{}\"",ingress().display())));}}
  }
  assert_eq!(changed,2);assert!(new.contains("legacy-launch.lock"));assert!(new.contains("standing-policy.json"));
 }
}
