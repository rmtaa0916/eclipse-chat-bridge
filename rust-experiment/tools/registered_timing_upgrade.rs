//! Owner-local, pinned source upgrade for the existing Eclipse Rust worker.
//! No live state migration beyond the candidate's own guarded runtime; no
//! legacy restart, permission changes, remote enrollment, or unreviewed code.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,Seek,SeekFrom},os::fd::AsRawFd,os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,},path::Path,process::{Command,Stdio},time::{Instant,Duration}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;fn geteuid()->u32;}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="0501308e8c761ade02e6cb0b3d4aecde23f2d17a";
const PRIOR:&str="dc763a4640694a6a5483fe92f7bde93fec8d2169";
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const CUT:&str="/root/.local/state/rust-production-cutover-20261224-1934";
const WORK:&str="/root/.local/state/rust-background-worker-production-62aad0f";
const LEGACY:&str="/root/.local/state/eclipse-chat-bridge";
const HIST:&str="/root/.local/state/rust-stage-history-rehearsal-production-final-62aad0f/history-rehearsal.sqlite";
const EPOCH:&str="rust-background-production-62aad0f";
const OLD_BIN:&str="/root/projects/eclipse-rust-background-read-d96eb67/rust-experiment/target/debug/production_bridge_visual";
const SOURCE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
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
fn release_inventory(release:&Path,source:&str)->Result<String,String>{
 private_dir(release)?;let mut value=format!("source={source}\n");
 for name in ["production_bridge_visual","production_registered_enroll","production_registered_release_check"]{
  let p=release.join(name);
  value.push_str(&format!("{name}={}\n",verified_exec_digest(&p)?));
 }
 Ok(value)
}
fn verify_release(release:&Path,source:&str)->Result<(),String>{
 let current=release_inventory(release,source)?;
 if read_private(&release.join("release-manifest.txt"),4096)?!=current.as_bytes(){return Err("Installed candidate binary identity changed".into())}
 Ok(())
}
fn build(release:&Path)->Result<(),String>{
 let trial=Path::new(TRIAL);let repo=trial.join("repo");let target=trial.join("target");let cache=trial.join("cargo-home");let tool=Path::new(TOOL);
 for p in [trial,repo.as_path(),target.as_path(),cache.as_path(),tool]{canonical_dir(p)?;}
 if !repo.join(".git").is_dir()||!repo.join("rust-experiment/Cargo.lock").is_file(){return Err("Prior isolated checkout unavailable".into())}
 let git=||{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(&repo);c};
 let head=capture(git().args(["rev-parse","HEAD"]),"isolated prior HEAD")?;
 if head!=PRIOR&&head!=EXACT{return Err("Unknown isolated checkout; no changes".into())}
 if !capture(git().args(["status","--porcelain","--untracked-files=no"]),"isolated tracked status")?.is_empty(){return Err("Isolated tracked files changed; no checkout modified".into())}
 if head!=EXACT{
  run(git().args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"candidate fetch")?;
  run(git().args(["checkout","--detach",EXACT]),"candidate checkout")?;
 }
 if capture(git().args(["rev-parse","HEAD"]),"candidate HEAD")?!=EXACT||!capture(git().args(["status","--porcelain","--untracked-files=no"]),"candidate tracked status")?.is_empty(){return Err("Exact source checkout refused".into())}
 let toolchains=tool.join("rustup/toolchains");canonical_dir(&toolchains)?;
 let mut candidates=Vec::new();
 for e in fs::read_dir(&toolchains).map_err(|_|"Existing toolchain inventory unavailable")?{
  let p=e.map_err(|_|"Existing toolchain inventory refused")?.path().join("bin");
  if p.join("cargo").is_file()&&p.join("rustc").is_file()&&p.join("rustdoc").is_file(){candidates.push(p);}
 }
 if candidates.len()!=1{return Err("Exactly one existing complete Rust toolchain required".into())}
 let bin=candidates.pop().unwrap();let inherited=env::var_os("PATH").unwrap_or_default();
 let path=env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&inherited))).map_err(|_|"Invalid existing PATH")?;
 let mut cmd=Command::new(bin.join("cargo"));
 cmd.current_dir(repo.join("rust-experiment")).env("RUSTUP_HOME",tool.join("rustup")).env("CARGO_HOME",&cache).env("PATH",path)
 .env("RUSTC",bin.join("rustc")).env("RUSTDOC",bin.join("rustdoc")).env("CARGO_NET_OFFLINE","true").env("CARGO_TARGET_DIR",&target).env("CARGO_BUILD_JOBS","2").env("CARGO_INCREMENTAL","0").env("CARGO_PROFILE_DEV_DEBUG","0")
 .args(["build","--locked","--offline","--bin","production_bridge_visual","--bin","production_registered_enroll","--bin","production_registered_release_check"]).stdin(Stdio::null());
 println!("Compiling exact candidate in isolated cache. Existing live worker remains untouched.");
 run(&mut cmd,"isolated Cargo build")?;
 if !release.exists(){fs::DirBuilder::new().mode(0o700).create(release).map_err(|_|"Private release directory refused")?;}
 private_dir(release)?;
 for name in ["production_bridge_visual","production_registered_enroll","production_registered_release_check"]{stage_binary(&target.join("debug").join(name),&release.join(name))?;}
 let manifest=release.join("release-manifest.txt");let inventory=release_inventory(release,EXACT)?;
 if manifest.exists(){if read_private(&manifest,4096)?!=inventory.as_bytes(){return Err("Staged release inventory changed".into())}}else{write_new(&manifest,inventory.as_bytes(),0o600)?;}
 sync_dir(release)?;verify_release(release,EXACT)?;
 Ok(())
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
fn release_path(cut:&Path,source:&str)->std::path::PathBuf{
 cut.join(format!("registered-release-{}-owner700",&source[..12]))
}
fn launcher_for(release:&Path)->Result<String,String>{
 let candidate=release.join("production_bridge_visual");
 if OLD_LAUNCH.matches(OLD_BIN).count()!=1{return Err("Unexpected original launcher template".into())}
 Ok(OLD_LAUNCH.replace(OLD_BIN,candidate.to_str().ok_or("Candidate path")?))
}
fn classify_incident(release:&Path)->Result<(),String>{
 let cut=Path::new(CUT);let history=digest(Path::new(HIST))?;let manifest=cut.join("fence-manifest.json");let fence=digest(&manifest)?;
 run(Command::new(release.join("production_registered_release_check")).arg("reconcile-prepermit-incident").arg(WORK).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(HIST).arg(history).arg(EPOCH).arg(manifest).arg(fence).arg(cut.join("rust-production-profiles-main")),"Exact owner-reviewed no-execution classification")
}
fn go()->Result<(),String>{
 let a:Vec<String>=env::args().skip(1).collect();
 if !io::stdin().is_terminal()||!io::stdout().is_terminal()||a.as_slice()!=["activate"]{return Err("Usage: activate (owner terminal only). Rollback to a pre-classification worker is not supported.".into())}
 let cut=Path::new(CUT);private_dir(cut)?;
 let release=release_path(cut,EXACT);let old_release=release_path(cut,PRIOR);
 let launcher=cut.join("bridge-launch.sh");let backup=cut.join(format!("bridge-launch.before-timing-{}.sh",&EXACT[..12]));
 let old=launcher_for(&old_release)?;let new=launcher_for(&release)?;
 let existing=read_private(&launcher,16384)?;
 if existing==new.as_bytes(){verify_release(&release,EXACT)?;println!("Exact candidate already installed. Run BRIDGE to resume; no changes made.");return Ok(())}
 if existing!=old.as_bytes(){return Err("Existing launcher differs from exact known registered release; no modification".into())}
 verify_release(&old_release,PRIOR)?;
 let routes=cut.join("routes.json");let roots=cut.join("roots.json");let profiles=cut.join("rust-production-profiles-main");
 let registry=profiles.join("registered-recipes.json");let registry_bytes=read_private(&registry,65536)?;
 if registry_bytes.is_empty(){return Err("Existing registered recipe registry unavailable".into())}
 build(&release)?;
 let enroll=release.join("production_registered_enroll");
 run(Command::new(&enroll).arg("preflight").arg(&routes).arg(&roots).arg(&profiles),"Existing production profile preflight")?;
 // Never call enrollment. Preserve the exact owner-defined registry bytes.
 if read_private(&registry,65536)?!=registry_bytes{return Err("Existing registry changed during preparation".into())}
 let mut fence=acquire_idle_lock()?;
 if check_drained(&release,"activate").is_err(){
  // The reconciliation binary itself acquires the genuine DrainGuard and
  // Interlock. Avoid deadlocking on our advisory idle check. Reacquire and
  // revalidate all durable state before any launcher change.
  drop(fence);
  classify_incident(&release)?;
  fence=acquire_idle_lock()?;
  check_drained(&release,"activate")?;
 }
 verify_release(&old_release,PRIOR)?;verify_release(&release,EXACT)?;
 if read_private(&registry,65536)?!=registry_bytes{return Err("Existing registry changed; launcher unchanged".into())}
 if backup.exists(){if read_private(&backup,16384)?!=old.as_bytes(){return Err("Prior launcher backup differs".into())}}else{write_new(&backup,old.as_bytes(),0o700)?;sync_dir(cut)?;}
 replace_launch(cut,&launcher,old.as_bytes(),new.as_bytes())?;
 drop(fence);
 println!("Exact candidate launcher installed; registry and history retained. Prior binary is retained for inspection, not rollback. Starting the same reviewed production worker.");
 clipboard("REGISTERED_TIMING_RELEASE_INSTALLED\nExact launcher installed; registry and durable history retained. Starting worker.\n");
 run(Command::new("/bin/bash").arg(&launcher),"Live candidate launcher")
}
fn main(){if let Err(e)=go(){let report=format!("REGISTERED_RELEASE_STOPPED\n{e}\nNo automatic rollback or Python restart. Prior binary and durable history retained; inspect exact launcher before resuming.\n");eprint!("{report}");clipboard(&report);std::process::exit(2)}}

#[cfg(test)]mod tests{
 use super::*;
 use std::os::unix::fs::PermissionsExt;
 fn fixture()->std::path::PathBuf{
  use std::sync::atomic::{AtomicUsize,Ordering};static N:AtomicUsize=AtomicUsize::new(0);
  let p=std::env::temp_dir().canonicalize().unwrap().join(format!("registered-release-helper-{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed)));
  fs::DirBuilder::new().mode(0o700).create(&p).unwrap();p
 }
 #[test]fn pinned_hash_checks_every_byte_and_rejects_mode_and_symlinks(){
  let dir=fixture();let p=dir.join("binary");write_new(&p,b"abc",0o700).unwrap();
  assert_eq!(verified_exec_digest(&p).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  let link=dir.join("link");std::os::unix::fs::symlink(&p,&link).unwrap();assert!(verified_exec_digest(&link).is_err());assert!(OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(&link).is_err());
  fs::set_permissions(&p,fs::Permissions::from_mode(0o750)).unwrap();assert!(verified_exec_digest(&p).is_err());
  fs::remove_dir_all(dir).unwrap();
 }
 #[test]fn stable_pinned_descriptor_rejects_mutation_and_path_replacement(){
  let dir=fixture();let p=dir.join("binary");write_new(&p,b"abc",0o700).unwrap();
  let before=private_file(&p,1024).unwrap();let mut f=File::open(&p).unwrap();let fd=f.metadata().unwrap();
  assert_eq!(pinned_digest(&mut f,3).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  fs::write(&p,b"abcd").unwrap();
  let after=private_file(&p,1024).unwrap();let changed=f.metadata().unwrap();
  assert!(verify_exec_stable(&before,&after,&fd,&changed).unwrap_err().contains("len"));
  let before=private_file(&p,1024).unwrap();let fd=f.metadata().unwrap();
  fs::rename(&p,dir.join("retired")).unwrap();write_new(&p,b"abcd",0o700).unwrap();
  let replaced=private_file(&p,1024).unwrap();let fd_after=f.metadata().unwrap();
  assert!(verify_exec_stable(&before,&replaced,&fd,&fd_after).is_err());
  fs::remove_dir_all(dir).unwrap();
 }
 #[test]fn owner700_copy_and_retry_keep_full_identity_stable(){
  let dir=fixture();let source=dir.join("source");let dest=dir.join("dest");let prior=dir.join("prior-0500");write_new(&source,b"exact bytes",0o755).unwrap();
  write_new(&prior,b"old staged copy",0o700).unwrap();fs::set_permissions(&prior,fs::Permissions::from_mode(0o500)).unwrap();
  assert!(stage_binary(&source,&prior).is_err());assert_eq!(fs::metadata(&prior).unwrap().mode()&0o7777,0o500);assert_eq!(fs::read(&prior).unwrap(),b"old staged copy");
  stage_binary(&source,&dest).unwrap();let before=fs::symlink_metadata(&dest).unwrap();let h=verified_exec_digest(&dest).unwrap();stage_binary(&source,&dest).unwrap();
  let after=fs::symlink_metadata(&dest).unwrap();assert!(metadata_difference(&before,&after).is_empty());
  assert_eq!(after.mode()&0o7777,0o700);assert_eq!(h,verified_exec_digest(&dest).unwrap());
  fs::write(&dest,b"tampered").unwrap();assert!(stage_binary(&source,&dest).is_err());
  fs::remove_dir_all(dir).unwrap();
 }
 #[test]fn exact_registered_launcher_transition_only_changes_binary_path(){
  let cut=Path::new(CUT);let old=release_path(cut,PRIOR);let new=release_path(cut,EXACT);
  let expected=OLD_LAUNCH.replace(OLD_BIN,old.join("production_bridge_visual").to_str().unwrap());
  assert_eq!(launcher_for(&old).unwrap(),expected);
  assert_eq!(launcher_for(&old).unwrap().replace(old.to_str().unwrap(),new.to_str().unwrap()),launcher_for(&new).unwrap());
  assert!(old.ends_with("registered-release-dc763a464069-owner700"));
  assert!(launcher_for(&new).unwrap().contains("legacy-launch.lock"));
  assert!(launcher_for(&new).unwrap().contains("standing-policy.json"));
 }
 #[test]fn modes_do_not_expand_owner_authority(){for m in [0o700,0o100700]{assert!(executable_mode(m));}for m in [0o500,0o100500,0o400,0o600,0o755,0o505,0o710,0o4500,0o2700,0o1700]{assert!(!executable_mode(m));}}
}
