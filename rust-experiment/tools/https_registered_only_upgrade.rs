//! Owner-local staged encrypted HTTPS parity & continuous lifecycle, guarded cutover.
//! Existing v1 enrollment and execution approval boundaries are not modified.
//! Never run automatically. No legacy restart or unreviewed rollback.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,BufRead,Seek,SeekFrom},os::fd::AsRawFd,os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf},process::{Child,Command,Stdio},time::{Instant,Duration}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;fn geteuid()->u32;fn kill(pid:i32,sig:i32)->i32;}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="837097d5c7e3329891b203a5e0a0190cb5507e75";
const PRIOR:&str="42d70fd64c5770659b13f7da6e4746f4f7cb9be9";
const PROBE_PATH:&str="rust-experiment/tools/continuous_lifecycle_preflight.rs";
const PROBE_SHA:&str="0a6342f78541276df32be51333934839e63db9c379169467057cc41e22fec1c3";
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const SOURCE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
const STATE:&str="/root/.local/state/eclipse-https-adapter-staging-20261225";
const CUT:&str="/root/.local/state/rust-production-cutover-20261224-1934";
const WORK:&str="/root/.local/state/rust-background-worker-production-62aad0f";
const LEGACY:&str="/root/.local/state/eclipse-chat-bridge";
const HIST:&str="/root/.local/state/rust-stage-history-rehearsal-production-final-62aad0f/history-rehearsal.sqlite";
const EPOCH:&str="rust-background-production-62aad0f";
const OLD_BIN:&str="/root/projects/eclipse-rust-background-read-d96eb67/rust-experiment/target/debug/production_bridge_visual";
const PRIOR_STAGED:[&str;7]=["production_bridge_visual","production_background_worker","production_registered_release_check","production_registered_enroll","https_ingress_server","tunnel_discovery_stage","https_owner_setup"];
const STAGED:[&str;10]=["production_bridge_visual","production_background_worker","production_registered_release_check","production_registered_enroll","https_ingress_server","tunnel_discovery_stage","https_owner_setup","https_parity_owner","https_ingress_client","production_bridge"];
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
// Bound local synthetic gate diagnostics. No live request or OAuth data is
// passed to these cargo tests. Require an actual nonzero test count.
fn test_pass_count(text:&str)->usize{
 text.lines().filter_map(|line|{
  let rest=line.trim().strip_prefix("test result: ok. ")?;
  rest.split_whitespace().next()?.parse::<usize>().ok()
 }).sum()
}
fn clip_tail(s:&str,max:usize)->&str{
 let mut i=s.len().saturating_sub(max);while !s.is_char_boundary(i){i+=1} &s[i..]
}
fn run_gate(c:&mut Command,label:&str,min_passed:usize)->Result<(),String>{
 let out=c.output().map_err(|e|format!("{label}: {:?}",e.kind()))?;
 let stdout=String::from_utf8_lossy(&out.stdout);let stderr=String::from_utf8_lossy(&out.stderr);
 if out.stdout.len()>128*1024||out.stderr.len()>128*1024{return Err(format!("{label}: synthetic output exceeds bounded report; no activation"))}
 print!("{stdout}");eprint!("{stderr}");
 if !out.status.success()||test_pass_count(&stdout)<min_passed{
  return Err(format!("{label}: exact tablet synthetic gate FAILED ({}). No capability bypass; existing production unchanged.\n{}\n{}",out.status,clip_tail(&stdout,4000),clip_tail(&stderr,2000)))
 }
 println!("{label}: verified {} tests",test_pass_count(&stdout));Ok(())
}
fn probe_pass(text:&str)->bool{
 text.lines().filter(|l|*l=="PREFLIGHT=PASS").count()==1&&text.lines().any(|l|l=="production_unchanged=true")&&!text.lines().any(|l|l.contains("FAIL"))
}
struct ProbeFixture{path:PathBuf,dev:u64,ino:u64}
impl Drop for ProbeFixture{fn drop(&mut self){if let Ok(m)=fs::symlink_metadata(&self.path){if m.is_dir()&&(m.dev(),m.ino())==(self.dev,self.ino){let _=fs::remove_dir_all(&self.path);}}}}
fn lifecycle_probe(repo:&Path,state:&Path,rustc:&Path)->Result<(),String>{
 let source=repo.join(PROBE_PATH);
 if source.canonicalize().map_err(|_|"Pinned lifecycle preflight source unavailable")?!=source||digest(&source)?!=PROBE_SHA{return Err("Exact lifecycle preflight source hash mismatch; no activation".into())}
 let root=state.join(format!("parity-lifecycle-probe-{}",std::process::id()));
 fs::DirBuilder::new().mode(0o700).create(&root).map_err(|_|"Private lifecycle probe workdir refused")?;private_dir(&root)?;
 let m=fs::symlink_metadata(&root).map_err(|_|"Lifecycle probe directory identity unavailable")?;
 let fixture=ProbeFixture{path:root,dev:m.dev(),ino:m.ino()};
 let bin=fixture.path.join("probe");run(Command::new(rustc).args(["--edition=2024","-D","warnings","-O"]).arg(&source).arg("-o").arg(&bin),"Exact standalone lifecycle capability probe build")?;
 fs::set_permissions(&bin,fs::Permissions::from_mode(0o700)).map_err(|_|"Private lifecycle probe executable refused")?;
 let _=verified_exec_digest(&bin)?;
 if digest(&source)?!=PROBE_SHA{return Err("Lifecycle probe source changed during compilation".into())}
 let out=Command::new(&bin).arg(&fixture.path).stdin(Stdio::null()).output().map_err(|e|format!("Lifecycle probe launch refused: {:?}",e.kind()))?;
 if out.stdout.len()>8192||out.stderr.len()>2048{return Err("Lifecycle probe output exceeds bounded diagnostic; no activation".into())}
 let report=String::from_utf8_lossy(&out.stdout);let detail=String::from_utf8_lossy(&out.stderr);
 if !out.status.success()||!probe_pass(&report){return Err(format!("Required tablet PRoot lifecycle capability gate FAILED ({}); no activation.\n{report}{detail}",out.status))}
 print!("{report}");println!("Exact standalone lifecycle and kernel gate passed. Existing worker, tunnel and OAuth files untouched.");Ok(())
}
fn build(state:&Path)->Result<PathBuf,String>{
 let trial=Path::new(TRIAL);let existing=trial.join("repo");let target=trial.join("target");let cache=trial.join("cargo-home");let tool=Path::new(TOOL);
 for p in [trial,existing.as_path(),target.as_path(),cache.as_path(),tool]{canonical_dir(p)?;}
 if !existing.join(".git").is_dir(){return Err("Existing isolated checkout unavailable".into())}
 let repo=state.join(format!("registered-only-candidate-{}",&EXACT[..12]));
 let git=|p:&Path|{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(p);c};
 if !repo.exists(){
  run(git(&existing).args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"Exact registered-only encrypted transport candidate fetch")?;
  run(git(&existing).args(["worktree","add","--detach"]).arg(&repo).arg(EXACT),"Private registered-only encrypted transport worktree")?;
 }
 canonical_dir(&repo)?;
 let clean=||->Result<(),String>{if capture(git(&repo).args(["rev-parse","HEAD"]),"Candidate HEAD")?!=EXACT||!capture(git(&repo).args(["status","--porcelain","--untracked-files=no"]),"Candidate tracked status")?.is_empty(){return Err("Exact registered-only encrypted transport source refused".into())}Ok(())};
 clean()?;
 let tc=tool.join("rustup/toolchains");canonical_dir(&tc)?;
 let candidates=fs::read_dir(&tc).map_err(|_|"Existing toolchain unavailable")?.filter_map(|e|e.ok().map(|x|x.path().join("bin"))).filter(|p|p.join("cargo").is_file()&&p.join("rustc").is_file()&&p.join("rustdoc").is_file()).collect::<Vec<_>>();
 if candidates.len()!=1{return Err("Exactly one complete existing Rust toolchain required".into())}
 let bin=&candidates[0];let inherited=env::var_os("PATH").unwrap_or_default();
 let path=env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&inherited))).map_err(|_|"Existing PATH refused")?;
 let cargo=||{let mut c=Command::new(bin.join("cargo"));c.current_dir(repo.join("rust-experiment")).env("RUSTUP_HOME",tool.join("rustup")).env("CARGO_HOME",&cache).env("PATH",&path).env("RUSTC",bin.join("rustc")).env("RUSTDOC",bin.join("rustdoc")).env("CARGO_NET_OFFLINE","true").env("CARGO_TARGET_DIR",&target).env("CARGO_BUILD_JOBS","2").env("CARGO_INCREMENTAL","0").env("CARGO_PROFILE_DEV_DEBUG","0").stdin(Stdio::null());c};
 let lock=repo.join("rust-experiment/Cargo.lock");let lock_hash=digest(&lock)?;
 let registry_src=cache.join("registry/src");
 let parser_cached=fs::read_dir(&registry_src).ok().is_some_and(|mut entries|entries.any(|e|e.ok().is_some_and(|x|x.path().join("httparse-1.10.1/Cargo.toml").is_file())));
 if !parser_cached{
  println!("The pinned parser is not cached. Fetching only locked ARM64 dependencies, reusing all existing cached packages.");
  let output=capture(Command::new(bin.join("rustc")).arg("-vV"),"Existing Rust host")?;
  let target_line=output.lines().find_map(|v|v.strip_prefix("host: ")).ok_or("Rust host unavailable")?;
  if target_line!="aarch64-unknown-linux-gnu"{return Err("Unexpected tablet Rust host".into())}
  run(cargo().env("CARGO_NET_OFFLINE","false").args(["fetch","--locked","--target",target_line]),"Locked parser dependency fetch")?;
 }
 if digest(&lock)?!=lock_hash{return Err("Cargo.lock changed; no setup".into())}
 // This kernel capability gate and the complete actual registered-only parity
 // fixture must both pass on the owner's real PRoot host before any stop.
 lifecycle_probe(&repo,state,&bin.join("rustc"))?;
 println!("Running exact synthetic encrypted registered-only parity, existing owner authority, receipt, OAuth recovery and continuous tunnel checks on this tablet.");
 for (filter,min,label) in [
  ("encrypted_registered_only_exact_dispatch_and_negative_actions",1,"Restricted encrypted Git dispatch, negative broad requests and exact one-use receipts"),
  ("https_ingress_crypto::tests",5,"Authenticated encryption, tamper, expiry, replay and session bounds"),
  ("direct_registered_manual_and_standing_selectors_use_existing_exact_registry",1,"Existing exact registered owner authority"),
  ("https_and_docs_share_exact_registered_approval_permit_and_receipt",1,"Existing direct/Docs one-permit receipt and drain invariants"),
  ("status_reader_proves_exact_state_while_exclusive_worker_lock_is_held",1,"Existing lock-free exact status"),
  ("auth::tests",11,"Shared OAuth rotation and recovery with synthetic credentials"),
  ("tunnel_",1,"Continuous tunnel ownership, renewal and discovery checks"),
 ]{run_gate(cargo().args(["test","--locked","--offline","--lib",filter]).args(["--","--test-threads=1"]),label,min)?;}
 let mut build=cargo();build.args(["build","--locked","--offline"]);for name in STAGED{build.arg("--bin").arg(name);}
 run(&mut build,"Exact staged binary build")?;
 if digest(&lock)?!=lock_hash{return Err("Cargo.lock changed; no setup".into())}clean()?;
 let release=state.join(format!("release-{}-owner700",&EXACT[..12]));if !release.exists(){fs::DirBuilder::new().mode(0o700).create(&release).map_err(|_|"Private release refused")?;}private_dir(&release)?;
 let mut manifest=format!("source={EXACT}\n");
 for name in STAGED{let dest=release.join(name);stage_binary(&target.join("debug").join(name),&dest)?;manifest.push_str(&format!("{name}={}\n",verified_exec_digest(&dest)?))}
 let p=release.join("manifest.txt");if p.exists(){if read_private(&p,8192)?!=manifest.as_bytes(){return Err("Staged release manifest differs".into())}}else{write_new(&p,manifest.as_bytes(),0o600)?;}
 sync_dir(&release)?;Ok(release)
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
  if !told{println!("Verified restricted candidate ready. Stop the existing Bridge worker safely in its original Termux session (Ctrl+C). Waiting at most two minutes. Do not start Python.");told=true;}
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
fn prior_owner()->PathBuf{Path::new(STATE).join("owner-config")}
fn owner()->PathBuf{Path::new(STATE).join("registered-only-owner-config")}
fn ingress()->PathBuf{owner().join("rust-https-ingress-owner")}
fn prior()->PathBuf{Path::new(STATE).join(format!("release-{}-owner700",&PRIOR[..12]))}
fn verify_staged(release:&Path)->Result<(),String>{
 private_dir(release)?;let mut expected=format!("source={EXACT}\n");
 for n in STAGED{expected.push_str(&format!("{n}={}\n",verified_exec_digest(&release.join(n))?));}
 if read_private(&release.join("manifest.txt"),8192)?!=expected.as_bytes(){return Err("Prepared release manifest changed".into())}Ok(())
}
fn verify_prior(release:&Path)->Result<(),String>{
 private_dir(release)?;let mut expected=format!("source={PRIOR}\n");
 for n in PRIOR_STAGED{expected.push_str(&format!("{n}={}\n",verified_exec_digest(&release.join(n))?));}
 if read_private(&release.join("manifest.txt"),8192)?!=expected.as_bytes(){return Err("Prior HTTPS release manifest differs".into())}Ok(())
}
fn exact_launcher(release:&Path,root:&Path)->Result<String,String>{
 if OLD_LAUNCH.matches(OLD_BIN).count()!=1{return Err("Original launcher template changed".into())}
 let bin=release.join("production_bridge_visual");
 let changed=OLD_LAUNCH.replace(OLD_BIN,bin.to_str().ok_or("Launcher binary path refused")?);
 if changed.matches("exec \"$B\" resume ").count()!=1{return Err("Resume launcher template changed".into())}
 let path=root.to_str().ok_or("Direct root path refused")?;
 if !path.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'/'|b'-'|b'_'|b'.')){return Err("Direct root path refused".into())}
 let mut out=String::new();
 for line in changed.lines(){out.push_str(line);if line.contains("exec \"$B\" resume "){out.push_str(&format!(" \"{path}\""));}out.push('\n');}
 Ok(out)
}
fn old_launcher()->Result<String,String>{exact_launcher(&prior(),&prior_owner().join("rust-https-ingress-owner"))}
fn new_launcher()->Result<String,String>{exact_launcher(&release(),&ingress())}
// Non-secret configuration bytes and private key metadata only. No key, token,
// proposal, receipt, or discovery ledger bytes exposed or rewritten here.
#[derive(PartialEq,Eq)]
struct ConfigWitness{public_files:Vec<Vec<u8>>,keys:Vec<(u64,u64,u32,u64,u32,u64,i64,i64,i64,i64)>}
fn registry_bytes()->Result<ConfigWitness,String>{
 private_dir(&prior_owner())?;private_dir(&prior_owner().join("rust-https-ingress-owner"))?;private_dir(&prior_owner().join("discovery-state"))?;
 let raw=read_private(&prior_owner().join("rust-https-ingress-owner").join("owner.json"),8192)?;
 let text=std::str::from_utf8(&raw).map_err(|_|"Owner scope refused")?;
 let registry=Path::new(CUT).join("rust-production-profiles-main/registered-recipes.json");
 let hash=digest(&registry)?;
 if !text.contains(&format!("\"registry_digest\":\"{hash}\"")){return Err("Owner HTTPS scope no longer matches existing registered registry".into())}
 let mut keys=Vec::new();
 for p in [prior_owner().join("rust-https-ingress-owner").join("server-key.pk8"),prior_owner().join("discovery-state/discovery-key.pk8")]{
  let m=private_file(&p,4096)?;
  keys.push((m.dev(),m.ino(),m.mode(),m.len(),m.uid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()));
 }
 let mut public_files=vec![raw,read_private(&registry,65536)?];
 for p in [prior_owner().join("discovery.json"),prior_owner().join("public-setup.json"),Path::new(CUT).join("routes.json"),Path::new(CUT).join("roots.json")]{
  public_files.push(read_private(&p,65536)?);
 }
 Ok(ConfigWitness{public_files,keys})
}
// Acquire the existing discovery-state lock without changing the private DB.
// A loopback bind guard independently proves the old ingress has stopped and
// prevents a concurrent old transport launch until the launcher is switched.
fn try_transport_idle(file:&File,path:&Path,address:std::net::SocketAddr)->Result<Option<std::net::TcpListener>,String>{
 if unsafe{flock(file.as_raw_fd(),2|4)}!=0{
  return if io::Error::last_os_error().kind()==io::ErrorKind::WouldBlock{Ok(None)}else{Err("Discovery lock refused".into())}
 }
 let fd=file.metadata().map_err(|_|"Discovery lock descriptor unavailable")?;
 let live=private_file(path,4096)?;if (live.dev(),live.ino())!=(fd.dev(),fd.ino()){return Err("Discovery lock replaced".into())}
 match std::net::TcpListener::bind(address){
  Ok(listener)=>Ok(Some(listener)),
  Err(e) if e.kind()==io::ErrorKind::AddrInUse=>{
   if unsafe{flock(file.as_raw_fd(),8)}!=0{return Err("Discovery unlock refused".into())}Ok(None)
  },
  Err(_)=>Err("Ingress port guard refused".into())
 }
}
fn acquire_transport_idle()->Result<(File,std::net::TcpListener),String>{
 let path=prior_owner().join("discovery-state/lock");let m=private_file(&path,4096)?;
 let file=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(&path).map_err(|_|"Discovery lock unavailable")?;
 let fd=file.metadata().map_err(|_|"Discovery lock descriptor unavailable")?;
 if (m.dev(),m.ino())!=(fd.dev(),fd.ino()){return Err("Discovery lock identity changed".into())}
 let until=Instant::now()+Duration::from_secs(120);let address="127.0.0.1:8767".parse().map_err(|_|"Ingress lock address refused")?;let mut told=false;
 loop{
  if let Some(listener)=try_transport_idle(&file,&path,address)?{return Ok((file,listener))}
  if !told{println!("Stop ONLY the original HTTPS transport session first (Ctrl+C). Waiting up to 120 seconds for its discovery lock and ingress port. Do not revoke or re-enroll any keys.");told=true;}
  if Instant::now()>until{return Err("Prior HTTPS transport still active; launcher unchanged".into())}
  std::thread::sleep(Duration::from_millis(400));
 }
}
fn consent(message:&str)->Result<(),String>{
 println!("{message}");print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
 let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Terminal unavailable")?;
 if line.trim_end_matches(['\r','\n'])!="ACTIVATE REGISTERED-ONLY HTTPS TRANSPORT"{return Err("Cancelled; existing worker unchanged".into())}Ok(())
}
fn pinned_candidate(s:&str)->bool{s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s!=PRIOR}
fn prepare()->Result<(),String>{
 let state=Path::new(STATE);private_dir(state)?;
 if !pinned_candidate(EXACT){return Err("Exact tested registered-only encrypted transport SHA required; no preparation".into())}
 let cut=Path::new(CUT);private_dir(cut)?;
 let existing=read_private(&cut.join("bridge-launch.sh"),16384)?;
 if existing==new_launcher()?.as_bytes(){verify_staged(&release())?;let _=registry_bytes()?;println!("Exact registered-only encrypted transport release already installed; no build or metadata changes.");return Ok(())}
 if existing!=old_launcher()?.as_bytes(){return Err("Prior live HTTPS launcher differs; no preparation".into())}
 verify_prior(&prior())?;let witness=registry_bytes()?;
 let candidate=build(state)?;verify_staged(&candidate)?;
 if registry_bytes()?!=witness{return Err("Owner configuration changed during preparation; no activation".into())}
 let report="HTTPS_REGISTERED_ONLY_PREPARED\nKernel lifecycle probe and exact authorized Git and negative broad action paths passed on this tablet; exact candidate staged. Original live worker, transport, receipts, registry and enrollment unchanged.\n";print!("{report}");clipboard(report);Ok(())
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Enrollment{duration:u64,standing:u64,doc:String,clients:Vec<(String,String)>}
impl Enrollment{
 fn parse(a:&[String])->Result<Self,String>{
  if !(a.len()==5||a.len()==7){return Err("upgrade NEW_DISCOVERY_DOC TRANSPORT_HOURS STANDING_HOURS PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let doc=a[0].clone();if doc.is_empty()||doc.len()>128||!doc.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err("Exact dedicated discovery Doc refused".into())}
  let duration:u64=a[1].parse().map_err(|_|"Exact transport hours refused")?;
  let standing:u64=a[2].parse().map_err(|_|"Exact renewal standing hours refused")?;
  if !(1..=168).contains(&duration)||a[1]!=duration.to_string()||!(1..=2160).contains(&standing)||a[2]!=standing.to_string(){return Err("Exact transport 1-168 and renewal standing 1-2160 hours required".into())}
  let mut clients=Vec::new();let mut seen=std::collections::BTreeSet::new();
  for pair in a[3..].chunks_exact(2){
   let p=&pair[0];let k=&pair[1];
   if !matches!(p.as_str(),"chatgpt"|"gemini")||!seen.insert(p.clone())||k.len()!=64||!k.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||k.bytes().all(|b|b==b'0'){return Err("Exact provider and nonzero Ed25519 public key refused".into())}
   clients.push((p.clone(),k.clone()));
  }
  Ok(Self{duration,standing,doc,clients})
 }
 fn public_binding(&self)->String{
  let mut s=format!("source={EXACT}\ndiscovery_doc={}\nduration_hours={}\nstanding_hours={}\n",self.doc,self.duration,self.standing);
  for(p,k)in &self.clients{s.push_str(&format!("{p}={k}\n"))}s
 }
}
fn enrollment_output()->PathBuf{owner().join("public-setup.json")}
fn enrollment_marker()->PathBuf{owner().join(format!("restricted-enrollment-{}.txt",&EXACT[..12]))}
fn enrollment_policy()->PathBuf{ingress().join("owner-v2.json")}
fn enrollment_presence()->Result<bool,String>{
 let paths=[enrollment_policy(),enrollment_output(),enrollment_marker(),owner().join("discovery.json")];
 let mut count=0;
 for p in &paths {match fs::symlink_metadata(p){Ok(m)=>{if !m.is_file(){return Err("Existing transport enrollment path refused".into())}count+=1},Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err("Existing transport enrollment status unavailable".into())}}
 if count==0{Ok(false)}else if count==4{Ok(true)}else{Err("Incomplete restricted enrollment exists; no automatic overwrite, key change or activation. Review locally.".into())}
}
fn enrollment_suffix()->Result<String,String>{
 Ok(format!("policy_sha256={}\nsetup_sha256={}\nconfig_sha256={}\n",digest(&enrollment_policy())?,digest(&enrollment_output())?,digest(&owner().join("discovery.json"))?))
}
fn enrollment_witness(request:Option<&Enrollment>)->Result<(),String>{
 if !enrollment_presence()?{return Err("Registered-only transport enrollment not completed".into())}
 let mark=enrollment_marker();
 let _=read_private(&enrollment_policy(),24_000)?;let _=read_private(&enrollment_output(),32*1024)?;let _=read_private(&owner().join("discovery.json"),8192)?;
 let marker=read_private(&mark,1024)?;
 let marker=std::str::from_utf8(&marker).map_err(|_|"Enrollment binding refused")?;
 let suffix=enrollment_suffix()?;
 if !marker.starts_with(&format!("source={EXACT}\n"))||!marker.ends_with(&suffix){return Err("Existing restricted enrollment differs from exact owner-local binding".into())}
 if let Some(r)=request{if marker!=format!("{}{suffix}",r.public_binding()){return Err("Existing restricted transport enrollment differs from requested discovery identity, key or TTL; no overwrite".into())}}
 Ok(())
}
fn enroll_v2(candidate:&Path,cut:&Path,request:&Enrollment)->Result<(),String>{
 if enrollment_presence()?{enrollment_witness(Some(request))?;println!("Exact previously enrolled registered-only transport retained. No re-enrollment or action grant extension.");return Ok(())}
 if !owner().exists(){fs::DirBuilder::new().mode(0o700).create(owner()).map_err(|_|"Separate private owner root refused")?;}private_dir(&owner())?;
 println!("Separate local restricted transport enrollment and rolling transport-only renewal. No new command, route or recipe rights. Review each exact ENABLE prompt. Original live worker and prior discovery remain unchanged.");
 let mut command=Command::new(candidate.join("https_owner_setup"));
 command.arg("prepare-registered-only").arg(owner()).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(cut.join("rust-production-profiles-main")).arg(prior_owner().join("discovery.json")).arg(&request.doc).arg(request.duration.to_string()).arg(request.standing.to_string());
 for(p,k)in &request.clients{command.arg(p).arg(k);}
 run(&mut command,"Restricted owner transport and renewal enrollment")?;
 let _=read_private(&enrollment_policy(),24_000)?;let _=read_private(&enrollment_output(),32*1024)?;
 let text=format!("{}{}",request.public_binding(),enrollment_suffix()?);
 write_new(&enrollment_marker(),text.as_bytes(),0o600)?;sync_dir(&owner())?;
 enrollment_witness(Some(request))
}
fn activate(request:&Enrollment)->Result<(),String>{
 let cut=Path::new(CUT);private_dir(cut)?;
 let old=old_launcher()?;let new=new_launcher()?;let launcher=cut.join("bridge-launch.sh");
 let existing=read_private(&launcher,16384)?;
 let candidate=release();verify_staged(&candidate)?;
 if existing==new.as_bytes(){enrollment_witness(Some(request))?;let output=read_private(&enrollment_output(),32*1024)?;let output=std::str::from_utf8(&output).map_err(|_|"Public setup refused")?;let report=format!("Exact REGISTERED-ONLY launcher and enrollment already installed; no changes. Run BRIDGE to resume.\nPublic encrypted transport descriptor: {output}\n");print!("{report}");clipboard(&report);return Ok(())}
 if existing!=old.as_bytes(){return Err("Existing launcher differs from exact reviewed prior version; no change".into())}
 verify_prior(&prior())?;let registry=registry_bytes()?;
 if enrollment_presence()?{enrollment_witness(Some(request))?;}
 let enroll=candidate.join("production_registered_enroll");
 run(Command::new(enroll).arg("preflight").arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(cut.join("rust-production-profiles-main")),"Existing exact registry preflight")?;
 enroll_v2(&candidate,cut,request)?;
 let public=read_private(&enrollment_output(),32*1024)?;
 let public=std::str::from_utf8(&public).map_err(|_|"Public setup refused")?;
 let report=format!("REGISTERED_ONLY_SETUP_READY\nPublic encrypted transport descriptor: {public}\nExisting services unchanged.\n");
 print!("{report}");clipboard(&report);
 consent("Reviewed REGISTERED-ONLY encrypted HTTPS and transport-only renewal. Actual PRoot lifecycle, exact Git dispatch and broad-action rejection checks passed. Original command registry/expiry, receipts, history, prior discovery and Docs fallback retained. No broad action or plaintext route. Type ACTIVATE REGISTERED-ONLY HTTPS TRANSPORT to switch the existing launcher; Enter cancels.")?;
 let transport_guard=acquire_transport_idle()?;
 let fence=acquire_idle_lock()?;
 check_drained(&candidate,"activate")?;
 verify_prior(&prior())?;verify_staged(&candidate)?;
 if registry_bytes()?!=registry{return Err("Existing registry or scope changed; launcher unchanged".into())}
 enrollment_witness(Some(request))?;
 if registry_bytes()?!=registry{return Err("Existing v1 identity or standing scope changed during v2 enrollment; launcher unchanged".into())}
 verify_staged(&candidate)?;
 let backup=cut.join(format!("bridge-launch.before-parity-{}.sh",&EXACT[..12]));
 if backup.exists(){if read_private(&backup,16384)?!=old.as_bytes(){return Err("Prior launcher backup differs".into())}}else{write_new(&backup,old.as_bytes(),0o700)?;sync_dir(cut)?;}
 if registry_bytes()?!=registry{return Err("Existing registry, routes or v1 enrollment changed before launcher switch".into())}
 enrollment_witness(Some(request))?;
 let public=read_private(&enrollment_output(),32*1024)?;
 let public=std::str::from_utf8(&public).map_err(|_|"v2 public transport descriptor refused")?;
 replace_launch(cut,&launcher,old.as_bytes(),new.as_bytes())?;drop(fence);drop(transport_guard);
 let report="HTTPS_REGISTERED_ONLY_INSTALLED\nExact launcher installed; existing receipts, original command registry/expiry, keys, prior discovery history, and Docs fallback retained. New encrypted ingress accepts only the exact enrolled Git recipes; no plaintext V1 ingress or broad action permissions. Rolling renewal is transport-only. Starting animated BRIDGE. Start continuous transport in separate Termux session after dashboard is ready.\n";
 let report=format!("{report}Public encrypted transport descriptor: {public}\n");
 print!("{report}");clipboard(&report);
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
 let cut=Path::new(CUT);let candidate=release();verify_staged(&candidate)?;let _=registry_bytes()?;enrollment_witness(None)?;
 if read_private(&cut.join("bridge-launch.sh"),16384)?!=new_launcher()?.as_bytes(){return Err("Exact reviewed HTTPS-capable worker launcher not installed".into())}
 active_worker_lock()?;
 let history=digest(Path::new(HIST))?;
 let mut gateway=ChildGuard(Command::new(candidate.join("https_ingress_server")).arg("serve-registered-only").arg(ingress()).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(WORK).arg(HIST).arg(history).arg(EPOCH).arg(cut.join("rust-production-profiles-main")).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().map_err(|_|"Local ingress start refused")?);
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
 println!("Local ingress is ready. The continuous supervisor asks for explicit START STAGE TUNNEL consent and verifies the signed challenge. Best-effort renewal, not guaranteed uptime. The animated BRIDGE remains in its other session.");
 let result=run(Command::new(candidate.join("tunnel_discovery_stage")).arg("serve").arg(owner().join("discovery.json")),"Owned tunnel/discovery supervisor");
 drop(gateway);println!("Own HTTPS transport stopped. Existing Docs Bridge remains running.");result
}
fn go()->Result<(),String>{
 if !pinned_candidate(EXACT){return Err("Exact tested registered-only encrypted transport SHA required; no action".into())}
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
 let a:Vec<_>=env::args().skip(1).collect();
 match a.first().map(String::as_str){Some("prepare")if a.len()==1=>prepare(),Some("upgrade")=>{let request=Enrollment::parse(&a[1..])?;prepare()?;activate(&request)},Some("transport")if a.len()==1=>transport(),_=>Err("prepare | upgrade NEW_DISCOVERY_DOC TRANSPORT_HOURS STANDING_HOURS PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX] | transport (owner-local; no action taken)".into())}
}
fn launcher_recovery()->&'static str{
 if !pinned_candidate(EXACT){return "Incomplete development helper; no action allowed."}
 let p=Path::new(CUT).join("bridge-launch.sh");
 match (read_private(&p,16384),old_launcher(),new_launcher()){
  (Ok(cur),Ok(old),_)if cur==old.as_bytes()=>"Exact prior repaired Rust launcher unchanged. If original services were stopped, resume BRIDGE (not Python) and the prior reviewed transport helper: proot-distro login debian -- /root/.local/state/eclipse-rust-native-bootstrap-61a00b8/https-adapter-status-upgrade transport",
  (Ok(cur),_,Ok(new))if cur==new.as_bytes()=>"Exact new launcher is installed. Inspect the reported blocker before resuming BRIDGE; no automatic rollback.",
  _=>"Launcher state could not be independently confirmed. Do not restart Python or replace the launcher."
 }
}
fn main(){if let Err(e)=go(){let report=format!("HTTPS_REGISTERED_ONLY_STOPPED\n{e}\n{}\nNo automatic rollback, Python restart, scope overwrite or unrelated tunnel stop.\n",launcher_recovery());eprint!("{report}");clipboard(&report);std::process::exit(2)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn unpinned_or_prior_candidate_refused(){assert!(!pinned_candidate("CANDIDATE_PENDING"));assert!(!pinned_candidate(PRIOR));assert!(pinned_candidate(&"a".repeat(40)));}
 #[test]fn exact_launcher_only_binary_path_changes(){
  let old=old_launcher().unwrap();
  // A synthetic candidate tests the renderer even before the final SHA is pinned.
  let staged=Path::new(STATE).join("release-111111111111-owner700");let new=exact_launcher(&staged,&ingress()).unwrap();
  assert!(old.contains("release-42d70fd64c57-owner700"));
  assert!(new.contains("release-111111111111-owner700"));
  let old_lines:Vec<_>=old.lines().collect();let new_lines:Vec<_>=new.lines().collect();assert_eq!(old_lines.len(),new_lines.len());
  let mut changed=0;
  for (a,b) in old_lines.iter().zip(new_lines.iter()){if a!=b{changed+=1;assert!(a.starts_with("B=")||a.contains("exec \"$B\" resume "));}}
  assert_eq!(changed,2);
  for s in [&old,&new]{assert!(s.contains("legacy-launch.lock"));assert!(s.contains("standing-policy.json"));}assert!(old.contains(&prior_owner().display().to_string()));assert!(new.contains(&ingress().display().to_string()));
 }
 #[test]fn private_staged_binary_exact_hash(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("https-status-upgrade-test-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let source=root.join("source");let dest=root.join("dest");write_new(&source,b"abc",0o755).unwrap();stage_binary(&source,&dest).unwrap();assert_eq!(verified_exec_digest(&dest).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert_eq!(fs::metadata(&dest).unwrap().mode()&0o777,0o700);fs::write(&dest,b"changed").unwrap();assert!(stage_binary(&source,&dest).is_err());fs::remove_dir_all(root).unwrap();
 }
 #[test]fn transport_guard_refuses_live_discovery_or_live_ingress(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("https-status-guard-test-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let path=root.join("lock");write_new(&path,b"",0o600).unwrap();
  let open=||OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(&path).unwrap();
  let old=open();let new=open();assert_eq!(unsafe{flock(old.as_raw_fd(),2|4)},0);
  let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();let addr=listener.local_addr().unwrap();
  assert!(try_transport_idle(&new,&path,addr).unwrap().is_none());
  drop(old);
  assert!(try_transport_idle(&new,&path,addr).unwrap().is_none());
  // Port conflict must release the discovery lock, not block the old owner.
  let another=open();assert_eq!(unsafe{flock(another.as_raw_fd(),2|4)},0);drop(another);drop(listener);
  let guard=try_transport_idle(&new,&path,"127.0.0.1:0".parse().unwrap()).unwrap().expect("Both resources drained");
  let another=open();assert_ne!(unsafe{flock(another.as_raw_fd(),2|4)},0);
  assert!(std::net::TcpListener::bind(guard.local_addr().unwrap()).is_err());drop(guard);drop(new);
  let until=Instant::now()+Duration::from_millis(500);
  loop{if unsafe{flock(another.as_raw_fd(),2|4)}==0{break}assert_eq!(io::Error::last_os_error().kind(),io::ErrorKind::WouldBlock);assert!(Instant::now()<until,"Discovery lock not released after guard drop");std::thread::sleep(Duration::from_millis(10));}
  drop(another);fs::remove_dir_all(root).unwrap();
 }

 #[test]fn exact_new_enrollment_args_no_psk_no_implicit_provider(){
  let k="ab".repeat(32);let args=vec!["synthetic-new-doc".to_string(),"24".to_string(),"2160".to_string(),"chatgpt".to_string(),k.clone()];
  let e=Enrollment::parse(&args).unwrap();assert_eq!(e.duration,24);assert_eq!(e.clients,[("chatgpt".into(),k.clone())]);
  assert!(e.public_binding().contains("duration_hours=24\nstanding_hours=2160\nchatgpt="));
  for bad in ["0","169","024","-1"]{let mut a=args.clone();a[1]=bad.into();assert!(Enrollment::parse(&a).is_err());}
  let mut a=args.clone();a[4]="00".repeat(32);assert!(Enrollment::parse(&a).is_err());
  let mut a=args.clone();a.extend(["chatgpt".into(),k]);assert!(Enrollment::parse(&a).is_err());
 }
 #[test]fn actual_gates_require_nonzero_test_count_and_exact_probe_success(){
  assert_eq!(test_pass_count("running 1 test\ntest result: ok. 1 passed; 0 failed;\n"),1);
  assert_eq!(test_pass_count("test result: ok. 0 passed; 0 failed;\n"),0);
  assert!(probe_pass("CONTINUOUS_LIFECYCLE_PREFLIGHT\nproduction_unchanged=true\nPREFLIGHT=PASS\n"));
  assert!(!probe_pass("production_unchanged=true\nPREFLIGHT=FAIL\n"));
  assert!(!probe_pass("PREFLIGHT=PASS\n"));
  assert!(!probe_pass("production_unchanged=true\nPREFLIGHT=PASS\nparent_death: FAIL\n"));
 }

}
