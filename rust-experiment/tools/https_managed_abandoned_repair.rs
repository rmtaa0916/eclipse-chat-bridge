//! Owner-local staged integration of registered-only transport into normal BRIDGE.
//! Existing enrollment, keys, action authority, discovery document and history remain immutable.
//! Never run automatically. No legacy restart or unreviewed rollback.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,Seek,SeekFrom},os::fd::AsRawFd,os::unix::fs::{DirBuilderExt,FileTypeExt,MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf},process::{Command,Stdio},time::{Instant,Duration}};
unsafe extern "C"{fn flock(fd:i32,operation:i32)->i32;fn geteuid()->u32;fn poll(fds:*mut PollFd,nfds:usize,timeout:i32)->i32;fn tcflush(fd:i32,queue:i32)->i32;}
#[repr(C)]struct PollFd{fd:i32,events:i16,revents:i16}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="CANDIDATE_PENDING";
const PRIOR:&str="1f0db436282b6962131897e796e65b96cc8b1a18";
const ENROLLED:&str="7b287c71411b8acb3d058217b294d711a1944ac5";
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
const PRIOR_STAGED:[&str;10]=["production_bridge_visual","production_background_worker","production_registered_release_check","production_registered_enroll","https_ingress_server","tunnel_discovery_stage","https_owner_setup","https_parity_owner","https_ingress_client","production_bridge"];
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
 let repo=state.join(format!("abandoned-repair-candidate-{}",&EXACT[..12]));
 let git=|p:&Path|{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(p);c};
 if !repo.exists(){
  run(git(&existing).args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"Exact managed registered-only transport candidate fetch")?;
  run(git(&existing).args(["worktree","add","--detach"]).arg(&repo).arg(EXACT),"Private managed registered-only transport worktree")?;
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
 // A manifest is only written by this exact verified helper after every
 // required actual device gate and the complete binary staging loop passes.
 // Reuse those exact bytes, not a skipped or partial build: verify all ten
 // staged and cached source artifacts, exact clean tracked source and lock,
 // then rerun the cheap actual lifecycle capability probe for this session.
 let prepared=state.join(format!("release-{}-owner700",&EXACT[..12]));
 match fs::symlink_metadata(prepared.join("manifest.txt")){
  Ok(_)=>{
   verify_staged(&prepared)?;
   for name in STAGED{stage_binary(&target.join("debug").join(name),&prepared.join(name))?;}
   if digest(&lock)?!=lock_hash{return Err("Prepared Cargo.lock changed; no activation".into())}clean()?;
   lifecycle_probe(&repo,state,&bin.join("rustc"))?;
   verify_staged(&prepared)?;
   println!("HTTPS_MANAGED_TRANSPORT_CHECKPOINT_REUSED: exact previous actual tablet gates, clean source and all staged/cached binary hashes verified; current lifecycle probe passed. No repeated Cargo tests or build.");
   return Ok(prepared)
  },
  Err(e)if e.kind()==io::ErrorKind::NotFound=>(),
  Err(_)=>return Err("Prepared release manifest state unavailable; no activation".into())
 }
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
  ("worker_poll::tests",5,"Active worker intake cadence and bounded backoff"),
  ("timing_tests",1,"Worker timing and expiry checks"),
  ("encrypted_registered_only_exact_dispatch_and_negative_actions",1,"Restricted encrypted Git dispatch, negative broad requests and exact one-use receipts"),
  ("direct_registered_manual_and_standing_selectors_use_existing_exact_registry",1,"Existing exact registered owner authority"),
  ("https_and_docs_share_exact_registered_approval_permit_and_receipt",1,"Existing direct/Docs one-permit receipt and drain invariants"),
  ("status_reader_proves_exact_state_while_exclusive_worker_lock_is_held",1,"Existing lock-free exact status"),
  ("prepermit",1,"No execution or replay after pre-permit refusal"),
  ("abandoned_registered",1,"Exact abandoned registered hold classifier and no consumed permit replay"),
  ("production_receipts::",1,"Existing verified receipt publication and recovery"),
  ("production_gate::",1,"Existing exact one-use execution gate"),
  ("auth::tests",11,"Shared OAuth rotation and recovery with synthetic credentials"),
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
fn old_launcher()->Result<String,String>{exact_launcher(&prior(),&ingress())}
fn new_launcher()->Result<String,String>{exact_launcher(&release(),&ingress())}
// Non-secret configuration bytes and private key metadata only. No key, token,
// proposal, receipt, or discovery ledger bytes exposed or rewritten here.
#[derive(PartialEq,Eq)]
struct ConfigWitness{public_files:Vec<Vec<u8>>,keys:Vec<(u64,u64,u32,u64,u32,u64,i64,i64,i64,i64)>}
fn check_anchor_binding(anchor:&str,registry_hash:&str,marker:&str,suffix:&str)->Result<(),String>{
 if !anchor.contains("\"registered_only\":")||!anchor.contains(&format!("\"registry_digest\":\"{registry_hash}\"")){return Err("Restricted owner transport anchor differs from existing command registry".into())}
 if !marker.starts_with(&format!("source={ENROLLED}\n"))||!marker.ends_with(suffix){return Err("Existing registered-only enrollment differs from original owner-local binding".into())}
 Ok(())
}
fn registered_anchor_witness()->Result<ConfigWitness,String>{
 private_dir(&owner())?;private_dir(&ingress())?;private_dir(&owner().join("discovery-state"))?;
 // The reviewed restricted anchor and disabled V1 policy are immutable.
 // Renewal certificates/high-water state may rotate independently; neither
 // the helper nor this witness rewrites or exposes those private ledgers.
 let policy=ingress().join("owner-v2.json");
 let setup=owner().join("public-setup.json");
 let config=owner().join("discovery.json");
 let marker=owner().join(format!("restricted-enrollment-{}.txt",&ENROLLED[..12]));
 let raw=read_private(&policy,24_000)?;
 let text=std::str::from_utf8(&raw).map_err(|_|"Restricted owner scope refused")?;
 let registry=Path::new(CUT).join("rust-production-profiles-main/registered-recipes.json");
 let hash=digest(&registry)?;
 let suffix=format!("policy_sha256={}\nsetup_sha256={}\nconfig_sha256={}\n",digest(&policy)?,digest(&setup)?,digest(&config)?);
 let binding=read_private(&marker,1024)?;
 let value=std::str::from_utf8(&binding).map_err(|_|"Original enrollment binding refused")?;
 check_anchor_binding(text,&hash,value,&suffix)?;
 let mut keys=Vec::new();
 for p in [ingress().join("server-key.pk8"),owner().join("discovery-state/discovery-key.pk8")]{
  let m=private_file(&p,4096)?;
  keys.push((m.dev(),m.ino(),m.mode(),m.len(),m.uid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()));
 }
 let mut public_files=vec![raw,binding,read_private(&registry,65536)?];
 for p in [ingress().join("owner.json"),config,setup,Path::new(CUT).join("routes.json"),Path::new(CUT).join("roots.json")]{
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
 let path=owner().join("discovery-state/lock");let m=private_file(&path,4096)?;
 let file=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(&path).map_err(|_|"Discovery lock unavailable")?;
 let fd=file.metadata().map_err(|_|"Discovery lock descriptor unavailable")?;
 if (m.dev(),m.ino())!=(fd.dev(),fd.ino()){return Err("Discovery lock identity changed".into())}
 let until=Instant::now()+Duration::from_secs(120);let address="127.0.0.1:8767".parse().map_err(|_|"Ingress lock address refused")?;let mut told=false;
 loop{
  if let Some(listener)=try_transport_idle(&file,&path,address)?{return Ok((file,listener))}
  if !told{println!("Waiting for managed transport child cleanup; no separate transport session is needed. Do not revoke or re-enroll any keys.");told=true;}
  if Instant::now()>until{return Err("Prior HTTPS transport still active; launcher unchanged".into())}
  std::thread::sleep(Duration::from_millis(400));
 }
}
// Confirm only physical owner-terminal input. No piped consent, string
// substitution, case folding, or automatic response to a displayed digest.
const ACTIVATE_PHRASE:&[u8]=b"ACTIVATE MANAGED REGISTERED TRANSPORT";
const INPUT_BOUND:usize=192;
const PASTE_START:&[u8]=b"\x1b[200~";
const PASTE_END:&[u8]=b"\x1b[201~";
#[derive(Debug,PartialEq,Eq)]
enum ConfirmInput{Exact,Empty,Wrong,Malformed}
fn trim_spaces(mut s:&[u8])->&[u8]{
 while s.first().is_some_and(|c|matches!(*c,b' '|b'\t')){s=&s[1..]}
 while s.last().is_some_and(|c|matches!(*c,b' '|b'\t')){s=&s[..s.len()-1]}
 s
}
fn confirmation(raw:&[u8],expected:&[u8])->ConfirmInput{
 if raw.is_empty(){return ConfirmInput::Empty}
 if raw.len()>=INPUT_BOUND{return ConfirmInput::Malformed}
 let line=if let Some(s)=raw.strip_suffix(b"\n"){s.strip_suffix(b"\r").unwrap_or(s)}else if let Some(s)=raw.strip_suffix(b"\r"){s}else{return ConfirmInput::Malformed};
 if line.contains(&b'\n')||line.contains(&b'\r'){return ConfirmInput::Malformed}
 let mut line=trim_spaces(line);
 if line.starts_with(PASTE_START)||line.ends_with(PASTE_END){
  let Some(s)=line.strip_prefix(PASTE_START).and_then(|s|s.strip_suffix(PASTE_END)) else{return ConfirmInput::Malformed};
  line=trim_spaces(s);
 }
 if line.iter().any(|v|!(0x20..=0x7e).contains(v)&&*v!=b'\t'){return ConfirmInput::Malformed}
 if line.is_empty(){ConfirmInput::Empty}else if line==expected{ConfirmInput::Exact}else{ConfirmInput::Wrong}
}
fn owner_tty()->Result<File,String>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
 let tty=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open("/dev/tty").map_err(|_|"Owner controlling terminal unavailable")?;
 if !tty.is_terminal()||!tty.metadata().map_err(|_|"Owner terminal descriptor unavailable")?.file_type().is_char_device(){return Err("Owner terminal descriptor refused".into())}Ok(tty)
}
fn pending_input(tty:&File,ms:i32)->Result<bool,String>{
 let mut p=PollFd{fd:tty.as_raw_fd(),events:1,revents:0};
 loop{let rc=unsafe{poll(&mut p,1,ms)};
  if rc<0{if io::Error::last_os_error().kind()==io::ErrorKind::Interrupted{continue}return Err("Owner terminal poll unavailable".into())}
  if rc==0{return Ok(false)}
  if p.revents&1!=0{return Ok(true)}
  return Err("Owner terminal closed or unavailable".into())
 }
}
fn clear_queued_input(tty:&File)->Result<(),String>{if unsafe{tcflush(tty.as_raw_fd(),0)}==0{Ok(())}else{Err("Cannot clear extra queued terminal input; retry in a fresh local session".into())}}
fn read_owner_line(tty:&mut File)->Result<(Vec<u8>,bool),String>{
 let mut raw=Vec::with_capacity(INPUT_BOUND);let mut buf=[0u8;INPUT_BOUND];
 loop{
  let n=match tty.read(&mut buf[..INPUT_BOUND-raw.len()]){Ok(v)=>v,Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(_)=>return Err("Owner terminal read unavailable".into())};
  if n==0{break}
  raw.extend_from_slice(&buf[..n]);
  if raw.len()>=INPUT_BOUND{clear_queued_input(tty)?;return Ok((raw,true))}
  if raw.contains(&b'\n')||raw.contains(&b'\r'){break}
 }
 // Reject a multi-line paste even when canonical terminal input returns only
 // one line per read. Bounded poll, no consumption of a later prompt.
 if pending_input(tty,120)?{clear_queued_input(tty)?;return Ok((raw,true))}
 Ok((raw,false))
}
fn consent(message:&str)->Result<(),String>{
 let mut tty=owner_tty()?;
 // A prior buffered line is not a reply to the current displayed review.
 if pending_input(&tty,0)?{clear_queued_input(&tty)?;writeln!(tty,"Discarded input queued before the review; type the confirmation after the prompt.").map_err(|_|"Owner terminal unavailable")?;}
 writeln!(tty,"{message}").map_err(|_|"Owner terminal unavailable")?;
 for attempt in 0..3{
  write!(tty,"> ").and_then(|_|tty.flush()).map_err(|_|"Owner terminal unavailable")?;
  let(raw,extra)=read_owner_line(&mut tty)?;
  let result=if extra{ConfirmInput::Malformed}else{confirmation(&raw,ACTIVATE_PHRASE)};
  match result{
   ConfirmInput::Exact=>return Ok(()),
   ConfirmInput::Empty=>return Err("Cancelled; existing worker unchanged".into()),
   ConfirmInput::Wrong|ConfirmInput::Malformed=>{
    let style=if extra{"extra or oversized input"}else if result==ConfirmInput::Malformed{"invalid terminal characters or line structure"}else{"phrase differs"};
    writeln!(tty,"Confirmation not accepted ({style}; {} bytes). No action taken. Type the exact phrase; Enter cancels.",raw.len()).map_err(|_|"Owner terminal unavailable")?;
    if attempt==2{return Err("Confirmation retries exhausted; existing worker unchanged".into())}
   }
  }
 }Err("Cancelled; existing worker unchanged".into())
}
fn pinned_candidate(s:&str)->bool{s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s!=PRIOR}
fn prepare()->Result<(),String>{
 let state=Path::new(STATE);private_dir(state)?;
 if !pinned_candidate(EXACT){return Err("Exact tested managed transport SHA required; no preparation".into())}
 let cut=Path::new(CUT);private_dir(cut)?;
 let existing=read_private(&cut.join("bridge-launch.sh"),16384)?;
 if existing==new_launcher()?.as_bytes(){verify_staged(&release())?;let _=registered_anchor_witness()?;println!("Exact managed release already installed; no build or metadata changes.");return Ok(())}
 if existing!=old_launcher()?.as_bytes(){return Err("Prior live restricted HTTPS launcher differs; no preparation".into())}
 verify_prior(&prior())?;let witness=registered_anchor_witness()?;
 let candidate=release();if candidate.join("manifest.txt").exists(){verify_staged(&candidate)?;println!("Reusing exact previously verified tablet build/test checkpoint.");}else{let built=build(state)?;verify_staged(&built)?;}
 if registered_anchor_witness()?!=witness{return Err("Existing restricted enrollment or registry changed during preparation; no activation".into())}
 let report="HTTPS_MANAGED_TRANSPORT_PREPARED\nActual tablet kernel, registered-only Git/negative broad scope and managed transport fixtures passed. Candidate staged. Existing worker, transport, receipts, registry and enrollment unchanged.\n";print!("{report}");clipboard(report);Ok(())
}
fn restricted_transport_status(candidate:&Path,cut:&Path)->Result<(),String>{
 let response=capture(Command::new(candidate.join("https_ingress_server")).arg("renewal-status").arg(ingress()).arg(cut.join("routes.json")).arg(cut.join("roots.json")),"Existing restricted transport mode")?;
 if !response.contains("\"transport_mode\":\"registered-only\""){return Err("Existing transport status does not independently confirm registered-only mode".into())}Ok(())
}
// Local control command does not own live worker/transport locks or start
// children. The opt-in only binds the existing reviewed encrypted transport.
fn managed_command(candidate:&Path,cut:&Path,verb:&str)->Command{
 let mut c=Command::new(candidate.join("production_bridge_visual"));
 c.arg(verb).arg(ingress()).arg(cut.join("routes.json")).arg(cut.join("roots.json"));c
}
fn managed_enabled(response:&str,now:u64)->Result<bool,String>{
 const ENABLED:&str="Registered HTTPS autostart: enabled | existing transport horizon Unix ";
 const DISABLED:&str="Registered HTTPS autostart: disabled | existing transport horizon Unix ";
 let (enabled,raw)=if let Some(v)=response.strip_prefix(ENABLED){(true,v)}else if let Some(v)=response.strip_prefix(DISABLED){(false,v)}else{return Err("Managed transport opt-in status refused".into())};
 let horizon=raw.parse::<u64>().map_err(|_|"Managed transport horizon invalid")?;
 if horizon.to_string()!=raw||horizon<=now{return Err("Existing transport horizon invalid or expired; no autostart activation or grant extension".into())}
 Ok(enabled)
}
fn autostart_status(candidate:&Path,cut:&Path)->Result<bool,String>{
 let marker=owner().join("bridge-transport-autostart.json");
 let tombstone=owner().join("bridge-transport-autostart-revoked");
 match fs::symlink_metadata(&tombstone){Ok(_)=>return Err("Owner revoked existing automatic transport opt-in; no automatic re-enable".into()),Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err("Revocation marker status unavailable".into())}
 let present=match fs::symlink_metadata(&marker){Ok(_)=>{let _=private_file(&marker,8192)?;true},Err(e)if e.kind()==io::ErrorKind::NotFound=>false,Err(_)=>return Err("Managed transport marker status unavailable".into())};
 let response=capture(&mut managed_command(candidate,cut,"transport-autostart-status"),"Existing managed transport opt-in")?;
 let n=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"Owner clock unavailable")?.as_secs();
 let enabled=managed_enabled(&response,n)?;
 if enabled!=present{return Err("Managed opt-in marker and independently verified status disagree; no write".into())}
 // Detect a concurrent owner revocation between status check and return.
 match fs::symlink_metadata(&tombstone){Ok(_)=>return Err("Owner revoked automatic transport opt-in".into()),Err(e)if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err("Revocation marker status unavailable".into())}
 Ok(enabled)
}
#[derive(Debug,PartialEq,Eq)]
struct Incident{ id:String, fingerprint:String }
impl Incident{
 fn parse(id:&str,fp:&str)->Result<Self,String>{
  if !(8..=64).contains(&id.len())||!id.as_bytes()[0].is_ascii_alphanumeric()||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err("Exact incident request ID refused".into())}
  if fp.len()!=64||!fp.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("Exact incident fingerprint refused".into())}
  Ok(Self{id:id.into(),fingerprint:fp.into()})
 }
}
fn classify_abandoned(candidate:&Path,incident:&Incident)->Result<(),String>{
 let cut=Path::new(CUT);let history_hash=digest(Path::new(HIST))?;
 let manifest=cut.join("fence-manifest.json");let manifest_hash=digest(&manifest)?;
 let tty=owner_tty()?;if pending_input(&tty,0)?{clear_queued_input(&tty)?;}
 println!("Review the next exact incident digest yourself. This classifies only the authenticated abandoned consumed-permit hold, without running it, inventing a receipt or releasing the permit. Enter cancels.");
 let mut c=Command::new(candidate.join("production_registered_release_check"));
 c.arg("review-abandoned-registered").arg(WORK).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(HIST).arg(history_hash).arg(EPOCH).arg(manifest).arg(manifest_hash).arg(cut.join("rust-production-profiles-main")).arg(&incident.id).arg(&incident.fingerprint).stdin(Stdio::from(tty));
 run(&mut c,"Exact local abandoned registered hold classification")
}
fn activate(incident:&Incident)->Result<(),String>{
 let cut=Path::new(CUT);private_dir(cut)?;
 let old=old_launcher()?;let new=new_launcher()?;let launcher=cut.join("bridge-launch.sh");
 let existing=read_private(&launcher,16384)?;
 let candidate=release();verify_staged(&candidate)?;
 if existing==new.as_bytes(){let _=registered_anchor_witness()?;restricted_transport_status(&candidate,cut)?;if !autostart_status(&candidate,cut)?{return Err("Managed launcher installed but owner opt-in is inactive. No automatic re-enable.".into())}println!("Exact managed launcher and opt-in already installed; no changes. Run BRIDGE.");return Ok(())}
 if existing!=old.as_bytes(){return Err("Existing launcher differs from exact reviewed prior version; no change".into())}
 verify_prior(&prior())?;let witness=registered_anchor_witness()?;
 restricted_transport_status(&candidate,cut)?;
 if !autostart_status(&candidate,cut)?{return Err("Existing autostart opt-in inactive; this repair never enables it".into())}
 let marker=read_private(&owner().join("bridge-transport-autostart.json"),8192)?;
 let enroll=candidate.join("production_registered_enroll");
 run(Command::new(enroll).arg("preflight").arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(cut.join("rust-production-profiles-main")),"Existing exact registered profile preflight")?;
 consent("Reviewed narrow registered admission/status repair and one exact abandoned consumed-permit hold. Actual tablet focused gates passed. Existing autostart, registry, receipts and history remain; there is no replay. Type ACTIVATE MANAGED REGISTERED TRANSPORT to continue to separate exact incident review; Enter cancels.")?;
 let fence=acquire_idle_lock()?;
 let transport_guard=acquire_transport_idle()?;
 // The classifier acquires the genuine same worker interlock. Release the
 // helper's idle guards to avoid self-deadlock, then reacquire both before
 // allowing any launcher write. A concurrent worker causes refusal.
 drop(transport_guard);drop(fence);
 classify_abandoned(&candidate,incident)?;
 let fence=acquire_idle_lock()?;
 let transport_guard=acquire_transport_idle()?;
 check_drained(&candidate,"activate")?;
 verify_prior(&prior())?;verify_staged(&candidate)?;
 if registered_anchor_witness()?!=witness{return Err("Existing restricted enrollment or registry changed; launcher unchanged".into())}
 restricted_transport_status(&candidate,cut)?;
 if !autostart_status(&candidate,cut)?{return Err("Existing managed transport opt-in inactive; launcher unchanged".into())}
 if registered_anchor_witness()?!=witness{return Err("Existing anchor or registry changed during drain; launcher unchanged".into())}
 verify_staged(&candidate)?;
 let backup=cut.join(format!("bridge-launch.before-managed-{}.sh",&EXACT[..12]));
 if backup.exists(){if read_private(&backup,16384)?!=old.as_bytes(){return Err("Prior launcher backup differs".into())}}else{write_new(&backup,old.as_bytes(),0o700)?;sync_dir(cut)?;}
 if registered_anchor_witness()?!=witness||read_private(&owner().join("bridge-transport-autostart.json"),8192)?!=marker||!autostart_status(&candidate,cut)?{return Err("Existing anchor or managed opt-in changed before switch; launcher unchanged".into())}
 replace_launch(cut,&launcher,old.as_bytes(),new.as_bytes())?;drop(fence);drop(transport_guard);
 let report="HTTPS_ABANDONED_REPAIR_INSTALLED\nExact launcher installed; existing restricted scopes, registry, keys, discovery, receipts, history and Docs fallback retained. Starting BRIDGE with its owner-authorized managed transport. No second transport session needed. Best-effort tunnel availability, not guaranteed uptime.\n";
 print!("{report}");clipboard(report);
 run(Command::new("/bin/bash").arg(&launcher),"Live managed HTTPS-capable worker launcher")
}
fn go()->Result<(),String>{
 if !pinned_candidate(EXACT){return Err("Exact tested managed transport SHA required; no action".into())}
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required".into())}
 let a:Vec<_>=env::args().skip(1).collect();
 match a.as_slice(){[v]if v=="prepare"=>prepare(),[v,id,fp]if v=="upgrade"=>{let incident=Incident::parse(id,fp)?;prepare()?;activate(&incident)},_=>Err("prepare | upgrade EXACT_REQUEST_ID EXACT_FINGERPRINT (owner-local; no action taken)".into())}
}
fn launcher_recovery()->&'static str{
 if !pinned_candidate(EXACT){return "Incomplete development helper; no action allowed."}
 let p=Path::new(CUT).join("bridge-launch.sh");
 match (read_private(&p,16384),old_launcher(),new_launcher()){
  (Ok(cur),Ok(old),_)if cur==old.as_bytes()=>"Exact prior managed Rust launcher unchanged. If original worker was stopped, resume BRIDGE (not Python). No separate transport command, no autostart or action approval changed.",
  (Ok(cur),_,Ok(new))if cur==new.as_bytes()=>"Exact new launcher is installed. Inspect the reported blocker before resuming BRIDGE; no automatic rollback.",
  _=>"Launcher state could not be independently confirmed. Do not restart Python or replace the launcher."
 }
}
fn main(){if let Err(e)=go(){let report=format!("HTTPS_MANAGED_TRANSPORT_STOPPED\n{e}\n{}\nNo automatic rollback, Python restart, scope overwrite or unrelated tunnel stop. No GitHub transport changes.\n",launcher_recovery());eprint!("{report}");clipboard(&report);std::process::exit(2)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn exact_owner_confirmation_parser(){
  let p=ACTIVATE_PHRASE;
  let mut exact=p.to_vec();exact.push(b'\n');assert_eq!(confirmation(&exact,p),ConfirmInput::Exact);
  let mut spaced=b" \t".to_vec();spaced.extend(p);spaced.extend(b" \t\r\n");assert_eq!(confirmation(&spaced,p),ConfirmInput::Exact);
  let mut paste=b" \x1b[200~\t".to_vec();paste.extend(p);paste.extend(b" \x1b[201~ \r\n");assert_eq!(confirmation(&paste,p),ConfirmInput::Exact);
  for blank in [b"\n".as_slice(),b" \t\r\n",b"",b"\x1b[200~\x1b[201~\n"]{assert_eq!(confirmation(blank,p),ConfirmInput::Empty)}
  for wrong in [b"activate managed registered transport\n".as_slice(),b"ACTIVATE  MANAGED REGISTERED TRANSPORT\n",b"ACTIVATE MANAGED REGISTERED TRANSPORT extra\n"]{assert_eq!(confirmation(wrong,p),ConfirmInput::Wrong)}
  for bad in [b"ACTIVATE MANAGED REGISTERED TRANSPORT\nextra\n".as_slice(),b"ACTIVATE MANAGED REGISTERED TRANSPORT\n\n",b"\x1b[200~ACTIVATE MANAGED REGISTERED TRANSPORT\n",b"ACTIVATE MANAGED REGISTERED TRANSPORT\x1b[201~\n",b"ACTIVATE MANAGED REGISTERED TRANSPORT\x00\n",b"ACTIVATE MANAGED REGISTERED TRANSPORT"]{assert_eq!(confirmation(bad,p),ConfirmInput::Malformed)}
  assert_eq!(confirmation(&vec![b'a';INPUT_BOUND],p),ConfirmInput::Malformed);
 }
 #[test]fn unpinned_or_prior_candidate_refused(){assert!(!pinned_candidate("CANDIDATE_PENDING"));assert!(!pinned_candidate(PRIOR));assert!(pinned_candidate(&"a".repeat(40)));}
 #[test]fn exact_launcher_only_binary_path_changes(){
  let old=old_launcher().unwrap();
  // A synthetic candidate tests the renderer even before the final SHA is pinned.
  let staged=Path::new(STATE).join("release-111111111111-owner700");let new=exact_launcher(&staged,&ingress()).unwrap();
  assert!(old.contains("release-1f0db436282b-owner700"));
  assert!(new.contains("release-111111111111-owner700"));
  let old_lines:Vec<_>=old.lines().collect();let new_lines:Vec<_>=new.lines().collect();assert_eq!(old_lines.len(),new_lines.len());
  let mut changed=0;
  for (a,b) in old_lines.iter().zip(new_lines.iter()){if a!=b{changed+=1;assert!(a.starts_with("B="));}}
  assert_eq!(changed,1);
  for s in [&old,&new]{assert!(s.contains("legacy-launch.lock"));assert!(s.contains("standing-policy.json"));}assert!(old.contains(&ingress().display().to_string()));assert!(new.contains(&ingress().display().to_string()));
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

 #[test]fn original_restricted_anchor_binding_refuses_scope_or_marker_change(){
  let hash="11".repeat(32);let anchor=format!("{{\"registered_only\":{{\"registry_digest\":\"{hash}\"}}}}");
  let suffix="policy_sha256=fixture\nsetup_sha256=fixture\nconfig_sha256=fixture\n";
  let marker=format!("source={ENROLLED}\n{suffix}");
  assert!(check_anchor_binding(&anchor,&hash,&marker,suffix).is_ok());
  assert!(check_anchor_binding(&anchor,&"22".repeat(32),&marker,suffix).is_err());
  assert!(check_anchor_binding("{}", &hash,&marker,suffix).is_err());
  assert!(check_anchor_binding(&anchor,&hash,&marker,"different").is_err());
  assert!(check_anchor_binding(&anchor,&hash,"source=unknown",suffix).is_err());
 }
 #[test]fn managed_status_only_exact_local_optin(){
  assert_eq!(managed_enabled("Registered HTTPS autostart: enabled | existing transport horizon Unix 1000",999).unwrap(),true);
  assert!(managed_enabled("Registered HTTPS autostart: enabled | existing transport horizon Unix 1000",1000).is_err());
  assert_eq!(managed_enabled("Registered HTTPS autostart: disabled | existing transport horizon Unix 1000",999).unwrap(),false);
  assert!(managed_enabled("Registered HTTPS autostart: disabled",0).is_err());
  assert!(managed_enabled("Registered HTTPS autostart: enabled | existing transport horizon Unix 01000",999).is_err());
  assert!(managed_enabled("unexpected: Registered HTTPS autostart: enabled | existing transport horizon Unix 1000",999).is_err());
 }
 #[test]fn actual_gates_require_nonzero_test_count_and_exact_probe_success(){
  assert_eq!(test_pass_count("running 1 test\ntest result: ok. 1 passed; 0 failed;\n"),1);
  assert_eq!(test_pass_count("test result: ok. 0 passed; 0 failed;\n"),0);
  assert!(probe_pass("CONTINUOUS_LIFECYCLE_PREFLIGHT\nproduction_unchanged=true\nPREFLIGHT=PASS\n"));
  assert!(!probe_pass("production_unchanged=true\nPREFLIGHT=FAIL\n"));
  assert!(!probe_pass("PREFLIGHT=PASS\n"));
  assert!(!probe_pass("production_unchanged=true\nPREFLIGHT=PASS\nparent_death: FAIL\n"));
 }

 #[test]fn exact_incident_args_refuse_wildcards_bad_fingerprints(){
  let fp="aa".repeat(32);assert!(Incident::parse("synthetic-01",&fp).is_ok());
  assert!(Incident::parse("short",&fp).is_err());assert!(Incident::parse("*synthetic",&fp).is_err());assert!(Incident::parse("synthetic/01",&fp).is_err());assert!(Incident::parse("synthetic-01",&"AA".repeat(32)).is_err());assert!(Incident::parse("synthetic-01","abc").is_err());
 }

}
