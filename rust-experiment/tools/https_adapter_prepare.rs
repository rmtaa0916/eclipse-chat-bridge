//! Owner-only staged HTTPS adapter preparation. No launcher change, worker
//! stop/start, Docs write, public tunnel or execution is performed here.
use std::{env,fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal,Seek,SeekFrom},os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::{Command,Stdio},time::{Instant,Duration}};
unsafe extern "C"{fn geteuid()->u32;}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_CLOEXEC:i32=1<<19;
const SAFE_OPEN:i32=O_NOFOLLOW|O_CLOEXEC;
const EXACT:&str="c17f169bd79538d471b8b7fb2292cdcf308dd204";
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const STATE:&str="/root/.local/state/eclipse-https-adapter-staging-20261225";
const CUT:&str="/root/.local/state/rust-production-cutover-20261224-1934";
const AUTH:&str="/root/.local/state/rust-stage-auth";
const CLOUDFLARED:&str="/data/data/com.termux/files/usr/bin/cloudflared";
const SOURCE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
const BINARIES:[&str;6]=["production_bridge_visual","production_background_worker","production_registered_release_check","https_ingress_server","tunnel_discovery_stage","https_owner_setup"];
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

fn valid_public(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s.bytes().any(|b|b!=b'0')}
fn valid_doc(s:&str)->bool{(1..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn build(state:&Path)->Result<PathBuf,String>{
 let trial=Path::new(TRIAL);let existing=trial.join("repo");let target=trial.join("target");let cache=trial.join("cargo-home");let tool=Path::new(TOOL);
 for p in [trial,existing.as_path(),target.as_path(),cache.as_path(),tool]{canonical_dir(p)?;}
 if !existing.join(".git").is_dir(){return Err("Existing isolated checkout unavailable".into())}
 let repo=state.join(format!("candidate-{}",&EXACT[..12]));
 let git=|p:&Path|{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(p);c};
 if !repo.exists(){
  run(git(&existing).args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"Exact combined candidate fetch")?;
  run(git(&existing).args(["worktree","add","--detach"]).arg(&repo).arg(EXACT),"Private combined worktree")?;
 }
 canonical_dir(&repo)?;
 let clean=||->Result<(),String>{if capture(git(&repo).args(["rev-parse","HEAD"]),"Candidate HEAD")?!=EXACT||!capture(git(&repo).args(["status","--porcelain","--untracked-files=no"]),"Candidate tracked status")?.is_empty(){return Err("Exact candidate source refused".into())}Ok(())};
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
  println!("The pinned mature parser is not cached. Fetching only locked ARM64 dependencies, reusing all existing cached packages.");
  let output=capture(Command::new(bin.join("rustc")).arg("-vV"),"Existing Rust host")?;
  let target_line=output.lines().find_map(|v|v.strip_prefix("host: ")).ok_or("Rust host unavailable")?;
  if target_line!="aarch64-unknown-linux-gnu"{return Err("Unexpected tablet Rust host".into())}
  run(cargo().env("CARGO_NET_OFFLINE","false").args(["fetch","--locked","--target",target_line]),"Locked parser dependency fetch")?;
 }
 if digest(&lock)?!=lock_hash{return Err("Cargo.lock changed; no setup".into())}
 println!("Running real TCP/shared registered worker and signed discovery checks on this tablet with existing toolchain.");
 run(cargo().args(["test","--locked","--offline","--lib","https_"]),"Native HTTPS integration checks")?;
 run(cargo().args(["test","--locked","--offline","--lib","tunnel_"]),"Native tunnel/discovery checks")?;
 let mut build=cargo();build.args(["build","--locked","--offline"]);for name in BINARIES{build.arg("--bin").arg(name);}
 run(&mut build,"Exact staged binary build")?;
 if digest(&lock)?!=lock_hash{return Err("Cargo.lock changed; no setup".into())}clean()?;
 let release=state.join(format!("release-{}-owner700",&EXACT[..12]));if !release.exists(){fs::DirBuilder::new().mode(0o700).create(&release).map_err(|_|"Private release refused")?;}private_dir(&release)?;
 let mut manifest=format!("source={EXACT}\n");
 for name in BINARIES{let dest=release.join(name);stage_binary(&target.join("debug").join(name),&dest)?;manifest.push_str(&format!("{name}={}\n",verified_exec_digest(&dest)?))}
 let p=release.join("manifest.txt");if p.exists(){if read_private(&p,8192)?!=manifest.as_bytes(){return Err("Staged release manifest differs".into())}}else{write_new(&p,manifest.as_bytes(),0o600)?;}
 sync_dir(&release)?;Ok(release)
}
fn derive_public(path:&Path)->Result<String,String>{
 let _=private_file(path,1024)?;
 let out=Command::new("/usr/bin/openssl").args(["pkey","-inform","DER","-in"]).arg(path).args(["-pubout","-outform","DER"]).output().map_err(|_|"Public key derivation failed")?;
 let prefix=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
 if !out.status.success()||out.stdout.len()!=44||out.stdout[..12]!=prefix{return Err("Public Ed25519 key derivation refused".into())}
 Ok(out.stdout[12..].iter().map(|v|format!("{v:02x}")).collect())
}
fn go()->Result<(),String>{
 let a:Vec<String>=env::args().skip(1).collect();
 if !(a.len()==4||a.len()==6)||a[0]!="prepare"||!io::stdin().is_terminal()||!io::stdout().is_terminal()||!valid_doc(&a[1]){return Err("prepare DEDICATED_DISCOVERY_DOC PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX] (owner terminal only)".into())}
 let mut seen=std::collections::BTreeSet::new();
 for pair in a[2..].chunks_exact(2){if !matches!(pair[0].as_str(),"chatgpt"|"gemini")||!seen.insert(pair[0].clone())||!valid_public(&pair[1]){return Err("Public enrollment refused".into())}}
 let state=Path::new(STATE);if !state.exists(){fs::DirBuilder::new().mode(0o700).create(state).map_err(|_|"Private stage refused")?;}private_dir(state)?;
 let owner=state.join("owner-config");if !owner.exists(){fs::DirBuilder::new().mode(0o700).create(&owner).map_err(|_|"Private owner config refused")?;}private_dir(&owner)?;
 if owner.join("rust-https-ingress-owner").exists()||owner.join("discovery-state").exists(){return Err("Previous owner enrollment exists; no automatic key/scope overwrite. Review locally.".into())}
 let cut=Path::new(CUT);private_dir(cut)?;
 let auth=Path::new(AUTH);private_dir(auth)?;
 let cloudflared=Path::new(CLOUDFLARED);if !cloudflared.is_file(){return Err("Existing native Termux cloudflared unavailable; no package installed".into())}
 let release=build(state)?;
 let setup=release.join("https_owner_setup");let _=verified_exec_digest(&setup)?;
 let mut cmd=Command::new(&setup);
 cmd.arg("prepare").arg(&owner).arg(cut.join("routes.json")).arg(cut.join("roots.json")).arg(cut.join("rust-production-profiles-main")).arg(auth).arg(&a[1]).arg(cloudflared).args(&a[2..]);
 run(&mut cmd,"Owner-only existing scope and discovery preparation")?;
 // This file contains public client keys, exact harmless recipe scope and
 // digests, not credentials or private signing keys. Copy only this bounded
 // generated descriptor; no discovery Doc ID, production path or auth file.
 let scope=read_private(&owner.join("rust-https-ingress-owner/owner.json"),8192)?;
 let text=std::str::from_utf8(&scope).map_err(|_|"Public scope descriptor invalid")?;
 if !text.starts_with("{\"schema_version\":1,")||!text.contains("\"client_public_key\"")||text.contains("refresh_token")||text.contains("private_key"){return Err("Public scope descriptor refused".into())}
 // Derive PUBLIC keys locally from dedicated newly-created key files using
 // installed OpenSSL. No private bytes are emitted or copied.
 let server=derive_public(&owner.join("rust-https-ingress-owner/server-key.pk8"))?;
 let discovery=derive_public(&owner.join("discovery-state/discovery-key.pk8"))?;
 let report=format!("HTTPS_ADAPTER_PREPARED\nServer PUBLIC key: {server}\nDiscovery owner PUBLIC key: {discovery}\nPublic signed scope descriptor: {text}\nExact candidate staged; existing worker, launcher, registry and tunnel unchanged.\nNo production or trial execution started.\n");
 print!("{report}");clipboard(&report);
 Ok(())
}
fn main(){if let Err(e)=go(){let report=format!("HTTPS_ADAPTER_PREPARE_STOPPED\n{e}\nExisting worker, launcher, registry and tunnel unchanged.\n");eprint!("{report}");clipboard(&report);std::process::exit(2)}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn public_only_parameter_validation(){assert!(valid_doc("private-doc-abc_123"));assert!(!valid_doc("https://example.com"));assert!(valid_public(&"aa".repeat(32)));assert!(!valid_public(&"AA".repeat(32)));assert!(!valid_public(&"00".repeat(32)));}
 #[test]fn private_staged_binary_exact_hash(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("https-adapter-prepare-test-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let source=root.join("source");let dest=root.join("dest");write_new(&source,b"abc",0o755).unwrap();stage_binary(&source,&dest).unwrap();assert_eq!(verified_exec_digest(&dest).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert_eq!(fs::metadata(&dest).unwrap().mode()&0o777,0o700);fs::write(&dest,b"changed").unwrap();assert!(stage_binary(&source,&dest).is_err());fs::remove_dir_all(root).unwrap();
 }
}
