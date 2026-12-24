//! One exact staging bootstrap: existing isolated checkout, offline Cargo
//! cache and existing toolchain. Never touches the live production target.
use std::{env,path::Path,process::{Command,Stdio},io::{Read,Write},time::{Instant,Duration}};
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const SOURCE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
const EXACT:&str="07233a6a3ffd36183dafcc31da77360ad7e38147";
const PRIOR:&str="19c381eb0dc19241a61f2683206c704d57f4ff1e";
fn clipboard(s:&str){
 let helper=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
 if helper.is_file(){if let Ok(mut child)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
  if let Some(mut input)=child.stdin.take(){let _=input.write_all(s.as_bytes());}
  let deadline=Instant::now()+Duration::from_secs(2);loop{match child.try_wait(){Ok(Some(_))=>break,Ok(None)if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(40)),_=>{let _=child.kill();let _=child.wait();break}}}
 }}
}
fn safe_diagnostic(raw:&str)->String{
 // Copy only enumerated fixture diagnostics and enum values, never arbitrary
 // child stderr, paths, command arguments, or authorization data.
 let labels=["Installed Git profile refused:","Profile creation refused:","Fixture root refused:","Owner recipe refused:","Fixture state refused:","Fixture review refused:","Registered fixture preparation:","Fixture stopped safely:","Fixture stopped:","Receipt-only duplicate check refused:","Unexpected duplicate check:"];
 let codes=["InvalidProfile","UnsafePath","Changed","UnsupportedKernel","Storage","UnsafeState","GrantMismatch","MissingApproval","Scope","Root","Profile","Approval","Receipt","History","Remote","Lease","UncertainHold","Deferred","HistoricalHold"];
 for line in raw.lines().rev(){for label in labels{if let Some(rest)=line.trim().strip_prefix(label){
  let code=rest.split([';',' ','{',',']).find(|s|!s.is_empty()).unwrap_or("");
  if codes.contains(&code){return format!("{label} {code}");}
 }}}
 "No matching verified fixture receipt; see bounded terminal message.".into()
}
fn run(c:&mut Command,label:&str)->Result<(),String>{
 let rc=c.status().map_err(|e|format!("{label}: {:?}",e.kind()))?;
 if rc.success(){Ok(())}else{Err(format!("{label} refused ({rc})"))}
}
fn capture(c:&mut Command,label:&str)->Result<String,String>{
 let out=c.output().map_err(|e|format!("{label}: {:?}",e.kind()))?;
 if !out.status.success()||out.stdout.len()>8192{return Err(format!("{label} stopped safely"))}
 String::from_utf8(out.stdout).map(|s|s.trim().into()).map_err(|_|format!("{label} invalid output"))
}
fn real_dir(p:&Path)->Result<(),String>{if !p.is_dir()||p.canonicalize().map_err(|_|"Existing directory unavailable")?!=p{return Err("Existing isolated directory unavailable or replaced".into())}Ok(())}
fn go()->Result<(),String>{
 let args:Vec<String>=env::args().skip(1).collect();if args.len()!=9{return Err("Expected BASE, six private Docs IDs, existing auth root and exact request ID".into())}
 let trial=Path::new(TRIAL);let repo=trial.join("repo");let target=trial.join("target");let cache=trial.join("cargo-home");let tool=Path::new(TOOL);
 for p in [trial,repo.as_path(),target.as_path(),cache.as_path(),tool]{real_dir(p)?;}
 if !repo.join(".git").is_dir()||!repo.join("rust-experiment/Cargo.lock").is_file(){return Err("Prior isolated checkout unavailable".into())}
 let git=||{let mut c=Command::new("/usr/bin/git");c.arg("-C").arg(&repo);c};
 let head=capture(git().args(["rev-parse","HEAD"]),"isolated prior HEAD")?;
 if head!=PRIOR&&head!=EXACT{return Err("Unknown isolated prior HEAD; no checkout modified".into())}
 if !capture(git().args(["status","--porcelain","--untracked-files=no"]),"isolated tracked status")?.is_empty(){return Err("Isolated tracked files changed; no checkout modified".into())}
 if head!=EXACT{
  println!("Fetching exact isolated registered fixture revision.");
  run(git().args(["fetch","--no-tags","--depth=1",SOURCE,EXACT]),"candidate fetch")?;
  run(git().args(["checkout","--detach",EXACT]),"candidate checkout")?;
 }
 if capture(git().args(["rev-parse","HEAD"]),"candidate HEAD")?!=EXACT||!capture(git().args(["status","--porcelain","--untracked-files=no"]),"candidate tracked status")?.is_empty(){return Err("Exact source checkout refused".into())}
 let toolchains=tool.join("rustup/toolchains");real_dir(&toolchains)?;
 let mut candidates=Vec::new();
 for e in std::fs::read_dir(&toolchains).map_err(|_|"Existing toolchain inventory unavailable")?{
  let p=e.map_err(|_|"Existing toolchain inventory refused")?.path().join("bin");
  if p.join("cargo").is_file()&&p.join("rustc").is_file()&&p.join("rustdoc").is_file(){candidates.push(p);}
 }
 if candidates.len()!=1{return Err("Exactly one existing complete Rust toolchain required; none installed or selected automatically".into())}
 let bin_dir=candidates.pop().unwrap();let cargo=bin_dir.join("cargo");let rustc=bin_dir.join("rustc");let rustdoc=bin_dir.join("rustdoc");
 let inherited=env::var_os("PATH").unwrap_or_default();
 let path=env::join_paths(std::iter::once(bin_dir).chain(env::split_paths(&inherited))).map_err(|_|"Invalid existing PATH")?;
 let mut cmd=Command::new(cargo);
 cmd.current_dir(repo.join("rust-experiment")).env("RUSTUP_HOME",tool.join("rustup")).env("CARGO_HOME",&cache).env("PATH",path)
 .env("RUSTC",rustc).env("RUSTDOC",rustdoc).env("CARGO_NET_OFFLINE","true").env("CARGO_TARGET_DIR",&target).env("CARGO_BUILD_JOBS","2").env("CARGO_INCREMENTAL","0").env("CARGO_PROFILE_DEV_DEBUG","0")
 .args(["build","--locked","--offline","--bin","registered_fixture_trial"]).stdin(Stdio::null());
 println!("Compiling isolated fixture with existing offline toolchain and cache; production binary untouched.");
 run(&mut cmd,"isolated Cargo build")?;
 let binary=target.join("debug/registered_fixture_trial");
 if !binary.is_file(){return Err("Expected isolated fixture binary unavailable".into())}
 let mut child=Command::new(binary).args(args).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::piped()).spawn().map_err(|e|format!("Fixture launch failed: {:?}",e.kind()))?;
 let mut pipe=child.stderr.take().ok_or("Fixture error stream unavailable")?;
 let mut tail=Vec::new();let mut buf=[0u8;1024];loop{let n=pipe.read(&mut buf).map_err(|_|"Fixture error stream stopped")?;if n==0{break}let _=std::io::stderr().write_all(&buf[..n]);tail.extend_from_slice(&buf[..n]);if tail.len()>4096{let excess=tail.len()-4096;tail.drain(..excess);}}
 let rc=child.wait().map_err(|_|"Fixture exit unavailable")?;
 if rc.success(){Ok(())}else{let detail=safe_diagnostic(&String::from_utf8_lossy(&tail));Err(format!("{detail} (exit {})",rc.code().unwrap_or(-1)))}
}
fn main(){if let Err(e)=go(){let report=format!("REGISTERED_DOCS_FIXTURE: FAIL\n{e}\nproduction_unchanged=true\n");eprint!("{report}");clipboard(&report);std::process::exit(2)}}
