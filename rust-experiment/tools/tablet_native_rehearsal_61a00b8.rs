//! Tablet-only fixed, offline Rust rehearsal. No production launch or Docs I/O.
//! It reads the existing repository and cached dependencies; all checkout,
//! target, temporary home and logs are created under a fresh private trial.
use std::{
    env,fs::{self,DirBuilder,File,OpenOptions},io::{self,Read,Write},
    os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,symlink},io::AsRawFd,process::CommandExt},
    path::{Path,PathBuf},process::{Command,Stdio,Child},thread,time::{Duration,Instant},
};
const SOURCE:&str="/root/projects/eclipse-rust-background-read-d96eb67";
const STATE:&str="/root/.local/state";
const TOOL:&str="/root/.local/state/rust-stage-toolchain";
const TRIAL:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const COMMIT:&str="61a00b89cf407b53eb1f6269bb99c346a126fa22";
const REMOTE:&str="https://github.com/rmtaa0916/eclipse-chat-bridge.git";
const LOG_CAP:usize=256*1024;
const HARD_CAP:u64=16*1024*1024;
type Result<T>=std::result::Result<T,String>;
unsafe extern "C" {fn geteuid()->u32;fn fcntl(fd:i32,cmd:i32,...)->i32;fn kill(pid:i32,sig:i32)->i32;}

fn fail(s:&str)->String{s.into()}
fn safe_dir(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p).map_err(|_|fail("required directory unavailable"))?;
    if !p.is_absolute()||p.canonicalize().map_err(|_|fail("directory identity unavailable"))?!=p||
        !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0{return Err(fail("unsafe directory identity"))}
    Ok(())
}
fn make_dir(p:&Path)->Result<()>{
    DirBuilder::new().mode(0o700).create(p).map_err(|_|fail("private trial directory could not be created; existing paths are never reused"))?;
    safe_dir(p)?;
    if fs::metadata(p).map_err(|_|fail("trial identity"))?.mode()&0o777!=0o700{return Err(fail("trial root must be private"))}
    Ok(())
}
fn check_file(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p).map_err(|_|fail("required executable unavailable"))?;
    if p.canonicalize().map_err(|_|fail("file identity unavailable"))?!=p||!m.is_file()||
        m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||m.mode()&0o111==0{return Err(fail("unsafe executable identity"))}
    Ok(())
}
fn installed_toolchain()->Result<PathBuf>{
    let d=Path::new(TOOL).join("rustup/toolchains");safe_dir(&d)?;
    let mut candidates=Vec::new();
    for e in fs::read_dir(&d).map_err(|_|fail("installed toolchain inventory unavailable"))?{
        let e=e.map_err(|_|fail("installed toolchain inventory unavailable"))?;
        let p=e.path();
        if safe_dir(&p).is_ok()&&["cargo","rustc","rustdoc"].iter().all(|x|check_file(&p.join("bin").join(x)).is_ok()){candidates.push(p)}
    }
    if candidates.len()!=1{return Err(fail("expected exactly one existing complete Rust toolchain; no automatic install or selection"))}
    Ok(candidates.remove(0))
}
fn new_log(path:&Path)->Result<File>{
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|_|fail("private log unavailable"))
}
fn config(cmd:&mut Command,root:&Path,bin:&Path){
    cmd.env_clear()
        .env("PATH",format!("{}:/usr/bin:/bin",bin.display()))
        .env("HOME",root.join("home")).env("XDG_CONFIG_HOME",root.join("home"))
        .env("TMPDIR",root.join("tmp")).env("LC_ALL","C")
        .env("GIT_CONFIG_NOSYSTEM","1").env("GIT_CONFIG_GLOBAL","/dev/null")
        .env("GIT_CONFIG_COUNT","0").env("GIT_TERMINAL_PROMPT","0")
        .env("CARGO_HOME",root.join("cargo-home")).env("CARGO_NET_OFFLINE","true")
        .env("RUSTUP_HOME",Path::new(TOOL).join("rustup"))
        .env("RUSTC",bin.join("rustc")).env("RUSTDOC",bin.join("rustdoc"))
        .env("CARGO_TARGET_DIR",root.join("target")).env("CARGO_BUILD_JOBS","2")
        .env("CARGO_INCREMENTAL","0").env("CARGO_PROFILE_DEV_DEBUG","0")
        .env("CARGO_PROFILE_TEST_DEBUG","0").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
}
fn nonblocking<T:AsRawFd>(pipe:&T)->Result<()>{
    // Linux F_GETFL/F_SETFL, O_NONBLOCK. No shell helper or dependency.
    let fd=pipe.as_raw_fd();
    let flags=unsafe{fcntl(fd,3)};
    if flags<0||unsafe{fcntl(fd,4,flags|0x800)}<0{return Err(fail("pipe setup failed"))}
    Ok(())
}
fn terminate(child:&mut Child){
    // Only the process group started by this program; never global pkill.
    let _=unsafe{kill(-(child.id() as i32),9)};
    let _=child.kill();let _=child.wait();
}
fn drain<R:Read>(r:&mut R,log:&mut File,observed:&mut u64,saved:&mut usize)->io::Result<bool>{
    let mut buf=[0;8192];
    for _ in 0..8{
        match r.read(&mut buf){
            Ok(0)=>return Ok(true),
            Ok(n)=>{
                *observed=observed.saturating_add(n as u64);
                let keep=n.min(LOG_CAP.saturating_sub(*saved));if keep!=0{log.write_all(&buf[..keep])?;*saved+=keep}
                if *observed>HARD_CAP{return Ok(false)}
            }
            Err(e)if e.kind()==io::ErrorKind::WouldBlock=>return Ok(false),
            Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(e),
        }
    }
    Ok(false)
}
fn run(root:&Path,bin:&Path,label:&str,cmd:&mut Command,limit:Duration)->Result<()>{
    config(cmd,root,bin);
    let mut lo=new_log(&root.join(format!("{label}.out")))?;
    let mut le=new_log(&root.join(format!("{label}.err")))?;
    let mut child=cmd.spawn().map_err(|_|fail("fixed command launch failed"))?;
    let mut out=child.stdout.take().ok_or_else(||fail("stdout unavailable"))?;
    let mut err=child.stderr.take().ok_or_else(||fail("stderr unavailable"))?;
    if nonblocking(&out).is_err()||nonblocking(&err).is_err(){terminate(&mut child);return Err(fail("nonblocking pipe unavailable"))}
    let start=Instant::now();let mut counts=0;let(mut so,mut se)=(0,0);let(mut eo,mut ee)=(false,false);
    let mut done=None;
    loop{
        if start.elapsed()>limit||counts>HARD_CAP{
            if done.is_none(){terminate(&mut child)}
            return Err(fail("command exceeded bounded time or output"))
        }
        let read=(||->io::Result<()>{
            if !eo{eo=drain(&mut out,&mut lo,&mut counts,&mut so)?}
            if !ee{ee=drain(&mut err,&mut le,&mut counts,&mut se)?}
            Ok(())
        })();
        if read.is_err(){if done.is_none(){terminate(&mut child)}return Err(fail("command log write failed"))}
        if counts>HARD_CAP{if done.is_none(){terminate(&mut child)}return Err(fail("command exceeded bounded output"))}
        if done.is_none(){
            match child.try_wait(){
                Ok(Some(status))=>done=Some((status,Instant::now())),
                Ok(None)=>(),
                Err(_)=>{terminate(&mut child);return Err(fail("command status unavailable"))}
            }
        }
        if let Some((status,at))=done.as_ref(){
            if eo&&ee{
                lo.sync_all().and_then(|_|le.sync_all()).map_err(|_|fail("log flush failed"))?;
                if !status.success(){return Err(fail("fixed command failed; see private bounded logs"))}
                println!("{label}: PASS ({} ms; {} bytes)",start.elapsed().as_millis(),counts);
                return Ok(())
            }
            // An escaped/retained descriptor is not considered clean completion.
            if at.elapsed()>Duration::from_secs(2){return Err(fail("command output cleanup incomplete"))}
        }
        thread::sleep(Duration::from_millis(20));
    }
}
fn git()->Command{
    let mut c=Command::new("/usr/bin/git");
    c.args(["-c","core.hooksPath=/dev/null","-c","credential.helper=","-c","protocol.file.allow=always","-c","maintenance.auto=false","-c","gc.auto=0"]);
    c
}
fn rehearsal()->Result<()>{
    if env::args_os().count()!=1{return Err(fail("this fixed trial accepts no arguments"))}
    let source=Path::new(SOURCE);safe_dir(source)?;safe_dir(&source.join(".git"))?;
    safe_dir(Path::new(STATE))?;safe_dir(Path::new(TOOL))?;
    let chain=installed_toolchain()?;let bin=chain.join("bin");
    let caches=Path::new(TOOL).join("cargo");safe_dir(&caches)?;
    let root=Path::new(TRIAL);make_dir(root)?;
    for name in ["home","tmp","cargo-home","empty-git-template","target"]{make_dir(&root.join(name))?}
    for cache in ["registry","git"]{
        let p=caches.join(cache);
        match fs::symlink_metadata(&p){
            Ok(_)=>{safe_dir(&p)?;symlink(&p,root.join("cargo-home").join(cache)).map_err(|_|fail("cache reuse unavailable"))?}
            Err(e)if e.kind()==io::ErrorKind::NotFound=>(),
            Err(_)=>return Err(fail("cache identity unavailable"))
        }
    }
    // Reuse existing Git objects via upload-pack, not a hardlink/worktree
    // registration that would mutate the source repository.
    let repo=root.join("repo");
    let mut c=git();c.args(["clone","--no-local","--no-checkout","--template"]).arg(root.join("empty-git-template")).arg(source).arg(&repo);
    run(root,&bin,"clone",&mut c,Duration::from_secs(120))?;
    safe_dir(&repo)?;safe_dir(&repo.join(".git"))?;
    let mut c=git();c.arg("-C").arg(&repo).args(["fetch","--no-tags","--depth=1",REMOTE,COMMIT]);
    run(root,&bin,"fetch",&mut c,Duration::from_secs(180))?;
    let mut c=git();c.arg("-C").arg(&repo).args(["checkout","--detach",COMMIT]);
    run(root,&bin,"checkout",&mut c,Duration::from_secs(120))?;
    let mut c=git();c.arg("-C").arg(&repo).args(["rev-parse","HEAD"]);
    run(root,&bin,"commit",&mut c,Duration::from_secs(15))?;
    if fs::read_to_string(root.join("commit.out")).map_err(|_|fail("commit check unavailable"))?.trim()!=COMMIT{return Err(fail("exact commit verification failed"))}
    let project=repo.join("rust-experiment");safe_dir(&project)?;
    // Existing toolchain and caches only. Cargo offline and locked; no rustup,
    // package manager, installation, production process or Docs credentials.
    let mut c=Command::new(bin.join("cargo"));c.current_dir(project).args(["test","--offline","--locked","--lib","native_","-j","2"]);
    run(root,&bin,"cargo-native-test",&mut c,Duration::from_secs(1200))?;
    let log=fs::read_to_string(root.join("cargo-native-test.out")).map_err(|_|fail("test summary unavailable"))?;
    let summary=log.lines().filter(|l|l.starts_with("test result: ok.")).last().ok_or_else(||fail("explicit test summary unavailable"))?;
    let passed=summary.strip_prefix("test result: ok. ").and_then(|v|v.split_whitespace().next()).and_then(|v|v.parse::<usize>().ok()).unwrap_or(0);
    if passed<19||!summary.contains(" passed; 0 failed;"){return Err(fail("native test results not verified"))}
    println!("{summary}");
    println!("Native rehearsal finished. Production bridge unchanged. Private trial data retained at {TRIAL}.");
    Ok(())
}
fn main(){if let Err(e)=rehearsal(){eprintln!("Native rehearsal stopped: {e}. Existing production bridge was not changed.");std::process::exit(1)}}
