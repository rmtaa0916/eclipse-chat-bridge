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
// Linux UAPI asm/fcntl.h diverges on ARM64 for AArch32 compatibility.
// Keep the std-only bootstrap tied to explicitly supported ABI values.
#[cfg(not(all(target_os="linux",any(target_arch="x86_64",target_arch="aarch64"))))]
compile_error!("native rehearsal supports Linux x86_64 and aarch64 only");
#[cfg(target_arch="aarch64")]const O_DIRECTORY:i32=1<<14;
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_DIRECTORY:i32=1<<16;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const O_NONBLOCK:i32=0x800;
const O_CLOEXEC:i32=0x80000;
const O_WRONLY:i32=1;
const O_CREAT:i32=0x40;
const O_EXCL:i32=0x80;
const F_GETFL:i32=3;
const F_SETFL:i32=4;
fn err_code(label:&str,e:io::Error)->String{format!("{label} (errno {})",e.raw_os_error().map(|n|n.to_string()).unwrap_or_else(||"unknown".into()))}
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
    let flags=unsafe{fcntl(fd,F_GETFL)};
    if flags<0||unsafe{fcntl(fd,F_SETFL,flags|O_NONBLOCK)}<0{return Err(err_code("pipe setup failed",io::Error::last_os_error()))}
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
fn rehearsal(created:&mut bool)->Result<()>{
    let source=Path::new(SOURCE);safe_dir(source)?;safe_dir(&source.join(".git"))?;
    safe_dir(Path::new(STATE))?;safe_dir(Path::new(TOOL))?;
    let chain=installed_toolchain()?;let bin=chain.join("bin");
    let caches=Path::new(TOOL).join("cargo");safe_dir(&caches)?;
    let root=Path::new(TRIAL);make_dir(root)?;*created=true;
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

const DIAG_DEST:&str="/root/projects/fixture-root";
const DIAG_NAME:&str="native-rehearsal-diagnostics-61a00b8.txt";
const DIAG_LIMIT:usize=12_000;
const STAGES:&[&str]=&["cargo-native-test","checkout","fetch","clone","commit"];
unsafe extern "C" {
 fn openat(dirfd:i32,path:*const std::ffi::c_char,flags:i32,...)->i32;
 fn linkat(olddir:i32,old:*const std::ffi::c_char,newdir:i32,new:*const std::ffi::c_char,flags:i32)->i32;
 fn unlinkat(dir:i32,path:*const std::ffi::c_char,flags:i32)->i32;
}
fn cstr(s:&str)->Result<std::ffi::CString>{std::ffi::CString::new(s).map_err(|_|fail("invalid diagnostic name"))}
fn same_meta(a:&fs::Metadata,b:&fs::Metadata)->bool{
 a.dev()==b.dev()&&a.ino()==b.ino()&&a.uid()==b.uid()&&a.mode()==b.mode()&&a.len()==b.len()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()
}
fn diag_dir(path:&Path,private:bool)->Result<File>{
 safe_dir(path)?;
 let f=OpenOptions::new().read(true).custom_flags(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC).open(path).map_err(|e|err_code("approved diagnostic directory unavailable",e))?;
 let a=f.metadata().map_err(|_|fail("diagnostic directory identity unavailable"))?;
 let b=fs::symlink_metadata(path).map_err(|_|fail("diagnostic directory identity unavailable"))?;
 if !a.is_dir()||a.uid()!=unsafe{geteuid()}||a.mode()&0o022!=0||(private&&a.mode()&0o777!=0o700)||a.dev()!=b.dev()||a.ino()!=b.ino()||path.canonicalize().map_err(|_|fail("diagnostic directory identity unavailable"))?!=path {return Err(fail("diagnostic directory identity changed"))}
 Ok(f)
}
fn read_diag_log(dir:&File,name:&str)->Result<Option<String>>{
 use std::os::fd::FromRawFd;
 let name=cstr(name)?;
 // Linux O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC; no symlink or traversal.
 let fd=unsafe{openat(dir.as_raw_fd(),name.as_ptr(),O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC)};
 if fd<0{let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::NotFound{return Ok(None)}return Err(err_code("diagnostic log refused",e))}
 let f=unsafe{File::from_raw_fd(fd)};
 let a=f.metadata().map_err(|_|fail("diagnostic log stat failed"))?;
 if !a.is_file()||a.uid()!=unsafe{geteuid()}||a.nlink()!=1||a.mode()&0o777!=0o600||a.len()>LOG_CAP as u64{return Err(fail("diagnostic log identity/size refused"))}
 let mut b=Vec::new();
 (&f).take((LOG_CAP+1) as u64).read_to_end(&mut b).map_err(|_|fail("diagnostic log read failed"))?;
 if b.len()>LOG_CAP||b.len() as u64!=a.len()||!same_meta(&a,&f.metadata().map_err(|_|fail("diagnostic log stat failed"))?){return Err(fail("diagnostic log changed during read"))}
 Ok(Some(String::from_utf8_lossy(&b).into_owned()))
}
fn safe_diag_line(line:&str,panic_context:bool)->Option<String>{
 let line=line.trim();let low=line.to_ascii_lowercase();
 let ordinary=["error:","error[","fatal:","warning:","caused by:","failed to ","no matching package","test result:","could not ","did not exit successfully","process didn't exit successfully"].iter().any(|p|low.starts_with(p));
 let panic_header=low.starts_with("thread '")&&low.contains(" panicked at ");
 let test_header=low.starts_with("---- ")&&low.ends_with(" stdout ----");
 let test_failed=low.starts_with("test ")&&low.ends_with(" ... failed");
 let panic_detail=panic_context&&(low.starts_with("assertion ")||low.starts_with("called ")&&low.contains("unwrap()")||
     low.starts_with("left:")||low.starts_with("right:")||low.starts_with("assertion failed:")||low.starts_with("panic:"));
 if !(ordinary||panic_header||test_header||test_failed||panic_detail){return None}
 if ["authorization","bearer","token","password","credential","secret","api_key","private key","cookie","oauth","ghp_","github_pat","ya29.","session_id"].iter().any(|needle|low.contains(needle)){return Some("[sensitive diagnostic suppressed]".into())}
 if line.chars().any(|c|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')){return Some("[unsafe diagnostic suppressed]".into())}
 let mut out=String::new();
 for word in line.split_whitespace(){
  let w=word.trim_start_matches(|c:char|matches!(c,'"'|'\''|'('| '['| '=' )||c=='\u{60}');
  let opaque=w.split(|c:char|!c.is_ascii_alphanumeric()&&c!='-'&&c!='_'&&c!='=').any(|p|p.len()>=32);
  let safe=if w.starts_with('/')||w.starts_with("~/")||w.contains("://")||w.contains('@')||w.contains("/root/")||w.contains("/home/")||w.contains("/data/")||opaque {"[redacted]"}else{word};
  if out.len()+safe.len()+1>280{out.push_str(" [clipped]");break}
  if !out.is_empty(){out.push(' ')}out.push_str(safe);
 }
 Some(out)
}
fn report_text(dir:&File,result:&str)->String{
 let mut report=format!("diagnostic_schema=1\ntrial_commit={COMMIT}\nresult={result}\nsource=enumerated rehearsal logs only\n");
 let mut selections=0usize;
 for stage in STAGES{
  for suffix in ["out","err"]{
   let name=format!("{stage}.{suffix}");
   match read_diag_log(dir,&name){
    Ok(None)=>report.push_str(&format!("{name}: not created\n")),
    Err(e)=>report.push_str(&format!("{name}: unavailable or unsafe ({e})\n")),
    Ok(Some(raw))=>{
     report.push_str(&format!("{name}: {} bytes examined\n",raw.len()));
     let mut priority=Vec::new();let mut ordinary=Vec::new();let mut panic_context=0usize;
     for line in raw.lines(){
      let trimmed=line.trim();let low=trimmed.to_ascii_lowercase();
      let header=low.starts_with("thread '")&&low.contains(" panicked at ")||low.starts_with("---- ")&&low.ends_with(" stdout ----");
      if header{panic_context=8}
      let context=panic_context>0;
      if let Some(s)=safe_diag_line(line,context){
       let detail=context&&(header||low.starts_with("assertion ")||low.starts_with("called ")||low.starts_with("left:")||low.starts_with("right:")||low.starts_with("panic:"));
       let list=if detail{&mut priority}else{&mut ordinary};
       if list.len()<48&&(detail||!list.contains(&s)){list.push(s)}
      }
      panic_context=panic_context.saturating_sub(1);
     }
     // Preserve separate panic blocks, not only the file's last six messages.
     // The cargo test stdout is enumerated first; continuations are bounded
     // to eight source lines after a recognized libtest header.
     for s in priority.into_iter().chain(ordinary.into_iter().take(10)){
      if selections>=60||report.len()+s.len()+8>DIAG_LIMIT-1000{break}
      report.push_str("  ");report.push_str(&s);report.push('\n');selections+=1;
     }
    }
   }
  }
 }
 report.push_str("Raw logs retained privately. A prior export does not verify completion or rerun commands.\n");
 report
}
fn write_diag_report(dir:&File,report:&str)->Result<()>{
 use std::os::fd::FromRawFd;
 if report.len()>DIAG_LIMIT{return Err(fail("diagnostic report exceeded cap"))}
 let final_name=cstr(DIAG_NAME)?;let temporary=cstr(&format!(".{DIAG_NAME}.tmp-{}",std::process::id()))?;
 let fd=unsafe{openat(dir.as_raw_fd(),temporary.as_ptr(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600u32)};
 if fd<0{return Err(err_code("diagnostic temporary file unavailable",io::Error::last_os_error()))}
 let mut f=unsafe{File::from_raw_fd(fd)};
 let result=(||->Result<()>{
  f.write_all(report.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|fail("diagnostic report write failed"))?;
  if unsafe{linkat(dir.as_raw_fd(),temporary.as_ptr(),dir.as_raw_fd(),final_name.as_ptr(),0)}!=0{return Err(err_code("diagnostic report already exists or atomic publication refused",io::Error::last_os_error()))}
  Ok(())
 })();
 let removed=unsafe{unlinkat(dir.as_raw_fd(),temporary.as_ptr(),0)}==0;
 if !removed{return Err(err_code("diagnostic publication cleanup incomplete",io::Error::last_os_error()))}
 result?;dir.sync_all().map_err(|_|fail("diagnostic report directory sync failed"))?;Ok(())
}
fn export_diagnostics(source:&Path,dest:&Path,result:&str,print:bool)->Result<()>{
 let dir=diag_dir(source,true)?;
 let report=report_text(&dir,result);
 if print{print!("{report}")}
 let out=diag_dir(dest,false)?;
 write_diag_report(&out,&report)
}
fn diagnostic_self_test()->Result<()>{
 println!("Diagnostic self-test ABI: {} O_DIRECTORY={O_DIRECTORY:#x} O_NOFOLLOW={O_NOFOLLOW:#x}",std::env::consts::ARCH);
 let t=std::env::temp_dir().canonicalize().map_err(|_|fail("test root unavailable"))?.join(format!("native-diagnostics-fixture-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|fail("test clock"))?.as_nanos()));
 make_dir(&t)?;
 let res=(||->Result<()>{
  let src=t.join("logs");let dest=t.join("report");make_dir(&src)?;make_dir(&dest)?;
  let mut f=new_log(&src.join("cargo-native-test.err"))?;
  f.write_all(b"error[E0308]: mismatched types at src/lib.rs:42\nerror: failed path /root/private/project\nerror: password=synthetic-do-not-disclose\nwarning: hidden URL https://example.invalid/opaque\nignored raw line synthetic-do-not-disclose\n").map_err(|_|fail("fixture write"))?;drop(f);
  let mut test_log=new_log(&src.join("cargo-native-test.out"))?;
  for (idx,variant) in ["Busy","UnsupportedKernel","InvalidRequest","Conflict","UnsafePath","GrantMismatch"].iter().enumerate(){
   writeln!(test_log,"---- production_dispatch::failure_{idx} stdout ----\nthread 'production_dispatch::failure_{idx}' panicked at src/production_dispatch.rs:{}:9:\ncalled `Result::unwrap()` on an `Err` value: {variant}\nassertion `left == right` failed\n  left: Err({variant})\n right: Ok(())\nraw unrelated diagnostic marker",100+idx).map_err(|_|fail("fixture write"))?;
  }drop(test_log);
  let mut f=new_log(&src.join("unrelated.txt"))?;f.write_all(b"error: unrelated private fixture").map_err(|_|fail("fixture write"))?;drop(f);
  symlink(src.join("unrelated.txt"),src.join("fetch.err")).map_err(|_|fail("fixture symlink"))?;
  export_diagnostics(&src,&dest,"synthetic prior failure",false)?;
  let report=fs::read_to_string(dest.join(DIAG_NAME)).map_err(|_|fail("fixture read"))?;
  for (idx,variant) in ["Busy","UnsupportedKernel","InvalidRequest","Conflict","UnsafePath","GrantMismatch"].iter().enumerate(){
   if !report.contains(&format!("src/production_dispatch.rs:{}:9",100+idx))||!report.contains(&format!("value: {variant}"))||!report.contains(&format!("left: Err({variant})")){return Err(fail("libtest failure block lost"))}
  }
  if report.contains("raw unrelated diagnostic marker")||!report.contains("right: Ok(())")||!report.contains("mismatched types at src/lib.rs:42")||!report.contains("fetch.err: unavailable or unsafe")||report.contains("/root/private")||report.contains("synthetic-do-not-disclose")||report.contains("example.invalid")||report.contains("unrelated private fixture")||export_diagnostics(&src,&dest,"replacement refused",false).is_ok(){return Err(fail("diagnostic fixture failed"))}
  if fs::read_to_string(dest.join(DIAG_NAME)).map_err(|_|fail("fixture read"))?!=report{return Err(fail("report overwritten"))}
  Ok(())
 })();
 let _=fs::remove_dir_all(&t);res?;
 println!("Diagnostic exporter self-test: PASS (error text, redaction, symlink/unrelated refusal, atomic no-overwrite)");Ok(())
}

fn main(){
 let args:Vec<_>=env::args_os().skip(1).collect();
 if args.as_slice()==["--self-test"]{
  if let Err(e)=diagnostic_self_test(){eprintln!("{e}");std::process::exit(1)}return
 }
 if args.as_slice()==["--export-prior"]{
  if let Err(e)=export_diagnostics(Path::new(TRIAL),Path::new(DIAG_DEST),"prior run: completion unverified",true){eprintln!("Diagnostic export stopped: {e}");std::process::exit(1)}return
 }
 if !args.is_empty(){eprintln!("Only fixed rehearsal, --export-prior or --self-test is supported.");std::process::exit(1)}
 let mut created=false;let result=rehearsal(&mut created);
 let summary=match &result{Ok(())=>"native rehearsal passed".to_owned(),Err(e)=>format!("native rehearsal stopped: {e}")};
 if created{
  if let Err(e)=export_diagnostics(Path::new(TRIAL),Path::new(DIAG_DEST),&summary,true){
   eprintln!("Native rehearsal result: {summary}. Diagnostic publication failed: {e}");std::process::exit(2)
  }
 }else{
  // No logs are claimed from another run. An existing trial may be exported
  // explicitly using --export-prior, without rerunning any command.
  println!("diagnostic_schema=1\ntrial_commit={COMMIT}\nresult={summary}\nsource=no new trial created");
 }
 if let Err(e)=result{eprintln!("Native rehearsal stopped: {e}. Existing production bridge was not changed.");std::process::exit(1)}
}

