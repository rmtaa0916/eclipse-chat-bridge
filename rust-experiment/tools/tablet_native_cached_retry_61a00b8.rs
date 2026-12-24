//! Tablet-only fixed, offline Rust rehearsal. No production launch or Docs I/O.
//! It reads the existing repository and cached dependencies; all checkout,
//! target, temporary home and logs are created under a fresh private trial.
use std::{
    env,ffi::CString,fs::{self,DirBuilder,File,OpenOptions},io::{self,Read,Write},
    os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt,symlink},ffi::OsStrExt,io::{AsRawFd,FromRawFd},process::CommandExt},
    path::{Path,PathBuf},process::{Command,Stdio,Child},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH},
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

#[repr(C)]struct OpenHow{flags:u64,mode:u64,resolve:u64}
unsafe extern "C"{fn syscall(num:isize,...)->isize;}
type Res<T>=std::result::Result<T,String>;
fn err(label:&str,e:std::io::Error)->String{format!("{label} errno={}",e.raw_os_error().unwrap_or(-1))}
fn pin(p:&Path,dir:bool)->Res<File>{
 let root=File::open("/").map_err(|e|err("root open",e))?;
 let rel=p.strip_prefix("/").map_err(|_|"not absolute".to_owned())?;
 let name=CString::new(rel.as_os_str().as_bytes()).map_err(|_|"invalid name".to_owned())?;
 let how=OpenHow{flags:((1<<21)|O_CLOEXEC|if dir{O_DIRECTORY}else{0}) as u64,mode:0,resolve:0x02|0x04|0x08};
 let fd=unsafe{syscall(437,root.as_raw_fd(),name.as_ptr(),&how as *const OpenHow,std::mem::size_of::<OpenHow>())};
 if fd<0{return Err(err("openat2",std::io::Error::last_os_error()))}
 Ok(unsafe{File::from_raw_fd(fd as i32)})
}
fn diff(a:&fs::Metadata,b:&fs::Metadata)->Vec<&'static str>{
 let mut v=Vec::new();
 macro_rules! d{($($f:ident),*)=>{$(if a.$f()!=b.$f(){v.push(stringify!($f));})*}}
 d!(dev,ino,len,mode,uid,nlink,mtime,mtime_nsec,ctime,ctime_nsec);
 v
}
fn compare(label:&str,a:&fs::Metadata,b:&fs::Metadata){println!("{label}: {}",if diff(a,b).is_empty(){"same".to_owned()}else{diff(a,b).join(",")});}
struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn probe(label:&str,base:&Path)->Res<()>{
 let base=base.canonicalize().map_err(|e|err("base canonicalize",e))?;
 let nonce=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock".to_owned())?.as_nanos();
 let t=base.join(format!("native-identity-fixture-{}-{nonce}",std::process::id()));
 DirBuilder::new().mode(0o700).create(&t).map_err(|e|err("fixture create",e))?;
 let _guard=Temp(t.clone());
 let bin=t.join("bin");DirBuilder::new().mode(0o700).create(&bin).map_err(|e|err("bin create",e))?;
 let p=bin.join("fixture");fs::copy(env::current_exe().map_err(|e|err("test executable",e))?,&p).map_err(|e|err("fixture copy",e))?;
 fs::set_permissions(&p,fs::Permissions::from_mode(0o500)).map_err(|e|err("fixture mode",e))?;
 let path_meta=fs::metadata(&p).map_err(|e|err("path metadata",e))?;
 let pinned=pin(&p,false)?;let pin_meta=pinned.metadata().map_err(|e|err("pin metadata",e))?;
 let mut proc=File::open(format!("/proc/self/fd/{}",pinned.as_raw_fd())).map_err(|e|err("procfd open",e))?;
 let proc_meta=proc.metadata().map_err(|e|err("procfd metadata",e))?;
 let regular=OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_CLOEXEC).open(&p).map_err(|e|err("direct open",e))?;
 let regular_meta=regular.metadata().map_err(|e|err("direct metadata",e))?;
 println!("scope={label}");
 compare("path vs pinned",&path_meta,&pin_meta);compare("pinned vs procfd",&pin_meta,&proc_meta);compare("pinned vs direct",&pin_meta,&regular_meta);
 let count=std::io::copy(&mut proc,&mut std::io::sink()).map_err(|e|err("procfd read",e))?;
 println!("procfd length equals pin: {}",count==pin_meta.len());
 compare("before vs after procfd",&proc_meta,&proc.metadata().map_err(|e|err("procfd after",e))?);
 compare("first pin vs new pin",&pin_meta,&pin(&p,false)?.metadata().map_err(|e|err("fresh pin metadata",e))?);
 compare("directory pins",&pin(&bin,true)?.metadata().map_err(|e|err("directory pin metadata",e))?,&pin(&bin,true)?.metadata().map_err(|e|err("fresh directory pin metadata",e))?);
 Ok(())
}

const TEST_PREFIX:&str="eclipse_bridge_rust_experiment-";
fn exact_test_binary(line:&str)->Result<Option<String>>{
 let l=line.trim();
 let Some(p)=l.strip_prefix("Running unittests src/lib.rs (").and_then(|v|v.strip_suffix(')')) else{return Ok(None)};
 // Cargo's display path is not an authority. Extract only exact known
 // crate basename, irrespective of relative, host, triple, or abbreviated
 // directories; never trust or execute the displayed path.
 let path=Path::new(p);
 let name=path.file_name().and_then(|s|s.to_str()).ok_or_else(||fail("invalid test binary name"))?;
 let hash=name.strip_prefix(TEST_PREFIX).ok_or_else(||fail("unexpected test binary name"))?;
 if hash.len()!=16||!hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(fail("unexpected test binary hash name"))}
 Ok(Some(name.to_owned()))
}
fn known_target_binary(trial:&Path,name:&str)->Result<PathBuf>{
 let target=trial.join("target");safe_dir(&target)?;
 println!("cached test basename: {name}");
 let mut relatives=vec![PathBuf::from("debug/deps").join(name)];
 // Fixed standard host triples. Also permit a bounded existing Linux host
 // triple directory matching our actual architecture and lexical format.
 let arch=std::env::consts::ARCH;
 let prefix=format!("{arch}-");
 let mut count=0usize;
 for entry in fs::read_dir(&target).map_err(|_|fail("target inventory unavailable"))?{
  count+=1;if count>128{return Err(fail("target inventory exceeded bound"))}
  let entry=entry.map_err(|_|fail("target inventory unavailable"))?;
  let Some(triple)=entry.file_name().to_str().map(str::to_owned) else{continue};
  if triple.len()>64||!triple.starts_with(&prefix)||!triple.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')||
    !(triple.contains("-linux-")||triple.ends_with("-linux-android")){continue}
  if !entry.file_type().map_err(|_|fail("target triple type unavailable"))?.is_dir(){continue}
  if relatives.len()>=16{return Err(fail("too many target triple layouts"))}
  relatives.push(PathBuf::from(triple).join("debug/deps").join(name));
 }
 relatives.sort();relatives.dedup();
 let mut found=Vec::new();
 for relative in relatives{
  let candidate=target.join(&relative);
  match fs::symlink_metadata(&candidate){
   Ok(_)=>{
    safe_dir(candidate.parent().ok_or_else(||fail("test parent unavailable"))?)?;
    check_file(&candidate)?;
    if candidate.canonicalize().map_err(|_|fail("candidate identity unavailable"))?!=candidate||!candidate.starts_with(&target){return Err(fail("target candidate escaped"))}
    println!("cached test candidate: {}",relative.display());
    found.push(candidate)
   },
   Err(e)if e.kind()==io::ErrorKind::NotFound=>println!("not present: {}",relative.display()),
   Err(_)=>return Err(fail("target candidate unavailable"))
  }
 }
 if found.len()!=1{return Err(fail("exact cached test candidate missing or ambiguous"))}
 Ok(found.remove(0))
}
fn validate_cached_binary(trial:&Path)->Result<(PathBuf,fs::Metadata)>{
 let dir=diag_dir(trial,true)?;
 let commit=read_diag_log(&dir,"commit.out")?.ok_or_else(||fail("prior commit evidence absent"))?;
 if commit.trim()!=COMMIT{return Err(fail("wrong cached trial commit"))}
 let log=read_diag_log(&dir,"cargo-native-test.err")?.ok_or_else(||fail("prior cargo log absent"))?;
 let mut names=Vec::new();
 for line in log.lines(){if let Some(p)=exact_test_binary(line)?{if !names.contains(&p){names.push(p)}}}
 if names.len()!=1{return Err(fail("exact prior test binary manifest missing/ambiguous; no glob used"))}
 let binary=known_target_binary(trial,&names.remove(0))?;safe_dir(binary.parent().ok_or_else(||fail("test parent unavailable"))?)?;check_file(&binary)?;
 let meta=fs::symlink_metadata(&binary).map_err(|e|err_code("test binary stat refused",e))?;
 if meta.nlink()!=1||meta.len()<4||meta.len()>512*1024*1024{return Err(fail("test binary type/size refused"))}
 let f=OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK).open(&binary).map_err(|e|err_code("test binary open refused",e))?;
 let m=f.metadata().map_err(|e|err_code("test binary metadata refused",e))?;
 if !same_meta(&meta,&m){return Err(fail("test binary changed before verification"))}
 let mut header=[0u8;4];(&f).read_exact(&mut header).map_err(|_|fail("test binary ELF header unavailable"))?;
 if &header!=b"\x7fELF"||!same_meta(&m,&f.metadata().map_err(|e|err_code("test binary metadata refused",e))?){return Err(fail("cached test is not the verified native ELF"))}
 Ok((binary,m))
}
fn retry_fixture_test()->Result<()>{
 diagnostic_self_test()?;
 let expected=format!("{TEST_PREFIX}0123456789abcdef");
 for displayed in [expected.clone(),format!("{TRIAL}/target/debug/deps/{expected}"),format!("../../target/debug/deps/{expected}"),format!("/synthetic/host/root/target/aarch64-unknown-linux-gnu/debug/deps/{expected}")]{
  let line=format!(" Running unittests src/lib.rs ({displayed})");
  if exact_test_binary(&line)?.as_deref()!=Some(expected.as_str()){return Err(fail("binary manifest parsing test failed"))}
 }
 if exact_test_binary(" Running unittests src/lib.rs (/tmp/unrelated)").is_ok()||
  exact_test_binary("Running unittests src/lib.rs (eclipse_bridge_rust_experiment-../../bad)").is_ok()||
  exact_test_binary("not a manifest")?.is_some(){return Err(fail("hostile binary manifest accepted"))}
 println!("Cached test manifest parser: PASS");probe("synthetic-visible",&std::env::temp_dir())?;Ok(())
}
fn retry()->Result<()>{
 let trial=Path::new(TRIAL);
 let (binary,identity)=validate_cached_binary(trial)?;
 let root=Path::new("/tmp").canonicalize().map_err(|_|fail("visible temp root unavailable"))?.join(format!("eclipse-rust-native-retry-61a00b8-{}",SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|fail("clock"))?.as_nanos()));
 if root.components().any(|x|x.as_os_str().to_str().is_some_and(|s|s.starts_with('.')&&s!=".")){return Err(fail("visible fixture root contains hidden component"))}
 make_dir(&root)?;
 for d in ["tmp","home","cargo-home","target"]{make_dir(&root.join(d))?}
 for (label,path) in [("visible",root.join("tmp")),("previous-hidden",trial.join("tmp"))]{
  if let Err(e)=probe(label,&path){println!("scope={label} identity probe failed: {e}")}
 }
 let bin=installed_toolchain()?.join("bin");
 if !same_meta(&identity,&fs::symlink_metadata(&binary).map_err(|_|fail("test binary unavailable"))?){return Err(fail("cached test identity changed before launch"))}
 let mut c=Command::new(&binary);c.current_dir(trial.join("repo/rust-experiment")).args(["native_","--nocapture","--test-threads=1"]);
 let result=run(&root,&bin,"cargo-native-test",&mut c,Duration::from_secs(300));
 let report=report_text(&diag_dir(&root,true)?,if result.is_ok(){"cached native test process exited zero"}else{"cached native test process failed"});
 print!("{report}");
 let unchanged=same_meta(&identity,&fs::symlink_metadata(&binary).map_err(|_|fail("cached test binary unavailable after run"))?);
 println!("cached binary unchanged: {unchanged}");
 if !unchanged{return Err(fail("cached test identity changed"))}
 result?;
 let log=read_diag_log(&diag_dir(&root,true)?,"cargo-native-test.out")?.ok_or_else(||fail("cached test output absent"))?;
 let summary=log.lines().filter(|l|l.starts_with("test result: ok.")).last().ok_or_else(||fail("explicit success summary absent"))?;
 let passed=summary.strip_prefix("test result: ok. ").and_then(|v|v.split_whitespace().next()).and_then(|v|v.parse::<usize>().ok()).unwrap_or(0);
 if passed<19||!summary.contains(" passed; 0 failed;"){return Err(fail("cached native result below expected coverage"))}
 println!("{summary}");println!("Cached native retry complete; no rebuild or production change.");Ok(())
}
fn main(){
 let a:Vec<_>=env::args_os().skip(1).collect();
 let r=if a.is_empty(){retry()}else if a.as_slice()==["--self-test"]{retry_fixture_test()}else{Err(fail("only fixed retry or --self-test is supported"))};
 if let Err(e)=r{eprintln!("Cached native retry stopped: {e}");std::process::exit(1)}
}
