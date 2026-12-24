//! Standalone synthetic kernel capability probe; no private file access,
//! network, installation, remote jobs or production Bridge changes.
use std::{env,ffi::CString,fs::{self,File,OpenOptions,DirBuilder},io::{Read,Write},
 os::unix::{fs::{DirBuilderExt,FileExt,MetadataExt,OpenOptionsExt,PermissionsExt,symlink},io::{AsRawFd,FromRawFd},process::{CommandExt,ExitStatusExt}},
 path::{Path,PathBuf},process::{Command,Stdio,Child},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
#[cfg(not(all(any(target_os="linux",target_os="android"),any(target_arch="aarch64",target_arch="x86_64"))))]
compile_error!("Linux or Android aarch64/x86_64 only");
#[cfg(target_arch="aarch64")]const O_DIRECTORY:i32=1<<14;
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="aarch64")]const SYS_MEMFD:isize=279;
#[cfg(target_arch="x86_64")]const O_DIRECTORY:i32=1<<16;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
#[cfg(target_arch="x86_64")]const SYS_MEMFD:isize=319;
const O_PATH:i32=1<<21;const O_CLOEXEC:i32=0x80000;const O_NONBLOCK:i32=0x800;
const SYS_OPENAT2:isize=437;const MAX:u64=32*1024*1024;
#[repr(C)]struct How{flags:u64,mode:u64,resolve:u64}
unsafe extern "C"{fn syscall(n:isize,...)->isize;fn geteuid()->u32;fn fcntl(fd:i32,cmd:i32,...)->i32;fn fchmod(fd:i32,mode:u32)->i32;fn kill(pid:i32,sig:i32)->i32;}
type R<T>=Result<T,String>;
fn err(label:&str,e:std::io::Error)->String{format!("{label}: errno={}",e.raw_os_error().unwrap_or(-1))}
fn os(label:&str)->String{err(label,std::io::Error::last_os_error())}
unsafe extern "C"{fn openat(dir:i32,path:*const std::ffi::c_char,flags:i32,...)->i32;}
#[link(name="dl")] unsafe extern "C"{fn dlsym(handle:*mut std::ffi::c_void,symbol:*const std::ffi::c_char)->*mut std::ffi::c_void;}
fn pin(base:&File,name:&str,flags:i32)->R<File>{
 if name.starts_with('/')||name.is_empty()||name.split('/').any(|v|v.is_empty()||v=="."||v==".."){return Err("relative path refused".into())}
 let mut dir=base.try_clone().map_err(|e|err("dir duplicate",e))?;
 let parts:Vec<_>=name.split('/').collect();
 for (i,part) in parts.iter().enumerate(){
  let c=CString::new(*part).map_err(|_|"invalid synthetic name".to_owned())?;
  let last=i+1==parts.len();
  let actual=if last{flags|O_NOFOLLOW|O_CLOEXEC}else{O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK};
  let raw=unsafe{openat(dir.as_raw_fd(),c.as_ptr(),actual)};
  if raw<0{return Err(os("POSIX openat"))}
  let next=unsafe{File::from_raw_fd(raw)};
  let m=md(&next)?;
  if m.file_type().is_symlink()||m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||
    (!last&&!m.is_dir())||(last&&flags&O_DIRECTORY!=0&&!m.is_dir())||
    (last&&flags&O_DIRECTORY==0&&!m.is_file()){return Err("descriptor type/owner/mode refused".into())}
  dir=next;
 }
 Ok(dir)
}
fn raw_openat2_optional(base:&File)->R<()>{
 let c=CString::new("image").unwrap();
 let how=How{flags:(O_PATH|O_CLOEXEC) as u64,mode:0,resolve:0x01|0x02|0x04|0x08};
 let fd=unsafe{syscall(SYS_OPENAT2,base.as_raw_fd(),c.as_ptr(),&how as *const How,std::mem::size_of::<How>())};
 if fd<0{return Err(os("raw openat2"))}drop(unsafe{File::from_raw_fd(fd as i32)});
 Ok(())
}
fn diffs(a:&fs::Metadata,b:&fs::Metadata)->Vec<&'static str>{
 let mut v=Vec::new();macro_rules! d{($($f:ident),*)=>{$(if a.$f()!=b.$f(){v.push(stringify!($f));})*}}
 d!(dev,ino,len,mode,uid,nlink,mtime,mtime_nsec,ctime,ctime_nsec);v
}
fn exact(label:&str,a:&fs::Metadata,b:&fs::Metadata)->R<()>{let d=diffs(a,b);if d.is_empty(){Ok(())}else{Err(format!("{label}: fields={}",d.join(",")))}}
fn md(f:&File)->R<fs::Metadata>{f.metadata().map_err(|e|err("fstat",e))}
fn read_at(f:&File,b:&mut[u8],off:u64)->R<usize>{loop{match f.read_at(b,off){Ok(n)=>return Ok(n),Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>(),Err(e)=>return Err(err("pread",e))}}}
struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn scratch()->R<Temp>{
 let base=env::temp_dir().canonicalize().map_err(|e|err("temporary directory",e))?;
 let id=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock unavailable".to_owned())?.as_nanos();
 let p=base.join(format!("native-host-capability-{}-{id}",std::process::id()));
 DirBuilder::new().mode(0o700).create(&p).map_err(|e|err("private scratch",e))?;
 let m=fs::symlink_metadata(&p).map_err(|e|err("scratch metadata",e))?;
 if m.uid()!=unsafe{geteuid()}||!m.is_dir()||m.mode()&0o777!=0o700{return Err("scratch ownership/mode refused".into())}
 Ok(Temp(p))
}
fn create_fixture(t:&Path)->R<File>{
 let p=t.join("image");fs::copy(env::current_exe().map_err(|e|err("self exe",e))?,&p).map_err(|e|err("synthetic copy",e))?;
 fs::set_permissions(&p,fs::Permissions::from_mode(0o500)).map_err(|e|err("fixture chmod",e))?;
 fs::create_dir(t.join("subdir")).map_err(|e|err("fixture directory",e))?;
 symlink("image",t.join("file-link")).map_err(|e|err("fixture symlink",e))?;
 symlink("subdir",t.join("dir-link")).map_err(|e|err("fixture directory symlink",e))?;
 File::open(t).map_err(|e|err("scratch pin",e))
}
fn nofollow(t:&Path,base:&File)->R<()>{
 let file=pin(base,"image",O_PATH)?;if !md(&file)?.is_file(){return Err("regular pin refused".into())}
 pin(base,"subdir",O_PATH|O_DIRECTORY)?;
 for name in ["file-link","dir-link","dir-link/../image","../image"]{if pin(base,name,O_PATH).is_ok(){return Err("POSIX descriptor traversal accepted symbolic link or traversal".into())}}
 if OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC).open(t.join("file-link")).is_ok(){return Err("O_NOFOLLOW accepted symbolic link".into())}
 Ok(())
}
fn identity(t:&Path,base:&File)->R<File>{
 let path=fs::symlink_metadata(t.join("image")).map_err(|e|err("lstat",e))?;
 let guard=pin(base,"image",O_PATH)?;let read=pin(base,"image",O_NONBLOCK)?;
 let a=md(&read)?;exact("path-readable",&path,&a)?;exact("guard-readable",&md(&guard)?,&a)?;
 if !a.is_file()||a.uid()!=unsafe{geteuid()}||a.mode()&0o022!=0||a.mode()&0o111==0||a.mode()&0o6000!=0||a.len()>MAX{return Err("fixture identity refused".into())}
 let mut buf=[0u8;32768];let mut off=0u64;
 loop{let n=read_at(&read,&mut buf,off)?;if n==0{break}off+=n as u64;if off>MAX{return Err("fixture bound exceeded".into())}}
 if off!=a.len(){return Err("fixture read length mismatch".into())}
 exact("read-before-after",&a,&md(&read)?)?;
 exact("reopened-readable",&a,&md(&pin(base,"image",O_NONBLOCK)?)?)?;
 Ok(read)
}
fn sealed(source:&File)->R<File>{
 let before=md(source)?;
 let name=CString::new("native-host-synthetic").unwrap();
 let symbol=CString::new("memfd_create").unwrap();
 let ptr=unsafe{dlsym(std::ptr::null_mut(),symbol.as_ptr())};
 if ptr.is_null(){return Err("libc memfd_create unavailable; no raw syscall fallback".into())}
 let create:unsafe extern "C" fn(*const std::ffi::c_char,u32)->i32=unsafe{std::mem::transmute(ptr)};
 let raw=unsafe{create(name.as_ptr(),3u32)};
 if raw<0{return Err(os("memfd"))}
 let mut image=unsafe{File::from_raw_fd(raw as i32)};
 let mut buf=[0u8;32768];let mut off=0u64;
 loop{let n=read_at(source,&mut buf,off)?;if n==0{break}
  image.write_all(&buf[..n]).map_err(|e|err("memfd write",e))?;
  off+=n as u64;if off>MAX{return Err("memfd bound exceeded".into())}
 }
 if off!=before.len(){return Err("memfd length mismatch".into())}
 exact("sealed-source-before-after",&before,&md(source)?)?;
 let fd=image.as_raw_fd();if unsafe{fchmod(fd,0o500)}!=0{return Err(os("memfd chmod"))}
 if unsafe{fcntl(fd,1033,15)}!=0{return Err(os("memfd seal"))}
 if unsafe{fcntl(fd,1034)}!=15{return Err(os("memfd seals not exact"))}
 if image.write_at(b"x",0).is_ok(){return Err("sealed memfd remained writable".into())}
 let mut copied=[0u8;32768];let mut pos=0u64;
 while pos<off{
  let n=read_at(source,&mut buf,pos)?;let m=read_at(&image,&mut copied,pos)?;
  if n==0||n!=m||buf[..n]!=copied[..m]{return Err("sealed content mismatch".into())}pos+=n as u64;
 }
 exact("source after comparison",&before,&md(source)?)?;
 Ok(image)
}
fn launch(image:&File,arg:&str)->R<Child>{
 let fd=image.as_raw_fd();
 let mut cmd=Command::new(format!("/proc/self/fd/{fd}"));
 cmd.arg0("native-host-capability").arg(arg).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0);
 unsafe{cmd.pre_exec(move||{let f=fcntl(fd,1);if f<0||fcntl(fd,2,f&!1)<0{return Err(std::io::Error::last_os_error())}Ok(())});}
 cmd.spawn().map_err(|e|err("sealed child spawn",e))
}
fn terminate(c:&mut Child)->R<std::process::ExitStatus>{
 if unsafe{kill(-(c.id() as i32),9)}!=0{let _=c.kill();let _=c.wait();return Err(os("child process group kill"))}
 c.wait().map_err(|e|err("child reap",e))
}
fn child_test(image:&File)->R<()>{
 let mut c=launch(image,"--child-echo")?;let start=Instant::now();
 let status=loop{if let Some(s)=c.try_wait().map_err(|e|err("echo wait",e))?{break s}
  if start.elapsed()>Duration::from_secs(3){let _=terminate(&mut c);return Err("echo child timeout".into())}thread::sleep(Duration::from_millis(10));};
 let mut out=String::new();c.stdout.take().ok_or_else(||"child stdout missing".to_owned())?.take(256).read_to_string(&mut out).map_err(|e|err("child stdout",e))?;
 if !status.success()||out.trim()!="NATIVE_HOST_CHILD_OK"{return Err("sealed child did not return exact marker".into())}Ok(())
}
fn timeout_test(image:&File)->R<()>{
 let mut c=launch(image,"--child-sleep")?;let start=Instant::now();
 while start.elapsed()<Duration::from_secs(1){if c.try_wait().map_err(|e|err("timeout wait",e))?.is_some(){return Err("sleep child exited early".into())}thread::sleep(Duration::from_millis(10));}
 let status=terminate(&mut c)?;
 if status.signal()!=Some(9)||start.elapsed()>Duration::from_secs(4){return Err("bounded timeout/reap failed".into())}
 Ok(())
}

fn operation(op:&str)->R<()>{
 let t=scratch()?;let base=create_fixture(&t.0)?;
 match op{
  "raw-openat2"=>raw_openat2_optional(&base),
  "nofollow"=>nofollow(&t.0,&base),
  "identity"=>identity(&t.0,&base).map(|_|()),
  "seal"=>sealed(&identity(&t.0,&base)?).map(|_|()),
  "sealed-exec"=>child_test(&sealed(&identity(&t.0,&base)?)?),
  "sealed-timeout"=>timeout_test(&sealed(&identity(&t.0,&base)?)?),
  _=>Err("unknown fixed operation".into())
 }
}
fn isolate(op:&str)->bool{
 let exe=match env::current_exe(){Ok(v)=>v,Err(_)=>{println!("{op}: FAIL (current executable unavailable)");return false}};
 let mut cmd=Command::new(exe);cmd.args(["--operation",op]).env_clear().env("TMPDIR",env::temp_dir()).stdin(Stdio::null()).process_group(0);
 let mut child=match cmd.spawn(){Ok(c)=>c,Err(e)=>{println!("{op}: FAIL ({})",err("child launch",e));return false}};
 let start=Instant::now();
 loop{
  match child.try_wait(){
   Ok(Some(s))=>{
    if s.success(){println!("{op}: PASS");return true}
    if let Some(signal)=s.signal(){println!("{op}: FAIL (signal {signal}; policy/kernel denial or crash)")}else{println!("{op}: FAIL (exit {:?})",s.code())}
    return false
   },
   Ok(None)=>(),
   Err(e)=>{let _=terminate(&mut child);println!("{op}: FAIL ({})",err("wait",e));return false}
  }
  if start.elapsed()>Duration::from_secs(15){let _=terminate(&mut child);println!("{op}: FAIL (bounded timeout)");return false}
  thread::sleep(Duration::from_millis(10));
 }
}
fn main(){
 let args:Vec<_>=env::args_os().skip(1).collect();
 if args.as_slice()==["--child-echo"]{println!("NATIVE_HOST_CHILD_OK");return}
 if args.as_slice()==["--child-sleep"]{thread::sleep(Duration::from_secs(10));return}
 if args.len()==2&&args[0]=="--operation"{
  let op=args[1].to_str().unwrap_or("");
  if let Err(e)=operation(op){eprintln!("{op}: {e}");std::process::exit(1)}return
 }
 if !args.is_empty(){eprintln!("fixed synthetic probe accepts no arguments");std::process::exit(2)}
 println!("Native POSIX capability probe: {} {}",std::env::consts::OS,std::env::consts::ARCH);
 let optional=isolate("raw-openat2");
 if !optional{println!("Raw openat2 unavailable; not required for separately verified POSIX traversal")}
 let mut ok=true;
 for op in ["nofollow","identity","seal","sealed-exec","sealed-timeout"]{ok&=isolate(op)}
 if ok{println!("NATIVE_POSIX_CAPABILITY: PASS")}else{eprintln!("NATIVE_POSIX_CAPABILITY: FAIL; do not activate");std::process::exit(1)}
}
