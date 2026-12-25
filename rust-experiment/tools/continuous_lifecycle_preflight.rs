//! Owner-local synthetic capability probe. No real OAuth or Bridge state,
//! network access, tunnel start, or worker changes. All children are ours.
use std::{env,fs::{self,File,OpenOptions,DirBuilder,Metadata},io::{self,Read,Write},os::{fd::AsRawFd,unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},process::CommandExt}},path::{Path,PathBuf},process::{Child,Command,ExitStatus,Stdio},sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
unsafe extern "C"{
 fn geteuid()->u32;
 fn getpid()->i32;
 fn getppid()->i32;
 fn flock(fd:i32,op:i32)->i32;
 fn prctl(option:i32,...)->i32;
 fn kill(pid:i32,signal:i32)->i32;
 fn waitpid(pid:i32,status:*mut i32,options:i32)->i32;
 fn umask(mask:u32)->u32;
 fn signal(sig:i32,handler:extern "C" fn(i32))->usize;
}
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=1<<17;
const SAFE_OPEN:i32=O_NOFOLLOW|(1<<19);
const EX:i32=2;const NB:i32=4;const UN:i32=8;const TERM:i32=15;
type R<T>=Result<T,String>;
fn uid()->u32{unsafe{geteuid()}}
fn err(label:&str,e:io::Error)->String{format!("{label}: {:?}",e.kind())}
fn identity(m:&Metadata)->(u64,u64,u64,u32,u32,u32,u64,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.mode(),m.uid(),m.gid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn private_dir(p:&Path)->R<Metadata>{
 let m=fs::symlink_metadata(p).map_err(|e|err("fixture directory",e))?;
 if !p.is_absolute()||p.canonicalize().map_err(|e|err("canonical directory",e))?!=p||!m.is_dir()||m.uid()!=uid()||m.mode()&0o7777!=0o700{return Err("owner-private directory identity refused".into())}Ok(m)
}
fn private_file(p:&Path)->R<Metadata>{
 let m=fs::symlink_metadata(p).map_err(|e|err("fixture file",e))?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600||m.len()>8192||p.canonicalize().map_err(|e|err("canonical file",e))?!=p{return Err("owner-private file identity refused".into())}Ok(m)
}
fn new_file(p:&Path,bytes:&[u8])->R<()>{
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(SAFE_OPEN).open(p).map_err(|e|err("create fixture",e))?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|e|err("fsync fixture",e))
}
fn read_file(p:&Path)->R<Vec<u8>>{
 let a=private_file(p)?;let mut f=OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(p).map_err(|e|err("pinned read",e))?;
 let b=f.metadata().map_err(|e|err("descriptor stat",e))?;
 if identity(&a)!=identity(&b){return Err("path/descriptor metadata mismatch".into())}
 let mut bytes=Vec::new();(&mut f).take(8193).read_to_end(&mut bytes).map_err(|e|err("fixture read",e))?;
 let c=f.metadata().map_err(|e|err("descriptor restat",e))?;let d=private_file(p)?;
 if bytes.len() as u64!=a.len()||identity(&a)!=identity(&c)||identity(&a)!=identity(&d){return Err("file metadata changed during read".into())}Ok(bytes)
}
fn sync_dir(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(|e|err("directory fsync",e))}
struct Fixture{root:PathBuf,dev:u64,ino:u64,removed:bool}
impl Fixture{
 fn create(parent:&Path)->R<Self>{
  private_dir(parent)?;let n=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock unavailable")?.as_nanos();
  let root=parent.join(format!("rust-proot-capability-{}-{n}",std::process::id()));
  DirBuilder::new().mode(0o700).create(&root).map_err(|e|err("private fixture creation",e))?;
  let m=private_dir(&root)?;Ok(Self{root,dev:m.dev(),ino:m.ino(),removed:false})
 }
 fn cleanup(&mut self)->R<()>{
  if self.removed{return Ok(())}let m=private_dir(&self.root)?;
  if (m.dev(),m.ino())!=(self.dev,self.ino){return Err("fixture replaced; cleanup refused".into())}
  fs::remove_dir_all(&self.root).map_err(|e|err("fixture cleanup",e))?;
  if self.root.exists(){return Err("fixture remains".into())}self.removed=true;Ok(())
 }
}
impl Drop for Fixture{fn drop(&mut self){if !self.removed{let _=self.cleanup();}}}
fn program()->R<PathBuf>{
 let p=PathBuf::from(env::args_os().next().ok_or("missing executable path")?);
 if !p.is_absolute(){return Err("use exact absolute probe executable path".into())}
 p.canonicalize().map_err(|e|err("probe self executable",e))
}
fn command(mode:&str,root:&Path)->R<Command>{
 let mut c=Command::new(program()?);c.arg(mode).arg(root).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());Ok(c)
}
fn wait_child(c:&mut Child,limit:Duration)->R<ExitStatus>{
 let until=Instant::now()+limit;
 loop{if let Some(s)=c.try_wait().map_err(|e|err("child poll",e))?{return Ok(s)}
  if Instant::now()>=until{let _=c.kill();let end=Instant::now()+Duration::from_secs(2);
   while Instant::now()<end{if c.try_wait().map_err(|e|err("child reap",e))?.is_some(){return Err("owned child timeout (reaped)".into())}thread::sleep(Duration::from_millis(25))}
   return Err("owned child failed to reap; no further process changes".into())
  }thread::sleep(Duration::from_millis(20))
 }
}
fn marker(root:&Path,name:&str,bytes:&[u8])->R<()>{
 let tmp=root.join(format!("{name}.tmp"));let end=root.join(name);
 new_file(&tmp,bytes)?;if end.exists(){return Err("duplicate fixture marker".into())}
 fs::rename(&tmp,&end).map_err(|e|err("atomic fixture marker",e))?;sync_dir(root)
}
fn wait_file(path:&Path,limit:Duration)->R<Vec<u8>>{
 let end=Instant::now()+limit;loop{
  match fs::symlink_metadata(path){Ok(_)=>return read_file(path),Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(e)=>return Err(err("fixture signal check",e))}
  if Instant::now()>=end{return Err("fixture signal timeout".into())}thread::sleep(Duration::from_millis(20))
 }
}
fn proc_identity(pid:i32)->R<Option<(String,String)>>{
 let raw=match fs::read_to_string(format!("/proc/{pid}/stat")){Ok(s)=>s,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(err("owned child /proc identity",e))};
 let tail=raw.rsplit_once(')').ok_or("malformed process stat")?.1;let fields:Vec<_>=tail.split_whitespace().collect();
 if fields.len()<20{return Err("short process identity".into())}Ok(Some((fields[0].into(),fields[19].into())))
}
static GOT_TERM:AtomicBool=AtomicBool::new(false);
extern "C" fn term(_:i32){GOT_TERM.store(true,Ordering::Relaxed);}
fn pdeath_child(root:&Path)->R<()>{
 if unsafe{signal(TERM,term)}==usize::MAX{return Err("SIGTERM handler refused".into())}
 let pid=unsafe{getpid()};let (_,start)=proc_identity(pid)?.ok_or("child identity unavailable")?;
 marker(root,"pdeath-ready",format!("{pid} {start}").as_bytes())?;
 let deadline=Instant::now()+Duration::from_secs(6);
 while !GOT_TERM.load(Ordering::Relaxed)&&Instant::now()<deadline{thread::sleep(Duration::from_millis(20))}
 if !GOT_TERM.load(Ordering::Relaxed){return Err("parent-death signal not delivered".into())}
 marker(root,"pdeath-delivered",b"SIGTERM")?;Ok(())
}
fn pdeath_parent(root:&Path)->R<()>{
 let parent=unsafe{getpid()};let mut cmd=command("--pdeath-child",root)?;
 unsafe{cmd.pre_exec(move||{
  if prctl(1,TERM as usize,0usize,0usize,0usize)!=0{return Err(io::Error::last_os_error())}
  if getppid()!=parent{return Err(io::Error::from_raw_os_error(10))}Ok(())
 });}
 let mut child=cmd.spawn().map_err(|e|err("parent-death child spawn",e))?;
 if let Err(e)=wait_file(&root.join("pdeath-ready"),Duration::from_secs(3)){
  let _=child.kill();let _=wait_child(&mut child,Duration::from_secs(1));return Err(e)
 }
 if child.try_wait().map_err(|e|err("parent-death child poll",e))?.is_some(){return Err("child exited before parent".into())}
 // Intentionally exit immediately; child waits for kernel parent-death
 // delivery and self-terminates in six seconds even if signal is denied.
 std::mem::forget(child);Ok(())
}
fn parent_death(root:&Path)->R<()>{
 // Optional subreaper enables direct reap of the fixture grandchild. The
 // lifecycle requires parent-death delivery, not subreaper support.
 let subreaper=unsafe{prctl(36,1usize,0usize,0usize,0usize)}==0;
 struct Reset(bool);impl Drop for Reset{fn drop(&mut self){if self.0{unsafe{prctl(36,0usize,0usize,0usize,0usize);}}}}
 let _reset=Reset(subreaper);
 let mut parent=command("--pdeath-parent",root)?.spawn().map_err(|e|err("fixture parent spawn",e))?;
 if !wait_child(&mut parent,Duration::from_secs(5))?.success(){return Err("parent-death setup/child readiness refused".into())}
 let raw=read_file(&root.join("pdeath-ready"))?;let text=std::str::from_utf8(&raw).map_err(|_|"child identity encoding")?;
 let (pid,start)=text.split_once(' ').ok_or("child identity format")?;let pid:i32=pid.parse().map_err(|_|"child pid format")?;
 if wait_file(&root.join("pdeath-delivered"),Duration::from_secs(7))?!=b"SIGTERM"{return Err("parent-death signal proof mismatch".into())}
 let end=Instant::now()+Duration::from_secs(2);
 loop{
  if subreaper{let mut status=0;let reaped=unsafe{waitpid(pid,&mut status,1)};if reaped==pid{return Ok(())}}
  match proc_identity(pid)?{None=>return Ok(()),Some((state,id)) if id!=start||(!subreaper&&state=="Z")=>return Ok(()),_=>()}
  if Instant::now()>=end{return Err("owned parent-death child remains live".into())}thread::sleep(Duration::from_millis(20))
 }
}
fn lock_file(root:&Path)->R<File>{
 let p=root.join("fixture.lock");let a=private_file(&p)?;
 let f=OpenOptions::new().read(true).write(true).custom_flags(SAFE_OPEN).open(&p).map_err(|e|err("lock descriptor",e))?;
 let b=f.metadata().map_err(|e|err("lock descriptor stat",e))?;
 if (a.dev(),a.ino(),a.mode())!=(b.dev(),b.ino(),b.mode()){return Err("lock identity mismatch".into())}Ok(f)
}
fn flock_try(f:&File)->R<bool>{if unsafe{flock(f.as_raw_fd(),EX|NB)}==0{return Ok(true)}let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::WouldBlock{return Ok(false)}Err(err("flock",e))}
fn unlock(f:&File)->R<()>{if unsafe{flock(f.as_raw_fd(),UN)}!=0{return Err(err("flock unlock",io::Error::last_os_error()))}Ok(())}
fn lock_busy(root:&Path)->R<()>{let f=lock_file(root)?;if flock_try(&f)?{unlock(&f)?;return Err("lock overlap occurred".into())}Ok(())}
fn lock_wait(root:&Path)->R<()>{
 let f=lock_file(root)?;let start=Instant::now();
 // Confirm the child has observed exclusion before parent can release.
 if flock_try(&f)?{unlock(&f)?;return Err("acquired before owner release".into())}
 marker(root,"lock-waiting",b"busy")?;
 let end=start+Duration::from_secs(2);
 while Instant::now()<end{if flock_try(&f)?{
  marker(root,"lock-acquired",start.elapsed().as_millis().to_string().as_bytes())?;unlock(&f)?;return Ok(())
 }thread::sleep(Duration::from_millis(20))}
 Err("bounded lock wait exceeded".into())
}
fn flock_probe(root:&Path)->R<()>{
 new_file(&root.join("fixture.lock"),b"")?;let file=lock_file(root)?;if !flock_try(&file)?{return Err("fresh lock busy".into())}
 let mut child=command("--lock-busy",root)?.spawn().map_err(|e|err("busy child",e))?;
 if !wait_child(&mut child,Duration::from_secs(2))?.success(){return Err("cross-process exclusion failed".into())}
 let mut contender=command("--lock-wait",root)?.spawn().map_err(|e|err("waiting child",e))?;
 if let Err(e)=wait_file(&root.join("lock-waiting"),Duration::from_secs(1)){unlock(&file)?;let _=contender.kill();let _=wait_child(&mut contender,Duration::from_secs(1));return Err(e)}
 thread::sleep(Duration::from_millis(150));
 if root.join("lock-acquired").exists(){unlock(&file)?;let _=contender.kill();let _=wait_child(&mut contender,Duration::from_secs(1));return Err("lock acquired before explicit unlock".into())}
 unlock(&file)?;
 if !wait_child(&mut contender,Duration::from_secs(3))?.success(){return Err("lock not acquired/released after explicit unlock".into())}
 let elapsed=read_file(&root.join("lock-acquired"))?;let elapsed:u128=std::str::from_utf8(&elapsed).map_err(|_|"lock timing encoding")?.parse().map_err(|_|"lock timing format")?;
 if !(100..=2000).contains(&elapsed){return Err("lock wait duration outside bounded range".into())}
 if !flock_try(&file)?{return Err("lock not reusable after contender release".into())}unlock(&file)
}
fn rotate(root:&Path)->R<()>{
 let old=root.join("synthetic-credential");let pending=root.join("synthetic-pending");let commit=root.join("synthetic-commit");
 new_file(&old,b"synthetic-old-value")?;new_file(&pending,b"synthetic-bound-rotation-value")?;sync_dir(root)?;
 if read_file(&old)?!=b"synthetic-old-value"||read_file(&pending)?!=b"synthetic-bound-rotation-value"{return Err("pre-rename synthetic recovery proof mismatch".into())}
 new_file(&commit,b"synthetic-new-value")?;sync_dir(root)?;
 fs::rename(&commit,&old).map_err(|e|err("atomic synthetic credential rename",e))?;sync_dir(root)?;
 if read_file(&old)?!=b"synthetic-new-value"||read_file(&pending)?!=b"synthetic-bound-rotation-value"{return Err("post-rename synthetic recovery proof mismatch".into())}
 fs::remove_file(&pending).map_err(|e|err("remove synthetic journal",e))?;sync_dir(root)?;
 let symlink=root.join("symlink");std::os::unix::fs::symlink(&old,&symlink).map_err(|e|err("synthetic symlink",e))?;
 if OpenOptions::new().read(true).custom_flags(SAFE_OPEN).open(&symlink).is_ok(){return Err("O_NOFOLLOW accepted symlink".into())}
 let hardlink=root.join("hardlink");fs::hard_link(&old,&hardlink).map_err(|e|err("synthetic hardlink",e))?;
 if private_file(&old).is_ok(){return Err("multi-link credential was accepted".into())}
 fs::remove_file(&hardlink).map_err(|e|err("synthetic hardlink cleanup",e))?;
 if read_file(&old)?!=b"synthetic-new-value"{return Err("synthetic rotation lost bytes".into())}
 sync_dir(root)
}
fn sleep_child()->R<()>{thread::sleep(Duration::from_secs(8));Ok(())}
fn own_cleanup(root:&Path)->R<()>{
 let mut one=command("--sleep-child",root)?.spawn().map_err(|e|err("first owned child",e))?;
 let mut two=match command("--sleep-child",root)?.spawn(){Ok(c)=>c,Err(e)=>{let _=one.kill();let _=wait_child(&mut one,Duration::from_secs(1));return Err(err("second owned child",e))}};
 let res=(||->R<()>{
  if unsafe{kill(one.id() as i32,TERM)}!=0{return Err(err("own child SIGTERM",io::Error::last_os_error()))}
  wait_child(&mut one,Duration::from_secs(2))?;
  if two.try_wait().map_err(|e|err("unrelated fixture sibling",e))?.is_some(){return Err("sibling unexpectedly stopped".into())}
  Ok(())
 })();
 let _=two.kill();let second=wait_child(&mut two,Duration::from_secs(2));if one.try_wait().ok().flatten().is_none(){let _=one.kill();let _=wait_child(&mut one,Duration::from_secs(2));}
 res?;second.map(|_|())
}
fn rss()->String{
 let raw=fs::read_to_string("/proc/self/status").unwrap_or_default();
 raw.lines().find_map(|line|line.strip_prefix("VmHWM:").map(str::trim)).filter(|s|s.len()<40&&s.bytes().all(|b|b.is_ascii_digit()||b.is_ascii_whitespace()||b==b'k'||b==b'B')).unwrap_or("unavailable").into()
}
fn clipboard(text:&str){
 let p=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
 if p.is_file(){if let Ok(mut c)=Command::new(p).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut i)=c.stdin.take(){let _=i.write_all(text.as_bytes());}let _=wait_child(&mut c,Duration::from_secs(2));}}
}
fn main_probe(parent:&Path)->R<()>{
 let total=Instant::now();let mut f=Fixture::create(parent)?;let mut report=String::from("CONTINUOUS_LIFECYCLE_PREFLIGHT\nsynthetic_only=true\n");let mut all=true;
 let checks:[(&str,fn(&Path)->R<()>);4]=[("parent_death",parent_death),("cross_process_flock",flock_probe),("credential_rotation_primitives",rotate),("owned_child_cleanup",own_cleanup)];
 for (label,check) in checks{let start=Instant::now();match check(&f.root){Ok(())=>report.push_str(&format!("{label}: PASS ({} ms)\n",start.elapsed().as_millis())),Err(e)=>{all=false;report.push_str(&format!("{label}: FAIL ({} ms; {e})\n",start.elapsed().as_millis()));}}}
 match f.cleanup(){Ok(())=>report.push_str("fixture_cleanup: PASS\n"),Err(e)=>{all=false;report.push_str(&format!("fixture_cleanup: FAIL ({e})\n"));}}
 report.push_str(&format!("elapsed_ms={}\npeak_rss={}\nproduction_unchanged=true\nPREFLIGHT={}\n",total.elapsed().as_millis(),rss(),if all{"PASS"}else{"FAIL"}));print!("{report}");clipboard(&report);
 if all{Ok(())}else{Err("required PRoot capability unavailable; do not activate".into())}
}
fn run()->R<()>{
 let a:Vec<_>=env::args().skip(1).collect();
 if a.len()==1{return main_probe(Path::new(&a[0]))}
 if a.len()!=2{return Err("Usage: ABSOLUTE_PROBE EXISTING_PRIVATE_FIXTURE_PARENT".into())}
 let root=Path::new(&a[1]);private_dir(root)?;
 match a[0].as_str(){"--pdeath-parent"=>pdeath_parent(root),"--pdeath-child"=>pdeath_child(root),"--lock-busy"=>lock_busy(root),"--lock-wait"=>lock_wait(root),"--sleep-child"=>sleep_child(),_=>Err("Unknown fixture mode".into())}
}
fn main(){unsafe{umask(0o077);}if let Err(e)=run(){eprintln!("Preflight stopped: {e}");std::process::exit(2)}}
