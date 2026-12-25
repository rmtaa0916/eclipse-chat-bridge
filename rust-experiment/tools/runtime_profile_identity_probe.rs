//! Synthetic PRoot capability diagnostic only; does not authorize execution.
//! Reproduce runtime_profile's exact fields and descriptor classes, then probe
//! the actual sealed native-image mechanism separately. No production inputs.
#![cfg(target_os="linux")]
use std::{ffi::CString,fs::{self,File},io::{self,Write},os::fd::{AsRawFd,FromRawFd},os::unix::{ffi::OsStrExt,fs::{DirBuilderExt,FileExt,MetadataExt,PermissionsExt,symlink},process::CommandExt},path::{Path,PathBuf},process::{Command,Stdio},thread,time::{Duration,Instant}};
#[cfg(any(target_arch="x86_64",target_arch="aarch64"))]const SYS_OPENAT2:i64=437;
#[cfg(target_arch="x86_64")]const SYS_MEMFD:i64=319;
#[cfg(target_arch="aarch64")]const SYS_MEMFD:i64=279;
#[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]compile_error!("probe constants verified only on x86_64/aarch64 Linux");
const O_PATH:i32=0x200000;
#[cfg(target_arch="x86_64")]const O_DIRECTORY:i32=1<<16;
#[cfg(target_arch="aarch64")]const O_DIRECTORY:i32=1<<14;
const O_NONBLOCK:i32=0x800;
const O_NOCTTY:i32=0x100;
const O_CLOEXEC:i32=0x80000;
const F_ADD_SEALS:i32=1033;
const F_GET_SEALS:i32=1034;
const F_GETFD:i32=1;
const F_SETFD:i32=2;
const FD_CLOEXEC:i32=1;
const SEALS:i32=15;
unsafe extern "C"{
    fn syscall(number:std::ffi::c_long,...)->std::ffi::c_long;
    fn fchmod(fd:i32,mode:u32)->i32;
    fn fcntl(fd:i32,cmd:i32,...)->i32;
    fn fchdir(fd:i32)->i32;
}
#[repr(C)]struct OpenHow{flags:u64,mode:u64,resolve:u64}
#[derive(Clone,Debug,Eq,PartialEq)]
struct Id{dev:u64,ino:u64,len:u64,mode:u32,uid:u32,nlink:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64}
impl Id{fn from(m:&fs::Metadata)->Self{Self{dev:m.dev(),ino:m.ino(),len:m.len(),mode:m.mode(),uid:m.uid(),nlink:m.nlink(),mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()}}}
fn mask(a:&Id,b:&Id)->String{
    let mut diffs=vec![];
    macro_rules! fields{($($f:ident),*)=>{$(if a.$f!=b.$f{diffs.push(stringify!($f));})*}}
    fields!(dev,ino,len,mode,uid,nlink,mtime,mtime_ns,ctime,ctime_ns);
    if diffs.is_empty(){"same".to_owned()}else{diffs.join(",")}
}
fn comparison(role:&str,stage:&str,a:&Id,b:&Id)->bool{
    let fields=mask(a,b);
    println!("role={role} stage={stage} fields={fields}");
    if a.mode!=b.mode{println!("role={role} stage={stage} mode_before={:o} mode_after={:o}",a.mode&0o7777,b.mode&0o7777);}
    if a.ctime!=b.ctime||a.ctime_ns!=b.ctime_ns{println!("role={role} stage={stage} ctime_sec_delta={} ctime_ns_delta={}",b.ctime.saturating_sub(a.ctime),b.ctime_ns.saturating_sub(a.ctime_ns));}
    a==b
}
fn md(fd:&File)->io::Result<Id>{Ok(Id::from(&fd.metadata()?))}
fn path_md(path:&Path)->io::Result<Id>{Ok(Id::from(&fs::metadata(path)?))}
fn open_relative(root:&File,path:&[u8],flags:i32,no_xdev:bool)->io::Result<File>{
    let path=CString::new(path).map_err(io::Error::other)?;
    let how=OpenHow{flags:(flags|O_CLOEXEC)as u64,mode:0,resolve:0x02|0x04|0x08|if no_xdev{1}else{0}};
    let raw=unsafe{syscall(SYS_OPENAT2 as _,root.as_raw_fd(),path.as_ptr(),&how as *const OpenHow,std::mem::size_of::<OpenHow>())};
    if raw<0{Err(io::Error::last_os_error())}else{Ok(unsafe{File::from_raw_fd(raw as i32)})}
}
fn openat2(path:&Path,flags:i32)->io::Result<File>{
    let root=File::open("/")?;
    open_relative(&root,path.strip_prefix("/").map_err(io::Error::other)?.as_os_str().as_bytes(),flags,false)
}
fn pin(role:&str,path:&Path,directory:bool)->io::Result<(File,bool)>{
    if directory{return Ok((openat2(path,O_PATH|O_DIRECTORY)?,true));}
    let guard=openat2(path,O_PATH)?;
    let before=md(&guard)?;
    let readable=openat2(path,O_NONBLOCK|O_NOCTTY)?;
    let after=md(&readable)?;
    let equal=comparison(role,"guard-readable",&before,&after);
    Ok((readable,equal))
}
fn read_all(file:&File,expected:u64,max:u64)->io::Result<Vec<u8>>{
    if expected>max{return Err(io::Error::other("synthetic file capacity"));}
    let mut result=Vec::with_capacity(expected as usize);
    let mut buf=[0u8;65536];
    loop{let n=file.read_at(&mut buf,result.len()as u64)?;if n==0{break;}if result.len()as u64+n as u64>max{return Err(io::Error::other("read capacity"));}result.extend_from_slice(&buf[..n]);}
    if result.len()as u64!=expected{return Err(io::Error::other("wrong synthetic length"));}
    Ok(result)
}
const MAX:u64=16*1024*1024;
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn temp()->io::Result<Temp>{
    let root=std::env::temp_dir().canonicalize()?;
    // Create a unique owner-only directory; never reuse a path.
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_nanos();
    let dir=root.join(format!("synthetic-runtime-identity-{}-{nonce}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(Temp(dir))
}
fn fixture(root:&Path)->io::Result<Vec<(&'static str,PathBuf,bool)>>{
    let bin=root.join("reviewed-bin");
    fs::DirBuilder::new().mode(0o700).create(&bin)?;
    let tool=bin.join("fixture-script");
    fs::write(&tool,b"#!/bin/sh\nprintf 'synthetic'\n")?;
    fs::set_permissions(&tool,fs::Permissions::from_mode(0o700))?;
    let own=std::env::current_exe()?;
    let a=bin.join("fixture-native-0500");
    let b=bin.join("fixture-native-0700");
    for(path,mode)in [(&a,0o500),(&b,0o700)]{
        // Copy only this standalone synthetic diagnostic, never a user's artifact.
        if fs::metadata(&own)?.len()>MAX{return Err(io::Error::other("probe binary too large"));}
        fs::copy(&own,path)?;
        fs::set_permissions(path,fs::Permissions::from_mode(mode))?;
    }
    Ok(vec![("directory",bin,true),("script-0700",tool,false),("native-0500",a,false),("native-0700",b,false)])
}
fn read_scope_probe(root:&Path)->io::Result<bool>{
    // Exact production_pin_root/read_regular/production_pin_dir classes.
    // An intentional sibling remains entirely inside the synthetic Temp.
    let workspace=root.join("read-root");
    fs::DirBuilder::new().mode(0o700).create(&workspace)?;
    fs::DirBuilder::new().mode(0o700).create(workspace.join("nested"))?;
    fs::write(workspace.join("nested/synthetic.txt"),b"ordinary synthetic data")?;
    fs::write(root.join("outside-synthetic.txt"),b"synthetic sibling")?;
    symlink("nested/synthetic.txt",workspace.join("final-link"))?;
    symlink("nested",workspace.join("intermediate-link"))?;
    symlink("../outside-synthetic.txt",workspace.join("escape-link"))?;
    let bound=openat2(&workspace,O_DIRECTORY)?;
    let mut ok=true;
    // Report the confinement negatives before trying procfd reopen; even a
    // separate procfs failure must not prevent detecting ignored resolve flags.
    for(role,rel,flags)in [
        ("final-link",b"final-link".as_slice(),O_PATH),
        ("intermediate-link",b"intermediate-link/synthetic.txt".as_slice(),O_PATH),
        ("list-directory-link",b"intermediate-link".as_slice(),O_DIRECTORY),
        ("symlink-root-escape",b"escape-link".as_slice(),O_PATH),
        ("parent-root-escape",b"../outside-synthetic.txt".as_slice(),O_PATH)
    ]{
        let refused=open_relative(&bound,rel,flags,true).is_err();
        println!("check=read-scope role={role} refused={refused}");
        ok&=refused;
    }
    let dir=open_relative(&bound,b"nested",O_DIRECTORY,true)?;
    if !dir.metadata()?.is_dir(){return Err(io::Error::other("unexpected synthetic directory type"));}
    let pin=open_relative(&bound,b"nested/synthetic.txt",O_PATH,true)?;
    let before=md(&pin)?;
    let readable=File::open(format!("/proc/self/fd/{}",pin.as_raw_fd()))?;
    ok&=comparison("read-scope","pinned-procfd",&before,&md(&readable)?);
    ok&=read_all(&readable,before.len,MAX)?==b"ordinary synthetic data";
    ok&=comparison("read-scope","procfd-after-read",&before,&md(&readable)?);
    Ok(ok)
}
fn metadata_probe()->io::Result<bool>{
    let root=temp()?;
    let entries=fixture(&root.0)?;
    let mut ok=true;
    let mut bound=vec![];
    // Exact runtime_profile order: directory bind, tool pin/hash reads, then
    // fresh reopen of every entry. No extra path-stat calls before this phase.
    for(role,path,directory)in &entries{
        let canonical=path.canonicalize()?;
        if canonical!=*path{return Err(io::Error::other("unexpected fixture alias"));}
        let (fd,guard_ok)=pin(role,path,*directory)?;
        ok&=guard_ok;
        let before=md(&fd)?;
        if !directory{
            let _bytes=read_all(&fd,before.len,MAX)?;
            ok&=comparison(role,"read-before-after",&before,&md(&fd)?);
        }
        bound.push(before);
    }
    for(index,(role,path,directory))in entries.iter().enumerate(){
        let canonical=path.canonicalize()?;
        if canonical!=*path{return Err(io::Error::other("changed canonical fixture"));}
        let (fd,guard_ok)=pin(role,path,*directory)?;
        ok&=guard_ok;
        ok&=comparison(role,"exact-reopen",&bound[index],&md(&fd)?);
    }
    // Additional diagnostic samples, explicitly distinguished from the gate.
    // Path metadata is not the authoritative persisted identity in production.
    for(role,path,directory)in &entries{
        let mut baseline=None;
        for _ in 0..3{
            let p0=path_md(path)?;
            let (fd,guard_ok)=pin(role,path,*directory)?;
            ok&=guard_ok;
            let first=md(&fd)?;
            let _=comparison(role,"path-vs-fd",&p0,&first);
            if !directory{let _bytes=read_all(&fd,first.len,MAX)?;}
            let after=md(&fd)?;
            ok&=comparison(role,"same-fd-after-read",&first,&after);
            drop(fd);
            let p1=path_md(path)?;
            let _=comparison(role,"path-before-after-close",&p0,&p1);
            if let Some(previous)=baseline.as_ref(){ok&=comparison(role,"repeat-reopen",previous,&first);}
            baseline=Some(first);
            thread::sleep(Duration::from_millis(10));
        }
    }
    // Confirm refusal without reading either symlink target. NO_SYMLINKS must
    // reject both final symlink and an intermediate directory component.
    let target=&entries[1].1;
    let link=root.0.join("final-link");
    symlink(target,&link)?;
    let dirlink=root.0.join("intermediate-link");
    symlink(&entries[0].1,&dirlink)?;
    let final_refused=openat2(&link,O_PATH).is_err();
    let intermediate_refused=openat2(&dirlink.join("fixture-script"),O_PATH).is_err();
    println!("check=final-symlink refused={final_refused}");
    println!("check=intermediate-symlink refused={intermediate_refused}");
    ok&=final_refused&&intermediate_refused;
    // Intentionally replace only a synthetic file and check identity detects
    // it. This is a negative test, never a relaxation of the equality gate.
    let old=root.0.join("mutation");
    fs::write(&old,b"before")?;
    let (fd,guard_ok)=pin("mutation",&old,false)?;
    ok&=guard_ok;
    let before=md(&fd)?;
    let new=root.0.join("replacement");
    fs::write(&new,b"after")?;
    fs::rename(&new,&old)?;
    let (fresh,guard_ok)=pin("mutation",&old,false)?;
    ok&=guard_ok;
    let detected=!comparison("mutation","intentional-replacement",&before,&md(&fresh)?);
    println!("check=mutation detected={detected}");
    ok&=detected;
    ok&=read_scope_probe(&root.0)?;
    Ok(ok)
}
fn seal_probe(extra_flags:u32)->io::Result<bool>{
    let root=temp()?;
    let staged=root.0.join("fixture-seal-image");
    let own=std::env::current_exe()?;
    if fs::metadata(&own)?.len()>MAX{return Err(io::Error::other("probe binary too large"));}
    fs::copy(own,&staged)?;
    fs::set_permissions(&staged,fs::Permissions::from_mode(0o700))?;
    // Intentionally independent of the exact metadata probe: test kernel
    // memfd/exec capability even if PRoot refuses reviewed file reopening.
    // The bytes are only our own standalone synthetic image, never user
    // input, a profile tool or an approved artifact. This grants no coverage
    // for production identity, hashing or authorization checks.
    let source=File::open(&staged)?;
    let before=md(&source)?;
    let bytes=read_all(&source,before.len,MAX)?;
    if !bytes.starts_with(b"\x7fELF"){return Err(io::Error::other("synthetic image is not ELF"));}
    let _=comparison("synthetic-seal-source","fd-before-after",&before,&md(&source)?);
    let name=CString::new("synthetic-native-task").map_err(io::Error::other)?;
    let raw=unsafe{syscall(SYS_MEMFD as _,name.as_ptr(),3u32|extra_flags)};
    if raw<0{println!("check=memfd_create errno={:?}",io::Error::last_os_error().raw_os_error());return Ok(false);}
    let mut image=unsafe{File::from_raw_fd(raw as i32)};
    image.write_all(&bytes)?;
    if unsafe{fchmod(image.as_raw_fd(),0o500)}!=0{println!("check=memfd_fchmod_0500 errno={:?}",io::Error::last_os_error().raw_os_error());return Ok(false);}
    if unsafe{fcntl(image.as_raw_fd(),F_ADD_SEALS,SEALS)}!=0{println!("check=memfd_add_seals errno={:?}",io::Error::last_os_error().raw_os_error());return Ok(false);}
    let seals=unsafe{fcntl(image.as_raw_fd(),F_GET_SEALS)};
    if seals!=SEALS{println!("check=memfd_seals exact=false actual={seals}");return Ok(false);}
    if image.write_at(b"x",0).is_ok(){println!("check=memfd_write_after_seal refused=false");return Ok(false);}
    if read_all(&image,bytes.len()as u64,MAX)?!=bytes{println!("check=memfd_exact_bytes false");return Ok(false);}
    println!("check=memfd_create_chmod_seals_bytes exact=true");
    let execfd=image.as_raw_fd();
    let cwd=openat2(&root.0,O_PATH|O_DIRECTORY)?;
    let cwdfd=cwd.as_raw_fd();
    let mut cmd=Command::new(format!("/proc/self/fd/{execfd}"));
    cmd.arg0(&staged).arg("--sealed-child").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).env_clear();
    unsafe{cmd.pre_exec(move||{
        if fchdir(cwdfd)!=0{return Err(io::Error::last_os_error());}
        let flags=fcntl(execfd,F_GETFD);
        if flags<0||fcntl(execfd,F_SETFD,flags&!FD_CLOEXEC)<0{return Err(io::Error::last_os_error());}
        Ok(())
    });}
    let mut child=match cmd.spawn(){Ok(v)=>v,Err(e)=>{println!("check=sealed_exec_spawn errno={:?}",e.raw_os_error());return Ok(false)}};
    let deadline=Instant::now()+Duration::from_secs(3);
    loop{
        if let Some(status)=child.try_wait()?{let ok=status.code()==Some(42);println!("check=sealed_exec_child code={:?} exact={ok}",status.code());return Ok(ok);}
        if Instant::now()>=deadline{let _=child.kill();let _=child.wait();println!("check=sealed_exec_child timeout");return Ok(false);}
        thread::sleep(Duration::from_millis(10));
    }
}
fn main(){
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args.as_slice()==["--sealed-child"]{std::process::exit(42);}
    let (label,result)=match args.as_slice(){
        [a]if a=="--metadata"=>("METADATA",metadata_probe()),
        [a]if a=="--seal"=>("SEAL",seal_probe(0)),
        [a]if a=="--seal-exec"=>("SEAL_EXEC_EXPERIMENT",seal_probe(0x10)),
        _=>{eprintln!("usage: runtime-profile-probe --metadata | --seal | --seal-exec (experimental; not current runtime)");std::process::exit(2);}
    };
    match result{
        Ok(true)=>println!("SYNTHETIC_{label}=PASS"),
        Ok(false)=>{println!("SYNTHETIC_{label}=REFUSED");std::process::exit(1)},
        Err(e)=>{println!("SYNTHETIC_{label}=ERROR kind={:?} errno={:?}",e.kind(),e.raw_os_error());std::process::exit(2)}
    }
}
