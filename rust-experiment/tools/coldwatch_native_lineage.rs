//! Read-only native Termux proof of an already-running Coldwatch service.
//! No service mutation, process signaling, credential reads, or raw process output.
use std::{fs::{self,File},io::Read,os::unix::{fs::MetadataExt,ffi::OsStrExt},path::{Path,PathBuf},process::Command};
const PREFIX:&str="/data/data/com.termux/files/usr";
const SERVICE:&str="/data/data/com.termux/files/usr/var/service/coldwatch-capture";
const VIRTUAL_CWD:&str="/root/projects/cw-vendor-action-diagnostics-20261223";
const VIRTUAL_SCRIPT:&str="cloud/ha_shadow_worker.py";
unsafe extern "C"{fn geteuid()->u32;}
type R<T>=Result<T,&'static str>;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Identity{pid:u32,ppid:u32,start:u64}
fn stat_identity(pid:u32,raw:&str)->R<Identity>{
 let cut=raw.rfind(')').ok_or("proc_stat")?;if !raw.starts_with(&format!("{pid} (")){return Err("proc_stat")}
 let f=raw[cut+1..].split_ascii_whitespace().collect::<Vec<_>>();
 if f.len()<20{return Err("proc_stat")}
 let ppid=f[1].parse().map_err(|_|"proc_stat")?;let start=f[19].parse().map_err(|_|"proc_stat")?;
 if start==0{return Err("proc_stat")}Ok(Identity{pid,ppid,start})
}
fn read_bounded(p:&Path,cap:u64)->R<Vec<u8>>{let mut v=vec![];File::open(p).map_err(|_|"proc_read")?.take(cap+1).read_to_end(&mut v).map_err(|_|"proc_read")?;if v.len()as u64>cap{return Err("proc_limit")}Ok(v)}
fn identity(pid:u32)->R<Identity>{let path=PathBuf::from(format!("/proc/{pid}"));let m=fs::metadata(&path).map_err(|_|"proc_missing")?;if m.uid()!=unsafe{geteuid()}{return Err("proc_owner")}
 let raw=read_bounded(&path.join("stat"),4096)?;stat_identity(pid,std::str::from_utf8(&raw).map_err(|_|"proc_stat")?)}
fn service_pid(raw:&str)->R<u32>{let prefix=format!("run: {SERVICE}: (pid ");let rest=raw.strip_prefix(&prefix).ok_or("service_not_running")?;let (pid,_)=rest.split_once(')').ok_or("service_status")?;let p=pid.parse::<u32>().map_err(|_|"service_status")?;if p<2{return Err("service_status")}Ok(p)}
fn exact_args(a:&[&[u8]],cwd:&Path,root:&Path,virtual_python:&Path)->bool{
 if a.len()!=4||a[1]!=b"-B"||a[2]!=VIRTUAL_SCRIPT.as_bytes()||a[3]!=b"watch"{return false}
 let native_cwd=root.join(VIRTUAL_CWD.trim_start_matches('/'));
 let native_python=root.join(virtual_python.strip_prefix("/").unwrap_or(virtual_python));
 (cwd==Path::new(VIRTUAL_CWD)||cwd==native_cwd)&&(a[0]==virtual_python.as_os_str().as_bytes()||a[0]==native_python.as_os_str().as_bytes())
}
fn has_watch(a:&[&[u8]])->bool{a.iter().any(|v|v.windows(b"ha_shadow_worker.py".len()).any(|x|x==b"ha_shadow_worker.py"))&&a.iter().any(|v|v.windows(5).any(|x|x==b"watch"))}
fn ancestry(mut p:Identity,service:Identity)->R<Vec<Identity>>{let mut chain=vec![p];for _ in 0..32{if p==service{return Ok(chain)}if p.ppid<2||chain.iter().any(|x|x.pid==p.ppid){return Err("not_service_descendant")}let next=identity(p.ppid)?;if next.start>p.start{return Err("proc_reused")}chain.push(next);p=next;}Err("ancestry_limit")}
fn owner_file(path:&Path,cap:u64)->R<Vec<u8>>{let a=fs::symlink_metadata(path).map_err(|_|"service_file_missing")?;if path.canonicalize().map_err(|_|"service_path")?!=path||!a.is_file()||a.uid()!=unsafe{geteuid()}||a.nlink()!=1||a.mode()&0o7022!=0||a.len()>cap{return Err("service_file_identity")}let raw=read_bounded(path,cap)?;let b=fs::symlink_metadata(path).map_err(|_|"service_file_changed")?;if (a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())!=(b.dev(),b.ino(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec()){return Err("service_file_changed")}Ok(raw)}
fn run()->R<()>{
 if std::env::var("PREFIX").ok().as_deref()!=Some(PREFIX){return Err("native_termux_required")}
 let base=Path::new(PREFIX).join("var/lib/proot-distro/installed-rootfs/debian");
 if base.canonicalize().map_err(|_|"debian_root_unavailable")?!=base{return Err("debian_root_not_canonical")}
 let service=Path::new(SERVICE);let m=fs::symlink_metadata(service).map_err(|_|"service_missing")?;if service.canonicalize().map_err(|_|"service_path")?!=service||!m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o7022!=0{return Err("service_identity")}
 let proot=Path::new(PREFIX).join("bin/proot-distro").canonicalize().map_err(|_|"proot_unavailable")?;
 let entry=owner_file(&service.join("run"),4096)?;let text=std::str::from_utf8(&entry).map_err(|_|"service_entry")?;
 let sha=text.split_ascii_whitespace().last().ok_or("service_entry")?;
 if sha.len()!=64||!sha.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("service_entry")}
 let want=format!("#!{PREFIX}/bin/sh\nexec {} login debian -- /root/.local/state/coldwatch-owner-bootstrap/coldwatch_fixed_maintenance serve-bootstrap /root/.local/state/coldwatch-owner-bootstrap/manifest.json {sha}\n",proot.display());
 if text!=want{return Err("service_entry")}
 // Derive the one known Debian Python target without interpreting any
 // arbitrary /proc strings or following an absolute host symlink.
 let link=fs::read_link(base.join("usr/bin/python3")).map_err(|_|"python_alias_unavailable")?;
 let name=link.to_str().ok_or("python_alias")?;
 if !name.starts_with("python3.")||!name[8..].bytes().all(|b|b.is_ascii_digit())||name.len()<=8{return Err("python_alias")}
 let virtual_python=Path::new("/usr/bin").join(name);
 let sv=Path::new(PREFIX).join("bin/sv");let o=Command::new(&sv).args(["status",SERVICE]).output().map_err(|_|"runit_status")?;
 if !o.status.success()||o.stdout.len()>4096{return Err("runit_status")}
 let active_pid=service_pid(std::str::from_utf8(&o.stdout).map_err(|_|"runit_status")?)?;
 let first=identity(active_pid)?;
 let mut exact=0;let mut unknown=0;let mut kernel_python=false;let mut scanned=0;
 for e in fs::read_dir("/proc").map_err(|_|"proc_inventory")?{
 let e=e.map_err(|_|"proc_inventory")?;let Ok(pid)=e.file_name().to_string_lossy().parse::<u32>()else{continue};scanned+=1;if scanned>4096{return Err("proc_inventory_limit")}
 let Ok(m)=e.metadata()else{continue};if m.uid()!=unsafe{geteuid()}{continue}
 let Ok(before)=identity(pid)else{continue};let raw=match read_bounded(&e.path().join("cmdline"),65536){Ok(v)=>v,Err(_)=>continue};
 let args=raw.split(|b|*b==0).filter(|x|!x.is_empty()).collect::<Vec<_>>();if !has_watch(&args){continue}
 let cwd=fs::read_link(e.path().join("cwd")).ok();let valid=cwd.as_ref().is_some_and(|p|exact_args(&args,p,&base,&virtual_python));
 if !valid{unknown+=1;continue}let chain=match ancestry(before,first){Ok(v)=>v,Err(_)=>{unknown+=1;continue}};
 if chain.iter().any(|p|identity(p.pid)!=Ok(*p)){return Err("proc_changed")}
 let after=read_bounded(&e.path().join("cmdline"),65536)?;if after!=raw||fs::read_link(e.path().join("cwd")).ok()!=cwd{return Err("proc_changed")}
 exact+=1;let exe=fs::read_link(e.path().join("exe")).ok();
 kernel_python|=exe.as_ref().is_some_and(|p|p==&virtual_python||p==&base.join(virtual_python.strip_prefix("/").unwrap()));
 }
 if identity(active_pid)!=Ok(first){return Err("service_changed")}
 let o2=Command::new(&sv).args(["status",SERVICE]).output().map_err(|_|"runit_status")?;
 if !o2.status.success()||service_pid_from_bytes(&o2.stdout)?!=first.pid{return Err("service_changed")}
 println!("COLDWATCH_SERVICE_RUNNING=true");
 println!("COLDWATCH_EXACT_DESCENDANTS={exact}");
 println!("COLDWATCH_OTHER_WATCH_CANDIDATES={unknown}");
 println!("COLDWATCH_KERNEL_PYTHON_IMAGE_VERIFIED={kernel_python}");
 println!("COLDWATCH_OWNER_LINEAGE={}",if exact==1&&unknown==0{"VERIFIED_ARGV_CWD_ANCESTRY"}else{"UNVERIFIED"});
 Ok(())
}
fn service_pid_from_bytes(b:&[u8])->R<u32>{if b.len()>4096{return Err("service_status")}service_pid(std::str::from_utf8(b).map_err(|_|"service_status")?)}
fn main(){if let Err(e)=run(){println!("COLDWATCH_OWNER_LINEAGE=UNVERIFIED reason={e}");std::process::exit(2)}}
#[cfg(test)]mod tests{use super::*;
 #[test]fn only_exact_virtual_or_backing_paths(){let root=Path::new("/native/debian");let py=Path::new("/usr/bin/python3.11");let args=[b"/usr/bin/python3.11".as_slice(),b"-B",b"cloud/ha_shadow_worker.py",b"watch"];assert!(exact_args(&args,Path::new(VIRTUAL_CWD),root,py));assert!(exact_args(&args,&root.join(VIRTUAL_CWD.trim_start_matches('/')),root,py));let native=[b"/native/debian/usr/bin/python3.11".as_slice(),b"-B",b"cloud/ha_shadow_worker.py",b"watch"];assert!(exact_args(&native,&root.join(VIRTUAL_CWD.trim_start_matches('/')),root,py));assert!(!exact_args(&args,Path::new("/wrong"),root,py));assert!(!exact_args(&[b"proot-loader",b"-B",b"cloud/ha_shadow_worker.py",b"watch"],Path::new(VIRTUAL_CWD),root,py));}
 #[test]fn proc_stat_and_runit_pid_strict(){let f=(0..20).map(|i|match i{0=>"S",1=>"12",19=>"999",_=>"0"}).collect::<Vec<_>>().join(" ");let p=stat_identity(42,&format!("42 (name with ) spaces) {f}")).unwrap();assert_eq!(p,Identity{pid:42,ppid:12,start:999});assert!(stat_identity(43,&format!("42 (x) {f}")).is_err());assert_eq!(service_pid(&format!("run: {SERVICE}: (pid 42) 2s")).unwrap(),42);assert!(service_pid("run: unrelated: (pid 42) 2s").is_err());}
}
