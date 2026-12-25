//! Native Termux owner-local service bootstrap. No network access or remote command entry.
use std::{fs::{self,File,OpenOptions,Metadata},io::{Read,Write,BufRead},os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf},process::{Command,Stdio},time::{Duration,Instant}};
const PREFIX:&str="/data/data/com.termux/files/usr";
const DEB_BIN:&str="/root/.local/state/coldwatch-owner-bootstrap/coldwatch_fixed_maintenance";
const DEB_MANIFEST:&str="/root/.local/state/coldwatch-owner-bootstrap/manifest.json";
const SERVICE:&str="/data/data/com.termux/files/usr/var/service/coldwatch-capture";
unsafe extern "C"{fn geteuid()->u32;fn flock(fd:i32,operation:i32)->i32;}
type R<T>=Result<T,&'static str>;
fn owner(m:&Metadata)->bool{m.uid()==unsafe{geteuid()}&&m.mode()&0o7022==0}
fn path_kind(p:&Path,dir:bool)->R<Metadata>{let m=fs::symlink_metadata(p).map_err(|_|"path_missing")?;if p.canonicalize().map_err(|_|"path_unavailable")?!=p||!owner(&m)||(if dir{!m.is_dir()}else{!m.is_file()||m.nlink()!=1}){return Err("path_identity")}Ok(m)}
fn tool(name:&str)->R<PathBuf>{let p=Path::new(PREFIX).join("bin").join(name).canonicalize().map_err(|_|"required_native_tool_missing")?;if !p.starts_with(Path::new(PREFIX).join("bin"))||path_kind(&p,false)?.mode()&0o100==0{return Err("native_tool_identity")}Ok(p)}
fn safe_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn bounded(exe:&Path,args:&[&str],secs:u64)->R<(bool,String)>{
 let mut child=Command::new(exe).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_|"command_spawn")?;
 let out=child.stdout.take().ok_or("pipe")?;let err=child.stderr.take().ok_or("pipe")?;
 let t=std::thread::spawn(move||{let mut b=Vec::new();out.take(16385).read_to_end(&mut b).map(|_|b)});
 let e=std::thread::spawn(move||{let mut b=Vec::new();err.take(16385).read_to_end(&mut b).map(|_|b)});
 let until=Instant::now()+Duration::from_secs(secs);
 let ok=loop{if let Some(s)=child.try_wait().map_err(|_|"command_wait")?{break s.success()}if Instant::now()>=until{let _=child.kill();let _=child.wait();return Err("command_timeout")}std::thread::sleep(Duration::from_millis(50));};
 let out=t.join().map_err(|_|"pipe")?.map_err(|_|"pipe")?;let err=e.join().map_err(|_|"pipe")?.map_err(|_|"pipe")?;
 if out.len()>16384||err.len()>16384{return Err("command_output_limit")}
 if !ok{for line in String::from_utf8_lossy(&err).lines(){if line.starts_with("Coldwatch maintenance refused: ")&&line.len()<160&&line.bytes().all(|x|x.is_ascii_alphanumeric()||b" :_-".contains(&x)){println!("{line}")}}}
 Ok((ok,String::from_utf8(out).map_err(|_|"output_format")?))
}
fn write_new(path:&Path,bytes:&[u8],mode:u32)->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).open(path).map_err(|_|"file_create")?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|"file_write")?;
 if path_kind(path,false)?.mode()&0o7777!=mode{return Err("file_mode")}Ok(())
}
fn private_dir(p:&Path)->R<()>{fs::DirBuilder::new().mode(0o700).create(p).map_err(|_|"directory_create")?;path_kind(p,true)?;Ok(())}
fn render_run(proot:&Path,sha:&str)->R<String>{if !safe_digest(sha)||!proot.starts_with(Path::new(PREFIX).join("bin"))||!proot.to_string_lossy().bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-".contains(&b)){return Err("launcher_input")}
 Ok(format!("#!{PREFIX}/bin/sh\nexec {} login debian -- {DEB_BIN} serve-bootstrap {DEB_MANIFEST} {sha}\n",proot.display()))}
fn parse_prepare(out:&str)->R<&str>{let hashes=out.lines().filter_map(|s|s.strip_prefix("MANIFEST_SHA=")).collect::<Vec<_>>();if hashes.len()!=1||!safe_digest(hashes[0]){return Err("prepared_manifest_unverified")}Ok(hashes[0])}
fn confirm(sha:&str)->R<()>{
 println!("Create one supervised Coldwatch capture service; preserve current settings and locks. No Bridge grants change.");
 println!("Type exactly START COLDWATCH {sha} to approve; Enter cancels.");
 let f=File::open("/dev/tty").map_err(|_|"owner_terminal_required")?;
 let mut line=String::new();std::io::BufReader::new(f).take(256).read_line(&mut line).map_err(|_|"confirmation_read")?;
 if line.trim()!=format!("START COLDWATCH {sha}"){return Err("owner_cancelled")}Ok(())
}
fn run()->R<()>{
 if std::env::var("PREFIX").ok().as_deref()!=Some(PREFIX){return Err("native_termux_required")}
 let proot=tool("proot-distro")?;let sv=tool("sv")?;let logger=tool("svlogd")?;
 let parent=Path::new(PREFIX).join("var/service");path_kind(&parent,true)?;
 // Serialize setup without touching existing service or sibling supervisors.
 let lock=parent.join(".coldwatch-owner-bootstrap.lock");let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).open(&lock).map_err(|_|"setup_lock")?;
 let lm=path_kind(&lock,false)?;if lm.mode()&0o7777!=0o600||f.metadata().map_err(|_|"setup_lock")?.ino()!=lm.ino()||unsafe{flock(f.as_raw_fd(),2|4)}!=0{return Err("setup_busy")}
 let service=Path::new(SERVICE);
 if fs::symlink_metadata(service).is_ok(){return Err("existing_service_requires_review")}
 let (ok,out)=bounded(&proot,&["login","debian","--",DEB_BIN,"prepare-bootstrap",DEB_MANIFEST],35)?;
 if !ok{return Err("debian_preflight_failed")}
 let sha=parse_prepare(&out)?;
 for line in out.lines(){if line.starts_with("Prepared exact source ")||line.starts_with("Coldwatch process exact=")||line.starts_with("Last successful upload"){println!("{line}")}}
 let run=render_run(&proot,sha)?;
 confirm(sha)?;
 if fs::symlink_metadata(service).is_ok(){return Err("existing_service_requires_review")}
 let stage=parent.join(format!(".coldwatch-capture-stage-{}",std::process::id()));private_dir(&stage)?;
 // Hidden staging + down marker before atomic publication; existing services untouched.
 write_new(&stage.join("down"),b"",0o600)?;
 write_new(&stage.join("run"),run.as_bytes(),0o700)?;
 let log=stage.join("log");private_dir(&log)?;let data=log.join("data");private_dir(&data)?;
 write_new(&data.join("config"),b"s1000000\nn2\n",0o600)?;
 write_new(&log.join("run"),format!("#!{PREFIX}/bin/sh\nexec {} -tt {SERVICE}/log/data\n",logger.display()).as_bytes(),0o700)?;
 // Fail closed on process exit, rather than uncontrolled runit spawn loop.
 write_new(&stage.join("finish"),format!("#!{PREFIX}/bin/sh\nexec {} -w 1 down {SERVICE}\n",sv.display()).as_bytes(),0o700)?;
 File::open(&stage).and_then(|x|x.sync_all()).map_err(|_|"service_sync")?;
 if fs::symlink_metadata(service).is_ok(){return Err("existing_service_requires_review")}
 fs::rename(&stage,service).map_err(|_|"service_publish")?;File::open(&parent).and_then(|x|x.sync_all()).map_err(|_|"service_sync")?;
 println!("Reviewed service created; waiting for existing runit supervisor.");
 let until=Instant::now()+Duration::from_secs(20);
 while !service.join("supervise/ok").exists(){if Instant::now()>=until{return Err("runit_supervisor_not_active")}std::thread::sleep(Duration::from_millis(200))}
 let(ok,_)=bounded(&sv,&["-w","4","up",SERVICE],7)?;if !ok{return Err("service_start_rejected")}
 let until=Instant::now()+Duration::from_secs(14);
 loop{let(ok,out)=bounded(&proot,&["login","debian","--",DEB_BIN,"health",DEB_MANIFEST,sha],20)?;
 if ok&&out.lines().any(|s|s=="Coldwatch process exact=1 other_watch=0"){println!("COLDWATCH_CAPTURE_PROCESS=ONE");println!("NEW_UPLOAD=NOT_YET_VERIFIED");return Ok(())}
 if Instant::now()>=until{let _=bounded(&sv,&["-w","4","down",SERVICE],7);return Err("capture_start_not_verified")}std::thread::sleep(Duration::from_millis(400))}
}
fn main(){if let Err(e)=run(){println!("COLDWATCH_BOOTSTRAP=FAIL reason={e}");std::process::exit(2)}println!("COLDWATCH_BOOTSTRAP=PASS")}
#[cfg(test)]mod tests{use super::*;#[test]fn exact_launch_and_prepare(){let sha="a".repeat(64);let out=format!("Prepared exact source\nMANIFEST_SHA={sha}\n");assert_eq!(parse_prepare(&out).unwrap(),sha);assert!(parse_prepare(&(out.clone()+&out)).is_err());assert!(render_run(Path::new("/tmp/x"),&sha).is_err());let run=render_run(&Path::new(PREFIX).join("bin/proot-distro"),&sha).unwrap();assert!(run.contains("serve-bootstrap"));assert!(run.ends_with(&format!("{sha}\n")));}}
