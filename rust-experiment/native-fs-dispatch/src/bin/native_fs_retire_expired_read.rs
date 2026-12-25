//! Owner-local maintenance only: exact expired original read, no action execution.
//! Uses the existing native supervisor's exclusive lock and signed binding.
use eclipse_native_fs_dispatch::{Adapter,wire};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf},process::Command};
const HOME:&str="/data/data/com.termux/files/home";
const PREFIX:&str="/data/data/com.termux/files/usr";
fn bad(s:&str)->String{s.into()}
fn private(path:&Path,mode:u32,cap:usize)->Result<Vec<u8>,String>{
 let a=fs::symlink_metadata(path).map_err(|_|"Private witness unavailable")?;
 if path.canonicalize().ok().as_deref()!=Some(path)||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.nlink()!=1||a.mode()&0o7777!=mode||a.len()>cap as u64{return Err(bad("Private witness refused"))}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Private witness open refused")?;
 let mut b=Vec::new();(&mut f).take(cap as u64+1).read_to_end(&mut b).map_err(|_|"Private witness read refused")?;
 let m=f.metadata().map_err(|_|"Private descriptor refused")?;
 let same=|x:&fs::Metadata|(a.dev(),a.ino(),a.len(),a.mode(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(x.dev(),x.ino(),x.len(),x.mode(),x.mtime(),x.mtime_nsec(),x.ctime(),x.ctime_nsec());
 if b.len() as u64!=a.len()||!same(&m)||!same(&fs::symlink_metadata(path).map_err(|_|"Private witness changed")?){return Err(bad("Private witness changed"))}
 Ok(b)
}
fn exact_lock(path:&Path)->Result<File,String>{
 let a=fs::symlink_metadata(path).map_err(|_|"Native supervisor lock unavailable")?;
 if path.canonicalize().ok().as_deref()!=Some(path)||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o7777!=0o600||a.nlink()!=1{return Err(bad("Native supervisor lock refused"))}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Native supervisor lock open refused")?;
 let m=f.metadata().map_err(|_|"Native supervisor lock descriptor refused")?;
 if (a.dev(),a.ino())!=(m.dev(),m.ino())||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(bad("Native supervisor still active; no recovery"))}
 let b=fs::symlink_metadata(path).map_err(|_|"Native supervisor lock changed")?;if (b.dev(),b.ino())!=(m.dev(),m.ino()){return Err(bad("Native supervisor lock changed"))}Ok(f)
}
fn stopped(service:&Path)->Result<(),String>{
 let out=Command::new(format!("{PREFIX}/bin/sv")).arg("status").arg(service).output().map_err(|_|"Native supervisor status unavailable")?;
 if !out.status.success()||out.stdout.len()>4096||!String::from_utf8_lossy(&out.stdout).starts_with("down:"){return Err(bad("Stop only the existing native supervisor gracefully before this exact reviewed maintenance"))}Ok(())
}
fn confirm(phrase:&str,linked:bool)->Result<(),String>{
 let mut tty=OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|"Owner local terminal required")?;
 if (!linked&&!io::stdin().is_terminal())||!io::stdout().is_terminal()||!tty.is_terminal(){return Err(bad("Owner local terminal required"))}
 if unsafe{libc::tcflush(tty.as_raw_fd(),libc::TCIFLUSH)}!=0{return Err(bad("Cannot clear previous terminal input"))}
 writeln!(tty,"Type exactly {phrase} to sign a failed no-execution receipt, or press Enter to cancel.").and_then(|_|write!(tty,"> ")).and_then(|_|tty.flush()).map_err(|_|"Owner terminal unavailable")?;
 let mut p=libc::pollfd{fd:tty.as_raw_fd(),events:libc::POLLIN,revents:0};if unsafe{libc::poll(&mut p,1,120_000)}<=0{return Err(bad("Owner review cancelled"))}
 let mut buf=[0u8;192];let n=tty.read(&mut buf).map_err(|_|"Owner confirmation unavailable")?;
 if n==0||n==buf.len()||!matches!(buf[n-1],b'\n'|b'\r')||std::str::from_utf8(&buf[..n]).ok().map(str::trim)!=Some(phrase){return Err(bad("Owner review cancelled"))}
 Ok(())
}
fn run()->Result<(),String>{
 if !cfg!(target_os="android"){return Err(bad("Native Android owner maintenance only"))}
 let a=std::env::args().skip(1).collect::<Vec<_>>();let linked=a.len()==4&&a[3]=="--linked-envelope-stdin";if (a.len()!=3&&!linked)||!wire::hex_valid(&a[0],32)||!wire::valid_id(&a[1],128)||!wire::hex_valid(&a[2],32){return Err(bad("usage: native_fs_retire_expired_read DEPLOYMENT EXACT_REQUEST_ID EXACT_ENVELOPE_SHA256 [--linked-envelope-stdin]"))}
 let(token,id,envelope)=(&a[0],&a[1],&a[2]);
 if std::env::var("HOME").ok().as_deref()!=Some(HOME)||std::env::var("PREFIX").ok().as_deref()!=Some(PREFIX){return Err(bad("Run in existing native owner Termux"))}
 let release=PathBuf::from(format!("{HOME}/.eclipse-execution-pilot/rust-v3-release"));let state=release.join(format!("deployment-{token}"));let service=PathBuf::from(format!("{HOME}/.eclipse-services/eclipse-execution"));
 stopped(&service)?;let _guard=exact_lock(&state.join("native-adapter-supervisor.lock"))?;stopped(&service)?;
 let binding_path=state.join("native-adapter.binding");let raw=private(&binding_path,0o600,16384)?;let digest=wire::hash(&raw);
 let b=std::str::from_utf8(&raw).map_err(|_|"Native binding encoding refused")?.lines().collect::<Vec<_>>();
 if b.len()!=12||b[0]!="schema=1"||b[1]!=token||!wire::hex_valid(b[3],32)||!wire::hex_valid(b[5],32)||!wire::hex_valid(b[7],32){return Err(bad("Exact native binding refused"))}
 let helper=release.join("github_v3_release");
 let expected=format!("#!/data/data/com.termux/files/usr/bin/sh\nexec 2>&1\nexec {} run-worker-native {token} {digest}\n",helper.display());
 if private(&service.join("run"),0o700,8192)?!=expected.as_bytes()||private(&state.join("new-run"),0o700,8192)?!=expected.as_bytes(){return Err(bad("Current native launch witness refused"))}
 let policy=Path::new(b[4]);let key=Path::new(b[6]);let adapter=Path::new(b[2]);
 if ![policy,key,adapter].iter().all(|p|p.starts_with(HOME))||wire::hash(&private(policy,0o600,65536)?)!=b[5]||wire::hash(&private(key,0o600,2048)?)!=b[7]||wire::hash(&private(adapter,0o700,64*1024*1024)?)!=b[3]{return Err(bad("Exact original adapter policy/key/artifact witness refused"))}
 let a=Adapter::load(policy,b[5],key).map_err(|e|format!("Owner adapter refused: {e:?}"))?;
 let mut raw_link=Vec::new();
 if linked{
    if io::stdin().is_terminal(){return Err(bad("Linked maintenance requires exact durable dispatcher canonical grant on stdin, never type its bytes"))}
    io::stdin().take(wire::MAX_ENVELOPE as u64+2).read_to_end(&mut raw_link).map_err(|_|"Bounded durable dispatcher envelope unavailable")?;
    if raw_link.last()==Some(&b'\n'){raw_link.pop();}
    if raw_link.len()>wire::MAX_ENVELOPE||wire::hash(&raw_link)!=*envelope{return Err(bad("Exact durable dispatcher envelope hash refused"))}
 }
 let review=if linked{a.preview_expired_linked_read(id,envelope,&raw_link)}else{a.preview_expired_read(id,envelope)}.map_err(|e|format!("Exact expired read preview refused: {e:?}"))?;
 if let Some(w)=&review.link{
    println!("Original IPC symlink preserved, not followed. Link native dev:{} inode:{} owner:{} mode:{:o} bytes:{} readlink SHA256:{}. Normal ACK cleanup of original symlink remains unresolved; no replacement or replay.",w.device,w.inode,w.uid,w.mode,w.size,w.link_target_sha256);
 }
 println!("Review expired original native read only. Exact request: {id}\nOriginal envelope SHA256: {envelope}\nOriginal grant digest: {}\nExpired at Unix: {}\nBoth native claims, terminal receipt and IPC response/ACK proved absent. No target operation will run.",review.grant_digest,review.expires_at);
 let review_digest=wire::hash(&serde_json::to_vec(&review).map_err(|_|"Review encoding refused")?);
 confirm(&format!("RETIRE EXPIRED NATIVE READ {review_digest}"),linked)?;
 stopped(&service)?;if private(&binding_path,0o600,16384)?!=raw||private(&service.join("run"),0o700,8192)?!=expected.as_bytes(){return Err(bad("Owner-reviewed binding changed"))}
 let receipt=if linked{a.retire_expired_linked_read_without_execution(&review,&raw_link)}else{a.retire_expired_read_without_execution(&review)}.map_err(|e|format!("Exact expired read terminalization refused or held: {e:?}"))?;
 println!("NATIVE_EXPIRED_READ_TERMINAL_NO_EXECUTION\nRequest: {id}\nReceipt SHA256: {}\nOriginal signed grant consumed only by durable rejection claims. Normal shared receipt recovery/ACK required; no replay.",wire::hash(&serde_json::to_vec(&receipt).map_err(|_|"Receipt encoding refused")?));
 if linked{println!("ORIGINAL_SYMLINK_PRESERVED; signed ACK retirement needs separate exact recovery.")}
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
