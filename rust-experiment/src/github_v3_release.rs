//! Owner-local V3 cutover helper. Runs in native Termux, not Debian.
//! Only the existing eclipse-execution service is affected. No remote jobs.
use std::{env,fs::{self,File,OpenOptions},io::{self,BufRead,BufReader,IsTerminal,Read,Seek,SeekFrom,Write},os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},process::CommandExt}},path::{Path,PathBuf},process::{Command,Stdio},thread,time::{Duration,Instant}};
const HOME:&str="/data/data/com.termux/files/home";
const PREFIX:&str="/data/data/com.termux/files/usr";
const LEGACY:&str="/data/data/com.termux/files/home/.eclipse-execution-pilot";
const SERVICE:&str="/data/data/com.termux/files/home/.eclipse-services/eclipse-execution";
const STAGE:&str="/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release";
const SELF:&str="/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release";
const UI:&str="/data/data/com.termux/files/home/.local/bin/eclipse-rust-ui";
const OLD_RUN:&str="#!/data/data/com.termux/files/usr/bin/bash\nset -eu\numask 077\nexec 2>&1\nexec python \"$HOME/.eclipse-execution-pilot/production.py\"\n";
const OLD_UI:&str="#!/data/data/com.termux/files/usr/bin/bash\nexec proot-distro login debian -- bash /root/.local/state/rust-production-cutover-20261224-1934/bridge-launch.sh\n";
const O_NOFOLLOW:i32=0x20000;
const LOCK_EX:i32=2;const LOCK_NB:i32=4;
unsafe extern "C" {fn flock(fd:i32,operation:i32)->i32;fn geteuid()->u32;fn umask(mode:u32)->u32;}
type R<T>=Result<T,String>;
fn err(s:&str)->String{s.into()}
fn uid()->u32{unsafe{geteuid()}}
fn path(s:&str)->PathBuf{PathBuf::from(s)}
fn tool(s:&str)->PathBuf{path(PREFIX).join("bin").join(s)}
fn checked_home()->R<()>{
 if env::var("HOME").ok().as_deref()!=Some(HOME)||env::var("PREFIX").ok().as_deref()!=Some(PREFIX){return Err(err("Run only in the native owner Termux session"))}
 for p in [HOME,LEGACY,SERVICE]{let m=fs::symlink_metadata(p).map_err(|_|err("Existing owner directory unavailable"))?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0||fs::canonicalize(p).ok().as_deref()!=Some(Path::new(p)){return Err(err("Owner directory identity or mode refused"))}}
 Ok(())
}
fn private_file(p:&Path,cap:usize)->R<Vec<u8>>{
 let m=fs::symlink_metadata(p).map_err(|_|err("Required owner file unavailable"))?;
 if !m.is_file()||m.uid()!=uid()||m.mode()&0o022!=0||m.len()>cap as u64{return Err(err("Owner file identity, mode or size refused"))}
 let f=OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(p).map_err(|_|err("Owner file open refused"))?;
 let n=f.metadata().map_err(|_|err("Owner descriptor unavailable"))?;
 if (m.dev(),m.ino(),m.len())!=(n.dev(),n.ino(),n.len()){return Err(err("Owner file changed while opening"))}
 let mut bytes=Vec::new();f.take((cap+1)as u64).read_to_end(&mut bytes).map_err(|_|err("Owner file read failed"))?;
 if bytes.len()>cap{return Err(err("Owner file too large"))}Ok(bytes)
}
fn durable_write(p:&Path,b:&[u8],mode:u32)->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(O_NOFOLLOW).open(p).map_err(|_|err("Private create-new refused"))?;
 f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|err("Private file write refused"))?;
 if f.metadata().map_err(|_|err("Private file metadata missing"))?.mode()&0o777!=mode{return Err(err("Private file mode refused"))}
 sync_dir(p.parent().ok_or("Parent missing")?)
}
fn sync_dir(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(|_|err("Directory sync failed"))}
fn stage_dir()->R<PathBuf>{
 let p=path(STAGE);if !p.exists(){fs::create_dir(&p).map_err(|_|err("Private release directory refused"))?;fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).map_err(|_|err("Private mode refused"))?}
 let m=fs::symlink_metadata(&p).map_err(|_|err("Private release directory missing"))?;
 if !m.is_dir()||m.uid()!=uid()||m.mode()&0o777!=0o700||fs::canonicalize(&p).ok().as_deref()!=Some(p.as_path()){return Err(err("Private release directory identity refused"))}Ok(p)
}
fn nonce()->R<String>{let mut b=[0u8;32];File::open("/dev/urandom").and_then(|mut f|f.read_exact(&mut b)).map_err(|_|err("Random source unavailable"))?;Ok(b.iter().map(|x|format!("{x:02x}")).collect())}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn safe_path(s:&str)->bool{s.starts_with('/')&&!s.contains("//")&&!s.split('/').any(|x|x=="."||x=="..")&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-".contains(&b))}
#[derive(Debug,Clone)]
struct Candidate{binary:String,config:String,sha:String,config_hash:String}
impl Candidate{
 fn new(binary:&str,config:&str,sha:&str)->R<Self>{
  if !safe_path(binary)||!safe_path(config)||!hex(sha,64)||!(matches!(binary,"/root/projects/eclipse-rust-production-v3/target/debug/github_production_v3"|"/root/projects/eclipse-rust-production-v3/target/release/github_production_v3")||binary==format!("/root/.local/state/eclipse-rust-v3/release-{}/github_production_v3",&sha[..12]))||!(config.starts_with("/root/.local/state/eclipse-rust-v3/")||config.starts_with("/root/.local/state/eclipse-rust-production-v3/")||config.starts_with("/root/projects/eclipse-rust-production-v3/")){return Err(err("Exact V3 candidate workspace/configuration refused"))}
  let c=Self{binary:binary.into(),config:config.into(),sha:sha.into(),config_hash:debian_hash(config)?};c.verify()?;Ok(c)
 }
 fn verify(&self)->R<()>{if debian_hash(&self.binary)?!=self.sha||debian_hash(&self.config)?!=self.config_hash{return Err(err("Candidate binary/configuration changed"))}Ok(())}
 fn stage(&self)->R<Self>{
  self.verify()?;
  let root="/root/.local/state/eclipse-rust-v3";
  let dir=format!("{root}/release-{}",&self.sha[..12]);let dest=format!("{dir}/github_production_v3");
  for p in [root,dir.as_str()]{let mut c=debian();c.args(["mkdir","-p","-m","700",p]);capture(c,10,1024,"Private V3 release directory")?;let mut c=debian();c.args(["readlink","-f",p]);if capture(c,10,1024,"Release directory path")?.trim()!=p{return Err(err("Staged directory path refused"))}let mut c=debian();c.args(["stat","-Lc","%a",p]);if capture(c,10,1024,"Release directory mode")?.trim()!="700"{return Err(err("Staged directory is not owner-only"))}}
  if self.binary!=dest {let mut c=debian();c.args(["cp","-n","--",&self.binary,&dest]);capture(c,30,1024,"Create exact private release binary")?;}
  let mut c=debian();c.args(["readlink","-f",&dest]);if capture(c,10,1024,"Release binary identity")?.trim()!=dest||debian_hash(&dest)?!=self.sha{return Err(err("Staged binary identity/hash refused"))}
  let mut c=debian();c.args(["test","-f",&dest]);capture(c,10,1024,"Staged regular binary")?;
  let mut c=debian();c.args(["chmod","700",&dest]);capture(c,10,1024,"Staged owner executable")?;
  let mut staged=self.clone();staged.binary=dest;staged.verify()?;Ok(staged)
 }
 fn call(&self,arg:&str)->R<String>{let mut c=debian();c.arg(&self.binary).arg(arg).arg(&self.config);capture(c,45,64*1024,"V3 local validation")}
}
fn debian()->Command{let mut c=Command::new(tool("proot-distro"));c.args(["login","debian","--"]);c}
fn capture(c:Command,seconds:u64,max:usize,label:&str)->R<String>{
 // Fixed local utilities only; bounded stdout, stderr suppressed to avoid credentials.
 let mut timeout=Command::new(tool("timeout"));
 timeout.args(["-k","2",&format!("{seconds}s")]);timeout.arg(c.get_program());timeout.args(c.get_args());
 let mut child=timeout.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|format!("{label}: could not launch"))?;
 let mut bytes=Vec::new();child.stdout.take().ok_or("Missing bounded output")?.take((max+1) as u64).read_to_end(&mut bytes).map_err(|_|format!("{label}: read failed"))?;
 if bytes.len()>max{let _=child.kill();let _=child.wait();return Err(format!("{label}: output limit exceeded"))}
 let status=child.wait().map_err(|_|format!("{label}: wait failed"))?;
 if !status.success(){return Err(format!("{label}: failed ({status})"))}
 String::from_utf8(bytes).map_err(|_|format!("{label}: output encoding refused"))
}
fn debian_hash(p:&str)->R<String>{let mut c=debian();c.args(["sha256sum","--",p]);let out=capture(c,18,2048,"Candidate hash")?;let h=out.split_ascii_whitespace().next().ok_or("Missing candidate hash")?;if !hex(h,64){return Err(err("Invalid candidate hash"))}Ok(h.into())}
fn sv(arg:&str)->R<String>{let mut c=Command::new(tool("sv"));c.args(["-w","40",arg,SERVICE]);capture(c,45,4096,"Existing execution service")}
fn lock_identity()->R<(u64,u64)>{
 let p=path(LEGACY).join("worker.lock");
 let m=fs::symlink_metadata(&p).map_err(|_|err("Existing native worker.lock missing"))?;
 if !m.is_file()||m.uid()!=uid()||m.mode()&0o022!=0{return Err(err("Legacy worker.lock identity refused"))}
 let mut c=debian();c.args(["stat","-Lc","%d:%i",p.to_str().ok_or("Lock path invalid")?]);
 let ino=capture(c,10,1024,"Cross-runtime lock witness")?;
 if ino.trim()!=format!("{}:{}",m.dev(),m.ino()){return Err(err("Native and Debian worker.lock are not the same inode"))}Ok((m.dev(),m.ino()))
}
fn open_lock(p:&Path,witness:(u64,u64),wait_seconds:u64)->R<File>{
 let f=OpenOptions::new().read(true).write(true).custom_flags(O_NOFOLLOW).open(p).map_err(|_|err("Existing worker.lock open refused"))?;
 let m=f.metadata().map_err(|_|err("Worker lock metadata refused"))?;
 if !m.is_file()||m.uid()!=uid()||m.mode()&0o022!=0||(m.dev(),m.ino())!=witness{return Err(err("Worker lock changed"))}
 let deadline=Instant::now()+Duration::from_secs(wait_seconds);
 loop{
  if unsafe{flock(f.as_raw_fd(),LOCK_EX|LOCK_NB)}==0{let n=fs::symlink_metadata(p).map_err(|_|err("Worker lock path missing"))?;if (n.dev(),n.ino())!=witness{return Err(err("Worker lock path changed"))}return Ok(f)}
  let e=io::Error::last_os_error();if e.kind()!=io::ErrorKind::WouldBlock{return Err(err("Worker lock acquisition refused"))}
  if Instant::now()>=deadline{return Err(err("Worker lock drain timed out"))}thread::sleep(Duration::from_millis(200))
 }
}
fn release_lock(f:File)->R<()>{if unsafe{flock(f.as_raw_fd(),8)}!=0{return Err(err("Worker lock release refused"))}drop(f);Ok(())}
#[derive(Debug,PartialEq,Eq)]
struct Legacy{total:u64,running:u64,uncertain:u64,pending:u64}
fn legacy_db()->R<Legacy>{
 let p=path(LEGACY).join("execution.sqlite");let m=fs::symlink_metadata(&p).map_err(|_|err("Existing legacy execution database missing"))?;
 if !m.is_file()||m.uid()!=uid()||m.mode()&0o022!=0{return Err(err("Unsafe existing legacy DB"))}
 let mut c=debian();c.args(["sqlite3","-readonly","-batch",p.to_str().ok_or("Legacy DB path invalid")?,
  "PRAGMA query_only=ON; PRAGMA integrity_check; SELECT count(*),coalesce(sum(state='running'),0),coalesce(sum(state='uncertain'),0),(SELECT count(*) FROM publication_outbox WHERE published=0) FROM executions;"]);
 let out=capture(c,15,2048,"Legacy database read-only verification")?;let mut lines=out.lines();if lines.next()!=Some("ok"){return Err(err("Legacy database integrity not verified"))}
 let n=lines.next().ok_or("Legacy database counts unavailable")?.split('|').map(str::parse::<u64>).collect::<Result<Vec<_>,_>>().map_err(|_|err("Legacy count format refused"))?;
 if n.len()!=4||lines.next().is_some(){return Err(err("Unexpected legacy database output"))}Ok(Legacy{total:n[0],running:n[1],uncertain:n[2],pending:n[3]})
}
fn prior_idle(l:&Legacy)->R<()>{if l.running!=0||l.pending!=0{return Err(err("Legacy execution or receipt publication is pending; no cutover"))}Ok(())}
fn confirm(expected:&str,description:&str)->R<()>{
 let tty=OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|err("Owner controlling terminal unavailable"))?;
 if !tty.is_terminal(){return Err(err("Owner terminal required"))}
 let mut tty=tty;let mut reader=BufReader::new(tty.try_clone().map_err(|_|err("Owner terminal refused"))?);
 for attempt in 0..3{writeln!(tty,"{description}\nType exactly {expected} to approve, or Enter to cancel.").and_then(|_|write!(tty,"> ")).and_then(|_|tty.flush()).map_err(|_|err("Owner terminal unavailable"))?;
  let mut b=String::new();let n=reader.by_ref().take(256).read_line(&mut b).map_err(|_|err("Owner input refused"))?;
  if n==0||b.trim().is_empty(){return Err(err("Cancelled; existing service unchanged"))}
  if !b.ends_with('\n')||!reader.buffer().is_empty(){return Err(err("Extra/pasted owner input refused; run again"))}
  if matches_phrase(&b,expected){return Ok(())}
  if attempt<2{writeln!(tty,"Exact phrase not matched; retry.").map_err(|_|err("Owner terminal unavailable"))?;}
 }Err(err("Owner confirmation not received"))
}
fn matches_phrase(raw:&str,expected:&str)->bool{
 let mut b=raw.trim_end_matches(['\r','\n']).trim_matches([' ','\t']);
 if let Some(v)=b.strip_prefix("\x1b[200~"){let Some(w)=v.strip_suffix("\x1b[201~") else{return false};b=w.trim_matches([' ','\t'])}
 !b.bytes().any(|x|x.is_ascii_control())&&b==expected
}
fn new_run(_c:&Candidate,token:&str)->String{
 format!("#!/data/data/com.termux/files/usr/bin/sh\nexec 2>&1\nexec {SELF} run-worker {token}\n")
}
fn replace_exact(p:&Path,expected:&[u8],new:&[u8],tag:&str)->R<()>{
 if private_file(p,16*1024)?!=expected{return Err(err("Existing launcher changed; no replace"))}
 let tmp=p.with_extension(format!("new-{tag}"));
 durable_write(&tmp,new,0o700)?;
 if private_file(p,16*1024)?!=expected{return Err(err("Existing launcher changed during preparation; no replace"))}
 fs::rename(&tmp,p).map_err(|_|err("Atomic launcher replacement refused"))?;sync_dir(p.parent().ok_or("Launcher parent missing")?)?;
 if private_file(p,16*1024)?!=new{return Err(err("Launcher readback refused"))}Ok(())
}
fn log_contains(token:&str)->bool{
 let p=path(SERVICE).join("log/main/current");let Ok(m)=fs::symlink_metadata(&p)else{return false};if !m.is_file()||m.uid()!=uid(){return false}
 let Ok(mut f)=OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(&p)else{return false};
 let _=f.seek(SeekFrom::End(-((m.len().min(256*1024))as i64)));
 let mut b=Vec::new();if f.take(256*1024).read_to_end(&mut b).is_err(){return false}
 let marker=format!("V3_WORKER_READY {token}");
 String::from_utf8_lossy(&b).lines().any(|l|l.ends_with(&marker))
}
fn service_pid(s:&str)->Option<&str>{if !s.starts_with("run:"){return None}let p=s.split("(pid ").nth(1)?.split(')').next()?;if !p.is_empty()&&p.bytes().all(|b|b.is_ascii_digit()){Some(p)}else{None}}
fn wait_ready(token:&str)->R<()>{
 let deadline=Instant::now()+Duration::from_secs(90);
 loop{if let Ok(a)=sv("status"){if let Some(pid)=service_pid(&a){if log_contains(token){thread::sleep(Duration::from_secs(2));if sv("status").is_ok_and(|b|service_pid(&b)==Some(pid)){return Ok(())}}}}
  if Instant::now()>=deadline{return Err(err("No exact fresh V3 readiness marker; activation requires recovery"))}thread::sleep(Duration::from_secs(1))
 }
}
fn validate(c:&Candidate)->R<()>{
 c.verify()?;let out=c.call("preflight")?;
 if !out.lines().any(|x|x=="V3_PREFLIGHT_PASS"){return Err(err("V3 read-only preflight not explicitly verified"))}
 c.verify()?;Ok(())
}
fn install(c:Candidate)->R<String>{
 checked_home()?;verify_self()?;let d=stage_dir()?;let run=path(SERVICE).join("run");
 if private_file(&run,16*1024)?!=OLD_RUN.as_bytes(){return Err(err("Exact prior supervised Python entrypoint differs; no service touched"))}
 let c=c.stage()?;let tok=nonce()?;let new=new_run(&c,&tok);
 let witness=lock_identity()?;let prior=legacy_db()?;prior_idle(&prior)?;
 validate(&c)?;
 println!("Legacy durable rows: {}; uncertain rows retained: {}; active/pending: 0",prior.total,prior.uncertain);
 confirm("ACTIVATE GITHUB RUST V3",&format!("Replace only the existing execution service. Candidate SHA256 {}\nConfiguration SHA256 {}\nOld Python code/database and old receipt slot retained. Existing grants unchanged.",c.sha,c.config_hash))?;
 let cutlock=d.join("cutover.lock");
 if !cutlock.exists(){durable_write(&cutlock,b"",0o600)?}
 let meta=fs::symlink_metadata(&cutlock).map_err(|_|err("Cutover lock unavailable"))?;
 let _guard=open_lock(&cutlock,(meta.dev(),meta.ino()),0)?;
 c.verify()?;prior_idle(&legacy_db()?)?;
 let state=d.join(format!("deployment-{tok}"));
 fs::create_dir(&state).map_err(|_|err("Private deployment journal create failed"))?;
 fs::set_permissions(&state,fs::Permissions::from_mode(0o700)).map_err(|_|err("Private deployment journal mode failed"))?;
 durable_write(&state.join("old-run"),OLD_RUN.as_bytes(),0o700)?;
 durable_write(&state.join("new-run"),new.as_bytes(),0o700)?;
 durable_write(&state.join("candidate"),format!("{}\n{}\n{}\n{}\n",c.binary,c.config,c.sha,c.config_hash).as_bytes(),0o600)?;
 println!("Stopping only the existing execution service; leaving the other GitHub and HTTPS workers intact.");
 sv("down")?;
 let f=open_lock(&path(LEGACY).join("worker.lock"),witness,40)?;
 let after=legacy_db()?;
 if after.uncertain>prior.uncertain||prior_idle(&after).is_err(){return Err(err("Legacy state became unresolved during drain; service held down for reconciliation; old launcher retained"))}
 if after!=prior{validate(&c)?;}
 c.verify()?;
 replace_exact(&run,OLD_RUN.as_bytes(),new.as_bytes(),&tok)?;
 durable_write(&state.join("installed"),b"EXACT_NEW_RUN\n",0o600)?;
 release_lock(f)?;
 if let Err(e)=sv("up").and_then(|_|wait_ready(&tok)){
  // A new worker may have executed an action. Only a read-only verified
  // empty running/uncertain/unpublished gate can permit rollback.
  if sv("down").is_ok(){if let Ok(f)=open_lock(&path(LEGACY).join("worker.lock"),witness,40){
   if c.call("rollback-check").is_ok_and(|s|s.lines().any(|x|x=="V3_ROLLBACK_SAFE"))&&legacy_db().ok().as_ref()==Some(&after)&&c.verify().is_ok(){
    replace_exact(&run,new.as_bytes(),OLD_RUN.as_bytes(),&tok)?;
    release_lock(f)?;sv("up")?;
    return Err(format!("{e}; old service restored, old durable records retained"))
   }
  }}
  return Err(format!("{e}; new service held for receipt reconciliation; no unsafe rollback"))
 }
 durable_write(&state.join("ready"),b"LOCAL_READY_ONLY\n",0o600)?;
 Ok(format!("V3_SERVICE_READY_LOCAL\nDeployment: {tok}\nLegacy rows retained: {}; uncertain held: {}\nRust worker started; live authorized execution, receipt delivery and restart verification still required.\nOld Python launcher/code retained for rollback; no other service changed.",prior.total,prior.uncertain))
}
fn read_candidate(state:&Path)->R<Candidate>{
 let b=private_file(&state.join("candidate"),8192)?;let s=String::from_utf8(b).map_err(|_|err("Invalid deployment journal"))?;
 let l=s.lines().collect::<Vec<_>>();if l.len()!=4{return Err(err("Invalid deployment journal fields"))}
 let c=Candidate::new(l[0],l[1],l[2])?;if c.config_hash!=l[3]{return Err(err("Deployed configuration changed"))}Ok(c)
}
fn status()->R<String>{
 checked_home()?;let bytes=private_file(&path(SERVICE).join("run"),8192)?;
 if bytes==OLD_RUN.as_bytes(){return Ok("V3_STATUS: prior service entrypoint retained".into())}
 let s=String::from_utf8(bytes).map_err(|_|err("Unknown service entrypoint"))?;
 let tok=s.lines().last().and_then(|l|l.strip_prefix(&format!("exec {SELF} run-worker "))).filter(|t|hex(t,64)).ok_or("Unknown service entrypoint")?;
 let state=stage_dir()?.join(format!("deployment-{tok}"));let expected=private_file(&state.join("new-run"),8192)?;
 if s.as_bytes()!=expected||read_candidate(&state).is_err(){return Err(format!("Deployment {tok}: candidate or launcher witness changed"))}
 Ok(format!("V3_STATUS\nDeployment: {tok}\nCurrent local readiness marker: {}\nThis does not establish live receipt delivery.",if log_contains(tok){"observed"}else{"not observed"}))
}
fn rollback(token:&str)->R<String>{
 checked_home()?;if !hex(token,64){return Err(err("Invalid deployment token"))}let d=stage_dir()?;let state=d.join(format!("deployment-{token}"));
 let (old,new)=(private_file(&state.join("old-run"),8192)?,private_file(&state.join("new-run"),8192)?);
 let c=read_candidate(&state)?;if old!=OLD_RUN.as_bytes()||new!=new_run(&c,token).as_bytes(){return Err(err("Deployment launcher binding refused"))}
 let run=path(SERVICE).join("run");
 if private_file(&run,8192)?==old{return Ok("V3_ROLLBACK_RESTORED\nPrior entrypoint already restored.".into())}if private_file(&run,8192)?!=new{return Err(err("Service no longer matches this deployment"))}
 let ui_backup=state.join("old-ui");
 let linked_ui=if ui_backup.exists(){
  let old=private_file(&ui_backup,8192)?;let h=env::current_exe().map_err(|_|err("Native helper identity unavailable"))?;let new=ui_script(&h,token)?;
  let current=private_file(Path::new(UI),8192)?;if old!=OLD_UI.as_bytes(){return Err(err("Original BRIDGE wrapper differs; no rollback"))}if current==old{None}else if current==new.as_bytes(){Some((old,new))}else{return Err(err("Linked BRIDGE wrapper differs; no rollback"))}
 }else{None};
 confirm("RESTORE GITHUB LEGACY SERVICE","Restore only the verified prior entrypoint if V3 durable effects are reconciled; no replay.")?;
 let witness=lock_identity()?;sv("down")?;let f=open_lock(&path(LEGACY).join("worker.lock"),witness,40)?;
 if !c.call("rollback-check")?.lines().any(|x|x=="V3_ROLLBACK_SAFE"){return Err(err("V3 has unresolved execution/publication state; service held down"))}
 prior_idle(&legacy_db()?)?;if let Some((old,new))=linked_ui{replace_exact(Path::new(UI),new.as_bytes(),&old,&nonce()?)?;}
 replace_exact(&run,&new,&old,&nonce()?)?;release_lock(f)?;sv("up")?;
 Ok("V3_ROLLBACK_RESTORED\nPrior service resumed; all V3 state preserved.".into())
}
fn verify_self()->R<()>{let p=env::current_exe().map_err(|_|err("Native helper identity unavailable"))?;if p!=Path::new(SELF)||private_file(&p,16*1024*1024).is_err(){return Err(err("Native helper must be compiled at the exact owner-local release path"))}Ok(())}
fn ui_script(helper:&Path,token:&str)->R<String>{
 let h=helper.to_str().ok_or("Invalid helper path")?;
 if !safe_path(h)||!hex(token,64)||!h.starts_with(HOME){return Err(err("Native helper path invalid"))}
 Ok(format!("#!/data/data/com.termux/files/usr/bin/sh\nexec {h} launch {token} \"$@\"\n"))
}
fn link(token:&str)->R<String>{
 checked_home()?;if !hex(token,64){return Err(err("Invalid deployment token"))}
 let d=stage_dir()?;let state=d.join(format!("deployment-{token}"));let c=read_candidate(&state)?;
 let new=private_file(&state.join("new-run"),8192)?;
 if new!=new_run(&c,token).as_bytes()||private_file(&path(SERVICE).join("run"),8192)?!=new||!log_contains(token){return Err(err("Active verified V3 witness missing"))}
 // Root invokes this only after independent live receipt/concurrency/restart checks.
 confirm("INTEGRATE GITHUB V3 BRIDGE STARTUP","Owner confirms live execution, receipt and restart verification; retain existing managed Docs/HTTPS launcher and start only this existing supervised service.")?;
 verify_self()?;let h=path(SELF);
 let expected=private_file(Path::new(UI),8192)?;
 let wrapper=ui_script(&h,token)?;let backup=state.join("old-ui");
 if backup.exists(){if private_file(&backup,8192)?!=OLD_UI.as_bytes(){return Err(err("Original BRIDGE wrapper witness changed"))}if expected==wrapper.as_bytes(){return Ok("V3_BRIDGE_STARTUP_INTEGRATED\nNormal BRIDGE already linked.".into())}}
 if expected!=OLD_UI.as_bytes(){return Err(err("Current native BRIDGE wrapper differs; no overwrite"))}
 if !backup.exists(){durable_write(&backup,&expected,0o700)?;}
 replace_exact(Path::new(UI),&expected,wrapper.as_bytes(),&nonce()?)?;
 Ok("V3_BRIDGE_STARTUP_INTEGRATED\nNormal BRIDGE ensures the existing V3 service is running, then enters the prior managed Docs/HTTPS launcher.".into())
}
fn run_worker(token:&str)->R<String>{
 checked_home()?;verify_self()?;if !hex(token,64){return Err(err("Invalid deployment token"))}
 let d=stage_dir()?;let state=d.join(format!("deployment-{token}"));let c=read_candidate(&state)?;
 if c.binary!=format!("/root/.local/state/eclipse-rust-v3/release-{}/github_production_v3",&c.sha[..12])||private_file(&path(SERVICE).join("run"),8192)?!=new_run(&c,token).as_bytes(){return Err(err("Pinned V3 service entrypoint refused"))}
 c.verify()?;
 let mut p=debian();p.arg("/usr/bin/env").arg(format!("ECLIPSE_V3_BOOT_TOKEN={token}")).arg(&c.binary).arg("serve").arg(&c.config);
 Err(format!("Pinned V3 worker launch failed: {}",p.exec()))
}
fn launch(token:&str,args:&[String])->R<String>{
 checked_home()?;verify_self()?;if !hex(token,64){return Err(err("Invalid deployment token"))}
 let d=stage_dir()?;let state=d.join(format!("deployment-{token}"));
 let old_ui=state.join("old-ui");if private_file(&old_ui,8192)?!=OLD_UI.as_bytes(){return Err(err("Original BRIDGE launcher witness refused"))}
 let start=(||->R<()>{let c=read_candidate(&state)?;let new=private_file(&state.join("new-run"),8192)?;
  if new!=new_run(&c,token).as_bytes()||private_file(&path(SERVICE).join("run"),8192)?!=new{return Err(err("V3 launcher witness changed"))}sv("up")?;Ok(())})();
 if start.is_err(){eprintln!("GitHub V3 service unavailable; opening existing BRIDGE anyway.");}
 Err(format!("Prior BRIDGE launch failed: {}",Command::new(old_ui).args(args).exec()))
}
fn clipboard(s:&str){if let Ok(mut p)=Command::new(tool("termux-clipboard-set")).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut i)=p.stdin.take(){let _=i.write_all(s.as_bytes());}let _=p.wait();}}
fn go()->R<String>{
 unsafe{umask(0o077);}
 let a=env::args().skip(1).collect::<Vec<_>>();
 match a.as_slice(){
  [m,b,c,h] if m=="upgrade"=>{checked_home()?;install(Candidate::new(b,c,h)?)},
  [m] if m=="status"=>status(),
  [m,t] if m=="rollback"=>rollback(t),
  [m,t] if m=="link-bridge"=>link(t),
  [m,t] if m=="run-worker"=>run_worker(t),
  [m,t,rest @ ..] if m=="launch"=>launch(t,rest),
  _=>Err(err("usage: upgrade BINARY CONFIG SHA256 | status | rollback DEPLOYMENT | link-bridge DEPLOYMENT"))
 }
}
fn main(){let internal=env::args().nth(1).is_some_and(|s|s=="run-worker"||s=="launch");match go(){Ok(s)=>{println!("{s}");if !internal{clipboard(&s)}},Err(e)=>{let s=format!("V3_RELEASE_STOPPED\n{e}\nNo unverified execution replay or unrelated service changes.");eprintln!("{s}");if !internal{clipboard(&s)}std::process::exit(2)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn exact_confirmation(){let p="ACTIVATE GITHUB RUST V3";assert!(matches_phrase(&format!("{p}\n"),p));assert!(matches_phrase(&format!("\x1b[200~ {p} \x1b[201~\r\n"),p));assert!(!matches_phrase("ACTIVATE GITHUB RUST V3\nanother\n",p));assert!(!matches_phrase("yes\n",p));assert!(!matches_phrase("\x1b[200~ACTIVATE GITHUB RUST V3\n",p))}
 #[test]fn fixed_path_and_hash(){assert!(safe_path("/root/projects/eclipse-rust-production-v3/target/release/github_production_v3"));assert!(!safe_path("/root/a;echo"));assert!(!safe_path("/root/a/../b"));assert!(hex(&"a".repeat(64),64));assert!(!hex(&"g".repeat(64),64))}
 #[test]fn hold_active_or_pending(){assert!(prior_idle(&Legacy{total:3,running:0,uncertain:1,pending:0}).is_ok());assert!(prior_idle(&Legacy{total:3,running:1,uncertain:0,pending:0}).is_err());assert!(prior_idle(&Legacy{total:3,running:0,uncertain:0,pending:1}).is_err())}
 #[test]fn run_bootstrap_only(){let c=Candidate{binary:"/root/projects/eclipse-rust-production-v3/target/release/github_production_v3".into(),config:"/root/.local/state/eclipse-rust-v3/owner.json".into(),sha:"a".repeat(64),config_hash:"b".repeat(64)};let x=new_run(&c,&"c".repeat(64));assert!(x.contains("github_v3_release run-worker"));assert!(!x.contains("python"));assert!(!x.contains("eclipse-github"));assert!(x.contains(&"c".repeat(64)));}
}
