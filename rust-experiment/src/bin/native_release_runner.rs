//! Native, owner-enrolled maintenance only. Never a shell or Bridge restart route.
use base64::{engine::general_purpose::STANDARD,Engine};
use eclipse_bridge_rust_experiment::protocol::valid_id;
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior,OpenFlags};
use serde::{Deserialize,Serialize};
use sha2::{Sha256,Digest};
use std::{fs::{self,File,OpenOptions,DirBuilder},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt,DirBuilderExt},process::CommandExt}},path::{Path,PathBuf},process::{Command,Stdio},time::{Instant,Duration}};
type R<T>=Result<T,String>;
const HOME:&str="/data/data/com.termux/files/home";
const PREFIX:&str="/data/data/com.termux/files/usr";
const ROOT:&str="/data/data/com.termux/files/home/.local/state/eclipse-native-release-runner";
const ELROOT:&str="/data/data/com.termux/files/home/.local/share/eclipse-local";
const LIMIT:u64=65536;
fn e(x:impl std::fmt::Display)->String{x.to_string()}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn now()->R<u64>{std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|"clock unavailable".into())}
fn native()->bool{(unsafe{libc::geteuid()})!=0&&std::env::var("HOME").ok().as_deref()==Some(HOME)&&std::env::var("PREFIX").ok().as_deref()==Some(PREFIX)&&Path::new(HOME).canonicalize().ok().as_deref()==Some(Path::new(HOME))}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p).map_err(e)?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||p.canonicalize().map_err(e)?!=p{return Err("unsafe private directory".into())}Ok(())
}
fn mkdir(p:&Path)->R<()>{DirBuilder::new().mode(0o700).create(p).map_err(e)?;private_dir(p)}
fn read(p:&Path,max:u64,private:bool)->R<Vec<u8>>{
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(p).map_err(e)?;
 let m=f.metadata().map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&(if private{0o077}else{0o022})!=0||m.nlink()!=1||m.len()>max{return Err("unsafe input file".into())}
 let mut b=vec![];f.take(max+1).read_to_end(&mut b).map_err(e)?;if b.len() as u64>max{return Err("input too large".into())}Ok(b)
}
fn put(p:&Path,b:&[u8])->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(e)?;
 f.write_all(b).and_then(|_|f.sync_all()).map_err(e)
}
fn sync(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(e)}
fn lock(root:&Path)->R<File>{
 private_dir(root)?;
 let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(root.join("runner.lock")).map_err(e)?;
 let m=f.metadata().map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe lock".into())}
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("maintenance busy; status only".into())}Ok(f)
}
fn tty()->R<File>{
 if !native()||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("native owner foreground terminal required".into())}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/dev/tty").map_err(e)?;
 if !f.is_terminal()||unsafe{libc::tcgetpgrp(f.as_raw_fd())}!=unsafe{libc::getpgrp()}{return Err("owner foreground terminal required".into())}Ok(f)
}
fn confirm(description:&str)->R<()>{
 let mut f=tty()?;let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"entropy unavailable")?;
 let challenge=hash(&[description.as_bytes(),&nonce].concat());
 if unsafe{libc::tcflush(f.as_raw_fd(),libc::TCIFLUSH)}!=0{return Err("terminal input flush failed".into())}
 let phrase=format!("APPROVE NATIVE {}",&challenge[..24]);
 writeln!(f,"{description}\nReview: {challenge}\nType exactly {phrase} (120 seconds; Enter cancels).").and_then(|_|f.flush()).map_err(e)?;
 let mut p=libc::pollfd{fd:f.as_raw_fd(),events:libc::POLLIN,revents:0};
 if unsafe{libc::poll(&mut p,1,120_000)}!=1{return Err("owner review cancelled".into())}
 let mut buf=[0;128];let n=f.read(&mut buf).map_err(e)?;
 if n==0||n==buf.len()||buf[..n]!=format!("{phrase}\n").as_bytes()[..]||unsafe{libc::poll(&mut p,1,120)}>0{return Err("owner review cancelled".into())}Ok(())
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Package{ name:String, version:String }
fn valid_package(p:&Package)->bool{
 matches!(p.name.as_str(),"sqlite"|"libsqlite")&&!p.version.is_empty()&&p.version.len()<=64&&p.version.bytes().all(|b|b.is_ascii_alphanumeric()||b".:+~_-".contains(&b))&&p.version.as_bytes()[0].is_ascii_digit()
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant{version:u32, public_key_pem:String, issued_at:u64,expires_at:u64,max_requests:u32,packages:Vec<Package>,el30_release:bool,apt_sha256:String,dpkg_sha256:String,dpkg_install_sha256:String,dpkg_deb_sha256:String,openssl_sha256:String}
fn public_key(pem:&str)->R<Vec<u8>>{
 let lines:Vec<&str>=pem.lines().collect();if lines.len()!=3||lines[0]!="-----BEGIN PUBLIC KEY-----"||lines[2]!="-----END PUBLIC KEY-----"{return Err("exact Ed25519 PEM required".into())}
 let b=STANDARD.decode(lines[1]).map_err(e)?;
 if b.len()!=44||b[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]{return Err("Ed25519 public key required".into())}Ok(b)
}
fn grant_check(g:&Grant,t:u64)->R<()>{
 if g.version!=1||g.issued_at>t||t>=g.expires_at||g.expires_at-g.issued_at>30*86400||!(1..=32).contains(&g.max_requests)||g.packages.len()>2||(!g.el30_release&&g.packages.is_empty())||!hex(&g.apt_sha256,64)||!hex(&g.dpkg_sha256,64)||!hex(&g.dpkg_install_sha256,64)||!hex(&g.dpkg_deb_sha256,64)||!hex(&g.openssl_sha256,64){return Err("invalid or expired exact grant".into())}
 public_key(&g.public_key_pem)?;
 for (i,p) in g.packages.iter().enumerate(){if !valid_package(p)||g.packages[..i].iter().any(|x|x.name==p.name){return Err("invalid package grant".into())}}Ok(())
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{version:u32,id:String,grant_sha256:String,issued_at:u64,expires_at:u64,action:Action}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(tag="type",rename_all="snake_case",deny_unknown_fields)]
enum Action{InstallDependencies{packages:Vec<Package>},El30Release{revision:String,manifest_sha256:String,helper_sha256:String}}
fn request_check(r:&Request,g:&Grant,digest:&str,t:u64)->R<()>{
 if r.version!=1||!valid_id(&r.id)||r.grant_sha256!=digest||r.issued_at<g.issued_at||r.issued_at>t||t>=r.expires_at||r.expires_at>g.expires_at||r.expires_at-r.issued_at>300{return Err("invalid, expired or out-of-scope request".into())}
 match &r.action{
  Action::InstallDependencies{packages}=>{if packages.is_empty()||packages.len()>2||packages.iter().enumerate().any(|(i,p)|!valid_package(p)||!g.packages.contains(p)||packages[..i].iter().any(|x|x.name==p.name)){return Err("dependency outside exact standing scope".into())}},
  Action::El30Release{revision,manifest_sha256,helper_sha256}=>if !g.el30_release||!hex(revision,40)||!hex(manifest_sha256,64)||!hex(helper_sha256,64){return Err("release outside scope".into())}
 }Ok(())
}
fn tool(name:&str,expected:&str)->R<PathBuf>{
 let p=Path::new(PREFIX).join("bin").join(name);if p.canonicalize().map_err(e)?!=p{return Err("native tool path must be canonical".into())}
 let b=read(&p,64*1024*1024,false)?;if hash(&b)!=expected||fs::metadata(&p).map_err(e)?.mode()&0o100==0{return Err("reviewed native tool changed".into())}Ok(p)
}
fn command(path:&Path)->Command{let mut c=Command::new(path);c.env_clear().env("HOME",HOME).env("PREFIX",PREFIX).env("PATH",format!("{PREFIX}/bin")).env("TMPDIR",format!("{PREFIX}/tmp")).env("LD_LIBRARY_PATH",format!("{PREFIX}/lib")).env("LC_ALL","C").env("DEBIAN_FRONTEND","noninteractive");c}
fn bounded(mut c:Command,seconds:u64,capture:bool)->R<(i32,Vec<u8>)>{
 c.stdin(Stdio::null()).stdout(if capture{Stdio::piped()}else{Stdio::null()}).stderr(Stdio::null()).process_group(0);
 let mut ch=c.spawn().map_err(e)?;let mut pipe=ch.stdout.take();let mut out=vec![];
 if let Some(p)=&pipe{let fd=p.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{let _=ch.kill();let _=ch.wait();return Err("capture setup failed".into())}}
 let deadline=Instant::now()+Duration::from_secs(seconds);let mut status=None;let mut drain_deadline=None;
 loop{
  let mut eof=pipe.is_none();
  if let Some(p)=&mut pipe{
   let mut buf=[0u8;4096];
   loop{match p.read(&mut buf){
    Ok(0)=>{eof=true;break},Ok(n)=>{out.extend_from_slice(&buf[..n]);if out.len() as u64>LIMIT{break}},
    Err(x) if x.kind()==io::ErrorKind::WouldBlock=>break,
    Err(x) if x.kind()==io::ErrorKind::Interrupted=>continue,
    Err(_)=>{out.resize(LIMIT as usize+1,0);break}
   }}
  }
  if eof{pipe.take();}
  // Do not signal a process group after its leader is reaped. A descendant
  // holding the pipe open after normal exit returns uncertain without a kill.
  if status.is_none(){match ch.try_wait(){Ok(Some(s))=>{status=Some(s);drain_deadline=Some(Instant::now()+Duration::from_millis(200));},Ok(None)=>(),Err(_)=>return Err("native process state unavailable".into())}}
  if out.len() as u64>LIMIT||Instant::now()>=deadline{
   if status.is_none(){unsafe{libc::kill(-(ch.id() as i32),libc::SIGKILL)};let _=ch.wait();}
   return Err("native command exceeded time or output bound; reconcile without replay".into())
  }
  if let Some(s)=status{
   if pipe.is_none(){return Ok((s.code().unwrap_or(-1),out))}
   if drain_deadline.is_some_and(|t|Instant::now()>=t){return Err("descendant capture still open; no replay".into())}
  }
  std::thread::sleep(Duration::from_millis(25));
 }
}
struct Scratch(PathBuf);
impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn scratch(root:&Path)->R<Scratch>{let mut n=[0u8;16];getrandom::getrandom(&mut n).map_err(|_|"entropy unavailable")?;let p=root.join(format!(".verify-{}",hash(&n)));mkdir(&p)?;Ok(Scratch(p))}
fn verify_signature(root:&Path,g:&Grant,raw:&[u8],sig:&[u8])->R<()>{
 let exe=tool("openssl",&g.openssl_sha256)?;verify_with_exe(root,&exe,g,raw,sig)
}
fn verify_with_exe(root:&Path,exe:&Path,g:&Grant,raw:&[u8],sig:&[u8])->R<()>{
 if sig.len()!=64{return Err("exact Ed25519 signature required".into())}
 public_key(&g.public_key_pem)?;let t=scratch(root)?;
 put(&t.0.join("key.pem"),g.public_key_pem.as_bytes())?;put(&t.0.join("request.json"),raw)?;put(&t.0.join("signature"),sig)?;
 let mut c=command(exe);c.args(["pkeyutl","-verify","-pubin","-rawin","-inkey"]).arg(t.0.join("key.pem")).arg("-in").arg(t.0.join("request.json")).arg("-sigfile").arg(t.0.join("signature"));
 if bounded(c,10,false)?.0!=0{return Err("request signature refused".into())}Ok(())
}
fn database(root:&Path,create:bool)->R<Connection>{
 let p=root.join("journal.sqlite");if create{put(&p,b"")?;}else{let m=fs::symlink_metadata(&p).map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal".into())}}
 for n in ["journal.sqlite-journal","journal.sqlite-wal","journal.sqlite-shm"]{if let Ok(m)=fs::symlink_metadata(root.join(n)){if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal sidecar".into())}}}
 let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(e)?;
 c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=1000;").map_err(e)?;
 if create{c.execute_batch("CREATE TABLE policy(grant TEXT PRIMARY KEY, floor INTEGER NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE grant_history(grant TEXT PRIMARY KEY, body TEXT NOT NULL, replaced INTEGER NOT NULL); CREATE TABLE requests(id TEXT PRIMARY KEY, sha TEXT NOT NULL, grant TEXT NOT NULL, state TEXT NOT NULL, receipt TEXT);").map_err(e)?;}Ok(c)
}
fn status_db(root:&Path)->R<Connection>{
 private_dir(root)?;let p=root.join("journal.sqlite");let m=fs::symlink_metadata(&p).map_err(e)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal".into())}
 for n in ["journal.sqlite-journal","journal.sqlite-wal","journal.sqlite-shm"]{if let Ok(m)=fs::symlink_metadata(root.join(n)){if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal sidecar".into())}}}
 Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(e)
}
fn claim(c:&mut Connection,g:&Grant,grant:&str,r:&Request,raw:&[u8],t:u64)->R<Option<serde_json::Value>>{
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
 let (stored,floor,revoked):(String,u64,u32)=tx.query_row("SELECT grant,floor,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(e)?;
 if stored!=grant||revoked!=0||t<floor{return Err("revoked, changed or clock rollback".into())}
 let digest=hash(raw);
 let prior:Option<(String,String,Option<String>)>=tx.query_row("SELECT sha,state,receipt FROM requests WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(e)?;
 if let Some((d,state,receipt))=prior{if d!=digest{return Err("changed request ID refused".into())}return Ok(Some(match receipt{Some(s)=>serde_json::from_str(&s).map_err(e)?,None=>serde_json::json!({"id":r.id,"state":if state=="RUNNING"{"UNCERTAIN"}else{&state},"replayed":false})}))}
 let n:u32=tx.query_row("SELECT count(*) FROM requests WHERE grant=?1",[grant],|x|x.get(0)).map_err(e)?;
 if n>=g.max_requests{return Err("standing grant request capacity reached".into())}
 tx.execute("UPDATE policy SET floor=?1",[t]).map_err(e)?;
 tx.execute("INSERT INTO requests VALUES(?1,?2,?3,'RUNNING',NULL)",params![r.id,digest,grant]).map_err(e)?;tx.commit().map_err(e)?;Ok(None)
}
fn terminal(c:&Connection,id:&str,v:&serde_json::Value)->R<()>{
 let state=v["state"].as_str().ok_or("missing outcome")?;
 if c.execute("UPDATE requests SET state=?1,receipt=?2 WHERE id=?3 AND state='RUNNING'",params![state,v.to_string(),id]).map_err(e)?!=1{return Err("terminal receipt commit refused".into())}Ok(())
}
fn simulation(raw:&[u8],packages:&[Package])->R<()>{
 let t=std::str::from_utf8(raw).map_err(e)?;
 for line in t.lines(){
  if line.starts_with("Remv ")||line.starts_with("Purg "){return Err("package removal refused".into())}
  if let Some(rest)=line.strip_prefix("Inst "){
   let (name,version)=rest.split_once(" (").ok_or("unexpected apt install record")?;
   // Existing-version brackets denote an upgrade. Never permit one implicitly.
   if name.contains(' ')||!packages.iter().any(|p|p.name==name&&version.split_whitespace().next().map(|x|x.trim_end_matches(')'))==Some(p.version.as_str())){return Err("unreviewed package/version mutation refused".into())}
  }
  if let Some(rest)=line.strip_prefix("Conf "){let name=rest.split_whitespace().next().unwrap_or("");if !packages.iter().any(|p|p.name==name){return Err("unreviewed package configure refused".into())}}
 }
 if !t.lines().any(|l|l.contains(" upgraded, ")&&l.contains(" newly installed, ")&&l.contains(" to remove")&&l.starts_with("0 upgraded,")){return Err("apt simulation did not establish zero upgrades".into())}
 Ok(())
}
fn package_args(c:&mut Command,packages:&[Package],simulate:bool){
 if simulate{c.arg("-s");}
 c.args(["--assume-yes","--no-install-recommends","--no-upgrade","--no-remove","install"]);
 for p in packages{c.arg(format!("{}={}",p.name,p.version));}
}
fn installed(dpkg:&Path,p:&Package)->R<bool>{
 let mut q=command(dpkg);q.args(["-W","-f=${Status}\t${Version}\n",&p.name]);
 let(code,out)=bounded(q,10,true)?;
 Ok(code==0&&std::str::from_utf8(&out).map_err(e)?.trim_end()==format!("install ok installed\t{}",p.version))
}
fn installed_version(dpkg:&Path,p:&Package)->R<Option<String>>{
 let mut q=command(dpkg);q.args(["-W","-f=${Status}\t${Version}\n",&p.name]);
 let(code,out)=bounded(q,10,true)?;
 if code!=0{return Ok(None)}
 let txt=std::str::from_utf8(&out).map_err(e)?.trim_end();
 let (status,version)=txt.split_once('\t').ok_or("unexpected dpkg query")?;
 if status=="install ok installed"{return Ok(Some(version.into()))}
 Err("package already in unproven partial state".into())
}
fn package_execute(root:&Path,g:&Grant,packages:&[Package])->R<serde_json::Value>{
 let apt=tool("apt-get",&g.apt_sha256)?;let dpkg=tool("dpkg-query",&g.dpkg_sha256)?;
 let mut missing=vec![];
 for p in packages{match installed_version(&dpkg,p)?{Some(v) if v==p.version=>(),Some(_)=>return Err("existing package upgrade refused".into()),None=>missing.push(p.clone())}}
 if missing.is_empty(){return Ok(serde_json::json!({"packages":packages,"exit_code":0,"verified":"dpkg_exact_status","no_install_needed":true}))}
 let mut sim=command(&apt);package_args(&mut sim,&missing,true);let(code,out)=bounded(sim,30,true)?;
 if code!=0{return Err("native apt simulation failed; no install".into())}simulation(&out,&missing)?;
 // Apt authenticates repository data and archives, but only downloads into
 // a private scratch cache. It cannot install a changed dependency plan.
 let t=scratch(root)?;let cache=t.0.join("archives");mkdir(&cache)?;mkdir(&cache.join("partial"))?;
 let mut a=command(&tool("apt-get",&g.apt_sha256)?);
 a.arg("--download-only").arg("-o").arg(format!("Dir::Cache::archives={}/",cache.display()));
 package_args(&mut a,&missing,false);
 if bounded(a,180,false)?.0!=0{return Err("signed apt archive download failed; no install".into())}
 let deb=tool("dpkg-deb",&g.dpkg_deb_sha256)?;let mut archives=std::collections::BTreeMap::new();
 for f in fs::read_dir(&cache).map_err(e)?{
  let f=f.map_err(e)?;let p=f.path();if p.extension().and_then(|v|v.to_str())!=Some("deb"){continue}
  if archives.len()>=missing.len(){return Err("unexpected extra dependency archive".into())}
  let data=read(&p,64*1024*1024,false)?;
  let mut q=command(&deb);q.arg("-f").arg(&p).args(["Package","Version"]);let(code,fields)=bounded(q,10,true)?;
  if code!=0{return Err("archive metadata unavailable".into())}
  let fields=std::str::from_utf8(&fields).map_err(e)?;
  let name=fields.lines().find_map(|l|l.strip_prefix("Package: ")).ok_or("archive package absent")?;
  let version=fields.lines().find_map(|l|l.strip_prefix("Version: ")).ok_or("archive version absent")?;
  if !missing.iter().any(|x|x.name==name&&x.version==version)||archives.insert(name.to_string(),(p,hash(&data))).is_some(){return Err("unexpected archive package/version or duplicate".into())}
 }
 if archives.len()!=missing.len(){return Err("exact signed archives unavailable; no install".into())}
 // dpkg receives only exact, reviewed archives. No resolver or implicit
 // additional apt installation runs after the validated download.
 for p in &missing{if installed_version(&dpkg,p)?.is_some(){return Err("package state changed after download; no install".into())}}
 let exe=tool("dpkg",&g.dpkg_install_sha256)?;
 let mut command=command(&exe);command.arg("--install");
 // libsqlite before sqlite, using deterministic ordered names.
 for name in ["libsqlite","sqlite"]{if let Some((path,digest))=archives.get(name){if hash(&read(path,64*1024*1024,false)?)!=*digest{return Err("archive changed before installation".into())}command.arg(path);}}
 if bounded(command,300,false)?.0!=0{return Err("native package operation uncertain; status-only".into())}
 for p in packages{if !installed(&dpkg,p)?{return Err("native package exact version not verified".into())}}
 let hashes:std::collections::BTreeMap<_,_>=archives.iter().map(|(k,(_,h))|(k,h)).collect();
 Ok(serde_json::json!({"packages":packages,"archive_sha256":hashes,"apt_simulation_sha256":hash(&out),"exit_code":0,"verified":"dpkg_exact_status"}))
}
fn release_execute(rev:&str,manifest:&str,helper:&str)->R<serde_json::Value>{
 let _tty=tty()?;let base=Path::new(ELROOT);private_dir(base)?;
 let incoming=base.join("el30-incoming");private_dir(&incoming)?;let bin=incoming.join("bin");private_dir(&bin)?;
 let p=bin.join(format!("el30-release-{rev}"));
 if p.canonicalize().map_err(e)?!=p||hash(&read(&p,64*1024*1024,false)?)!=helper{return Err("exact owner installer helper mismatch".into())}
 let mut child=command(&p).args(["install",rev,manifest,helper]).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().map_err(e)?;
 let deadline=Instant::now()+Duration::from_secs(180);
 loop{match child.try_wait(){Ok(Some(s)) if s.success()=>break,Ok(Some(_))=>return Err("owner installer refused or failed".into()),Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(80)),_=>return Err("owner installer still uncertain; no replay or signal".into())}}
 let root=base.join("el30");private_dir(&root)?;
 if fs::read_link(root.join("current")).map_err(e)?!=Path::new(&format!("releases/{rev}")){return Err("installed pointer mismatch".into())}
 let actual=read(&root.join("releases").join(rev).join("release.env"),LIMIT,false)?;
 let review:serde_json::Value=serde_json::from_slice(&read(&root.join("active-review.json"),8192,true)?).map_err(e)?;
 if hash(&actual)!=manifest||review["revision"]!=rev||review["manifest_sha256"]!=manifest||review["remote_dispatch"]!="DISABLED"||!review["owner_review_sha256"].as_str().is_some_and(|x|hex(x,64)){return Err("installed owner release not verified".into())}
 Ok(serde_json::json!({"revision":rev,"manifest_sha256":manifest,"helper_sha256":helper,"owner_review_sha256":review["owner_review_sha256"],"remote_dispatch":false,"verified":"owner_installer_and_active_marker"}))
}
const RUNNER:&str="/data/data/com.termux/files/usr/bin/native_release_runner";
const SERVICE:&str="/data/data/com.termux/files/usr/var/service/eclipse-native-release";
const SPOOL_LIMIT:usize=1;
const SPOOL_SCAN_LIMIT:usize=128;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope{transport:String,transport_request_id:String,request_json:String,signature_base64:String}
fn spool_dirs(root:&Path)->R<()>{
 for n in ["inbox","outbox"]{private_dir(&root.join(n))?;}Ok(())
}
fn service_script()->String{format!("#!{PREFIX}/bin/sh\nexport HOME={HOME}\nexport PREFIX={PREFIX}\nexport PATH={PREFIX}/bin\nexport TMPDIR={PREFIX}/tmp\nexport LD_LIBRARY_PATH={PREFIX}/lib\nexec {RUNNER} serve\n")}
fn stage_service(root:&Path,runner_sha:&str)->R<()>{
 let runner=Path::new(RUNNER);
 if hash(&read(runner,64*1024*1024,false)?)!=runner_sha||runner.canonicalize().map_err(e)?!=runner{return Err("reviewed native runner changed".into())}
 let svc=Path::new(SERVICE);if fs::symlink_metadata(svc).is_ok(){return Err("existing native service retained".into())}
 let parent=svc.parent().ok_or("service parent missing")?;
 let m=fs::symlink_metadata(parent).map_err(e)?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o022!=0||parent.canonicalize().map_err(e)?!=parent{return Err("unsafe service parent".into())}
 let temp=parent.join(format!(".eclipse-native-release-{}",std::process::id()));mkdir(&temp)?;
 let guard=Scratch(temp.clone());let mut f=OpenOptions::new().write(true).create_new(true).mode(0o700).open(temp.join("run")).map_err(e)?;f.write_all(service_script().as_bytes()).and_then(|_|f.sync_all()).map_err(e)?;
 put(&temp.join("down"),b"")?;sync(&temp)?;fs::rename(&temp,svc).map_err(e)?;sync(parent)?;drop(guard);
 // Service remains DOWN until the owner explicitly enables this new service.
 println!("NATIVE_SERVICE_STAGED={} (down; start only this service with sv up)",svc.display());
 sync(root)
}
fn status_receipt(db:&Connection,id:&str)->R<serde_json::Value>{
 if !valid_id(id){return Err("invalid ID".into())}
 let row:Option<(String,Option<String>)>=db.query_row("SELECT state,receipt FROM requests WHERE id=?1",[id],|x|Ok((x.get(0)?,x.get(1)?))).optional().map_err(e)?;
 Ok(match row{None=>serde_json::json!({"id":id,"state":"NOT_OBSERVED"}),Some((_,Some(s)))=>serde_json::from_str(&s).map_err(e)?,Some((_state,None))=>serde_json::json!({"id":id,"state":"UNCERTAIN","replayed":false})})
}
fn perform(root:&Path,db:&mut Connection,raw:&[u8],sig:&[u8],daemon:bool)->R<serde_json::Value>{
 let grant=read(&root.join("grant.json"),LIMIT,true)?;let gd=hash(&grant);let g:Grant=serde_json::from_slice(&grant).map_err(e)?;
 let t=now()?;grant_check(&g,t)?;
 let r:Request=serde_json::from_slice(raw).map_err(e)?;request_check(&r,&g,&gd,t)?;
 verify_signature(root,&g,raw,sig)?;
 let t=now()?;grant_check(&g,t)?;request_check(&r,&g,&gd,t)?;
 if matches!(r.action,Action::El30Release{..}){
   if daemon{return Ok(serde_json::json!({"id":r.id,"state":"OWNER_NATIVE_RELEASE_REVIEW_REQUIRED","request_sha256":hash(raw),"grant_sha256":gd,"replayed":false}))}
   tty()?;
 }
 if let Some(v)=claim(db,&g,&gd,&r,raw,t)?{return Ok(v)}
 let result=match &r.action{Action::InstallDependencies{packages}=>package_execute(root,&g,packages),Action::El30Release{revision,manifest_sha256,helper_sha256}=>release_execute(revision,manifest_sha256,helper_sha256)};
 let v=match result{Ok(v)=>serde_json::json!({"id":r.id,"state":"VERIFIED","request_sha256":hash(raw),"grant_sha256":gd,"result":v,"replayed":false}),Err(_)=>serde_json::json!({"id":r.id,"state":"UNCERTAIN","request_sha256":hash(raw),"grant_sha256":gd,"reason":"native operation not authoritatively verified; reconcile status only","replayed":false})};
 terminal(db,&r.id,&v)?;Ok(v)
}
fn transport_envelope(raw:&[u8],id:&str)->R<(Envelope,Vec<u8>)>{
 let env:Envelope=serde_json::from_slice(raw).map_err(e)?;
 let r:Request=serde_json::from_str(&env.request_json).map_err(e)?;
 if !matches!(env.transport.as_str(),"http"|"v3")||env.transport_request_id!=id||r.id!=id||!valid_id(id){return Err("transport identity mismatch".into())}
 let sig=STANDARD.decode(&env.signature_base64).map_err(e)?;if sig.len()!=64{return Err("invalid signature size".into())}Ok((env,sig))
}
fn serve_once(root:&Path,db:&mut Connection)->R<usize>{
 spool_dirs(root)?;
 let inbox=root.join("inbox");let outbox=root.join("outbox");
 let mut n=0;let mut scanned=0;
 for file in fs::read_dir(&inbox).map_err(e)?{
  scanned+=1;if scanned>SPOOL_SCAN_LIMIT||n>=SPOOL_LIMIT{break;}
  let f=file.map_err(e)?;let name=f.file_name();let Some(id)=name.to_str().and_then(|n|n.strip_suffix(".json")).filter(|id|valid_id(id)) else{continue};
  let receipt=outbox.join(format!("{id}.json"));
  if fs::symlink_metadata(&receipt).is_ok(){continue} // status/recovery, never overwrite
  let v=match read(&f.path(),LIMIT,true).and_then(|x|transport_envelope(&x,id)).and_then(|(env,sig)|perform(root,db,env.request_json.as_bytes(),&sig,true)){
      Ok(v)=>v,Err(_)=>{
        // An unverified signature must not reserve an ID or poison its outbox.
        // Only the private ingress file is discarded; database remains authoritative.
        fs::remove_file(f.path()).map_err(e)?;sync(&inbox)?;n+=1;continue
      }
  };
  // A result is delivered only after the durable operation ledger has committed.
  // Rejected/owner-review-required responses cannot authorize another operation.
  let buf=serde_json::to_vec(&v).map_err(e)?;
  let temp=scratch(root)?;let staged=temp.0.join("receipt");put(&staged,&buf)?;
  fs::hard_link(&staged,&receipt).map_err(e)?;fs::remove_file(&staged).map_err(e)?;sync(&outbox)?;
  if v["state"]!="OWNER_NATIVE_RELEASE_REVIEW_REQUIRED"{fs::remove_file(f.path()).map_err(e)?;sync(&inbox)?;}n+=1;
 }
 Ok(n)
}
fn review_pending(root:&Path,db:&mut Connection,id:&str)->R<serde_json::Value>{
 let _tty=tty()?;if !valid_id(id){return Err("invalid ID".into())}
 spool_dirs(root)?;
 let pending=root.join("inbox").join(format!("{id}.json"));let out=root.join("outbox").join(format!("{id}.json"));
 let raw=read(&pending,LIMIT,true)?;let (env,sig)=transport_envelope(&raw,id)?;
 let old:serde_json::Value=serde_json::from_slice(&read(&out,LIMIT,true)?).map_err(e)?;
 if old["state"]!="OWNER_NATIVE_RELEASE_REVIEW_REQUIRED"||old["request_sha256"]!=hash(env.request_json.as_bytes()){return Err("owner review pending identity not established".into())}
 let v=perform(root,db,env.request_json.as_bytes(),&sig,false)?;
 let t=scratch(root)?;let p=t.0.join("receipt");put(&p,&serde_json::to_vec(&v).map_err(e)?)?;
 fs::rename(&p,&out).map_err(e)?;sync(&root.join("outbox"))?;
 fs::remove_file(&pending).map_err(e)?;sync(&root.join("inbox"))?;Ok(v)
}
fn serve(root:&Path)->R<()>{
 loop{
  // Release the runner lock between bounded polling cycles; owner-local revoke
  // and status remain possible. One worker holds the lock across every mutation.
  if let Ok(_l)=lock(root){
    let mut db=database(root,false)?;serve_once(root,&mut db)?;
  }
  std::thread::sleep(Duration::from_secs(2));
 }
}
fn enroll(root:&Path,input:&Path)->R<()>{
 let raw=read(input,LIMIT,true)?;let g:Grant=serde_json::from_slice(&raw).map_err(e)?;grant_check(&g,now()?)?;
 let canonical=serde_json::to_vec(&g).map_err(e)?;let d=hash(&canonical);
 let runner=std::env::current_exe().map_err(e)?;if runner!=Path::new(RUNNER){return Err("install exact native runner at fixed executable path first".into())}let runner_sha=hash(&read(&runner,64*1024*1024,false)?);
 tool("apt-get",&g.apt_sha256)?;tool("dpkg-query",&g.dpkg_sha256)?;tool("dpkg",&g.dpkg_install_sha256)?;tool("dpkg-deb",&g.dpkg_deb_sha256)?;tool("openssl",&g.openssl_sha256)?;
 confirm(&format!("Exact native standing scope (not arbitrary shell):\n{}\nGrant SHA256 {d}\nNative service runner hash {runner_sha}\nEL30 still requires native installer approval.",String::from_utf8_lossy(&canonical)))?;
 grant_check(&g,now()?)?;if read(input,LIMIT,true)?!=raw{return Err("reviewed grant changed".into())}
 // No overwrite or silent reenrollment. A revoked/expired history is retained.
 mkdir(root)?;let _l=lock(root)?;put(&root.join("grant.json"),&canonical)?;mkdir(&root.join("inbox"))?;mkdir(&root.join("outbox"))?;
 let c=database(root,true)?;c.execute("INSERT INTO policy VALUES(?1,?2,0)",params![d,now()?]).map_err(e)?;sync(root)?;stage_service(root,&runner_sha)?;
 println!("{}",serde_json::json!({"state":"NATIVE_GRANT_ENROLLED","grant_sha256":d,"expires_at":g.expires_at}));Ok(())
}
fn renew(root:&Path,db:&mut Connection,input:&Path)->R<()>{
 let old=read(&root.join("grant.json"),LIMIT,true)?;let old_hash=hash(&old);let raw=read(input,LIMIT,true)?;
 let g:Grant=serde_json::from_slice(&raw).map_err(e)?;grant_check(&g,now()?)?;
 let bytes=serde_json::to_vec(&g).map_err(e)?;let d=hash(&bytes);
 if d==old_hash{return Err("fresh exact grant required".into())}
 tool("apt-get",&g.apt_sha256)?;tool("dpkg-query",&g.dpkg_sha256)?;tool("dpkg",&g.dpkg_install_sha256)?;tool("dpkg-deb",&g.dpkg_deb_sha256)?;tool("openssl",&g.openssl_sha256)?;
 confirm(&format!("Replace exact native standing grant {old_hash} with {d}. Historical request IDs remain reserved.\n{}",String::from_utf8_lossy(&bytes)))?;
 let t=now()?;grant_check(&g,t)?;
 if read(input,LIMIT,true)?!=raw||read(&root.join("grant.json"),LIMIT,true)?!=old{return Err("reviewed grant changed".into())}
 let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
 let (stored,floor):(String,u64)=tx.query_row("SELECT grant,floor FROM policy",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(e)?;
 if stored!=old_hash||floor>t{return Err("grant identity or clock mismatch".into())}
 tx.execute("INSERT INTO grant_history VALUES(?1,?2,?3)",params![old_hash,String::from_utf8(old).map_err(e)?,t]).map_err(e)?;
 tx.execute("UPDATE policy SET grant=?1,floor=?2,revoked=0",params![d,t]).map_err(e)?;
 let temp=scratch(root)?;let next=temp.0.join("grant.json");put(&next,&bytes)?;
 fs::rename(next,root.join("grant.json")).map_err(e)?;sync(root)?;
 // Abrupt termination between replacement and SQLite commit is fail-closed:
 // policy digest and grant.json disagree, no request may be admitted.
 tx.commit().map_err(e)?;
 println!("{}",serde_json::json!({"state":"NATIVE_GRANT_RENEWED","grant_sha256":d,"expires_at":g.expires_at}));Ok(())
}
fn run()->R<()>{
 let a:Vec<String>=std::env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("native_release_runner enroll PRIVATE_GRANT | run SIGNED_JSON SIGNATURE | status ID | review ID | renew PRIVATE_GRANT | revoke | serve. Exact version-pinned sqlite/libsqlite and EL30 owner installer only. Native Termux; no Bridge restart.");return Ok(())}
 if !native(){return Err("native Termux UID and environment required; PRoot not accepted".into())}
 let root=Path::new(ROOT);
 if let [op,input]=a.as_slice(){if op=="enroll"{return enroll(root,Path::new(input))}}
 if a.as_slice()==["serve"]{return serve(root)}
 if let [op,id]=a.as_slice(){if op=="status"{println!("{}",status_receipt(&status_db(root)?,id)?);return Ok(())}}
 let _l=lock(root)?;let mut db=database(root,false)?;
 if let [op,path]=a.as_slice(){if op=="renew"{return renew(root,&mut db,Path::new(path))}}
 if let [op,id]=a.as_slice(){if op=="review"{let v=review_pending(root,&mut db,id)?;println!("{v}");if v["state"]!="VERIFIED"{return Err("native result not verified".into())}return Ok(())}}

 if a.as_slice()==["revoke"]{confirm("Revoke this exact native grant permanently; history retained.")?;db.execute("UPDATE policy SET revoked=1",[]).map_err(e)?;println!("NATIVE_GRANT_REVOKED");return Ok(())}
 let [op,request,signature]=a.as_slice() else{return Err("use --help".into())};if op!="run"{return Err("use --help".into())}
 let v=perform(root,&mut db,&read(Path::new(request),LIMIT,false)?,&read(Path::new(signature),64,false)?,false)?;println!("{v}");if v["state"]!="VERIFIED"{return Err("native result not verified".into())}Ok(())
}
#[cfg(test)]
mod tests{
 use super::*;
 fn key()->String{let mut d=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];d.extend([7u8;32]);format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(d))}
 fn g()->Grant{Grant{version:1,public_key_pem:key(),issued_at:100,expires_at:200,max_requests:3,packages:vec![Package{name:"sqlite".into(),version:"3.51.0".into()}],el30_release:true,apt_sha256:"a".repeat(64),dpkg_sha256:"b".repeat(64),dpkg_install_sha256:"d".repeat(64),dpkg_deb_sha256:"e".repeat(64),openssl_sha256:"c".repeat(64)}}
 fn r()->Request{Request{version:1,id:"native-unit-01".into(),grant_sha256:"d".repeat(64),issued_at:101,expires_at:150,action:Action::InstallDependencies{packages:g().packages}}}
 fn temp()->Scratch{let mut n=[0;16];getrandom::getrandom(&mut n).unwrap();let p=std::env::temp_dir().join(format!("el-native-{}",hash(&n)));mkdir(&p).unwrap();Scratch(p)}
 #[test] fn exact_scope_and_expiry(){assert!(grant_check(&g(),120).is_ok());assert!(request_check(&r(),&g(),&"d".repeat(64),120).is_ok());assert!(request_check(&r(),&g(),&"d".repeat(64),151).is_err());let mut p=r();p.action=Action::InstallDependencies{packages:vec![Package{name:"curl".into(),version:"1".into()}]};assert!(request_check(&p,&g(),&"d".repeat(64),120).is_err());}
 #[test] fn reject_apt_other_package_upgrade_remove(){let p=g().packages;let good=b"0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst sqlite (3.51.0 stable [aarch64])\nConf sqlite (3.51.0 stable [aarch64])\n";assert!(simulation(good,&p).is_ok());for x in ["Inst curl (3.51.0 stable)","Inst sqlite [3.50] (3.51.0 stable)","Inst sqlite (3.52 stable)","Remv sqlite","Conf curl"]{assert!(simulation(&[good,x.as_bytes()].concat(),&p).is_err());}}
 #[test] fn durable_claim_no_replay_and_revocation(){let t=temp();let mut c=database(&t.0,true).unwrap();let d="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,100,0)",[&d]).unwrap();let r=r();let raw=serde_json::to_vec(&r).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,120).unwrap().is_none());assert_eq!(claim(&mut c,&g(),&d,&r,&raw,121).unwrap().unwrap()["state"],"UNCERTAIN");assert!(claim(&mut c,&g(),&d,&r,b"changed",121).is_err());let v=serde_json::json!({"id":r.id,"state":"VERIFIED","result":{"exit_code":0}});terminal(&c,&r.id,&v).unwrap();assert_eq!(status_receipt(&c,&r.id).unwrap(),v);let _held=lock(&t.0).unwrap();assert_eq!(status_receipt(&status_db(&t.0).unwrap(),&r.id).unwrap(),v);drop(_held);drop(c);let mut c=database(&t.0,false).unwrap();assert_eq!(claim(&mut c,&g(),&d,&r,&raw,122).unwrap(),Some(v));c.execute("UPDATE policy SET revoked=1",[]).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,123).is_err());}
 #[test] fn signed_request_envelope_identity_is_bound(){let r=r();let raw=serde_json::to_string(&r).unwrap();let env=serde_json::json!({"transport":"v3","transport_request_id":r.id,"request_json":raw,"signature_base64":STANDARD.encode([0u8;64])});assert!(transport_envelope(&serde_json::to_vec(&env).unwrap(),&r.id).is_ok());assert!(transport_envelope(&serde_json::to_vec(&env).unwrap(),"different-id").is_err());}
 #[test] fn native_release_scope_and_shell_denied(){let mut r=r();r.action=Action::El30Release{revision:"a".repeat(40),manifest_sha256:"b".repeat(64),helper_sha256:"c".repeat(64)};assert!(request_check(&r,&g(),&"d".repeat(64),120).is_ok());let mut g=g();g.el30_release=false;assert!(request_check(&r,&g,&"d".repeat(64),120).is_err());assert!(serde_json::from_str::<Action>(r#"{"type":"shell","command":"id"}"#).is_err());}
 #[test] fn actual_ed25519_signature_and_tamper_refusal(){
   let t=temp();let openssl=Path::new("/usr/bin/openssl");let private=t.0.join("private.pem");let public=t.0.join("public.pem");let msg=t.0.join("message");let sig=t.0.join("signature");
   assert!(Command::new(openssl).args(["genpkey","-algorithm","ED25519","-out"]).arg(&private).status().unwrap().success());
   assert!(Command::new(openssl).args(["pkey","-in"]).arg(&private).args(["-pubout","-out"]).arg(&public).status().unwrap().success());
   put(&msg,b"exact signed request").unwrap();assert!(Command::new(openssl).args(["pkeyutl","-sign","-rawin","-inkey"]).arg(&private).arg("-in").arg(&msg).arg("-out").arg(&sig).status().unwrap().success());
   let mut g=g();g.public_key_pem=fs::read_to_string(public).unwrap();let signature=fs::read(sig).unwrap();
   assert!(verify_with_exe(&t.0,openssl,&g,b"exact signed request",&signature).is_ok());
   assert!(verify_with_exe(&t.0,openssl,&g,b"changed signed request",&signature).is_err());
 }
 #[test] fn revoked_clock_and_capacity_fail_closed(){let t=temp();let mut c=database(&t.0,true).unwrap();let d="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,125,0)",[&d]).unwrap();let r=r();let raw=serde_json::to_vec(&r).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,120).is_err());}
}
fn main(){if let Err(err)=run(){eprintln!("NATIVE_RELEASE_STOPPED: {err}");std::process::exit(1)}}
