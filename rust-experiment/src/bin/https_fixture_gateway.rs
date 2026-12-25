//! Isolated, short-lived HTTPS transport fixture. Not a production Bridge route.
//! Authenticated owner-enrolled public-key scope allows only a fixed read-only
//! Git version command. No arbitrary command, uploads, paths, or secrets.
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("Linux/Termux Debian fixture only");std::process::exit(2)}
#[cfg(target_os="linux")]
fn main(){linux::run()}
#[cfg(target_os="linux")]
mod linux {
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair,UnparsedPublicKey,ED25519}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write,IsTerminal},net::{TcpListener,TcpStream},os::{fd::AsRawFd,unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt}},path::{Path,PathBuf},process::{Command,Stdio},sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const RECIPE:&str="registered-git-version";
const DOMAIN:&str="ECLIPSE_HTTPS_FIXTURE_V1";
const PORT:u16=8766;
const TRIAL_SECS:u64=900;
const REQUEST_AGE:u64=60;
const MAX_JOBS:u64=8;
const GIT:&str="/usr/bin/git";
const MAX_HEADER:usize=8192;
const MAX_BODY:usize=1024;
const MAX_OUTPUT:usize=1024;
const COMMAND_TIMEOUT:Duration=Duration::from_secs(3);
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release);}
type R<T>=Result<T,String>;
fn now()->R<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|v|v.as_secs()).map_err(|_|"Clock unavailable".into())}
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn decode<const N:usize>(s:&str)->R<[u8;N]>{
 if s.len()!=N*2||!s.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v)){return Err("Invalid encoding".into())}
 let mut result=[0;N];for (i,slot) in result.iter_mut().enumerate(){*slot=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|"Invalid encoding")?;}Ok(result)
}
fn keypair()->R<(Ed25519KeyPair,Vec<u8>)>{let p=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"Key generation failed")?;let key=Ed25519KeyPair::from_pkcs8(p.as_ref()).map_err(|_|"Key generation failed")?;Ok((key,p.as_ref().to_vec()))}
fn valid_id(s:&str,min:usize,max:usize)->bool{(min..=max).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn valid_epoch(s:&str)->bool{valid_id(s,1,48)}
fn valid_request_id(s:&str)->bool{valid_id(s,8,80)}
fn uid()->u32{unsafe{libc::geteuid()}}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p).map_err(|_|"Private directory unavailable")?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|"Private directory refused")?!=p||!m.is_dir()||m.uid()!=uid()||m.mode()&0o777!=0o700{return Err("Private directory refused".into())}Ok(())
}
fn new_private_file(p:&Path,data:&[u8])->R<()>{
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Private file refused")?;
 f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"Private file write refused".into())
}
fn private_key(p:&Path)->R<Ed25519KeyPair>{
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|"Private signing key unavailable")?;
 let m=f.metadata().map_err(|_|"Private signing key refused")?;
 if !m.is_file()||m.uid()!=uid()||m.mode()&0o077!=0||m.nlink()!=1||m.len()>512{return Err("Private signing key refused".into())}
 let mut data=Vec::new();Read::by_ref(&mut f).take(513).read_to_end(&mut data).map_err(|_|"Private signing key refused")?;
 Ed25519KeyPair::from_pkcs8(&data).map_err(|_|"Private signing key invalid".into())
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Request{request_id:String,recipe_id:String,issued_at:u64,signature:String}
fn signing_text(epoch:&str,id:&str,issued:u64)->String{format!("{DOMAIN}\n{epoch}\n{RECIPE}\n{id}\n{issued}\n")}
fn fingerprint(epoch:&str,id:&str)->String{hex(&Sha256::digest(format!("{DOMAIN}\n{epoch}\n{RECIPE}\n{id}\n").as_bytes()))}
fn authenticate(r:&Request,epoch:&str,client:&[u8;32],current:u64,expiry:u64)->R<()>{
 if current>=expiry||!valid_request_id(&r.request_id)||r.recipe_id!=RECIPE||r.issued_at>current.saturating_add(5)||current.saturating_sub(r.issued_at)>REQUEST_AGE{return Err("Invalid request scope or time".into())}
 let sig=decode::<64>(&r.signature)?;
 UnparsedPublicKey::new(&ED25519,client).verify(signing_text(epoch,&r.request_id,r.issued_at).as_bytes(),&sig).map_err(|_|"Authentication refused".into())
}
#[derive(Serialize,Deserialize,Debug)]
#[serde(deny_unknown_fields)]
struct Receipt{
 schema:u8,epoch:String,request_id:String,recipe_id:String,fingerprint:String,
 executable_sha256:String,status:String,exit_code:Option<i32>,stdout:String,elapsed_ms:u64
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope{receipt_json:String,signature:String}
fn envelope(key:&Ed25519KeyPair,receipt_json:String)->Envelope{let signature=hex(key.sign(receipt_json.as_bytes()).as_ref());Envelope{receipt_json,signature}}
fn verify_envelope(e:&Envelope,public:&[u8;32],epoch:&str,id:&str)->R<Receipt>{
 if e.receipt_json.len()>4096{return Err("Receipt oversized".into())}
 UnparsedPublicKey::new(&ED25519,public).verify(e.receipt_json.as_bytes(),&decode::<64>(&e.signature)?).map_err(|_|"Receipt signature refused")?;
 let r:Receipt=serde_json::from_str(&e.receipt_json).map_err(|_|"Receipt malformed")?;
 if r.schema!=1||r.epoch!=epoch||r.request_id!=id||r.recipe_id!=RECIPE||r.fingerprint!=fingerprint(epoch,id){return Err("Receipt binding refused".into())}
 decode::<32>(&r.executable_sha256)?;
 if !matches!(r.status.as_str(),"completed"|"failed"|"timeout"|"refused")||r.stdout.len()>MAX_OUTPUT{return Err("Receipt status refused".into())}
 if r.status=="completed"&&(r.exit_code!=Some(0)||!r.stdout.starts_with("git version ")){return Err("Receipt success refused".into())}
 Ok(r)
}
#[derive(Debug,PartialEq,Eq)]
enum Claim{New,Existing(String),Held,Limit}
fn db_error(_:rusqlite::Error)->String{"Trial journal unavailable".into()}
fn open_db(root:&Path)->R<Connection>{
 let c=Connection::open(root.join("receipts.sqlite")).map_err(db_error)?;
 c.busy_timeout(Duration::from_secs(1)).map_err(db_error)?;
 c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('RUNNING','COMPLETE')), receipt TEXT);").map_err(db_error)?;
 Ok(c)
}
fn claim(c:&mut Connection,id:&str,fp:&str)->R<Claim>{
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
 let existing:Option<(String,String,Option<String>)>=tx.query_row("SELECT fingerprint,state,receipt FROM receipts WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db_error)?;
 let result=if let Some((prior,state,receipt))=existing{
  if prior!=fp{return Err("Receipt binding conflict".into())}
  match(state.as_str(),receipt){("COMPLETE",Some(v))=>Claim::Existing(v),("RUNNING",None)=>Claim::Held,_=>return Err("Receipt state refused".into())}
 }else{
  let count:u64=tx.query_row("SELECT count(*) FROM receipts",[],|r|r.get(0)).map_err(db_error)?;
  if count>=MAX_JOBS{Claim::Limit}else{tx.execute("INSERT INTO receipts(id,fingerprint,state) VALUES(?1,?2,'RUNNING')",params![id,fp]).map_err(db_error)?;Claim::New}
 };
 tx.commit().map_err(db_error)?;Ok(result)
}
fn complete(c:&mut Connection,id:&str,fp:&str,receipt:&str)->R<()>{
 if receipt.len()>4096{return Err("Receipt oversized".into())}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
 if tx.execute("UPDATE receipts SET state='COMPLETE',receipt=?3 WHERE id=?1 AND fingerprint=?2 AND state='RUNNING' AND receipt IS NULL",params![id,fp,receipt]).map_err(db_error)?!=1{return Err("Receipt completion refused".into())}
 tx.commit().map_err(db_error)
}
fn git_digest()->R<String>{
 let p=Path::new(GIT);let m=fs::symlink_metadata(p).map_err(|_|"Fixed Git executable unavailable")?;
 if !m.is_file()||(m.uid()!=uid()&&m.uid()!=0)||m.mode()&0o022!=0||m.len()>50*1024*1024||p.canonicalize().map_err(|_|"Fixed Git path refused")?!=p{return Err("Fixed Git identity refused".into())}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|"Fixed Git open refused")?;
 let a=f.metadata().map_err(|_|"Fixed Git descriptor refused")?;
 if !a.is_file()||(m.dev(),m.ino(),m.len(),m.mode())!=(a.dev(),a.ino(),a.len(),a.mode()){return Err("Fixed Git identity changed".into())}
 let mut hash=Sha256::new();let mut buf=[0u8;8192];let mut total=0;
 loop{let n=f.read(&mut buf).map_err(|_|"Fixed Git read refused")?;if n==0{break}total+=n as u64;if total>m.len(){return Err("Fixed Git changed".into())}hash.update(&buf[..n]);}
 let after=fs::symlink_metadata(p).map_err(|_|"Fixed Git identity changed")?;
 if total!=m.len()||(m.dev(),m.ino(),m.len(),m.mode(),m.mtime(),m.mtime_nsec())!=(after.dev(),after.ino(),after.len(),after.mode(),after.mtime(),after.mtime_nsec()){return Err("Fixed Git changed".into())}
 Ok(hex(&hash.finalize()))
}
#[derive(Debug)]
struct CommandResult{status:&'static str,exit:Option<i32>,stdout:String,elapsed:u64}
fn elapsed(t:Instant)->u64{t.elapsed().as_millis().min(u64::MAX as u128) as u64}
fn bounded_child(mut command:Command,timeout:Duration)->CommandResult{
 let start=Instant::now();
 let mut child=match command.stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).spawn(){Ok(c)=>c,Err(_)=>return CommandResult{status:"refused",exit:None,stdout:String::new(),elapsed:elapsed(start)}};
 loop{
  match child.try_wait(){
   Ok(Some(status))=>{
    let mut output=Vec::new();let read=child.stdout.take().map(|p|{
     // The fixed process has exited; refuse a still-open inherited pipe rather
     // than letting an unexpected descendant stall this bounded fixture.
     let fd=p.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
     if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{return Err(io::Error::other("pipe refused"))}
     p.take((MAX_OUTPUT+1) as u64).read_to_end(&mut output)
    });
    if !matches!(read,Some(Ok(_)))||output.len()>MAX_OUTPUT{return CommandResult{status:"failed",exit:status.code(),stdout:String::new(),elapsed:elapsed(start)}}
    let stdout=String::from_utf8(output).unwrap_or_default();
    let state=if status.success(){"completed"}else{"failed"};return CommandResult{status:state,exit:status.code(),stdout,elapsed:elapsed(start)}
   }
   Ok(None) if start.elapsed()<timeout&&!STOP.load(Ordering::Acquire)=>thread::sleep(Duration::from_millis(10)),
   _=>{let _=child.kill();let _=child.wait();return CommandResult{status:"timeout",exit:None,stdout:String::new(),elapsed:elapsed(start)}}
  }
 }
}
fn run_git(root:&Path,expected:&str)->CommandResult{
 let started=Instant::now();
 if git_digest().as_deref()!=Ok(expected){return CommandResult{status:"refused",exit:None,stdout:String::new(),elapsed:elapsed(started)}}
 let mut cmd=Command::new(GIT);cmd.arg("--version").current_dir(root).env_clear().env("LANG","C").env("LC_ALL","C").env("PATH","/usr/bin:/bin");
 let mut r=bounded_child(cmd,COMMAND_TIMEOUT);
 if r.status=="completed"&&!r.stdout.starts_with("git version "){r.status="failed";}if r.status!="completed"{r.stdout.clear();}
 r
}
struct Gateway{root:PathBuf,epoch:String,client:[u8;32],server:Ed25519KeyPair,expires:u64,git_sha:String,db:Connection}
impl Gateway{
 fn handle(&mut self,body:&[u8])->(u16,serde_json::Value){
  let r:Request=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_request")};
  let current=match now(){Ok(v)=>v,Err(_)=>return denied(503,"clock_unavailable")};
  if authenticate(&r,&self.epoch,&self.client,current,self.expires).is_err(){return denied(403,"authorization_refused")}
  let fp=fingerprint(&self.epoch,&r.request_id);
  let stored=match claim(&mut self.db,&r.request_id,&fp){Ok(v)=>v,Err(_)=>return denied(503,"journal_unavailable")};
  let receipt=match stored{
   Claim::Existing(v)=>v,
   Claim::Held=>return denied(409,"uncertain_hold_never_replayed"),
   Claim::Limit=>return denied(429,"trial_limit"),
   Claim::New=>{
    let value=run_git(&self.root,&self.git_sha);
    let receipt=Receipt{schema:1,epoch:self.epoch.clone(),request_id:r.request_id.clone(),recipe_id:RECIPE.into(),fingerprint:fp.clone(),executable_sha256:self.git_sha.clone(),status:value.status.into(),exit_code:value.exit,stdout:value.stdout,elapsed_ms:value.elapsed};
    let raw=match serde_json::to_string(&receipt){Ok(v)=>v,Err(_)=>return denied(503,"receipt_unavailable")};
    if complete(&mut self.db,&r.request_id,&fp,&raw).is_err(){return denied(503,"receipt_hold_never_replayed")}raw
   }
  };
  let result=envelope(&self.server,receipt);
  if verify_envelope(&result,&self.server.public_key().as_ref().try_into().unwrap_or([0;32]),&self.epoch,&r.request_id).is_err(){return denied(503,"receipt_invalid")}
  (200,serde_json::to_value(result).unwrap_or_else(|_|serde_json::json!({"status":"receipt_unavailable"})))
 }
 fn health(&self)->serde_json::Value{serde_json::json!({"status":"ok","service":"eclipse-https-fixture","execution_enabled":true,"scope":RECIPE,"epoch":self.epoch,"server_public_key":hex(self.server.public_key().as_ref()),"expires_at":self.expires,"server_unix":now().unwrap_or(0),"max_requests":MAX_JOBS})}
}
fn denied(code:u16,status:&str)->(u16,serde_json::Value){(code,serde_json::json!({"status":status}))}
struct HttpRequest{method:String,path:String,body:Vec<u8>}
fn find_header_end(b:&[u8])->Option<usize>{b.windows(4).position(|w|w==b"\r\n\r\n").map(|v|v+4)}
fn read_http(stream:&mut TcpStream)->R<HttpRequest>{
 let deadline=Instant::now()+Duration::from_secs(3);
 let mut data=Vec::new();let mut temp=[0u8;1024];
 let end=loop{
  if let Some(i)=find_header_end(&data){if i>MAX_HEADER{return Err("Headers too large".into())}break i}
  if data.len()>=MAX_HEADER{return Err("Headers too large".into())}
  let remaining=deadline.saturating_duration_since(Instant::now());if remaining.is_zero(){return Err("Request timeout".into())}
  stream.set_read_timeout(Some(remaining)).map_err(|_|"Read refused")?;
  let n=stream.read(&mut temp).map_err(|_|"Read refused")?;if n==0{return Err("Request incomplete".into())}data.extend_from_slice(&temp[..n]);
 };
 let header=std::str::from_utf8(&data[..end]).map_err(|_|"Invalid headers")?;
 let mut lines=header.split("\r\n");let first=lines.next().ok_or("Request line missing")?;let mut fields=first.split(' ');
 let method=fields.next().ok_or("Method missing")?.to_owned();let path=fields.next().ok_or("Path missing")?.to_owned();
 if fields.next()!=Some("HTTP/1.1")||fields.next().is_some(){return Err("HTTP version refused".into())}
 let mut content_len=None;let mut content_type=false;
 for line in lines.filter(|v|!v.is_empty()){
  let (key,val)=line.split_once(':').ok_or("Invalid header")?;let val=val.trim();
  if !key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||val.bytes().any(|b|b<32&&b!=b'\t'){return Err("Invalid header".into())}
  if key.eq_ignore_ascii_case("transfer-encoding"){return Err("Transfer encoding refused".into())}
  if key.eq_ignore_ascii_case("content-length"){
   if content_len.is_some()||val.is_empty()||!val.bytes().all(|b|b.is_ascii_digit()){return Err("Invalid length".into())}
   content_len=Some(val.parse::<usize>().map_err(|_|"Invalid length")?);
  }
  if key.eq_ignore_ascii_case("content-type"){
   if val!="application/json"{return Err("Content type refused".into())}content_type=true;
  }
 }
 let len=content_len.unwrap_or(0);
 if len>MAX_BODY||data.len()>end+len{return Err("Invalid body length".into())}
 if (method=="POST"&&!content_type)||(method=="GET"&&len!=0){return Err("Content refused".into())}
 while data.len()<end+len{
  let remaining=deadline.saturating_duration_since(Instant::now());if remaining.is_zero(){return Err("Request timeout".into())}
  stream.set_read_timeout(Some(remaining)).map_err(|_|"Read refused")?;
  let need=(end+len-data.len()).min(temp.len());let n=stream.read(&mut temp[..need]).map_err(|_|"Read refused")?;
  if n==0{return Err("Body incomplete".into())}data.extend_from_slice(&temp[..n]);
 }
 Ok(HttpRequest{method,path,body:data[end..].to_vec()})
}
fn respond(stream:&mut TcpStream,code:u16,value:&serde_json::Value)->io::Result<()>{
 let data=serde_json::to_vec(value).map_err(io::Error::other)?;
 let msg=match code{200=>"OK",400=>"Bad Request",403=>"Forbidden",404=>"Not Found",409=>"Conflict",429=>"Too Many Requests",_=>"Service Unavailable"};
 stream.set_write_timeout(Some(Duration::from_secs(1)))?;
 write!(stream,"HTTP/1.1 {code} {msg}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",data.len())?;
 stream.write_all(&data)
}
fn serve_connection(gateway:&mut Gateway,stream:&mut TcpStream){
 let (code,value)=match read_http(stream){
  Ok(r) if r.method=="GET"&&r.path=="/health"=>(200,gateway.health()),
  Ok(r) if r.method=="POST"&&r.path=="/v1/run"=>gateway.handle(&r.body),
  Ok(_)=>denied(404,"not_found"),Err(_)=>denied(400,"invalid_http")
 };
 let _=respond(stream,code,&value);
}
fn clipboard(data:&str){
 let helper=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
 if !helper.is_file(){return}
 if let Ok(mut p)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
  if let Some(mut input)=p.stdin.take(){let _=input.write_all(data.as_bytes());}
  let end=Instant::now()+Duration::from_secs(2);loop{match p.try_wait(){Ok(Some(_))=>break,Ok(None) if Instant::now()<end=>thread::sleep(Duration::from_millis(30)),_=>{let _=p.kill();let _=p.wait();break}}}
 }
}
fn serve(root:&Path,epoch:&str,public:&str)->R<()>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner-local terminal required".into())}
 if !valid_epoch(epoch){return Err("Trial epoch refused".into())}
 let client=decode::<32>(public)?;
 if client.iter().all(|b|*b==0){return Err("Public key refused".into())}
 let parent=root.parent().ok_or("Trial root refused")?;private_dir(parent)?;
 if root.file_name().and_then(|v|v.to_str())!=Some(epoch){return Err("Trial path must match epoch".into())}
 let git_sha=git_digest()?;
 let listener=TcpListener::bind(("127.0.0.1",PORT)).map_err(|_|"Isolated port busy")?;
 listener.set_nonblocking(true).map_err(|_|"Listener refused")?;
 // New private trial only; never reopen a prior trial for execution.
 fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|"Trial root already exists or unavailable")?;private_dir(root)?;
 let (server,pkcs8)=keypair()?;new_private_file(&root.join("server-key.pk8"),&pkcs8)?;
 new_private_file(&root.join("receipts.sqlite"),b"")?;
 let db=open_db(root)?;
 let expires=now()?.checked_add(TRIAL_SECS).ok_or("Clock overflow")?;
 let proof=serde_json::json!({"schema":1,"epoch":epoch,"client_public_key":public,"server_public_key":hex(server.public_key().as_ref()),"scope":RECIPE,"git_sha256":git_sha,"expires_at":expires,"max_jobs":MAX_JOBS});
 new_private_file(&root.join("enrollment.json"),&serde_json::to_vec(&proof).map_err(|_|"Enrollment refused")?)?;
 File::open(root).and_then(|f|f.sync_all()).map_err(|_|"Trial directory sync refused")?;
 let mut gateway=Gateway{root:root.to_path_buf(),epoch:epoch.into(),client,server,expires,git_sha,db};
 let report=format!("ECLIPSE_HTTPS_FIXTURE_READY\nLoopback: 127.0.0.1:{PORT}\nEpoch: {epoch}\nServer public key: {}\nExpires at Unix: {expires}\nOnly registered Git version; at most {MAX_JOBS} requests. Ctrl+C stops this isolated trial.\n",hex(gateway.server.public_key().as_ref()));
 print!("{report}");clipboard(&report);
 unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);}
 let lifetime=Instant::now()+Duration::from_secs(TRIAL_SECS);
 while !STOP.load(Ordering::Acquire)&&Instant::now()<lifetime&&now()?<expires{
  match listener.accept(){
   Ok((mut stream,peer))=>{
    if !peer.ip().is_loopback(){continue}
    serve_connection(&mut gateway,&mut stream);
   }
   Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(25)),
   Err(_)=>return Err("Listener unavailable".into())
  }
 }
 println!("ECLIPSE_HTTPS_FIXTURE_STOPPED; existing Bridge unchanged. Trial receipts retained privately.");Ok(())
}
fn main_impl()->R<()>{
 let args:Vec<String>=std::env::args().skip(1).collect();
 match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){
  ["serve",root,epoch,public]=>serve(Path::new(root),epoch,public),
  ["keygen",file]=>{let(key,data)=keypair()?;new_private_file(Path::new(file),&data)?;println!("{}",hex(key.public_key().as_ref()));Ok(())},
  ["sign",file,epoch,id]=>{
   if !valid_epoch(epoch)||!valid_request_id(id){return Err("Invalid trial scope".into())}
   let key=private_key(Path::new(file))?;let issued_at=now()?;
   let signature=hex(key.sign(signing_text(epoch,id,issued_at).as_bytes()).as_ref());
   let request=Request{request_id:id.to_string(),recipe_id:RECIPE.into(),issued_at,signature};
   println!("{}",serde_json::to_string(&request).map_err(|_|"Signing failed")?);Ok(())
  },
  ["verify",public,epoch,id]=>{
   if !valid_epoch(epoch)||!valid_request_id(id){return Err("Invalid trial scope".into())}
   let mut input=Vec::new();io::stdin().take(8193).read_to_end(&mut input).map_err(|_|"Receipt read refused")?;
   if input.len()>8192{return Err("Receipt oversized".into())}
   let envelope:Envelope=serde_json::from_slice(&input).map_err(|_|"Receipt envelope invalid")?;
   let receipt=verify_envelope(&envelope,&decode::<32>(public)?,epoch,id)?;
   println!("{}",serde_json::to_string(&receipt).map_err(|_|"Receipt display failed")?);Ok(())
  },
  _=>Err("Usage: serve PRIVATE_TRIAL_ROOT EPOCH CLIENT_PUBLIC_HEX | keygen FILE | sign FILE EPOCH REQUEST_ID | verify SERVER_PUBLIC_HEX EPOCH REQUEST_ID".into())
 }
}
pub fn run(){if let Err(e)=main_impl(){eprintln!("HTTPS fixture stopped: {e}");std::process::exit(2)}}

#[cfg(test)]
mod tests{
 use super::*;
 fn fixture()->PathBuf{let mut random=[0u8;8];getrandom::getrandom(&mut random).unwrap();let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-https-test-{}",u64::from_ne_bytes(random)));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();root}
 struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn request(key:&Ed25519KeyPair,epoch:&str,id:&str,issued:u64)->Request{Request{request_id:id.into(),recipe_id:RECIPE.into(),issued_at:issued,signature:hex(key.sign(signing_text(epoch,id,issued).as_bytes()).as_ref())}}
 fn authkey(key:&Ed25519KeyPair)->[u8;32]{key.public_key().as_ref().try_into().unwrap()}
 #[test]fn exact_signature_scope_and_expiry(){
  let(k,_)=keypair().unwrap();let(other,_)=keypair().unwrap();let epoch="trial-a";let id="request-0001";let mut r=request(&k,epoch,id,100);
  assert!(authenticate(&r,epoch,&authkey(&k),100,200).is_ok());
  assert!(authenticate(&r,epoch,&authkey(&other),100,200).is_err());
  assert!(authenticate(&r,"other",&authkey(&k),100,200).is_err());
  assert!(authenticate(&r,epoch,&authkey(&k),161,200).is_err());
  assert!(authenticate(&r,epoch,&authkey(&k),94,200).is_err());
  assert!(authenticate(&r,epoch,&authkey(&k),100,100).is_err());
  r.request_id="request-0002".into();assert!(authenticate(&r,epoch,&authkey(&k),100,200).is_err());
  r=request(&k,epoch,id,100);r.recipe_id="run".into();assert!(authenticate(&r,epoch,&authkey(&k),100,200).is_err());
  assert!(serde_json::from_str::<Request>(r#"{"request_id":"request-0001","recipe_id":"registered-git-version","issued_at":100,"signature":"x","command":"ls"}"#).is_err());
 }
 #[test]fn durable_claim_replay_crash_and_bound(){
  let root=fixture();let _clean=Cleanup(root.clone());let mut c=open_db(&root).unwrap();
  let id="request-0001";let fp=fingerprint("trial",id);assert_eq!(claim(&mut c,id,&fp).unwrap(),Claim::New);drop(c);
  let mut c=open_db(&root).unwrap();assert_eq!(claim(&mut c,id,&fp).unwrap(),Claim::Held);assert!(claim(&mut c,id,"wrong").is_err());
  complete(&mut c,id,&fp,"exact receipt").unwrap();assert_eq!(claim(&mut c,id,&fp).unwrap(),Claim::Existing("exact receipt".into()));assert!(complete(&mut c,id,&fp,"other receipt").is_err());
  for i in 1..MAX_JOBS{let id=format!("request-{i:08}");assert_eq!(claim(&mut c,&id,&fingerprint("trial",&id)).unwrap(),Claim::New);}
  assert_eq!(claim(&mut c,"request-limit","scope").unwrap(),Claim::Limit);
 }
 #[test]fn concurrent_claims_have_one_winner(){
  let root=fixture();let _clean=Cleanup(root.clone());drop(open_db(&root).unwrap());
  let barrier=std::sync::Arc::new(std::sync::Barrier::new(4));
  let workers:Vec<_>=(0..4).map(|_|{let p=root.clone();let b=barrier.clone();thread::spawn(move||{let mut c=open_db(&p).unwrap();b.wait();claim(&mut c,"request-duplicate","scope").unwrap()})}).collect();
  let claims:Vec<_>=workers.into_iter().map(|w|w.join().unwrap()).collect();assert_eq!(claims.iter().filter(|v|**v==Claim::New).count(),1);assert_eq!(claims.iter().filter(|v|**v==Claim::Held).count(),3);
 }
 #[test]fn timeout_is_bounded_and_actual_git_has_no_shell(){
  let mut c=Command::new("/bin/sleep");c.arg("2");let r=bounded_child(c,Duration::from_millis(40));assert_eq!(r.status,"timeout");assert!(r.elapsed<500);
  let root=fixture();let _clean=Cleanup(root.clone());let sha=git_digest().unwrap();let r=run_git(&root,&sha);assert_eq!(r.status,"completed");assert_eq!(r.exit,Some(0));assert!(r.stdout.starts_with("git version "));
  assert_eq!(run_git(&root,"wrong").status,"refused");
 }
 #[test]fn actual_gateway_auth_scope_duplicate_and_signed_receipt(){
  let root=fixture();let _clean=Cleanup(root.clone());let(client,_)=keypair().unwrap();let(server,_)=keypair().unwrap();let epoch="trial-smoke";let id="request-actual";
  let mut gateway=Gateway{root:root.clone(),epoch:epoch.into(),client:authkey(&client),server,expires:now().unwrap()+900,git_sha:git_digest().unwrap(),db:open_db(&root).unwrap()};
  let mut req=request(&client,epoch,id,now().unwrap());req.signature="00".repeat(64);
  assert_eq!(gateway.handle(&serde_json::to_vec(&req).unwrap()).0,403);
  let req=request(&client,epoch,id,now().unwrap());let raw=serde_json::to_vec(&req).unwrap();let (code,value)=gateway.handle(&raw);assert_eq!(code,200);
  let reply:Envelope=serde_json::from_value(value.clone()).unwrap();let receipt=verify_envelope(&reply,&authkey(&gateway.server),epoch,id).unwrap();assert_eq!(receipt.status,"completed");assert_eq!(receipt.exit_code,Some(0));
  assert_eq!(gateway.handle(&raw),(200,value));
  let mut altered=reply;altered.receipt_json.push(' ');assert!(verify_envelope(&altered,&authkey(&gateway.server),epoch,id).is_err());
  assert_eq!(gateway.db.query_row("SELECT count(*) FROM receipts",[],|r|r.get::<_,u64>(0)).unwrap(),1);
 }
 fn read_wire(raw:&[u8])->R<HttpRequest>{
  let server=TcpListener::bind("127.0.0.1:0").unwrap();let addr=server.local_addr().unwrap();let input=raw.to_vec();
  let client=thread::spawn(move||{let mut stream=TcpStream::connect(addr).unwrap();stream.write_all(&input).unwrap();});
  let(mut stream,_)=server.accept().unwrap();let req=read_http(&mut stream);client.join().unwrap();req
 }
 #[test]fn bounded_http_parser_rejects_ambiguous_lengths_and_transfer_encoding(){
  let req=read_wire(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();assert_eq!(req.path,"/health");
  let req=read_wire(b"POST /v1/run HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").unwrap();assert_eq!(req.body,b"{}");
  assert!(read_wire(b"POST /v1/run HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}").is_err());
  assert!(read_wire(b"POST /v1/run HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n").is_err());
  assert!(read_wire(b"POST /v1/run HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2048\r\n\r\n").is_err());
 }
 #[test]fn openssl_ed25519_client_interoperability(){
  let root=fixture();let _clean=Cleanup(root.clone());
  let key=root.join("client.pem");let pub_der=root.join("public.der");let msg=root.join("message");let sig=root.join("signature");
  let result=Command::new("openssl").args(["genpkey","-algorithm","Ed25519","-out"]).arg(&key).status().unwrap();assert!(result.success());
  let result=Command::new("openssl").args(["pkey","-in"]).arg(&key).args(["-pubout","-outform","DER","-out"]).arg(&pub_der).status().unwrap();assert!(result.success());
  let der=fs::read(pub_der).unwrap();assert_eq!(der.len(),44);assert_eq!(&der[..12],&decode::<12>("302a300506032b6570032100").unwrap());let public:[u8;32]=der[12..].try_into().unwrap();
  let issued=now().unwrap();let epoch="trial-openssl";let id="request-openssl";fs::write(&msg,signing_text(epoch,id,issued)).unwrap();
  assert!(Command::new("openssl").args(["pkeyutl","-sign","-rawin","-inkey"]).arg(&key).arg("-in").arg(&msg).arg("-out").arg(&sig).status().unwrap().success());
  let request=Request{request_id:id.into(),recipe_id:RECIPE.into(),issued_at:issued,signature:hex(&fs::read(sig).unwrap())};
  assert!(authenticate(&request,epoch,&public,issued,issued+60).is_ok());
 }
 #[test]fn real_http_entry_point_returns_exact_signed_duplicate_and_rejects_wrong_route(){
  let root=fixture();let _clean=Cleanup(root.clone());let(client,_)=keypair().unwrap();let(server,_)=keypair().unwrap();let epoch="trial-http";let id="request-http";
  let mut gateway=Gateway{root:root.clone(),epoch:epoch.into(),client:authkey(&client),server,expires:now().unwrap()+900,git_sha:git_digest().unwrap(),db:open_db(&root).unwrap()};
  fn exchange(gateway:&mut Gateway,raw:String)->String{
   let server=TcpListener::bind("127.0.0.1:0").unwrap();let addr=server.local_addr().unwrap();
   let client=thread::spawn(move||{let mut stream=TcpStream::connect(addr).unwrap();stream.write_all(raw.as_bytes()).unwrap();let mut response=String::new();stream.read_to_string(&mut response).unwrap();response});
   let(mut stream,_)=server.accept().unwrap();serve_connection(gateway,&mut stream);drop(stream);client.join().unwrap()
  }
  let health=exchange(&mut gateway,"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n".into());assert!(health.starts_with("HTTP/1.1 200"));assert!(health.contains("eclipse-https-fixture"));
  let blocked=exchange(&mut gateway,"GET /anything HTTP/1.1\r\nHost: localhost\r\n\r\n".into());assert!(blocked.starts_with("HTTP/1.1 404"));
  let req=request(&client,epoch,id,now().unwrap());let body=serde_json::to_string(&req).unwrap();
  let http=format!("POST /v1/run HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
  let first=exchange(&mut gateway,http.clone());assert!(first.starts_with("HTTP/1.1 200"));assert_eq!(first,exchange(&mut gateway,http));
  let signed:Envelope=serde_json::from_str(first.split_once("\r\n\r\n").unwrap().1).unwrap();
  assert_eq!(verify_envelope(&signed,&authkey(&gateway.server),epoch,id).unwrap().status,"completed");
 }

}

}
