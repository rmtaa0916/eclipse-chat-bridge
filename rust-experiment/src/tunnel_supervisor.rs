//! Bounded, owner-local staging Quick Tunnel supervisor. Only its own child
//! is managed; no active Bridge worker, Docs route, or user config is touched.
use crate::{tunnel_discovery::{self,Error,Result,SignedRecord},tunnel_discovery_docs::Publisher,tunnel_discovery_state::{PublisherState,private_dir}};
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::Deserialize;use sha2::{Digest,Sha256};
use std::{fs::{self,OpenOptions},io::Read,os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt},process::CommandExt}},path::Path,process::{Child,Command,Stdio},sync::{Arc,atomic::{AtomicBool,Ordering},mpsc::{sync_channel,Receiver,SyncSender}},time::{Duration,Instant,SystemTime,UNIX_EPOCH},thread};
pub const LOCAL_ORIGIN:&str="http://127.0.0.1:8767";
const BURST_ATTEMPTS:u32=6;
const COOLDOWN:Duration=Duration::from_secs(300);
const STABLE_RESET:Duration=Duration::from_secs(300);
const MAX_LOG_LINE:usize=4096;
fn now()->Result<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|Error::Storage)}
fn hex(raw:&[u8])->String{raw.iter().map(|b|format!("{b:02x}")).collect()}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct Health{status:String,service:String,protocol:u8,server_public_key:String}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
struct Challenge{nonce:String,server_public_key:String,signature:String}
fn response_json<T:serde::de::DeserializeOwned>(response:ureq::Response)->Result<T>{
 if response.status()!=200{return Err(Error::Network)}
 let mut data=Vec::new();response.into_reader().take(4097).read_to_end(&mut data).map_err(|_|Error::Network)?;
 if data.len()>4096{return Err(Error::Network)}serde_json::from_slice(&data).map_err(|_|Error::Invalid)
}
fn signed_health(origin:&str,server:&str)->Result<()>{
 let agent=ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(5)).build();
 let h:Health=response_json(agent.get(&format!("{origin}/health")).call().map_err(|_|Error::Network)?)?;
 if h.status!="ok"||h.service!="eclipse-https-ingress"||h.protocol!=1||h.server_public_key!=server{return Err(Error::Signature)}
 let mut n=[0u8;32];getrandom::getrandom(&mut n).map_err(|_|Error::Storage)?;let nonce=hex(&n);
 let c:Challenge=response_json(agent.post(&format!("{origin}/v1/challenge")).set("Content-Type","application/json").send_string(&serde_json::json!({"nonce":nonce}).to_string()).map_err(|_|Error::Network)?)?;
 if c.nonce!=nonce||c.server_public_key!=server{return Err(Error::Signature)}
 let msg=format!("ECLIPSE_HTTPS_INGRESS_CHALLENGE_V1\n{nonce}\n{server}\n");
 UnparsedPublicKey::new(&ED25519,tunnel_discovery::bytes::<32>(server)?).verify(msg.as_bytes(),&tunnel_discovery::bytes::<64>(&c.signature)?).map_err(|_|Error::Signature)
}
fn public_health(origin:&str,server:&str)->Result<()>{tunnel_discovery::quick_origin(origin)?;signed_health(origin,server)}
fn log_origin(line:&[u8])->Option<String>{
 let text=std::str::from_utf8(line).ok()?;
 text.split(|c:char|c.is_ascii_whitespace()||c=='|'||c=='"'||c=='\'').find(|s|tunnel_discovery::quick_origin(s).is_ok()).map(str::to_owned)
}
fn drain_log<R:Read+AsRawFd+Send+'static>(mut pipe:R,tx:SyncSender<String>,stop:Arc<AtomicBool>)->Result<thread::JoinHandle<()>>{
 let fd=pipe.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
 if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{return Err(Error::Storage)}
 Ok(thread::spawn(move||{
  let mut chunk=[0u8;1024];let mut line=Vec::with_capacity(512);let mut oversize=false;
  while !stop.load(Ordering::Relaxed){
   let mut p=libc::pollfd{fd,events:libc::POLLIN,revents:0};
   let r=unsafe{libc::poll(&mut p,1,500)};
   if r==0{continue}if r<0{if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue}break}
   let n=match pipe.read(&mut chunk){Ok(n)=>n,Err(e) if matches!(e.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::Interrupted)=>continue,Err(_)=>break};if n==0{break}
   for &b in &chunk[..n]{
    if b==b'\n'{if !oversize{if let Some(origin)=log_origin(&line){let _=tx.try_send(origin);}}line.clear();oversize=false}
    else if !oversize{if line.len()>=MAX_LOG_LINE{oversize=true;line.clear()}else{line.push(b)}}
   }
  }
 }))
}
struct TunnelChild{child:Child,origins:Receiver<String>,reader_stop:Arc<AtomicBool>,readers:Vec<thread::JoinHandle<()>>}
impl TunnelChild{
 fn spawn(bin:&Path,sha:&str,home:&Path)->Result<Self>{
  verify_binary(bin,sha)?;private_dir(home)?;refuse_cloudflared_config(home)?;
  let mut cmd=Command::new(bin);cmd.env_clear().env("HOME",home).env("TMPDIR",home)
   .args(["tunnel","--no-autoupdate","--url",LOCAL_ORIGIN])
   .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
  // The child must not outlive a killed supervisor. If the actual platform
  // refuses this ownership interlock, refuse launch rather than spawn an
  // untracked public listener. Only async-signal-safe syscalls in pre_exec.
  let parent=unsafe{libc::getpid()};
  unsafe{cmd.pre_exec(move||{
   if libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGTERM,0,0,0)!=0{return Err(std::io::Error::last_os_error())}
   if libc::getppid()!=parent{return Err(std::io::Error::from_raw_os_error(libc::ECHILD))}Ok(())
  });}
  let child=cmd.spawn().map_err(|_|Error::Storage)?;
  let(tx,origins)=sync_channel(4);let stop=Arc::new(AtomicBool::new(false));
  let mut guard=Self{child,origins,reader_stop:stop.clone(),readers:Vec::new()};
  if let Some(stdout)=guard.child.stdout.take(){guard.readers.push(drain_log(stdout,tx.clone(),stop.clone())?);}
  if let Some(stderr)=guard.child.stderr.take(){guard.readers.push(drain_log(stderr,tx,stop)?);}
  Ok(guard)
 }
 fn alive(&mut self)->bool{matches!(self.child.try_wait(),Ok(None))}
 fn terminate(&mut self)->Result<()>{
  self.reader_stop.store(true,Ordering::Relaxed);
  if self.alive(){unsafe{libc::kill(self.child.id() as i32,libc::SIGTERM)};let until=Instant::now()+Duration::from_secs(2);
   while Instant::now()<until&&self.alive(){thread::sleep(Duration::from_millis(50))}
   if self.alive(){let _=self.child.kill();let until=Instant::now()+Duration::from_secs(2);while Instant::now()<until&&self.alive(){thread::sleep(Duration::from_millis(50))}}
  }
  for reader in self.readers.drain(..){let _=reader.join();}
  if self.alive(){return Err(Error::Storage)}match self.child.try_wait(){Ok(Some(_))=>Ok(()),_=>Err(Error::Storage)}
 }
}
impl Drop for TunnelChild{fn drop(&mut self){let _=self.terminate();}}
/// The upstream search includes system locations even with HOME overridden.
/// Refuse any existing config instead of reading, changing, or using it.
fn refuse_cloudflared_config(home:&Path)->Result<()>{
 let dirs=[home.join(".cloudflared"),home.join(".cloudflare-warp"),home.join("cloudflare-warp"),Path::new("/etc/cloudflared").into(),Path::new("/usr/local/etc/cloudflared").into()];
 for dir in dirs{for name in ["config.yml","config.yaml"]{match fs::symlink_metadata(dir.join(name)){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>return Err(Error::Storage)}}}Ok(())
}
fn verify_binary(path:&Path,expected:&str)->Result<()>{
 tunnel_discovery::bytes::<32>(expected)?;
 let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !path.is_absolute()||path.canonicalize().map_err(|_|Error::Storage)?!=path||!m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7022!=0||m.mode()&0o100==0||m.len()>256*1024*1024{return Err(Error::Storage)}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)?;
 let identity=|m:&fs::Metadata|(m.dev(),m.ino(),m.len(),m.mode(),m.uid(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
 let before=f.metadata().map_err(|_|Error::Storage)?;if identity(&m)!=identity(&before){return Err(Error::Storage)}
 let mut hash=Sha256::new();let mut buf=[0u8;65536];let mut count=0;
 loop{let n=f.read(&mut buf).map_err(|_|Error::Storage)?;if n==0{break}count+=n as u64;if count>m.len(){return Err(Error::Storage)}hash.update(&buf[..n]);}
 let after=f.metadata().map_err(|_|Error::Storage)?;let current=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if count!=m.len()||identity(&before)!=identity(&after)||identity(&m)!=identity(&current)||hex(&hash.finalize())!=expected{return Err(Error::Storage)}Ok(())
}
fn pause(stop:&AtomicBool,delay:Duration){
 let end=Instant::now()+delay;while Instant::now()<end&&!stop.load(Ordering::Relaxed){thread::sleep(Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())))}
}
#[derive(Default)]struct Retry{attempts:u32}
impl Retry{
 fn next(&mut self)->(Duration,bool){
  if self.attempts>=BURST_ATTEMPTS{self.attempts=1;return(COOLDOWN,true)}
  let delay=if self.attempts==0{0}else{(1u64<<(self.attempts-1)).min(30)};self.attempts+=1;(Duration::from_secs(delay),false)
 }
 fn stable(&mut self){self.attempts=0}
}
fn read_remote(state:&mut PublisherState,publisher:&mut impl Publisher,server:&str)->Result<Option<SignedRecord>>{
 let previous=publisher.read()?;if let Some(v)=&previous{v.verify_signature(&tunnel_discovery::public_key(&state.key),server)?;}
 state.observe_remote(previous.as_ref())?;Ok(previous)
}
fn publish_exact(state:&mut PublisherState,publisher:&mut impl Publisher,signed:&SignedRecord)->Result<()>{
 let mut result=publisher.publish(signed);if result==Err(Error::Network){thread::sleep(Duration::from_secs(1));result=publisher.publish(signed);}result?;
 state.observe_remote(Some(signed))
}
fn issue(state:&mut PublisherState,publisher:&mut impl Publisher,epoch:&str,server:&str,origin:Option<&str>,revoke:bool)->Result<()>{
 // An exact pending signed generation is durable before any network write.
 // A new authenticated origin or unavailable record supersedes an old
 // uncertain available generation; no stale URL is ever replayed.
 let mut previous=read_remote(state,publisher,server);if previous==Err(Error::Network){thread::sleep(Duration::from_secs(1));previous=read_remote(state,publisher,server);}previous?;
 let signed=state.prepare_record(now()?,epoch,server,origin,revoke)?;
 publish_exact(state,publisher,&signed)
}
pub fn revoke(state:&mut PublisherState,publisher:&mut impl Publisher,server:&str)->Result<()>{
 if state.revoked()?{
  let existing=read_remote(state,publisher,server)?;
  if existing.as_ref().is_some_and(|r|r.record.revoked){return Ok(())}
  let pending=state.pending()?.ok_or(Error::Rollback)?;
  if !pending.record.revoked{return Err(Error::Rollback)}return publish_exact(state,publisher,&pending)
 }
 issue(state,publisher,&tunnel_discovery::random_epoch()?,server,None,true)
}
fn transient<T>(r:Result<T>)->Result<Option<T>>{match r{Ok(v)=>Ok(Some(v)),Err(Error::Network)=>Ok(None),Err(e)=>Err(e)}}
pub fn serve(state:&mut PublisherState,publisher:&mut impl Publisher,bin:&Path,sha:&str,home:&Path,server:&str,stop:&AtomicBool)->Result<()>{
 if state.revoked()?{return Err(Error::Rollback)}
 let mut retry=Retry::default();let mut last_event:Option<Instant>=None;
 while !stop.load(Ordering::Relaxed){
  let(delay,cooldown)=retry.next();
  if cooldown{println!("staging_tunnel_cooldown=300s; no child running");}
  pause(stop,delay);if stop.load(Ordering::Relaxed){break}
  // Reconnect only when dedicated signed discovery storage and local ingress
  // are both reachable. Fail closed for integrity errors; network failures
  // cool down automatically, not an unlimited tight restart loop.
  let Some(latest)=transient(read_remote(state,publisher,server))? else{if last_event.is_none_or(|t|t.elapsed()>=Duration::from_secs(600)){println!("discovery_network_unavailable");last_event=Some(Instant::now());}continue};
  if latest.as_ref().is_some_and(|r|r.record.revoked){return Err(Error::Rollback)}
  if transient(signed_health(LOCAL_ORIGIN,server))?.is_none(){if last_event.is_none_or(|t|t.elapsed()>=Duration::from_secs(600)){println!("local_ingress_unavailable; no tunnel started");last_event=Some(Instant::now());}continue}
  let epoch=tunnel_discovery::random_epoch()?;
  // Invalidate a previous online advertisement before creating a new child.
  // Never republish a prior process's hostname after a restart.
  if latest.as_ref().is_some_and(|r|r.record.origin.is_some())&&transient(issue(state,publisher,&epoch,server,None,false))?.is_none(){continue}
  let mut child=TunnelChild::spawn(bin,sha,home)?;
  let startup=Instant::now()+Duration::from_secs(60);let mut origin=None;let mut confirmed=false;
  while child.alive()&&!stop.load(Ordering::Relaxed)&&Instant::now()<startup{
   if let Ok(found)=child.origins.recv_timeout(Duration::from_millis(200)){origin=Some(found)}
   if let Some(ref url)=origin{if transient(public_health(url,server))?.is_some(){confirmed=true;break}pause(stop,Duration::from_secs(2));}
  }
  let Some(url)=origin.filter(|_|confirmed&&child.alive()&&Instant::now()<startup&&!stop.load(Ordering::Relaxed))else{child.terminate()?;continue};
  // Any failed discovery publication drops the child. Transient network
  // errors can recover automatically; a marker/signature conflict exits.
  if transient(issue(state,publisher,&epoch,server,Some(&url),false))?.is_none(){child.terminate()?;continue}
  println!("signed_tunnel_available; generation={}",state.generation()?);
  let connected=Instant::now();let mut last=Instant::now();let mut misses=0u8;
  while child.alive()&&!stop.load(Ordering::Relaxed){
   pause(stop,Duration::from_secs(20));
   if !child.alive()||stop.load(Ordering::Relaxed){break}
   if transient(public_health(&url,server))?.is_none(){misses+=1;if misses>=2{break}}else{
    misses=0;if connected.elapsed()>=STABLE_RESET{retry.stable()}
    if last.elapsed()>=Duration::from_secs(60){
     if transient(issue(state,publisher,&epoch,server,Some(&url),false))?.is_none(){break}last=Instant::now();
    }
   }
  }
  child.terminate()?;
  if transient(issue(state,publisher,&epoch,server,None,false))?.is_none(){println!("discovery_offline; previous advertisement expires automatically")}
  if !stop.load(Ordering::Relaxed){println!("owned_tunnel_closed; bounded reconnect");}
 }
 println!("tunnel_supervisor_stopped; no other processes touched");Ok(())
}
#[cfg(test)]mod tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};use std::{net::TcpListener,io::{BufRead,BufReader,Write}};
 #[test]fn log_discovery_only_accepts_exact_origin_and_backoff_is_bounded(){
  assert_eq!(log_origin(b"|  https://quick-valid-test.trycloudflare.com  |").unwrap(),"https://quick-valid-test.trycloudflare.com");
  assert!(log_origin(b"https://quick.trycloudflare.com.evil.test").is_none());let mut r=Retry::default();let mut times=Vec::new();for _ in 0..8{let(d,_)=r.next();times.push(d.as_secs());}assert_eq!(times,vec![0,1,2,4,8,16,300,1]);r.stable();assert_eq!(r.next().0,Duration::ZERO);
 }
 #[test]fn simulated_renewal_uses_new_epoch_and_persisted_generation(){
  struct Mock(Option<SignedRecord>);impl Publisher for Mock{fn read(&mut self)->Result<Option<SignedRecord>>{Ok(self.0.clone())}fn publish(&mut self,r:&SignedRecord)->Result<()>{self.0=Some(r.clone());Ok(())}}
  use std::os::unix::fs::DirBuilderExt;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-renew-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let server=hex(Ed25519KeyPair::from_seed_unchecked(&[5;32]).unwrap().public_key().as_ref());let state_dir=root.join("state");let owner=PublisherState::initialize(&state_dir,"fixture",&server).unwrap();
  let mut p=PublisherState::open(&state_dir,"fixture",&server).unwrap();let mut mock=Mock(None);
  issue(&mut p,&mut mock,&"11".repeat(16),&server,Some("https://first-tunnel.trycloudflare.com"),false).unwrap();let first=mock.0.clone().unwrap();
  issue(&mut p,&mut mock,&"11".repeat(16),&server,None,false).unwrap();let unavailable=mock.0.clone().unwrap();assert!(unavailable.record.origin.is_none());
  issue(&mut p,&mut mock,&"22".repeat(16),&server,Some("https://renewed-tunnel.trycloudflare.com"),false).unwrap();let renewed=mock.0.clone().unwrap();
  assert_eq!(renewed.record.generation,first.record.generation+2);assert_ne!(renewed.record.epoch,first.record.epoch);
  let water=tunnel_discovery::HighWater::default().check(&renewed,&owner,&server,now().unwrap()).unwrap();assert_eq!(water.check(&first,&owner,&server,now().unwrap()).unwrap_err(),Error::Rollback);
  mock.0=Some(first);assert_eq!(issue(&mut p,&mut mock,&"22".repeat(16),&server,None,false).unwrap_err(),Error::Rollback);
  drop(p);fs::remove_dir_all(root).unwrap();
 }
 #[test]fn existing_config_is_never_used_or_modified(){
  use std::os::unix::fs::DirBuilderExt;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-config-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let d=root.join(".cloudflared");fs::create_dir(&d).unwrap();let p=d.join("config.yaml");fs::write(&p,b"owned existing config").unwrap();
  assert_eq!(refuse_cloudflared_config(&root).unwrap_err(),Error::Storage);assert_eq!(fs::read(&p).unwrap(),b"owned existing config");fs::remove_dir_all(root).unwrap();
 }
 #[test]fn owned_child_is_reaped_and_unrelated_child_remains_alive(){
  let mut sibling=Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
  let mut child=Command::new("/usr/bin/sleep").arg("30").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
  let stop=Arc::new(AtomicBool::new(false));let(tx,origins)=sync_channel(4);
  let a=drain_log(child.stdout.take().unwrap(),tx.clone(),stop.clone()).unwrap();
  let b=drain_log(child.stderr.take().unwrap(),tx,stop.clone()).unwrap();
  let mut owned=TunnelChild{child,origins,reader_stop:stop,readers:vec![a,b]};
  let start=Instant::now();owned.terminate().unwrap();assert!(start.elapsed()<Duration::from_secs(5));assert!(owned.child.try_wait().unwrap().is_some());
  let alive=sibling.try_wait().unwrap().is_none();let _=sibling.kill();let _=sibling.wait();assert!(alive);
 }
 #[test]fn revoked_pending_record_can_be_published_without_new_generation(){
  struct Mock(Option<SignedRecord>);impl Publisher for Mock{fn read(&mut self)->Result<Option<SignedRecord>>{Ok(self.0.clone())}fn publish(&mut self,r:&SignedRecord)->Result<()>{self.0=Some(r.clone());Ok(())}}
  use std::os::unix::fs::DirBuilderExt;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-revoke-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  let server=hex(Ed25519KeyPair::from_seed_unchecked(&[4;32]).unwrap().public_key().as_ref());let dir=root.join("state");
  PublisherState::initialize(&dir,"fixture",&server).unwrap();let mut p=PublisherState::open(&dir,"fixture",&server).unwrap();
  let signed=p.prepare_record(now().unwrap(),&"11".repeat(16),&server,None,true).unwrap();drop(p);
  let mut p=PublisherState::open(&dir,"fixture",&server).unwrap();let mut mock=Mock(None);revoke(&mut p,&mut mock,&server).unwrap();assert_eq!(mock.0,Some(signed));assert_eq!(p.generation().unwrap(),1);assert!(p.pending().unwrap().is_none());
  revoke(&mut p,&mut mock,&server).unwrap();assert_eq!(p.generation().unwrap(),1);drop(p);fs::remove_dir_all(root).unwrap();
 }
 #[test]fn signed_health_loopback_authenticates_fresh_nonce_and_refuses_redirect(){
  fn fixture(bad:bool)->(String,String,thread::JoinHandle<()>){
   let listener=TcpListener::bind("127.0.0.1:0").unwrap();let origin=format!("http://{}",listener.local_addr().unwrap());let key=Ed25519KeyPair::from_seed_unchecked(&[9;32]).unwrap();let pin=hex(key.public_key().as_ref());let p=pin.clone();
   let handle=thread::spawn(move||{for n in 0..if bad{1}else{2}{let(mut stream,_)=listener.accept().unwrap();let mut br=BufReader::new(&mut stream);let mut first=String::new();br.read_line(&mut first).unwrap();let mut len=0;loop{let mut line=String::new();br.read_line(&mut line).unwrap();if line=="\r\n"{break}if let Some((name,v))=line.split_once(':'){if name.eq_ignore_ascii_case("content-length"){len=v.trim().parse().unwrap();}}}
   let mut body=vec![0;len];br.read_exact(&mut body).unwrap();drop(br);
   if bad{stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();continue}
   let reply=if n==0{assert!(first.starts_with("GET /health "));serde_json::json!({"status":"ok","service":"eclipse-https-ingress","protocol":1,"server_public_key":p})}else{assert!(first.starts_with("POST /v1/challenge "));let v:serde_json::Value=serde_json::from_slice(&body).unwrap();let nonce=v["nonce"].as_str().unwrap();let msg=format!("ECLIPSE_HTTPS_INGRESS_CHALLENGE_V1\n{nonce}\n{p}\n");serde_json::json!({"nonce":nonce,"server_public_key":p,"signature":hex(key.sign(msg.as_bytes()).as_ref())})};
   let data=reply.to_string();write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",data.len(),data).unwrap();}});(origin,pin,handle)
  }
  let(o,p,h)=fixture(false);assert!(signed_health(&o,&p).is_ok());h.join().unwrap();let(o,p,h)=fixture(true);assert!(signed_health(&o,&p).is_err());h.join().unwrap();
 }
}
