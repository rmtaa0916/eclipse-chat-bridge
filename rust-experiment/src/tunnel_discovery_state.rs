//! Private owner-local journal; no remote state is treated as a trust root.
use crate::tunnel_discovery::{Error,Result,HighWater,SignedRecord,Record};
use ring::signature::Ed25519KeyPair;
use rusqlite::{params,Connection,OpenFlags,TransactionBehavior,OptionalExtension};
use std::{fs::{self,File,OpenOptions,DirBuilder},io::{Read,Write},os::{fd::AsRawFd,unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt}},path::Path};
fn uid()->u32{unsafe{libc::geteuid()}}
pub fn private_dir(path:&Path)->Result<()>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !path.is_absolute()||path.canonicalize().map_err(|_|Error::Storage)?!=path||!m.is_dir()||m.uid()!=uid()||m.mode()&0o7777!=0o700{return Err(Error::Storage)}Ok(())
}
pub fn read_private(path:&Path,max:u64)->Result<Vec<u8>>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !path.is_absolute()||path.canonicalize().map_err(|_|Error::Storage)?!=path||!m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600||m.len()>max{return Err(Error::Storage)}
 let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)?;
 let fd=file.metadata().map_err(|_|Error::Storage)?;
 if (m.dev(),m.ino(),m.len(),m.mode())!=(fd.dev(),fd.ino(),fd.len(),fd.mode()){return Err(Error::Storage)}
 let mut v=Vec::new();(&mut file).take(max+1).read_to_end(&mut v).map_err(|_|Error::Storage)?;
 let after=file.metadata().map_err(|_|Error::Storage)?;
 if v.len() as u64!=m.len()||(fd.dev(),fd.ino(),fd.len(),fd.mtime(),fd.mtime_nsec(),fd.ctime(),fd.ctime_nsec(),fd.mode())!=(after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec(),after.mode()){return Err(Error::Storage)}Ok(v)
}
fn new_private(path:&Path,data:&[u8])->Result<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)?;
 f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)
}
fn sync_dir(path:&Path)->Result<()>{File::open(path).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)}
pub fn create_state_dir(path:&Path)->Result<()>{if !path.is_absolute(){return Err(Error::Storage)}private_dir(path.parent().ok_or(Error::Storage)?)?;DirBuilder::new().mode(0o700).create(path).map_err(|_|Error::Storage)?;private_dir(path)}
struct StateLock(File);
impl Drop for StateLock{fn drop(&mut self){unsafe{libc::flock(self.0.as_raw_fd(),libc::LOCK_UN);}}}
fn state_lock(dir:&Path)->Result<StateLock>{
 private_dir(dir)?;let path=dir.join("lock");let m=fs::symlink_metadata(&path).map_err(|_|Error::Storage)?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600{return Err(Error::Storage)}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|_|Error::Storage)?;
 let a=f.metadata().map_err(|_|Error::Storage)?;if (m.dev(),m.ino())!=(a.dev(),a.ino()){return Err(Error::Storage)}
 let until=std::time::Instant::now()+std::time::Duration::from_secs(2);
 loop{
  if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0{
   let guard=StateLock(f);let live=fs::symlink_metadata(&path).map_err(|_|Error::Storage)?;
   if !live.is_file()||live.uid()!=uid()||live.nlink()!=1||live.mode()&0o7777!=0o600||(live.dev(),live.ino())!=(a.dev(),a.ino()){return Err(Error::Storage)}return Ok(guard)
  }
  let e=std::io::Error::last_os_error();if !matches!(e.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::Interrupted)||std::time::Instant::now()>=until{return Err(Error::Storage)}
  std::thread::sleep(std::time::Duration::from_millis(20));
 }
}
fn open_db(path:&Path)->Result<Connection>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600||path.canonicalize().map_err(|_|Error::Storage)?!=path{return Err(Error::Storage)}
 let conn=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|_|Error::Storage)?;
 conn.busy_timeout(std::time::Duration::from_secs(2)).map_err(|_|Error::Storage)?;Ok(conn)
}
pub struct PublisherState{pub key:Ed25519KeyPair,conn:Connection,_lock:StateLock}
impl PublisherState{
 pub fn initialize(dir:&Path,doc:&str,server:&str)->Result<String>{
  crate::tunnel_discovery::bytes::<32>(server)?;create_state_dir(dir)?;
  let pkcs=Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_|Error::Storage)?;
  new_private(&dir.join("discovery-key.pk8"),pkcs.as_ref())?;let key=Ed25519KeyPair::from_pkcs8(pkcs.as_ref()).map_err(|_|Error::Storage)?;
  let pin=crate::tunnel_discovery::public_key(&key);new_private(&dir.join("lock"),b"")?;let db=dir.join("publisher.sqlite");new_private(&db,b"")?;let c=open_db(&db)?;
  c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL,server TEXT NOT NULL,doc TEXT NOT NULL,generation INTEGER NOT NULL,clock INTEGER NOT NULL,revoked INTEGER NOT NULL,published INTEGER NOT NULL,published_digest TEXT NOT NULL); CREATE TABLE pending_record(singleton INTEGER PRIMARY KEY CHECK(singleton=1),record TEXT NOT NULL);").map_err(|_|Error::Storage)?;
  c.execute("INSERT INTO state VALUES(1,?1,?2,?3,0,0,0,0,'')",params![pin,server,doc]).map_err(|_|Error::Storage)?;drop(c);sync_dir(dir)?;Ok(pin)
 }
 pub fn open(dir:&Path,doc:&str,server:&str)->Result<Self>{
  let lock=state_lock(dir)?;let key=Ed25519KeyPair::from_pkcs8(&read_private(&dir.join("discovery-key.pk8"),4096)?).map_err(|_|Error::Storage)?;
  let c=open_db(&dir.join("publisher.sqlite"))?;
  let(owner,stored_server,stored_doc):(String,String,String)=c.query_row("SELECT owner,server,doc FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|Error::Storage)?;
  if owner!=crate::tunnel_discovery::public_key(&key)||stored_server!=server||stored_doc!=doc{return Err(Error::Storage)}
  c.execute_batch("CREATE TABLE IF NOT EXISTS pending_record(singleton INTEGER PRIMARY KEY CHECK(singleton=1),record TEXT NOT NULL);").map_err(|_|Error::Storage)?;Ok(Self{key,conn:c,_lock:lock})
 }
 pub fn generation(&self)->Result<u64>{self.conn.query_row("SELECT generation FROM state WHERE singleton=1",[],|r|r.get(0)).map_err(|_|Error::Storage)}
 pub fn revoked(&self)->Result<bool>{self.conn.query_row("SELECT revoked FROM state WHERE singleton=1",[],|r|r.get(0)).map_err(|_|Error::Storage)}
 /// Confirm exact readback and reject a document rollback or unexpected
 /// reset. A crash after remote success can adopt only a previously issued
 /// generation, authenticated by the caller before this check.
 pub fn observe_remote(&mut self,record:Option<&SignedRecord>)->Result<()>{
  let t=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Storage)?;
  let(g,p,d):(u64,u64,String)=t.query_row("SELECT generation,published,published_digest FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|Error::Storage)?;
  if let Some(record)=record{let n=record.record.generation;let h=record.digest()?;
   if n>g||n<p||(n==p&&h!=d){return Err(Error::Rollback)}
   let pending:Option<String>=t.query_row("SELECT record FROM pending_record WHERE singleton=1",[],|r|r.get(0)).optional().map_err(|_|Error::Storage)?;
   if let Some(raw)=pending{let expected=SignedRecord::parse(&raw)?;if expected.record.generation==n{if expected!=*record{return Err(Error::Rollback)}t.execute("DELETE FROM pending_record WHERE singleton=1",[]).map_err(|_|Error::Storage)?;}}
   t.execute("UPDATE state SET published=?1,published_digest=?2 WHERE singleton=1",params![n,h]).map_err(|_|Error::Storage)?;
  }else if p>0{return Err(Error::Rollback)}
  t.commit().map_err(|_|Error::Storage)?;Ok(())
 }
 /// Transactionally persist the exact signed intent with generation and
 /// sticky revocation. No process crash can lose a committed revocation.
 pub fn prepare_record(&mut self,now:u64,epoch:&str,server:&str,origin:Option<&str>,revoke:bool)->Result<SignedRecord>{
  let t=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Storage)?;
  let(g,clock,revoked,stored_server):(u64,u64,bool,String)=t.query_row("SELECT generation,clock,revoked,server FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|Error::Storage)?;
  if revoked||now<clock||server!=stored_server{return Err(Error::Rollback)}let n=g.checked_add(1).filter(|n|*n<=i64::MAX as u64).ok_or(Error::Storage)?;
  let record=match(origin,revoke){(_,true)=>Record::revoked(n,epoch.into(),now,server.into())?,(Some(url),false)=>Record::available(n,epoch.into(),now,url.into(),server.into())?,(None,false)=>Record::unavailable(n,epoch.into(),now,server.into())?};
  let signed=SignedRecord::sign(record,&self.key)?;let raw=serde_json::to_string(&signed).map_err(|_|Error::Invalid)?;
  t.execute("UPDATE state SET generation=?1,clock=?2,revoked=?3 WHERE singleton=1",params![n,now,revoke]).map_err(|_|Error::Storage)?;
  t.execute("INSERT INTO pending_record VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET record=excluded.record",[raw]).map_err(|_|Error::Storage)?;
  t.commit().map_err(|_|Error::Storage)?;Ok(signed)
 }
 pub fn pending(&self)->Result<Option<SignedRecord>>{
  let raw:Option<String>=self.conn.query_row("SELECT record FROM pending_record WHERE singleton=1",[],|r|r.get(0)).optional().map_err(|_|Error::Storage)?;
  let Some(raw)=raw else{return Ok(None)};let record=SignedRecord::parse(&raw)?;
  let server:String=self.conn.query_row("SELECT server FROM state WHERE singleton=1",[],|r|r.get(0)).map_err(|_|Error::Storage)?;
  record.verify_signature(&crate::tunnel_discovery::public_key(&self.key),&server)?;
  if record.record.generation!=self.generation()?||record.record.revoked!=self.revoked()?{return Err(Error::Storage)}Ok(Some(record))
 }
 pub fn next(&mut self,now:u64,revoke:bool)->Result<u64>{
  let t=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Storage)?;
  let(g,clock,revoked):(u64,u64,bool)=t.query_row("SELECT generation,clock,revoked FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|Error::Storage)?;
  if revoked||now<clock{return Err(Error::Rollback)}let n=g.checked_add(1).filter(|n|*n<=i64::MAX as u64).ok_or(Error::Storage)?;
  t.execute("UPDATE state SET generation=?1,clock=?2,revoked=?3 WHERE singleton=1",params![n,now,revoke]).map_err(|_|Error::Storage)?;t.commit().map_err(|_|Error::Storage)?;Ok(n)
 }
}
pub struct VerifierState{conn:Connection,_lock:StateLock,owner:String,server:String}
impl VerifierState{
 pub fn initialize(dir:&Path,owner:&str,server:&str)->Result<()>{
  crate::tunnel_discovery::bytes::<32>(owner)?;crate::tunnel_discovery::bytes::<32>(server)?;create_state_dir(dir)?;
  new_private(&dir.join("lock"),b"")?;let db=dir.join("verifier.sqlite");new_private(&db,b"")?;let c=open_db(&db)?;
  c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL,server TEXT NOT NULL,generation INTEGER NOT NULL,digest TEXT NOT NULL,clock INTEGER NOT NULL,revoked INTEGER NOT NULL);").map_err(|_|Error::Storage)?;
  c.execute("INSERT INTO state VALUES(1,?1,?2,0,'',0,0)",params![owner,server]).map_err(|_|Error::Storage)?;drop(c);sync_dir(dir)
 }
 pub fn open(dir:&Path)->Result<Self>{
  let lock=state_lock(dir)?;let c=open_db(&dir.join("verifier.sqlite"))?;
  let(owner,server):(String,String)=c.query_row("SELECT owner,server FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|Error::Storage)?;
  crate::tunnel_discovery::bytes::<32>(&owner)?;crate::tunnel_discovery::bytes::<32>(&server)?;Ok(Self{conn:c,_lock:lock,owner,server})
 }
 pub fn verify_and_persist(&mut self,record:&SignedRecord,now:u64)->Result<Option<String>>{
  let t=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Storage)?;
  let old:HighWater=t.query_row("SELECT generation,digest,clock,revoked FROM state WHERE singleton=1",[],|r|Ok(HighWater{generation:r.get(0)?,digest:r.get(1)?,clock:r.get(2)?,revoked:r.get(3)?})).map_err(|_|Error::Storage)?;
  let next=old.check(record,&self.owner,&self.server,now)?;
  t.execute("UPDATE state SET generation=?1,digest=?2,clock=?3,revoked=?4 WHERE singleton=1",params![next.generation,next.digest,next.clock,next.revoked]).map_err(|_|Error::Storage)?;t.commit().map_err(|_|Error::Storage)?;
  Ok(record.record.origin.clone())
 }
}
#[cfg(test)]mod tests{
 use super::*;use crate::tunnel_discovery::{Record,SignedRecord,public_key};
 #[test]fn state_lock_waits_for_owner_release_without_duplicate_owner(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-lock-{}",std::process::id()));DirBuilder::new().mode(0o700).create(&root).unwrap();new_private(&root.join("lock"),b"").unwrap();
  let a=state_lock(&root).unwrap();let path=root.clone();let entered=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));let b=entered.clone();
  let child=std::thread::spawn(move||{let _g=state_lock(&path).unwrap();b.store(true,std::sync::atomic::Ordering::SeqCst);});
  std::thread::sleep(std::time::Duration::from_millis(50));assert!(!entered.load(std::sync::atomic::Ordering::SeqCst));drop(a);child.join().unwrap();assert!(entered.load(std::sync::atomic::Ordering::SeqCst));fs::remove_dir_all(root).unwrap();
 }
 #[test]fn sticky_revocation_and_pending_intent_survive_restart(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-pending-{}",std::process::id()));DirBuilder::new().mode(0o700).create(&root).unwrap();
  let server=public_key(&Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap());let dir=root.join("publish");
  PublisherState::initialize(&dir,"fixture",&server).unwrap();let mut p=PublisherState::open(&dir,"fixture",&server).unwrap();
  let a=p.prepare_record(100,&"11".repeat(16),&server,Some("https://good-test.trycloudflare.com"),false).unwrap();assert_eq!(p.pending().unwrap(),Some(a.clone()));
  p.observe_remote(Some(&a)).unwrap();assert!(p.pending().unwrap().is_none());
  let revoked=p.prepare_record(101,&"22".repeat(16),&server,None,true).unwrap();drop(p);
  let mut p=PublisherState::open(&dir,"fixture",&server).unwrap();assert!(p.revoked().unwrap());assert_eq!(p.pending().unwrap(),Some(revoked.clone()));
  assert!(p.prepare_record(102,&"33".repeat(16),&server,Some("https://another-test.trycloudflare.com"),false).is_err());
  p.observe_remote(Some(&revoked)).unwrap();assert!(p.pending().unwrap().is_none());assert!(p.revoked().unwrap());drop(p);fs::remove_dir_all(root).unwrap();
 }
 #[test]fn durable_generation_and_verifier_reject_replay_across_restart(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("eclipse-tunnel-journal-{}",std::process::id()));DirBuilder::new().mode(0o700).create(&root).unwrap();
  let server=public_key(&Ed25519KeyPair::from_seed_unchecked(&[8;32]).unwrap());let publisher=root.join("publish");let verifier=root.join("verify");
  let owner=PublisherState::initialize(&publisher,"fixture",&server).unwrap();VerifierState::initialize(&verifier,&owner,&server).unwrap();
  let mut p=PublisherState::open(&publisher,"fixture",&server).unwrap();let g=p.next(100,false).unwrap();let a=SignedRecord::sign(Record::available(g,"00".repeat(16),100,"https://good-test.trycloudflare.com".into(),server.clone()).unwrap(),&p.key).unwrap();drop(p);
  let mut p=PublisherState::open(&publisher,"fixture",&server).unwrap();assert_eq!(p.next(101,false).unwrap(),2);assert_eq!(p.next(90,false).unwrap_err(),Error::Rollback);let b=SignedRecord::sign(Record::unavailable(2,"11".repeat(16),101,server.clone()).unwrap(),&p.key).unwrap();drop(p);
  let mut v=VerifierState::open(&verifier).unwrap();assert!(v.verify_and_persist(&a,101).unwrap().is_some());assert_eq!(v.verify_and_persist(&b,102).unwrap(),None);drop(v);
  let mut v=VerifierState::open(&verifier).unwrap();assert_eq!(v.verify_and_persist(&a,103).unwrap_err(),Error::Rollback);drop(v);fs::remove_dir_all(&root).unwrap();
 }
}
