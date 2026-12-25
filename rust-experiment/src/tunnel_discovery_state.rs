//! Private owner-local journal; no remote state is treated as a trust root.
use crate::tunnel_discovery::{Error,Result,HighWater,SignedRecord};
use ring::signature::Ed25519KeyPair;
use rusqlite::{params,Connection,OpenFlags,TransactionBehavior};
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
fn state_lock(dir:&Path)->Result<File>{
 private_dir(dir)?;let path=dir.join("lock");let m=fs::symlink_metadata(&path).map_err(|_|Error::Storage)?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600{return Err(Error::Storage)}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|_|Error::Storage)?;
 let a=f.metadata().map_err(|_|Error::Storage)?;if (m.dev(),m.ino())!=(a.dev(),a.ino())||unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(Error::Storage)}Ok(f)
}
fn open_db(path:&Path)->Result<Connection>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600||path.canonicalize().map_err(|_|Error::Storage)?!=path{return Err(Error::Storage)}
 let conn=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|_|Error::Storage)?;
 conn.busy_timeout(std::time::Duration::from_secs(2)).map_err(|_|Error::Storage)?;Ok(conn)
}
pub struct PublisherState{pub key:Ed25519KeyPair,conn:Connection,_lock:File}
impl PublisherState{
 pub fn initialize(dir:&Path,doc:&str,server:&str)->Result<String>{
  crate::tunnel_discovery::bytes::<32>(server)?;create_state_dir(dir)?;
  let pkcs=Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_|Error::Storage)?;
  new_private(&dir.join("discovery-key.pk8"),pkcs.as_ref())?;let key=Ed25519KeyPair::from_pkcs8(pkcs.as_ref()).map_err(|_|Error::Storage)?;
  let pin=crate::tunnel_discovery::public_key(&key);new_private(&dir.join("lock"),b"")?;let db=dir.join("publisher.sqlite");new_private(&db,b"")?;let c=open_db(&db)?;
  c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),owner TEXT NOT NULL,server TEXT NOT NULL,doc TEXT NOT NULL,generation INTEGER NOT NULL,clock INTEGER NOT NULL,revoked INTEGER NOT NULL,published INTEGER NOT NULL,published_digest TEXT NOT NULL);").map_err(|_|Error::Storage)?;
  c.execute("INSERT INTO state VALUES(1,?1,?2,?3,0,0,0,0,'')",params![pin,server,doc]).map_err(|_|Error::Storage)?;drop(c);sync_dir(dir)?;Ok(pin)
 }
 pub fn open(dir:&Path,doc:&str,server:&str)->Result<Self>{
  let lock=state_lock(dir)?;let key=Ed25519KeyPair::from_pkcs8(&read_private(&dir.join("discovery-key.pk8"),4096)?).map_err(|_|Error::Storage)?;
  let c=open_db(&dir.join("publisher.sqlite"))?;
  let(owner,stored_server,stored_doc):(String,String,String)=c.query_row("SELECT owner,server,doc FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|Error::Storage)?;
  if owner!=crate::tunnel_discovery::public_key(&key)||stored_server!=server||stored_doc!=doc{return Err(Error::Storage)}Ok(Self{key,conn:c,_lock:lock})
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
   t.execute("UPDATE state SET published=?1,published_digest=?2 WHERE singleton=1",params![n,h]).map_err(|_|Error::Storage)?;
  }else if p>0{return Err(Error::Rollback)}
  t.commit().map_err(|_|Error::Storage)?;Ok(())
 }
 pub fn next(&mut self,now:u64,revoke:bool)->Result<u64>{
  let t=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Storage)?;
  let(g,clock,revoked):(u64,u64,bool)=t.query_row("SELECT generation,clock,revoked FROM state WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|Error::Storage)?;
  if revoked||now<clock{return Err(Error::Rollback)}let n=g.checked_add(1).filter(|n|*n<=i64::MAX as u64).ok_or(Error::Storage)?;
  t.execute("UPDATE state SET generation=?1,clock=?2,revoked=?3 WHERE singleton=1",params![n,now,revoke]).map_err(|_|Error::Storage)?;t.commit().map_err(|_|Error::Storage)?;Ok(n)
 }
}
pub struct VerifierState{conn:Connection,_lock:File,owner:String,server:String}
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
