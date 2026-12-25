//! Stage14 production singleton **foundation**, not a cutover or launcher.
//! Cooperative Linux flock protection over exact already-existing Python
//! watcher/supervisor lock inodes. No process scans, signals, service restart,
//! lock creation/deletion, state migration, or remote approvals in this module.
#![cfg(target_os="linux")]
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,ErrorKind},os::unix::{fs::{MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf}};
const PRODUCTION_STATE:&str="/root/.local/state/eclipse-chat-bridge";
const MAX_AGE_SECS:u64=10;
const REVIEW_MAX_TTL_SECS:u64=300;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Scope,InvalidReview,DrainRequired,Stale,Replaced,Missing,SupervisorBusy,WatcherBusy,Storage}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Inode{pub dev:u64,pub ino:u64,pub uid:u32,pub mode:u32}
#[derive(Debug,Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LockSet{pub directory:Inode,pub supervisor:Inode,pub watcher:Inode,pub canonical_path_sha256:String}
/// Independently observed by trusted local preflight, never Docs. A zero count
/// without the explicit completeness and freeze flags is insufficient.
#[derive(Debug,Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DrainObservation{
 pub observed_at:u64,pub boot_identity_sha256:String,pub snapshot_sha256:String,
 pub python_watchers:u32,pub python_supervisors:u32,pub python_workers:u32,
 pub active_jobs:u64,pub in_flight_deliveries:u64,pub restart_sources_disabled:bool,
 pub process_inspection_complete:bool,pub queue_snapshot_consistent:bool,
}
/// Local reviewed exact preflight identity. Hash is a checksum, not consent:
/// callers must obtain the reviewed digest from independent owner authorization.
#[derive(Debug,Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReviewBinding{
 pub locks:LockSet,pub boot_identity_sha256:String,pub snapshot_sha256:String,
 pub issued_at:u64,pub expires_at:u64,
}
impl ReviewBinding{
 pub fn digest(&self)->Result<String>{Ok(hash(&serde_json::to_vec(self).map_err(|_|Error::InvalidReview)?))}
 fn verified(&self,reviewed_digest:&str,now:u64)->Result<()>{
  if !digest(reviewed_digest)||self.digest()?!=reviewed_digest||!digest(&self.boot_identity_sha256)||!digest(&self.snapshot_sha256)||
   self.issued_at>now||now>=self.expires_at||self.expires_at.saturating_sub(self.issued_at)>REVIEW_MAX_TTL_SECS||
   !digest(&self.locks.canonical_path_sha256){return Err(Error::InvalidReview)}Ok(())
 }
}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn digest(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn owner()->u32{unsafe{libc::geteuid()}}
fn inode(m:&fs::Metadata)->Inode{Inode{dev:m.dev(),ino:m.ino(),uid:m.uid(),mode:m.mode()&0o7777}}
fn root_identity(root:&Path)->Result<Inode>{
 let m=fs::symlink_metadata(root).map_err(|e|if e.kind()==ErrorKind::NotFound{Error::Missing}else{Error::Scope})?;
 if !root.is_absolute()||!m.is_dir()||m.uid()!=owner()||m.mode()&0o7777!=0o700||
 root.canonicalize().map_err(|_|Error::Scope)?!=root{return Err(Error::Scope)}
 Ok(inode(&m))
}
fn lock_inode(m:&fs::Metadata)->Result<Inode>{
 // Python watcher opens a+ with umask-derived read permissions. 0644 is
 // acceptable only behind the verified owner-only 0700 directory. Never
 // accept writable group/world bits, exec/setid bits, symlink or hard link.
 if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||!matches!(m.mode()&0o7777,0o600|0o640|0o644){return Err(Error::Scope)}
 Ok(inode(m))
}
fn lock_path(root:&Path,name:&str)->PathBuf{root.join(name)}
fn lock_identity(path:&Path)->Result<Inode>{
 let m=fs::symlink_metadata(path).map_err(|e|if e.kind()==ErrorKind::NotFound{Error::Missing}else{Error::Scope})?;
 lock_inode(&m)
}
fn inspect_at(root:&Path)->Result<LockSet>{
 let d=root_identity(root)?;
 let supervisor=lock_identity(&lock_path(root,"supervisor.lock"))?;
 let watcher=lock_identity(&lock_path(root,"watch.lock"))?;
 if supervisor==watcher||d!=root_identity(root)?{return Err(Error::Scope)}
 Ok(LockSet{directory:d,supervisor,watcher,canonical_path_sha256:hash(root.as_os_str().as_encoded_bytes())})
}
/// Read-only local preflight helper. Does not open either lock for writing
/// and does not acquire locks. Actual production caller not wired in Stage14.
pub fn inspect_production()->Result<LockSet>{inspect_at(Path::new(PRODUCTION_STATE))}
fn compare(root:&Path,expected:&LockSet)->Result<()>{
 if &inspect_at(root)?!=expected{return Err(Error::Replaced)}Ok(())
}
fn checked_open(root:&Path,name:&str,expected:Inode)->Result<File>{
 let path=lock_path(root,name);
 if lock_identity(&path)?!=expected{return Err(Error::Replaced)}
 // No create/no truncate: Python must have provisioned these exact files.
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
 .open(&path).map_err(|e|if e.kind()==ErrorKind::NotFound{Error::Missing}else{Error::Storage})?;
 if lock_inode(&f.metadata().map_err(|_|Error::Storage)?)?!=expected||lock_identity(&path)?!=expected{return Err(Error::Replaced)}
 Ok(f)
}
fn try_lock(f:&File,busy:Error)->Result<()>{
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0{return Ok(())}
 Err(if io::Error::last_os_error().kind()==ErrorKind::WouldBlock{busy}else{Error::Storage})
}
fn validate_drain(b:&ReviewBinding,o:&DrainObservation,now:u64)->Result<()>{
 if o.observed_at<b.issued_at||o.observed_at>now||now-o.observed_at>MAX_AGE_SECS{return Err(Error::Stale)}
 if o.boot_identity_sha256!=b.boot_identity_sha256||o.snapshot_sha256!=b.snapshot_sha256{return Err(Error::InvalidReview)}
 if !o.process_inspection_complete||!o.restart_sources_disabled||!o.queue_snapshot_consistent||o.python_watchers!=0||
   o.python_supervisors!=0||o.python_workers!=0||o.active_jobs!=0||o.in_flight_deliveries!=0{return Err(Error::DrainRequired)}
 Ok(())
}
/// Lifetime ownership of both cooperative locks. Drop/crash releases flock;
/// caller must stop intake and drain Rust workers before normal release.
/// No method starts, stops or signals a process.
pub struct Interlock{
 root:PathBuf,expected:LockSet,
 // Keep both descriptors private, uncloneable and non-inheritable.
 supervisor:File,watcher:File,
}
impl Interlock{
 /// Retain existing audited lock descriptions only for the exact
 /// retirement callback. No new locks or generic child authority.
 pub(crate) fn clone_v3_retirement_locks(&self)->Result<(File,File)>{self.assert_production_intact()?;Ok((self.supervisor.try_clone().map_err(|_|Error::Storage)?,self.watcher.try_clone().map_err(|_|Error::Storage)?))}
 /// Acquire in Python's supervisor->watcher ordering; no blocking wait.
 /// The verifier is trusted local process/queue inspection, not a remote
 /// callback. It must scan current process identities and confirm disabled
 /// restart paths plus pinned queue snapshot, both before AND after locking.
 /// Merely fabricating a struct is not proof. A separate owner-approved
 /// release controller must supply the actual verifier; no launcher here.
 pub fn acquire_production<V>(binding:&ReviewBinding,reviewed_digest:&str,mut verify:V)->Result<Self>
 where V:FnMut()->Result<DrainObservation>{
  acquire_at(Path::new(PRODUCTION_STATE),binding,reviewed_digest,||crate::approved_runner::unix_now().map_err(|_|Error::Stale),&mut verify)
 }
 /// Call before every new Rust admission wave. If lock paths/inodes changed,
 /// fail closed and drain; do not reopen automatically or recreate locks.
 /// Strictly actual production lock root; a synthetic fixture guard cannot authorize native mutation.
 pub fn assert_production_intact(&self)->Result<()>{if self.root!=Path::new(PRODUCTION_STATE){return Err(Error::Scope)}self.assert_intact()}
 pub fn assert_intact(&self)->Result<()>{
  compare(&self.root,&self.expected)?;
  if lock_inode(&self.supervisor.metadata().map_err(|_|Error::Storage)?)?!=self.expected.supervisor||
     lock_inode(&self.watcher.metadata().map_err(|_|Error::Storage)?)?!=self.expected.watcher{return Err(Error::Replaced)}
  Ok(())
 }
}
fn acquire_at<C,V>(root:&Path,binding:&ReviewBinding,reviewed_digest:&str,mut clock:C,verify:&mut V)->Result<Interlock>
where C:FnMut()->Result<u64>,V:FnMut()->Result<DrainObservation>{
 let t=clock()?;binding.verified(reviewed_digest,t)?;
 compare(root,&binding.locks)?;
 let before=verify()?;let t1=clock()?;
 if t1<t{return Err(Error::Stale)}
 binding.verified(reviewed_digest,t1)?;validate_drain(binding,&before,t1)?;
 compare(root,&binding.locks)?;
 let supervisor=checked_open(root,"supervisor.lock",binding.locks.supervisor)?;
 try_lock(&supervisor,Error::SupervisorBusy)?;
 // Any failure below drops supervisor and watcher descriptors automatically.
 compare(root,&binding.locks)?;
 let watcher=checked_open(root,"watch.lock",binding.locks.watcher)?;
 try_lock(&watcher,Error::WatcherBusy)?;
 let guard=Interlock{root:root.into(),expected:binding.locks.clone(),supervisor,watcher};
 guard.assert_intact()?;
 let after=verify()?;let t2=clock()?;
 if t2<t1||after.observed_at<before.observed_at{return Err(Error::Stale)}
 binding.verified(reviewed_digest,t2)?;validate_drain(binding,&after,t2)?;
 guard.assert_intact()?;Ok(guard)
}
#[cfg(test)]mod tests{
 use super::*;
 use std::{os::unix::fs::{DirBuilderExt,PermissionsExt},sync::{Arc,Barrier,atomic::{AtomicUsize,Ordering}},time::{SystemTime,UNIX_EPOCH}};
 struct Fixture{root:PathBuf,binding:ReviewBinding}
 impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.root);}}
 fn fixture()->Fixture{
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage14-lock-fixture-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  for name in ["watch.lock","supervisor.lock"]{OpenOptions::new().create_new(true).write(true).mode(0o600).open(root.join(name)).unwrap();}
  // Exact Python a+ umask-style watch mode behind private directory.
  fs::set_permissions(root.join("watch.lock"),fs::Permissions::from_mode(0o644)).unwrap();
  let binding=ReviewBinding{locks:inspect_at(&root).unwrap(),boot_identity_sha256:"a".repeat(64),snapshot_sha256:"b".repeat(64),issued_at:100,expires_at:200};
  Fixture{root,binding}
 }
 fn obs()->DrainObservation{DrainObservation{observed_at:101,boot_identity_sha256:"a".repeat(64),snapshot_sha256:"b".repeat(64),python_watchers:0,python_supervisors:0,python_workers:0,active_jobs:0,in_flight_deliveries:0,restart_sources_disabled:true,process_inspection_complete:true,queue_snapshot_consistent:true}}
 fn acquire(f:&Fixture)->Result<Interlock>{acquire_at(&f.root,&f.binding,&f.binding.digest().unwrap(),||Ok(102),&mut||Ok(obs()))}
 fn hold(f:&Fixture,name:&str)->File{let v=OpenOptions::new().read(true).write(true).open(f.root.join(name)).unwrap();try_lock(&v,Error::Storage).unwrap();v}
 #[test]fn synthetic_guard_cannot_authorize_actual_native_mutation(){
  let f=fixture();let guard=acquire(&f).unwrap();assert!(guard.assert_intact().is_ok());assert_eq!(guard.assert_production_intact(),Err(Error::Scope));
 }
 #[test]fn supervisor_first_and_no_partial_watcher_lock(){
  let f=fixture();let existing=hold(&f,"supervisor.lock");
  assert!(matches!(acquire(&f),Err(Error::SupervisorBusy)));
  // A watcher is still free, proving failed supervisor admission didn't acquire it.
  let watcher=hold(&f,"watch.lock");drop(watcher);drop(existing);
  assert!(acquire(&f).is_ok());
 }
 #[test]fn watcher_busy_releases_supervisor_and_preserves_existing_owner(){
  let f=fixture();let existing=hold(&f,"watch.lock");
  assert!(matches!(acquire(&f),Err(Error::WatcherBusy)));
  let supervisor=hold(&f,"supervisor.lock");drop(supervisor);
  let still_busy=OpenOptions::new().read(true).write(true).open(f.root.join("watch.lock")).unwrap();
  assert!(matches!(try_lock(&still_busy,Error::WatcherBusy),Err(Error::WatcherBusy)));
  drop(existing);assert!(acquire(&f).is_ok());
 }
 #[test]fn concurrent_process_style_launch_only_one_owns_both(){
  let f=fixture();let barrier=Arc::new(Barrier::new(8));let after=Arc::new(Barrier::new(8));let wins=AtomicUsize::new(0);
  std::thread::scope(|scope|{for _ in 0..8{let f=&f;let b=barrier.clone();let after=after.clone();let w=&wins;
   scope.spawn(move||{b.wait();let result=acquire(f);if let Ok(ref guard)=result{guard.assert_intact().unwrap();w.fetch_add(1,Ordering::SeqCst);}else{assert!(matches!(result,Err(Error::SupervisorBusy)));}
      after.wait();drop(result);});
  }});assert_eq!(wins.load(Ordering::SeqCst),1);
  assert!(acquire(&f).is_ok());
 }
 #[test]fn prior_or_post_drain_failure_releases_both(){
  let f=fixture();let mut count=0;
  let denied=acquire_at(&f.root,&f.binding,&f.binding.digest().unwrap(),||Ok(102),&mut||{count+=1;let mut o=obs();if count==2{o.python_workers=1}Ok(o)});
  assert!(matches!(denied,Err(Error::DrainRequired)));assert_eq!(count,2);
  let s=hold(&f,"supervisor.lock");let w=hold(&f,"watch.lock");drop(s);drop(w);
  let denied=acquire_at(&f.root,&f.binding,&f.binding.digest().unwrap(),||Ok(102),&mut||{let mut o=obs();o.restart_sources_disabled=false;Ok(o)});
  assert!(matches!(denied,Err(Error::DrainRequired)));
  assert!(acquire(&f).is_ok());
 }
 #[test]fn stale_wrong_digest_and_rollback_clock_refused(){
  let f=fixture();
  assert!(matches!(acquire_at(&f.root,&f.binding,&"0".repeat(64),||Ok(102),&mut||panic!("invalid digest")),Err(Error::InvalidReview)));
  assert!(matches!(acquire_at(&f.root,&f.binding,&f.binding.digest().unwrap(),||Ok(115),&mut||Ok(obs())),Err(Error::Stale)));
  let mut times=[102,102,101].into_iter();
  assert!(matches!(acquire_at(&f.root,&f.binding,&f.binding.digest().unwrap(),||Ok(times.next().unwrap()),&mut||Ok(obs())),Err(Error::Stale)));
  assert!(acquire(&f).is_ok());
 }
 #[test]fn missing_replaced_symlink_or_unsafe_mode_never_created_or_adopted(){
  let f=fixture();let p=f.root.join("watch.lock");fs::rename(&p,f.root.join("old-watch.lock")).unwrap();
  assert!(matches!(acquire(&f),Err(Error::Missing)));assert!(!p.exists());
  std::os::unix::fs::symlink(f.root.join("old-watch.lock"),&p).unwrap();
  assert!(matches!(acquire(&f),Err(Error::Scope)));fs::remove_file(&p).unwrap();
  OpenOptions::new().create_new(true).write(true).mode(0o600).open(&p).unwrap();
  assert!(matches!(acquire(&f),Err(Error::Replaced)));
  fs::set_permissions(&p,fs::Permissions::from_mode(0o666)).unwrap();
  assert!(matches!(acquire(&f),Err(Error::Scope)));
 }
 #[test]fn postlock_replacement_detected_and_guard_holds_exact_inode(){
  let f=fixture();let guard=acquire(&f).unwrap();let p=f.root.join("watch.lock");
  fs::rename(&p,f.root.join("old-watch.lock")).unwrap();OpenOptions::new().create_new(true).write(true).mode(0o600).open(&p).unwrap();
  assert!(matches!(guard.assert_intact(),Err(Error::Replaced)));
  // It never adopts replacement inode; original remains locked until drop.
  let old=OpenOptions::new().read(true).write(true).open(f.root.join("old-watch.lock")).unwrap();
  assert!(matches!(try_lock(&old,Error::WatcherBusy),Err(Error::WatcherBusy)));
  drop(guard);try_lock(&old,Error::WatcherBusy).unwrap();
 }
}
