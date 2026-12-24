//! Explicit local offline rollback-preparation. Never installs a marker into
//! the running legacy state, kills processes, starts services or reads auth.
#![cfg(target_os="linux")]
use crate::{global_admission::{HistoryBinding,Scope},production_controller::WorkerPaths,production_review::LocalReviewRoutes,production_dispatch::VerifiedProductionReceipt,rollback_guard};
use rusqlite::{Connection,OpenFlags};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::{ffi::CString,fs::{self,File,OpenOptions},io::{self,BufRead,IsTerminal,Read,Write,ErrorKind},os::{unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},ffi::OsStrExt}},path::{Path,PathBuf},time::{Duration,Instant}};
const MAX_BYTES:u64=128*1024*1024;
const PREFIX:&str="rust-stage-rollback-preparation-";
const PRODUCTION_STATE:&str="/root/.local/state/eclipse-chat-bridge";
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Changed,Schema,NotDrained,Storage,Capacity,Confirmation,Union}
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Schema}}
#[derive(Debug,Clone,Serialize)]pub struct Plan{worker_root:PathBuf,destination:PathBuf,scope_epoch:String,route_digest:String,history_sha:String,native_sha:String}
/// Local physical operator confirmation, not a remotely supplied consent.
/// It attests external drain checks; this module independently verifies the
/// gate has zero RUNNING/lease rows and bytes are unchanged.
pub struct Confirmation{digest:String,when:Instant}
#[derive(Debug,Serialize)]pub struct Prepared{pub summary:rollback_guard::Summary,pub ledger_sha256:String,pub marker_sha256:String,pub snapshot_sha256:String}
#[derive(Serialize)]struct Marker<'a>{version:u32,ledger:&'a str,sha256:&'a str}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn digest(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn owner()->u32{unsafe{libc::geteuid()}}
fn private_dir(p:&Path)->Result<fs::Metadata>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=p||!m.is_dir()||m.uid()!=owner()||m.mode()&0o7777!=0o700{return Err(Error::Scope)}Ok(m)
}
fn meta(p:&Path)->Result<fs::Metadata>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=owner()||m.mode()&0o7777!=0o600{return Err(Error::Scope)}
 if m.len()>MAX_BYTES{return Err(Error::Capacity)}Ok(m)
}
type Stamp=(u64,u64,u64,i64,i64,i64,i64);
fn stamp(m:&fs::Metadata)->Stamp{(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn sidecars(p:&Path)->Result<()>{for ext in ["-journal","-wal","-shm"]{let mut a=p.as_os_str().to_os_string();a.push(ext);match fs::symlink_metadata(PathBuf::from(a)){Err(e) if e.kind()==ErrorKind::NotFound=>{},_=>return Err(Error::Changed)}}Ok(())}
fn open_source(p:&Path)->Result<(File,Stamp)>{private_dir(p.parent().ok_or(Error::Scope)?)?;sidecars(p)?;let m=meta(p)?;let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(p).map_err(|_|Error::Changed)?;if stamp(&f.metadata().map_err(|_|Error::Changed)?)!=stamp(&m){return Err(Error::Changed)}Ok((f,stamp(&m)))}
fn read_hash(p:&Path,mut sink:Option<&mut File>)->Result<(String,Stamp)>{
 let (mut f,s)=open_source(p)?;let mut h=Sha256::new();let mut b=[0;65536];let mut n=0u64;
 loop{let k=f.read(&mut b).map_err(|_|Error::Changed)?;if k==0{break}n+=k as u64;if n>MAX_BYTES{return Err(Error::Capacity)}h.update(&b[..k]);if let Some(w)=sink.as_deref_mut(){w.write_all(&b[..k]).map_err(|_|Error::Storage)?}}
 if n!=s.2||stamp(&meta(p)?)!=s||stamp(&f.metadata().map_err(|_|Error::Changed)?)!=s{return Err(Error::Changed)}
 sidecars(p)?;Ok((format!("{:x}",h.finalize()),s))
}
fn new_private(p:&Path)->Result<File>{OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|Error::Storage)}
fn sync_dir(p:&Path)->Result<()>{File::open(p).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)}
fn mkdir(p:&Path)->Result<()>{fs::DirBuilder::new().mode(0o700).create(p).map_err(|_|Error::Storage)?;private_dir(p)?;Ok(())}
fn validate_destination(source:&Path,history:&Path,dst:&Path)->Result<()>{
 let parent=dst.parent().ok_or(Error::Scope)?;private_dir(parent)?;
 if !dst.is_absolute()||!dst.file_name().and_then(|n|n.to_str()).is_some_and(|s|s.starts_with(PREFIX))||
 dst.starts_with(source)||source.starts_with(dst)||dst.starts_with(history.parent().ok_or(Error::Scope)?)||history.starts_with(dst)||
 dst.starts_with(PRODUCTION_STATE)||Path::new(PRODUCTION_STATE).starts_with(dst){return Err(Error::Scope)}
 match fs::symlink_metadata(dst){Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),_=>Err(Error::Scope)}
}
impl Plan{
 pub fn new(worker_root:&Path,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,native_sha:&str,destination:&Path)->Result<Self>{
  private_dir(worker_root)?;
  let paths=WorkerPaths::under(worker_root).map_err(|_|Error::Scope)?;
  private_dir(&paths.gate)?;
  if scope.chatgpt_doc!=routes.doc_for(crate::protocol::Protocol::Chatgpt)||scope.gemini_doc!=routes.doc_for(crate::protocol::Protocol::Gemini)||!digest(native_sha){return Err(Error::Scope)}
  validate_destination(worker_root,&history.path,destination)?;
  Ok(Self{worker_root:worker_root.into(),destination:destination.into(),scope_epoch:scope.epoch.clone(),route_digest:routes.route_digest().into(),history_sha:history.sha256.clone(),native_sha:native_sha.into()})
 }
 pub fn digest(&self)->Result<String>{Ok(hash(&serde_json::to_vec(self).map_err(|_|Error::Confirmation)?))}
}
/// Human local attestation, independent of the user's previous service
/// approval. Never prints Doc IDs, request data, or results.
pub fn confirm_local_tty(plan:&Plan)->Result<Confirmation>{
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Confirmation)}
 let d=plan.digest()?;
 let mut out=io::stdout().lock();
 writeln!(out,"Offline rollback preparation only. Confirm ALL Rust/Python watchers, supervisors, workers and delivery operations are stopped; restart sources disabled; current gate snapshot SHA independently recorded. This does not install a marker or start Python.\nType exactly DRAINED {d} to prepare the hold-only fallback package.").and_then(|_|out.flush()).map_err(|_|Error::Confirmation)?;
 let mut line=String::new();io::stdin().lock().take(140).read_line(&mut line).map_err(|_|Error::Confirmation)?;
 if line.trim_end_matches(['\r','\n'])!=format!("DRAINED {d}"){return Err(Error::Confirmation)}
 Ok(Confirmation{digest:d,when:Instant::now()})
}
fn check_gate(gate_root:&Path,path:&Path,scope:&Scope,history:&HistoryBinding,routes:&LocalReviewRoutes)->Result<Connection>{
 let m=private_dir(gate_root)?;let marker=gate_root.join("identity");let mm=meta(&marker)?;
 if mm.len()>128||fs::read(&marker).map_err(|_|Error::Scope)?!=b"rust-global-admission-production-background-v1\n"{return Err(Error::Scope)}
 let root_digest=hash(format!("production-global-gate-v1\n{}\n{}\n{}",m.dev(),m.ino(),hash(gate_root.as_os_str().as_encoded_bytes())).as_bytes());
 let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
 c.busy_timeout(Duration::from_secs(2))?;
 c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA mmap_size=0; BEGIN DEFERRED;")?;
 if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?!=0x52414754||c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?!=2||
 c.query_row("PRAGMA quick_check(1)",[],|r|r.get::<_,String>(0))?!="ok"{return Err(Error::Schema)}
 let binding:(String,String,String,String,String)=c.query_row("SELECT epoch,chatgpt_doc,gemini_doc,history_path,history_sha FROM binding",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
 if c.query_row("SELECT count(*) FROM binding",[],|r|r.get::<_,i64>(0))?!=1||
 binding!=(scope.epoch.clone(),scope.chatgpt_doc.clone(),scope.gemini_doc.clone(),history.path.to_str().ok_or(Error::Scope)?.into(),history.sha256.clone()){return Err(Error::Schema)}
 let pb:(String,String)=c.query_row("SELECT route_digest,root_digest FROM production_gate",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
 if c.query_row("SELECT count(*) FROM production_gate",[],|r|r.get::<_,i64>(0))?!=1||pb!=(routes.route_digest().into(),root_digest){return Err(Error::Schema)}
 let running:i64=c.query_row("SELECT count(*) FROM requests WHERE state='RUNNING' OR lease_token IS NOT NULL OR worker IS NOT NULL OR lease_expires IS NOT NULL",[],|r|r.get(0))?;
 if running!=0{return Err(Error::NotDrained)}
 if c.query_row("SELECT count(*) FROM requests r LEFT JOIN production_grants p ON p.id=r.id WHERE r.grant_id IS NOT NULL AND p.id IS NULL",[],|r|r.get::<_,i64>(0))?!=0||
 c.query_row("SELECT count(*) FROM production_grants p LEFT JOIN requests r ON r.id=p.id WHERE r.id IS NULL OR r.grant_id IS NULL",[],|r|r.get::<_,i64>(0))?!=0{return Err(Error::Schema)}
 Ok(c)
}
fn publish_noreplace(src:&Path,dst:&Path)->Result<()>{
 // Atomic same-parent directory publish; fail closed if kernel/proot cannot
 // implement renameat2 RENAME_NOREPLACE. Never use overwrite-capable rename.
 let a=CString::new(src.as_os_str().as_bytes()).map_err(|_|Error::Scope)?;
 let b=CString::new(dst.as_os_str().as_bytes()).map_err(|_|Error::Scope)?;
 if unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),1u32)}!=0{return Err(Error::Storage)}Ok(())
}
/// Optional opaque production receipt witnesses (not caller-supplied hashes)
/// may mark matching terminal proofs verified. CLI deliberately supplies none.
pub fn prepare(plan:&Plan,confirmation:Confirmation,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,receipts:&[VerifiedProductionReceipt])->Result<Prepared>{
 if confirmation.digest!=plan.digest()?||confirmation.when.elapsed()>Duration::from_secs(60){return Err(Error::Confirmation)}
 let recomputed=Plan::new(&plan.worker_root,routes,scope,history,&plan.native_sha,&plan.destination)?;
 if recomputed.digest()?!=plan.digest()?{return Err(Error::Scope)}
 let paths=WorkerPaths::under(&plan.worker_root).map_err(|_|Error::Scope)?;
 let source=paths.gate.join("global.sqlite");
 let original=read_hash(&source,None)?;
 if original.0!=plan.native_sha{return Err(Error::Changed)}
 let gate=check_gate(&paths.gate,&source,scope,history,routes)?;
 let parent=plan.destination.parent().ok_or(Error::Scope)?;
 let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|Error::Storage)?;
 let tmp=parent.join(format!(".rollback-prepare-{:x}",u128::from_le_bytes(nonce)));mkdir(&tmp)?;
 let result=(||{
  let snapshot_dir=tmp.join("rust-stage-rollback-snapshot-production");mkdir(&snapshot_dir)?;
  let snapshot=snapshot_dir.join("global.sqlite");let mut w=new_private(&snapshot)?;
  let copied=read_hash(&source,Some(&mut w))?;
  if copied!=original{return Err(Error::Changed)}w.sync_all().map_err(|_|Error::Storage)?;drop(w);sync_dir(&snapshot_dir)?;
  let pinned=rollback_guard::PinnedGlobal::new(&snapshot,&plan.native_sha).map_err(|_|Error::Union)?;
  let union=tmp.join("rust-stage-rollback-union-production");
  let summary=rollback_guard::merge_with_production_evidence(scope,history,&pinned,&union,&[],receipts).map_err(|_|Error::Union)?;
  if !summary.all_hold||summary.runnable||summary.union_rows>100_000{return Err(Error::Union)}
  let ledger=union.join("rollback-tombstones.sqlite");let ledger_sha=read_hash(&ledger,None)?.0;
  let final_ledger=plan.destination.join("rust-stage-rollback-union-production/rollback-tombstones.sqlite");
  let marker=Marker{version:1,ledger:final_ledger.to_str().ok_or(Error::Scope)?,sha256:&ledger_sha};
  let raw=serde_json::to_vec(&marker).map_err(|_|Error::Storage)?;
  if raw.len()>4096{return Err(Error::Scope)}
  let mut file=new_private(&tmp.join("rollback-guard.json"))?;file.write_all(&raw).and_then(|_|file.sync_all()).map_err(|_|Error::Storage)?;drop(file);
  let prepared=Prepared{summary,ledger_sha256:ledger_sha,marker_sha256:hash(&raw),snapshot_sha256:plan.native_sha.clone()};
  let mut f=new_private(&tmp.join("summary.json"))?;f.write_all(&serde_json::to_vec(&prepared).map_err(|_|Error::Storage)?).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;drop(f);
  // Recheck source under same consistent read transaction; no writer mutation
  // or transient journal tolerated. Caller must keep services stopped.
  if read_hash(&source,None)?!=original{return Err(Error::Changed)}
  gate.execute_batch("COMMIT")?;sync_dir(&tmp)?;publish_noreplace(&tmp,&plan.destination)?;sync_dir(parent)?;Ok(prepared)
 })();
 if result.is_err(){let _=fs::remove_dir_all(&tmp);}
 result
}

#[cfg(test)]mod tests{
 use super::*;
 use crate::{actual_history,global_admission::ProductionGate,protocol::{Protocol,extended::parse_extended_request}};
 use serde_json::json;
 use std::time::{SystemTime,UNIX_EPOCH};
 const CHAT:&str="synthetic-rollback-prod-chat-001";const GEM:&str="synthetic-rollback-prod-gem-002";
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 struct Fixture{_t:Temp,worker:PathBuf,gate:PathBuf,scope:Scope,routes:LocalReviewRoutes,history:HistoryBinding,dst:PathBuf,r:crate::protocol::extended::ExtendedRequest}
 fn fixture()->Fixture{
  let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("rollback-prepare-fixture-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));mkdir(&t.0).unwrap();
  let source=t.0.join("legacy-db");mkdir(&source).unwrap();let source=source.join("queue.sqlite");new_private(&source).unwrap();
  let c=Connection::open(&source).unwrap();c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").unwrap();
  let r=parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-rollback-prepared-01","action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap();
  c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at)VALUES(?1,'chatgpt',?2,?3,'read_file','synthetic','COMPLETED',100)",rusqlite::params![r.id,CHAT,r.fingerprint]).unwrap();drop(c);
  let h=t.0.join("rust-stage-history-rehearsal-production-rollback");actual_history::rehearse(&source,&h,None).unwrap();let h=h.join("history-rehearsal.sqlite");let history=HistoryBinding::new(&h,&read_hash(&h,None).unwrap().0).unwrap();
  let routes=LocalReviewRoutes::new(CHAT,GEM).unwrap();let scope=Scope::new("synthetic-prod-rollback",CHAT,GEM).unwrap();
  let worker=t.0.join("rust-background-worker-rollback-test");mkdir(&worker).unwrap();let gate=worker.join("rust-global-admission-production-main");
  let mut g=ProductionGate::create(&gate,scope.clone(),history.clone(),&routes).unwrap();
  assert_eq!(g.quarantine_history(CHAT,&r,100).unwrap(),Some(crate::global_admission::Decision::HistoricalExact));drop(g);
  let dst=t.0.join("rust-stage-rollback-preparation-fixture");
  Fixture{_t:t,worker,gate,scope,routes,history,dst,r}
 }
 fn plan(f:&Fixture)->Plan{Plan::new(&f.worker,&f.routes,&f.scope,&f.history,&read_hash(&f.gate.join("global.sqlite"),None).unwrap().0,&f.dst).unwrap()}
 fn confirm(p:&Plan)->Confirmation{Confirmation{digest:p.digest().unwrap(),when:Instant::now()}}
 #[test]fn exact_hold_marker_atomic_and_never_installs(){
  let f=fixture();let plan=plan(&f);let before=read_hash(&f.gate.join("global.sqlite"),None).unwrap();let historical=read_hash(&f.history.path,None).unwrap();
  let result=prepare(&plan,confirm(&plan),&f.routes,&f.scope,&f.history,&[]).unwrap();assert_eq!(result.summary.union_rows,1);assert!(result.summary.all_hold&&!result.summary.runnable);
  let marker=f.dst.join("rollback-guard.json");let raw=fs::read(&marker).unwrap();assert_eq!(hash(&raw),result.marker_sha256);
  let j:serde_json::Value=serde_json::from_slice(&raw).unwrap();assert_eq!(j.as_object().unwrap().len(),3);assert_eq!(j["version"],1);
  let ledger=PathBuf::from(j["ledger"].as_str().unwrap());assert_eq!(ledger,f.dst.join("rust-stage-rollback-union-production/rollback-tombstones.sqlite"));
  assert_eq!(j["sha256"],result.ledger_sha256);
  assert_eq!(rollback_guard::lookup(&ledger,&result.ledger_sha256,&f.r.id,"chatgpt",&f.r.fingerprint).unwrap(),rollback_guard::Lookup::ExactHold);
  assert_eq!(read_hash(&f.gate.join("global.sqlite"),None).unwrap(),before);assert_eq!(read_hash(&f.history.path,None).unwrap(),historical);
  assert!(!f.worker.join("rollback-guard.json").exists());assert!(!f.gate.join("rollback-guard.json").exists());
  assert!(matches!(prepare(&plan,confirm(&plan),&f.routes,&f.scope,&f.history,&[]),Err(Error::Scope)));
 }
 #[test]fn refuse_running_sidecars_and_changed_snapshot(){
  let f=fixture();let p=plan(&f);let db=f.gate.join("global.sqlite");
  let c=Connection::open(&db).unwrap();c.execute("UPDATE requests SET state='RUNNING' WHERE id=?1",[&f.r.id]).unwrap();drop(c);
  assert!(matches!(prepare(&p,confirm(&p),&f.routes,&f.scope,&f.history,&[]),Err(Error::Changed)));assert!(!f.dst.exists());
  let p=plan(&f);assert!(matches!(prepare(&p,confirm(&p),&f.routes,&f.scope,&f.history,&[]),Err(Error::NotDrained)));assert!(!f.dst.exists());
  let side=f.gate.join("global.sqlite-wal");new_private(&side).unwrap();
  assert!(matches!(prepare(&p,confirm(&p),&f.routes,&f.scope,&f.history,&[]),Err(Error::Changed)));assert!(!f.dst.exists());
 }
 #[test]fn local_attestation_must_match_plan(){
  let f=fixture();let p=plan(&f);
  assert!(matches!(prepare(&p,Confirmation{digest:"0".repeat(64),when:Instant::now()},&f.routes,&f.scope,&f.history,&[]),Err(Error::Confirmation)));
  assert!(!f.dst.exists())
 }
}
