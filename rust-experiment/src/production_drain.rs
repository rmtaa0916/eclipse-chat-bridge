//! Local real drain verification and launch fence; no service commands, signals,
//! queue writes, credentials or network. Retain DrainGuard for the entire Rust
//! production epoch. Never synthesize DrainObservation from user booleans.
#![cfg(target_os="linux")]
use crate::{global_admission::HistoryBinding,production_interlock::{self,DrainObservation,ReviewBinding}};
use rusqlite::{Connection,OpenFlags,OptionalExtension};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{Read,ErrorKind},os::unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},io::AsRawFd},path::{Path,PathBuf},time::Duration};
const OLD_ROOT:&str="/root/projects/eclipse-chat-bridge";
const STATE:&str="/root/.local/state/eclipse-chat-bridge";
const FENCE:&str="legacy-launch.lock";
const HOLD:&str="legacy-restart.hold";
const HOLD_BYTES:&[u8]=b"RUST_OWNS_LEGACY_LAUNCH_V1\n";
const HELPER:&str="bridge_restart_fence.py";
const PATCH:&str="    from pathlib import Path as _BridgeFencePath; import hashlib as _BridgeFenceHash; _bridge_fence_data = _BridgeFencePath(__file__).resolve().with_name(\"bridge_restart_fence.py\").read_bytes(); _bridge_fence_ns = {}; (_BridgeFenceHash.sha256(_bridge_fence_data).hexdigest() == \"89d277976697b9a04adb7be6a12aa41a057269549f98fa753cb1c64b96521d18\") or (_ for _ in ()).throw(SystemExit(\"LEGACY_START_FENCED\")); exec(compile(_bridge_fence_data, \"<bridge-restart-fence>\", \"exec\"), _bridge_fence_ns); _bridge_fence_ns[\"hold_legacy_launch\"]()";
const LIMIT:u64=2*1024*1024;
const MAX_PROCESSES:usize=4096;
const MAX_ROWS:i64=100_000;
// Exact helper distributed with this candidate; include bytes, not an operator-supplied claim.
const HELPER_BYTES:&[u8]=include_bytes!("../tools/bridge_restart_fence.py");
const FALLBACK_QUEUE_BYTES:&[u8]=include_bytes!("../../bridge_queue.py");
const FALLBACK_GUARD_BYTES:&[u8]=include_bytes!("../../bridge_rollback_guard.py");
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Storage,Manifest,SourceChanged,FenceBusy,ProcessUnknown,Active,QueueSchema,HistoryMismatch,Clock}
pub type Result<T>=std::result::Result<T,Error>;
impl Error{pub fn code(self)->&'static str{match self{Self::Scope=>"DRAIN_SCOPE",Self::Storage=>"DRAIN_STORAGE",Self::Manifest=>"DRAIN_EVIDENCE_INVALID",Self::SourceChanged=>"DRAIN_SOURCE_CHANGED",Self::FenceBusy=>"DRAIN_FENCE_BUSY",Self::ProcessUnknown=>"DRAIN_PROCESS_UNVERIFIED",Self::Active=>"DRAIN_ACTIVE",Self::QueueSchema=>"DRAIN_QUEUE_SCHEMA",Self::HistoryMismatch=>"DRAIN_HISTORY_MISMATCH",Self::Clock=>"DRAIN_CLOCK"}}}
#[derive(Debug,Clone,Serialize,Deserialize,Eq,PartialEq)]#[serde(deny_unknown_fields)]
pub struct ProcIdentity{pub pid:u32,pub start_ticks:u64}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct Capture {pub boot_sha256:String,pub observed_at:u64,pub watcher:ProcIdentity,pub supervisor:ProcIdentity,pub descendants:Vec<ProcIdentity>}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub struct FenceManifest{
 pub schema_version:u32,pub legacy_root:PathBuf,pub state_root:PathBuf,pub history_path:PathBuf,pub history_sha256:String,
 pub capture:Capture,pub fence_dev:u64,pub fence_ino:u64,pub hold_dev:u64,pub hold_ino:u64,
 /// Exact reviewed installed file hashes, including additive patched entrypoints.
 pub source_sha256:BTreeMap<String,String>,
}
#[derive(Debug,Serialize)]pub struct Counts{pub queue_rows:u64,pub auth_wait_rows:u64,pub active_jobs:u64,pub historical_unsynced:u64}
#[derive(Debug,Clone)]struct Process{identity:ProcIdentity,ppid:u32,state:String,args:Vec<String>}
pub struct DrainGuard{manifest:FenceManifest,manifest_path:PathBuf,manifest_sha:String,lock:File,proc_root:PathBuf,queue:PathBuf,current_boot:String}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn is_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn owner()->u32{unsafe{libc::geteuid()}}
fn now()->Result<u64>{crate::approved_runner::unix_now().map_err(|_|Error::Clock)}
fn canonical_dir(p:&Path,private:bool)->Result<()>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||!m.is_dir()||m.uid()!=owner()||p.canonicalize().map_err(|_|Error::Scope)?!=p||
  (private&&m.permissions().mode()&0o777!=0o700)||m.permissions().mode()&0o022!=0{return Err(Error::Scope)}Ok(())
}
fn checked_file(p:&Path,private:bool,max:u64)->Result<File>{
 let before=fs::symlink_metadata(p).map_err(|_|Error::Storage)?;
 let safe=|m:&fs::Metadata|m.is_file()&&m.uid()==owner()&&m.nlink()==1&&m.len()<=max&&m.permissions().mode()&0o022==0&&(!private||m.permissions().mode()&0o777==0o600);
 if !safe(&before){return Err(Error::Scope)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(p).map_err(|_|Error::Storage)?;
 let m=f.metadata().map_err(|_|Error::Storage)?;
 if !safe(&m)||(m.dev(),m.ino())!=(before.dev(),before.ino()){return Err(Error::SourceChanged)}Ok(f)
}
fn bounded_private(p:&Path,private:bool,max:u64)->Result<Vec<u8>>{
 let mut data=Vec::new();checked_file(p,private,max)?.take(max+1).read_to_end(&mut data).map_err(|_|Error::Storage)?;
 if data.len()as u64>max{return Err(Error::Scope)}Ok(data)
}
fn proc_bytes(p:&Path,max:u64)->std::io::Result<Vec<u8>>{
 let mut out=Vec::new();File::open(p)?.take(max+1).read_to_end(&mut out)?;
 if out.len()as u64>max{return Err(std::io::Error::new(ErrorKind::InvalidData,"proc bound"))}Ok(out)
}
fn boot(proc_root:&Path)->Result<String>{
 let b=proc_bytes(&proc_root.join("sys/kernel/random/boot_id"),128).map_err(|_|Error::ProcessUnknown)?;
 let text=std::str::from_utf8(&b).map_err(|_|Error::ProcessUnknown)?.trim();
 if text.len()!=36||!text.bytes().all(|x|x.is_ascii_hexdigit()||x==b'-'){return Err(Error::ProcessUnknown)}Ok(sha(text.as_bytes()))
}
fn uid(status:&str)->Result<(u32,u32)>{
 let vals=status.lines().find_map(|l|l.strip_prefix("Uid:")).ok_or(Error::ProcessUnknown)?.split_whitespace().collect::<Vec<_>>();
 if vals.len()!=4{return Err(Error::ProcessUnknown)}
 Ok((vals[0].parse().map_err(|_|Error::ProcessUnknown)?,vals[1].parse().map_err(|_|Error::ProcessUnknown)?))
}
fn parse_stat(s:&str,pid:u32)->Result<(String,u32,u64)>{
 let (prefix,tail)=s.rsplit_once(')').ok_or(Error::ProcessUnknown)?;
 if !prefix.starts_with(&format!("{pid} (")){return Err(Error::ProcessUnknown)}
 let a=tail.split_whitespace().collect::<Vec<_>>();
 if a.len()<20{return Err(Error::ProcessUnknown)}
 Ok((a[0].to_owned(),a[1].parse().map_err(|_|Error::ProcessUnknown)?,a[19].parse().map_err(|_|Error::ProcessUnknown)?))
}
fn scan(proc_root:&Path)->Result<Vec<Process>>{
 let self_dir=proc_root.join("self");
 let self_status=String::from_utf8(proc_bytes(&self_dir.join("status"),65536).map_err(|_|Error::ProcessUnknown)?).map_err(|_|Error::ProcessUnknown)?;
 let self_uid=uid(&self_status)?;
 let apparent_uid=fs::metadata(&self_dir).map_err(|_|Error::ProcessUnknown)?.uid();
 let mut out=Vec::new();let mut scanned=0;
 for e in fs::read_dir(proc_root).map_err(|_|Error::ProcessUnknown)?{
  let e=e.map_err(|_|Error::ProcessUnknown)?;
  let Some(pid)=e.file_name().to_str().and_then(|s|s.parse::<u32>().ok())else{continue};
  scanned+=1;if scanned>MAX_PROCESSES{return Err(Error::ProcessUnknown)}
  let p=e.path();
  let m=match fs::metadata(&p){Ok(m)=>m,Err(e) if e.kind()==ErrorKind::NotFound=>continue,Err(_)=>return Err(Error::ProcessUnknown)};
  if m.uid()!=apparent_uid {continue}
  let status=match proc_bytes(&p.join("status"),65536){Ok(b)=>b,Err(e) if e.kind()==ErrorKind::NotFound=>continue,Err(_)=>return Err(Error::ProcessUnknown)};
  let status=String::from_utf8(status).map_err(|_|Error::ProcessUnknown)?;
  if uid(&status)?!=self_uid{continue}
  let raw=match proc_bytes(&p.join("stat"),65536){Ok(b)=>b,Err(e) if e.kind()==ErrorKind::NotFound=>continue,Err(_)=>return Err(Error::ProcessUnknown)};
  let (state,ppid,start_ticks)=parse_stat(&String::from_utf8(raw).map_err(|_|Error::ProcessUnknown)?,pid)?;
  if state=="Z"||state=="X"{continue}
  let args=match proc_bytes(&p.join("cmdline"),65536){Ok(b)=>b,Err(e) if e.kind()==ErrorKind::NotFound=>continue,Err(_)=>return Err(Error::ProcessUnknown)};
  if args.is_empty(){return Err(Error::ProcessUnknown)}
  let args=args.split(|b|*b==0).filter(|x|!x.is_empty()).map(|x|String::from_utf8_lossy(x).into_owned()).collect::<Vec<_>>();
  out.push(Process{identity:ProcIdentity{pid,start_ticks},ppid,state,args});
 }Ok(out)
}
fn script(p:&Process,root:&Path,name:&str)->bool{
 let path=root.join(name);let s=path.to_string_lossy();
 p.args.iter().any(|a|a==s.as_ref()||a==name||a.contains(s.as_ref()))
}
fn legacy_process(p:&Process,root:&Path)->bool{
 ["watch.py","bridge_supervisor.py","bridge.py supervise","bin/eclipse-bridge","bin/BRIDGE-managed"].iter().any(|n|script(p,root,n))
 ||p.args.iter().any(|a|a==root.join("bridge.py").to_string_lossy().as_ref())&&p.args.iter().any(|a|matches!(a.as_str(),"run"|"supervise"))
}
fn capture_at(root:&Path,proc_root:&Path,watch:u32,sup:u32)->Result<Capture>{
 if watch<=1||sup<=1||watch==sup{return Err(Error::Scope)}
 let processes=scan(proc_root)?;
 let w=processes.iter().find(|p|p.identity.pid==watch&&script(p,root,"watch.py")).ok_or(Error::ProcessUnknown)?;
 let s=processes.iter().find(|p|p.identity.pid==sup&&script(p,root,"bridge_supervisor.py")).ok_or(Error::ProcessUnknown)?;
 if w.ppid!=sup{return Err(Error::ProcessUnknown)}
 let mut ids=BTreeSet::from([watch,sup]);
 loop{let old=ids.len();for p in &processes{if ids.contains(&p.ppid){ids.insert(p.identity.pid);}}if old==ids.len(){break}}
 // Independent local coordinator required, not a running legacy job.
 if ids.contains(&std::process::id()){return Err(Error::Active)}
 let descendants=processes.iter().filter(|p|ids.contains(&p.identity.pid)&&p.identity.pid!=watch&&p.identity.pid!=sup).map(|p|p.identity.clone()).collect();
 Ok(Capture{boot_sha256:boot(proc_root)?,observed_at:now()?,watcher:w.identity.clone(),supervisor:s.identity.clone(),descendants})
}
/// Explicit local pre-drain capture; no source or credential data printed here.
pub fn capture_production(watcher_pid:u32,supervisor_pid:u32)->Result<Capture>{
 capture_at(Path::new(OLD_ROOT),Path::new("/proc"),watcher_pid,supervisor_pid)
}
fn load_manifest(p:&Path,expected:&str)->Result<FenceManifest>{
 canonical_dir(p.parent().ok_or(Error::Scope)?,true)?;
 let bytes=bounded_private(p,true,256*1024)?;
 if !is_digest(expected)||sha(&bytes)!=expected{return Err(Error::Manifest)}
 let m:FenceManifest=serde_json::from_slice(&bytes).map_err(|_|Error::Manifest)?;
 if m.schema_version!=1||!is_digest(&m.history_sha256)||!is_digest(&m.capture.boot_sha256)||m.capture.watcher.pid<=1||m.capture.supervisor.pid<=1||
   m.capture.watcher.pid==m.capture.supervisor.pid||m.capture.descendants.len()>MAX_PROCESSES{return Err(Error::Manifest)}Ok(m)
}
fn source_check(m:&FenceManifest)->Result<()>{
 canonical_dir(&m.legacy_root,false)?;
 let expected=["watch.py","bridge_supervisor.py",HELPER,"bridge.py","bin/eclipse-bridge","bin/BRIDGE-managed","bridge_queue.py","bridge_rollback_guard.py"];
 if m.source_sha256.len()!=expected.len(){return Err(Error::Manifest)}
 for name in expected{
  let digest=m.source_sha256.get(name).ok_or(Error::Manifest)?;
  let path=m.legacy_root.join(name);
  if path.canonicalize().map_err(|_|Error::Scope)?!=path{return Err(Error::Scope)}
  let bytes=bounded_private(&path,false,LIMIT)?;
  if sha(&bytes)!=*digest{return Err(Error::SourceChanged)}
  if (name==HELPER&&bytes!=HELPER_BYTES)||(name=="bridge_queue.py"&&bytes!=FALLBACK_QUEUE_BYTES)||(name=="bridge_rollback_guard.py"&&bytes!=FALLBACK_GUARD_BYTES){return Err(Error::SourceChanged)}
  if matches!(name,"watch.py"|"bridge_supervisor.py"){
   let t=std::str::from_utf8(&bytes).map_err(|_|Error::SourceChanged)?;
   // Exact first executable line in original main; helper cannot be placed
   // after queue construction. Locally reviewed source hashes bind all edits.
   let lines=t.lines().collect::<Vec<_>>();
   let starts=lines.iter().enumerate().filter(|(_,l)|l.starts_with("def main(")).collect::<Vec<_>>();
   if starts.len()!=1||lines.get(starts[0].0+1)!=Some(&PATCH)||lines.iter().filter(|x|**x==PATCH).count()!=1{return Err(Error::SourceChanged)}
  }
 }Ok(())
}
fn hold_check(m:&FenceManifest)->Result<()>{
 let p=m.state_root.join(HOLD);let f=checked_file(&p,true,64)?;
 let md=f.metadata().map_err(|_|Error::Storage)?;
 if (md.dev(),md.ino())!=(m.hold_dev,m.hold_ino){return Err(Error::SourceChanged)}
 let mut b=Vec::new();f.take(65).read_to_end(&mut b).map_err(|_|Error::Storage)?;
 let current=fs::symlink_metadata(p).map_err(|_|Error::Storage)?;
 if b!=HOLD_BYTES||(current.dev(),current.ino())!=(md.dev(),md.ino())||!current.is_file(){return Err(Error::SourceChanged)}Ok(())
}
fn lock_open(m:&FenceManifest)->Result<File>{
 canonical_dir(&m.state_root,true)?;hold_check(m)?;
 let p=m.state_root.join(FENCE);
 let before=fs::symlink_metadata(&p).map_err(|_|Error::Scope)?;
 let valid=|v:&fs::Metadata|v.is_file()&&v.uid()==owner()&&v.nlink()==1&&v.permissions().mode()&0o777==0o600&&
   (v.dev(),v.ino())==(m.fence_dev,m.fence_ino);
 if !valid(&before){return Err(Error::Scope)}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&p).map_err(|_|Error::Storage)?;
 if !valid(&f.metadata().map_err(|_|Error::Storage)?) {return Err(Error::Scope)}
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(Error::FenceBusy)}
 if !valid(&fs::symlink_metadata(&p).map_err(|_|Error::Storage)?){return Err(Error::SourceChanged)}hold_check(m)?;Ok(f)
}
fn ro(p:&Path)->Result<Connection>{
 let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::QueueSchema)?;
 c.busy_timeout(Duration::from_secs(2)).map_err(|_|Error::Storage)?;
 c.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; BEGIN DEFERRED;").map_err(|_|Error::QueueSchema)?;Ok(c)
}
fn count(c:&Connection,s:&str)->Result<u64>{
 let n:i64=c.query_row(s,[],|r|r.get(0)).map_err(|_|Error::QueueSchema)?;u64::try_from(n).map_err(|_|Error::QueueSchema)
}
fn columns(c:&Connection,table:&str)->Result<Vec<(String,String,i64,i64)>>{
 let mut st=c.prepare(&format!("PRAGMA table_info({table})")).map_err(|_|Error::QueueSchema)?;
 let rows=st.query_map([],|r|Ok((r.get(1)?,r.get(2)?,r.get(3)?,r.get(5)?))).map_err(|_|Error::QueueSchema)?;
 rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::QueueSchema)
}
fn exact_cols(c:&Connection,table:&str,expected:&[(&str,&str,i64,i64)])->Result<()>{
 let a=columns(c,table)?;
 if a.len()!=expected.len()||a.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2||a.3!=b.3){return Err(Error::QueueSchema)}Ok(())
}
fn queue_schema(c:&Connection)->Result<()>{
 let app:i64=c.query_row("PRAGMA application_id",[],|r|r.get(0)).map_err(|_|Error::QueueSchema)?;
 let v:i64=c.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(|_|Error::QueueSchema)?;
 if app!=0||v!=0{return Err(Error::QueueSchema)}
 exact_cols(c,"queue",&[("id","TEXT",0,1),("protocol","TEXT",1,0),("doc_id","TEXT",1,0),("sha256","TEXT",1,0),
 ("action","TEXT",1,0),("payload","TEXT",1,0),("status","TEXT",1,0),("result","TEXT",0,0),("error_msg","TEXT",0,0),
 ("enqueued_at","REAL",1,0),("started_at","REAL",0,0),("completed_at","REAL",0,0),("doc_synced","INTEGER",1,0),("delivery_channel","TEXT",0,0)])?;
 exact_cols(c,"authentication_wait",&[("request_id","TEXT",0,1),("user_id","TEXT",0,0),("attempted_at","REAL",1,0)])?;
 let mut st=c.prepare("SELECT type,name FROM sqlite_master ORDER BY name").map_err(|_|Error::QueueSchema)?;
 let rows=st.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(|_|Error::QueueSchema)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::QueueSchema)?;
 let expected=[("table","authentication_wait"),("index","idx_queue_status_enqueued"),("table","queue"),("index","sqlite_autoindex_authentication_wait_1"),("index","sqlite_autoindex_queue_1")];
 if rows.len()!=expected.len()||rows.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1){return Err(Error::QueueSchema)}
 let mut idx=c.prepare("PRAGMA index_info(idx_queue_status_enqueued)").map_err(|_|Error::QueueSchema)?;
 let names=idx.query_map([],|r|r.get::<_,String>(2)).map_err(|_|Error::QueueSchema)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::QueueSchema)?;
 if names!=["status","enqueued_at"]{return Err(Error::QueueSchema)}
 let default:Option<String>=c.query_row("SELECT dflt_value FROM pragma_table_info('queue') WHERE name='doc_synced'",[],|r|r.get(0)).map_err(|_|Error::QueueSchema)?;
 if default.as_deref()!=Some("0"){return Err(Error::QueueSchema)}Ok(())
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Projected{sha256:String,status:String}
struct ProjectionCheck<'a>{history:&'a Connection,seen:BTreeSet<String>}
impl<'de> serde::de::Visitor<'de> for ProjectionCheck<'_>{
 type Value=BTreeSet<String>;
 fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("legacy metadata projection")}
 fn visit_map<M:serde::de::MapAccess<'de>>(mut self,mut map:M)->std::result::Result<Self::Value,M::Error>{
  use serde::de::Error as _;
  while let Some((id,r))=map.next_entry::<String,Projected>()?{
   if id.len()>256||r.sha256.len()>256||r.status.len()>256||self.seen.len()>=MAX_ROWS as usize||!self.seen.insert(id.clone()){return Err(M::Error::custom("projection bound or duplicate"))}
   let n:i64=self.history.query_row("SELECT count(*) FROM projection_identity WHERE id=?1 AND fingerprint=?2 AND original_status=?3",[&id,&r.sha256,&r.status],|x|x.get(0)).map_err(|_|M::Error::custom("projection mismatch"))?;
   if n!=1{return Err(M::Error::custom("projection mismatch"))}
  }Ok(self.seen)
 }
}
fn projection_check(state:&Path,h:&Connection)->Result<()>{
 let p=state.join("requests.json");
 let f=checked_file(&p,true,32*1024*1024)?;
 let before=f.metadata().map_err(|_|Error::Storage)?;
 let mut d=serde_json::Deserializer::from_reader((&f).take(32*1024*1024+1));
 use serde::de::Deserializer as _;
 let seen=d.deserialize_map(ProjectionCheck{history:h,seen:BTreeSet::new()}).map_err(|_|Error::HistoryMismatch)?;
 d.end().map_err(|_|Error::HistoryMismatch)?;
 if seen.len()as u64!=count(h,"SELECT count(*) FROM projection_identity")?{return Err(Error::HistoryMismatch)}
 let after=fs::symlink_metadata(&p).map_err(|_|Error::HistoryMismatch)?;
 if (before.dev(),before.ino(),before.len(),before.mtime(),before.mtime_nsec())!=(after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec()) {return Err(Error::HistoryMismatch)}
 Ok(())
}
fn compare_queue(queue:&Path,m:&FenceManifest)->Result<Counts>{
 // The actual queue remains read-only; compare exact metadata, not source
 // file SHA (WAL may contain raw results). The historical index is closed/pinned.
 checked_file(queue,false,u64::MAX)?;
 HistoryBinding::new(&m.history_path,&m.history_sha256).map_err(|_|Error::HistoryMismatch)?;
 let q=ro(queue)?;queue_schema(&q)?;
 let h=ro(&m.history_path)?;
 let queue_rows=count(&q,"SELECT count(*) FROM queue")?;let auth_wait_rows=count(&q,"SELECT count(*) FROM authentication_wait")?;
 if queue_rows+auth_wait_rows>MAX_ROWS as u64{return Err(Error::QueueSchema)}
 let active_jobs=count(&q,"SELECT count(*) FROM queue WHERE upper(status) IN ('QUEUED','RUNNING','WAITING_AUTH')")?;
 let historical_unsynced=count(&q,"SELECT count(*) FROM queue WHERE upper(status) IN ('COMPLETED','FAILED','DECLINED','ERROR') AND doc_synced=0")?;
 if active_jobs!=0{return Err(Error::Active)}
 if count(&h,"SELECT count(*) FROM history_identity WHERE origin='QUEUE' AND state='HOLD'")?!=queue_rows{return Err(Error::HistoryMismatch)}
 {
 let mut src=q.prepare("SELECT id,protocol,sha256,status,doc_synced,EXISTS(SELECT 1 FROM authentication_wait a WHERE a.request_id=queue.id) FROM queue WHERE length(CAST(id AS BLOB))<=256 AND length(CAST(protocol AS BLOB))<=256 AND length(CAST(sha256 AS BLOB))<=256 AND length(CAST(status AS BLOB))<=256").map_err(|_|Error::QueueSchema)?;
 let mut dst=h.prepare("SELECT provider,fingerprint,original_status,doc_synced,auth_attempted FROM history_identity WHERE id=?1 AND origin='QUEUE' AND state='HOLD'").map_err(|_|Error::HistoryMismatch)?;
 let mut rows=src.query([]).map_err(|_|Error::QueueSchema)?;let mut seen=0;
 while let Some(r)=rows.next().map_err(|_|Error::QueueSchema)?{
   let id:String=r.get(0).map_err(|_|Error::QueueSchema)?;
   let expected:(String,String,String,i64,i64)=(r.get(1).map_err(|_|Error::QueueSchema)?,r.get(2).map_err(|_|Error::QueueSchema)?,r.get(3).map_err(|_|Error::QueueSchema)?,r.get(4).map_err(|_|Error::QueueSchema)?,r.get(5).map_err(|_|Error::QueueSchema)?);
   let actual:Option<(String,String,String,i64,i64)>=dst.query_row([id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(|_|Error::HistoryMismatch)?;
   if actual!=Some(expected){return Err(Error::HistoryMismatch)}seen+=1;
 }
 if seen!=queue_rows{return Err(Error::HistoryMismatch)}
 }
 let orphan_count=count(&q,"SELECT count(*) FROM authentication_wait a WHERE NOT EXISTS(SELECT 1 FROM queue q WHERE q.id=a.request_id)")?;
 if count(&h,"SELECT count(*) FROM history_identity WHERE origin='AUTH_ORPHAN' AND state='HOLD' AND auth_attempted=1")?!=orphan_count{return Err(Error::HistoryMismatch)}
 let mut orphan=q.prepare("SELECT request_id FROM authentication_wait a WHERE NOT EXISTS(SELECT 1 FROM queue q WHERE q.id=a.request_id) AND length(CAST(request_id AS BLOB))<=256").map_err(|_|Error::QueueSchema)?;
 let mut rows=orphan.query([]).map_err(|_|Error::QueueSchema)?;let mut seen=0;
 while let Some(r)=rows.next().map_err(|_|Error::QueueSchema)?{
  let id:String=r.get(0).map_err(|_|Error::QueueSchema)?;
  let n:i64=h.query_row("SELECT count(*) FROM history_identity WHERE id=?1 AND origin='AUTH_ORPHAN' AND state='HOLD' AND auth_attempted=1",[id],|r|r.get(0)).map_err(|_|Error::HistoryMismatch)?;
  if n!=1{return Err(Error::HistoryMismatch)}seen+=1;
 }if seen!=orphan_count{return Err(Error::HistoryMismatch)}
 drop(rows);drop(orphan);
 projection_check(&m.state_root,&h)?;
 q.execute_batch("COMMIT").map_err(|_|Error::QueueSchema)?;h.execute_batch("COMMIT").map_err(|_|Error::HistoryMismatch)?;
 HistoryBinding::new(&m.history_path,&m.history_sha256).map_err(|_|Error::HistoryMismatch)?;
 Ok(Counts{queue_rows,auth_wait_rows,active_jobs,historical_unsynced})
}
impl DrainGuard{
 /// Retain the *existing* flock open-file description for one audited
 /// retirement callback. Never opens or releases a lock.
 pub(crate) fn clone_v3_retirement_lock(&self)->Result<File>{self.assert_fence_intact()?;self.lock.try_clone().map_err(|_|Error::Storage)}
 pub fn matches_history(&self,history:&HistoryBinding)->bool{self.manifest.history_path==history.path&&self.manifest.history_sha256==history.sha256}
 pub fn acquire_production(manifest:&Path,reviewed_digest:&str)->Result<Self>{
  Self::acquire_at(manifest,reviewed_digest,Path::new(OLD_ROOT),Path::new(STATE),Path::new("/proc"))
 }
 /// Resume an existing verified native installation. A dated initial capture
 /// is not fresh launch evidence; the durable confirmed receipt permits resume
 /// only while the same boot, exact persistent fence, sources, and history hold.
 pub fn acquire_resume(manifest:&Path,reviewed_digest:&str,witness:&crate::production_controller::ResumeWitness,route_digest:&str)->Result<Self>{
  let m=load_manifest(manifest,reviewed_digest)?;
  if !witness.matches(&m.history_sha256,route_digest){return Err(Error::HistoryMismatch)}
  let current=boot(Path::new("/proc"))?;
  if current!=m.capture.boot_sha256{
   let output=std::process::Command::new("/data/data/com.termux/files/usr/bin/sv").args(["-w","3","status","/data/data/com.termux/files/usr/var/service/eclipse-bridge"]).output().map_err(|_|Error::ProcessUnknown)?;
   if !output.status.success()||!output.stdout.starts_with(b"down:")||output.stdout.len()>1024{return Err(Error::Active)}
  }
  let guard=Self::acquire_existing(manifest,reviewed_digest,Path::new(OLD_ROOT),Path::new(STATE),Path::new("/proc"),true)?;
  guard.observe()?;Ok(guard)
 }
 fn acquire_at(manifest:&Path,reviewed_digest:&str,root:&Path,state:&Path,proc_root:&Path)->Result<Self>{
  Self::acquire_existing(manifest,reviewed_digest,root,state,proc_root,false)
 }
 fn acquire_existing(manifest:&Path,reviewed_digest:&str,root:&Path,state:&Path,proc_root:&Path,resume:bool)->Result<Self>{
  let m=load_manifest(manifest,reviewed_digest)?;
  let current_boot=boot(proc_root)?;
  if m.legacy_root!=root||m.state_root!=state||(!resume&&m.capture.boot_sha256!=current_boot){return Err(Error::Manifest)}
  let t=now()?;if m.capture.observed_at>t||(!resume&&t-m.capture.observed_at>900){return Err(Error::Clock)}
  source_check(&m)?;
  let lock=lock_open(&m)?;
  let guard=Self{manifest:m,manifest_path:manifest.into(),manifest_sha:reviewed_digest.into(),lock,proc_root:proc_root.into(),queue:state.join("bridge_queue.db"),current_boot};
  guard.assert_fence_intact()?;Ok(guard)
 }
 /// Checks owner-reviewed source hashes, persistent gate inode, proc boot ID.
 /// Retain this guard through Rust service lifetime; do not hand off/reopen.
 pub fn assert_fence_intact(&self)->Result<()>{
  let raw=bounded_private(&self.manifest_path,true,256*1024)?;
  if sha(&raw)!=self.manifest_sha||boot(&self.proc_root)?!=self.current_boot{return Err(Error::SourceChanged)}
  source_check(&self.manifest)?;hold_check(&self.manifest)?;
  let f=self.lock.metadata().map_err(|_|Error::Storage)?;let p=fs::symlink_metadata(self.manifest.state_root.join(FENCE)).map_err(|_|Error::Storage)?;
  if (f.dev(),f.ino())!=(self.manifest.fence_dev,self.manifest.fence_ino)||(p.dev(),p.ino())!=(f.dev(),f.ino())||!p.is_file()||p.uid()!=owner()||p.nlink()!=1||p.permissions().mode()&0o777!=0o600{return Err(Error::SourceChanged)}Ok(())
 }
 fn absence(&self)->Result<()>{
  let processes=scan(&self.proc_root)?;
  let captured=std::iter::once(&self.manifest.capture.watcher).chain(std::iter::once(&self.manifest.capture.supervisor)).chain(self.manifest.capture.descendants.iter()).collect::<Vec<_>>();
  for p in processes{
   if (self.current_boot==self.manifest.capture.boot_sha256&&captured.iter().any(|x|**x==p.identity))||legacy_process(&p,&self.manifest.legacy_root){return Err(Error::Active)}
  }Ok(())
 }
 /// Actual evidence for production_interlock callback. Zero in-flight means
 /// no running local old producer/worker after gated stop; prior unsynced
 /// terminal rows remain historical HOLD and are NOT claimed delivered.
 pub fn observe(&self)->Result<(DrainObservation,Counts)>{
  self.assert_fence_intact()?;self.absence()?;
  let counts=compare_queue(&self.queue,&self.manifest)?;
  self.absence()?;self.assert_fence_intact()?;
  Ok((DrainObservation{observed_at:now()?,boot_identity_sha256:self.current_boot.clone(),
   snapshot_sha256:self.manifest.history_sha256.clone(),python_watchers:0,python_supervisors:0,python_workers:0,active_jobs:counts.active_jobs,
   in_flight_deliveries:0,restart_sources_disabled:true,process_inspection_complete:true,queue_snapshot_consistent:true},counts))
 }
 /// Bind independently reviewed interlock metadata to this exact held guard.
 pub fn review_binding(&self,issued_at:u64,expires_at:u64)->Result<ReviewBinding>{
  let (o,_)=self.observe()?;
  Ok(ReviewBinding{locks:production_interlock::inspect_production().map_err(|_|Error::Scope)?,boot_identity_sha256:o.boot_identity_sha256,
   snapshot_sha256:o.snapshot_sha256,issued_at,expires_at})
 }
}
#[cfg(test)]
mod tests{
 use super::*;use std::{io::Write,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicUsize,Ordering}};
 static N:AtomicUsize=AtomicUsize::new(0);
 const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
 struct F{root:PathBuf,legacy:PathBuf,state:PathBuf,proc:PathBuf,manifest:PathBuf,digest:String}
 impl Drop for F{fn drop(&mut self){let _=fs::remove_dir_all(&self.root);}}
 fn dir(p:&Path){fs::DirBuilder::new().mode(0o700).create(p).unwrap()}
 fn write(p:&Path,b:&[u8]){OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(b).unwrap()}
 fn fake_process(proc:&Path,pid:u32,parent:u32,ticks:u64,args:&str){
  let p=proc.join(pid.to_string());dir(&p);write(&p.join("status"),format!("Uid:\t{}\t{}\t{}\t{}\n",owner(),owner(),owner(),owner()).as_bytes());
  let mut stat_fields=vec!["0".to_owned();20];stat_fields[0]="S".into();stat_fields[1]=parent.to_string();stat_fields[19]=ticks.to_string();
  write(&p.join("stat"),format!("{pid} (fixture) {}",stat_fields.join(" ")).as_bytes());write(&p.join("cmdline"),args.as_bytes());
 }
 impl F{
  fn new()->Self{
   let root=std::env::temp_dir().join(format!("drain-fixture-{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed)));dir(&root);
   let legacy=root.join("legacy");let state=root.join("state");let proc=root.join("proc");dir(&legacy);dir(&state);dir(&proc);dir(&legacy.join("bin"));
   for n in ["watch.py","bridge_supervisor.py"]{write(&legacy.join(n),format!("# preserved local edit\ndef main():\n{PATCH}\n    pass\n").as_bytes());}
   write(&legacy.join(HELPER),HELPER_BYTES);write(&legacy.join("bridge_queue.py"),FALLBACK_QUEUE_BYTES);write(&legacy.join("bridge_rollback_guard.py"),FALLBACK_GUARD_BYTES);for n in ["bridge.py","bin/eclipse-bridge","bin/BRIDGE-managed"]{write(&legacy.join(n),b"# fixture\n");}
   write(&state.join(FENCE),b"");write(&state.join(HOLD),HOLD_BYTES);
   let q=state.join("bridge_queue.db");write(&q,b"");let c=Connection::open(&q).unwrap();c.execute_batch(SCHEMA).unwrap();
   c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at,doc_synced) VALUES('fixture-request','chatgpt','fixture-doc',?1,'read_file','not copied','COMPLETED',1,0)",["a".repeat(64)]).unwrap();drop(c);
   let projection=state.join("requests.json");write(&projection,&serde_json::to_vec(&serde_json::json!({"fixture-request":{"sha256":"a".repeat(64),"status":"completed"}})).unwrap());
   let history=root.join("rust-stage-history-rehearsal-fixture");crate::actual_history::rehearse(&q,&history,Some(&projection)).unwrap();
   let history_path=history.join("history-rehearsal.sqlite");
   dir(&proc.join("self"));write(&proc.join("self/status"),format!("Uid:\t{}\t{}\t{}\t{}\n",owner(),owner(),owner(),owner()).as_bytes());
   dir(&proc.join("sys"));dir(&proc.join("sys/kernel"));dir(&proc.join("sys/kernel/random"));write(&proc.join("sys/kernel/random/boot_id"),b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n");
   let f=state.join(FENCE).metadata().unwrap();let h=state.join(HOLD).metadata().unwrap();
   let mut source_sha256=BTreeMap::new();for n in ["watch.py","bridge_supervisor.py",HELPER,"bridge.py","bin/eclipse-bridge","bin/BRIDGE-managed","bridge_queue.py","bridge_rollback_guard.py"]{source_sha256.insert(n.into(),sha(&fs::read(legacy.join(n)).unwrap()));}
   let m=FenceManifest{schema_version:1,legacy_root:legacy.clone(),state_root:state.clone(),history_sha256:sha(&fs::read(&history_path).unwrap()),history_path,
     capture:Capture{boot_sha256:boot(&proc).unwrap(),observed_at:now().unwrap(),watcher:ProcIdentity{pid:1234,start_ticks:10},supervisor:ProcIdentity{pid:1233,start_ticks:9},descendants:vec![ProcIdentity{pid:1235,start_ticks:11}]},
     fence_dev:f.dev(),fence_ino:f.ino(),hold_dev:h.dev(),hold_ino:h.ino(),source_sha256};
   let manifest=root.join("manifest.json");let data=serde_json::to_vec(&m).unwrap();let digest=sha(&data);write(&manifest,&data);
   Self{root,legacy,state,proc,manifest,digest}
  }
  fn guard(&self)->Result<DrainGuard>{DrainGuard::acquire_at(&self.manifest,&self.digest,&self.legacy,&self.state,&self.proc)}
 }
 #[test]fn exact_fixture_drain_and_busy_fence(){let f=F::new();let g=f.guard().unwrap();let(o,c)=g.observe().unwrap();assert!(o.restart_sources_disabled&&o.process_inspection_complete&&o.queue_snapshot_consistent);assert_eq!((c.queue_rows,c.active_jobs,c.historical_unsynced),(1,0,1));assert!(matches!(f.guard(),Err(Error::FenceBusy)));drop(g);assert!(f.guard().is_ok());assert!(f.state.join(HOLD).exists());}
 #[test]fn source_hold_and_manifest_drift_refuse(){let f=F::new();let g=f.guard().unwrap();fs::write(f.state.join(HOLD),b"wrong").unwrap();assert!(g.assert_fence_intact().is_err());drop(g);assert!(f.guard().is_err());let g=F::new();fs::write(g.legacy.join("watch.py"),b"def main():\n    pass\n").unwrap();assert!(matches!(g.guard(),Err(Error::SourceChanged)));}
 #[test]fn active_or_captured_process_refuses(){let f=F::new();let g=f.guard().unwrap();fake_process(&f.proc,1235,1,11,"sh\0worker\0");assert!(matches!(g.observe(),Err(Error::Active)));let h=F::new();let g=h.guard().unwrap();fake_process(&h.proc,5000,1,100,"python\0watch.py\0");assert!(matches!(g.observe(),Err(Error::Active)));}
 #[test]fn queue_active_or_metadata_changed_refuse(){let f=F::new();let g=f.guard().unwrap();let q=Connection::open(f.state.join("bridge_queue.db")).unwrap();q.execute("UPDATE queue SET status='RUNNING'",[]).unwrap();assert!(matches!(g.observe(),Err(Error::Active)));q.execute("UPDATE queue SET status='FAILED'",[]).unwrap();assert!(matches!(g.observe(),Err(Error::HistoryMismatch)));}
 #[test]fn capture_binds_real_parent_and_descendant_fixture(){let f=F::new();fake_process(&f.proc,9001,1,10,&format!("python\0{}\0",f.legacy.join("bridge_supervisor.py").display()));fake_process(&f.proc,9002,9001,11,&format!("python\0{}\0",f.legacy.join("watch.py").display()));fake_process(&f.proc,9003,9002,12,"sh\0fixture\0");let c=capture_at(&f.legacy,&f.proc,9002,9001).unwrap();assert_eq!(c.descendants.len(),1);assert_eq!(c.descendants[0].pid,9003);assert!(capture_at(&f.legacy,&f.proc,9001,9002).is_err());}
 #[test]fn current_projection_mismatch_refused(){let f=F::new();let g=f.guard().unwrap();fs::write(f.state.join("requests.json"),b"{}").unwrap();assert!(matches!(g.observe(),Err(Error::HistoryMismatch)));}

 #[test]fn prior_capture_age_never_allows_fresh_cutover_but_existing_fence_can_be_revalidated(){
  let f=F::new();let mut m:FenceManifest=serde_json::from_slice(&fs::read(&f.manifest).unwrap()).unwrap();
  m.capture.observed_at=now().unwrap()-1000;
  let data=serde_json::to_vec(&m).unwrap();fs::write(&f.manifest,&data).unwrap();let digest=sha(&data);
  assert!(matches!(DrainGuard::acquire_at(&f.manifest,&digest,&f.legacy,&f.state,&f.proc),Err(Error::Clock)));
  let g=DrainGuard::acquire_existing(&f.manifest,&digest,&f.legacy,&f.state,&f.proc,true).unwrap();
  assert!(g.observe().is_ok());
  fake_process(&f.proc,5000,1,100,"python\0watch.py\0");assert!(matches!(g.observe(),Err(Error::Active)));
  drop(g);fs::write(f.state.join(HOLD),b"wrong").unwrap();
  assert!(DrainGuard::acquire_existing(&f.manifest,&digest,&f.legacy,&f.state,&f.proc,true).is_err());
 }

 #[test]fn reboot_resume_uses_current_boot_and_still_rejects_legacy_processes(){
  let f=F::new();fs::write(f.proc.join("sys/kernel/random/boot_id"),b"11111111-bbbb-cccc-dddd-eeeeeeeeeeee\n").unwrap();
  assert!(matches!(f.guard(),Err(Error::Manifest)));
  let g=DrainGuard::acquire_existing(&f.manifest,&f.digest,&f.legacy,&f.state,&f.proc,true).unwrap();
  let(o,_)=g.observe().unwrap();assert_eq!(o.boot_identity_sha256,boot(&f.proc).unwrap());
  fake_process(&f.proc,1234,1,10,"sh\0unrelated\0");assert!(g.observe().is_ok());
  fake_process(&f.proc,6000,1,100,"python\0watch.py\0");assert!(matches!(g.observe(),Err(Error::Active)));
 }

}
