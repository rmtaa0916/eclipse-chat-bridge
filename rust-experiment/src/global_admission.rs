//! Native global V1 admission gate, local staging prototype. No execution,
//! remote approval, live Docs, device action, queue migration or payload storage.
//! Two provider scopes share one irreversible ID namespace.
#![cfg(target_os="linux")]
use crate::protocol::{self,Protocol,extended::{self,ExtendedRequest,ExtendedAction,DeviceRequirement}};
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,Transaction,TransactionBehavior};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{Read,Write,ErrorKind},
 os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf},time::Duration};
const HISTORY_APP:i64=0x52424841;
const APP:i64=0x52414754;
const VERSION:i64=2;
const MAX_HISTORY_BYTES:u64=64*1024*1024;
const MAX_HISTORY_ROWS:i64=100_000;
const MAX_LIVE_ROWS:i64=100_000;
const MAX_APPROVAL_TTL:u64=900;
const MARKER:&str="rust-global-admission-v1\n";
const PROD_MARKER:&str="rust-global-admission-production-background-v1\n";
const PROD_PREFIX:&str="rust-global-admission-production-";
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Scope,InvalidRequest,InvalidApproval,HistoryChanged,HistorySchema,Storage,StatusBusy,Capacity,ClockRollback,ReceiptMismatch}
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Storage}}
// Only explicit SQLite BUSY/LOCKED codes are retryable. Scope/identity,
// clock rollback, malformed history and other I/O errors remain fatal.
fn sqlite_error_as(e:rusqlite::Error,fallback:Error)->Error{
 match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::StatusBusy,_=>fallback}
}
fn sqlite_busy_or_storage(e:rusqlite::Error)->Error{sqlite_error_as(e,Error::Storage)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Scope{pub epoch:String,pub chatgpt_doc:String,pub gemini_doc:String}
impl Scope{
 pub fn new(epoch:&str,chatgpt_doc:&str,gemini_doc:&str)->Result<Self>{
  let v=Self{epoch:epoch.into(),chatgpt_doc:chatgpt_doc.into(),gemini_doc:gemini_doc.into()};
  if !v.valid(){return Err(Error::Scope)}Ok(v)
 }
 fn valid(&self)->bool{protocol::valid_id(&self.epoch)&&valid_doc(&self.chatgpt_doc)&&valid_doc(&self.gemini_doc)&&self.chatgpt_doc!=self.gemini_doc}
 fn doc(&self,p:Protocol)->&str{match p{Protocol::Chatgpt=>&self.chatgpt_doc,Protocol::Gemini=>&self.gemini_doc}}
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct HistoryBinding{pub path:PathBuf,pub sha256:String}
impl HistoryBinding{
 /// Expected hash must be supplied by trusted local rehearsal/provisioning.
 pub fn new(path:&Path,sha256:&str)->Result<Self>{
  if !is_digest(sha256){return Err(Error::Scope)}
  let h=Self{path:path.into(),sha256:sha256.into()};h.verify()?;Ok(h)
 }
 fn verify(&self)->Result<()>{
  let _=self.inspect(None)?;Ok(())
 }
 fn lookup(&self,id:&str,p:&str,fp:&str)->Result<HistoryDecision>{self.inspect(Some((id,p,fp)))}
 fn inspect(&self,key:Option<(&str,&str,&str)>)->Result<HistoryDecision>{
  if !is_digest(&self.sha256)||self.path.file_name().and_then(|s|s.to_str())!=Some("history-rehearsal.sqlite"){
    return Err(Error::Scope)}
  let parent=self.path.parent().ok_or(Error::Scope)?;private_dir(parent)?;
  // Rehearsal uses closed DELETE-mode SQLite. Never accept an index with
  // journal/WAL overlays because its hashed bytes would not define the view.
  no_sidecars(&self.path)?;
  let stamp=history_stamp_and_hash(&self.path,&self.sha256)?;
  let db=Connection::open_with_flags(&self.path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
  db.busy_timeout(Duration::from_secs(2)).map_err(sqlite_busy_or_storage)?;
  db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; BEGIN DEFERRED;").map_err(sqlite_busy_or_storage)?;
  if db.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?!=HISTORY_APP||
     db.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?!=1{return Err(Error::HistorySchema)}
  let result=if let Some((id,p,fp))=key{
   let row:Option<(Option<String>,Option<String>,i64,String)>=db.query_row("SELECT provider,fingerprint,ambiguous,state FROM history_identity WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
   match row{None=>HistoryDecision::NotFound,Some((Some(pp),Some(ff),0,state)) if pp==p&&ff==fp&&state=="HOLD"=>HistoryDecision::Exact,_=>HistoryDecision::ConflictOrUnknown}
  }else{
   validate_history_schema(&db)?;HistoryDecision::NotFound
  };
  // Rehash before leaving pinned read transaction. The immutable-by-contract
  // owner-only index is never opened for writing. Raw same-owner file attacks
  // outside SQLite are not a security boundary; verified digest is binding.
  no_sidecars(&self.path)?;
  if history_stamp_and_hash(&self.path,&self.sha256)?!=stamp{return Err(Error::HistoryChanged)}
  db.execute_batch("COMMIT").map_err(sqlite_busy_or_storage)?;
  Ok(result)
 }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum HistoryDecision{NotFound,Exact,ConflictOrUnknown}
#[derive(Debug,Clone,Serialize,PartialEq,Eq)]
pub struct ApprovalBinding{
 pub grant_id:String,pub epoch:String,pub provider:String,pub doc_id:String,pub request_id:String,pub fingerprint:String,
 pub action:String,pub profile_digest:Option<String>,pub issued_at:u64,pub expires_at:u64,
}
impl ApprovalBinding{
 /// Trusted local review only. This deterministic digest is an identity
 /// checksum, NOT authenticated consent merely because a caller generated it.
 pub fn reviewed(scope:&Scope,doc:&str,r:&ExtendedRequest,grant_id:&str,profile_digest:Option<&str>,issued_at:u64,expires_at:u64)->Result<Self>{
  check_request(scope,doc,r)?;
  if !protocol::valid_id(grant_id)||profile_digest.is_some_and(|d|!is_digest(d))||
     (profile_digest.is_some()&&!matches!(r.action,ExtendedAction::Run{..}|ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}))||
     (matches!(r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})&&(profile_digest.is_none()||grant_id.starts_with("policy-")))||
     (matches!(r.action,ExtendedAction::RunCapability{..})&&(!grant_id.starts_with("capability-")||profile_digest.is_some()))||expires_at<=issued_at||expires_at-issued_at>MAX_APPROVAL_TTL||expires_at>i64::MAX as u64{return Err(Error::InvalidApproval)}
  Ok(Self{grant_id:grant_id.into(),epoch:scope.epoch.clone(),provider:provider(r.protocol).into(),doc_id:doc.into(),
    request_id:r.id.clone(),fingerprint:r.fingerprint.clone(),action:action(r).into(),
    profile_digest:profile_digest.map(str::to_owned),issued_at,expires_at})
 }
 pub fn digest(&self)->Result<String>{Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(self).map_err(|_|Error::InvalidApproval)?)))}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Decision{Approved,Queued,Duplicate,HistoricalExact,HistoricalConflictOrUnknown,Conflict,MissingApproval,Expired,Held,Consumed}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExecutionLease{
 pub request_id:String,pub provider:String,pub doc_id:String,pub fingerprint:String,pub approval_digest:String,
 pub action:String,pub grant_id:String,pub profile_digest:Option<String>,pub worker:String,pub expires_at:u64,
 token:String,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Claim{Granted(ExecutionLease),Denied(Decision)}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Completion{Completed,Failed,Uncertain}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct TerminalDigest{pub state:String,pub receipt_digest:String}
pub struct Gate{conn:Connection,scope:Scope,history:HistoryBinding}
#[path="production_gate.rs"] mod production_gate;
pub use production_gate::{ProductionGate,ProductionGateStatusReader};
#[derive(Debug,Clone,Eq,PartialEq)]
struct ProductionBinding{proof_digest:String,queue_root_digest:String,dispatcher_root_digest:String}
fn production_root(root:&Path)->bool{root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with(PROD_PREFIX))}
fn production_root_identity(root:&Path)->Result<String>{
 private_dir(root)?;let m=fs::symlink_metadata(root).map_err(|_|Error::Scope)?;
 Ok(format!("{:x}",Sha256::digest(format!("production-global-gate-v1\n{}\n{}\n{:x}",m.dev(),m.ino(),Sha256::digest(root.as_os_str().as_encoded_bytes())).as_bytes())))
}
fn production_row(c:&Connection,id:&str)->Result<Option<ProductionBinding>>{
 Ok(c.query_row("SELECT proof_digest,queue_root_digest,dispatcher_root_digest FROM production_grants WHERE id=?1",[id],|r|Ok(ProductionBinding{proof_digest:r.get(0)?,queue_root_digest:r.get(1)?,dispatcher_root_digest:r.get(2)?})).optional()?)
}
fn owner()->u32{unsafe{libc::geteuid()}}
fn valid_doc(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn is_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn provider(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn action(r:&ExtendedRequest)->&'static str{match &r.action{
 ExtendedAction::RunCapability{..}=>"run_capability",ExtendedAction::Run{..}=>"run",ExtendedAction::RunRust{..}=>"run_rust",ExtendedAction::RunRegistered{..}=>"run_registered",ExtendedAction::ContextSnapshot{..}=>"context_snapshot",
 ExtendedAction::ContextOverview{..}=>"context_overview",ExtendedAction::ContextSearch{..}=>"context_search",
 ExtendedAction::Existing(a)=>match a{protocol::Action::ReadFile{..}=>"read_file",protocol::Action::ListFiles{..}=>"list_files",protocol::Action::ReadResult{..}=>"read_result",protocol::Action::FindResult{..}=>"find_result"}}}
fn check_request(scope:&Scope,doc:&str,r:&ExtendedRequest)->Result<()>{
 if !scope.valid()||scope.doc(r.protocol)!=doc{return Err(Error::Scope)}
 let checked=extended::parse_review_transport_request(r.protocol,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?;
 if checked!=*r||!protocol::valid_id(&r.id)||!is_digest(&r.fingerprint)||r.device_requirement!=DeviceRequirement::Background{return Err(Error::InvalidRequest)}
 Ok(())
}
fn private_dir(p:&Path)->Result<()>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||!m.is_dir()||m.uid()!=owner()||m.permissions().mode()&0o777!=0o700||p.canonicalize().map_err(|_|Error::Scope)?!=p{return Err(Error::Scope)}Ok(())
}
fn private_file(p:&Path)->Result<fs::Metadata>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::Scope)}Ok(m)
}
fn no_sidecars(path:&Path)->Result<()>{
 for suffix in ["-wal","-shm","-journal"]{
  let mut name=path.as_os_str().to_os_string();name.push(suffix);
  match fs::symlink_metadata(PathBuf::from(name)){Err(e) if e.kind()==ErrorKind::NotFound=>(),_=>return Err(Error::HistoryChanged)}
 }Ok(())
}
type Stamp=(u64,u64,u64,i64,i64,i64,i64);
fn stamp(m:&fs::Metadata)->Stamp{(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn history_stamp_and_hash(path:&Path,digest:&str)->Result<Stamp>{
 let before=private_file(path)?;if before.len()>MAX_HISTORY_BYTES{return Err(Error::Capacity)}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|Error::HistoryChanged)?;
 if stamp(&before)!=stamp(&f.metadata().map_err(|_|Error::HistoryChanged)?){return Err(Error::HistoryChanged)}
 let mut sha=Sha256::new();let mut buf=[0u8;32768];let mut size=0u64;
 loop{let n=f.read(&mut buf).map_err(|_|Error::HistoryChanged)?;if n==0{break}size+=n as u64;if size>MAX_HISTORY_BYTES{return Err(Error::Capacity)}sha.update(&buf[..n]);}
 let after=private_file(path)?;
 if stamp(&before)!=stamp(&after)||stamp(&before)!=stamp(&f.metadata().map_err(|_|Error::HistoryChanged)?)||size!=before.len()||format!("{:x}",sha.finalize())!=digest{return Err(Error::HistoryChanged)}
 Ok(stamp(&after))
}
fn validate_history_schema(db:&Connection)->Result<()>{
 let mut s=db.prepare("SELECT type,name,tbl_name FROM sqlite_master ORDER BY name").map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let objects=s.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?.collect::<rusqlite::Result<Vec<_>>>().map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let expected=[("table","history_identity","history_identity"),("table","projection_identity","projection_identity"),("table","rehearsal_meta","rehearsal_meta"),("index","sqlite_autoindex_history_identity_1","history_identity"),("index","sqlite_autoindex_projection_identity_1","projection_identity")];
 if objects.len()!=expected.len()||objects.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2){return Err(Error::HistorySchema)}
 let expected_cols=[
  ("history_identity",vec!["id","provider","fingerprint","original_status","doc_synced","auth_attempted","ambiguous","origin","disposition","state"]),
  ("projection_identity",vec!["id","fingerprint","original_status"]),("rehearsal_meta",vec!["kind","version"])];
 for (table,expected) in expected_cols{
  let mut q=db.prepare(&format!("PRAGMA table_info({table})")).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
  let cols=q.query_map([],|r|r.get::<_,String>(1)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?.collect::<rusqlite::Result<Vec<_>>>().map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
  if cols!=expected{return Err(Error::HistorySchema)}
 }
 let n:i64=db.query_row("SELECT count(*) FROM history_identity",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 if n>MAX_HISTORY_ROWS{return Err(Error::Capacity)}
 let valid:i64=db.query_row("SELECT count(*) FROM history_identity WHERE state='HOLD' AND ambiguous IN (0,1)",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let marker:i64=db.query_row("SELECT count(*) FROM rehearsal_meta WHERE kind='PRIVATE_METADATA_HOLD' AND version=1",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let total:i64=db.query_row("SELECT count(*) FROM rehearsal_meta",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let orphans:i64=db.query_row("SELECT count(*) FROM projection_identity p WHERE NOT EXISTS(SELECT 1 FROM history_identity h WHERE h.id=p.id)",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 let quick:String=db.query_row("PRAGMA quick_check(1)",[],|r|r.get(0)).map_err(|e|sqlite_error_as(e,Error::HistorySchema))?;
 if n!=valid||marker!=1||total!=1||orphans!=0||quick!="ok"{return Err(Error::HistorySchema)}
 Ok(())
}
fn new_file(path:&Path,bytes:&[u8])->Result<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Scope)?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)
}
#[derive(Debug)]
struct Row{provider:String,doc:String,fp:String,action:String,grant:Option<String>,digest:Option<String>,profile:Option<String>,issued:Option<u64>,expires:Option<u64>,state:String}
impl Row{fn matches(&self,doc:&str,r:&ExtendedRequest)->bool{self.provider==provider(r.protocol)&&self.doc==doc&&self.fp==r.fingerprint&&self.action==action(r)}}
fn row(tx:&Connection,id:&str)->Result<Option<Row>>{
 Ok(tx.query_row("SELECT provider,doc,fingerprint,action,grant_id,approval_digest,profile_digest,issued,expires,state FROM requests WHERE id=?1",[id],
  |r|Ok(Row{provider:r.get(0)?,doc:r.get(1)?,fp:r.get(2)?,action:r.get(3)?,grant:r.get(4)?,digest:r.get(5)?,profile:r.get(6)?,issued:r.get(7)?,expires:r.get(8)?,state:r.get(9)?})).optional().map_err(sqlite_busy_or_storage)?)
}
fn event(tx:&Transaction<'_>,id:&str,kind:&str,now:u64)->Result<()>{tx.execute("INSERT INTO events(id,kind,at)VALUES(?1,?2,?3)",params![id,kind,now])?;Ok(())}
fn valid_time(now:u64)->Result<()>{if now>i64::MAX as u64{return Err(Error::InvalidRequest)}Ok(())}
impl Gate{
 pub fn create(root:&Path,scope:Scope,history:HistoryBinding)->Result<Self>{
  if production_root(root){return Err(Error::Scope)}
  Self::create_inner(root,scope,history,None)
 }
 fn create_inner(root:&Path,scope:Scope,history:HistoryBinding,production_route:Option<&str>)->Result<Self>{
  if production_root(root)!=production_route.is_some()||production_route.is_some_and(|s|!is_digest(s)){return Err(Error::Scope)}
  Self::binding(root,&scope,&history)?;
  let parent=root.parent().ok_or(Error::Scope)?;
  if parent.canonicalize().map_err(|_|Error::Scope)?!=parent{return Err(Error::Scope)}
  fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Scope)?;
  private_dir(root)?;new_file(&root.join("identity"),if production_route.is_some(){PROD_MARKER.as_bytes()}else{MARKER.as_bytes()})?;
  let path=root.join("global.sqlite");new_file(&path,b"")?;
  let mut c=Self::connection(&path)?;
  let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  tx.execute_batch("CREATE TABLE binding(epoch TEXT NOT NULL,chatgpt_doc TEXT NOT NULL,gemini_doc TEXT NOT NULL,history_path TEXT NOT NULL,history_sha TEXT NOT NULL);
   CREATE TABLE requests(id TEXT PRIMARY KEY NOT NULL,provider TEXT NOT NULL,doc TEXT NOT NULL,fingerprint TEXT NOT NULL,action TEXT NOT NULL,
    grant_id TEXT UNIQUE,approval_digest TEXT UNIQUE,profile_digest TEXT,issued INTEGER,expires INTEGER,state TEXT NOT NULL,
    lease_token TEXT UNIQUE,worker TEXT,lease_expires INTEGER,receipt_digest TEXT);
   CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL);
   CREATE TABLE clock_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),high_water INTEGER NOT NULL CHECK(high_water>=0)); INSERT INTO clock_state VALUES(1,0);
   CREATE TABLE dispatch_permits(id TEXT PRIMARY KEY NOT NULL,root_digest TEXT NOT NULL,started_at INTEGER NOT NULL);
   CREATE INDEX states ON requests(state,lease_expires);")?;
  tx.execute("INSERT INTO binding VALUES(?1,?2,?3,?4,?5)",params![scope.epoch,scope.chatgpt_doc,scope.gemini_doc,history.path.to_str().ok_or(Error::Scope)?,history.sha256])?;
  if let Some(route)=production_route{
   tx.execute_batch("CREATE TABLE production_gate(route_digest TEXT NOT NULL,root_digest TEXT NOT NULL);
    CREATE TABLE production_grants(id TEXT PRIMARY KEY NOT NULL,proof_digest TEXT UNIQUE NOT NULL,queue_root_digest TEXT NOT NULL,dispatcher_root_digest TEXT NOT NULL);")?;
   tx.execute("INSERT INTO production_gate VALUES(?1,?2)",params![route,production_root_identity(root)?])?;
  }
  tx.pragma_update(None,"application_id",APP)?;tx.pragma_update(None,"user_version",VERSION)?;tx.commit()?;
  File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
  Ok(Self{conn:c,scope,history})
 }
 pub fn reopen(root:&Path,scope:Scope,history:HistoryBinding)->Result<Self>{
  if production_root(root){return Err(Error::Scope)}
  Self::reopen_inner(root,scope,history,None)
 }
 fn reopen_inner(root:&Path,scope:Scope,history:HistoryBinding,production_route:Option<&str>)->Result<Self>{
  if production_root(root)!=production_route.is_some()||production_route.is_some_and(|s|!is_digest(s)){return Err(Error::Scope)}
  Self::binding(root,&scope,&history)?;private_dir(root)?;
  let marker=root.join("identity");let expected=if production_route.is_some(){PROD_MARKER}else{MARKER};if private_file(&marker)?.len()!=expected.len() as u64||fs::read(&marker).map_err(|_|Error::Scope)?!=expected.as_bytes(){return Err(Error::Scope)}
  let path=root.join("global.sqlite");private_file(&path)?;
  let read=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(sqlite_busy_or_storage)?;Self::check_db(&read,&scope,&history)?;Self::check_production(&read,root,production_route)?;drop(read);
  let mut c=Self::connection(&path)?;Self::check_db(&c,&scope,&history)?;Self::check_production(&c,root,production_route)?;
  // Production check_production already requires VERSION. Avoid an otherwise
  // unnecessary immediate write transaction on every production cycle.
  if production_route.is_none(){Self::migrate_clock(&mut c)?;}Self::clock_floor(&c)?;
  Ok(Self{conn:c,scope,history})
 }
 fn check_production(c:&Connection,root:&Path,route:Option<&str>)->Result<()>{
  let count:i64=c.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('production_gate','production_grants')",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  let Some(route)=route else{return if count==0{Ok(())}else{Err(Error::Scope)}};
  if count!=2||c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(sqlite_busy_or_storage)?!=VERSION||
   c.query_row("SELECT count(*) FROM production_gate",[],|r|r.get::<_,i64>(0)).map_err(sqlite_busy_or_storage)?!=1{return Err(Error::Scope)}
  let found:(String,String)=c.query_row("SELECT route_digest,root_digest FROM production_gate",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sqlite_busy_or_storage)?;
  if found!=(route.to_owned(),production_root_identity(root)?){return Err(Error::Scope)}
  let missing:i64=c.query_row("SELECT count(*) FROM requests r LEFT JOIN production_grants p ON p.id=r.id WHERE r.grant_id IS NOT NULL AND p.id IS NULL",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  let orphan:i64=c.query_row("SELECT count(*) FROM production_grants p LEFT JOIN requests r ON r.id=p.id WHERE r.id IS NULL OR r.grant_id IS NULL",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  if missing!=0||orphan!=0{return Err(Error::Scope)}Ok(())
 }
 fn binding(root:&Path,scope:&Scope,history:&HistoryBinding)->Result<()>{
  if !scope.valid()||!root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-global-admission-"))||
   history.path.starts_with(root)||root.starts_with(history.path.parent().ok_or(Error::Scope)?){return Err(Error::Scope)}
  history.verify()
 }
 fn connection(path:&Path)->Result<Connection>{
  private_file(path)?;
  for suffix in ["-journal","-wal","-shm"]{
   let mut name=path.as_os_str().to_os_string();name.push(suffix);let p=PathBuf::from(name);
   match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e) if e.kind()==ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Scope)}
  }
  let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(sqlite_busy_or_storage)?;
  c.busy_timeout(Duration::from_secs(3)).map_err(sqlite_busy_or_storage)?;c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;").map_err(sqlite_busy_or_storage)?;Ok(c)
 }
 fn check_db(c:&Connection,scope:&Scope,h:&HistoryBinding)->Result<()>{
  if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)).map_err(sqlite_busy_or_storage)?!=APP||!matches!(c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(sqlite_busy_or_storage)?,1|VERSION){return Err(Error::Scope)}
  let n:i64=c.query_row("SELECT count(*) FROM binding",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  let binding:(String,String,String,String,String)=c.query_row("SELECT epoch,chatgpt_doc,gemini_doc,history_path,history_sha FROM binding",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(sqlite_busy_or_storage)?;
  if n!=1||binding!=(scope.epoch.clone(),scope.chatgpt_doc.clone(),scope.gemini_doc.clone(),h.path.to_str().ok_or(Error::Scope)?.into(),h.sha256.clone()){return Err(Error::Scope)}Ok(())
 }
 // Stage10 synthetic v1 migration only. Preserve all IDs and expiries;
 // derive floor from maximum recorded committed event (no resetting to zero).
 fn migrate_clock(c:&mut Connection)->Result<()>{
  let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let v:i64=tx.query_row("PRAGMA user_version",[],|r|r.get(0))?;
  match v{
   1=>{
    tx.execute_batch("CREATE TABLE clock_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),high_water INTEGER NOT NULL CHECK(high_water>=0)); INSERT INTO clock_state SELECT 1,COALESCE(MAX(at),0) FROM events; CREATE TABLE dispatch_permits(id TEXT PRIMARY KEY NOT NULL,root_digest TEXT NOT NULL,started_at INTEGER NOT NULL);")?;
    tx.pragma_update(None,"user_version",VERSION)?;
   },
   VERSION=>(),_=>return Err(Error::Scope),
  }
  tx.commit()?;Ok(())
 }
 fn clock_floor(c:&Connection)->Result<u64>{
  let n:i64=c.query_row("SELECT count(*) FROM clock_state",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  if n!=1{return Err(Error::Scope)}
  let floor:u64=c.query_row("SELECT high_water FROM clock_state WHERE singleton=1",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;
  valid_time(floor)?;Ok(floor)
 }
 pub fn trusted_clock_floor(&self)->Result<u64>{Self::clock_floor(&self.conn)}
 /// Trusted local time only, never a request's timestamp. Persist observation
 /// independently of admission, including requests that later fail checks.
 /// An earlier value fails closed; it cannot renew or reopen an expiry.
 pub fn observe_trusted_clock(&mut self,now:u64)->Result<()>{
  valid_time(now)?;
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sqlite_busy_or_storage)?;
  let floor=Self::clock_floor(&tx)?;if now<floor{return Err(Error::ClockRollback)}
  if now>floor{tx.execute("UPDATE clock_state SET high_water=?1 WHERE singleton=1",[now]).map_err(sqlite_busy_or_storage)?;}
  tx.commit().map_err(sqlite_busy_or_storage)?;Ok(())
 }
 /// The admission transaction must independently recheck the committed floor.
 /// Another local process may have advanced the clock while history/receipt
 /// evidence was being read. A stale operation then fails without a write.
 fn assert_clock(tx:&Transaction<'_>,now:u64)->Result<()>{
  if now<Self::clock_floor(tx)?{return Err(Error::ClockRollback)}
  Ok(())
 }
 fn history(&mut self,doc:&str,r:&ExtendedRequest,now:u64)->Result<Option<Decision>>{
  let found=self.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?;
  let (decision,kind)=match found{HistoryDecision::NotFound=>return Ok(None),HistoryDecision::Exact=>(Decision::HistoricalExact,"HISTORICAL_EXACT"),HistoryDecision::ConflictOrUnknown=>(Decision::HistoricalConflictOrUnknown,"HISTORICAL_CONFLICT")};
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sqlite_busy_or_storage)?;Self::assert_clock(&tx,now)?;
  let exists=row(&tx,&r.id)?.is_some();
  if !exists{
   let n:i64=tx.query_row("SELECT count(*) FROM requests",[],|r|r.get(0)).map_err(sqlite_busy_or_storage)?;if n>=MAX_LIVE_ROWS{return Err(Error::Capacity)}
   tx.execute("INSERT INTO requests(id,provider,doc,fingerprint,action,state)VALUES(?1,?2,?3,?4,?5,'HISTORICAL_HOLD')",params![r.id,provider(r.protocol),doc,r.fingerprint,action(r)]).map_err(sqlite_busy_or_storage)?;
   event(&tx,&r.id,kind,now)?;
  }
  tx.commit().map_err(sqlite_busy_or_storage)?;Ok(Some(decision))
 }
 /// Trusted local operator only. Never invoke from Docs input or synthesize
 /// approval from a selector. Digest must be independently locally reviewed.
 pub fn approve_local(&mut self,binding:&ApprovalBinding,local_digest:&str,r:&ExtendedRequest,now:u64)->Result<Decision>{
  self.approve_inner(binding,local_digest,r,now,None)
 }
 fn approve_inner(&mut self,binding:&ApprovalBinding,local_digest:&str,r:&ExtendedRequest,now:u64,production:Option<&ProductionBinding>)->Result<Decision>{
  // The new native action cannot use the older generic staging grant API.
  // Only ProductionGate supplies the verified owner-local opaque proof.
  if matches!(r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})&&production.is_none(){return Err(Error::InvalidApproval)}
  self.observe_trusted_clock(now)?;
  let expected=ApprovalBinding::reviewed(&self.scope,&binding.doc_id,r,&binding.grant_id,binding.profile_digest.as_deref(),binding.issued_at,binding.expires_at)?;
  if &expected!=binding||binding.digest()?!=local_digest||now<binding.issued_at||now>=binding.expires_at{return Err(Error::InvalidApproval)}
  if let Some(d)=self.history(&binding.doc_id,r,now)?{return Ok(d)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  if let Some(old)=row(&tx,&r.id)?{
   if old.matches(&binding.doc_id,r)&&old.digest.as_deref()==Some(local_digest)&&
      match production{Some(p)=>production_row(&tx,&r.id)?.as_ref()==Some(p),None=>true}{
    return Ok(match old.state.as_str(){"APPROVED"|"QUEUED"=>Decision::Duplicate,"RUNNING"|"COMPLETED"|"FAILED"=>Decision::Consumed,_=>Decision::Held})
   }
   // A conflicting locally reviewed grant is genuine ambiguity, unlike
   // an untrusted changed request: freeze unstarted work, never rewrite old.
   if matches!(old.state.as_str(),"APPROVED"|"QUEUED"){tx.execute("UPDATE requests SET state='CONFLICT_HOLD' WHERE id=?1",[&r.id])?;}
   event(&tx,&r.id,"LOCAL_APPROVAL_CONFLICT",now)?;tx.commit()?;return Ok(Decision::Conflict)
  }
  let collision:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE grant_id=?1 OR approval_digest=?2)",params![binding.grant_id,local_digest],|r|r.get(0))?;
  if collision{return Ok(Decision::Conflict)}
  let n:i64=tx.query_row("SELECT count(*) FROM requests",[],|r|r.get(0))?;if n>=MAX_LIVE_ROWS{return Err(Error::Capacity)}
  tx.execute("INSERT INTO requests(id,provider,doc,fingerprint,action,grant_id,approval_digest,profile_digest,issued,expires,state)
   VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'APPROVED')",
   params![r.id,binding.provider,binding.doc_id,r.fingerprint,binding.action,binding.grant_id,local_digest,binding.profile_digest,binding.issued_at,binding.expires_at])?;
  if let Some(p)=production{
   tx.execute("INSERT INTO production_grants VALUES(?1,?2,?3,?4)",params![r.id,p.proof_digest,p.queue_root_digest,p.dispatcher_root_digest])?;
  }
  event(&tx,&r.id,"LOCAL_APPROVED",now)?;tx.commit()?;Ok(Decision::Approved)
 }
 /// Remote input can only select a pre-existing exact local grant. An
 /// unapproved input never reserves fresh IDs; a conflict cannot alter an
 /// approved original identity. No profile digest is accepted from Docs.
 pub fn admit(&mut self,doc:&str,r:&ExtendedRequest,now:u64)->Result<Decision>{
  self.observe_trusted_clock(now)?;check_request(&self.scope,doc,r)?;
  if let Some(d)=self.history(doc,r,now)?{return Ok(d)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  let Some(old)=row(&tx,&r.id)?else{return Ok(Decision::MissingApproval)};
  if !old.matches(doc,r){return Ok(Decision::Conflict)}
  if !matches!(old.state.as_str(),"APPROVED"|"QUEUED"){
   return Ok(if matches!(old.state.as_str(),"RUNNING"|"COMPLETED"|"FAILED"){Decision::Consumed}else{Decision::Held})
  }
  if old.issued.is_none_or(|issued|now<issued)||old.expires.is_none_or(|expires|now>=expires){
   tx.execute("UPDATE requests SET state='EXPIRED_HOLD' WHERE id=?1",[&r.id])?;event(&tx,&r.id,"APPROVAL_EXPIRED",now)?;tx.commit()?;return Ok(Decision::Expired)
  }
  if old.state=="QUEUED"{return Ok(Decision::Duplicate)}
  tx.execute("UPDATE requests SET state='QUEUED' WHERE id=?1",[&r.id])?;event(&tx,&r.id,"QUEUED",now)?;tx.commit()?;Ok(Decision::Queued)
 }
 /// One global claim. No retry/requeue even for reads, and a claim is not
 /// execution authorization beyond independently verified runner policy.
 pub fn claim(&mut self,doc:&str,r:&ExtendedRequest,local_digest:&str,worker:&str,now:u64,ttl:u64)->Result<Claim>{
  self.observe_trusted_clock(now)?;check_request(&self.scope,doc,r)?;
  if !is_digest(local_digest)||!protocol::valid_id(worker)||!(1..=120).contains(&ttl){return Err(Error::InvalidRequest)}
  let expires=now.checked_add(ttl).ok_or(Error::InvalidRequest)?;valid_time(expires)?;
  if let Some(d)=self.history(doc,r,now)?{return Ok(Claim::Denied(d))}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  let Some(old)=row(&tx,&r.id)?else{return Ok(Claim::Denied(Decision::MissingApproval))};
  if !old.matches(doc,r)||old.digest.as_deref()!=Some(local_digest){return Ok(Claim::Denied(Decision::Conflict))}
  if old.state!="QUEUED"{return Ok(Claim::Denied(match old.state.as_str(){"APPROVED"=>Decision::MissingApproval,"RUNNING"|"COMPLETED"|"FAILED"=>Decision::Consumed,_=>Decision::Held}))}
  if old.issued.is_none_or(|t|now<t)||old.expires.is_none_or(|t|now>=t){
   tx.execute("UPDATE requests SET state='EXPIRED_HOLD' WHERE id=?1",[&r.id])?;event(&tx,&r.id,"APPROVAL_EXPIRED",now)?;tx.commit()?;return Ok(Claim::Denied(Decision::Expired))
  }
  let grant_id=old.grant.clone().ok_or(Error::Storage)?;
  let mut bytes=[0u8;32];getrandom::getrandom(&mut bytes).map_err(|_|Error::Storage)?;
  let token=bytes.iter().map(|b|format!("{b:02x}")).collect::<String>();
  if tx.execute("UPDATE requests SET state='RUNNING',lease_token=?1,worker=?2,lease_expires=?3 WHERE id=?4 AND state='QUEUED'",params![token,worker,expires,r.id])?!=1{return Err(Error::Storage)}
  event(&tx,&r.id,"CLAIMED",now)?;tx.commit()?;
  Ok(Claim::Granted(ExecutionLease{request_id:r.id.clone(),provider:old.provider,doc_id:old.doc,fingerprint:old.fp,approval_digest:local_digest.into(),action:old.action,grant_id,profile_digest:old.profile,worker:worker.into(),expires_at:expires,token}))
 }
 fn owns(tx:&Transaction<'_>,lease:&ExecutionLease,now:u64)->Result<bool>{
  Ok(tx.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1 AND provider=?2 AND doc=?3 AND fingerprint=?4 AND approval_digest=?5 AND action=?6 AND grant_id=?7 AND profile_digest IS ?8 AND worker=?9 AND lease_token=?10 AND state='RUNNING' AND lease_expires>?11)",
   params![lease.request_id,lease.provider,lease.doc_id,lease.fingerprint,lease.approval_digest,lease.action,lease.grant_id,lease.profile_digest,lease.worker,lease.token,now],|r|r.get(0))?)
 }
 /// Read-only-in-effect lease check immediately after a separate trusted local
 /// dispatcher has independently verified its approval, grant and profile.
 /// Gate checks the same exact identity and live fencing token; it does not
 /// authorize an action on its own.
 pub fn verify_execution_lease(&mut self,lease:&ExecutionLease,doc:&str,r:&ExtendedRequest,
       locally_verified_grant_id:&str,locally_verified_approval_digest:&str,
       locally_verified_profile_digest:Option<&str>,now:u64)->Result<bool>{
  self.observe_trusted_clock(now)?;check_request(&self.scope,doc,r)?;
  if lease.request_id!=r.id||lease.provider!=provider(r.protocol)||lease.doc_id!=doc||lease.fingerprint!=r.fingerprint||
   lease.action!=action(r)||lease.grant_id!=locally_verified_grant_id||
   lease.approval_digest!=locally_verified_approval_digest||lease.profile_digest.as_deref()!=locally_verified_profile_digest{return Ok(false)}
  if self.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  let grant_live:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1 AND issued<=?2 AND expires>?2)",params![lease.request_id,now],|r|r.get(0))?;
  if !grant_live{return Ok(false)}
  Self::owns(&tx,lease,now)
 }
 /// Durable one-time start permit. Even a copied live lease cannot start
 /// a second action in the same or a different separately provisioned local
 /// dispatcher root. Root digest is derived by trusted Dispatcher only.
 /// Call immediately before dispatch, after all independent grant checks.
 pub fn consume_dispatch_permit(&mut self,lease:&ExecutionLease,doc:&str,r:&ExtendedRequest,
      locally_verified_grant_id:&str,locally_verified_approval_digest:&str,
      locally_verified_profile_digest:Option<&str>,root_digest:&str,now:u64)->Result<bool>{
  if !is_digest(root_digest){return Err(Error::InvalidRequest)}
  if !self.verify_execution_lease(lease,doc,r,locally_verified_grant_id,locally_verified_approval_digest,locally_verified_profile_digest,now)?{return Ok(false)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  if !Self::owns(&tx,lease,now)?{return Ok(false)}
  let grant_live:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1 AND issued<=?2 AND expires>?2)",params![lease.request_id,now],|r|r.get(0))?;
  if !grant_live{return Ok(false)}
  if tx.execute("INSERT OR IGNORE INTO dispatch_permits(id,root_digest,started_at)VALUES(?1,?2,?3)",params![lease.request_id,root_digest,now])?!=1{return Ok(false)}
  event(&tx,&lease.request_id,"DISPATCH_PERMIT_CONSUMED",now)?;tx.commit()?;Ok(true)
 }
 pub fn renew(&mut self,lease:&ExecutionLease,now:u64,ttl:u64)->Result<bool>{
  self.observe_trusted_clock(now)?;if !(1..=120).contains(&ttl){return Err(Error::InvalidRequest)}
  let expires=now.checked_add(ttl).ok_or(Error::InvalidRequest)?;valid_time(expires)?;
  if self.history.lookup(&lease.request_id,&lease.provider,&lease.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  if !Self::owns(&tx,lease,now)?{return Ok(false)}
  tx.execute("UPDATE requests SET lease_expires=MAX(lease_expires,?1) WHERE id=?2",params![expires,lease.request_id])?;
  event(&tx,&lease.request_id,"RENEWED",now)?;tx.commit()?;Ok(true)
 }
 /// Low-level digest-only old fixture/compatibility path for explicit
 /// rustfixture IDs in synthetic scope epochs only. Actual
 /// native dispatcher integration MUST use finish_dispatch_receipt below.
 /// Uncertain outcome is allowed even if the process never started.
 pub fn finish(&mut self,lease:&ExecutionLease,now:u64,outcome:Completion,receipt_digest:Option<&str>)->Result<bool>{
  self.observe_trusted_clock(now)?;
  if match outcome{Completion::Completed|Completion::Failed=>receipt_digest.is_none_or(|s|!is_digest(s)),Completion::Uncertain=>receipt_digest.is_some()}{return Err(Error::InvalidRequest)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  if !Self::owns(&tx,lease,now)?{return Ok(false)}
  // Old synthetic stage10 fixture-only compatibility route. Ordinary V1
  // identifiers must use exact separately verified dispatcher receipt, even
  // with a consumed start permit. No raw terminal digest path for ordinary IDs.
  if outcome!=Completion::Uncertain&&
     !(lease.request_id.starts_with("rustfixture-")&&self.scope.epoch.starts_with("synthetic-")){return Ok(false)}
  let state=match outcome{Completion::Completed=>"COMPLETED",Completion::Failed=>"FAILED",Completion::Uncertain=>"UNCERTAIN_HOLD"};
  tx.execute("UPDATE requests SET state=?1,receipt_digest=?2,lease_token=NULL,worker=NULL,lease_expires=NULL WHERE id=?3",params![state,receipt_digest,lease.request_id])?;
  event(&tx,&lease.request_id,state,now)?;tx.commit()?;Ok(true)
 }
 /// Native terminal completion: require a still-live exact lease, the
 /// same root that consumed its one-time start permit and a separate durable
 /// terminal receipt verified by the independently scoped Dispatcher.
 pub fn finish_dispatch_receipt(&mut self,lease:&ExecutionLease,doc:&str,r:&ExtendedRequest,
     dispatcher:&crate::action_dispatch::Dispatcher,expected_receipt_digest:&str,now:u64)->Result<bool>{
  self.observe_trusted_clock(now)?;check_request(&self.scope,doc,r)?;
  if !is_digest(expected_receipt_digest){return Err(Error::ReceiptMismatch)}
  if lease.request_id!=r.id||lease.provider!=provider(r.protocol)||lease.doc_id!=doc||
    lease.fingerprint!=r.fingerprint||lease.action!=action(r){return Ok(false)}
  let root_digest=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let permitted:Option<String>=self.conn.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if !is_digest(&root_digest)||permitted.as_deref()!=Some(&root_digest){return Err(Error::ReceiptMismatch)}
  let receipt=dispatcher.verified_terminal_receipt(doc,r,&lease.grant_id,lease.profile_digest.as_deref(),&lease.approval_digest)
      .map_err(|_|Error::ReceiptMismatch)?;
  if receipt.request_id!=r.id||receipt.fingerprint!=r.fingerprint||receipt.action!=action(r){return Err(Error::ReceiptMismatch)}
  let status=match receipt.status.as_str(){"completed"=>"COMPLETED","failed"=>"FAILED",_=>return Err(Error::ReceiptMismatch)};
  let digest=format!("{:x}",Sha256::digest(serde_json::to_vec(&receipt).map_err(|_|Error::ReceiptMismatch)?));
  if digest!=expected_receipt_digest{return Err(Error::ReceiptMismatch)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  if !Self::owns(&tx,lease,now)?{return Ok(false)}
  let permitted:Option<String>=tx.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if permitted.as_deref()!=Some(&root_digest){return Err(Error::ReceiptMismatch)}
  tx.execute("UPDATE requests SET state=?1,receipt_digest=?2,lease_token=NULL,worker=NULL,lease_expires=NULL WHERE id=?3",params![status,digest,r.id])?;
  event(&tx,&r.id,"EXACT_LOCAL_RECEIPT_COMPLETED",now)?;tx.commit()?;Ok(true)
 }
 /// Recovery only, never dispatch: the separate, locked legacy-test
 /// Dispatcher must independently verify the stored exact local approval and
 /// profile binding, and return an existing durable terminal receipt. Raw Doc
 /// content or a caller-supplied digest alone cannot release UNCERTAIN_HOLD.
 pub fn reconcile_dispatch_receipt(&mut self,doc:&str,r:&ExtendedRequest,local_digest:&str,
     dispatcher:&crate::action_dispatch::Dispatcher,expected_receipt_digest:&str,now:u64)->Result<bool>{
  self.observe_trusted_clock(now)?;check_request(&self.scope,doc,r)?;
  if !is_digest(local_digest)||!is_digest(expected_receipt_digest){return Err(Error::ReceiptMismatch)}
  if self.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  let Some(old)=row(&self.conn,&r.id)?else{return Ok(false)};
  if old.state!="UNCERTAIN_HOLD"||!old.matches(doc,r)||old.digest.as_deref()!=Some(local_digest){return Ok(false)}
  let grant=old.grant.as_deref().ok_or(Error::ReceiptMismatch)?;
  let root_digest=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let permitted:Option<String>=self.conn.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if !is_digest(&root_digest)||permitted.as_deref()!=Some(&root_digest){return Err(Error::ReceiptMismatch)}
  let receipt=dispatcher.verified_terminal_receipt(doc,r,grant,old.profile.as_deref(),local_digest)
       .map_err(|_|Error::ReceiptMismatch)?;
  if receipt.request_id!=r.id||receipt.fingerprint!=r.fingerprint||receipt.action!=action(r){
   return Err(Error::ReceiptMismatch)
  }
  let status=match receipt.status.as_str(){"completed"=>"COMPLETED","failed"=>"FAILED",_=>return Err(Error::ReceiptMismatch)};
  let encoded=serde_json::to_vec(&receipt).map_err(|_|Error::ReceiptMismatch)?;
  let digest=format!("{:x}",Sha256::digest(&encoded));
  if digest!=expected_receipt_digest{return Err(Error::ReceiptMismatch)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  let Some(current)=row(&tx,&r.id)?else{return Ok(false)};
  if current.state!="UNCERTAIN_HOLD"||!current.matches(doc,r)||current.digest.as_deref()!=Some(local_digest)||
      current.grant!=old.grant||current.profile!=old.profile{return Ok(false)}
  let permitted:Option<String>=tx.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if permitted.as_deref()!=Some(&root_digest){return Err(Error::ReceiptMismatch)}
  if tx.execute("UPDATE requests SET state=?1,receipt_digest=?2 WHERE id=?3 AND state='UNCERTAIN_HOLD' AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL",
     params![status,digest,r.id])?!=1{return Ok(false)}
  event(&tx,&r.id,"EXACT_LOCAL_RECEIPT_RECONCILED",now)?;tx.commit()?;Ok(true)
 }
 pub fn recover_expired(&mut self,now:u64)->Result<usize>{
  self.observe_trusted_clock(now)?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::assert_clock(&tx,now)?;
  let ids={let mut s=tx.prepare("SELECT id FROM requests WHERE state='RUNNING' AND lease_expires<=?1 ORDER BY id")?;let r=s.query_map([now],|r|r.get::<_,String>(0))?;r.collect::<rusqlite::Result<Vec<_>>>()?};
  let n=tx.execute("UPDATE requests SET state='UNCERTAIN_HOLD',lease_token=NULL,worker=NULL,lease_expires=NULL WHERE state='RUNNING' AND lease_expires<=?1",[now])?;
  for id in ids{event(&tx,&id,"EXPIRED_NEVER_REPLAY",now)?}tx.commit()?;Ok(n)
 }
 pub fn state(&self,id:&str)->Result<Option<String>>{if !protocol::valid_id(id){return Err(Error::InvalidRequest)}Ok(row(&self.conn,id)?.map(|r|r.state))}
 pub fn terminal_digest(&self,doc:&str,r:&ExtendedRequest)->Result<Option<TerminalDigest>>{
  check_request(&self.scope,doc,r)?;
  let Some(old)=row(&self.conn,&r.id)?else{return Ok(None)};
  if !old.matches(doc,r)||!matches!(old.state.as_str(),"COMPLETED"|"FAILED"){return Ok(None)}
  let digest:String=self.conn.query_row("SELECT receipt_digest FROM requests WHERE id=?1",[&r.id],|r|r.get(0))?;
  if !is_digest(&digest){return Err(Error::Storage)}
  Ok(Some(TerminalDigest{state:old.state,receipt_digest:digest}))
 }
}
