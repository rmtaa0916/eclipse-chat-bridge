//! Stage13 offline rollback rehearsal. No queue migration, no execution,
//! no live database mutation, no credential or payload copying. A sealed union
//! ledger is evidence for a future deny-before-admission integration only.
#![cfg(target_os="linux")]
use crate::{action_dispatch::Dispatcher,global_admission::{HistoryBinding,Scope},protocol,review_registry::ReviewedEntry};
use rusqlite::{params,Connection,OpenFlags,OptionalExtension};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{Read,ErrorKind},
 os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf},time::Duration};
const OLD_APP:i64=0x52424841;
const NATIVE_APP:i64=0x52414754;
const APP:i64=0x52424855;
const VERSION:i64=1;
const MAX_ROWS:i64=100_000;
const MAX_BYTES:u64=128*1024*1024;
const DEST:&str="rollback-tombstones.sqlite";
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Changed,Schema,Capacity,Storage,NotDrained,Evidence}
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Storage}}
#[derive(Debug,Clone,Eq,PartialEq)]pub struct PinnedGlobal{path:PathBuf,sha256:String}
impl PinnedGlobal{
 /// Explicit, **offline copied/sealed** source only. Hash supplied by trusted
 /// local operator after drain. This does not stop the original service or
 /// certify the snapshot's capture time.
 pub fn new(path:&Path,sha256:&str)->Result<Self>{
  if path.file_name().and_then(|s|s.to_str())!=Some("global.sqlite")||
    !path.parent().and_then(|s|s.file_name()).and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-stage-rollback-snapshot-"))||!digest(sha256){return Err(Error::Scope)}
  pin(path,sha256)?;Ok(Self{path:path.into(),sha256:sha256.into()})
 }
}
/// Trusted registry entry plus separate exact dispatcher store. No raw receipt
/// or remote claim can be passed as proof.
pub struct ReceiptEvidence<'a>{pub entry:&'a ReviewedEntry,pub dispatcher:&'a Dispatcher}
#[derive(Default,Debug,Serialize,Eq,PartialEq)]pub struct Summary{
 pub old_rows:u64,pub native_rows:u64,pub union_rows:u64,pub overlapping_ids:u64,pub ambiguous_ids:u64,
 pub native_permits:u64,pub verified_terminal:u64,pub unverified_terminal:u64,pub evidence_mismatches:u64,
 pub native_states:BTreeMap<String,u64>,pub all_hold:bool,pub runnable:bool,
}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Lookup{NotFound,ExactHold,ConflictOrUnknownHold}
fn owner()->u32{unsafe{libc::geteuid()}}
fn digest(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn private_dir(p:&Path)->Result<()>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=p||!m.is_dir()||m.uid()!=owner()||m.mode()&0o777!=0o700{return Err(Error::Scope)}Ok(())
}
type Stamp=(u64,u64,u64,i64,i64,i64,i64);
fn stamp(m:&fs::Metadata)->Stamp{(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn meta(p:&Path)->Result<fs::Metadata>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.mode()&0o777!=0o600{return Err(Error::Scope)}
 if m.len()>MAX_BYTES{return Err(Error::Capacity)}Ok(m)
}
fn sidecars(p:&Path)->Result<()>{
 for ext in ["-wal","-shm","-journal"]{let mut s=p.as_os_str().to_os_string();s.push(ext);match fs::symlink_metadata(PathBuf::from(s)){Err(e) if e.kind()==ErrorKind::NotFound=>{},_=>return Err(Error::Changed)}}Ok(())
}
fn pin(p:&Path,expected:&str)->Result<Stamp>{
 private_dir(p.parent().ok_or(Error::Scope)?)?;sidecars(p)?;
 let before=meta(p)?;let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(p).map_err(|_|Error::Changed)?;
 if stamp(&f.metadata().map_err(|_|Error::Changed)?)!=stamp(&before){return Err(Error::Changed)}
 let mut s=Sha256::new();let mut b=[0u8;32768];let mut n=0u64;
 loop{let r=f.read(&mut b).map_err(|_|Error::Changed)?;if r==0{break}n+=r as u64;if n>MAX_BYTES{return Err(Error::Capacity)}s.update(&b[..r]);}
 if n!=before.len()||stamp(&meta(p)?)!=stamp(&before)||stamp(&f.metadata().map_err(|_|Error::Changed)?)!=stamp(&before)||format!("{:x}",s.finalize())!=expected{return Err(Error::Changed)}
 sidecars(p)?;Ok(stamp(&before))
}
fn ro(p:&Path,app:i64,version:i64)->Result<Connection>{
 let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
 c.busy_timeout(Duration::from_secs(2))?;
 c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA mmap_size=0; PRAGMA cache_size=-2048; BEGIN DEFERRED;")?;
 if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?!=app||
    c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?!=version||
    c.query_row("PRAGMA quick_check(1)",[],|r|r.get::<_,String>(0))?!="ok"{return Err(Error::Schema)}Ok(c)
}
fn bounded_count(c:&Connection,sql:&str)->Result<u64>{
 let n:i64=c.query_row(sql,[],|r|r.get(0))?;if !(0..=MAX_ROWS).contains(&n){return Err(Error::Capacity)}Ok(n as u64)
}
fn columns(c:&Connection,table:&str,expected:&[&str])->Result<()>{
 let mut s=c.prepare(&format!("PRAGMA table_info({table})"))?;
 let names=s.query_map([],|r|r.get::<_,String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
 if names!=expected{return Err(Error::Schema)}Ok(())
}
fn check_global(c:&Connection,s:&Scope,h:&HistoryBinding)->Result<()>{
 let binding:(String,String,String,String,String)=c.query_row("SELECT epoch,chatgpt_doc,gemini_doc,history_path,history_sha FROM binding",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
 if c.query_row("SELECT count(*) FROM binding",[],|r|r.get::<_,i64>(0))?!=1||
 binding!=(s.epoch.clone(),s.chatgpt_doc.clone(),s.gemini_doc.clone(),h.path.to_str().ok_or(Error::Scope)?.into(),h.sha256.clone()){return Err(Error::Schema)}
 columns(c,"requests",&["id","provider","doc","fingerprint","action","grant_id","approval_digest","profile_digest","issued","expires","state","lease_token","worker","lease_expires","receipt_digest"])?;
 columns(c,"dispatch_permits",&["id","root_digest","started_at"])?;
 columns(c,"events",&["seq","id","kind","at"])?;
 if c.query_row("SELECT count(*) FROM events e LEFT JOIN requests r ON e.id=r.id WHERE r.id IS NULL",[],|r|r.get::<_,i64>(0))?!=0{return Err(Error::Schema)}
 let invalid:i64=c.query_row("SELECT count(*) FROM requests WHERE state NOT IN ('APPROVED','QUEUED','RUNNING','COMPLETED','FAILED','CONFLICT_HOLD','EXPIRED_HOLD','UNCERTAIN_HOLD','HISTORICAL_HOLD') OR provider NOT IN('chatgpt','gemini')",[],|r|r.get(0))?;
 if invalid!=0{return Err(Error::Schema)}
 let running:i64=c.query_row("SELECT count(*) FROM requests WHERE state='RUNNING' OR lease_token IS NOT NULL OR worker IS NOT NULL OR lease_expires IS NOT NULL",[],|r|r.get(0))?;
 if running!=0{return Err(Error::NotDrained)}
 if c.query_row("SELECT count(*) FROM dispatch_permits p LEFT JOIN requests r ON p.id=r.id WHERE r.id IS NULL",[],|r|r.get::<_,i64>(0))?!=0{return Err(Error::Schema)}
 Ok(())
}
fn trusted_destination(dst:&Path,old:&Path,new:&Path)->Result<()>{
 if !dst.is_absolute()||!dst.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-stage-rollback-union-"))||
    !dst.parent().is_some_and(|p|p.canonicalize().ok().as_deref()==Some(p))||old.starts_with(dst)||new.starts_with(dst)||
    dst.starts_with(old.parent().ok_or(Error::Scope)?)||dst.starts_with(new.parent().ok_or(Error::Scope)?){return Err(Error::Scope)}
 match fs::symlink_metadata(dst){Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),_=>Err(Error::Scope)}
}
fn verify_evidence(e:&ReceiptEvidence<'_>,id:&str,provider:&str,doc:&str,fp:&str,action:&str,state:&str,
 grant:Option<&str>,approval:Option<&str>,profile:Option<&str>,root:Option<&str>,receipt:Option<&str>)->bool{
 let b=e.entry.binding();let r=e.entry.request();
 if b.request_id!=id||b.provider!=provider||b.doc_id!=doc||b.fingerprint!=fp||b.action!=action||
    Some(b.grant_id.as_str())!=grant||Some(e.entry.approval_digest())!=approval||b.profile_digest.as_deref()!=profile||
    Some(e.entry.dispatcher_root_digest())!=root||
    e.dispatcher.dispatch_root_digest().ok().as_deref()!=root{return false}
 let Ok(v)=e.dispatcher.verified_terminal_receipt(doc,r,&b.grant_id,profile,e.entry.approval_digest())else{return false};
 if v.status.to_ascii_uppercase()!=state{return false}
 serde_json::to_vec(&v).ok().map(|x|format!("{:x}",Sha256::digest(x))).as_deref()==receipt
}
/// Preserve every identity from both sealed snapshots. Exact matches and
/// conflicts are tombstones alike. Native terminal proof is optional; absent
/// or mismatched evidence never becomes a verified terminal. No action is
/// eligible to execute, even if originally approved/queued.
pub fn merge(scope:&Scope,history:&HistoryBinding,native:&PinnedGlobal,destination:&Path,evidence:&[ReceiptEvidence<'_>])->Result<Summary>{
 merge_with_production_evidence(scope,history,native,destination,evidence,&[])
}
/// Production receipt witnesses are opaque values certified independently by
/// ProductionDispatcher against a reserved local grant and global terminal
/// digest; corroborate them against the pinned snapshot and consumed permit.
pub fn merge_with_production_evidence(scope:&Scope,history:&HistoryBinding,native:&PinnedGlobal,destination:&Path,evidence:&[ReceiptEvidence<'_>],production:&[crate::production_dispatch::VerifiedProductionReceipt])->Result<Summary>{
 let _=Scope::new(&scope.epoch,&scope.chatgpt_doc,&scope.gemini_doc).map_err(|_|Error::Scope)?;
 let _=HistoryBinding::new(&history.path,&history.sha256).map_err(|_|Error::Schema)?;
 trusted_destination(destination,&history.path,&native.path)?;
 let hs=pin(&history.path,&history.sha256)?;let ns=pin(&native.path,&native.sha256)?;
 let old=ro(&history.path,OLD_APP,1)?;let new=ro(&native.path,NATIVE_APP,2)?;
 check_global(&new,scope,history)?;
 let mut summary=Summary{old_rows:bounded_count(&old,"SELECT count(*) FROM history_identity")?,
   native_rows:bounded_count(&new,"SELECT count(*) FROM requests")?,native_permits:bounded_count(&new,"SELECT count(*) FROM dispatch_permits")?,..Default::default()};
 if evidence.len().saturating_add(production.len()) as i64>MAX_ROWS{return Err(Error::Capacity)}
 let mut proofs=BTreeMap::new();
 for e in evidence{if proofs.insert(e.entry.request().id.as_str(),e).is_some(){return Err(Error::Evidence)}}
 let mut production_proofs=BTreeMap::new();
 let production_route=if production.is_empty(){None}else{
  if new.query_row("SELECT count(*) FROM production_gate",[],|r|r.get::<_,i64>(0))?!=1{return Err(Error::Evidence)}
  let d:String=new.query_row("SELECT route_digest FROM production_gate",[],|r|r.get(0))?;
  if !digest(&d){return Err(Error::Evidence)}Some(d)
 };
 for e in production{let id=e.request().id.as_str();if proofs.contains_key(id)||production_proofs.insert(id,e).is_some(){return Err(Error::Evidence)}}
 fs::DirBuilder::new().mode(0o700).create(destination).map_err(|_|Error::Storage)?;
 let tmp=destination.join(".rollback-tombstones.tmp");let out=destination.join(DEST);
 OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|_|Error::Storage)?;
 let result=(||{
  let mut c=Connection::open_with_flags(&tmp,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
  c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA max_page_count=131072;")?;
  let tx=c.transaction()?;
  tx.execute_batch("CREATE TABLE identity(id TEXT PRIMARY KEY NOT NULL,provider TEXT,fingerprint TEXT,ambiguous INTEGER NOT NULL CHECK(ambiguous IN(0,1)),state TEXT NOT NULL CHECK(state='HOLD'));
    CREATE TABLE variants(id TEXT NOT NULL,origin TEXT NOT NULL,provider TEXT,fingerprint TEXT,original_status TEXT,ambiguous INTEGER NOT NULL,permit_root_digest TEXT,permit_started_at INTEGER,receipt_digest TEXT,receipt_proof TEXT NOT NULL,PRIMARY KEY(id,origin));
    CREATE TABLE binding(old_sha TEXT NOT NULL,native_sha TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind='ROLLBACK_TOMBSTONES_ONLY'));")?;
  tx.pragma_update(None,"application_id",APP)?;tx.pragma_update(None,"user_version",VERSION)?;
  tx.execute("INSERT INTO binding VALUES(?1,?2,'ROLLBACK_TOMBSTONES_ONLY')",params![history.sha256,native.sha256])?;
  {
   let mut s=old.prepare("SELECT id,provider,fingerprint,original_status,ambiguous,state FROM history_identity ORDER BY id")?;
   let mut rows=s.query([])?;let mut n=0;
   while let Some(q)=rows.next()?{
    let id:String=q.get(0)?;let p:Option<String>=q.get(1)?;let f:Option<String>=q.get(2)?;let st:Option<String>=q.get(3)?;let a:i64=q.get(4)?;let state:String=q.get(5)?;
    if id.len()>256||p.as_ref().is_some_and(|x|x.len()>256)||f.as_ref().is_some_and(|x|x.len()>256)||st.as_ref().is_some_and(|x|x.len()>256)||state!="HOLD"||!matches!(a,0|1){return Err(Error::Schema)}
    let ambiguous=a!=0||!protocol::valid_id(&id)||!matches!(p.as_deref(),Some("chatgpt"|"gemini"))||!f.as_ref().is_some_and(|x|digest(x));
    tx.execute("INSERT INTO identity VALUES(?1,?2,?3,?4,'HOLD')",params![id,p,f,i64::from(ambiguous)])?;
    tx.execute("INSERT INTO variants VALUES(?1,'OLD',?2,?3,?4,?5,NULL,NULL,NULL,'UNVERIFIED_OLD')",params![id,p,f,st,i64::from(ambiguous)])?;n+=1;
   }if n!=summary.old_rows{return Err(Error::Schema)}
  }
  {
   let mut s=new.prepare("SELECT r.id,r.provider,r.doc,r.fingerprint,r.action,r.state,r.grant_id,r.approval_digest,r.profile_digest,r.receipt_digest,p.root_digest,p.started_at,EXISTS(SELECT 1 FROM events e WHERE e.id=r.id AND e.kind='LOCAL_APPROVAL_CONFLICT') FROM requests r LEFT JOIN dispatch_permits p ON p.id=r.id ORDER BY r.id")?;
   let mut rows=s.query([])?;let mut n=0;let mut permits=0;
   while let Some(q)=rows.next()?{
    let id:String=q.get(0)?;let p:String=q.get(1)?;let doc:String=q.get(2)?;let f:String=q.get(3)?;let a:String=q.get(4)?;let st:String=q.get(5)?;
    let grant:Option<String>=q.get(6)?;let approval:Option<String>=q.get(7)?;let profile:Option<String>=q.get(8)?;let rd:Option<String>=q.get(9)?;let root:Option<String>=q.get(10)?;let started:Option<i64>=q.get(11)?;
    let conflict_event:bool=q.get(12)?;
    let doc_expected=if p=="chatgpt"{&scope.chatgpt_doc}else{&scope.gemini_doc};
    if !protocol::valid_id(&id)||!digest(&f)||doc!=*doc_expected||a.len()>64||
       rd.as_ref().is_some_and(|v|!digest(v))||root.as_ref().is_some_and(|v|!digest(v))||root.is_some()!=started.is_some()||
       started.is_some_and(|v|v<0){return Err(Error::Schema)}
    permits+=u64::from(root.is_some());
    let term=matches!(st.as_str(),"COMPLETED"|"FAILED");
    if term!=rd.is_some(){return Err(Error::Schema)}
    let proof=match (proofs.remove(id.as_str()),production_proofs.remove(id.as_str())){
     (Some(e),None) if term&&verify_evidence(e,&id,&p,&doc,&f,&a,&st,grant.as_deref(),approval.as_deref(),profile.as_deref(),root.as_deref(),rd.as_deref())=>{summary.verified_terminal+=1;"VERIFIED_LOCAL_TERMINAL"},
     (None,Some(e)) if term&&production_route.as_deref()==Some(e.route_digest())&&e.document_id()==doc&&
      e.request().id==id&&e.request().fingerprint==f&&
      (match e.request().protocol{protocol::Protocol::Chatgpt=>p=="chatgpt",protocol::Protocol::Gemini=>p=="gemini"})&&
      e.receipt().request_id==id&&e.receipt().fingerprint==f&&e.receipt().action==a&&e.receipt().status.to_ascii_uppercase()==st&&
      root.as_deref()==Some(e.dispatcher_root_digest())&&rd.as_deref()==Some(e.receipt_digest())&&
      serde_json::to_vec(e.receipt()).ok().map(|v|format!("{:x}",Sha256::digest(v))).as_deref()==rd.as_deref()=>
        {summary.verified_terminal+=1;"VERIFIED_PRODUCTION_TERMINAL"},
     (Some(_),_)|(_,Some(_))=>{summary.evidence_mismatches+=1;if term{summary.unverified_terminal+=1};"MISMATCH_HOLD"},
     (None,None) if term=>{summary.unverified_terminal+=1;"UNVERIFIED_TERMINAL_HOLD"},
     (None,None)=>"NOT_TERMINAL_HOLD",
    };
    let existing:Option<(Option<String>,Option<String>,i64)>=tx.query_row("SELECT provider,fingerprint,ambiguous FROM identity WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let intrinsic=conflict_event||st=="CONFLICT_HOLD"||(st=="HISTORICAL_HOLD"&&existing.is_none());
    if let Some((pp,ff,ambiguous))=existing{
      summary.overlapping_ids+=1;
      let conflict=intrinsic||ambiguous!=0||pp.as_deref()!=Some(p.as_str())||ff.as_deref()!=Some(f.as_str());
      if conflict{tx.execute("UPDATE identity SET provider=NULL,fingerprint=NULL,ambiguous=1 WHERE id=?1",[&id])?;}
    }else{tx.execute("INSERT INTO identity VALUES(?1,?2,?3,?4,'HOLD')",params![id,p,f,i64::from(intrinsic)])?;}
    tx.execute("INSERT INTO variants VALUES(?1,'NATIVE',?2,?3,?4,?5,?6,?7,?8,?9)",params![id,p,f,st,i64::from(intrinsic),root,started,rd,proof])?;
    *summary.native_states.entry(st).or_insert(0)+=1;n+=1;
   }if n!=summary.native_rows||permits!=summary.native_permits||!proofs.is_empty()||!production_proofs.is_empty(){return Err(Error::Evidence)}
  }
  summary.union_rows=tx.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;
  summary.ambiguous_ids=tx.query_row("SELECT count(*) FROM identity WHERE ambiguous=1",[],|r|r.get(0))?;
  summary.all_hold=tx.query_row("SELECT count(*) FROM identity WHERE state='HOLD'",[],|r|r.get::<_,u64>(0))?==summary.union_rows;
  if summary.union_rows>MAX_ROWS as u64{return Err(Error::Capacity)}
  if !summary.all_hold||summary.union_rows+summary.overlapping_ids!=summary.old_rows+summary.native_rows{return Err(Error::Schema)}
  if pin(&history.path,&history.sha256)?!=hs||pin(&native.path,&native.sha256)?!=ns{return Err(Error::Changed)}
  old.execute_batch("COMMIT")?;new.execute_batch("COMMIT")?;
  tx.commit()?;c.close().map_err(|_|Error::Storage)?;
  File::open(&tmp).and_then(|v|v.sync_all()).map_err(|_|Error::Storage)?;
  fs::hard_link(&tmp,&out).map_err(|_|Error::Storage)?;fs::remove_file(&tmp).map_err(|_|Error::Storage)?;
  File::open(destination).and_then(|v|v.sync_all()).map_err(|_|Error::Storage)?;
  Ok(summary)
 })();
 if result.is_err(){let _=fs::remove_file(&tmp);}result
}
/// Explicit pinned destination. This lookup is a deny signal only; NotFound
/// does not authorize a request and does not make historical Python safe.
pub fn lookup(path:&Path,expected_sha:&str,id:&str,provider:&str,fingerprint:&str)->Result<Lookup>{
 if path.file_name().and_then(|s|s.to_str())!=Some(DEST)||!digest(expected_sha)||!protocol::valid_id(id)||
   !matches!(provider,"chatgpt"|"gemini")||!digest(fingerprint){return Err(Error::Scope)}
 let s=pin(path,expected_sha)?;let c=ro(path,APP,VERSION)?;
 let row:Option<(Option<String>,Option<String>,i64,String)>=c.query_row("SELECT provider,fingerprint,ambiguous,state FROM identity WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
 if pin(path,expected_sha)?!=s{return Err(Error::Changed)}
 c.execute_batch("COMMIT")?;
 Ok(match row{None=>Lookup::NotFound,Some((Some(p),Some(f),0,state)) if p==provider&&f==fingerprint&&state=="HOLD"=>Lookup::ExactHold,_=>Lookup::ConflictOrUnknownHold})
}
#[cfg(test)]mod tests{
 use super::*;
 use crate::{actual_history,approved_runner::unix_now,docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END},global_admission::{ApprovalBinding,Claim,Completion,Decision,Gate},
 legacy_docs_transport::{LegacyTestGate,NATIVE_TEST_MARKER},protocol::{Protocol,extended::parse_extended_request},review_registry::Registry};
 use serde_json::json;
 use std::time::{SystemTime,UNIX_EPOCH};
 const CHAT:&str="synthetic-stage13-chatgpt-doc-001";const GEM:&str="synthetic-stage13-gemini-doc-002";
 const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn sha(p:&Path)->String{format!("{:x}",Sha256::digest(fs::read(p).unwrap()))}
 fn req(id:&str,p:Protocol)->crate::protocol::extended::ExtendedRequest{parse_extended_request(p,&json!({"id":id,"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap()}
 fn dir(p:&Path){fs::DirBuilder::new().mode(0o700).create(p).unwrap()}
 fn setup()->(Temp,Scope,HistoryBinding,PathBuf,Gate){
  let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage13-rollback-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));
  dir(&t.0);let source=t.0.join("old");dir(&source);let source=source.join("queue.sqlite");OpenOptions::new().create_new(true).write(true).mode(0o600).open(&source).unwrap();
  let db=Connection::open(&source).unwrap();db.execute_batch(SCHEMA).unwrap();
  let exact=req("ordinary-stage13-old-exact",Protocol::Chatgpt);
  for (id,p,fp,st) in [(exact.id.as_str(),"chatgpt",exact.fingerprint.as_str(),"COMPLETED"),("ordinary-stage13-old-conflict","gemini",&"a".repeat(64),"QUEUED"),("ordinary-stage13-old-interrupted","chatgpt",&"b".repeat(64),"RUNNING")]{
   db.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,result,enqueued_at)VALUES(?1,?2,'NEVER-COPY-OLD-DOC',?3,'read_file','NEVER-COPY-PAYLOAD',?4,'NEVER-COPY-RESULT',100)",params![id,p,fp,st]).unwrap();
  }db.execute("INSERT INTO authentication_wait VALUES('ordinary-stage13-auth-orphan','NEVER-COPY-AUTH',100)",[]).unwrap();drop(db);
  let h=t.0.join("rust-stage-history-rehearsal-rollback");actual_history::rehearse(&source,&h,None).unwrap();let h=h.join("history-rehearsal.sqlite");
  let history=HistoryBinding::new(&h,&sha(&h)).unwrap();let scope=Scope::new("synthetic-stage13-epoch",CHAT,GEM).unwrap();
  let gpath=t.0.join("rust-global-admission-stage13");let gate=Gate::create(&gpath,scope.clone(),history.clone()).unwrap();(t,scope,history,gpath,gate)
 }
 fn snap(t:&Temp,g:&Path)->PinnedGlobal{
  let p=t.0.join("rust-stage-rollback-snapshot-test");dir(&p);let p=p.join("global.sqlite");fs::copy(g.join("global.sqlite"),&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
  PinnedGlobal::new(&p,&sha(&p)).unwrap()
 }
 fn routes()->(LegacyTestGate,LegacyTestGate){
  (LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-existing-chat-prod","synthetic-existing-gem-prod",CHAT,Protocol::Chatgpt).unwrap(),
   LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-existing-chat-prod","synthetic-existing-gem-prod",GEM,Protocol::Gemini).unwrap())
 }
 fn snapshot(route:&LegacyTestGate,r:&crate::protocol::extended::ExtendedRequest)->Snapshot{
  let (a,b)=r.protocol.markers();let body=format!("{MANAGED_START}\nProvider: chatgpt\nSynthetic test only\n{MANAGED_END}\n{NATIVE_TEST_MARKER}\n{CHAT_START}\n{{}}\n{CHAT_END}\n{a}\n{}\n{b}\n",r.payload);
  Snapshot{id:route.id().into(),title:route.route().expected_title().into(),revision:"mock-1".into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
 }
 #[test]fn postcutover_union_all_hold_exact_terminal_and_conflict(){
  let(t,scope,history,gp,mut g)=setup();let(chat,gem)=routes();
  let exact=req("ordinary-stage13-old-exact",Protocol::Chatgpt);let conflict=req("ordinary-stage13-old-conflict",Protocol::Chatgpt);
  assert_eq!(g.admit(CHAT,&exact,unix_now().unwrap()).unwrap(),Decision::HistoricalExact);
  assert_eq!(g.admit(CHAT,&conflict,unix_now().unwrap()).unwrap(),Decision::HistoricalConflictOrUnknown);
  let mut d=Dispatcher::create_reviewed_test(&t.0.join("rust-stage-review-dispatch-rollback"),&chat).unwrap();
  fs::write(d.read_workspace_path().join("demo.txt"),"INDEPENDENT-RESULT-DO-NOT-COPY\n").unwrap();
  let mut registry=Registry::create(&t.0.join("rust-stage-review-registry-rollback"),&scope,&chat,&gem).unwrap();
  let mut entries=Vec::new();for suffix in ["terminal","uncertain","approved","queued"]{
   let r=req(&format!("ordinary-stage13-{suffix}"),Protocol::Chatgpt);let now=unix_now().unwrap();
   let b=ApprovalBinding::reviewed(&scope,CHAT,&r,&format!("stage13-grant-{suffix}"),None,now,now+300).unwrap();
   registry.register_local(&b,&r).unwrap();entries.push(registry.provision_local(Protocol::Chatgpt,CHAT,&r.id,&mut d,&mut g).unwrap());
  }
  let e=&entries[0];let r=e.request();
  assert_eq!(g.admit(CHAT,r,unix_now().unwrap()).unwrap(),Decision::Queued);
  let l=match g.claim(CHAT,r,e.approval_digest(),"stage13-test-worker",unix_now().unwrap(),120).unwrap(){Claim::Granted(l)=>l,_=>panic!("claim")};
  let proof=chat.observe_reviewed_snapshot(&snapshot(&chat,r),r).unwrap();
  let receipt=d.dispatch_legacy_fixture_snapshot(&proof,&mut g,&l).unwrap();
  let rd=format!("{:x}",Sha256::digest(serde_json::to_vec(&receipt).unwrap()));
  assert!(g.finish_dispatch_receipt(&l,CHAT,r,&d,&rd,unix_now().unwrap()).unwrap());
  let e=&entries[1];let r=e.request();
  assert_eq!(g.admit(CHAT,r,unix_now().unwrap()).unwrap(),Decision::Queued);
  let l=match g.claim(CHAT,r,e.approval_digest(),"stage13-test-worker",unix_now().unwrap(),120).unwrap(){Claim::Granted(l)=>l,_=>panic!("claim")};
  assert!(g.consume_dispatch_permit(&l,CHAT,r,&e.binding().grant_id,e.approval_digest(),None,e.dispatcher_root_digest(),unix_now().unwrap()).unwrap());
  assert!(g.finish(&l,unix_now().unwrap(),Completion::Uncertain,None).unwrap());
  assert_eq!(g.admit(CHAT,entries[3].request(),unix_now().unwrap()).unwrap(),Decision::Queued);
  drop(g);
  let native=snap(&t,&gp);let dst=t.0.join("rust-stage-rollback-union-test");
  let s=merge(&scope,&history,&native,&dst,&[ReceiptEvidence{entry:&entries[0],dispatcher:&d}]).unwrap();
  assert_eq!((s.old_rows,s.native_rows,s.overlapping_ids,s.union_rows),(4,6,2,8));
  assert_eq!(s.native_permits,2);assert_eq!(s.verified_terminal,1);assert_eq!(s.unverified_terminal,0);assert_eq!(s.ambiguous_ids,2);assert!(s.all_hold&&!s.runnable);
  let p=dst.join(DEST);let digest=sha(&p);
  assert_eq!(lookup(&p,&digest,&exact.id,"chatgpt",&exact.fingerprint).unwrap(),Lookup::ExactHold);
  assert_eq!(lookup(&p,&digest,&conflict.id,"chatgpt",&conflict.fingerprint).unwrap(),Lookup::ConflictOrUnknownHold);
  for e in &entries{let r=e.request();assert_eq!(lookup(&p,&digest,&r.id,"chatgpt",&r.fingerprint).unwrap(),Lookup::ExactHold)}
  let raw=fs::read(&p).unwrap();for secret in ["NEVER-COPY","INDEPENDENT-RESULT","stage13-grant-"]{assert!(!raw.windows(secret.len()).any(|s|s==secret.as_bytes()))}
  let c=Connection::open(&p).unwrap();assert_eq!(c.query_row("SELECT count(*) FROM variants WHERE id=?1",[&conflict.id],|r|r.get::<_,u64>(0)).unwrap(),2);
  assert_eq!(c.query_row("SELECT receipt_proof FROM variants WHERE id=?1",[&entries[0].request().id],|r|r.get::<_,String>(0)).unwrap(),"VERIFIED_LOCAL_TERMINAL");
  assert!(crate::queue::Queue::reopen(&p).is_err());assert_eq!(sha(&native.path),native.sha256);assert_eq!(sha(&history.path),history.sha256);
  drop(c);
  let mut g=Gate::reopen(&gp,scope.clone(),history.clone()).unwrap();
  let r=entries[0].request();let now=unix_now().unwrap();
  let b=ApprovalBinding::reviewed(&scope,CHAT,r,"stage13-conflicting-terminal",None,now,now+300).unwrap();
  assert_eq!(g.approve_local(&b,&b.digest().unwrap(),r,now).unwrap(),Decision::Conflict);
  drop(g);
  let gp2=t.0.join("rust-stage-rollback-snapshot-conflict");fs::create_dir(&gp2).unwrap();fs::set_permissions(&gp2,fs::Permissions::from_mode(0o700)).unwrap();
  let pinned=gp2.join("global.sqlite");let conn=Connection::open(gp.join("global.sqlite")).unwrap();conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();drop(conn);
  fs::copy(gp.join("global.sqlite"),&pinned).unwrap();fs::set_permissions(&pinned,fs::Permissions::from_mode(0o600)).unwrap();let conn=Connection::open(&pinned).unwrap();conn.execute_batch("PRAGMA journal_mode=DELETE;").unwrap();drop(conn);
  let native2=PinnedGlobal::new(&pinned,&sha(&pinned)).unwrap();
  let dst2=t.0.join("rust-stage-rollback-union-conflict");
  let s2=merge(&scope,&history,&native2,&dst2,&[ReceiptEvidence{entry:&entries[0],dispatcher:&d}]).unwrap();
  assert_eq!(s2.ambiguous_ids,3);
  let p2=dst2.join(DEST);assert_eq!(lookup(&p2,&sha(&p2),&r.id,"chatgpt",&r.fingerprint).unwrap(),Lookup::ConflictOrUnknownHold);

 }
 #[test]fn reject_running_and_tampered_snapshot(){
  let(t,scope,history,gp,mut g)=setup();let r=req("ordinary-stage13-running",Protocol::Chatgpt);let n=unix_now().unwrap();let b=ApprovalBinding::reviewed(&scope,CHAT,&r,"stage13-running-grant",None,n,n+200).unwrap();
  assert_eq!(g.approve_local(&b,&b.digest().unwrap(),&r,n).unwrap(),Decision::Approved);assert_eq!(g.admit(CHAT,&r,n).unwrap(),Decision::Queued);
  assert!(matches!(g.claim(CHAT,&r,&b.digest().unwrap(),"stage13-test-worker",n,120).unwrap(),Claim::Granted(_)));drop(g);
  let native=snap(&t,&gp);let dst=t.0.join("rust-stage-rollback-union-fail");
  assert!(matches!(merge(&scope,&history,&native,&dst,&[]),Err(Error::NotDrained)));assert!(!dst.exists());
  let c=Connection::open(&native.path).unwrap();c.execute("UPDATE requests SET state='UNCERTAIN_HOLD',lease_token=NULL,worker=NULL,lease_expires=NULL",[]).unwrap();drop(c);
  assert!(matches!(merge(&scope,&history,&native,&dst,&[]),Err(Error::Changed)));assert!(!dst.exists());
 }
}
