//! Bounded private-test rolling legacy receipt delivery. No request execution,
//! no approvals, no arbitrary remote payloads, no historical deletion.
#![cfg(target_os="linux")]
use crate::{action_dispatch::{Dispatcher,DispatchReceipt},global_admission::{Gate,ApprovalBinding},
 legacy_docs_compat::{self as compat,Route,LocalTerminal,ReceiptLocation,TerminalObservation},
 legacy_docs_transport::{self as native,NativeLegacySession,Outcome},protocol::{Protocol,extended::{self,ExtendedRequest}},
 docs_http::{HttpDiagnostic,HttpIssue,HttpOperation}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{fs::{self,OpenOptions},os::unix::fs::{MetadataExt,PermissionsExt,OpenOptionsExt},path::Path,time::Duration};
const APP:i64=0x524c5232;const MAX_ROWS:usize=256;const MAX_LOCAL:usize=32*1024*1024;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Journal,LocalProof,Capacity,DeliveryHold,Transport,RateLimited}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum RollingOutcome{Idle,Applied,AlreadyVerified,Reconciled}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]enum State{Pending,Delivered,Preserving,Preserved}
impl State{
 fn name(self)->&'static str{match self{Self::Pending=>"PENDING",Self::Delivered=>"DELIVERED",Self::Preserving=>"PRESERVING",Self::Preserved=>"PRESERVED"}}
 fn parse(s:&str)->Result<Self>{[Self::Pending,Self::Delivered,Self::Preserving,Self::Preserved].into_iter().find(|v|v.name()==s).ok_or(Error::Journal)}
}
fn pcode(p:Protocol)->&'static str{if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"}}
fn digest(r:&DispatchReceipt)->Result<String>{Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(r).map_err(|_|Error::LocalProof)?)))}
fn private_root(root:&Path)->Result<()>{
 let m=fs::symlink_metadata(root).map_err(|_|Error::Journal)?;
 if !root.is_absolute()||root.canonicalize().map_err(|_|Error::Journal)?!=root||
 !root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-stage-legacy-"))||
 !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.permissions().mode()&0o777!=0o700{return Err(Error::Journal)}Ok(())
}
fn check_file(path:&Path)->Result<()>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::Journal)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::Journal)}
 for s in ["-journal","-wal","-shm"]{
  match fs::symlink_metadata(path.with_file_name(format!("rolling-receipts.sqlite{s}"))){
   Ok(m) if m.is_file()&&m.uid()==unsafe{libc::geteuid()}&&m.nlink()==1&&m.permissions().mode()&0o077==0=>{},
   Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::Journal)
  }
 }Ok(())
}
pub(crate) struct Row{pub(crate) request:ExtendedRequest,pub(crate) receipt:DispatchReceipt,state:State}
impl Row{pub(crate) fn preservation_allowed(&self)->bool{matches!(self.state,State::Preserving|State::Preserved)}}
pub struct RollingJournal{db:Connection,persistent:bool}
impl RollingJournal{
 fn init(db:Connection,persistent:bool)->Result<Self>{
  db.busy_timeout(Duration::from_secs(3)).map_err(|_|Error::Journal)?;
  db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
  BEGIN IMMEDIATE;CREATE TABLE rolling(seq INTEGER PRIMARY KEY AUTOINCREMENT,doc TEXT NOT NULL,provider TEXT NOT NULL,id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,payload TEXT NOT NULL,receipt TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('PENDING','DELIVERED','PRESERVING','PRESERVED')),
  UNIQUE(doc,provider,id));COMMIT;").map_err(|_|Error::Journal)?;
  db.pragma_update(None,"application_id",APP).map_err(|_|Error::Journal)?;
  db.pragma_update(None,"user_version",1).map_err(|_|Error::Journal)?;
  Ok(Self{db,persistent})
 }
 #[cfg(test)]pub(crate) fn memory()->Result<Self>{Self::init(Connection::open_in_memory().map_err(|_|Error::Journal)?,false)}
 pub fn create(root:&Path)->Result<Self>{
  private_root(root)?;let path=root.join("rolling-receipts.sqlite");
  OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|_|Error::Journal)?;
  check_file(&path)?;
  let j=Self::init(Connection::open(&path).map_err(|_|Error::Journal)?,true)?;
  fs::File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Journal)?;Ok(j)
 }
 pub fn reopen(root:&Path)->Result<Self>{
  private_root(root)?;let path=root.join("rolling-receipts.sqlite");check_file(&path)?;
  let check=|c:&Connection|->Result<()>{
   if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)).map_err(|_|Error::Journal)?!=APP||
   c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(|_|Error::Journal)?!=1{return Err(Error::Journal)}Ok(())
  };
  let read=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_|Error::Journal)?;check(&read)?;drop(read);
  let db=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|_|Error::Journal)?;check(&db)?;
  db.busy_timeout(Duration::from_secs(3)).map_err(|_|Error::Journal)?;db.execute_batch("PRAGMA synchronous=FULL;").map_err(|_|Error::Journal)?;
  Ok(Self{db,persistent:true})
 }
 /// Accept only exact local terminal records verified by the dispatcher AND
 /// the independent global gate. No caller-supplied receipt is accepted here.
 pub fn record_verified(&mut self,g:&Gate,d:&Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest)->Result<()>{
  if !self.persistent||b.provider!=pcode(r.protocol)||b.request_id!=r.id||b.fingerprint!=r.fingerprint||b.action!=r.payload.get("action").and_then(Value::as_str).unwrap_or(""){return Err(Error::LocalProof)}
  let h=b.digest().map_err(|_|Error::LocalProof)?;
  let receipt=d.verified_terminal_receipt(&b.doc_id,r,&b.grant_id,b.profile_digest.as_deref(),&h).map_err(|_|Error::LocalProof)?;
  let rd=digest(&receipt)?;
  let terminal=g.terminal_digest(&b.doc_id,r).map_err(|_|Error::LocalProof)?.ok_or(Error::LocalProof)?;
  if terminal.receipt_digest!=rd{return Err(Error::LocalProof);}
  let route=Route::new((r.protocol==Protocol::Chatgpt).then_some(b.doc_id.as_str()),(r.protocol==Protocol::Gemini).then_some(b.doc_id.as_str()),&b.doc_id,r.protocol).map_err(|_|Error::Scope)?;
  self.record_exact(&route,r,&receipt)
 }
 fn record_exact(&mut self,route:&Route,r:&ExtendedRequest,v:&DispatchReceipt)->Result<()>{
  compat::bind_local_terminal(route,r,v).map_err(|_|Error::LocalProof)?;
  let payload=r.payload.to_string();let receipt=serde_json::to_string(v).map_err(|_|Error::LocalProof)?;let rd=digest(v)?;
  if payload.len()>32000||receipt.len()>1024*1024{return Err(Error::Capacity)}
  let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Journal)?;
  let old:Option<(String,String,String,String)>=tx.query_row("SELECT fingerprint,payload,receipt,digest FROM rolling WHERE doc=?1 AND provider=?2 AND id=?3",
   params![route.id(),pcode(r.protocol),r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).optional().map_err(|_|Error::Journal)?;
  if let Some(old)=old{return if old==(r.fingerprint.clone(),payload,receipt,rd){Ok(())}else{Err(Error::LocalProof)}}
  let(count,bytes):(usize,usize)=tx.query_row("SELECT count(*),COALESCE(sum(length(CAST(payload AS BLOB))+length(CAST(receipt AS BLOB))),0) FROM rolling WHERE doc=?1",
   [route.id()],|x|Ok((x.get(0)?,x.get(1)?))).map_err(|_|Error::Journal)?;
  if count>=MAX_ROWS||bytes.saturating_add(payload.len()+receipt.len())>MAX_LOCAL{return Err(Error::Capacity)}
  tx.execute("INSERT INTO rolling(doc,provider,id,fingerprint,payload,receipt,digest,state) VALUES(?1,?2,?3,?4,?5,?6,?7,'PENDING')",
   params![route.id(),pcode(r.protocol),r.id,r.fingerprint,payload,receipt,rd]).map_err(|_|Error::Journal)?;
  tx.commit().map_err(|_|Error::Journal)?;Ok(())
 }
 fn rows(&self,route:&Route,p:Protocol)->Result<Vec<Row>>{
  let mut st=self.db.prepare("SELECT id,fingerprint,payload,receipt,digest,state FROM rolling WHERE doc=?1 AND provider=?2 ORDER BY seq LIMIT 257").map_err(|_|Error::Journal)?;
  let rows=st.query_map(params![route.id(),pcode(p)],|x|Ok((x.get::<_,String>(0)?,x.get::<_,String>(1)?,x.get::<_,String>(2)?,x.get::<_,String>(3)?,x.get::<_,String>(4)?,x.get::<_,String>(5)?))).map_err(|_|Error::Journal)?;
  let mut out=vec![];for row in rows{
   let(id,fp,payload,v,rd,state)=row.map_err(|_|Error::Journal)?;
   if out.len()>=MAX_ROWS||payload.len()>32000||v.len()>1024*1024{return Err(Error::Capacity)}
   let r=extended::parse_extended_request(p,&payload).map_err(|_|Error::LocalProof)?;
   let v:DispatchReceipt=serde_json::from_str(&v).map_err(|_|Error::LocalProof)?;
   if r.id!=id||r.fingerprint!=fp||r.payload.to_string()!=payload||digest(&v)?!=rd{return Err(Error::LocalProof)}
   compat::bind_local_terminal(route,&r,&v).map_err(|_|Error::LocalProof)?;
   out.push(Row{request:r,receipt:v,state:State::parse(&state)?});
  }Ok(out)
 }
 fn transition(&mut self,doc:&str,p:Protocol,id:&str,old:State,new:State)->Result<()>{
  if self.db.execute("UPDATE rolling SET state=?1 WHERE doc=?2 AND provider=?3 AND id=?4 AND state=?5",params![new.name(),doc,pcode(p),id,old.name()]).map_err(|_|Error::Journal)?!=1{return Err(Error::Journal)}Ok(())
 }
 pub fn has_pending(&self,doc:&str,p:Protocol)->Result<bool>{
  self.db.query_row("SELECT EXISTS(SELECT 1 FROM rolling WHERE doc=?1 AND provider=?2 AND state IN ('PENDING','PRESERVING'))",params![doc,pcode(p)],|r|r.get(0)).map_err(|_|Error::Journal)
 }
 pub fn pending_count_for(&self,doc:&str)->Result<usize>{
  let n:usize=self.db.query_row("SELECT count(*) FROM rolling WHERE doc=?1 AND state IN ('PENDING','PRESERVING')",[doc],|r|r.get(0)).map_err(|_|Error::Journal)?;
  if n>MAX_ROWS{return Err(Error::Capacity)}Ok(n)
 }
 /// Local read-only confirmation check. A mismatched digest or duplicate
 /// provider identity is never interpreted as permission to dispatch again.
 pub fn is_confirmed(&self,doc:&str,id:&str,receipt_digest:&str)->Result<bool>{
  let mut stmt=self.db.prepare("SELECT digest,state FROM rolling WHERE doc=?1 AND id=?2 LIMIT 2").map_err(|_|Error::Journal)?;
  let mut rows=stmt.query(params![doc,id]).map_err(|_|Error::Journal)?;
  let Some(row)=rows.next().map_err(|_|Error::Journal)?else{return Ok(false)};
  let digest:String=row.get(0).map_err(|_|Error::Journal)?;let state:String=row.get(1).map_err(|_|Error::Journal)?;
  if rows.next().map_err(|_|Error::Journal)?.is_some()||digest!=receipt_digest{return Err(Error::LocalProof)}
  Ok(matches!(State::parse(&state)?,State::Delivered|State::Preserved))
 }
 /// One bounded rolling step, at most one new latest receipt. Existing
 /// histories are never deleted. Actual execution is not part of this API.
 pub fn deliver_next(&mut self,session:&mut NativeLegacySession)->Result<RollingOutcome>{
  if !self.persistent{return Err(Error::Journal)}
  self.deliver_with(session)
 }
 #[cfg(test)]pub(crate) fn record_fixture(&mut self,route:&Route,r:&ExtendedRequest,v:&DispatchReceipt)->Result<()>{self.record_exact(route,r,v)}
 pub(crate) fn deliver_with<S:RollingSession>(&mut self,s:&mut S)->Result<RollingOutcome>{
  let outcome=s.reconcile().map_err(|_|Error::DeliveryHold)?;
  let p=s.provider();let doc=s.route().id().to_owned();
  if !self.has_pending(&doc,p)?{return Ok(RollingOutcome::Idle)}
  let rows=self.rows(s.route(),p)?;
  let (inspection,evidence)=s.observe_batch(&rows).map_err(|_|Error::DeliveryHold)?;
  if evidence.len()!=rows.len(){return Err(Error::DeliveryHold)}
  // Every previously published local receipt must still have exact evidence.
  // Only a durable PRESERVING/PRESERVED row allows Gemini's controlled
  // temporary latest+historical same-result transition.
  for (row,observed) in rows.iter().zip(evidence.iter()){
   match(row.state,observed.location()){
    (State::Pending,ReceiptLocation::Missing)=>{},
    (State::Pending,ReceiptLocation::LatestVerified)=>{self.transition(&doc,p,&row.request.id,State::Pending,State::Delivered)?;return Ok(if outcome==Outcome::Reconciled{RollingOutcome::Reconciled}else{RollingOutcome::AlreadyVerified});},
    (State::Pending,ReceiptLocation::RecoveryVerified|ReceiptLocation::HistoricalVerified|ReceiptLocation::LatestAndRecoveryVerified)=>{self.transition(&doc,p,&row.request.id,State::Pending,State::Preserved)?;return Ok(RollingOutcome::AlreadyVerified);},
    (State::Delivered,ReceiptLocation::LatestVerified)=>{},
    (State::Preserving,ReceiptLocation::LatestVerified)=>{},
    (State::Preserving,ReceiptLocation::LatestAndRecoveryVerified|ReceiptLocation::LatestAndHistoricalVerified|ReceiptLocation::RecoveryVerified|ReceiptLocation::HistoricalVerified)=>{
     self.transition(&doc,p,&row.request.id,State::Preserving,State::Preserved)?;return Ok(RollingOutcome::Reconciled);
    }
    (State::Preserved,ReceiptLocation::LatestAndRecoveryVerified|ReceiptLocation::LatestAndHistoricalVerified|ReceiptLocation::RecoveryVerified|ReceiptLocation::HistoricalVerified)=>{},
    _=>return Err(Error::DeliveryHold),
   }
  }
  let target=rows.iter().find(|r|r.state==State::Pending);
  let Some(target)=target else{return Ok(RollingOutcome::Idle)};
  let mut prior=None;
  if let Some(id)=inspection.latest_receipt_id.as_deref(){
   if let Some(row)=rows.iter().find(|r|r.request.id==id){
    if row.state==State::Pending{return Err(Error::DeliveryHold)}
    let verified=s.verify(&row.request,&row.receipt,matches!(row.state,State::Preserving|State::Preserved)).map_err(|_|Error::DeliveryHold)?;
    let display=compat::local_display(s.route(),verified.terminal()).map_err(|_|Error::LocalProof)?;
    if row.state!=State::Preserved{
     // Preserve exact old receipt before replacing latest, with durable
     // transition. Unknown POST is held by the native intent journal.
     if row.state==State::Delivered{self.transition(&doc,p,&row.request.id,State::Delivered,State::Preserving)?;}
     match p{
      Protocol::Chatgpt=>{
       let mut known=vec![];
       for local in &rows{
        let x=compat::bind_local_terminal(s.route(),&local.request,&local.receipt).map_err(|_|Error::LocalProof)?;
        // A too-large full receipt must not be silently lost during roll.
        if local.state!=State::Pending{known.push(compat::recovery_envelope(s.route(),&x).map_err(|_|Error::DeliveryHold)?);}
       }
       s.preserve_chat(verified.terminal(),&known).map_err(|_|Error::DeliveryHold)?;
      }
      Protocol::Gemini=>{s.preserve_gemini(&row.request,&row.receipt).map_err(|_|Error::DeliveryHold)?;}
     }
     let check=s.verify(&row.request,&row.receipt,true).map_err(|_|Error::DeliveryHold)?;
     if !matches!(check.location(),ReceiptLocation::LatestAndRecoveryVerified|ReceiptLocation::LatestAndHistoricalVerified){return Err(Error::DeliveryHold)}
     self.transition(&doc,p,&row.request.id,State::Preserving,State::Preserved)?;
    }else if !matches!(verified.location(),ReceiptLocation::LatestAndRecoveryVerified|ReceiptLocation::LatestAndHistoricalVerified){return Err(Error::DeliveryHold)}
    prior=Some(display);
   }else if p==Protocol::Gemini&&id=="legacy-smoke-empty"{
    // A fixed locally defined *test fixture placeholder*, not a receipt.
    // Exact payload comparison is repeated by the typed latest planner.
    prior=native::fixture_previous(p);
   }else{return Err(Error::DeliveryHold)}
  }else if p==Protocol::Gemini{return Err(Error::DeliveryHold)}
  let applied=s.latest(&target.request,&target.receipt,prior.as_ref()).map_err(|_|Error::DeliveryHold)?;
  let check=s.verify(&target.request,&target.receipt,false).map_err(|_|Error::DeliveryHold)?;
  if check.location()!=ReceiptLocation::LatestVerified{return Err(Error::DeliveryHold)}
  self.transition(&doc,p,&target.request.id,State::Pending,State::Delivered)?;
  Ok(match applied{Outcome::Applied=>RollingOutcome::Applied,Outcome::Unchanged=>RollingOutcome::AlreadyVerified,Outcome::Reconciled=>RollingOutcome::Reconciled})
 }
}
/// Internal typed-only interface for actual native or deterministic mock
/// session. It cannot submit arbitrary document patches.
pub(crate) trait RollingSession{
 fn route(&self)->&Route;fn provider(&self)->Protocol;
 fn reconcile(&mut self)->native::Result<Outcome>;
 fn observe_batch(&mut self,rows:&[Row])->native::Result<(compat::Inspection,Vec<TerminalObservation>)>;
 fn verify(&mut self,r:&ExtendedRequest,v:&DispatchReceipt,allow:bool)->native::Result<TerminalObservation>;
 fn preserve_gemini(&mut self,r:&ExtendedRequest,v:&DispatchReceipt)->native::Result<Outcome>;
 fn preserve_chat(&mut self,t:&LocalTerminal,known:&[Value])->native::Result<Outcome>;
 fn latest(&mut self,r:&ExtendedRequest,v:&DispatchReceipt,previous:Option<&Value>)->native::Result<Outcome>;
}

/// Bounded native metadata polling. Delay is returned to the caller instead
/// of sleeping internally; a caller can interrupt before any subsequent read.
/// A revision is cached only after explicit durable processed acknowledgment.
#[derive(Clone,Copy)]
pub struct PollPolicy{interval:Duration,max_backoff:Duration,max_elapsed:Duration,max_cycles:usize,max_failures:usize}
impl PollPolicy{
 pub fn new(interval:Duration,max_backoff:Duration,max_elapsed:Duration,max_cycles:usize,max_failures:usize)->Result<Self>{
  if !(Duration::from_secs(2)..=Duration::from_secs(60)).contains(&interval)||!(interval..=Duration::from_secs(300)).contains(&max_backoff)||
    !(Duration::from_secs(2)..=Duration::from_secs(900)).contains(&max_elapsed)||!(1..=60).contains(&max_cycles)||!(1..=8).contains(&max_failures){return Err(Error::Scope)}
  Ok(Self{interval,max_backoff,max_elapsed,max_cycles,max_failures})
 }
}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum PollStop{Deadline,CycleLimit,RetryLimit,Authorization,UnsafeRead,LocalState}
#[derive(Debug)]pub enum PollStep{Wait(Duration),Unchanged,Snapshot{revision:String,inspection:compat::Inspection},Stopped(PollStop)}
pub struct LegacyPoller{policy:PollPolicy,next_due:Duration,cycles:usize,failures:usize,refreshed:bool,last:Option<String>,offered:Option<String>,halt:Option<PollStop>}
impl LegacyPoller{
 pub fn new(policy:PollPolicy)->Self{Self{policy,next_due:Duration::ZERO,cycles:0,failures:0,refreshed:false,last:None,offered:None,halt:None}}
 fn stop(&mut self,s:PollStop)->PollStep{self.halt=Some(s);PollStep::Stopped(s)}
 fn due(&mut self,elapsed:Duration)->Option<PollStep>{
  if let Some(s)=self.halt{return Some(PollStep::Stopped(s))}
  if elapsed>=self.policy.max_elapsed{return Some(self.stop(PollStop::Deadline))}
  if self.cycles>=self.policy.max_cycles{return Some(self.stop(PollStop::CycleLimit))}
  if elapsed<self.next_due{return Some(PollStep::Wait(self.next_due-elapsed))}
  self.cycles+=1;None
 }
 fn healthy(&mut self,elapsed:Duration){
  self.failures=0;self.refreshed=false;self.next_due=elapsed.saturating_add(self.policy.interval).min(self.policy.max_elapsed)
 }
 fn retry(&mut self,elapsed:Duration)->PollStep{
  self.failures+=1;self.offered=None;self.last=None;
  if self.failures>=self.policy.max_failures{return self.stop(PollStop::RetryLimit)}
  let scale=1u32.checked_shl(self.failures.saturating_sub(1)as u32).unwrap_or(u32::MAX);
  let delay=self.policy.interval.saturating_mul(scale).min(self.policy.max_backoff).min(self.policy.max_elapsed.saturating_sub(elapsed));
  if delay.is_zero(){return self.stop(PollStop::Deadline)}
  self.next_due=elapsed.saturating_add(delay);PollStep::Wait(delay)
 }
 fn read_fault(&mut self,elapsed:Duration,diag:Option<HttpDiagnostic>)->(PollStep,bool){
  match diag{
   Some(d) if d.operation!=HttpOperation::Write&&d.issue==HttpIssue::Status(401)&&!self.refreshed=>{self.refreshed=true;(self.retry(elapsed),true)},
   Some(d) if matches!(d.issue,HttpIssue::Status(401|403))=>(self.stop(PollStop::Authorization),false),
   Some(d) if d.operation!=HttpOperation::Write&&matches!(d.issue,HttpIssue::Network|HttpIssue::Status(429|500..=599))=>(self.retry(elapsed),false),
   _=>(self.stop(PollStop::UnsafeRead),false),
  }
 }
 fn unchanged(&self,revision:Option<&str>,pending:bool)->bool{
  !pending&&self.offered.is_none()&&revision.is_some()&&self.last.as_deref()==revision
 }
 /// Acknowledge only the exact full validated snapshot returned by the last
 /// poll, once caller has completed durable admission/reconciliation. Metadata
 /// alone never advances the cursor.
 pub fn mark_processed(&mut self,revision:&str)->Result<()>{
  if self.offered.as_deref()!=Some(revision){return Err(Error::Scope)}
  self.last=self.offered.take();Ok(())
 }
 pub fn poll_native<T:crate::auth::RefreshTransport>(&mut self,session:&mut NativeLegacySession,
   auth:&mut crate::auth::AuthProvider<T>,journal:&RollingJournal,elapsed:Duration)->PollStep{
  if let Some(d)=self.due(elapsed){return d}
  let pending=match journal.has_pending(session.document_id(),session.provider()){Ok(v)=>v,Err(_)=>return self.stop(PollStop::LocalState)};
  // Existing staged auth wrapper renews only when required. Explicit one
  // read-only 401 invalidation leads to refresh on a subsequent bounded poll.
  match session.refresh_from(auth){
   Ok(())=>{},Err(native::Error::AuthUnavailable)=>return self.retry(elapsed),
   Err(_)=>return self.stop(PollStop::Authorization),
  }
  let revision=match session.metadata_revision(){
   Ok(v)=>v,Err(_)=>{let (step,invalidate)=self.read_fault(elapsed,session.last_diagnostic());if invalidate{auth.invalidate();}return step;}
  };
  if self.unchanged(revision.as_deref(),pending){self.healthy(elapsed);return PollStep::Unchanged;}
  match session.inspect_revisioned(){
   Ok((revision,inspection))=>{self.offered=Some(revision.clone());self.healthy(elapsed);PollStep::Snapshot{revision,inspection}},
   Err(_)=>{let (step,invalidate)=self.read_fault(elapsed,session.last_diagnostic());if invalidate{auth.invalidate();}step}
  }
 }
}
#[cfg(test)]mod tests{
 use super::*;
 fn policy()->PollPolicy{PollPolicy::new(Duration::from_secs(2),Duration::from_secs(8),Duration::from_secs(30),10,5).unwrap()}
 #[test]fn bounded_wait_rate_and_readonly_auth_refresh(){
  let mut p=LegacyPoller::new(policy());assert!(p.due(Duration::ZERO).is_none());
  let d=|code|Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Status(code)});
  assert!(matches!(p.read_fault(Duration::ZERO,d(429)).0,PollStep::Wait(t) if t==Duration::from_secs(2)));
  assert!(matches!(p.due(Duration::from_secs(1)),Some(PollStep::Wait(_))));
  assert!(p.due(Duration::from_secs(2)).is_none());
  assert!(matches!(p.read_fault(Duration::from_secs(2),d(503)).0,PollStep::Wait(t) if t==Duration::from_secs(4)));
  assert!(p.due(Duration::from_secs(6)).is_none());assert!(p.read_fault(Duration::from_secs(6),d(401)).1);
  assert!(matches!(p.read_fault(Duration::from_secs(14),d(401)).0,PollStep::Stopped(PollStop::Authorization)));
 }
 #[test]fn only_full_processed_revision_can_skip_and_pending_forces_read(){
  let mut p=LegacyPoller::new(policy());assert!(!p.unchanged(Some("r1"),false));
  assert_eq!(p.mark_processed("r1"),Err(Error::Scope));p.offered=Some("r1".into());
  assert!(!p.unchanged(Some("r1"),false));p.mark_processed("r1").unwrap();
  assert!(p.unchanged(Some("r1"),false));assert!(!p.unchanged(Some("r1"),true));
  assert!(!p.unchanged(Some("r2"),false));
  assert!(matches!(p.due(Duration::from_secs(31)),Some(PollStep::Stopped(PollStop::Deadline))));
 }
}
