//! Owner-local production receipt candidate; durable exact proof/intent state.
//! No live activation or generic patch API; native POST requires exact receipt and production guard.
#![cfg(target_os="linux")]
use crate::{action_dispatch::DispatchReceipt,docs_sync::Snapshot,legacy_docs_compat::{self as compat,Route,Plan,ReceiptLocation},
 production_dispatch::VerifiedProductionReceipt,production_review::LocalReviewRoutes,
 protocol::{Protocol,extended::{self,ExtendedRequest}}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},os::unix::{fs::{MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf},time::Duration};
const DB:&str="production-receipts.sqlite";const APP:i64=0x50524331;const MAX_ROWS:usize=256;const MAX_BYTES:usize=32*1024*1024;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Storage,Busy,Proof,Capacity,Hold,Conflict,Uncertain}
type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Outcome{Idle,Applied,Reconciled}
fn db(_:rusqlite::Error)->Error{Error::Storage}
fn open_db_error(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}}
fn digest(v:&DispatchReceipt)->Result<String>{Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(v).map_err(|_|Error::Proof)?)))}
fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn route(r:&LocalReviewRoutes,p:Protocol)->Result<Route>{Route::new(Some(r.doc_for(Protocol::Chatgpt)),Some(r.doc_for(Protocol::Gemini)),r.doc_for(p),p).map_err(|_|Error::Scope)}
fn uid()->u32{unsafe{libc::geteuid()}}
fn private_root(root:&Path)->Result<()>{
 let m=fs::symlink_metadata(root).map_err(|_|Error::Storage)?;
 if !root.is_absolute()||root.canonicalize().map_err(|_|Error::Storage)?!=root||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-prod-receipts-"))||!m.is_dir()||m.uid()!=uid()||m.mode()&0o7777!=0o700{return Err(Error::Scope)}Ok(())
}
fn private_file(path:&Path)->Result<fs::Metadata>{let m=fs::symlink_metadata(path).map_err(|_|Error::Storage)?;if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.mode()&0o7777!=0o600{return Err(Error::Scope)}Ok(m)}
fn check_db(root:&Path)->Result<()>{private_file(&root.join(DB))?;for s in ["-journal","-wal","-shm"]{let p=root.join(format!("{DB}{s}"));match fs::symlink_metadata(&p){Ok(m) if m.is_file()&&m.uid()==uid()&&m.nlink()==1&&m.mode()&0o077==0=>{},Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::Scope)}}Ok(())}
fn lock_root(root:&Path,new:bool)->Result<File>{
 private_root(root)?;let p=root.join("writer.lock");let mut opt=OpenOptions::new();opt.read(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK);if new{opt.create_new(true);}
 let f=opt.open(&p).map_err(|_|Error::Storage)?;let x=f.metadata().map_err(|_|Error::Storage)?;let y=private_file(&p)?;
 if !x.is_file()||x.uid()!=uid()||x.nlink()!=1||x.dev()!=y.dev()||x.ino()!=y.ino(){return Err(Error::Scope)}
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{let e=std::io::Error::last_os_error().raw_os_error();return Err(if e==Some(libc::EWOULDBLOCK)||e==Some(libc::EAGAIN){Error::Busy}else{Error::Storage})}Ok(f)
}
#[derive(Clone,Copy,Eq,PartialEq)]enum State{Pending,Latest,Preserved}
impl State{fn parse(s:&str)->Result<Self>{match s{"PENDING"=>Ok(Self::Pending),"LATEST"=>Ok(Self::Latest),"PRESERVED"=>Ok(Self::Preserved),_=>Err(Error::Storage)}}fn name(self)->&'static str{match self{Self::Pending=>"PENDING",Self::Latest=>"LATEST",Self::Preserved=>"PRESERVED"}}}
#[derive(Clone,Copy,Eq,PartialEq)]enum Op{Latest,Preserve}
impl Op{fn name(self)->&'static str{if self==Self::Latest{"LATEST"}else{"PRESERVE"}}fn parse(s:&str)->Result<Self>{match s{"LATEST"=>Ok(Self::Latest),"PRESERVE"=>Ok(Self::Preserve),_=>Err(Error::Storage)}}fn transition(self)->(State,State){match self{Self::Latest=>(State::Pending,State::Latest),Self::Preserve=>(State::Latest,State::Preserved)}}}
struct Row{request:ExtendedRequest,receipt:DispatchReceipt,state:State}
struct Intent{key:String,id:String,op:Op,revision:String,after_sha:String}
/// Scope-bound, owner-private local journal. Public API ingests only an opaque
/// dispatcher-verified durable terminal proof. No public mutation/POST API.
pub struct ProductionReceiptJournal{conn:Connection,routes:LocalReviewRoutes,root:Option<PathBuf>,lock:Option<File>}
impl ProductionReceiptJournal{
 fn init(conn:Connection,routes:&LocalReviewRoutes,root:Option<PathBuf>,lock:Option<File>)->Result<Self>{
  conn.busy_timeout(Duration::from_secs(3)).map_err(db)?;
  conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
   BEGIN IMMEDIATE;CREATE TABLE identity(route_digest TEXT NOT NULL,dispatcher_root_digest TEXT);
   CREATE TABLE receipts(seq INTEGER PRIMARY KEY AUTOINCREMENT,doc TEXT NOT NULL,provider TEXT NOT NULL,id TEXT UNIQUE NOT NULL,fingerprint TEXT NOT NULL,request TEXT NOT NULL,receipt TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('PENDING','LATEST','PRESERVED')));
   CREATE TABLE intents(seq INTEGER PRIMARY KEY AUTOINCREMENT,doc TEXT NOT NULL,provider TEXT NOT NULL,id TEXT NOT NULL,operation TEXT NOT NULL CHECK(operation IN ('LATEST','PRESERVE')),key TEXT UNIQUE NOT NULL,revision TEXT NOT NULL,after_sha TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('INFLIGHT','CONFIRMED','REJECTED')));
   CREATE UNIQUE INDEX one_pending ON intents(doc) WHERE state='INFLIGHT'; CREATE TABLE IF NOT EXISTS https_transport(id TEXT PRIMARY KEY,doc TEXT NOT NULL,provider TEXT NOT NULL,fingerprint TEXT NOT NULL,proof_digest TEXT NOT NULL,docs_seen INTEGER NOT NULL CHECK(docs_seen IN (0,1))); COMMIT;").map_err(db)?;
  conn.pragma_update(None,"application_id",APP).map_err(db)?;conn.pragma_update(None,"user_version",1).map_err(db)?;
  conn.execute("INSERT INTO identity(route_digest) VALUES(?1)",[routes.route_digest()]).map_err(db)?;Ok(Self{conn,routes:routes.clone(),root,lock})
 }
 #[cfg(test)]fn memory(r:&LocalReviewRoutes)->Result<Self>{Self::init(Connection::open_in_memory().map_err(db)?,r,None,None)}
 pub fn create(root:&Path,routes:&LocalReviewRoutes)->Result<Self>{
  let lock=lock_root(root,true)?;let p=root.join(DB);OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&p).map_err(|_|Error::Storage)?;check_db(root)?;
  let j=Self::init(Connection::open(&p).map_err(db)?,routes,Some(root.into()),Some(lock))?;File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(j)
 }
 pub fn reopen(root:&Path,routes:&LocalReviewRoutes)->Result<Self>{
  let lock=lock_root(root,false)?;check_db(root)?;let conn=Connection::open_with_flags(root.join(DB),rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(open_db_error)?;
  if conn.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)).map_err(open_db_error)?!=APP||conn.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(open_db_error)?!=1{return Err(Error::Scope)}
  conn.busy_timeout(Duration::from_secs(3)).map_err(open_db_error)?;conn.execute_batch("PRAGMA synchronous=FULL;").map_err(open_db_error)?;
  let j=Self{conn,routes:routes.clone(),root:Some(root.into()),lock:Some(lock)};j.check_with(open_db_error)?;
  // Add transport provenance only, never modify existing receipt/intent rows.
  // Old receipt readers do not understand direct-only origin; rollback after
  // direct use requires explicit reconciliation, not automatic restart.
  if j.conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='https_transport'",[],|r|r.get::<_,i64>(0)).map_err(open_db_error)?==0{j.conn.execute_batch("CREATE TABLE IF NOT EXISTS https_transport(id TEXT PRIMARY KEY,doc TEXT NOT NULL,provider TEXT NOT NULL,fingerprint TEXT NOT NULL,proof_digest TEXT NOT NULL,docs_seen INTEGER NOT NULL CHECK(docs_seen IN (0,1)));").map_err(open_db_error)?;}Ok(j)
 }
 fn check(&self)->Result<()>{self.check_with(db)}
 fn check_with(&self,db_error:fn(rusqlite::Error)->Error)->Result<()>{
  if let Some(root)=&self.root{private_root(root)?;check_db(root)?;let a=self.lock.as_ref().ok_or(Error::Scope)?.metadata().map_err(|_|Error::Storage)?;let b=private_file(&root.join("writer.lock"))?;if a.dev()!=b.dev()||a.ino()!=b.ino(){return Err(Error::Scope)}}
  let n:i64=self.conn.query_row("SELECT count(*) FROM identity WHERE route_digest=?1",[self.routes.route_digest()],|r|r.get(0)).map_err(db_error)?;
  let all:i64=self.conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0)).map_err(db_error)?;if n!=1||all!=1{return Err(Error::Scope)}Ok(())
 }
 /// Record exact direct observation provenance before claim/permit, never an
 /// execution result. A later Docs fallback may publish only the same proof.
 pub(crate) fn mark_https_origin(&mut self,proof:&crate::production_review::BackgroundProof,obs:&crate::production_docs_read::ProductionReviewedObservation)->Result<()>{
  self.check()?;
  if !obs.is_https()||!obs.is_fresh(proof)||proof.doc_id()!=self.routes.doc_for(proof.request().protocol)||proof.route_digest()!=self.routes.route_digest(){return Err(Error::Proof)}
  let r=proof.request();let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  let row:Option<(String,String,String,String)>=tx.query_row("SELECT doc,provider,fingerprint,proof_digest FROM https_transport WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).optional().map_err(db)?;
  let expected=(proof.doc_id().to_owned(),code(r.protocol).to_owned(),r.fingerprint.clone(),proof.proof_digest().to_owned());
  if let Some(row)=row{if row!=expected{return Err(Error::Proof)}}else{
   let count:usize=tx.query_row("SELECT count(*) FROM https_transport",[],|r|r.get(0)).map_err(db)?;
   if count>=MAX_ROWS{return Err(Error::Capacity)}
   tx.execute("INSERT INTO https_transport(id,doc,provider,fingerprint,proof_digest,docs_seen) VALUES(?1,?2,?3,?4,?5,0)",params![r.id,expected.0,expected.1,expected.2,expected.3]).map_err(db)?;
  }tx.commit().map_err(db)
 }
 /// Only a matching actual Docs candidate can mark publication requested.
 /// Does not authorize execution or create a receipt/intent.
 pub(crate) fn mark_docs_candidate(&mut self,r:&ExtendedRequest)->Result<()>{
  self.check()?;let row:Option<(String,String,String)>=self.conn.query_row("SELECT doc,provider,fingerprint FROM https_transport WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(db)?;
  if let Some(row)=row{
   if row!=(self.routes.doc_for(r.protocol).into(),code(r.protocol).into(),r.fingerprint.clone()){return Err(Error::Proof)}
   self.conn.execute("UPDATE https_transport SET docs_seen=1 WHERE id=?1",[&r.id]).map_err(db)?;
  }Ok(())
 }
 pub(crate) fn direct_only(&self,proof:&crate::production_review::BackgroundProof)->Result<bool>{
  self.check()?;let r=proof.request();
  let row:Option<(String,String,String,String,i64)>=self.conn.query_row("SELECT doc,provider,fingerprint,proof_digest,docs_seen FROM https_transport WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).optional().map_err(db)?;
  match row{None=>Ok(false),Some((doc,p,fp,d,seen)) if doc==proof.doc_id()&&p==code(r.protocol)&&fp==r.fingerprint&&d==proof.proof_digest()&&(seen==0||seen==1)=>Ok(seen==0),_=>Err(Error::Proof)}
 }
 pub fn record_verified(&mut self,proof:&VerifiedProductionReceipt)->Result<()>{
  if self.root.is_none()||proof.route_digest()!=self.routes.route_digest()||proof.document_id()!=self.routes.doc_for(proof.request().protocol)||digest(proof.receipt())?!=proof.receipt_digest(){return Err(Error::Proof)}
  let root=proof.dispatcher_root_digest();
  if root.len()!=64||!root.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Proof)}
  self.check()?;
  self.conn.execute("UPDATE identity SET dispatcher_root_digest=?1 WHERE dispatcher_root_digest IS NULL",[root]).map_err(db)?;
  if self.conn.query_row("SELECT dispatcher_root_digest FROM identity",[],|r|r.get::<_,String>(0)).map_err(db)?!=root{return Err(Error::Proof)}
  self.record_exact(proof.request(),proof.receipt())
 }
 fn record_exact(&mut self,r:&ExtendedRequest,v:&DispatchReceipt)->Result<()>{
  self.check()?;let route=route(&self.routes,r.protocol)?;compat::bind_local_terminal(&route,r,v).map_err(|_|Error::Proof)?;
  if r.id=="legacy-smoke-empty"{return Err(Error::Proof)}
  let request=r.payload.to_string();let receipt=serde_json::to_string(v).map_err(|_|Error::Proof)?;let hash=digest(v)?;
  if request.len()>32000||receipt.len()>1024*1024{return Err(Error::Capacity)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  let old:Option<(String,String,String,String,String)>=tx.query_row("SELECT doc,provider,request,receipt,digest FROM receipts WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).optional().map_err(db)?;
  if let Some(old)=old{return if old==(route.id().into(),code(r.protocol).into(),request,receipt,hash){Ok(())}else{Err(Error::Proof)}}
  let(count,bytes):(usize,usize)=tx.query_row("SELECT count(*),COALESCE(sum(length(CAST(request AS BLOB))+length(CAST(receipt AS BLOB))),0) FROM receipts",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(db)?;
  if count>=MAX_ROWS||bytes.saturating_add(request.len()+receipt.len())>MAX_BYTES{return Err(Error::Capacity)}
  tx.execute("INSERT INTO receipts(doc,provider,id,fingerprint,request,receipt,digest,state) VALUES(?1,?2,?3,?4,?5,?6,?7,'PENDING')",params![route.id(),code(r.protocol),r.id,r.fingerprint,request,receipt,hash]).map_err(db)?;tx.commit().map_err(db)
 }
 /// Confirm the exact request has no publication evidence of any kind.
 pub(crate) fn verify_absent_for_reconciliation(&self,id:&str)->Result<()>{
  self.check()?;
  let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM receipts WHERE id=?1 UNION ALL SELECT 1 FROM intents WHERE id=?1)",[id],|r|r.get(0)).map_err(db)?;
  if exists{return Err(Error::Proof)}Ok(())
 }
 pub fn is_confirmed(&self,doc:&str,id:&str,sha:&str)->Result<bool>{self.check()?;let row:Option<(String,String)>=self.conn.query_row("SELECT digest,state FROM receipts WHERE doc=?1 AND id=?2",params![doc,id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(db)?;match row{None=>Ok(false),Some((h,s)) if h==sha=>Ok(State::parse(&s)?!=State::Pending),_=>Err(Error::Proof)}}
 pub fn pending_count(&self,p:Protocol)->Result<usize>{self.check()?;let n:usize=self.conn.query_row("SELECT count(*) FROM receipts WHERE doc=?1 AND provider=?2 AND state='PENDING'",params![self.routes.doc_for(p),code(p)],|r|r.get(0)).map_err(db)?;if n>MAX_ROWS{return Err(Error::Capacity)}Ok(n)}
 fn rows(&self,r:&Route,p:Protocol)->Result<Vec<Row>>{
  let mut s=self.conn.prepare("SELECT id,fingerprint,request,receipt,digest,state FROM receipts WHERE doc=?1 AND provider=?2 ORDER BY seq LIMIT 257").map_err(db)?;let mut out=vec![];
  for row in s.query_map(params![r.id(),code(p)],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(db)?{
   let(id,fp,payload,receipt,sha,state)=row.map_err(db)?;if out.len()>=MAX_ROWS||payload.len()>32000||receipt.len()>1024*1024{return Err(Error::Capacity)}
   let req=extended::parse_review_transport_request(p,&payload).map_err(|_|Error::Proof)?;let v:DispatchReceipt=serde_json::from_str(&receipt).map_err(|_|Error::Proof)?;
   if req.id!=id||req.fingerprint!=fp||req.payload.to_string()!=payload||digest(&v)?!=sha{return Err(Error::Proof)}
   compat::bind_local_terminal(r,&req,&v).map_err(|_|Error::Proof)?;out.push(Row{request:req,receipt:v,state:State::parse(&state)?});
  }Ok(out)
 }
 fn pending(&self,r:&Route,p:Protocol)->Result<Option<Intent>>{
  let row:Option<(String,String,String,String,String,String)>=self.conn.query_row("SELECT provider,id,operation,key,revision,after_sha FROM intents WHERE doc=?1 AND state='INFLIGHT'",[r.id()],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?))).optional().map_err(db)?;
  match row{None=>Ok(None),Some((provider,id,op,key,revision,after_sha)) if provider==code(p)&&key.len()==64&&after_sha.len()==64&&!revision.is_empty()=>Ok(Some(Intent{key,id,op:Op::parse(&op)?,revision,after_sha})),_=>Err(Error::Storage)}
 }
 fn begin(&mut self,r:&Route,p:Protocol,id:&str,op:Op,plan:&Plan)->Result<String>{
  self.check()?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  let count:usize=tx.query_row("SELECT count(*) FROM intents",[],|r|r.get(0)).map_err(db)?;if count>=MAX_ROWS*4{return Err(Error::Capacity)}
  let key=plan.intent_sha();let busy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM intents WHERE (doc=?1 AND state='INFLIGHT') OR key=?2)",params![r.id(),key],|x|x.get(0)).map_err(db)?;if busy{return Err(Error::Hold)}
  tx.execute("INSERT INTO intents(doc,provider,id,operation,key,revision,after_sha,state) VALUES(?1,?2,?3,?4,?5,?6,?7,'INFLIGHT')",params![r.id(),code(p),id,op.name(),key,plan.required_revision(),plan.after_sha()]).map_err(db)?;tx.commit().map_err(db)?;Ok(key)
 }
 fn finish(&mut self,r:&Route,p:Protocol,i:&Intent,confirmed:bool)->Result<()>{
  self.check()?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
  if tx.execute("UPDATE intents SET state=?1 WHERE doc=?2 AND provider=?3 AND key=?4 AND state='INFLIGHT'",params![if confirmed{"CONFIRMED"}else{"REJECTED"},r.id(),code(p),i.key]).map_err(db)?!=1{return Err(Error::Storage)}
  if confirmed{let(old,new)=i.op.transition();if tx.execute("UPDATE receipts SET state=?1 WHERE doc=?2 AND provider=?3 AND id=?4 AND state=?5",params![new.name(),r.id(),code(p),i.id,old.name()]).map_err(db)?!=1{return Err(Error::Storage)}}
  tx.commit().map_err(db)
 }
 // Candidate driver is deliberately private: future native caller needs
 // actual production Interlock, independent cutover authorization and proof.
 fn deliver_candidate(&mut self,p:Protocol,wire:&mut impl CandidateWire)->Result<Outcome>{
  self.check()?;let r=route(&self.routes,p)?;let doc=wire.fetch(&r)?;
  if let Some(i)=self.pending(&r,p)?{
   if doc.revision==i.revision||compat::snapshot_sha(&r,&doc).map_err(|_|Error::Hold)?!=i.after_sha{return Err(Error::Hold)}
   self.finish(&r,p,&i,true)?;return Ok(Outcome::Reconciled)
  }
  let inspection=compat::inspect(&r,&doc).map_err(|_|Error::Hold)?;if !inspection.has_latest_slot{return Err(Error::Hold)}
  let rows=self.rows(&r,p)?;let mut prior=None;
  for row in &rows{
   let o=compat::observe_terminal_policy(&r,&doc,&row.request,&row.receipt,row.state==State::Preserved).map_err(|_|Error::Hold)?;
   match(row.state,o.location()){
    (State::Pending,ReceiptLocation::Missing)=>{},
    (State::Latest,ReceiptLocation::LatestVerified)=>prior=Some(row),
    (State::Preserved,ReceiptLocation::LatestAndRecoveryVerified|ReceiptLocation::LatestAndHistoricalVerified)=>prior=Some(row),
    (State::Preserved,ReceiptLocation::RecoveryVerified|ReceiptLocation::HistoricalVerified)=>{},
    _=>return Err(Error::Hold)
   }
  }
  if inspection.latest_receipt_id.as_deref()!=prior.map(|x|x.request.id.as_str()){return Err(Error::Hold)}
  let Some(target)=rows.iter().find(|x|x.state==State::Pending)else{return Ok(Outcome::Idle)};
  let(id,op,plan)=if let Some(old)=prior.filter(|row|row.state==State::Latest){
   let t=compat::bind_local_terminal(&r,&old.request,&old.receipt).map_err(|_|Error::Proof)?;
   let plan=match p{
    Protocol::Gemini=>compat::plan_preserve_gemini_history(&r,&doc,&old.request,&old.receipt),
    Protocol::Chatgpt=>{
     let known=rows.iter().filter(|x|x.state!=State::Pending).map(|x|{let t=compat::bind_local_terminal(&r,&x.request,&x.receipt).map_err(|_|Error::Proof)?;compat::recovery_envelope(&r,&t).map_err(|_|Error::Hold)}).collect::<Result<Vec<_>>>()?;
     compat::plan_recovery(&r,&doc,&t,&known)
    }
   }.map_err(|_|Error::Hold)?.ok_or(Error::Hold)?;
   (&old.request.id,Op::Preserve,plan)
  }else{
   let previous=prior.map(|x|{let t=compat::bind_local_terminal(&r,&x.request,&x.receipt).map_err(|_|Error::Proof)?;compat::local_display(&r,&t).map_err(|_|Error::Hold)}).transpose()?;
   let t=compat::bind_local_terminal(&r,&target.request,&target.receipt).map_err(|_|Error::Proof)?;
   let plan=compat::plan_latest(&r,&doc,&t,previous.as_ref()).map_err(|_|Error::Hold)?.ok_or(Error::Hold)?;
   (&target.request.id,Op::Latest,plan)
  };
  plan.checked_patch(&r,&doc).map_err(|_|Error::Conflict)?;
  let key=self.begin(&r,p,id,op,&plan)?;let i=self.pending(&r,p)?.ok_or(Error::Storage)?;if i.key!=key{return Err(Error::Storage)}
  let verified=VerifiedWriteIntent{route_digest:self.routes.route_digest(),route:&r,before:&doc,plan:&plan};
  match wire.apply_typed(&verified){Ok(())=>{},Err(Error::Conflict)=>{self.finish(&r,p,&i,false)?;return Err(Error::Conflict)},Err(_)=>return Err(Error::Uncertain)}
  let actual=wire.fetch(&r).map_err(|_|Error::Uncertain)?;plan.verify_readback(&r,&actual).map_err(|_|Error::Uncertain)?;
  self.finish(&r,p,&i,true)?;Ok(Outcome::Applied)
 }
}
/// Opaque crate-local post permit minted only after a durable intent is written
/// from exact verified receipt rows. No public constructor or generic Patch.
pub(crate) struct VerifiedWriteIntent<'a>{route_digest:&'a str,route:&'a Route,before:&'a Snapshot,plan:&'a Plan}
impl VerifiedWriteIntent<'_>{
 pub(crate) fn route_digest(&self)->&str{self.route_digest}
 pub(crate) fn route(&self)->&Route{self.route}
 pub(crate) fn before(&self)->&Snapshot{self.before}
 pub(crate) fn plan(&self)->&Plan{self.plan}
}
trait CandidateWire{fn fetch(&mut self,r:&Route)->Result<Snapshot>;fn apply_typed(&mut self,intent:&VerifiedWriteIntent<'_>)->Result<()>;}

/// Explicit actual private fixture rehearsal only. Both original live routes
/// AND both prepared clean-release routes must be independently denied. Every
/// full read still requires the existing standalone native test marker, and
/// every write goes through the existing exact marker/revision/plan gate.
pub struct PrivateReceiptTestSession{
 route_digest:String,provider:Protocol,gate:crate::legacy_docs_transport::LegacyTestGate,
 wire:crate::docs_http::LegacyNativeWire,
}
impl PrivateReceiptTestSession{
 pub fn open(fixtures:&LocalReviewRoutes,original_live:&LocalReviewRoutes,clean_release:&LocalReviewRoutes,p:Protocol,access_token:String)->Result<Self>{
  let all=[fixtures.doc_for(Protocol::Chatgpt),fixtures.doc_for(Protocol::Gemini),
   original_live.doc_for(Protocol::Chatgpt),original_live.doc_for(Protocol::Gemini),
   clean_release.doc_for(Protocol::Chatgpt),clean_release.doc_for(Protocol::Gemini)];
  if all.iter().enumerate().any(|(i,id)|all[..i].contains(id)){return Err(Error::Scope)}
  let gate=crate::legacy_docs_transport::LegacyTestGate::new(Some(all[0]),Some(all[1]),all[2],all[3],fixtures.doc_for(p),p).map_err(|_|Error::Scope)?;
  let wire=crate::docs_http::LegacyNativeWire::new(&gate,access_token).map_err(|_|Error::Scope)?;
  Ok(Self{route_digest:fixtures.route_digest().into(),provider:p,gate,wire})
 }
 pub fn observe_fixture(&mut self,proof:&crate::production_review::BackgroundProof)->Result<crate::production_docs_read::ProductionReviewedObservation>{
  use crate::legacy_docs_transport::LegacyWire;
  if proof.route_digest()!=self.route_digest||proof.doc_id()!=self.gate.id()||proof.request().protocol!=self.provider{return Err(Error::Proof)}
  let d=self.wire.fetch(&self.gate).map_err(|_|Error::Hold)?;
  self.gate.validate(&d).map_err(|_|Error::Proof)?;
  crate::production_docs_read::reviewed_from_snapshot(self.gate.route(),&self.route_digest,&d,proof,true,true).map_err(|_|Error::Proof)
 }
 pub fn refresh_from<T:crate::auth::RefreshTransport>(&mut self,auth:&mut crate::auth::AuthProvider<T>)->Result<()>{
  let token=auth.access_token().map_err(|_|Error::Hold)?;
  self.wire.replace_token(token.to_owned()).map_err(|_|Error::Hold)
 }
}
impl CandidateWire for PrivateReceiptTestSession{
 fn fetch(&mut self,r:&Route)->Result<Snapshot>{
  use crate::legacy_docs_transport::LegacyWire;
  if r.id()!=self.gate.id(){return Err(Error::Scope)}self.wire.fetch(&self.gate).map_err(|_|Error::Hold)
 }
 fn apply_typed(&mut self,intent:&VerifiedWriteIntent<'_>)->Result<()>{
  use crate::legacy_docs_transport::LegacyWire;
  if intent.route().id()!=self.gate.id()||intent.route_digest()!=self.route_digest{return Err(Error::Scope)}
  self.wire.post(&self.gate,intent.plan(),intent.before()).map_err(|e|if e==crate::docs_sync::Error::Conflict{Error::Conflict}else{Error::Uncertain})
 }
}
impl ProductionReceiptJournal{
 /// Actual fixture-only writer, never a clean-release or original production
 /// route. Root/owner must explicitly approve actual private test traffic.
 pub fn deliver_private_test(&mut self,session:&mut PrivateReceiptTestSession)->Result<Outcome>{
  if self.root.is_none()||session.route_digest!=self.routes.route_digest()||
     self.routes.doc_for(session.provider)!=session.gate.id(){return Err(Error::Scope)}
  self.deliver_candidate(session.provider,session)
 }
}


/// Real native mutation capability is distinct from GET-only and fixture-only.
/// Construction requires the actual production lock guard, independently
/// reviewed route digest, exact locally configured provider pair. The guard is
/// borrowed for the full session lifetime and checked again before every post.
pub struct ProductionReceiptSession<'a>{
 route_digest:String,provider:Protocol,wire:crate::docs_http::ProductionReceiptMutationWire<'a>,
}
impl<'a> ProductionReceiptSession<'a>{
 pub fn open(routes:&LocalReviewRoutes,provider:Protocol,reviewed_route_digest:&str,
   interlock:&'a crate::production_interlock::Interlock,access_token:String)->Result<Self>{
  if reviewed_route_digest!=routes.route_digest(){return Err(Error::Scope)}
  interlock.assert_production_intact().map_err(|_|Error::Hold)?;
  let wire=crate::docs_http::ProductionReceiptMutationWire::new(routes,provider,reviewed_route_digest,interlock,access_token).map_err(|_|Error::Scope)?;
  Ok(Self{route_digest:routes.route_digest().into(),provider,wire})
 }
 pub fn refresh_from<T:crate::auth::RefreshTransport>(&mut self,auth:&mut crate::auth::AuthProvider<T>)->Result<()>{
  let token=auth.access_token().map_err(|_|Error::Hold)?;self.wire.replace_token(token.to_owned()).map_err(|_|Error::Hold)
 }
}
impl CandidateWire for ProductionReceiptSession<'_>{
 fn fetch(&mut self,r:&Route)->Result<Snapshot>{self.wire.fetch(r).map_err(|_|Error::Hold)}
 fn apply_typed(&mut self,i:&VerifiedWriteIntent<'_>)->Result<()>{self.wire.post(i).map_err(|e|if e==crate::docs_sync::Error::Conflict{Error::Conflict}else{Error::Uncertain})}
}
impl ProductionReceiptJournal{
 /// Actual production writer is unavailable without a live, genuine production
 /// interlock and a separately reviewed exact route digest. A test guard cannot
 /// open it. This API cannot accept a request, result JSON or arbitrary plan.
 pub fn deliver_production(&mut self,session:&mut ProductionReceiptSession<'_>)->Result<Outcome>{
  if self.root.is_none()||session.route_digest!=self.routes.route_digest(){return Err(Error::Scope)}
  self.deliver_candidate(session.provider,session)
 }
}

#[cfg(test)]pub(crate) mod tests{
 use super::*;use crate::docs_sync::{TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END,GEM_START,GEM_END};
 fn routes()->LocalReviewRoutes{LocalReviewRoutes::new("synthetic-chatgpt-document-001","synthetic-gemini-document-002").unwrap()}
 fn pair(p:Protocol,id:&str)->(ExtendedRequest,DispatchReceipt){let r=extended::parse_extended_request(p,&serde_json::json!({"id":id,"action":"read_file","path":"demo/example.txt"}).to_string()).unwrap();let v=DispatchReceipt{request_id:id.into(),fingerprint:r.fingerprint.clone(),action:"read_file".into(),status:"completed".into(),elapsed_ms:1,result:serde_json::json!({"status":"completed","content":"synthetic data"})};(r,v)}
 fn snapshot(r:&LocalReviewRoutes,p:Protocol)->Snapshot{
  let body=format!("{MANAGED_START}\nProvider: {}\n{MANAGED_END}\n{}\n{}\n{}\n",code(p),if p==Protocol::Chatgpt{CHAT_START}else{GEM_START},if p==Protocol::Chatgpt{"{}"}else{"LATEST DIAGNOSTIC RESULT"},if p==Protocol::Chatgpt{CHAT_END}else{GEM_END});
  Snapshot{id:r.doc_for(p).into(),title:route(r,p).unwrap().expected_title().into(),revision:"r0".into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
 }
 struct Mock{doc:Snapshot,writes:usize,uncertain:bool,conflict:bool}
 impl CandidateWire for Mock{
  fn fetch(&mut self,_:&Route)->Result<Snapshot>{Ok(self.doc.clone())}
  fn apply_typed(&mut self,i:&VerifiedWriteIntent<'_>)->Result<()>{if self.conflict||i.before()!=&self.doc{return Err(Error::Conflict)}self.writes+=1;self.doc=i.plan().mock_compare_apply(i.route(),&self.doc,&format!("r{}",self.writes)).map_err(|_|Error::Conflict)?;if self.uncertain{self.uncertain=false;Err(Error::Uncertain)}else{Ok(())}}
 }
 fn native_pair(p:Protocol,id:&str,artifact_hash:&str)->(ExtendedRequest,DispatchReceipt){
  let request=serde_json::json!({"id":id,"action":"run_rust","artifact":"native-task",
      "artifact_sha256":artifact_hash,"argv_json":"[\"hello\"]","cwd":"/root/projects/native-demo","timeout_seconds":5,"device_requirement":"background"});
  let r=extended::parse_extended_request(p,&request.to_string()).unwrap();
  let v=DispatchReceipt{request_id:id.into(),fingerprint:r.fingerprint.clone(),action:"run_rust".into(),status:"completed".into(),elapsed_ms:2,
   result:serde_json::json!({"fingerprint":r.fingerprint,"native_artifact_sha256":artifact_hash,"display_schema":2,
    "exit_code":0,"stdout":"hello native","stderr":"","truncated":false,"redacted":false,"bytes_observed":12})};
  (r,v)
 }
 #[test]fn native_receipt_exact_publish_recovery_and_replacement_both_providers(){
  let routes=routes();let artifact_a="a".repeat(64);let artifact_b="b".repeat(64);
  for p in [Protocol::Chatgpt,Protocol::Gemini]{
   let mut journal=ProductionReceiptJournal::memory(&routes).unwrap();
   let mut wire=Mock{doc:snapshot(&routes,p),writes:0,uncertain:true,conflict:false};
   let(a,v)=native_pair(p,&format!("{}-native-a",code(p)),&artifact_a);
   let(b,mut w)=native_pair(p,&format!("{}-native-b",code(p)),&artifact_b);
   w.status="failed".into();w.result["exit_code"]=serde_json::json!(7);
   assert!(wire.doc.runs[0].text.contains("Provider:"));
   journal.record_exact(&a,&v).unwrap();
   journal.record_exact(&a,&v).unwrap(); // exact local repeat is idempotent
   let mut wrong=v.clone();wrong.action="run".into();
   assert_eq!(journal.record_exact(&a,&wrong),Err(Error::Proof));
   let mut wrong=v.clone();wrong.result["native_artifact_sha256"]=serde_json::json!(artifact_b);
   assert_eq!(journal.record_exact(&a,&wrong),Err(Error::Proof));
   let mut wrong=v.clone();wrong.result["fingerprint"]=serde_json::json!("0".repeat(64));
   assert_eq!(journal.record_exact(&a,&wrong),Err(Error::Proof));
   let (different,different_receipt)=native_pair(p,&a.id,&artifact_b);
   assert_eq!(journal.record_exact(&different,&different_receipt),Err(Error::Proof));
   assert_eq!(journal.deliver_candidate(p,&mut wire),Err(Error::Uncertain));
   assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Reconciled));
   assert_eq!(wire.writes,1);assert!(wire.doc.runs[0].text.contains(&a.fingerprint));
   assert!(wire.doc.runs[0].text.contains(&artifact_a));
   journal.record_exact(&b,&w).unwrap();
   assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Applied));
   assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Applied));
   assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Idle));
   assert_eq!(wire.writes,3);
   assert!(wire.doc.runs[0].text.contains(&artifact_a)&&wire.doc.runs[0].text.contains(&artifact_b));
   assert!(journal.is_confirmed(routes.doc_for(p),&a.id,&digest(&v).unwrap()).unwrap());
   assert!(journal.is_confirmed(routes.doc_for(p),&b.id,&digest(&w).unwrap()).unwrap());
  }
 }
 pub(crate) fn confirm_native_ack_fixture(j:&mut ProductionReceiptJournal,r:&LocalReviewRoutes,p:Protocol){
  let mut wire=Mock{doc:snapshot(r,p),writes:0,uncertain:false,conflict:false};
  assert_eq!(j.deliver_candidate(p,&mut wire),Ok(Outcome::Applied));
 }
 #[test]fn registered_receipt_exact_mock_delivery_both_providers(){
  let routes=routes();for p in [Protocol::Chatgpt,Protocol::Gemini]{
   let mut journal=ProductionReceiptJournal::memory(&routes).unwrap();
   let mut wire=Mock{doc:snapshot(&routes,p),writes:0,uncertain:true,conflict:false};
   for i in 0..2{
    let recipe_digest=if i==0{"a".repeat(64)}else{"b".repeat(64)};
    let id=format!("{}-registered-{i}",code(p));
    let req=extended::parse_review_transport_request(p,&serde_json::json!({"id":id,"action":"run_registered","recipe_id":"git-version","recipe_digest":recipe_digest,"device_requirement":"background"}).to_string()).unwrap();
    let receipt=DispatchReceipt{request_id:id.clone(),fingerprint:req.fingerprint.clone(),action:"run_registered".into(),status:"completed".into(),elapsed_ms:1,result:serde_json::json!({"id":id,"request_fingerprint":req.fingerprint,"recipe_digest":recipe_digest,"recipe_grant_id":"fixture-grant","recipe_scope_digest":"c".repeat(64),"profile_digest":"d".repeat(64),"display_schema":2,"exit_code":0,"stdout":"git version fixture","stderr":"","truncated":false})};
    let mut wrong=receipt.clone();wrong.result["recipe_digest"]=serde_json::json!("0".repeat(64));assert_eq!(journal.record_exact(&req,&wrong),Err(Error::Proof));
    journal.record_exact(&req,&receipt).unwrap();
    if i==0{assert_eq!(journal.deliver_candidate(p,&mut wire),Err(Error::Uncertain));assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Reconciled));}
    else{assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Applied));assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Applied));}
    assert!(journal.is_confirmed(routes.doc_for(p),&id,&digest(&receipt).unwrap()).unwrap());
    assert!(wire.doc.runs[0].text.contains(&req.fingerprint)&&wire.doc.runs[0].text.contains(&recipe_digest));
   }
   assert_eq!(journal.deliver_candidate(p,&mut wire),Ok(Outcome::Idle));assert_eq!(wire.writes,3);
  }
 }
 #[test]fn both_providers_preserve_before_replacement(){
  let r=routes();let mut j=ProductionReceiptJournal::memory(&r).unwrap();
  for p in [Protocol::Chatgpt,Protocol::Gemini]{let mut w=Mock{doc:snapshot(&r,p),writes:0,uncertain:false,conflict:false};let(a,v)=pair(p,&format!("{}-alpha",code(p)));let(b,u)=pair(p,&format!("{}-beta",code(p)));
   j.record_exact(&a,&v).unwrap();assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Applied));j.record_exact(&b,&u).unwrap();
   assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Applied));assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Applied));assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Idle));assert_eq!(w.writes,3);
   assert!(j.is_confirmed(r.doc_for(p),&a.id,&digest(&v).unwrap()).unwrap());assert!(j.is_confirmed(r.doc_for(p),&b.id,&digest(&u).unwrap()).unwrap());
  }
 }
 #[test]fn unknown_ack_and_unknown_previous_hold_without_replay(){
  let r=routes();let p=Protocol::Chatgpt;let d=snapshot(&r,p);let mut w=Mock{doc:d.clone(),writes:0,uncertain:true,conflict:false};let(a,v)=pair(p,"chat-first");let(b,u)=pair(p,"chat-second");
  let mut j=ProductionReceiptJournal::memory(&r).unwrap();j.record_exact(&a,&v).unwrap();assert_eq!(j.deliver_candidate(p,&mut w),Err(Error::Uncertain));assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Reconciled));assert_eq!(w.writes,1);
  let mut other=ProductionReceiptJournal::memory(&r).unwrap();other.record_exact(&b,&u).unwrap();assert_eq!(other.deliver_candidate(p,&mut w),Err(Error::Hold));j.record_exact(&b,&u).unwrap();w.doc=d;assert_eq!(j.deliver_candidate(p,&mut w),Err(Error::Hold));assert_eq!(w.writes,1);
 }

 #[test]fn actual_fixture_scope_denies_all_four_nonfixture_documents(){
  let fixture=routes();
  let live=LocalReviewRoutes::new("synthetic-live-chatgpt-doc-001","synthetic-live-gemini-doc-002").unwrap();
  let clean=LocalReviewRoutes::new("synthetic-clean-chatgpt-doc-001","synthetic-clean-gemini-doc-002").unwrap();
  assert!(matches!(PrivateReceiptTestSession::open(&live,&live,&clean,Protocol::Chatgpt,"synthetic-token".into()),Err(Error::Scope)));
  assert!(matches!(PrivateReceiptTestSession::open(&clean,&live,&clean,Protocol::Gemini,"synthetic-token".into()),Err(Error::Scope)));
  let collision=LocalReviewRoutes::new(fixture.doc_for(Protocol::Chatgpt),clean.doc_for(Protocol::Gemini)).unwrap();
  assert!(matches!(PrivateReceiptTestSession::open(&collision,&live,&clean,Protocol::Chatgpt,"synthetic-token".into()),Err(Error::Scope)));
  // Construct only, no GET/POST; underlying native write requires marker.
  assert!(PrivateReceiptTestSession::open(&fixture,&live,&clean,Protocol::Chatgpt,"synthetic-token".into()).is_ok());
 }
 #[test]fn conflict_no_replay_until_changed_revision(){
  let r=routes();let p=Protocol::Gemini;let mut w=Mock{doc:snapshot(&r,p),writes:0,uncertain:false,conflict:true};let(a,v)=pair(p,"gem-first");let mut j=ProductionReceiptJournal::memory(&r).unwrap();j.record_exact(&a,&v).unwrap();
  assert_eq!(j.deliver_candidate(p,&mut w),Err(Error::Conflict));w.conflict=false;assert_eq!(j.deliver_candidate(p,&mut w),Err(Error::Hold));assert_eq!(w.writes,0);w.doc.revision="changed".into();assert_eq!(j.deliver_candidate(p,&mut w),Ok(Outcome::Applied));
 }
}
