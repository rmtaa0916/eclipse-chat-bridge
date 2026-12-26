//! Production-only opaque Gate wrapper. No public access to staging Gate.
use super::*;
use crate::{production_review::{LocalReviewRoutes,BackgroundProof,ApprovalQueue},production_dispatch::{ProductionDispatcher,RegisteredUnusedWitness}};

pub struct ProductionGate{
 inner:Gate,route_digest:String,root:PathBuf,root_digest:String,db_identity:(u64,u64),
}
impl ProductionGate{
 fn verify_routes(scope:&Scope,routes:&LocalReviewRoutes)->Result<()>{
  if scope.chatgpt_doc!=routes.doc_for(Protocol::Chatgpt)||scope.gemini_doc!=routes.doc_for(Protocol::Gemini)||!is_digest(routes.route_digest()){return Err(Error::Scope)}Ok(())
 }
 pub fn create(root:&Path,scope:Scope,history:HistoryBinding,routes:&LocalReviewRoutes)->Result<Self>{
  Self::verify_routes(&scope,routes)?;
  let inner=Gate::create_inner(root,scope,history,Some(routes.route_digest()))?;
  Self::wrap(inner,root,routes.route_digest())
 }
 pub fn reopen(root:&Path,scope:Scope,history:HistoryBinding,routes:&LocalReviewRoutes)->Result<Self>{
  Self::verify_routes(&scope,routes)?;
  let inner=Gate::reopen_inner(root,scope,history,Some(routes.route_digest()))?;
  Self::wrap(inner,root,routes.route_digest())
 }
 fn wrap(inner:Gate,root:&Path,route:&str)->Result<Self>{
  let db=private_file(&root.join("global.sqlite"))?;
  let value=Self{inner,route_digest:route.into(),root:root.into(),root_digest:production_root_identity(root)?,db_identity:(db.dev(),db.ino())};
  value.check_root()?;Ok(value)
 }
 pub(crate) fn release_drained(&self,now:u64)->Result<bool>{
  self.check_root()?;
  Ok(self.inner.conn.query_row("SELECT count(*) FROM requests WHERE state IN ('RUNNING','UNCERTAIN_HOLD') OR (state IN ('APPROVED','QUEUED') AND expires>?1) OR (state='NOT_EXECUTED_HOLD' AND (receipt_digest IS NOT NULL OR lease_token IS NOT NULL OR lease_expires IS NOT NULL OR EXISTS(SELECT 1 FROM dispatch_permits WHERE dispatch_permits.id=requests.id) OR NOT EXISTS(SELECT 1 FROM events WHERE events.id=requests.id AND kind IN ('PRE_PERMIT_REFUSED_NOT_EXECUTED','REVIEWED_PRIOR_PRE_PERMIT_NOT_EXECUTED')))) OR (state='ABANDONED_HOLD' AND (action!='run_registered' OR receipt_digest IS NOT NULL OR lease_token IS NOT NULL OR lease_expires IS NOT NULL OR worker IS NOT NULL OR NOT EXISTS(SELECT 1 FROM dispatch_permits p JOIN production_grants g ON p.id=g.id AND p.root_digest=g.dispatcher_root_digest WHERE p.id=requests.id) OR (SELECT count(*) FROM events WHERE events.id=requests.id)!=6 OR NOT EXISTS(SELECT 1 FROM events WHERE events.id=requests.id AND kind='REVIEWED_POSTPERMIT_ABANDONED')))",[now],|r|r.get::<_,u64>(0))?==0)
 }
 pub(crate) fn registered_records_present(&self)->Result<bool>{
  self.check_root()?;
  Ok(self.inner.conn.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE action='run_registered')",[],|r|r.get::<_,bool>(0))?)
 }
 fn check_root(&self)->Result<()>{
  let m=private_file(&self.root.join("global.sqlite"))?;
  if (m.dev(),m.ino())!=self.db_identity||production_root_identity(&self.root)?!=self.root_digest{return Err(Error::Scope)}Ok(())
 }
 fn proof_binding(&self,proof:&BackgroundProof)->Result<ApprovalBinding>{
  self.check_root()?;
  if proof.route_digest()!=self.route_digest||!is_digest(proof.proof_digest())||!is_digest(proof.queue_root_digest()){return Err(Error::InvalidApproval)}
  proof.global_binding(&self.inner.scope).map_err(|_|Error::InvalidApproval)
 }
 fn stored_binding(&self,proof:&BackgroundProof,root:Option<&str>)->Result<(ApprovalBinding,ProductionBinding)>{
  let b=self.proof_binding(proof)?;
  let p=production_row(&self.inner.conn,&b.request_id)?.ok_or(Error::InvalidApproval)?;
  if p.proof_digest!=proof.proof_digest()||p.queue_root_digest!=proof.queue_root_digest()||!is_digest(&p.dispatcher_root_digest)||
   root.is_some_and(|r|r!=p.dispatcher_root_digest){return Err(Error::InvalidApproval)}
  let r=row(&self.inner.conn,&b.request_id)?.ok_or(Error::InvalidApproval)?;
  let bd=b.digest()?;
  if !r.matches(&b.doc_id,proof.request())||r.grant.as_deref()!=Some(b.grant_id.as_str())||
    r.digest.as_deref()!=Some(bd.as_str())||r.profile!=b.profile_digest||r.issued!=Some(b.issued_at)||r.expires!=Some(b.expires_at){
   return Err(Error::InvalidApproval)
  }
  Ok((b,p))
 }
 /// Quarantine historical IDs without creating fresh approvals.
 pub fn quarantine_history(&mut self,doc:&str,request:&ExtendedRequest,now:u64)->Result<Option<Decision>>{
  self.check_root()?;self.inner.observe_trusted_clock(now)?;check_request(&self.inner.scope,doc,request)?;
  self.inner.history(doc,request,now)
 }
 /// Owner review queue and independently prepared dispatcher must both agree.
 /// Grant + production binding inserted in a single global transaction.
 pub fn approve_background(&mut self,proof:&BackgroundProof,queue:&mut ApprovalQueue,dispatcher:&ProductionDispatcher,now:u64)->Result<Decision>{
  let b=self.proof_binding(proof)?;let r=proof.request();
  let live=queue.lookup(r.protocol,&b.doc_id,&r.id).map_err(|_|Error::InvalidApproval)?;
  if live.proof_digest()!=proof.proof_digest()||live.queue_root_digest()!=proof.queue_root_digest()||
    live.request()!=r||live.global_binding(&self.inner.scope).map_err(|_|Error::InvalidApproval)?!=b{return Err(Error::InvalidApproval)}
  dispatcher.verify_prepared_binding(proof,&b).map_err(|_|Error::InvalidApproval)?;
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::InvalidApproval)?;
  if !is_digest(&root){return Err(Error::InvalidApproval)}
  let p=ProductionBinding{proof_digest:proof.proof_digest().into(),queue_root_digest:proof.queue_root_digest().into(),dispatcher_root_digest:root};
  self.inner.approve_inner(&b,&b.digest()?,r,now,Some(&p))
 }
 pub fn admit_background(&mut self,proof:&BackgroundProof,now:u64)->Result<Decision>{
  let b=self.proof_binding(proof)?;
  if let Some(d)=self.quarantine_history(&b.doc_id,proof.request(),now)?{return Ok(d)}
  let (b,_)=self.stored_binding(proof,None)?;self.inner.admit(&b.doc_id,proof.request(),now)
 }
 pub fn claim_background(&mut self,proof:&BackgroundProof,worker:&str,now:u64,ttl:u64)->Result<Claim>{
  let b=self.proof_binding(proof)?;
  if let Some(d)=self.quarantine_history(&b.doc_id,proof.request(),now)?{return Ok(Claim::Denied(d))}
  let (b,_)=self.stored_binding(proof,None)?;self.inner.claim(&b.doc_id,proof.request(),&b.digest()?,worker,now,ttl)
 }
 pub fn verify_production_execution_lease(&mut self,lease:&ExecutionLease,proof:&BackgroundProof,dispatcher_root_digest:&str,now:u64)->Result<bool>{
  let (b,_)=self.stored_binding(proof,Some(dispatcher_root_digest))?;
  self.inner.verify_execution_lease(lease,&b.doc_id,proof.request(),&b.grant_id,&b.digest()?,b.profile_digest.as_deref(),now)
 }
 pub fn consume_production_dispatch_permit(&mut self,lease:&ExecutionLease,proof:&BackgroundProof,dispatcher_root_digest:&str,now:u64)->Result<bool>{
  let (b,_)=self.stored_binding(proof,Some(dispatcher_root_digest))?;
  self.inner.consume_dispatch_permit(lease,&b.doc_id,proof.request(),&b.grant_id,&b.digest()?,b.profile_digest.as_deref(),dispatcher_root_digest,now)
 }
 pub fn renew(&mut self,lease:&ExecutionLease,now:u64,ttl:u64)->Result<bool>{self.check_root()?;self.inner.renew(lease,now,ttl)}
 /// Record a proved pre-permit refusal. An exact live lease and the
 /// transactionally absent one-use dispatch permit are both mandatory.
 /// This is not an execution receipt, is never eligible for replay, and
 /// does not permit relaxing any authorization or release gate.
 pub(crate) fn finish_prepermit_refused(&mut self,lease:&ExecutionLease,proof:&BackgroundProof,dispatcher:&ProductionDispatcher,now:u64)->Result<bool>{
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let(b,_)=self.stored_binding(proof,Some(&root))?;
  let r=proof.request();
  if lease.request_id!=r.id||lease.provider!=b.provider||lease.doc_id!=b.doc_id||lease.fingerprint!=b.fingerprint||
     lease.action!=b.action||lease.grant_id!=b.grant_id||lease.approval_digest!=b.digest()?||lease.profile_digest!=b.profile_digest{return Ok(false)}
  self.inner.observe_trusted_clock(now)?;
  let tx=self.inner.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Gate::assert_clock(&tx,now)?;
  if !Gate::owns(&tx,lease,now)?{return Ok(false)}
  let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM dispatch_permits WHERE id=?1)",[&r.id],|row|row.get(0))?;
  if exists{return Ok(false)}
  if tx.execute("UPDATE requests SET state='NOT_EXECUTED_HOLD',lease_token=NULL,worker=NULL,lease_expires=NULL WHERE id=?1 AND state='RUNNING' AND receipt_digest IS NULL",[&r.id])?!=1{return Ok(false)}
  event(&tx,&r.id,"PRE_PERMIT_REFUSED_NOT_EXECUTED",now)?;tx.commit()?;Ok(true)
 }
 /// Owner-local retrospective classification only, after independent review,
 /// dispatch, runtime and publication checks under the genuine interlock.
 pub(crate) fn mark_reviewed_prior_prepermit(&mut self,proof:&BackgroundProof,dispatcher:&ProductionDispatcher,now:u64)->Result<bool>{
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let(b,_)=self.stored_binding(proof,Some(&root))?;let r=proof.request();
  if now<b.expires_at||self.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  self.inner.observe_trusted_clock(now)?;
  let tx=self.inner.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Gate::assert_clock(&tx,now)?;
  let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM dispatch_permits WHERE id=?1)",[&r.id],|row|row.get(0))?;
  if exists{return Ok(false)}
  let claimed:i64=tx.query_row("SELECT count(*) FROM events WHERE id=?1 AND kind='CLAIMED'",[&r.id],|row|row.get(0))?;
  if claimed!=1{return Ok(false)}
  if tx.execute("UPDATE requests SET state='NOT_EXECUTED_HOLD' WHERE id=?1 AND state='UNCERTAIN_HOLD' AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL AND worker IS NULL",[&r.id])?!=1{return Ok(false)}
  event(&tx,&r.id,"REVIEWED_PRIOR_PRE_PERMIT_NOT_EXECUTED",now)?;tx.commit()?;Ok(true)
 }
 /// Strict exact event chain for a consumed permit that never reached
 /// dispatcher RUNNING. The consumed permit is evidence and stays forever.
 fn abandoned_registered_chain(conn:&Connection,id:&str,root:&str,reviewed:bool)->Result<bool>{
  let permit:Option<(String,u64)>=conn.query_row("SELECT root_digest,started_at FROM dispatch_permits WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
  let Some((permit_root,permit_at))=permit else{return Ok(false)};
  if permit_root!=root{return Ok(false)}
  let mut stmt=conn.prepare("SELECT kind,at FROM events WHERE id=?1 ORDER BY seq LIMIT 7")?;
  let events=stmt.query_map([id],|q|Ok((q.get::<_,String>(0)?,q.get::<_,u64>(1)?)))?.collect::<std::result::Result<Vec<_>,_>>()?;
  let mut expected=vec!["LOCAL_APPROVED","QUEUED","CLAIMED","DISPATCH_PERMIT_CONSUMED","UNCERTAIN_HOLD"];
  if reviewed{expected.push("REVIEWED_POSTPERMIT_ABANDONED")}
  if events.len()!=expected.len()||events.iter().map(|v|v.0.as_str()).ne(expected.iter().copied())||events.windows(2).any(|w|w[0].1>w[1].1)||events[3].1!=permit_at{return Ok(false)}
  Ok(true)
 }
 fn abandoned_registered_state(&self,proof:&BackgroundProof,dispatcher:&ProductionDispatcher,reviewed:bool)->Result<bool>{
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let(b,_)=self.stored_binding(proof,Some(&root))?;let r=proof.request();
  if self.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  if dispatcher.verify_abandoned_registered_dispatch(proof).is_err(){return Ok(false)}
  let expected=if reviewed{"ABANDONED_HOLD"}else{"UNCERTAIN_HOLD"};
  let valid:bool=self.inner.conn.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1 AND state=?2 AND expires=?3 AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL AND worker IS NULL)",params![r.id,expected,b.expires_at],|q|q.get(0))?;
  if !valid{return Ok(false)}
  Self::abandoned_registered_chain(&self.inner.conn,&r.id,&root,reviewed)
 }
 pub(crate) fn abandoned_registered_eligible(&self,proof:&BackgroundProof,dispatcher:&ProductionDispatcher,witness:&RegisteredUnusedWitness,now:u64)->Result<bool>{
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  if now<proof.expires_at()||!witness.matches(proof,&root){return Ok(false)}
  self.abandoned_registered_state(proof,dispatcher,false)
 }
 /// Owner-reviewed exact consumed-before-start classification. Retain
 /// the reserved proof, dispatcher/runtime records, consumed permit and
 /// proposal forever. This is not a terminal receipt or permission to replay.
 pub(crate) fn mark_reviewed_abandoned_registered(&mut self,proof:&BackgroundProof,queue:&mut ApprovalQueue,dispatcher:&ProductionDispatcher,witness:&RegisteredUnusedWitness,now:u64)->Result<bool>{
  queue.verify_reserved(proof).map_err(|_|Error::ReceiptMismatch)?;
  if !self.abandoned_registered_eligible(proof,dispatcher,witness,now)?{return Ok(false)}
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;let r=proof.request();
  self.inner.observe_trusted_clock(now)?;
  let tx=self.inner.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Gate::assert_clock(&tx,now)?;
  if !Self::abandoned_registered_chain(&tx,&r.id,&root,false)?{return Ok(false)}
  if tx.execute("UPDATE requests SET state='ABANDONED_HOLD' WHERE id=?1 AND state='UNCERTAIN_HOLD' AND expires<=?2 AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL AND worker IS NULL",params![r.id,now])?!=1{return Ok(false)}
  event(&tx,&r.id,"REVIEWED_POSTPERMIT_ABANDONED",now)?;tx.commit()?;Ok(true)
 }
 /// Future status/release may recognize only the exact durable reviewed
 /// tombstone, never an arbitrary uncertain hold or fabricated success.
 pub(crate) fn reviewed_abandoned_registered(&self,proof:&BackgroundProof,dispatcher:&ProductionDispatcher)->Result<bool>{
  if self.state(&proof.request().id)?.as_deref()!=Some("ABANDONED_HOLD"){return Ok(false)}
  if !self.abandoned_registered_state(proof,dispatcher,true)?{return Err(Error::ReceiptMismatch)}Ok(true)
 }
 /// Bounded complete set of active unresolved execution records. A still
 /// running record cannot be independently classified as unused.
 pub(crate) fn unresolved_execution_ids(&self)->Result<Vec<String>>{
  self.check_root()?;
  let mut stmt=self.inner.conn.prepare("SELECT id FROM requests WHERE state IN ('RUNNING','UNCERTAIN_HOLD') ORDER BY id LIMIT 257").map_err(sqlite_busy_or_storage)?;
  let ids=stmt.query_map([],|r|r.get::<_,String>(0)).map_err(sqlite_busy_or_storage)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sqlite_busy_or_storage)?;
  if ids.len()>256{return Err(Error::ReceiptMismatch)}
  Ok(ids)
 }
 /// Shared gate terminal/abandoned identity inventory for strict two-generation
 /// release verification; every record must have its exact retained proof.
 pub(crate) fn generation_receipt_ids(&self)->Result<std::collections::BTreeSet<String>>{
  self.check_root()?;let mut s=self.inner.conn.prepare("SELECT id FROM requests WHERE state IN ('COMPLETED','FAILED','ABANDONED_HOLD') ORDER BY id LIMIT 1025")?;
  let mut ids=std::collections::BTreeSet::new();
  for row in s.query_map([],|r|r.get::<_,String>(0))?{if !ids.insert(row?)||ids.len()>1024{return Err(Error::ReceiptMismatch)}}
  Ok(ids)
 }
 pub(crate) fn reviewed_abandoned_count(&self)->Result<usize>{
  self.check_root()?;Ok(self.inner.conn.query_row("SELECT count(*) FROM requests WHERE state='ABANDONED_HOLD'",[],|r|r.get(0))?)
 }
 pub fn finish_uncertain(&mut self,lease:&ExecutionLease,now:u64)->Result<bool>{self.check_root()?;self.inner.finish(lease,now,Completion::Uncertain,None)}
 pub fn recover_expired(&mut self,now:u64)->Result<usize>{self.check_root()?;self.inner.recover_expired(now)}
 pub fn state(&self,id:&str)->Result<Option<String>>{self.check_root()?;self.inner.state(id)}
 pub fn trusted_clock_floor(&self)->Result<u64>{self.check_root()?;self.inner.trusted_clock_floor()}
 pub fn terminal_digest(&self,doc:&str,r:&ExtendedRequest)->Result<Option<TerminalDigest>>{self.check_root()?;self.inner.terminal_digest(doc,r)}
 fn verified_receipt(&self,proof:&BackgroundProof,queue:&mut ApprovalQueue,dispatcher:&ProductionDispatcher,expected_receipt_digest:&str)->Result<(ApprovalBinding,String,String,String)>{
  if !is_digest(expected_receipt_digest){return Err(Error::ReceiptMismatch)}
  let root=dispatcher.dispatch_root_digest().map_err(|_|Error::ReceiptMismatch)?;
  let (b,_)=self.stored_binding(proof,Some(&root))?;
  queue.verify_reserved(proof).map_err(|_|Error::ReceiptMismatch)?;
  let r=proof.request();
  if self.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Err(Error::ReceiptMismatch)}
  let permitted:Option<String>=self.inner.conn.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if permitted.as_deref()!=Some(&root){return Err(Error::ReceiptMismatch)}
  let receipt=dispatcher.verified_terminal_receipt(&b.doc_id,r,&b.grant_id,b.profile_digest.as_deref(),&b.digest()?).map_err(|_|Error::ReceiptMismatch)?;
  if receipt.request_id!=r.id||receipt.fingerprint!=r.fingerprint||receipt.action!=action(r){return Err(Error::ReceiptMismatch)}
  let state=match receipt.status.as_str(){"completed"=>"COMPLETED","failed"=>"FAILED",_=>return Err(Error::ReceiptMismatch)};
  let rd=format!("{:x}",Sha256::digest(serde_json::to_vec(&receipt).map_err(|_|Error::ReceiptMismatch)?));
  if rd!=expected_receipt_digest{return Err(Error::ReceiptMismatch)}
  Ok((b,root,state.to_owned(),rd))
 }
 pub fn finish_production_receipt(&mut self,lease:&ExecutionLease,proof:&BackgroundProof,queue:&mut ApprovalQueue,dispatcher:&ProductionDispatcher,expected_receipt_digest:&str,now:u64)->Result<bool>{
  self.check_root()?;self.inner.observe_trusted_clock(now)?;
  let (b,root,state,rd)=self.verified_receipt(proof,queue,dispatcher,expected_receipt_digest)?;
  let r=proof.request();
  if lease.request_id!=r.id||lease.provider!=b.provider||lease.doc_id!=b.doc_id||lease.fingerprint!=b.fingerprint||
    lease.action!=b.action||lease.grant_id!=b.grant_id||lease.approval_digest!=b.digest()?||lease.profile_digest!=b.profile_digest{return Ok(false)}
  let tx=self.inner.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Gate::assert_clock(&tx,now)?;
  if !Gate::owns(&tx,lease,now)?{return Ok(false)}
  let permit:Option<String>=tx.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if permit.as_deref()!=Some(&root){return Err(Error::ReceiptMismatch)}
  if tx.execute("UPDATE requests SET state=?1,receipt_digest=?2,lease_token=NULL,worker=NULL,lease_expires=NULL WHERE id=?3 AND state='RUNNING'",params![state,rd,r.id])?!=1{return Ok(false)}
  event(&tx,&r.id,"EXACT_PRODUCTION_RECEIPT_COMPLETED",now)?;tx.commit()?;Ok(true)
 }
 /// Receipt-only recovery, never dispatch. Exact lease may have expired.
 /// Exact receipt-only witness for native filesystem pickup after a lost
 /// response/worker restart. Never consumes a new permit or changes a row.
 pub(crate) fn verify_native_fs_recovery_permit(&self,proof:&BackgroundProof,dispatcher_root:&str)->Result<bool>{
  let(b,_)=self.stored_binding(proof,Some(dispatcher_root))?;let r=proof.request();
  let Some(current)=row(&self.inner.conn,&r.id)?else{return Ok(false)};
  let bd=b.digest()?;
  if current.state!="UNCERTAIN_HOLD"||!current.matches(&b.doc_id,r)||current.digest.as_deref()!=Some(bd.as_str()){return Ok(false)}
  let p:Option<String>=self.inner.conn.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  let clean:bool=self.inner.conn.query_row("SELECT receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL FROM requests WHERE id=?1",[&r.id],|r|r.get(0))?;
  Ok(clean&&p.as_deref()==Some(dispatcher_root))
 }
 pub fn reconcile_production_receipt(&mut self,proof:&BackgroundProof,queue:&mut ApprovalQueue,dispatcher:&ProductionDispatcher,expected_receipt_digest:&str,now:u64)->Result<bool>{
  self.check_root()?;self.inner.observe_trusted_clock(now)?;
  let (b,root,state,rd)=self.verified_receipt(proof,queue,dispatcher,expected_receipt_digest)?;
  let r=proof.request();let tx=self.inner.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Gate::assert_clock(&tx,now)?;
  let Some(current)=row(&tx,&r.id)?else{return Ok(false)};
  let bd=b.digest()?;
  if current.state!="UNCERTAIN_HOLD"||!current.matches(&b.doc_id,r)||current.digest.as_deref()!=Some(bd.as_str()){return Ok(false)}
  let permit:Option<String>=tx.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|r|r.get(0)).optional()?;
  if permit.as_deref()!=Some(&root){return Err(Error::ReceiptMismatch)}
  if tx.execute("UPDATE requests SET state=?1,receipt_digest=?2 WHERE id=?3 AND state='UNCERTAIN_HOLD' AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL",params![state,rd,r.id])?!=1{return Ok(false)}
  event(&tx,&r.id,"EXACT_PRODUCTION_RECEIPT_RECONCILED",now)?;tx.commit()?;Ok(true)
 }
}

/** Private typed status snapshot. No execution/admission/clock mutation methods
 * are exposed. It opens a genuine read-only SQLite transaction (never a
 * borrowed writable gate and never a synthetic execution authority). */
fn status_sqlite(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::StatusBusy,_=>Error::Storage}}
pub struct ProductionGateStatusReader{gate:ProductionGate}
impl ProductionGateStatusReader{
 pub fn open(root:&Path,scope:Scope,history:HistoryBinding,routes:&LocalReviewRoutes)->Result<Self>{
  ProductionGate::verify_routes(&scope,routes)?;
  if !production_root(root){return Err(Error::Scope)}
  Gate::binding(root,&scope,&history)?;private_dir(root)?;
  let marker=root.join("identity");
  if private_file(&marker)?.len()!=PROD_MARKER.len() as u64||fs::read(&marker).map_err(|_|Error::Scope)?!=PROD_MARKER.as_bytes(){return Err(Error::Scope)}
  let path=root.join("global.sqlite");let before=private_file(&path)?;
  for suffix in ["-journal","-wal","-shm"]{
   let mut name=path.as_os_str().to_os_string();name.push(suffix);let p=PathBuf::from(name);
   match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e) if e.kind()==ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Scope)}
  }
  let conn=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(status_sqlite)?;
  conn.busy_timeout(Duration::from_millis(150)).map_err(status_sqlite)?;
  conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN DEFERRED;").map_err(status_sqlite)?;
  // Acquire the shared snapshot now, classifying only SQLite BUSY/LOCKED
  // as retryable. All subsequent integrity checks use this same snapshot.
  conn.query_row("SELECT count(*) FROM sqlite_master",[],|r|r.get::<_,i64>(0)).map_err(status_sqlite)?;
  Gate::check_db(&conn,&scope,&history)?;
  Gate::check_production(&conn,root,Some(routes.route_digest()))?;
  // No migrate_clock: production schema was checked as VERSION, and a
  // status request must never write or advance the trusted clock floor.
  if crate::approved_runner::unix_now().map_err(|_|Error::ClockRollback)?<Gate::clock_floor(&conn)?{return Err(Error::ClockRollback)}
  let gate=ProductionGate::wrap(Gate{conn,scope,history},root,routes.route_digest())?;
  if gate.db_identity!=(before.dev(),before.ino()){return Err(Error::Scope)}
  Ok(Self{gate})
 }
 pub fn state_for(&self,doc:&str,r:&ExtendedRequest)->Result<Option<String>>{
  self.gate.check_root()?;check_request(&self.gate.inner.scope,doc,r)?;
  let old=row(&self.gate.inner.conn,&r.id)?;
  match old{None=>Ok(None),Some(v) if v.matches(doc,r)=>Ok(Some(v.state)),_=>Err(Error::InvalidRequest)}
 }
 /// Read-only snapshot: an expired proposal without a current local proof
 /// is not terminal execution evidence. Refuse to label it unadmitted if
 /// any exact global grant/permit/event or historical identity exists.
 pub(crate) fn unadmitted_snapshot(&self,doc:&str,r:&ExtendedRequest)->Result<bool>{
  self.gate.check_root()?;check_request(&self.gate.inner.scope,doc,r)?;
  if row(&self.gate.inner.conn,&r.id)?.is_some()||self.gate.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  let(on_grant,on_permit,on_event):(bool,bool,bool)=self.gate.inner.conn.query_row("SELECT EXISTS(SELECT 1 FROM production_grants WHERE id=?1),EXISTS(SELECT 1 FROM dispatch_permits WHERE id=?1),EXISTS(SELECT 1 FROM events WHERE id=?1)",[&r.id],|q|Ok((q.get(0)?,q.get(1)?,q.get(2)?)))?;
  Ok(!on_grant&&!on_permit&&!on_event)
 }
 pub(crate) fn reviewed_abandoned_snapshot(&self,proof:&BackgroundProof)->Result<bool>{
  let(b,p)=self.gate.stored_binding(proof,None)?;let r=proof.request();
  if self.gate.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Ok(false)}
  let valid:bool=self.gate.inner.conn.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1 AND state='ABANDONED_HOLD' AND expires=?2 AND receipt_digest IS NULL AND lease_token IS NULL AND lease_expires IS NULL AND worker IS NULL)",params![r.id,b.expires_at],|q|q.get(0))?;
  Ok(valid&&ProductionGate::abandoned_registered_chain(&self.gate.inner.conn,&r.id,&p.dispatcher_root_digest,true)?)
 }
 pub fn terminal_digest(&self,doc:&str,r:&ExtendedRequest)->Result<Option<TerminalDigest>>{
  self.gate.terminal_digest(doc,r)
 }
 /// Check independently persisted global approval, immutable historical
 /// exclusion and the consumed permit's exact dispatcher before projecting
 /// terminal evidence. Nothing in this API can issue or reconcile permits.
 pub(crate) fn verified_terminal_for(&self,proof:&BackgroundProof,dispatcher_root:&str)->Result<TerminalDigest>{
  let (b,_)=self.gate.stored_binding(proof,Some(dispatcher_root))?;let r=proof.request();
  if self.gate.inner.history.lookup(&r.id,provider(r.protocol),&r.fingerprint)?!=HistoryDecision::NotFound{return Err(Error::ReceiptMismatch)}
  let permitted:Option<String>=self.gate.inner.conn.query_row("SELECT root_digest FROM dispatch_permits WHERE id=?1",[&r.id],|row|row.get(0)).optional()?;
  if permitted.as_deref()!=Some(dispatcher_root){return Err(Error::ReceiptMismatch)}
  self.gate.terminal_digest(&b.doc_id,r)?.ok_or(Error::ReceiptMismatch)
 }
}

#[cfg(test)]mod tests{
 use super::*;
 use crate::{actual_history,protocol::extended::parse_extended_request};
 use serde_json::json;
 use std::time::{SystemTime,UNIX_EPOCH};
 const CHAT:&str="synthetic-production-chatgpt-001";const GEM:&str="synthetic-production-gemini-002";
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn setup()->(Temp,Scope,HistoryBinding,LocalReviewRoutes,ExtendedRequest){
  let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("production-gate-fixture-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));
  fs::DirBuilder::new().mode(0o700).create(&t.0).unwrap();
  let d=t.0.join("old");fs::DirBuilder::new().mode(0o700).create(&d).unwrap();let p=d.join("queue.sqlite");new_file(&p,b"").unwrap();
  let c=Connection::open(&p).unwrap();c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").unwrap();
  let r=parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-historical-stage15","action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap();
  c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at)VALUES(?1,'chatgpt',?2,?3,'read_file','synthetic','COMPLETED',100)",params![r.id,CHAT,r.fingerprint]).unwrap();drop(c);
  let h=t.0.join("rust-stage-history-rehearsal-production-test");actual_history::rehearse(&p,&h,None).unwrap();let h=h.join("history-rehearsal.sqlite");
  let history=HistoryBinding::new(&h,&format!("{:x}",Sha256::digest(fs::read(&h).unwrap()))).unwrap();
  let scope=Scope::new("ordinary-production-stage15-fixture",CHAT,GEM).unwrap();let routes=LocalReviewRoutes::new(CHAT,GEM).unwrap();(t,scope,history,routes,r)
 }
 #[test]fn separate_marker_and_historical_quarantine(){
  let(t,s,h,routes,r)=setup();let root=t.0.join("rust-global-admission-production-fixture");
  assert!(Gate::create(&root,s.clone(),h.clone()).is_err());
  let mut g=ProductionGate::create(&root,s.clone(),h.clone(),&routes).unwrap();
  assert_eq!(g.quarantine_history(CHAT,&r,100).unwrap(),Some(Decision::HistoricalExact));
  assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("HISTORICAL_HOLD"));
  let other=parse_extended_request(Protocol::Gemini,&r.payload.to_string()).unwrap();
  assert_eq!(g.quarantine_history(GEM,&other,101).unwrap(),Some(Decision::HistoricalConflictOrUnknown));drop(g);
  assert!(Gate::reopen(&root,s.clone(),h.clone()).is_err());
  let g=ProductionGate::reopen(&root,s.clone(),h.clone(),&routes).unwrap();assert_eq!(g.trusted_clock_floor().unwrap(),101);drop(g);
  let copied=t.0.join("rust-global-admission-production-copied");fs::DirBuilder::new().mode(0o700).create(&copied).unwrap();
  for name in ["identity","global.sqlite"]{fs::copy(root.join(name),copied.join(name)).unwrap();}
  assert!(ProductionGate::reopen(&copied,s.clone(),h.clone(),&routes).is_err());
  let wrong=LocalReviewRoutes::new(GEM,CHAT).unwrap();assert!(ProductionGate::reopen(&root,s,h,&wrong).is_err());
 }
}
