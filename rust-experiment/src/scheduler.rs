//! Isolated native multi-lane scheduler. No external execution or authorization.
//! Caller supplies trusted capability registry and synthetic resource metrics.
//! Distinct SQLite application ID; no production schema migration.
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{path::Path, thread, time::{Duration,Instant}};
const APP:i64=0x52534348;
const SQLITE_BUSY_WAIT:Duration=Duration::from_millis(400);
const RETRY_BUDGET:Duration=Duration::from_secs(4);
fn busy(e:&rusqlite::Error)->bool{matches!(e,rusqlite::Error::SqliteFailure(inner,_) if matches!(inner.code,rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked))}
/// Retry only read-only operations and a definitely uncommitted BEGIN. Never
/// wrap transaction bodies or commit: their outcomes can be ambiguous.
fn retry_before_admission<T>(mut op:impl FnMut()->Result<T>)->Result<T>{
 let started=Instant::now();let mut delay=Duration::from_millis(5);
 loop{
  match op(){
   Err(e) if busy(&e)&&started.elapsed()<RETRY_BUDGET=>{
    thread::sleep(delay.min(RETRY_BUDGET.saturating_sub(started.elapsed())));
    delay=(delay*2).min(Duration::from_millis(80));
   }
   result=>return result,
  }
 }
}
pub type Result<T>=rusqlite::Result<T>;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Lane{ReadOnly,Lightweight,Heavy,Device,Verification,Delivery}
impl Lane{
 fn decode(n:i64)->Result<Self>{match n{0=>Ok(Self::ReadOnly),1=>Ok(Self::Lightweight),2=>Ok(Self::Heavy),3=>Ok(Self::Device),4=>Ok(Self::Verification),5=>Ok(Self::Delivery),_=>Err(rusqlite::Error::InvalidQuery)}}
 fn mem(self)->i64{match self{Self::ReadOnly|Self::Delivery=>65536,Self::Lightweight|Self::Device=>262144,Self::Heavy=>524288,Self::Verification=>131072}}
 fn slots(self,avail:i64)->i64{match self{Self::ReadOnly=>3,Self::Lightweight if avail>=524288=>2,_=>1}}
}
#[derive(Debug,Clone,Copy)]
pub struct Capability<'a>{pub name:&'a str,pub lane:Lane,pub authorized:bool,pub available:bool,pub idempotent:bool,pub side_effects:bool,pub requires_approval:bool,pub estimated_mem_kib:i64}
impl Capability<'_>{
 fn allowed(self,lane:Lane)->bool{self.authorized&&self.available&&!self.requires_approval&&self.lane==lane&&self.estimated_mem_kib>0}
 fn safe(self,lane:Lane)->bool{self.allowed(lane)&&self.idempotent&&!self.side_effects}
}
fn cap<'a>(registry:&'a [Capability<'a>],name:&str)->Option<Capability<'a>>{
 let mut i=registry.iter().filter(|c|c.name==name);let c=*i.next()?;if i.next().is_some(){None}else{Some(c)}
}
#[derive(Debug,Clone,Copy)]
pub struct TaskInput<'a>{pub objective:&'a str,pub id:&'a str,pub fingerprint:&'a str,pub payload:&'a str,pub lane:Lane,pub capability:&'a str,pub dependencies:&'a [&'a str],pub resources:&'a [&'a str],pub priority:i64,pub retry_allowed:bool,pub max_attempts:i64,pub now:i64}
#[derive(Debug,Clone,Copy)]
pub struct ResourceSample{pub available_kib:i64,pub cpu_load_per_cpu_milli:i64}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Lease{pub objective:String,pub id:String,pub worker:String,pub attempt:i64,pub expires:i64,pub lane:Lane,pub capability:String,pub payload:String}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Admission{Inserted,Duplicate,Conflict}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Deferred{pub objective:String,pub id:String,pub reason:&'static str}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Dispatch{pub lease:Option<Lease>,pub deferred:Vec<Deferred>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Completion{Verified,Failed,Uncertain}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Usage{pub active:i64,pub reserved_kib:i64,pub held:i64}
pub struct Scheduler{conn:Connection}
fn valid(s:&str)->bool{!s.is_empty()&&s.len()<=256&&!s.chars().any(char::is_control)}
fn time_valid(t:i64)->bool{(0..=i64::MAX/2).contains(&t)}
impl Scheduler{
 pub fn memory(slots:i64)->Result<Self>{Self::init(Connection::open_in_memory()?,slots)}
 pub fn create(path:&Path,slots:i64)->Result<Self>{
  if !(1..=32).contains(&slots){return Err(rusqlite::Error::InvalidQuery)}
  std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|rusqlite::Error::InvalidQuery)?;
  Self::init(Connection::open(path)?,slots)
 }
 pub fn reopen(path:&Path)->Result<Self>{
  let check=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
  check.busy_timeout(SQLITE_BUSY_WAIT)?;retry_before_admission(||Self::check(&check))?;drop(check);
  let c=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
  c.busy_timeout(SQLITE_BUSY_WAIT)?;retry_before_admission(||Self::check(&c))?;c.pragma_update(None,"synchronous","FULL")?;Ok(Self{conn:c})
 }
 fn check(c:&Connection)->Result<()>{
  if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?!=APP||c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?!=1{return Err(rusqlite::Error::InvalidQuery)}Ok(())
 }
 fn init(mut c:Connection,slots:i64)->Result<Self>{
  if !(1..=32).contains(&slots){return Err(rusqlite::Error::InvalidQuery)}
  c.busy_timeout(SQLITE_BUSY_WAIT)?;c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
  let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  tx.execute_batch("CREATE TABLE settings(slots INTEGER NOT NULL);
  CREATE TABLE tasks(seq INTEGER PRIMARY KEY AUTOINCREMENT,objective TEXT NOT NULL,id TEXT NOT NULL,fingerprint TEXT NOT NULL,payload TEXT NOT NULL,lane INTEGER NOT NULL,capability TEXT NOT NULL,priority INTEGER NOT NULL,retry INTEGER NOT NULL,max_attempts INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,status TEXT NOT NULL,receipt TEXT,UNIQUE(objective,id));
  CREATE TABLE deps(o TEXT,id TEXT,p TEXT,PRIMARY KEY(o,id,p));
  CREATE TABLE resources(o TEXT,id TEXT,r TEXT,PRIMARY KEY(o,id,r));
  CREATE TABLE reservations(o TEXT,id TEXT,worker TEXT,attempt INTEGER,expires INTEGER,lane INTEGER,mem INTEGER,state TEXT,PRIMARY KEY(o,id));
  CREATE TABLE checkpoints(o TEXT,id TEXT,attempt INTEGER,stage TEXT,body TEXT,PRIMARY KEY(o,id,attempt,stage));
  CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,o TEXT,id TEXT,attempt INTEGER,event TEXT,at INTEGER);
  CREATE INDEX ready ON tasks(status,priority,seq);")?;
  tx.execute("INSERT INTO settings VALUES(?1)",[slots])?;
  tx.pragma_update(None,"application_id",APP)?;tx.pragma_update(None,"user_version",1)?;tx.commit()?;Ok(Self{conn:c})
 }
 fn tx(&mut self)->Result<Transaction<'_>>{
  let c=&self.conn;
  // BEGIN IMMEDIATE either acquires the write reservation or fails with
  // autocommit still true. The outer retry never touches an admitted tx.
  if !c.is_autocommit(){return Err(rusqlite::Error::InvalidQuery)}
  retry_before_admission(||{
   if !c.is_autocommit(){return Err(rusqlite::Error::InvalidQuery)}
   Transaction::new_unchecked(c,TransactionBehavior::Immediate)
  })
 }
 fn event(tx:&Transaction<'_>,o:&str,id:&str,a:i64,event:&str,t:i64)->Result<()>{
  tx.execute("INSERT INTO events(o,id,attempt,event,at)VALUES(?1,?2,?3,?4,?5)",params![o,id,a,event,t])?;Ok(())
 }
 fn same_set(tx:&Transaction<'_>,sql:&str,o:&str,id:&str,items:&[&str])->Result<bool>{
  let mut s=tx.prepare(sql)?;let got=s.query_map(params![o,id],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>>>()?;
  let mut want:Vec<_>=items.iter().map(|x|x.to_string()).collect();want.sort();want.dedup();Ok(got==want)
 }
 pub fn enqueue(&mut self,i:TaskInput<'_>)->Result<Admission>{
  // Generic queue retains its existing unbounded admission semantics.
  self.enqueue_inner(i,None)?.ok_or(rusqlite::Error::InvalidQuery)
 }
 /// Bounded objective admission for the dispatch pool's lifetime selector scan.
 /// None means capacity exhausted; exact duplicates and conflicts are evaluated
 /// first, inside the same BEGIN IMMEDIATE transaction.
 pub(crate) fn enqueue_bounded(&mut self,i:TaskInput<'_>,max:usize)->Result<Option<Admission>>{
  if max==0||max>256{return Err(rusqlite::Error::InvalidQuery)}
  self.enqueue_inner(i,Some(max))
 }
 fn enqueue_inner(&mut self,i:TaskInput<'_>,max:Option<usize>)->Result<Option<Admission>>{
  if ![i.objective,i.id,i.fingerprint,i.capability].iter().all(|s|valid(s))||!time_valid(i.now)||!(-100..=100).contains(&i.priority)||!(1..=100).contains(&i.max_attempts)||i.dependencies.iter().chain(i.resources.iter()).any(|s|!valid(s))||i.payload.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;
  let old:Option<(String,String,i64,String,i64,bool,i64)>=tx.query_row("SELECT fingerprint,payload,lane,capability,priority,retry,max_attempts FROM tasks WHERE objective=?1 AND id=?2",params![i.objective,i.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
  if let Some(old)=old{
   let same=old==(i.fingerprint.into(),i.payload.into(),i.lane as i64,i.capability.into(),i.priority,i.retry_allowed,i.max_attempts)
    &&Self::same_set(&tx,"SELECT p FROM deps WHERE o=?1 AND id=?2 ORDER BY p",i.objective,i.id,i.dependencies)?
    &&Self::same_set(&tx,"SELECT r FROM resources WHERE o=?1 AND id=?2 ORDER BY r",i.objective,i.id,i.resources)?;
   return Ok(Some(if same{Admission::Duplicate}else{Admission::Conflict}))
  }
  if let Some(max)=max{
   let count:i64=tx.query_row("SELECT COUNT(*) FROM tasks WHERE objective=?1",[i.objective],|r|r.get(0))?;
   if count>=max as i64{return Ok(None)}
  }
  tx.execute("INSERT INTO tasks(objective,id,fingerprint,payload,lane,capability,priority,retry,max_attempts,created,status)VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'QUEUED')",params![i.objective,i.id,i.fingerprint,i.payload,i.lane as i64,i.capability,i.priority,i.retry_allowed,i.max_attempts,i.now])?;
  for d in i.dependencies{tx.execute("INSERT OR IGNORE INTO deps VALUES(?1,?2,?3)",params![i.objective,i.id,d])?;}
  for r in i.resources{tx.execute("INSERT OR IGNORE INTO resources VALUES(?1,?2,?3)",params![i.objective,i.id,r])?;}
  let cycle:bool=tx.query_row("WITH RECURSIVE reach(x) AS(SELECT p FROM deps WHERE o=?1 AND id=?2 UNION SELECT d.p FROM deps d JOIN reach y ON d.id=y.x WHERE d.o=?1) SELECT EXISTS(SELECT 1 FROM reach WHERE x=?2)",params![i.objective,i.id],|r|r.get(0))?;
  if cycle{return Err(rusqlite::Error::InvalidQuery)}Self::event(&tx,i.objective,i.id,0,"QUEUED",i.now)?;tx.commit()?;Ok(Some(Admission::Inserted))
 }
 /// Bounded objective-scoped read snapshot for delivery reconciliation.
 pub fn identities(&self,o:&str,max:usize)->Result<Vec<(String,String,String)>>{
  if max==0||max>256{return Err(rusqlite::Error::InvalidQuery)}
  retry_before_admission(||{
   let mut st=self.conn.prepare("SELECT id,fingerprint,status FROM tasks WHERE objective=?1 ORDER BY seq LIMIT ?2")?;
   let rows=st.query_map(params![o,max+1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?;
   let mut found=Vec::new();for row in rows{found.push(row?);}
   if found.len()>max{return Err(rusqlite::Error::InvalidQuery)}Ok(found)
  })
 }
 pub fn status(&self,o:&str,id:&str)->Result<Option<String>>{retry_before_admission(||self.conn.query_row("SELECT status FROM tasks WHERE objective=?1 AND id=?2",params![o,id],|r|r.get(0)).optional())}
 fn usage_c(c:&Connection)->Result<Usage>{c.query_row("SELECT COUNT(*),COALESCE(SUM(mem),0),COALESCE(SUM(state='HOLD'),0) FROM reservations",[],|r|Ok(Usage{active:r.get(0)?,reserved_kib:r.get(1)?,held:r.get(2)?}))}
 pub fn usage(&self)->Result<Usage>{retry_before_admission(||Self::usage_c(&self.conn))}
 /// Atomic task claim + lane/global/memory/resource reservation with deterministic
 /// aged priority (+1 each 30s, FIFO ties). Expired leases remain charged until
 /// explicit recovery. Unknown capability/approval fails closed.
 pub fn claim(&mut self,worker:&str,now:i64,ttl:i64,metrics:ResourceSample,registry:&[Capability<'_>])->Result<Dispatch>{
  self.claim_inner(None,worker,now,ttl,metrics,registry)
 }
 /// The worker pool selects only locally authorized objective tasks.
 pub fn claim_for_objective(&mut self,objective:&str,worker:&str,now:i64,ttl:i64,metrics:ResourceSample,registry:&[Capability<'_>])->Result<Dispatch>{
  if !valid(objective){return Err(rusqlite::Error::InvalidQuery)}
  self.claim_inner(Some(objective),worker,now,ttl,metrics,registry)
 }
 fn claim_inner(&mut self,objective:Option<&str>,worker:&str,now:i64,ttl:i64,metrics:ResourceSample,registry:&[Capability<'_>])->Result<Dispatch>{
  if !valid(worker)||!time_valid(now)||!(1..=86400).contains(&ttl)||metrics.available_kib<0||metrics.cpu_load_per_cpu_milli<0{return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;let usage=Self::usage_c(&tx)?;let global:i64=tx.query_row("SELECT slots FROM settings",[],|r|r.get(0))?;
  let list={let mut s=tx.prepare("SELECT objective,id,lane,capability,payload,attempts FROM tasks WHERE status='QUEUED' AND attempts<max_attempts AND (?2 IS NULL OR objective=?2) ORDER BY priority+MAX(0,(?1-created)/30) DESC,seq")?;
    let rows=s.query_map(params![now,objective],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?)))?;rows.collect::<Result<Vec<_>>>()?};
  let mut deferred=vec![];
  for (o,id,l,name,payload,prior) in list{
   let lane=Lane::decode(l)?;let cp=cap(registry,&name);
   let mem=cp.map(|c|c.estimated_mem_kib.max(lane.mem())).unwrap_or(lane.mem());
   let dep:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM deps d LEFT JOIN tasks p ON p.objective=d.o AND p.id=d.p WHERE d.o=?1 AND d.id=?2 AND (p.id IS NULL OR p.status NOT IN ('VERIFIED','SUPERSEDED')))",params![o,id],|r|r.get(0))?;
   let locked:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM resources a JOIN resources b ON a.r=b.r JOIN reservations c ON b.o=c.o AND b.id=c.id WHERE a.o=?1 AND a.id=?2)",params![o,id],|r|r.get(0))?;
   let count:i64=tx.query_row("SELECT COUNT(*) FROM reservations WHERE lane=?1",[l],|r|r.get(0))?;
   let reason=if dep{Some("DEPENDENCIES_UNRESOLVED")}else if !cp.is_some_and(|c|c.allowed(lane)){Some("CAPABILITY_UNAVAILABLE_OR_APPROVAL_REQUIRED")}
    else if usage.active>=global{Some("GLOBAL_FULL")}else if locked{Some("RESOURCE_LOCKED")}
    else if count>=lane.slots(metrics.available_kib.saturating_sub(usage.reserved_kib)){Some("LANE_FULL")}
    else if usage.reserved_kib.checked_add(mem).is_none_or(|v|v>metrics.available_kib){Some("MEMORY_PRESSURE")}
    else if matches!(lane,Lane::Lightweight|Lane::Heavy)&&metrics.cpu_load_per_cpu_milli>1500{Some("CPU_PRESSURE")}else{None};
   if let Some(reason)=reason{deferred.push(Deferred{objective:o,id,reason});continue}
   let a=prior+1;let exp=now+ttl;
   if tx.execute("UPDATE tasks SET status='RUNNING',attempts=?1,receipt=NULL WHERE objective=?2 AND id=?3 AND status='QUEUED'",params![a,o,id])?!=1{return Err(rusqlite::Error::InvalidQuery)}
   tx.execute("INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,?6,?7,'ACTIVE')",params![o,id,worker,a,exp,l,mem])?;
   Self::event(&tx,&o,&id,a,"CLAIMED",now)?;tx.commit()?;return Ok(Dispatch{lease:Some(Lease{objective:o,id,worker:worker.into(),attempt:a,expires:exp,lane,capability:name,payload}),deferred})
  }
  tx.commit()?;Ok(Dispatch{lease:None,deferred})
 }
 fn owned(tx:&Transaction<'_>,l:&Lease,now:i64)->Result<bool>{tx.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.worker=?3 AND r.attempt=?4 AND r.expires>?5 AND r.state='ACTIVE' AND t.status='RUNNING')",params![l.objective,l.id,l.worker,l.attempt,now],|r|r.get(0))}
 pub fn renew(&mut self,l:&Lease,now:i64,ttl:i64)->Result<bool>{
  if !time_valid(now)||!(1..=86400).contains(&ttl){return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;if !Self::owned(&tx,l,now)?{return Ok(false)}
  tx.execute("UPDATE reservations SET expires=MAX(expires,?1) WHERE o=?2 AND id=?3",params![now+ttl,l.objective,l.id])?;
  Self::event(&tx,&l.objective,&l.id,l.attempt,"RENEWED",now)?;tx.commit()?;Ok(true)
 }
 pub fn checkpoint(&mut self,l:&Lease,now:i64,stage:&str,body:&str)->Result<bool>{
  if !time_valid(now)||!valid(stage)||body.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;if !Self::owned(&tx,l,now)?{return Ok(false)}
  let old:Option<String>=tx.query_row("SELECT body FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=?3 AND stage=?4",params![l.objective,l.id,l.attempt,stage],|r|r.get(0)).optional()?;
  if let Some(old)=old{return Ok(old==body)}
  tx.execute("INSERT INTO checkpoints VALUES(?1,?2,?3,?4,?5)",params![l.objective,l.id,l.attempt,stage,body])?;
  Self::event(&tx,&l.objective,&l.id,l.attempt,"CHECKPOINT",now)?;tx.commit()?;Ok(true)
 }
 pub fn checkpoints(&self,o:&str,id:&str)->Result<Vec<(i64,String,String)>>{let mut s=self.conn.prepare("SELECT attempt,stage,body FROM checkpoints WHERE o=?1 AND id=?2 ORDER BY attempt,rowid")?;let r=s.query_map(params![o,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;r.collect()}
 pub fn complete(&mut self,l:&Lease,now:i64,outcome:Completion,receipt:&str,registry:&[Capability<'_>])->Result<bool>{
  self.complete_inner(l,now,outcome,receipt,None,registry)
 }
 /// Final checkpoint and receipt/status commit in one SQLite transaction.
 pub fn complete_with_checkpoint(&mut self,l:&Lease,now:i64,outcome:Completion,receipt:&str,stage:&str,body:&str,registry:&[Capability<'_>])->Result<bool>{
  if !valid(stage)||body.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  self.complete_inner(l,now,outcome,receipt,Some((stage,body)),registry)
 }
 fn complete_inner(&mut self,l:&Lease,now:i64,outcome:Completion,receipt:&str,checkpoint:Option<(&str,&str)>,registry:&[Capability<'_>])->Result<bool>{
  if !time_valid(now)||receipt.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;if !Self::owned(&tx,l,now)?{return Ok(false)}
  let (allowed,max,lane,name):(bool,i64,i64,String)=tx.query_row("SELECT retry,max_attempts,lane,capability FROM tasks WHERE objective=?1 AND id=?2",params![l.objective,l.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  let lane=Lane::decode(lane)?;
  let safe=allowed&&l.attempt<max&&cap(registry,&name).is_some_and(|c|c.safe(lane));
  let next=match outcome{Completion::Verified=>"VERIFIED",Completion::Failed if safe=>"QUEUED",Completion::Failed=>"FAILED",Completion::Uncertain=>"BLOCKED"};
  if let Some((stage,body))=checkpoint{
    let old:Option<String>=tx.query_row("SELECT body FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=?3 AND stage=?4",params![l.objective,l.id,l.attempt,stage],|r|r.get(0)).optional()?;
    if old.as_deref().is_some_and(|old|old!=body){return Ok(false)}
    if old.is_none(){tx.execute("INSERT INTO checkpoints VALUES(?1,?2,?3,?4,?5)",params![l.objective,l.id,l.attempt,stage,body])?;}
  }
  tx.execute("UPDATE tasks SET status=?1,receipt=?2 WHERE objective=?3 AND id=?4",params![next,receipt,l.objective,l.id])?;
  if outcome==Completion::Uncertain{tx.execute("UPDATE reservations SET state='HOLD' WHERE o=?1 AND id=?2",params![l.objective,l.id])?;}else{tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2",params![l.objective,l.id])?;}
  Self::event(&tx,&l.objective,&l.id,l.attempt,if next=="QUEUED"{"RETRY"}else{next},now)?;tx.commit()?;Ok(true)
 }
 /// Uncertain expiry freezes reservation, does not free memory or resources.
 /// Only explicitly retryable, currently authorized idempotent read-only work
 /// can be reclaimed; stale workers cannot write/renew/checkpoint/complete.
 pub fn recover_expired(&mut self,now:i64,registry:&[Capability<'_>])->Result<usize>{
  self.recover_inner(None,now,registry)
 }
 pub fn recover_expired_for_objective(&mut self,objective:&str,now:i64,registry:&[Capability<'_>])->Result<usize>{
  if !valid(objective){return Err(rusqlite::Error::InvalidQuery)}
  self.recover_inner(Some(objective),now,registry)
 }
 fn recover_inner(&mut self,objective:Option<&str>,now:i64,registry:&[Capability<'_>])->Result<usize>{
  if !time_valid(now){return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;
  let rows={let mut s=tx.prepare("SELECT r.o,r.id,r.attempt,t.retry,t.max_attempts,t.lane,t.capability FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.state='ACTIVE' AND r.expires<=?1 AND t.status='RUNNING' AND (?2 IS NULL OR r.o=?2) ORDER BY t.seq")?;
   let r=s.query_map(params![now,objective],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,bool>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,String>(6)?)))?;r.collect::<Result<Vec<_>>>()?};
  for (o,id,a,allowed,max,lane,name) in &rows{
   let lane=Lane::decode(*lane)?;let safe=*allowed&&cap(registry,name).is_some_and(|c|c.safe(lane));
   let next=if safe&&a<max{"QUEUED"}else if safe{"FAILED"}else{"BLOCKED"};
   tx.execute("UPDATE tasks SET status=?1 WHERE objective=?2 AND id=?3",params![next,o,id])?;
   if safe{tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2",params![o,id])?;}else{tx.execute("UPDATE reservations SET state='HOLD' WHERE o=?1 AND id=?2",params![o,id])?;}
   Self::event(&tx,o,id,*a,if next=="QUEUED"{"EXPIRED_RETRY"}else{next},now)?;
  }
  tx.commit()?;Ok(rows.len())
 }
 pub fn cancel_queued(&mut self,o:&str,id:&str,now:i64)->Result<bool>{
  if !time_valid(now){return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;let n=tx.execute("UPDATE tasks SET status='CANCELLED' WHERE objective=?1 AND id=?2 AND status='QUEUED'",params![o,id])?;
  if n==1{let a:i64=tx.query_row("SELECT attempts FROM tasks WHERE objective=?1 AND id=?2",params![o,id],|r|r.get(0))?;Self::event(&tx,o,id,a,"CANCELLED",now)?;}
  tx.commit()?;Ok(n==1)
 }
 /// Read terminal receipt and status from the same transaction that committed
 /// completion. A recovered interruption has no fabricated result.
 pub fn terminal_receipt(&self,o:&str,id:&str)->Result<Option<(String,Option<String>)>>{
   retry_before_admission(||self.conn.query_row("SELECT status,receipt FROM tasks WHERE objective=?1 AND id=?2 AND status IN ('VERIFIED','FAILED','BLOCKED','CANCELLED')",params![o,id],|r|Ok((r.get(0)?,r.get(1)?))).optional())
 }
 /// Local receipt reconciliation only: not a release of an unknown hold.
 /// Caller is internal and must verify the independent dispatcher's exact
 /// durable terminal receipt against the stored selector fingerprint.
 pub(crate) fn held_receipt_candidates(&self,objective:&str)->Result<Vec<(String,i64,String)>>{
  retry_before_admission(||{
   let mut s=self.conn.prepare("SELECT t.id,r.attempt,t.payload FROM tasks t JOIN reservations r ON t.objective=r.o AND t.id=r.id WHERE t.objective=?1 AND t.status='BLOCKED' AND r.state='HOLD' ORDER BY t.seq")?;
   let r=s.query_map([objective],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;r.collect()
  })
 }
 pub(crate) fn reconcile_exact_terminal(&mut self,objective:&str,id:&str,attempt:i64,expected_payload:&str,now:i64,completed:bool,receipt:&str)->Result<bool>{
  if !time_valid(now)||receipt.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let tx=self.tx()?;
  let eligible:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.attempt=?3 AND t.attempts=?3 AND t.payload=?4 AND r.state='HOLD' AND t.status='BLOCKED' AND t.retry=0)",params![objective,id,attempt,expected_payload],|r|r.get(0))?;
  if !eligible{return Ok(false)}
  let status=if completed{"VERIFIED"}else{"FAILED"};
  let prior:Option<String>=tx.query_row("SELECT body FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=?3 AND stage='DISPATCH_RECEIPT'",params![objective,id,attempt],|r|r.get(0)).optional()?;
  if prior.as_deref().is_some_and(|body|body!=expected_payload){return Ok(false)}
  if prior.is_none(){tx.execute("INSERT INTO checkpoints VALUES(?1,?2,?3,'DISPATCH_RECEIPT',?4)",params![objective,id,attempt,expected_payload])?;}
  tx.execute("UPDATE tasks SET status=?1,receipt=?2 WHERE objective=?3 AND id=?4",params![status,receipt,objective,id])?;
  tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2 AND attempt=?3 AND state='HOLD'",params![objective,id,attempt])?;
  Self::event(&tx,objective,id,attempt,"EXACT_RECEIPT_RECONCILED",now)?;
  tx.commit()?;Ok(true)
 }
 pub fn events(&self,o:&str,id:&str)->Result<Vec<(i64,String,i64)>>{let mut s=self.conn.prepare("SELECT attempt,event,at FROM events WHERE o=?1 AND id=?2 ORDER BY seq")?;let r=s.query_map(params![o,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;r.collect()}
}

include!("github_v3_scheduler_abandon.inc.rs");
