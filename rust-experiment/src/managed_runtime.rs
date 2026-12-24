//! Stage12 managed **isolated** runtime. No remote selector, approval creation,
//! automatic startup dispatch, or production service entrypoint. Only trusted
//! local registry entries and native integration callbacks may use this layer.
#![cfg(target_os="linux")]
use crate::{
    approved_runner::unix_now,
    global_admission::{Gate,HistoryBinding,Scope},
    legacy_runtime_stage::{CycleResult,Error as CycleError},
    protocol::{Protocol,extended::{DeviceRequirement,ExtendedAction,ExtendedRequest}},
    resource_metrics,
    scheduler::ResourceSample,
};
use std::{collections::HashSet,fs::{self,File,OpenOptions},io,
    os::unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},io::AsRawFd},
    path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,Ordering}},time::Duration};

const MAX_BATCH:usize=256;
const MIN_MEMORY:i64=64*1024;
const SCRIPT_MEMORY:i64=256*1024;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Error{Scope,Busy,Gate,Resource,InvalidBatch}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub struct Limits {pub parallel:usize,pub scripts:usize,pub max_load_milli:i64,pub reserve_kib:i64}
impl Default for Limits{fn default()->Self{Self{parallel:2,scripts:1,max_load_milli:800,reserve_kib:256*1024}}}
impl Limits{fn valid(self)->bool{(1..=2).contains(&self.parallel)&&self.scripts<=self.parallel&&(1..=800).contains(&self.max_load_milli)&&self.reserve_kib>=256*1024}}
#[derive(Clone,Debug)]
pub struct Stop(Arc<AtomicBool>);
impl Stop{
    pub fn request(&self){self.0.store(true,Ordering::Release)}
    pub fn requested(&self)->bool{self.0.load(Ordering::Acquire)}
}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Operation{Execute,RecoverDelivery}
#[derive(Debug,Clone,Eq,PartialEq)]
pub enum Status{Deferred,Stopped,Unknown,Expired,Held,Completed(CycleResult),CycleHeld(CycleError),Unverified,Panicked}
#[derive(Debug,Clone,Eq,PartialEq)]
pub struct JobReport{pub request_id:String,pub provider:Protocol,pub status:Status}
#[derive(Debug,Clone,Eq,PartialEq)]
pub struct WaveReport{pub jobs:Vec<JobReport>,pub started:usize,pub expired_leases_held:usize}
/// Staging singleton binds the existing canonical gate (not its copies). Its
/// trusted provisioning is outside Docs input. Owner-only paths and lock inode
/// verification fail closed; no automatic daemon creation.
pub struct ManagedScope {
  root:PathBuf,scope:Scope,history:HistoryBinding,limits:Limits,
  root_identity:(u64,u64),db_identity:(u64,u64),lock_identity:(u64,u64),
  lock:File,stop:Stop,prefer:Protocol,last_selected:[Option<String>;2],
}
type Identity=(u64,u64);
fn owner()->u32{unsafe{libc::geteuid()}}
fn private_dir(p:&Path)->Result<Identity>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=p||
    !m.is_dir()||m.uid()!=owner()||m.permissions().mode()&0o777!=0o700{return Err(Error::Scope)}
 Ok((m.dev(),m.ino()))
}
fn private_file(p:&Path)->Result<Identity>{
 let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::Scope)}
 Ok((m.dev(),m.ino()))
}
fn now()->Result<u64>{unix_now().map_err(|_|Error::Gate)}
fn pidx(p:Protocol)->usize{match p{Protocol::Chatgpt=>0,Protocol::Gemini=>1}}
fn script(r:&ExtendedRequest)->bool{matches!(r.action,ExtendedAction::Run{..})}
fn memory(r:&ExtendedRequest)->i64{if script(r){SCRIPT_MEMORY}else{MIN_MEMORY}}
impl ManagedScope{
 pub fn open(root:&Path,scope:Scope,history:HistoryBinding,limits:Limits)->Result<Self>{
  if !limits.valid(){return Err(Error::Scope)}
  let root_identity=private_dir(root)?;
  // Verify original scope/history binding before creating any lock file.
  let g=Gate::reopen(root,scope.clone(),history.clone()).map_err(|_|Error::Gate)?;drop(g);
  let db_identity=private_file(&root.join("global.sqlite"))?;
  let lock_path=root.join("managed-stage12.lock");
  let lock=OpenOptions::new().read(true).write(true).create(true).mode(0o600)
      .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&lock_path).map_err(|_|Error::Scope)?;
  let m=lock.metadata().map_err(|_|Error::Scope)?;let lock_identity=private_file(&lock_path)?;
  if lock_identity!=(m.dev(),m.ino()){return Err(Error::Scope)}
  if unsafe{libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{
   return Err(if io::Error::last_os_error().raw_os_error()==Some(libc::EWOULDBLOCK){Error::Busy}else{Error::Scope})
  }
  let s=Self{root:root.into(),scope,history,limits,root_identity,db_identity,lock_identity,lock,
     stop:Stop(Arc::new(AtomicBool::new(false))),prefer:Protocol::Chatgpt,last_selected:[None,None]};
  s.verify_identity()?;Ok(s)
 }
 fn verify_identity(&self)->Result<()>{
  if private_dir(&self.root)?!=self.root_identity||private_file(&self.root.join("global.sqlite"))?!=self.db_identity||
     private_file(&self.root.join("managed-stage12.lock"))?!=self.lock_identity{return Err(Error::Scope)}
  let m=self.lock.metadata().map_err(|_|Error::Scope)?;
  if (m.dev(),m.ino())!=self.lock_identity{return Err(Error::Scope)}Ok(())
 }
 fn reopen_gate(&self)->Result<Gate>{
  self.verify_identity()?;
  let g=Gate::reopen(&self.root,self.scope.clone(),self.history.clone()).map_err(|_|Error::Gate)?;
  self.verify_identity()?;Ok(g)
 }
 /// Clone for a trusted local stop handler. Stop is irreversible for this
 /// owner. All started scoped threads join before a wave returns (drain).
 pub fn stop_handle(&self)->Stop{self.stop.clone()}
 /// Real resource measurement per wave; unavailable/stale data fails closed.
 /// Trusted callback must use native execution/recovery path only; never
 /// create approvals, invoke arbitrary raw dispatch, or bypass global Gate.
 pub fn run_wave<F>(&mut self,entries:&[crate::review_registry::ReviewedEntry],run:F)->Result<WaveReport>
 where F:Fn(&crate::review_registry::ReviewedEntry,&mut Gate,Operation)->std::result::Result<CycleResult,CycleError>+Sync{
  let reserve=self.limits.reserve_kib;
  self.wave_with_sampler(entries,move||resource_metrics::measure_linux(reserve).map_err(|_|Error::Resource)?
      .fresh(Duration::from_secs(2)).map_err(|_|Error::Resource),run)
 }
 // No public synthetic sample bypass. Unit tests call this with an injected
 // measured fixture. Every call requires a new sample; no stale cached value.
 #[cfg(test)]
 fn wave<F>(&mut self,entries:&[crate::review_registry::ReviewedEntry],sample:ResourceSample,run:F)->Result<WaveReport>
 where F:Fn(&crate::review_registry::ReviewedEntry,&mut Gate,Operation)->std::result::Result<CycleResult,CycleError>+Sync{
  self.wave_with_sampler(entries,||Ok(sample),run)
 }
 fn wave_with_sampler<F,S>(&mut self,entries:&[crate::review_registry::ReviewedEntry],sample:S,run:F)->Result<WaveReport>
 where F:Fn(&crate::review_registry::ReviewedEntry,&mut Gate,Operation)->std::result::Result<CycleResult,CycleError>+Sync,
       S:FnOnce()->Result<ResourceSample>{
  if entries.len()>MAX_BATCH{return Err(Error::InvalidBatch)}
  let mut seen=HashSet::new();
  for entry in entries{
   let r=entry.request();let b=entry.binding();
   let expected_doc=if r.protocol==Protocol::Chatgpt{&self.scope.chatgpt_doc}else{&self.scope.gemini_doc};
   if !seen.insert(&r.id)||b.epoch!=self.scope.epoch||b.doc_id!=*expected_doc||b.request_id!=r.id||
      b.fingerprint!=r.fingerprint||r.device_requirement!=DeviceRequirement::Background||
      matches!(&r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})||matches!(r.action,ExtendedAction::Run{timeout_seconds,..} if timeout_seconds>60){
    return Err(Error::InvalidBatch)
   }
  }
  let mut g=self.reopen_gate()?;
  let timestamp=now()?;
  let expired_leases_held=g.recover_expired(timestamp).map_err(|_|Error::Gate)?;
  let mut report=WaveReport{jobs:entries.iter().map(|entry|JobReport{request_id:entry.request().id.clone(),
      provider:entry.request().protocol,status:Status::Deferred}).collect(),started:0,expired_leases_held};
  if self.stop.requested(){for j in &mut report.jobs{j.status=Status::Stopped}return Ok(report)}
  let mut candidates=Vec::new();
  for (i,e) in entries.iter().enumerate(){
   let r=e.request();let b=e.binding();
   match g.state(&r.id).map_err(|_|Error::Gate)?.as_deref(){
    Some("APPROVED"|"QUEUED") if timestamp>=b.issued_at&&timestamp<b.expires_at=>candidates.push((i,Operation::Execute)),
    Some("APPROVED"|"QUEUED")=>report.jobs[i].status=Status::Expired,
    Some("COMPLETED"|"FAILED"|"UNCERTAIN_HOLD")=>candidates.push((i,Operation::RecoverDelivery)),
    Some(_)=>report.jobs[i].status=Status::Held,
    None=>report.jobs[i].status=Status::Unknown,
   }
  }
  drop(g);
  let sample=sample()?;
  if sample.available_kib<0||sample.cpu_load_per_cpu_milli<0{return Err(Error::Resource)}
  // Stable per-provider local order, alternating priority across waves. Never
  // reserve two lanes in one provider: the same Docs region is mutable.
  let mut prior=[None,None];
  for (i,e) in entries.iter().enumerate(){
   let p=pidx(e.request().protocol);
   if self.last_selected[p].as_deref()==Some(&e.request().id){prior[p]=Some(i)}
  }
  candidates.sort_by_key(|(i,_)|{
   let p=entries[*i].request().protocol;
   let after=prior[pidx(p)].map_or(0,|last|usize::from(*i<=last));
   (usize::from(p!=self.prefer),after,*i)
  });
  let mut selected=Vec::new();let mut used=[false;2];let mut memory_used=0i64;let mut scripts=0;
  for (i,op) in candidates{
   let r=entries[i].request();let p=pidx(r.protocol);
   let extra_script=usize::from(op==Operation::Execute&&script(r));
   let needed=if op==Operation::RecoverDelivery{MIN_MEMORY}else{memory(r)};
   if sample.cpu_load_per_cpu_milli>self.limits.max_load_milli||used[p]||selected.len()>=self.limits.parallel||
      scripts+extra_script>self.limits.scripts||memory_used.saturating_add(needed)>sample.available_kib{continue}
   scripts+=extra_script;memory_used+=needed;used[p]=true;selected.push((i,op));
  }
  for (i,_) in &selected{
   let r=entries[*i].request();self.last_selected[pidx(r.protocol)]=Some(r.id.clone());
  }
  if let Some((i,_))=selected.first(){self.prefer=if entries[*i].request().protocol==Protocol::Chatgpt{Protocol::Gemini}else{Protocol::Chatgpt};}
  // Each worker obtains independent SQLite connection to the *same* canonical
  // gate. The lifetime flock remains held by the parent across the drain.
  // Shared gate monotonic clock enforces safe failure on cross-thread races.
  let runtime=&*self;let callback=&run;
  std::thread::scope(|scope|{
   let mut workers=Vec::new();
   for (i,operation) in selected{
    if runtime.stop.requested(){report.jobs[i].status=Status::Stopped;continue}
    let entry=&entries[i];
    workers.push((i,scope.spawn(move||{
      if runtime.stop.requested(){return (false,Status::Stopped)}
      let mut gate=match runtime.reopen_gate(){Ok(g)=>g,Err(_)=>return (false,Status::Unverified)};
      if runtime.stop.requested(){return (false,Status::Stopped)}
      let result=callback(entry,&mut gate,operation);
      let status=match result{
       Ok(cycle)=>{
        let r=entry.request();let b=entry.binding();
        if (operation==Operation::RecoverDelivery&&cycle.executed)||
           !matches!(gate.terminal_digest(&b.doc_id,r),Ok(Some(terminal)) if terminal.receipt_digest==cycle.receipt_digest){
          Status::Unverified
        }else{Status::Completed(cycle)}
       }
       Err(e)=>Status::CycleHeld(e),
      };(true,status)
    })));
   }
   for (i,w) in workers{match w.join(){Ok((started,status))=>{report.started+=usize::from(started);report.jobs[i].status=status},Err(_)=>{report.started+=1;report.jobs[i].status=Status::Panicked}}}
  });
  self.verify_identity()?;Ok(report)
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 use crate::{actual_history,action_dispatch::Dispatcher,docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END,GEM_START,GEM_END},
    global_admission::{ApprovalBinding,Claim,Decision},legacy_docs_transport::{LegacyTestGate,NATIVE_TEST_MARKER},
    legacy_runtime_stage::Delivery,legacy_docs_compat::{self as legacy,ReceiptLocation},protocol::extended::parse_extended_request,review_registry::{Registry,ReviewedEntry}};
 use serde_json::json;
 use sha2::{Digest,Sha256};
 use std::{os::unix::fs::DirBuilderExt,sync::{Barrier,Mutex},time::{SystemTime,UNIX_EPOCH}};
 const CHAT:&str="synthetic-managed-chatgpt-doc-01";
 const GEM:&str="synthetic-managed-gemini-doc-02";
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 struct Fixture{_temp:Temp,root:PathBuf,scope:Scope,history:HistoryBinding,entries:Vec<ReviewedEntry>,chat:LegacyTestGate,gem:LegacyTestGate,dispatch:[PathBuf;2]}
 fn prepare(count:usize)->Fixture{
  let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage12-managed-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));
  fs::DirBuilder::new().mode(0o700).create(&t.0).unwrap();
  let source=t.0.join("source");fs::DirBuilder::new().mode(0o700).create(&source).unwrap();let source=source.join("queue.sqlite");
  let c=rusqlite::Connection::open(&source).unwrap();fs::set_permissions(&source,fs::Permissions::from_mode(0o600)).unwrap();
  c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").unwrap();drop(c);
  let hroot=t.0.join("rust-stage-history-rehearsal-managed");actual_history::rehearse(&source,&hroot,None).unwrap();let p=hroot.join("history-rehearsal.sqlite");
  let history=HistoryBinding::new(&p,&format!("{:x}",Sha256::digest(fs::read(&p).unwrap()))).unwrap();
  let scope=Scope::new("managed-stage12-synthetic",CHAT,GEM).unwrap();
  let root=t.0.join("rust-global-admission-managed");let mut gate=Gate::create(&root,scope.clone(),history.clone()).unwrap();
  let chat=LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-existing-chat-prod","synthetic-existing-gem-prod",CHAT,Protocol::Chatgpt).unwrap();
  let gem=LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-existing-chat-prod","synthetic-existing-gem-prod",GEM,Protocol::Gemini).unwrap();
  let dispatch=[t.0.join("rust-stage-review-dispatch-chat"),t.0.join("rust-stage-review-dispatch-gem")];
  let mut ds=[Dispatcher::create_reviewed_test(&dispatch[0],&chat).unwrap(),Dispatcher::create_reviewed_test(&dispatch[1],&gem).unwrap()];
  for d in &ds{fs::write(d.read_workspace_path().join("demo.txt"),"synthetic locally reviewed\n").unwrap()}
  let mut registry=Registry::create(&t.0.join("rust-stage-review-registry-managed"),&scope,&chat,&gem).unwrap();
  let mut entries=Vec::new();
  for i in 0..count{
   let (p,doc)=if i%2==0{(Protocol::Chatgpt,CHAT)}else{(Protocol::Gemini,GEM)};
   let r=parse_extended_request(p,&json!({"id":format!("ordinary-managed-test-{i}"),"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap();
   let t=now().unwrap();let b=ApprovalBinding::reviewed(&scope,doc,&r,&format!("grant-managed-test-{i}"),None,t,t+600).unwrap();
   registry.register_local(&b,&r).unwrap();entries.push(registry.provision_local(p,doc,&r.id,&mut ds[pidx(p)],&mut gate).unwrap());
  }
  drop(registry);drop(ds);drop(gate);
  Fixture{_temp:t,root,scope,history,entries,chat,gem,dispatch}
 }
 fn open(f:&Fixture,limits:Limits)->ManagedScope{ManagedScope::open(&f.root,f.scope.clone(),f.history.clone(),limits).unwrap()}
 fn ample()->ResourceSample{ResourceSample{available_kib:1024*1024,cpu_load_per_cpu_milli:100}}
 fn snapshot(route:&LegacyTestGate,r:&ExtendedRequest)->Snapshot{
   let(a,b)=r.protocol.markers();
   let(label,latest)=if r.protocol==Protocol::Chatgpt{("chatgpt",format!("{CHAT_START}\n{{}}\n{CHAT_END}\n"))}else{("gemini",format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{{\"id\":\"ordinary-prior-gemini-01\",\"status\":\"completed\",\"action\":\"fixture\",\"result\":{{}}}}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{GEM_END}\n"))};
   let body=format!("{MANAGED_START}\nProvider: {label}\nSynthetic test only\n{MANAGED_END}\n{NATIVE_TEST_MARKER}\n{latest}Preserve history 😀\n{a}\n{}\n{b}\n",r.payload);
   Snapshot{id:route.id().into(),title:route.route().expected_title().into(),revision:"mock-1".into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
 }
 #[test]fn singleton_reopen_and_stop(){
  let f=prepare(2);let mut m=open(&f,Limits::default());assert!(matches!(ManagedScope::open(&f.root,f.scope.clone(),f.history.clone(),Limits::default()),Err(Error::Busy)));
  m.stop_handle().request();let r=m.wave(&f.entries,ample(),|_,_,_|panic!("stopped")).unwrap();assert_eq!(r.started,0);assert!(r.jobs.iter().all(|r|r.status==Status::Stopped));
  drop(m);let m=open(&f,Limits::default());assert!(!m.stop_handle().requested());assert_eq!(m.reopen_gate().unwrap().state(&f.entries[0].request().id).unwrap().as_deref(),Some("APPROVED"));
 }
 #[test]fn resource_and_duplicate_refusal(){
  let f=prepare(3);let mut m=open(&f,Limits::default());
  let s=ResourceSample{available_kib:MIN_MEMORY-1,cpu_load_per_cpu_milli:0};
  assert_eq!(m.wave(&f.entries,s,|_,_,_|panic!("insufficient memory")).unwrap().started,0);
  let s=ResourceSample{available_kib:1000000,cpu_load_per_cpu_milli:801};
  assert_eq!(m.wave(&f.entries,s,|_,_,_|panic!("overloaded")).unwrap().started,0);
  let dup=[f.entries[0].clone(),f.entries[0].clone()];
  assert!(matches!(m.wave(&dup,ample(),|_,_,_|panic!("duplicate")),Err(Error::InvalidBatch)));
 }
 #[test]fn bounded_parallelism_and_provider_fairness(){
  let f=prepare(6);let mut m=open(&f,Limits::default());let visited=Mutex::new(Vec::new());let barrier=Barrier::new(2);
  for _ in 0..3{
   let r=m.wave(&f.entries,ample(),|e,_,op|{assert_eq!(op,Operation::Execute);barrier.wait();visited.lock().unwrap().push(e.request().id.clone());Err(CycleError::Deferred)}).unwrap();
   assert_eq!(r.started,2);assert_eq!(r.jobs.iter().filter(|r|r.status==Status::CycleHeld(CycleError::Deferred)).count(),2);
  }
  let v=visited.into_inner().unwrap();assert_eq!(v.iter().collect::<HashSet<_>>().len(),6);
 }
 #[test]fn aggregate_memory_and_shared_stop_drain(){
  let f=prepare(4);let mut m=open(&f,Limits::default());let handle=m.stop_handle();
  // Each read fits alone, but two exceed conservative aggregate reservation.
  let sample=ResourceSample{available_kib:MIN_MEMORY,cpu_load_per_cpu_milli:100};
  let report=m.wave(&f.entries,sample,|_,_,op|{
   assert_eq!(op,Operation::Execute);handle.request();std::thread::sleep(Duration::from_millis(20));
   Err(CycleError::Deferred)
  }).unwrap();
  assert_eq!(report.started,1);assert!(handle.requested());
  assert_eq!(m.wave(&f.entries,ample(),|_,_,_|panic!("must stop")).unwrap().started,0);
 }
 #[test]fn unproven_callback_cannot_report_completion(){
  let f=prepare(2);let mut m=open(&f,Limits::default());
  let report=m.wave(&f.entries,ample(),|_,_,_|Ok(CycleResult{receipt_digest:"a".repeat(64),delivery:Delivery::Applied,executed:true})).unwrap();
  assert_eq!(report.started,2);assert!(report.jobs.iter().all(|j|j.status==Status::Unverified));
  let report=m.wave_with_sampler(&f.entries,||Err(Error::Resource),|_,_,_|panic!("missing sample"));
  assert!(matches!(report,Err(Error::Resource)));
 }
 #[test]fn running_never_replayed_even_after_expiry(){
  let f=prepare(2);
  let mut g=Gate::reopen(&f.root,f.scope.clone(),f.history.clone()).unwrap();let e=&f.entries[0];let r=e.request();let b=e.binding();let t=now().unwrap();
  assert_eq!(g.admit(&b.doc_id,r,t).unwrap(),Decision::Queued);
  assert!(matches!(g.claim(&b.doc_id,r,e.approval_digest(),"crash-test",t,1).unwrap(),Claim::Granted(_)));drop(g);
  let mut m=open(&f,Limits::default());
  // Before expiry, either still RUNNING or already held if second boundary moved;
  // either way no Execute callback. After expiry recovery-only is permitted.
  let report=m.wave(&[e.clone()],ample(),|_,_,op|{assert_eq!(op,Operation::RecoverDelivery);Err(CycleError::ReceiptHold)}).unwrap();
  assert!(matches!(report.jobs[0].status,Status::Held|Status::CycleHeld(CycleError::ReceiptHold)));
  std::thread::sleep(Duration::from_secs(2));
  let report=m.wave(&[e.clone()],ample(),|_,_,op|{assert_eq!(op,Operation::RecoverDelivery);Err(CycleError::ReceiptHold)}).unwrap();
  assert_eq!(report.jobs[0].status,Status::CycleHeld(CycleError::ReceiptHold));
  assert_eq!(m.reopen_gate().unwrap().state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
 }
 #[test]fn shared_gate_rejects_out_of_order_samples_without_consuming_job(){
  let f=prepare(2);
  let mut older=Gate::reopen(&f.root,f.scope.clone(),f.history.clone()).unwrap();
  let mut newer=Gate::reopen(&f.root,f.scope.clone(),f.history.clone()).unwrap();
  let e=&f.entries[0];let r=e.request();let b=e.binding();
  // Deterministic adjacent-second inversion, without wall-clock sleeps.
  let old=older.trusted_clock_floor().unwrap();let fresh=old+1;
  newer.observe_trusted_clock(fresh).unwrap();
  assert_eq!(older.admit(&b.doc_id,r,old),Err(crate::global_admission::Error::ClockRollback));
  assert_eq!(older.state(&r.id).unwrap().as_deref(),Some("APPROVED"));
  assert_eq!(older.trusted_clock_floor().unwrap(),fresh);
  assert_eq!(older.admit(&b.doc_id,r,fresh).unwrap(),Decision::Queued);
 }
 #[test]fn actual_two_provider_fixture_dispatch_and_verified_terminal(){
  let f=prepare(2);let mut m=open(&f,Limits::default());let barrier=Barrier::new(2);let gate_order=Mutex::new(());
  let report=m.wave(&f.entries,ample(),|e,g,op|{
   assert_eq!(op,Operation::Execute);
   let r=e.request();let b=e.binding();let p=pidx(r.protocol);let route=if p==0{&f.chat}else{&f.gem};
   let mut d=Dispatcher::open_reviewed_test(&f.dispatch[p],route).unwrap();let snap=snapshot(route,r);
   let proof=route.observe_reviewed_snapshot(&snap,r).unwrap();barrier.wait();
   // Both workers have independently reached the execution barrier. Order
   // the fixture's shared gate mutations and their time sampling: sampling
   // before a contended transaction can invert adjacent Unix seconds, which
   // the genuine rollback guard must reject. Dispatch uses the gate too.
   let gate_guard=gate_order.lock().unwrap();
   assert!(matches!(g.admit(&b.doc_id,r,now().unwrap()).unwrap(),Decision::Queued));
   let l=match g.claim(&b.doc_id,r,e.approval_digest(),"managed-fixture-worker",now().unwrap(),120).unwrap(){Claim::Granted(l)=>l,_=>panic!("claim")};
   let receipt=d.dispatch_legacy_fixture_snapshot(&proof,g,&l).unwrap();
   let rd=format!("{:x}",Sha256::digest(serde_json::to_vec(&receipt).unwrap()));
   assert!(g.finish_dispatch_receipt(&l,&b.doc_id,r,&d,&rd,now().unwrap()).unwrap());
   drop(gate_guard);
   let prev=if p==0{None}else{Some(json!({"id":"ordinary-prior-gemini-01","status":"completed","action":"fixture","result":{}}))};
   let local=proof.bind_terminal(&receipt).unwrap();
   let plan=legacy::plan_latest(route.route(),&snap,&local,prev.as_ref()).unwrap().unwrap();
   let edited=plan.mock_compare_apply(route.route(),&snap,"mock-2").unwrap();plan.verify_readback(route.route(),&edited).unwrap();
   assert_eq!(route.verify_terminal_snapshot(&edited,r,&receipt).unwrap().location(),ReceiptLocation::LatestVerified);
   Ok(CycleResult{receipt_digest:rd,delivery:Delivery::Applied,executed:true})
  }).unwrap();
  assert_eq!(report.started,2);assert!(report.jobs.iter().all(|j|matches!(j.status,Status::Completed(_))));
  let recovered=m.wave(&f.entries,ample(),|e,g,op|{
   assert_eq!(op,Operation::RecoverDelivery);
   let t=g.terminal_digest(&e.binding().doc_id,e.request()).unwrap().unwrap();
   Ok(CycleResult{receipt_digest:t.receipt_digest,delivery:Delivery::AlreadyVerified,executed:false})
  }).unwrap();
  assert!(recovered.jobs.iter().all(|j|matches!(&j.status,Status::Completed(c) if !c.executed)));
 }
}
