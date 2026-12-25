//! Local opt-in dispatcher pool. Independent per-request staging roots preserve
//! Dispatcher/ApprovedRunner exclusive locks; the native scheduler arbitrates
//! shared resources and never retries an actual dispatcher action.
#![cfg(target_os="linux")]
use crate::{action_dispatch::{Dispatcher,DispatchReceipt,Error as DispatchError},
 protocol::{self,Protocol,extended::{self,ExtendedAction,ExtendedRequest,DeviceRequirement}},
 scheduler::{self,Admission,Capability,Completion,Lane,Lease,ResourceSample,Scheduler}};
use serde_json::{json,Value};
use std::{fs::{self,File,OpenOptions},io::{Read,Write,ErrorKind},
 os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},
 path::{Path,PathBuf},sync::{atomic::{AtomicBool,AtomicU64,Ordering},mpsc},thread,time::{Duration,Instant}};
const REG:&[Capability<'static>]=&[
 Capability{name:"approved_dispatch_read",lane:Lane::ReadOnly,authorized:true,available:true,idempotent:false,side_effects:false,requires_approval:false,estimated_mem_kib:65536},
 Capability{name:"approved_dispatch_script",lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:262144},
];
const VERSION:&str="rust-approved-dispatch-pool-v1";
const MAX_ADMITTED:usize=256;
const SELECTOR:&str="pool-selection.json";
static INSTANCE:AtomicU64=AtomicU64::new(1);
#[derive(Debug)] pub enum Error{UnsafeState,InvalidInput,Storage,Capacity,Dispatcher(DispatchError),Scheduler(rusqlite::Error)}
impl From<DispatchError> for Error{fn from(e:DispatchError)->Self{Self::Dispatcher(e)}}
impl From<rusqlite::Error> for Error{fn from(e:rusqlite::Error)->Self{Self::Scheduler(e)}}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone)]
pub struct Config{doc:String,workers:usize,per_tick:usize,ttl:i64}
impl Config{
 pub fn new(doc:&str,workers:usize,per_tick:usize,ttl:i64)->Result<Self>{
  if !(20..=128).contains(&doc.len())||!doc.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')||
      !(1..=4).contains(&workers)||!(1..=128).contains(&per_tick)||!(2..=120).contains(&ttl){return Err(Error::InvalidInput)}
  Ok(Self{doc:doc.into(),workers,per_tick,ttl})
 }
}
#[derive(Debug,Clone)]
pub struct WorkResult{pub id:String,pub attempt:i64,pub disposition:&'static str,pub start_ms:Option<u64>,pub end_ms:Option<u64>}
#[derive(Debug,Default)]
pub struct Report{pub claimed:usize,pub recovered:usize,pub reconciled:usize,pub metrics_unavailable:bool,pub results:Vec<WorkResult>}
pub struct ApprovedDispatchPool{root:PathBuf,config:Config,instance:u64}
fn owner()->u32{unsafe{libc::geteuid()}}
fn private_dir(path:&Path)->Result<()>{
 let m=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
 if !path.is_absolute()||!m.is_dir()||m.uid()!=owner()||m.permissions().mode()&0o777!=0o700||
    path.canonicalize().map_err(|_|Error::UnsafeState)?!=path{return Err(Error::UnsafeState)}
 Ok(())
}
fn sync_dir(path:&Path)->Result<()>{File::open(path).and_then(|x|x.sync_all()).map_err(|_|Error::Storage)}
fn read_private(path:&Path,max:usize)->Result<Vec<u8>>{
 let before=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
 if !before.is_file()||before.nlink()!=1||before.uid()!=owner()||before.permissions().mode()&0o777!=0o600||before.len()>max as u64{return Err(Error::UnsafeState)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::UnsafeState)?;
 let after=f.metadata().map_err(|_|Error::UnsafeState)?;
 if !after.is_file()||after.ino()!=before.ino()||after.dev()!=before.dev()||after.nlink()!=1||after.uid()!=owner()||after.permissions().mode()&0o777!=0o600{return Err(Error::UnsafeState)}
 let mut data=vec![];f.take((max+1)as u64).read_to_end(&mut data).map_err(|_|Error::Storage)?;
 if data.len()>max{return Err(Error::UnsafeState)}Ok(data)
}
fn write_once(path:&Path,bytes:&[u8])->Result<()>{
 match fs::symlink_metadata(path){
  Ok(_)=>return if read_private(path,1_048_576)?==bytes{Ok(())}else{Err(Error::InvalidInput)},
  Err(e) if e.kind()==ErrorKind::NotFound=>(),Err(_)=>return Err(Error::UnsafeState)
 }
 // Write-once and fsynced. A partial crash remains fail-closed, never overwritten.
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)?;
 f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;
 sync_dir(path.parent().ok_or(Error::UnsafeState)?)
}
fn id_ok(id:&str)->bool{protocol::valid_id(id)&&id.starts_with("rustfixture-")}
fn classification(request:&ExtendedRequest)->Result<(Lane,&'static str)>{
 if !id_ok(&request.id)||request.device_requirement!=DeviceRequirement::Background{return Err(Error::InvalidInput)}
 match &request.action{
  ExtendedAction::Run{..}=>Ok((Lane::Lightweight,"approved_dispatch_script")),
  ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..}=>Err(Error::InvalidInput),
  ExtendedAction::Existing(_)|ExtendedAction::ContextSnapshot{..}|ExtendedAction::ContextOverview{..}|ExtendedAction::ContextSearch{..}=>Ok((Lane::ReadOnly,"approved_dispatch_read"))
 }
}
fn encode(r:&ExtendedRequest)->Result<Vec<u8>>{
 let provider=match r.protocol{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"};
 serde_json::to_vec(&json!({"provider":provider,"request":r.payload})).map_err(|_|Error::InvalidInput)
}
fn read_selector(path:&Path,id:&str,fingerprint:&str)->Result<ExtendedRequest>{
 let data=read_private(path,1_048_576)?;
 let packet:Value=serde_json::from_slice(&data).map_err(|_|Error::InvalidInput)?;
 let provider=match packet.get("provider").and_then(Value::as_str){Some("chatgpt")=>Protocol::Chatgpt,Some("gemini")=>Protocol::Gemini,_=>return Err(Error::InvalidInput)};
 let request=extended::parse_extended_request(provider,&packet.get("request").ok_or(Error::InvalidInput)?.to_string()).map_err(|_|Error::InvalidInput)?;
 if request.id!=id||request.fingerprint!=fingerprint||encode(&request)?!=data{return Err(Error::InvalidInput)}
 classification(&request)?;Ok(request)
}
fn exact_receipt(request:&ExtendedRequest,receipt:&DispatchReceipt)->bool{
 let operation=match &request.action{
  ExtendedAction::Run{..}=>"run",ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..}=>return false,ExtendedAction::ContextSnapshot{..}=>"context_snapshot",
  ExtendedAction::ContextOverview{..}=>"context_overview",ExtendedAction::ContextSearch{..}=>"context_search",
  ExtendedAction::Existing(a)=>match a{
   protocol::Action::ReadFile{..}=>"read_file",protocol::Action::ListFiles{..}=>"list_files",
   protocol::Action::ReadResult{..}=>"read_result",protocol::Action::FindResult{..}=>"find_result"}};
 receipt.request_id==request.id&&receipt.fingerprint==request.fingerprint&&receipt.action==operation&&matches!(receipt.status.as_str(),"completed"|"failed")
}
impl ApprovedDispatchPool{
 pub fn create(root:&Path,config:Config,global_slots:i64)->Result<Self>{
  if !root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-dispatch-pool-"))||
     root.parent().ok_or(Error::UnsafeState)?.canonicalize().map_err(|_|Error::UnsafeState)?!=root.parent().unwrap(){return Err(Error::UnsafeState)}
  fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::UnsafeState)?;
  private_dir(root)?;
  write_once(&root.join("pool-identity"),format!("{VERSION}\n{}\n",config.doc).as_bytes())?;
  Scheduler::create(&root.join("scheduler.sqlite"),global_slots)?;
  fs::set_permissions(root.join("scheduler.sqlite"),fs::Permissions::from_mode(0o600)).map_err(|_|Error::Storage)?;
  Self::reopen(root,config)
 }
 pub fn reopen(root:&Path,config:Config)->Result<Self>{
  private_dir(root)?;
  if !root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-dispatch-pool-"))||
   read_private(&root.join("pool-identity"),512)?!=format!("{VERSION}\n{}\n",config.doc).as_bytes(){return Err(Error::UnsafeState)}
  let db=root.join("scheduler.sqlite");let m=fs::symlink_metadata(&db).map_err(|_|Error::UnsafeState)?;
  if !m.is_file()||m.nlink()!=1||m.uid()!=owner()||m.permissions().mode()&0o777!=0o600{return Err(Error::UnsafeState)}
  Scheduler::reopen(&db)?;
  Ok(Self{root:root.into(),config,instance:INSTANCE.fetch_add(1,Ordering::SeqCst)})
 }
 fn db(&self)->PathBuf{self.root.join("scheduler.sqlite")}
 fn job_root(&self,id:&str)->Result<PathBuf>{if !id_ok(id){return Err(Error::InvalidInput)}Ok(self.root.join(format!("rust-stage-job-{id}")))}
 /// Trusted local operator only: create one request-local staging workspace.
 /// The caller must separately approve the exact request through Dispatcher.
 pub fn prepare_dispatcher(&self,id:&str)->Result<Dispatcher>{
  private_dir(&self.root)?;Ok(Dispatcher::create(&self.job_root(id)?,&self.config.doc)?)
 }
 /// Only locally approved, exact background selection may enter the pool. No
 /// approvals are created here. Deterministic per-request roots avoid duplicate
 /// grants/side effects via alternate routing. Never replay any admitted action.
 pub fn submit_approved(&self,request:&ExtendedRequest,deps:&[&str],resources:&[&str],priority:i64,now:i64)->Result<Admission>{
  let (lane,capability)=classification(request)?;
  let root=self.job_root(&request.id)?;
  let dispatcher=Dispatcher::open(&root,&self.config.doc)?;
  dispatcher.verify_approved(&self.config.doc,request)?;
  write_once(&root.join(SELECTOR),&encode(request)?)?;
  drop(dispatcher); // release request lock before publishing QUEUED admission
  // Keep only fingerprint in the shared scheduler; actual private selector in
  // the request root. Existing dispatcher grant independently binds it.
  Scheduler::reopen(&self.db())?.enqueue_bounded(scheduler::TaskInput{
   objective:&self.config.doc,id:&request.id,fingerprint:&request.fingerprint,payload:&request.fingerprint,lane,capability,
   dependencies:deps,resources,priority,retry_allowed:false,max_attempts:1,now},MAX_ADMITTED)?.ok_or(Error::Capacity)
 }
 /// Enumerate every admitted selector, including terminal results whose
 /// request frame was removed from Docs. Validate exact stored fingerprint.
 pub fn admitted_requests(&self)->Result<Vec<(ExtendedRequest,String)>>{
  private_dir(&self.root)?;
  let mut out=Vec::new();
  for (id,fp,status) in Scheduler::reopen(&self.db())?.identities(&self.config.doc,MAX_ADMITTED)?{
   let request=read_selector(&self.job_root(&id)?.join(SELECTOR),&id,&fp)?;
   out.push((request,status));
  }
  Ok(out)
 }
 /// An absent per-request root means no locally prepared grant. A malformed
 /// or unsafe existing path is an error rather than silently ignored.
 pub fn has_prepared_dispatcher(&self,id:&str)->Result<bool>{
  let path=self.job_root(id)?;
  match fs::symlink_metadata(&path){
   Ok(_)=>{private_dir(&path)?;Ok(true)},
   Err(e) if e.kind()==ErrorKind::NotFound=>Ok(false),
   Err(_)=>Err(Error::UnsafeState),
  }
 }
 pub fn status(&self,id:&str)->Result<Option<String>>{Ok(Scheduler::reopen(&self.db())?.status(&self.config.doc,id)?)}
 pub fn terminal_receipt(&self,id:&str)->Result<Option<DispatchReceipt>>{
  let Some((status,Some(raw)))=Scheduler::reopen(&self.db())?.terminal_receipt(&self.config.doc,id)?else{return Ok(None)};
  if !matches!(status.as_str(),"VERIFIED"|"FAILED"){return Ok(None)}
  let r:DispatchReceipt=serde_json::from_str(&raw).map_err(|_|Error::Storage)?;
  if r.request_id!=id||(status=="VERIFIED"&&r.status!="completed")||(status=="FAILED"&&r.status!="failed"){return Err(Error::Storage)}Ok(Some(r))
 }
 pub fn cancel_queued(&self,id:&str,now:i64)->Result<bool>{Ok(Scheduler::reopen(&self.db())?.cancel_queued(&self.config.doc,id,now)?)}
 fn clock(base:i64,start:Instant)->Result<i64>{base.checked_add(start.elapsed().as_secs() as i64).ok_or(Error::InvalidInput)}
 fn ms(start:Instant)->u64{start.elapsed().as_millis().min(u64::MAX as u128) as u64}
 /// Reconcile ONLY exact independently durable receipts of held tasks, after
 /// acquiring their normal dispatcher lock. Never execute or release unknown.
 fn reconcile(&self,s:&mut Scheduler,now:i64)->Result<usize>{
  let mut count=0;
  for (id,attempt,fp) in s.held_receipt_candidates(&self.config.doc)?{
   let root=self.job_root(&id)?;
   let Ok(request)=read_selector(&root.join(SELECTOR),&id,&fp)else{continue};
   let Ok(d)=Dispatcher::open(&root,&self.config.doc)else{continue};
   let Ok(Some(receipt))=d.receipt(&id)else{continue};
   if !exact_receipt(&request,&receipt){continue}
   let encoded=serde_json::to_string(&receipt).map_err(|_|Error::Storage)?;
   if s.reconcile_exact_terminal(&self.config.doc,&id,attempt,&fp,now,receipt.status=="completed",&encoded)?{count+=1;}
  }
  Ok(count)
 }
 /// Deterministic synthetic injection. A measured caller should use
 /// tick_with_metrics, not reuse a stale sample across long waves.
 pub fn tick(&self,now:i64,metrics:ResourceSample,stop:&AtomicBool)->Result<Report>{
  self.tick_with_metrics(now,stop,||Some(metrics))
 }
 /// Request a fresh trusted sample before each wave. None/invalid input closes
 /// admission immediately, preserving earlier completed wave receipts/report.
 pub fn tick_with_metrics(&self,now:i64,stop:&AtomicBool,mut sample:impl FnMut()->Option<ResourceSample>)->Result<Report>{
  let started=Instant::now();let mut s=Scheduler::reopen(&self.db())?;
  let mut r=Report{recovered:s.recover_expired_for_objective(&self.config.doc,now,REG)?,..Report::default()};
  r.reconciled=self.reconcile(&mut s,now)?;
  while r.claimed<self.config.per_tick&&!stop.load(Ordering::SeqCst){
   let Some(metrics)=sample().filter(|m|m.available_kib>=0&&m.cpu_load_per_cpu_milli>=0)else{r.metrics_unavailable=true;break};
   let mut leases=vec![];
   for i in 0..self.config.workers.min(self.config.per_tick-r.claimed){
    if stop.load(Ordering::SeqCst){break}
    let worker=format!("dispatch-pool-{}-{}-{}-{i}",std::process::id(),self.instance,r.claimed);
    let d=s.claim_for_objective(&self.config.doc,&worker,Self::clock(now,started)?,self.config.ttl,metrics,REG)?;
    if let Some(l)=d.lease{leases.push(l)}else{break}
   }
   if leases.is_empty(){break}
   r.claimed+=leases.len();
   let results=thread::scope(|scope|{
    let mut handles=vec![];
    for l in leases{let backup=l.clone();handles.push((backup,scope.spawn(move||self.run_one(l,now,started,stop))))}
    handles.into_iter().map(|(l,h)|(l,h.join())).collect::<Vec<_>>()
   });
   for (l,result) in results{
    match result{
     Ok(Ok(result))=>r.results.push(result),
     _=>{
      // Failed DB or thread cannot prove effect outcome. Never retry action.
      let _=s.complete(&l,Self::clock(now,started)?,Completion::Uncertain,"{\"status\":\"worker_uncertain\"}",REG)?;
      r.results.push(WorkResult{id:l.id,attempt:l.attempt,disposition:"UNCERTAIN_HOLD",start_ms:None,end_ms:None});
     }
    }
   }
  }
  Ok(r)
 }
 fn run_one(&self,l:Lease,base:i64,start:Instant,stop:&AtomicBool)->Result<WorkResult>{
  let mut s=Scheduler::reopen(&self.db())?;
  let mk=|disposition,start_ms,end_ms|WorkResult{id:l.id.clone(),attempt:l.attempt,disposition,start_ms,end_ms};
  let root=self.job_root(&l.id)?;
  let request=read_selector(&root.join(SELECTOR),&l.id,&l.payload)?;
  let (lane,capability)=classification(&request)?;
  if lane!=l.lane||capability!=l.capability||l.objective!=self.config.doc{return Err(Error::InvalidInput)}
  let mut dispatcher=Dispatcher::open(&root,&self.config.doc)?;
  // Read existing terminal evidence first, never select consumed execution.
  let prior=dispatcher.receipt(&request.id)?;
  if stop.load(Ordering::SeqCst){
   s.complete(&l,Self::clock(base,start)?,Completion::Uncertain,"{\"status\":\"stopped_before_dispatch\"}",REG)?;
   return Ok(mk("STOPPED_HOLD",None,None))
  }
  if !s.checkpoint(&l,Self::clock(base,start)?,"DISPATCH_BOUND", &request.fingerprint)?||
     !s.renew(&l,Self::clock(base,start)?,self.config.ttl)?{return Ok(mk("LEASE_LOST",None,None))}
  let mut observed_start=None;let mut observed_end=None;
  let receipt=if let Some(receipt)=prior{receipt}else{
   dispatcher.verify_approved(&self.config.doc,&request)?;
   // Actual synchronous action remains bounded by Dispatcher/ApprovedRunner.
   // Heartbeat uses its own scheduler connection; loss never re-authorizes work.
   let lost=AtomicBool::new(false);let (done_tx,done_rx)=mpsc::channel();
   let dispatch_result=thread::scope(|scope|{
    let lease=l.clone();let lost_ref=&lost;
    let heartbeat=scope.spawn(move||{
      let Ok(mut db)=Scheduler::reopen(&self.db())else{lost_ref.store(true,Ordering::SeqCst);return};
      loop{match done_rx.recv_timeout(Duration::from_secs((self.config.ttl/2).max(1) as u64)){
       Ok(())|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
       Err(mpsc::RecvTimeoutError::Timeout)=>{
        let Ok(now)=Self::clock(base,start)else{lost_ref.store(true,Ordering::SeqCst);break};
        if !matches!(db.renew(&lease,now,self.config.ttl),Ok(true)){lost_ref.store(true,Ordering::SeqCst);break}
       }
      }}
    });
    observed_start=Some(Self::ms(start));
    let result=dispatcher.dispatch(&self.config.doc,&request);
    observed_end=Some(Self::ms(start));let _=done_tx.send(());
    if heartbeat.join().is_err(){lost.store(true,Ordering::SeqCst)}
    result
   });
   if lost.load(Ordering::SeqCst){return Ok(mk("LEASE_LOST",observed_start,observed_end))}
   // If dispatch reports an error but exact terminal persisted, reconcile it;
   // otherwise uncertainty stays held. Never call dispatch a second time.
   match dispatch_result{
    Ok(receipt)=>receipt,
    Err(_)=>match dispatcher.receipt(&request.id){Ok(Some(r))=>r,_=>return Err(Error::Storage)}
   }
  };
  let readback=dispatcher.receipt(&request.id)?;
  if !exact_receipt(&request,&receipt)||readback.as_ref()!=Some(&receipt){return Err(Error::Storage)}
  let status=if receipt.status=="completed"{Completion::Verified}else{Completion::Failed};
  let encoded=serde_json::to_string(&receipt).map_err(|_|Error::Storage)?;
  if !s.complete_with_checkpoint(&l,Self::clock(base,start)?,status,&encoded,"DISPATCH_RECEIPT",&request.fingerprint,REG)?{
   return Ok(mk("LEASE_LOST",observed_start,observed_end))
  }
  Ok(mk(if status==Completion::Verified{"VERIFIED"}else{"FAILED"},observed_start,observed_end))
 }
}
