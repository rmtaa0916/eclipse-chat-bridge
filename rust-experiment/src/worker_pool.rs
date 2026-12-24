//! Native, offline agentic pool for explicitly submitted background fixtures.
//! No commands, external devices, network, document intake, or authorization
//! escalation. This is not a production task execution boundary.
use crate::scheduler::{self,Admission,Capability,Completion,Deferred,Lane,Lease,ResourceSample,Scheduler,TaskInput};
use sha2::{Digest,Sha256};
use std::{path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,AtomicUsize,AtomicU64,Ordering}},thread,time::{Duration,Instant}};

const REGISTRY:&[Capability<'static>]=&[
 Capability{name:"fixture_read",lane:Lane::ReadOnly,authorized:true,available:true,idempotent:true,side_effects:false,requires_approval:false,estimated_mem_kib:65536},
 Capability{name:"fixture_effect",lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:262144},
];
static INSTANCE:AtomicU64=AtomicU64::new(1);
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Fixture{Success,FailOnce,FailAlways,Long,UncertainEffect}
impl Fixture{
 fn code(self)->&'static str{match self{Self::Success=>"success",Self::FailOnce=>"fail_once",Self::FailAlways=>"fail_always",Self::Long=>"long",Self::UncertainEffect=>"uncertain_effect"}}
 fn parse(s:&str)->Option<Self>{match s{"success"=>Some(Self::Success),"fail_once"=>Some(Self::FailOnce),"fail_always"=>Some(Self::FailAlways),"long"=>Some(Self::Long),"uncertain_effect"=>Some(Self::UncertainEffect),_=>None}}
 fn lane(self)->Lane{if self==Self::UncertainEffect{Lane::Lightweight}else{Lane::ReadOnly}}
 fn capability(self)->&'static str{if self==Self::UncertainEffect{"fixture_effect"}else{"fixture_read"}}
}
#[derive(Debug,Clone,Copy)]
pub struct BackgroundTask<'a>{pub objective:&'a str,pub id:&'a str,pub fixture:Fixture,pub dependencies:&'a [&'a str],pub resources:&'a [&'a str],pub priority:i64,pub background:bool,pub retry:bool,pub max_attempts:i64,pub now:i64}
#[derive(Debug,Clone)]
pub struct PoolConfig{objective:String,max_workers:usize,max_dispatches:usize,lease_seconds:i64,timeout:Duration}
impl PoolConfig{
 pub fn new(objective:&str,max_workers:usize,max_dispatches:usize,lease_seconds:i64,timeout:Duration)->scheduler::Result<Self>{
  if objective.is_empty()||objective.len()>256||objective.chars().any(char::is_control)||
   !(1..=4).contains(&max_workers)||!(1..=128).contains(&max_dispatches)||
   !(2..=120).contains(&lease_seconds)||timeout.is_zero()||timeout>Duration::from_secs(10){return Err(rusqlite::Error::InvalidQuery)}
  Ok(Self{objective:objective.into(),max_workers,max_dispatches,lease_seconds,timeout})
 }
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Step{Pending,Verified,Failed,Uncertain}
// Sealed: external callers cannot plug arbitrary command/network code into
// this pool. The injectable implementation below uses only fixed fixtures.
mod sealed{pub trait Sealed{}}
pub trait BoundedExecutor:sealed::Sealed+Send+Sync{
 fn start(&self);
 fn step(&self,fixture:Fixture,attempt:i64,elapsed:Duration)->Step;
 fn end(&self);
}
#[derive(Default)]
pub struct SyntheticExecutor{active:AtomicUsize,peak:AtomicUsize,starts:AtomicUsize}
impl SyntheticExecutor{pub fn peak(&self)->usize{self.peak.load(Ordering::SeqCst)}pub fn starts(&self)->usize{self.starts.load(Ordering::SeqCst)}}
impl sealed::Sealed for SyntheticExecutor{}
impl BoundedExecutor for SyntheticExecutor{
 fn start(&self){let n=self.active.fetch_add(1,Ordering::SeqCst)+1;self.peak.fetch_max(n,Ordering::SeqCst);self.starts.fetch_add(1,Ordering::SeqCst);}
 fn step(&self,f:Fixture,a:i64,e:Duration)->Step{
  let delay=if f==Fixture::Long{Duration::from_millis(2250)}else{Duration::from_millis(35)};
  if e<delay{return Step::Pending}
  match f{Fixture::Success|Fixture::Long=>Step::Verified,Fixture::FailOnce if a>1=>Step::Verified,Fixture::FailOnce|Fixture::FailAlways=>Step::Failed,Fixture::UncertainEffect=>Step::Uncertain}
 }
 fn end(&self){self.active.fetch_sub(1,Ordering::SeqCst);}
}
struct Active<'a,E:BoundedExecutor>(&'a E);
impl<'a,E:BoundedExecutor> Active<'a,E>{fn new(e:&'a E)->Self{e.start();Self(e)}}
impl<E:BoundedExecutor> Drop for Active<'_,E>{fn drop(&mut self){self.0.end();}}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct WorkerResult{pub id:String,pub attempt:i64,pub disposition:&'static str}
#[derive(Debug,Default)]
pub struct TickReport{pub recovered:usize,pub claimed:usize,pub outcomes:Vec<WorkerResult>,pub deferred:Vec<Deferred>}
pub struct WorkerPool<E:BoundedExecutor>{db:PathBuf,config:PoolConfig,executor:Arc<E>,instance:u64}
impl<E:BoundedExecutor> WorkerPool<E>{
 pub fn create(path:&Path,config:PoolConfig,global_slots:i64,executor:Arc<E>)->scheduler::Result<Self>{
  Scheduler::create(path,global_slots)?;
  Self::reopen(path,config,executor)
 }
 pub fn reopen(path:&Path,config:PoolConfig,executor:Arc<E>)->scheduler::Result<Self>{
  Scheduler::reopen(path)?;
  Ok(Self{db:path.into(),config,executor,instance:INSTANCE.fetch_add(1,Ordering::SeqCst)})
 }
 pub fn submit(&self,t:BackgroundTask<'_>)->scheduler::Result<Admission>{
  if t.objective!=self.config.objective||!t.background||(t.retry&&t.fixture==Fixture::UncertainEffect){return Err(rusqlite::Error::InvalidQuery)}
  // Identity binds local fixture code. Task metadata and dependency/resource
  // sets are separately immutable under Scheduler's duplicate check.
  let payload=t.fixture.code();
  let fingerprint=format!("{:x}",Sha256::digest(payload.as_bytes()));
  Scheduler::reopen(&self.db)?.enqueue(TaskInput{
   objective:t.objective,id:t.id,fingerprint:&fingerprint,payload,lane:t.fixture.lane(),capability:t.fixture.capability(),
   dependencies:t.dependencies,resources:t.resources,priority:t.priority,retry_allowed:t.retry,max_attempts:t.max_attempts,now:t.now})
 }
 pub fn cancel_queued(&self,id:&str,now:i64)->scheduler::Result<bool>{Scheduler::reopen(&self.db)?.cancel_queued(&self.config.objective,id,now)}
 pub fn status(&self,id:&str)->scheduler::Result<Option<String>>{Scheduler::reopen(&self.db)?.status(&self.config.objective,id)}
 pub fn terminal_receipt(&self,id:&str)->scheduler::Result<Option<(String,Option<String>)>>{Scheduler::reopen(&self.db)?.terminal_receipt(&self.config.objective,id)}
 fn current(base:i64,tick_start:Instant)->scheduler::Result<i64>{base.checked_add(tick_start.elapsed().as_secs() as i64).ok_or(rusqlite::Error::InvalidQuery)}
 /// Runs bounded waves of background work; can be invoked by a supervisor but
 /// is not a daemon. Stop flag halts future admission and cooperatively ends
 /// a running synthetic fixture with uncertain HOLD. Resource metrics and
 /// epoch are supplied by trusted caller; clock advances monotonically in tick.
 pub fn tick(&self,now:i64,metrics:ResourceSample,stop:&AtomicBool)->scheduler::Result<TickReport>{
  let started=Instant::now();let mut scheduler=Scheduler::reopen(&self.db)?;
  let mut report=TickReport{recovered:scheduler.recover_expired_for_objective(&self.config.objective,now,REGISTRY)?,..TickReport::default()};
  while report.claimed<self.config.max_dispatches&&!stop.load(Ordering::SeqCst){
   let mut leases=vec![];let n=self.config.max_workers.min(self.config.max_dispatches-report.claimed);
   for idx in 0..n{
    if stop.load(Ordering::SeqCst){break}
    let worker=format!("fixture-pool-{}-{}-{}-{}",std::process::id(),self.instance,report.claimed,idx);
    let d=scheduler.claim_for_objective(&self.config.objective,&worker,Self::current(now,started)?,self.config.lease_seconds,metrics,REGISTRY)?;
    report.deferred=d.deferred;
    if let Some(lease)=d.lease{leases.push(lease)}else{break}
   }
   if leases.is_empty(){break}
   report.claimed+=leases.len();
   // Scoped workers cannot detach. One completion error fails closed: other
   // workers finish their fixed fixtures, any uncommitted lease is recovered
   // cautiously on a later tick rather than executing it again here.
   let results=thread::scope(|scope|{
    let mut handles=vec![];
    for lease in leases{
     let backup=lease.clone();
     handles.push((backup,scope.spawn(move||self.run_one(lease,now,started,stop))));
    }
    handles.into_iter().map(|(lease,h)|(lease,h.join())).collect::<Vec<_>>()
   });
   for (lease,result) in results{
    match result{
     Ok(Ok(r))=>report.outcomes.push(r),
     Ok(Err(_))|Err(_)=>{
      // A panic or DB failure cannot establish verified completion.
      let _=scheduler.complete(&lease,Self::current(now,started)?,Completion::Uncertain,"{\"status\":\"worker_interrupted\"}",REGISTRY)?;
      report.outcomes.push(WorkerResult{id:lease.id,attempt:lease.attempt,disposition:"WORKER_INTERRUPTED"});
     }
    }
   }
  }
  Ok(report)
 }
 fn run_one(&self,l:Lease,base:i64,tick_start:Instant,stop:&AtomicBool)->scheduler::Result<WorkerResult>{
  let mut s=Scheduler::reopen(&self.db)?;
  let result=|disposition|WorkerResult{id:l.id.clone(),attempt:l.attempt,disposition};
  let n=Self::current(base,tick_start)?;
  // Reject non-local or malformed jobs even if another internal component
  // erroneously placed such a job in this scheduler. No external payload run.
  let fixture=Fixture::parse(&l.payload).filter(|f|f.capability()==l.capability&&f.lane()==l.lane&&l.objective==self.config.objective);
  let Some(fixture)=fixture else{
   s.complete(&l,n,Completion::Uncertain,"{\"status\":\"invalid_fixture\"}",REGISTRY)?;
   return Ok(result("REJECTED_FIXTURE"))
  };
  if !s.checkpoint(&l,n,"STARTED","synthetic_fixture")?{return Ok(result("LEASE_LOST"))}
  let _active=Active::new(&*self.executor);
  let start=Instant::now();let mut last_renew=n;
  let renew_every=(self.config.lease_seconds/2).max(1);
  loop{
   let now=Self::current(base,tick_start)?;
   if stop.load(Ordering::SeqCst)||start.elapsed()>=self.config.timeout{
    let disposition=if stop.load(Ordering::SeqCst){"CANCELLED_IN_FLIGHT"}else{"TIMEOUT"};
    if !s.complete(&l,now,Completion::Uncertain,&format!("{{\"status\":\"{disposition}\"}}"),REGISTRY)?{
      return Ok(result("LEASE_LOST"))
    }return Ok(result(disposition))
   }
   if now-last_renew>=renew_every{
    if !s.renew(&l,now,self.config.lease_seconds)?{return Ok(result("LEASE_LOST"))}
    last_renew=now;
   }
   let (completion,disposition)=match self.executor.step(fixture,l.attempt,start.elapsed()){
    Step::Pending=>{thread::sleep(Duration::from_millis(10));continue}
    Step::Verified=>(Completion::Verified,"VERIFIED"),
    Step::Failed=>(Completion::Failed,"FAILED_ATTEMPT"),
    Step::Uncertain=>(Completion::Uncertain,"UNCERTAIN_HOLD"),
   };
   if !s.complete_with_checkpoint(&l,now,completion,&format!("{{\"status\":\"{disposition}\",\"fixture\":\"{}\"}}",fixture.code()),"RESULT",disposition,REGISTRY)?{return Ok(result("LEASE_LOST"))}
   return Ok(result(disposition))
  }
 }
}
