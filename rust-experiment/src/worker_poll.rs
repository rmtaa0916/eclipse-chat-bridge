//! Monotonic cadence for the live worker. This module schedules inspection only.
//! It cannot authorize, claim, execute, or replay a request.
use std::time::Duration;
const NORMAL:Duration=Duration::from_secs(4);
const ACTIVE:Duration=Duration::from_secs(3);
const QUIET:Duration=Duration::from_secs(10);
const QUIET_AFTER:Duration=Duration::from_secs(600);
const ACTIVE_FOR:Duration=Duration::from_secs(60);
const LOCAL_IDLE:Duration=Duration::from_secs(5);
const MIN_SLEEP:Duration=Duration::from_millis(250);

#[derive(Debug)]
pub struct WorkerPoll {
    next:Duration,
    last_start:Duration,
    last_activity:Duration,
    failed:u8,
    active:bool,
}
impl WorkerPoll {
    pub fn new()->Self{Self{next:Duration::ZERO,last_start:Duration::ZERO,last_activity:Duration::ZERO,failed:0,active:false}}
    pub fn due(&self,now:Duration)->bool{now>=self.next}
    pub fn started(&mut self,now:Duration){self.last_start=now;}
    fn interval(&self,now:Duration)->Duration{
        let age=now.saturating_sub(self.last_activity);
        if self.active && age<ACTIVE_FOR {ACTIVE}
        else if age>=QUIET_AFTER {QUIET}
        else {NORMAL}
    }
    /// Enforce a minimum gap between poll starts, even when a run finishes quickly.
    /// Failed intake uses capped exponential backoff measured *after* the failure.
    pub fn finished(&mut self,now:Duration,ok:bool){
        if ok{
            self.failed=0;
            self.next=self.last_start.saturating_add(self.interval(now));
        }else{
            self.failed=self.failed.saturating_add(1);
            self.next=now.saturating_add(Duration::from_secs((4u64<<self.failed.min(4)).min(60)));
        }
    }
    /// Once a confirmed receipt has arrived, drain pending work without the old
    /// unconditional five-second wait. Never override failure backoff.
    pub fn delivered(&mut self,now:Duration){
        self.last_activity=now;self.active=true;
        if self.failed==0 {self.next=self.next.min(self.last_start.saturating_add(ACTIVE));}
    }
    pub fn sleep(&self,now:Duration,intake_enabled:bool,confirmed:bool,remote_failures:u8,cycle_elapsed:Duration)->Duration{
        if remote_failures!=0{return Duration::from_secs(5u64<<remote_failures.min(3));}
        if confirmed{return ACTIVE.saturating_sub(cycle_elapsed).max(MIN_SLEEP);}
        if !intake_enabled{return LOCAL_IDLE;}
        self.next.saturating_sub(now).min(LOCAL_IDLE).max(MIN_SLEEP)
    }
}
/// Give each new live direct proposal up to three immediate native cycles
/// before another Docs poll; no unbounded preference or authorization.
#[derive(Default)]
pub struct DirectPriority{hint:Option<(u64,u64)>,remaining:u8}
impl DirectPriority{
 pub fn prefer(&mut self,hint:Option<(u64,u64)>)->bool{
  if hint.is_none(){self.hint=None;self.remaining=0;return false}
  if hint!=self.hint{self.hint=hint;self.remaining=3;}
  if self.remaining==0{return false}
  self.remaining-=1;true
 }
 pub fn newly_arrived(baseline:Option<(u64,u64)>,current:Option<(u64,u64)>)->bool{current.is_some()&&current!=baseline}
}
impl Default for WorkerPoll{fn default()->Self{Self::new()}}

#[cfg(test)]
mod tests{
 use super::*;
 fn s(n:u64)->Duration{Duration::from_secs(n)}
 #[test]fn bounded_direct_priority_and_new_arrival_yield(){
  let mut d=DirectPriority::default();assert!(!d.prefer(None));let a=Some((3,100));let b=Some((4,110));
  assert!(d.prefer(a));assert!(d.prefer(a));assert!(d.prefer(a));assert!(!d.prefer(a));
  assert!(!DirectPriority::newly_arrived(a,a));assert!(DirectPriority::newly_arrived(a,b));assert!(!DirectPriority::newly_arrived(a,None));
  assert!(d.prefer(b));assert!(!d.prefer(None));assert!(d.prefer(b));
 }
 #[test]fn ordinary_idle_is_four_seconds_and_long_idle_ten(){
  let mut p=WorkerPoll::new();assert!(p.due(s(0)));p.started(s(0));p.finished(s(1),true);
  assert!(!p.due(s(3)));assert!(p.due(s(4)));assert_eq!(p.sleep(s(1),true,false,0,Duration::ZERO),s(3));
  p.started(s(599));p.finished(s(599),true);assert!(p.due(s(603)));
  p.started(s(603));p.finished(s(603),true);assert!(!p.due(s(612)));assert!(p.due(s(613)));
 }
 #[test]fn drain_success_is_fast_but_poll_starts_at_least_three_seconds_apart(){
  let mut p=WorkerPoll::new();p.started(s(0));p.finished(s(1),true);p.delivered(s(1));
  assert_eq!(p.sleep(s(1),true,true,0,s(3)),MIN_SLEEP);assert!(!p.due(s(2)));assert!(p.due(s(3)));assert_eq!(p.sleep(s(1),false,true,0,s(1)),s(2));
  p.started(s(3));p.finished(s(12),true);p.delivered(s(12));assert!(p.due(s(12)));
  p.started(s(12));p.finished(s(12),true);assert!(!p.due(s(14)));
 }
 #[test]fn failed_intake_cannot_be_accelerated_by_delivery(){
  let mut p=WorkerPoll::new();p.started(s(0));p.finished(s(1),false);p.delivered(s(2));
  assert!(!p.due(s(8)));assert!(p.due(s(9)));
  for (start,end,next) in [(9,10,26),(26,27,59),(59,60,120),(120,121,181)]{
   p.started(s(start));p.finished(s(end),false);assert!(!p.due(s(next-1)));assert!(p.due(s(next)));
  }
  p.started(s(181));p.finished(s(181),true);assert!(p.due(s(185)));
  assert_eq!(p.sleep(s(181),true,true,1,Duration::ZERO),s(10));
 }
 #[test]fn poll_budget_and_previous_intake_delay(){
  // A two-provider metadata scan is at most two reads in unchanged idle.
  // Changed docs may require an additional body read per provider.
  // Successful active intake starts no more often than every three seconds.
  assert_eq!(60/NORMAL.as_secs()*2,30);
  assert_eq!(60/QUIET.as_secs()*2,12);
  assert_eq!(60/ACTIVE.as_secs()*4,80);
  assert!(NORMAL<s(10));assert!(ACTIVE<NORMAL);
 }
}

// Only the live worker writes this bounded, owner-private journal. No request ID,
// document ID, URL, command, exact payload or credentials are accepted.
#[cfg(target_os="linux")]
pub mod timing_log {
 use std::{fs::{File,OpenOptions}, io::{self,Write},os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
 use super::Duration;
 use crate::production_controller::CycleTiming;
 const LIMIT:u64=128*1024;
 /// Private bounded aggregate evidence only; no request IDs, paths, contents,
 /// credentials, or approval proofs.
 #[derive(Default,serde::Serialize)]
 pub struct DocsIntakeDiagnostic{
  pub provider:&'static str,
  pub candidates:crate::production_docs_read::CandidateDiagnostics,
  pub registry_available:bool,pub legacy_standing_available:bool,
  pub registered_attempted:u8,pub registered_not_granted:u8,pub registered_errors:u8,
  pub registered_granted:u8,
 }
 #[derive(serde::Serialize)]
 struct Event<'a>{schema:u8,unix_seconds:u64,outcome:&'static str,intake_ms:Option<u64>,metadata_reads:u8,body_reads:u8,cycle:&'a CycleTiming,
  #[serde(skip_serializing_if="docs_intake_empty")] docs_intake:&'a [DocsIntakeDiagnostic]}
 fn docs_intake_empty(v:&&[DocsIntakeDiagnostic])->bool{v.is_empty()}
 pub struct TimingLog(File);
 impl TimingLog {
  pub fn open(root:&Path)->io::Result<Self>{
   // Reuse the production controller's private canonical root validation.
   crate::production_controller::WorkerPaths::under(root).map_err(|_|io::Error::new(io::ErrorKind::PermissionDenied,"timing root refused"))?;
   let f=OpenOptions::new().create(true).append(true).mode(0o600)
      .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(root.join("worker-timing.jsonl"))?;
   Self::check(&f)?;Ok(Self(f))
  }
  fn check(f:&File)->io::Result<()> {
   let m=f.metadata()?;
   if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{
    return Err(io::Error::new(io::ErrorKind::PermissionDenied,"timing log refused"));
   }
   Ok(())
  }
  pub fn record(&mut self,unix_seconds:u64,outcome:&'static str,intake:Option<Duration>,metadata_reads:u8,body_reads:u8,cycle:&CycleTiming)->io::Result<()>{
   self.record_with_docs(unix_seconds,outcome,intake,metadata_reads,body_reads,cycle,&[])
  }
  pub fn record_with_docs(&mut self,unix_seconds:u64,outcome:&'static str,intake:Option<Duration>,metadata_reads:u8,body_reads:u8,cycle:&CycleTiming,docs_intake:&[DocsIntakeDiagnostic])->io::Result<()>{
   Self::check(&self.0)?;
   if docs_intake.len()>2||docs_intake.iter().any(|d|!matches!(d.provider,"chatgpt"|"gemini")){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Docs diagnostic bounds refused"))}
   let mut data=serde_json::to_vec(&Event{schema:1,unix_seconds,outcome,intake_ms:intake.map(|t|t.as_millis().min(u64::MAX as u128) as u64),metadata_reads,body_reads,cycle,docs_intake}).map_err(io::Error::other)?;
   data.push(b'\n');
   // One writer, max 128 KiB; timing history is not an execution journal.
   if self.0.metadata()?.len().saturating_add(data.len() as u64)>LIMIT{self.0.set_len(0)?;}
   self.0.write_all(&data)
  }
 }
}

#[cfg(all(test,target_os="linux"))]
mod timing_tests {
 use super::timing_log::TimingLog;
 use crate::production_controller::CycleTiming;
 use std::{fs,os::unix::fs::{DirBuilderExt,symlink}};
 #[test]fn private_timing_rejects_symlinks_and_limits_size(){
  let mut random=[0u8;8];getrandom::getrandom(&mut random).unwrap();
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-background-worker-timing-test-{}",u64::from_ne_bytes(random)));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Cleanup(std::path::PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
  let _cleanup=Cleanup(root.clone());
  let target=root.join("target");fs::write(&target,"unchanged").unwrap();
  let path=root.join("worker-timing.jsonl");symlink(&target,&path).unwrap();assert!(TimingLog::open(&root).is_err());fs::remove_file(&path).unwrap();
  let mut log=TimingLog::open(&root).unwrap();
  let cycle=CycleTiming::default();
  for i in 0..900 {log.record(i,"delivered",Some(std::time::Duration::from_millis(12)),1,1,&cycle).unwrap();}
  assert!(fs::metadata(&path).unwrap().len()<=128*1024);
  assert_eq!(fs::read_to_string(&target).unwrap(),"unchanged");
  for line in fs::read_to_string(path).unwrap().lines(){
   let v:serde_json::Value=serde_json::from_str(line).unwrap();
   assert_eq!(v["outcome"],"delivered");assert_eq!(v["intake_ms"],12);
  }
 }
}
