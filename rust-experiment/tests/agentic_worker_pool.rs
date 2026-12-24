use eclipse_bridge_rust_experiment::{scheduler::*,worker_pool::*};
use std::{path::PathBuf,sync::{Arc,atomic::{AtomicBool,Ordering}},time::{SystemTime,UNIX_EPOCH,Duration,Instant}};
const METRICS:ResourceSample=ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:10};
const REG:&[Capability<'static>]=&[Capability{name:"fixture_read",lane:Lane::ReadOnly,authorized:true,available:true,idempotent:true,side_effects:false,requires_approval:false,estimated_mem_kib:65536},Capability{name:"fixture_effect",lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:262144}];
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("rust-pool-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));std::fs::create_dir(&p).unwrap();Self(p)}fn db(&self)->PathBuf{self.0.join("scheduler.sqlite")}}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn task<'a>(id:&'a str,f:Fixture,deps:&'a [&'a str])->BackgroundTask<'a>{
 BackgroundTask{objective:"local",id,fixture:f,dependencies:deps,resources:&[],priority:0,background:true,retry:false,max_attempts:2,now:0}
}
fn cfg(max:usize,lease:i64,timeout:Duration)->PoolConfig{PoolConfig::new("local",4,max,lease,timeout).unwrap()}
fn executor()->Arc<SyntheticExecutor>{Arc::new(SyntheticExecutor::default())}
#[test]
fn dag_36_background_jobs_parallel_and_terminal_receipts(){
 let t=Temp::new();let e=executor();let p=WorkerPool::create(&t.db(),cfg(64,5,Duration::from_secs(5)),4,e.clone()).unwrap();
 let ids:Vec<_>=(0..36).map(|i|format!("job-{i:02}")).collect();
 for (i,id) in ids.iter().enumerate(){let deps=if i>=4{vec![ids[i-4].as_str()]}else{vec![]};assert_eq!(p.submit(task(id,Fixture::Success,&deps)).unwrap(),Admission::Inserted);}
 let report=p.tick(0,METRICS,&AtomicBool::new(false)).unwrap();
 assert_eq!(report.claimed,36);assert_eq!(report.outcomes.len(),36);assert_eq!(e.starts(),36);assert!(e.peak()>=2&&e.peak()<=3);
 let db=Scheduler::reopen(&t.db()).unwrap();
 for (i,id) in ids.iter().enumerate(){assert_eq!(p.status(id).unwrap().as_deref(),Some("VERIFIED"));let (status,receipt)=p.terminal_receipt(id).unwrap().unwrap();assert_eq!(status,"VERIFIED");assert!(receipt.unwrap().contains("success"));
  let checkpoints=db.checkpoints("local",id).unwrap();assert_eq!(checkpoints.len(),2);assert_eq!(checkpoints[1].1,"RESULT");
  if i>=4{let parent=report.outcomes.iter().position(|r|r.id==ids[i-4]).unwrap();let child=report.outcomes.iter().position(|r|r.id==*id).unwrap();assert!(parent<child);}
 }
 assert_eq!(p.tick(2,METRICS,&AtomicBool::new(false)).unwrap().claimed,0);
}
#[test]
fn local_scope_background_only_fairness_and_resource_admission(){
 let t=Temp::new();let p=WorkerPool::create(&t.db(),cfg(1,5,Duration::from_secs(5)),4,executor()).unwrap();
 assert!(p.submit(BackgroundTask{background:false,..task("foreground",Fixture::Success,&[])}).is_err());
 assert!(p.submit(BackgroundTask{objective:"other",..task("foreign",Fixture::Success,&[])}).is_err());
 assert!(p.submit(BackgroundTask{retry:true,..task("effect",Fixture::UncertainEffect,&[])}).is_err());
 let mut s=Scheduler::reopen(&t.db()).unwrap();s.enqueue(TaskInput{objective:"other",id:"direct",fingerprint:"fp",payload:"success",lane:Lane::ReadOnly,capability:"fixture_read",dependencies:&[],resources:&[],priority:100,retry_allowed:false,max_attempts:1,now:0}).unwrap();
 p.submit(BackgroundTask{priority:-10,..task("old",Fixture::Success,&[])}).unwrap();
 p.submit(BackgroundTask{priority:10,now:900,..task("new",Fixture::Success,&[])}).unwrap();
 let low=ResourceSample{available_kib:1,cpu_load_per_cpu_milli:0};
 assert_eq!(p.tick(900,low,&AtomicBool::new(false)).unwrap().claimed,0);
 let result=p.tick(900,METRICS,&AtomicBool::new(false)).unwrap();assert_eq!(result.outcomes[0].id,"old");
 assert_eq!(s.status("other","direct").unwrap().as_deref(),Some("QUEUED"));
 assert_eq!(p.cancel_queued("new",901).unwrap(),true);assert_eq!(p.status("new").unwrap().as_deref(),Some("CANCELLED"));
 assert_eq!(p.tick(902,METRICS,&AtomicBool::new(false)).unwrap().claimed,0);
}
#[test]
fn retry_checkpoint_and_restart_no_duplicate_terminal_execution(){
 let t=Temp::new();let e=executor();let config=cfg(10,5,Duration::from_secs(5));
 let p=WorkerPool::create(&t.db(),config.clone(),4,e.clone()).unwrap();
 let retry=BackgroundTask{retry:true,..task("retry",Fixture::FailOnce,&[])};
 assert_eq!(p.submit(retry).unwrap(),Admission::Inserted);assert_eq!(p.submit(retry).unwrap(),Admission::Duplicate);
 p.submit(BackgroundTask{retry:true,..task("fail",Fixture::FailAlways,&[])}).unwrap();
 let report=p.tick(0,METRICS,&AtomicBool::new(false)).unwrap();assert_eq!(report.claimed,4);
 assert_eq!(p.status("retry").unwrap().as_deref(),Some("VERIFIED"));assert_eq!(p.status("fail").unwrap().as_deref(),Some("FAILED"));
 let s=Scheduler::reopen(&t.db()).unwrap();let history=s.checkpoints("local","retry").unwrap();
 assert_eq!(history.iter().map(|(a,n,_)|(*a,n.as_str())).collect::<Vec<_>>(),vec![(1,"STARTED"),(1,"RESULT"),(2,"STARTED"),(2,"RESULT")]);
 assert_eq!(history[1].2,"FAILED_ATTEMPT");assert_eq!(history[3].2,"VERIFIED");drop(p);
 let p=WorkerPool::reopen(&t.db(),config,e.clone()).unwrap();
 assert_eq!(p.tick(10,METRICS,&AtomicBool::new(false)).unwrap().claimed,0);assert_eq!(e.starts(),4);
}
#[test]
fn lease_renewal_during_long_fixture_and_atomic_terminal_checkpoint(){
 let t=Temp::new();let p=WorkerPool::create(&t.db(),cfg(1,2,Duration::from_secs(5)),4,executor()).unwrap();
 p.submit(task("long",Fixture::Long,&[])).unwrap();let start=Instant::now();
 let r=p.tick(0,METRICS,&AtomicBool::new(false)).unwrap();assert!(start.elapsed()>=Duration::from_secs(2));
 assert_eq!(r.outcomes[0].disposition,"VERIFIED");
 let s=Scheduler::reopen(&t.db()).unwrap();
 assert!(s.events("local","long").unwrap().iter().filter(|(_,e,_)|e=="RENEWED").count()>=2);
 assert_eq!(s.checkpoints("local","long").unwrap()[1].2,"VERIFIED");
 assert_eq!(p.terminal_receipt("long").unwrap().unwrap().0,"VERIFIED");
}
#[test]
fn unknown_interrupted_hold_stale_fencing_and_scope_recovery(){
 let t=Temp::new();let config=cfg(8,3,Duration::from_secs(5));let e=executor();
 let p=WorkerPool::create(&t.db(),config.clone(),4,e.clone()).unwrap();
 p.submit(BackgroundTask{resources:&["shared"],..task("uncertain",Fixture::UncertainEffect,&[])}).unwrap();
 p.submit(BackgroundTask{resources:&["shared"],..task("would_conflict",Fixture::Success,&[])}).unwrap();
 let mut s=Scheduler::reopen(&t.db()).unwrap();let lease=s.claim_for_objective("local","crashed",0,3,METRICS,REG).unwrap().lease.unwrap();
 assert_eq!(lease.id,"uncertain");assert!(s.checkpoint(&lease,1,"STARTED","fixture").unwrap());drop(s);drop(p);
 let p=WorkerPool::reopen(&t.db(),config,e.clone()).unwrap();let report=p.tick(4,METRICS,&AtomicBool::new(false)).unwrap();
 assert_eq!(report.recovered,1);assert_eq!(report.claimed,0);assert_eq!(e.starts(),0);
 assert_eq!(p.status("uncertain").unwrap().as_deref(),Some("BLOCKED"));assert_eq!(p.status("would_conflict").unwrap().as_deref(),Some("QUEUED"));
 let mut s=Scheduler::reopen(&t.db()).unwrap();assert_eq!(s.usage().unwrap().held,1);
 assert!(!s.checkpoint(&lease,5,"stale","bad").unwrap());
 assert!(!s.complete_with_checkpoint(&lease,5,Completion::Verified,"stale","RESULT","verified",REG).unwrap());
 assert_eq!(p.terminal_receipt("uncertain").unwrap(),Some(("BLOCKED".into(),None)));
}
#[test]
fn timeout_and_cooperative_stop_do_not_replay_running_work(){
 let t=Temp::new();let e=executor();let p=WorkerPool::create(&t.db(),cfg(1,3,Duration::from_millis(80)),4,e.clone()).unwrap();
 p.submit(BackgroundTask{retry:true,..task("timeout",Fixture::Long,&[])}).unwrap();
 let r=p.tick(0,METRICS,&AtomicBool::new(false)).unwrap();assert_eq!(r.outcomes[0].disposition,"TIMEOUT");assert_eq!(p.status("timeout").unwrap().as_deref(),Some("BLOCKED"));
 assert_eq!(p.tick(4,METRICS,&AtomicBool::new(false)).unwrap().claimed,0);assert_eq!(e.starts(),1);
 let t2=Temp::new();let e2=executor();let p2=WorkerPool::create(&t2.db(),cfg(1,3,Duration::from_secs(5)),4,e2.clone()).unwrap();
 p2.submit(task("long",Fixture::Long,&[])).unwrap();let stop=AtomicBool::new(false);
 std::thread::scope(|scope|{let h=scope.spawn(||p2.tick(0,METRICS,&stop).unwrap());let start=Instant::now();while e2.starts()==0{assert!(start.elapsed()<Duration::from_secs(3));std::thread::sleep(Duration::from_millis(5));}
 stop.store(true,Ordering::SeqCst);let r=h.join().unwrap();assert_eq!(r.outcomes[0].disposition,"CANCELLED_IN_FLIGHT");});
 assert_eq!(p2.status("long").unwrap().as_deref(),Some("BLOCKED"));assert_eq!(p2.tick(5,METRICS,&AtomicBool::new(false)).unwrap().claimed,0);
}
#[test]
fn objective_scoped_recovery_and_atomic_result_conflict(){
 let t=Temp::new();let p=WorkerPool::create(&t.db(),cfg(4,3,Duration::from_secs(5)),4,executor()).unwrap();
 let mut s=Scheduler::reopen(&t.db()).unwrap();
 s.enqueue(TaskInput{objective:"other",id:"foreign_running",fingerprint:"fp",payload:"uncertain_effect",lane:Lane::Lightweight,capability:"fixture_effect",dependencies:&[],resources:&[],priority:100,retry_allowed:false,max_attempts:1,now:0}).unwrap();
 let foreign=s.claim_for_objective("other","foreign-worker",0,3,METRICS,REG).unwrap().lease.unwrap();
 let report=p.tick(4,METRICS,&AtomicBool::new(false)).unwrap();assert_eq!(report.recovered,0);
 assert_eq!(s.status("other","foreign_running").unwrap().as_deref(),Some("RUNNING"));
 assert!(!s.complete(&foreign,4,Completion::Verified,"stale",REG).unwrap());
 p.submit(task("atomic",Fixture::Success,&[])).unwrap();
 let l=s.claim_for_objective("local","worker",4,10,METRICS,REG).unwrap().lease.unwrap();
 assert!(s.checkpoint(&l,5,"RESULT","existing").unwrap());
 assert!(!s.complete_with_checkpoint(&l,5,Completion::Verified,"contradictory","RESULT","changed",REG).unwrap());
 assert_eq!(s.status("local","atomic").unwrap().as_deref(),Some("RUNNING"));
 assert!(s.terminal_receipt("local","atomic").unwrap().is_none());
 assert!(s.complete_with_checkpoint(&l,5,Completion::Verified,"matched","RESULT","existing",REG).unwrap());
 assert_eq!(s.terminal_receipt("local","atomic").unwrap(),Some(("VERIFIED".into(),Some("matched".into()))));
}
