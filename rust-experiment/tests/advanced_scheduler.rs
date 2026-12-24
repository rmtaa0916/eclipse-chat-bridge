use eclipse_bridge_rust_experiment::scheduler::*;
use std::{path::PathBuf,sync::{Arc,Barrier},time::{SystemTime,UNIX_EPOCH,Duration,Instant}};
const READ:Capability<'static>=Capability{name:"read",lane:Lane::ReadOnly,authorized:true,available:true,idempotent:true,side_effects:false,requires_approval:false,estimated_mem_kib:65536};
const WRITE:Capability<'static>=Capability{name:"write",lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:262144};
const HEAVY:Capability<'static>=Capability{name:"heavy",lane:Lane::Heavy,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:524288};
const REG:&[Capability<'static>]=&[READ,WRITE,HEAVY];
const METRIC:ResourceSample=ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:10};
fn input<'a>(id:&'a str,ds:&'a [&'a str],rs:&'a [&'a str])->TaskInput<'a>{TaskInput{objective:"test",id,fingerprint:"fixture",payload:"{}",lane:Lane::ReadOnly,capability:"read",dependencies:ds,resources:rs,priority:0,retry_allowed:true,max_attempts:2,now:0}}
fn pick(s:&mut Scheduler,w:&str,now:i64)->Option<Lease>{s.claim(w,now,10,METRIC,REG).unwrap().lease}
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("rust-scheduler-test-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));std::fs::create_dir(&p).unwrap();Self(p)}fn db(&self)->PathBuf{self.0.join("experiment.sqlite")}}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
#[test]fn dag_cross_objective_and_immutable_duplicate(){
 let mut s=Scheduler::memory(4).unwrap();
 assert_eq!(s.enqueue(input("child",&["parent"],&[])).unwrap(),Admission::Inserted);
 assert_eq!(s.enqueue(input("child",&["parent"],&[])).unwrap(),Admission::Duplicate);
 assert_eq!(s.enqueue(input("child",&[],&[])).unwrap(),Admission::Conflict);
 assert!(s.enqueue(input("parent",&["child"],&[])).is_err());
 s.enqueue(TaskInput{objective:"other",..input("parent",&[],&[])}).unwrap();
 let other=pick(&mut s,"w",0).unwrap();assert_eq!(other.objective,"other");
 assert!(s.complete(&other,1,Completion::Verified,"ok",REG).unwrap());
 assert!(pick(&mut s,"w",1).is_none());
 s.enqueue(input("parent",&[],&[])).unwrap();
 let parent=pick(&mut s,"w",2).unwrap();assert_eq!(parent.id,"parent");
 assert!(s.complete(&parent,3,Completion::Verified,"ok",REG).unwrap());
 assert_eq!(pick(&mut s,"w",4).unwrap().id,"child");
}
#[test]fn expired_retry_fenced_checkpoint_and_unknown_hold(){
 let tmp=Temp::new();let db=tmp.db();let mut s=Scheduler::create(&db,4).unwrap();
 s.enqueue(input("retry",&[],&["project"])).unwrap();
 let first=pick(&mut s,"w",0).unwrap();assert!(s.checkpoint(&first,1,"captured","v1").unwrap());
 assert!(s.checkpoint(&first,1,"captured","v1").unwrap());assert!(!s.checkpoint(&first,1,"captured","different").unwrap());
 assert!(s.renew(&first,5,10).unwrap());assert_eq!(s.recover_expired(10,REG).unwrap(),0);
 drop(s);let mut s=Scheduler::reopen(&db).unwrap();
 assert_eq!(s.recover_expired(15,REG).unwrap(),1);
 let second=pick(&mut s,"w",16).unwrap();assert_eq!(second.attempt,2);
 assert!(!s.renew(&first,17,10).unwrap());assert!(!s.checkpoint(&first,17,"stale","bad").unwrap());
 assert!(!s.complete(&first,17,Completion::Verified,"stale",REG).unwrap());
 assert!(s.complete(&second,17,Completion::Failed,"terminal failure",REG).unwrap());
 assert_eq!(s.status("test","retry").unwrap().as_deref(),Some("FAILED"));
 assert_eq!(s.checkpoints("test","retry").unwrap(),vec![(1,"captured".into(),"v1".into())]);
 assert_eq!(s.events("test","retry").unwrap().iter().map(|r|r.1.as_str()).collect::<Vec<_>>(),vec!["QUEUED","CLAIMED","CHECKPOINT","RENEWED","EXPIRED_RETRY","CLAIMED","FAILED"]);
 s.enqueue(TaskInput{lane:Lane::Lightweight,capability:"write",..input("uncertain",&[],&["project"])}).unwrap();
 let uncertain=pick(&mut s,"w",18).unwrap();assert_eq!(s.recover_expired(29,REG).unwrap(),1);
 assert_eq!(s.status("test","uncertain").unwrap().as_deref(),Some("BLOCKED"));assert_eq!(s.usage().unwrap().held,1);
 assert!(!s.complete(&uncertain,30,Completion::Verified,"late",REG).unwrap());
 assert!(!s.cancel_queued("test","uncertain",30).unwrap());
 s.enqueue(input("conflict",&[],&["project"])).unwrap();
 assert_eq!(s.claim("w",30,10,METRIC,REG).unwrap().deferred[0].reason,"RESOURCE_LOCKED");
}
#[test]fn governor_lanes_global_exclusivity_and_cancellation(){
 let mut s=Scheduler::memory(4).unwrap();
 for id in ["r1","r2","r3","r4"]{s.enqueue(input(id,&[],&[])).unwrap();}
 let mut active=vec![];for _ in 0..3{active.push(pick(&mut s,"w",0).unwrap())}
 assert_eq!(s.claim("x",0,10,METRIC,REG).unwrap().deferred[0].reason,"LANE_FULL");
 s.enqueue(TaskInput{lane:Lane::Heavy,capability:"heavy",..input("heavy",&[],&[])}).unwrap();
 let low=ResourceSample{available_kib:200000,cpu_load_per_cpu_milli:1};
 assert!(s.claim("w",0,10,low,REG).unwrap().deferred.iter().any(|r|r.reason=="MEMORY_PRESSURE"));
 let cpu=ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:1501};
 assert!(s.claim("w",0,10,cpu,REG).unwrap().deferred.iter().any(|r|r.reason=="CPU_PRESSURE"));
 let heavy=pick(&mut s,"w",0).unwrap();assert_eq!(heavy.id,"heavy");
 assert_eq!(s.claim("w",0,10,METRIC,REG).unwrap().deferred[0].reason,"GLOBAL_FULL");
 assert!(!s.cancel_queued("test","heavy",1).unwrap());assert!(s.cancel_queued("test","r4",1).unwrap());
 assert!(s.complete(&heavy,1,Completion::Verified,"ok",REG).unwrap());
 for l in active{assert!(s.complete(&l,1,Completion::Verified,"ok",REG).unwrap());}
 assert_eq!(s.usage().unwrap().active,0);assert!(pick(&mut s,"w",2).is_none());
}
#[test]fn aging_fairness_and_unapproved_capability_denied(){
 let mut s=Scheduler::memory(4).unwrap();s.enqueue(TaskInput{priority:-10,..input("old",&[],&[])}).unwrap();
 s.enqueue(TaskInput{now:900,priority:10,..input("new",&[],&[])}).unwrap();
 assert_eq!(pick(&mut s,"w",900).unwrap().id,"old");
 let approval=Capability{name:"approval",requires_approval:true,..READ};
 s.enqueue(TaskInput{capability:"approval",priority:100,..input("blocked",&[],&[])}).unwrap();
 let d=s.claim("w",900,10,METRIC,&[READ,approval]).unwrap();
 assert!(d.deferred.iter().any(|r|r.id=="blocked"&&r.reason=="CAPABILITY_UNAVAILABLE_OR_APPROVAL_REQUIRED"));
 assert_eq!(d.lease.unwrap().id,"new");
}
#[test]fn four_workers_share_lane_and_resource_limits_across_reopen(){
 let temp=Temp::new();let db=temp.db();let mut s=Scheduler::create(&db,4).unwrap();
 for i in 0..8{let id=format!("job{i}");s.enqueue(input(&id,&[],&["same-project"])).unwrap();}
 drop(s);let b=Arc::new(Barrier::new(4));
 let handles:Vec<_>=(0..4).map(|i|{let b=b.clone();let db=db.clone();std::thread::spawn(move||{let mut s=Scheduler::reopen(&db).unwrap();b.wait();pick(&mut s,&format!("w{i}"),0)})}).collect();
 let leased:Vec<_>=handles.into_iter().filter_map(|h|h.join().unwrap()).collect();assert_eq!(leased.len(),1);
 let mut s=Scheduler::reopen(&db).unwrap();assert_eq!(s.usage().unwrap().active,1);assert_eq!(s.usage().unwrap().reserved_kib,65536);
 assert!(s.complete(&leased[0],1,Completion::Verified,"ok",REG).unwrap());assert!(pick(&mut s,"w",2).is_some());
}
#[test]fn thirtytwo_jobs_four_workers_dependency_order(){
 let temp=Temp::new();let db=temp.db();let mut s=Scheduler::create(&db,4).unwrap();
 let ids:Vec<_>=(0..32).map(|i|format!("job{i:02}")).collect();
 for (i,id) in ids.iter().enumerate(){let deps=if i>=4{vec![ids[i-4].as_str()]}else{vec![]};s.enqueue(input(id,&deps,&[])).unwrap();}
 drop(s);let b=Arc::new(Barrier::new(4));let done=Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
 let handles:Vec<_>=(0..4).map(|i|{let (b,db,done,ids)=(b.clone(),db.clone(),done.clone(),ids.clone());
 std::thread::spawn(move||{let mut s=Scheduler::reopen(&db).unwrap();b.wait();let start=Instant::now();
 loop{assert!(start.elapsed()<Duration::from_secs(10));if done.lock().unwrap().len()==32{break}
 if let Some(l)=pick(&mut s,&format!("w{i}"),0){let j=ids.iter().position(|id|id==&l.id).unwrap();if j>=4{assert_eq!(s.status("test",&ids[j-4]).unwrap().as_deref(),Some("VERIFIED"));}
 assert!(s.usage().unwrap().active<=3);assert!(s.complete(&l,1,Completion::Verified,"ok",REG).unwrap());assert!(done.lock().unwrap().insert(l.id));}
 else{std::thread::sleep(Duration::from_millis(5+i as u64));}}})}).collect();
 for h in handles{h.join().unwrap()}assert_eq!(done.lock().unwrap().len(),32);assert_eq!(Scheduler::reopen(&db).unwrap().usage().unwrap().active,0);
}

#[test]fn preadmission_busy_retries_without_repeating_committed_write(){
 let temp=Temp::new();let db=temp.db();let mut s=Scheduler::create(&db,4).unwrap();
 s.enqueue(input("job",&[],&[])).unwrap();
 let l=pick(&mut s,"w",0).unwrap();
 let barrier=Arc::new(Barrier::new(2));let other=barrier.clone();let db2=db.clone();
 let h=std::thread::spawn(move||{
   let c=rusqlite::Connection::open(db2).unwrap();c.execute_batch("BEGIN IMMEDIATE;").unwrap();
   other.wait();std::thread::sleep(Duration::from_millis(900));c.execute_batch("ROLLBACK;").unwrap();
 });
 barrier.wait();
 let start=Instant::now();
 assert!(s.complete(&l,1,Completion::Verified,"one completion",REG).unwrap());
 assert!(start.elapsed()>=Duration::from_millis(500));
 h.join().unwrap();
 assert_eq!(s.events("test","job").unwrap().iter().filter(|(_,e,_)|e=="VERIFIED").count(),1);
 assert_eq!(s.terminal_receipt("test","job").unwrap(),Some(("VERIFIED".into(),Some("one completion".into()))));
 assert!(!s.complete(&l,2,Completion::Verified,"duplicate",REG).unwrap());
}
