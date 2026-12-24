#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{approved_dispatch_pool::{ApprovedDispatchPool,Config,Error},action_dispatch::{Dispatcher,Error as DispatchError},approved_runner,protocol::{Protocol,extended::{parse_extended_request,ExtendedRequest}},scheduler::{Admission,Capability,Lane,ResourceSample,Scheduler}};
use serde_json::json;
use std::{path::PathBuf,sync::atomic::AtomicBool,time::{SystemTime,UNIX_EPOCH}};
const DOC:&str="local-synthetic-dispatch-pool-1234";
const METRIC:ResourceSample=ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:0};
const REG:&[Capability<'static>]=&[
 Capability{name:"approved_dispatch_read",lane:Lane::ReadOnly,authorized:true,available:true,idempotent:false,side_effects:false,requires_approval:false,estimated_mem_kib:65536},
 Capability{name:"approved_dispatch_script",lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:262144},
];
struct Temp(PathBuf);
impl Temp{fn new()->Self{let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();Self(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-dispatch-pool-test-{}-{n}",std::process::id())))}}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn config()->Config{Config::new(DOC,4,32,2).unwrap()}
fn request(id:&str,value:serde_json::Value)->ExtendedRequest{let mut payload=json!({"id":id,"device_requirement":"background"});payload.as_object_mut().unwrap().extend(value.as_object().unwrap().clone());parse_extended_request(Protocol::Chatgpt,&payload.to_string()).unwrap()}
fn approve_read(p:&ApprovedDispatchPool,id:&str)->ExtendedRequest{
 let r=request(id,json!({"action":"read_file","path":"sample.txt","start_line":1,"line_count":1}));
 let mut d=p.prepare_dispatcher(id).unwrap();
 std::fs::write(d.read_workspace_path().join("sample.txt"),format!("fixture-{id}\n")).unwrap();
 d.approve_local(&format!("grant-{id}"),&r,approved_runner::unix_now().unwrap()+300).unwrap();r
}
fn approve_script(p:&ApprovedDispatchPool,id:&str,seconds:&str)->ExtendedRequest{
 let code=format!("/bin/sleep {seconds}; printf x >> count.txt; printf approved-pool");
 let r=request(id,json!({"action":"run","script":code,"cwd":"trial","timeout_seconds":8}));
 let mut d=p.prepare_dispatcher(id).unwrap();
 std::fs::create_dir(d.script_workspace_path().join("trial")).unwrap();
 d.approve_local(&format!("grant-{id}"),&r,approved_runner::unix_now().unwrap()+300).unwrap();r
}
fn count(root:&Temp,id:&str)->String{std::fs::read_to_string(root.0.join(format!("rust-stage-job-{id}/script-state/workspace/trial/count.txt"))).unwrap()}
#[test]
fn exact_local_approval_required_forged_and_foreground_denied(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let foreground=request("rustfixture-pool-foreground",json!({"action":"run","script":"printf fixture","cwd":"trial","timeout_seconds":2,"device_requirement":"awake"}));
 assert!(matches!(p.submit_approved(&foreground,&[],&[],0,0),Err(Error::InvalidInput)));
 let id="rustfixture-pool-read01";
 let r=request(id,json!({"action":"read_file","path":"sample.txt","start_line":1,"line_count":1}));
 let d=p.prepare_dispatcher(id).unwrap();std::fs::write(d.read_workspace_path().join("sample.txt"),"first\nsecond\n").unwrap();drop(d);
 assert!(matches!(p.submit_approved(&r,&[],&[],0,0),Err(Error::Dispatcher(DispatchError::MissingApproval))));
 let mut d=Dispatcher::open(&temp.0.join(format!("rust-stage-job-{id}")),DOC).unwrap();
 d.approve_local("grant-pool-read01",&r,approved_runner::unix_now().unwrap()+300).unwrap();drop(d);
 let forged=request(id,json!({"action":"read_file","path":"sample.txt","start_line":2,"line_count":1}));
 assert!(matches!(p.submit_approved(&forged,&[],&[],0,0),Err(Error::Dispatcher(DispatchError::GrantMismatch))));
 assert_eq!(p.submit_approved(&r,&[],&[],0,0).unwrap(),Admission::Inserted);
 assert_eq!(p.submit_approved(&r,&[],&[],0,0).unwrap(),Admission::Duplicate);
 let result=p.tick(0,METRIC,&AtomicBool::new(false)).unwrap();assert_eq!(result.claimed,1);assert_eq!(result.results[0].disposition,"VERIFIED");
 assert_eq!(p.terminal_receipt(id).unwrap().unwrap().result["content"],"1: first");
 assert!(matches!(p.submit_approved(&r,&[],&[],0,0),Err(Error::Dispatcher(DispatchError::Consumed))));
 assert_eq!(p.tick(3,METRIC,&AtomicBool::new(false)).unwrap().claimed,0);
}
#[test]
fn actual_approved_scripts_overlap_and_receipts_persist_no_replay(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let a=approve_script(&p,"rustfixture-pool-script-a","2.3");
 let b=approve_script(&p,"rustfixture-pool-script-b","2.3");
 let read=approve_read(&p,"rustfixture-pool-read-a");
 assert_eq!(p.submit_approved(&a,&[],&[],0,0).unwrap(),Admission::Inserted);
 assert_eq!(p.submit_approved(&b,&[],&[],0,0).unwrap(),Admission::Inserted);
 assert_eq!(p.submit_approved(&read,&[&a.id,&b.id],&[],0,0).unwrap(),Admission::Inserted);
 let r=p.tick(0,METRIC,&AtomicBool::new(false)).unwrap();
 assert_eq!(r.claimed,3);assert_eq!(r.results.len(),3);
 let ar=r.results.iter().find(|x|x.id==a.id).unwrap();
 let br=r.results.iter().find(|x|x.id==b.id).unwrap();
 let overlap=ar.end_ms.unwrap().min(br.end_ms.unwrap()).saturating_sub(ar.start_ms.unwrap().max(br.start_ms.unwrap()));
 eprintln!("Actual Dispatcher call intervals overlap: {overlap} ms");
 assert!(overlap>=1000);
 let s=Scheduler::reopen(&temp.0.join("scheduler.sqlite")).unwrap();
 assert!(s.events(DOC,&a.id).unwrap().iter().any(|(_,e,_)|e=="RENEWED"));
 assert_eq!(p.terminal_receipt(&a.id).unwrap().unwrap().result["stdout"],"approved-pool");
 assert_eq!(p.terminal_receipt(&b.id).unwrap().unwrap().result["stdout"],"approved-pool");
 assert_eq!(count(&temp,&a.id),"x");assert_eq!(count(&temp,&b.id),"x");
 drop(p);let p=ApprovedDispatchPool::reopen(&temp.0,config()).unwrap();
 assert_eq!(p.tick(8,METRIC,&AtomicBool::new(false)).unwrap().claimed,0);
 assert_eq!(count(&temp,&a.id),"x");assert_eq!(count(&temp,&b.id),"x");
}
#[test]
fn shared_resource_serializes_actual_scripts(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let a=approve_script(&p,"rustfixture-pool-lock-a","0.2");
 let b=approve_script(&p,"rustfixture-pool-lock-b","0.2");
 p.submit_approved(&a,&[],&["shared-resource"],0,0).unwrap();p.submit_approved(&b,&[],&["shared-resource"],0,0).unwrap();
 let r=p.tick(0,METRIC,&AtomicBool::new(false)).unwrap();assert_eq!(r.claimed,2);
 let first=&r.results[0];let second=&r.results[1];assert!(first.end_ms.unwrap()<=second.start_ms.unwrap());
 assert_eq!(count(&temp,&a.id),"x");assert_eq!(count(&temp,&b.id),"x");
}
#[test]
fn restart_reads_exact_dispatcher_receipt_without_reexecution(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let r=approve_script(&p,"rustfixture-pool-reconcile","0.1");
 p.submit_approved(&r,&[],&["exclusive"],0,0).unwrap();
 let mut s=Scheduler::reopen(&temp.0.join("scheduler.sqlite")).unwrap();
 let stale=s.claim_for_objective(DOC,"simulated-crash",0,2,METRIC,REG).unwrap().lease.unwrap();
 let mut d=Dispatcher::open(&temp.0.join(format!("rust-stage-job-{}",r.id)),DOC).unwrap();
 let actual=d.dispatch(DOC,&r).unwrap();assert_eq!(actual.status,"completed");drop(d);drop(p);
 // Simulate crash between dispatcher receipt commit and scheduler completion.
 let p=ApprovedDispatchPool::reopen(&temp.0,config()).unwrap();let report=p.tick(3,METRIC,&AtomicBool::new(false)).unwrap();
 assert_eq!(report.recovered,1);assert_eq!(report.reconciled,1);assert_eq!(report.claimed,0);
 assert_eq!(p.terminal_receipt(&r.id).unwrap(),Some(actual));assert_eq!(count(&temp,&r.id),"x");
 assert!(!s.complete(&stale,4,eclipse_bridge_rust_experiment::scheduler::Completion::Verified,"late",REG).unwrap());
 assert_eq!(s.usage().unwrap().held,0);
 assert_eq!(s.checkpoints(DOC,&r.id).unwrap()[0].1,"DISPATCH_RECEIPT");
}
#[test]
fn unknown_claim_remains_held_never_dispatches(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let r=approve_script(&p,"rustfixture-pool-uncertain","0.1");
 p.submit_approved(&r,&[],&["exclusive"],0,0).unwrap();
 let mut s=Scheduler::reopen(&temp.0.join("scheduler.sqlite")).unwrap();
 let _=s.claim_for_objective(DOC,"simulated-crash",0,2,METRIC,REG).unwrap().lease.unwrap();
 let report=p.tick(3,METRIC,&AtomicBool::new(false)).unwrap();
 assert_eq!(report.recovered,1);assert_eq!(report.reconciled,0);assert_eq!(report.claimed,0);
 assert_eq!(p.status(&r.id).unwrap().as_deref(),Some("BLOCKED"));assert!(p.terminal_receipt(&r.id).unwrap().is_none());
 assert_eq!(s.usage().unwrap().held,1);
 assert!(!temp.0.join(format!("rust-stage-job-{}/script-state/workspace/trial/count.txt",r.id)).exists());
 assert_eq!(p.tick(6,METRIC,&AtomicBool::new(false)).unwrap().claimed,0);
}
#[test]
fn resource_pressure_and_tampered_selector_never_execute(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let r=approve_script(&p,"rustfixture-pool-tampered","0.1");
 p.submit_approved(&r,&[],&[],0,0).unwrap();
 let low=ResourceSample{available_kib:1,cpu_load_per_cpu_milli:0};
 assert_eq!(p.tick(0,low,&AtomicBool::new(false)).unwrap().claimed,0);
 assert_eq!(p.status(&r.id).unwrap().as_deref(),Some("QUEUED"));
 let dir=temp.0.join(format!("rust-stage-job-{}",r.id));
 let altered=request(&r.id,json!({"action":"run","script":"printf forged >> count.txt","cwd":"trial","timeout_seconds":8}));
 std::fs::write(dir.join("pool-selection.json"),serde_json::to_vec(&json!({"provider":"chatgpt","request":altered.payload})).unwrap()).unwrap();
 let report=p.tick(1,METRIC,&AtomicBool::new(false)).unwrap();assert_eq!(report.claimed,1);
 assert_eq!(p.status(&r.id).unwrap().as_deref(),Some("BLOCKED"));assert!(!dir.join("script-state/workspace/trial/count.txt").exists());
 let d=Dispatcher::open(&dir,DOC).unwrap();assert!(d.receipt(&r.id).unwrap().is_none());assert!(d.verify_approved(DOC,&r).is_ok());
}
#[test]
fn mismatched_terminal_receipt_keeps_resource_held(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 let r=approve_script(&p,"rustfixture-pool-corrupt","0.1");
 p.submit_approved(&r,&[],&["exclusive"],0,0).unwrap();
 let mut s=Scheduler::reopen(&temp.0.join("scheduler.sqlite")).unwrap();
 let _=s.claim_for_objective(DOC,"simulated-crash",0,2,METRIC,REG).unwrap().lease.unwrap();
 let dir=temp.0.join(format!("rust-stage-job-{}",r.id));
 let mut d=Dispatcher::open(&dir,DOC).unwrap();
 let mut actual=d.dispatch(DOC,&r).unwrap();drop(d);
 // Synthetic corruption fixture only: a receipt for the correct ID but a
 // different fingerprint must not release scheduler HOLD or re-execute.
 actual.fingerprint="bad".into();
 let conn=rusqlite::Connection::open(dir.join("dispatch.sqlite")).unwrap();
 conn.execute("UPDATE grants SET receipt=?1 WHERE id=?2",rusqlite::params![serde_json::to_string(&actual).unwrap(),r.id]).unwrap();drop(conn);
 let report=p.tick(3,METRIC,&AtomicBool::new(false)).unwrap();
 assert_eq!(report.recovered,1);assert_eq!(report.reconciled,0);assert_eq!(report.claimed,0);
 assert_eq!(s.usage().unwrap().held,1);assert_eq!(p.status(&r.id).unwrap().as_deref(),Some("BLOCKED"));assert!(p.terminal_receipt(&r.id).unwrap().is_none());assert_eq!(count(&temp,&r.id),"x");
}
#[test]
fn fresh_wave_metric_failure_closes_admission_and_keeps_prior_receipt(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,Config::new(DOC,1,4,3).unwrap(),4).unwrap();
 let a=approve_read(&p,"rustfixture-pool-sample-a");let b=approve_read(&p,"rustfixture-pool-sample-b");
 p.submit_approved(&a,&[],&[],0,0).unwrap();p.submit_approved(&b,&[],&[],0,0).unwrap();
 let mut samples=0;
 let report=p.tick_with_metrics(0,&AtomicBool::new(false),||{samples+=1;if samples==1{Some(METRIC)}else{None}}).unwrap();
 assert_eq!(samples,2);assert!(report.metrics_unavailable);assert_eq!(report.claimed,1);
 assert_eq!(p.terminal_receipt(&a.id).unwrap().unwrap().status,"completed");
 assert_eq!(p.status(&b.id).unwrap().as_deref(),Some("QUEUED"));assert!(p.terminal_receipt(&b.id).unwrap().is_none());
}
#[test]
fn lifetime_capacity_atomic_with_concurrent_final_slot_and_exact_duplicate(){
 let temp=Temp::new();let p=ApprovedDispatchPool::create(&temp.0,config(),4).unwrap();
 for i in 0..255{
  let r=approve_read(&p,&format!("rustfixture-cap-{i:03}"));
  assert_eq!(p.submit_approved(&r,&[],&[],0,0).unwrap(),Admission::Inserted);
 }
 let a=approve_read(&p,"rustfixture-cap-final-a");let b=approve_read(&p,"rustfixture-cap-final-b");
 let barrier=std::sync::Barrier::new(2);
 let (ra,rb)=std::thread::scope(|scope|{
    let h=scope.spawn(||{barrier.wait();p.submit_approved(&a,&[],&[],0,0)});
    barrier.wait();let rb=p.submit_approved(&b,&[],&[],0,0);
    (h.join().unwrap(),rb)
 });
 let (winner,loser)=match (ra,rb){
    (Ok(Admission::Inserted),Err(Error::Capacity))=>(&a,&b),
    (Err(Error::Capacity),Ok(Admission::Inserted))=>(&b,&a),
    other=>panic!("unexpected final admissions: {other:?}"),
 };
 assert_eq!(p.submit_approved(winner,&[],&[],0,0).unwrap(),Admission::Duplicate);
 assert_eq!(p.submit_approved(winner,&[],&[],1,0).unwrap(),Admission::Conflict);
 assert!(matches!(p.submit_approved(loser,&[],&[],0,0),Err(Error::Capacity)));
 let admitted=p.admitted_requests().unwrap();assert_eq!(admitted.len(),256);
 assert_eq!(p.status(&winner.id).unwrap().as_deref(),Some("QUEUED"));
 assert!(p.status(&loser.id).unwrap().is_none());
 assert!(admitted.iter().any(|(r,_)|r.id==winner.id));
 assert!(!admitted.iter().any(|(r,_)|r.id==loser.id));
}
