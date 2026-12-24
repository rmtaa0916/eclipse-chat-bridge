//! Offline acceptance only. No network transport or document-directed execution.
//! Checked against af615236c. All commands are fixed runner fixtures.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{
    docs_sync::{self, Outcome, Patch, Poll, Poller, Snapshot, TextRun, Transport},
    protocol::parse_document,
    queue::{Enqueue, Mode, Queue, RetryPolicy},
    runner::{FixtureRoot, Fixture, RunLimits, StopReason},
};
use serde_json::{Value,json};
use std::{collections::HashSet, path::{Path,PathBuf}, sync::{Arc,Barrier,Mutex}, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
struct Temp(PathBuf);
impl Temp {
    fn new()->Self {
        let p=std::env::temp_dir().join(format!("rustbridge-stress-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&p).unwrap();Self(p)
    }
    fn db(&self)->PathBuf{self.0.join("synthetic.sqlite")}
}
impl Drop for Temp {fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
struct MockDoc {text:String, rev:usize, writes:Vec<String>, lose_ack:bool}
impl MockDoc {
    fn new(requests:&str)->Self {
        Self{text:format!("🌿 Synthetic header\n{}\nold\n{}\n{requests}",docs_sync::CHAT_START,docs_sync::CHAT_END),rev:1,writes:vec![],lose_ack:false}
    }
}
impl Transport for MockDoc {
    fn revision(&mut self,_:&str)->docs_sync::Result<Option<String>>{Ok(Some(self.rev.to_string()))}
    fn fetch(&mut self,id:&str)->docs_sync::Result<Snapshot>{
        Ok(Snapshot{id:id.into(),title:"Synthetic".into(),revision:self.rev.to_string(),
            runs:vec![TextRun{start:1,end:1+self.text.encode_utf16().count(),text:self.text.clone()}]})
    }
    fn guarded_update(&mut self,id:&str,p:&Patch)->docs_sync::Result<String>{
        if p.required_revision!=self.rev.to_string(){return Err(docs_sync::Error::Conflict)}
        let mut raw:Vec<u16>=self.text.encode_utf16().collect();
        raw.splice(p.start-1..p.end-1,p.insert.encode_utf16());
        self.text=String::from_utf16(&raw).map_err(|_|docs_sync::Error::InvalidDocument)?;
        self.rev+=1;self.writes.push(p.insert.clone());
        if self.lose_ack{self.lose_ack=false;return Err(docs_sync::Error::AmbiguousAcknowledgment)}
        Ok(id.into())
    }
}
fn block(id:&str,path:&str)->String {
    format!("<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n{}\n<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>\n",
        json!({"id":id,"action":"list_files","path":path}))
}
fn admit_all(q:&mut Queue,body:&str,mode:Mode)->docs_sync::Result<()>{
    let requests=parse_document(body).map_err(|_|docs_sync::Error::Intake)?;
    for req in requests {
        let p=serde_json::to_string(&req.payload).map_err(|_|docs_sync::Error::Intake)?;
        match q.enqueue(&req.id,&req.fingerprint,&p,0,mode,&[],RetryPolicy::NeverReplay,1)
            .map_err(|_|docs_sync::Error::Intake)?{
            Enqueue::Inserted|Enqueue::Duplicate=>(),
            Enqueue::FingerprintConflict=>return Err(docs_sync::Error::Intake)
        }
    } Ok(())
}
fn receipt(success:bool)->Value {json!({"status":if success{"completed"}else{"failed"},"offline_fixture":true})}

#[test]
fn parallel_32_jobs_dependency_order_and_mock_receipts() {
    const N:usize=32; const WORKERS:usize=4;
    let temp=Temp::new(); let db=temp.db(); let mode=Mode::AgenticFifo;
    let mut q=Queue::create(&db).unwrap();
    let ids:Vec<_>=(0..N).map(|i|format!("synthetic_job_{i:02}")).collect();
    let frames=ids.iter().map(|id|block(id,"/root/projects/synthetic")).collect::<String>();
    let mut mock=MockDoc::new(&frames);
    // Successful intake of all 32 frames with explicit local per-chain prerequisites.
    let mut poller=Poller::default();
    poller.poll(&mut mock,"mock-doc",|body|{
        let reqs=parse_document(body).map_err(|_|docs_sync::Error::Intake)?;
        assert_eq!(reqs.len(),N);
        for (i,r) in reqs.iter().enumerate() {
            let dep=if i>=WORKERS {vec![ids[i-WORKERS].as_str()]}else{vec![]};
            assert_eq!(q.enqueue(&r.id,&r.fingerprint,&r.payload.to_string(),0,mode,&dep,RetryPolicy::NeverReplay,1).unwrap(),Enqueue::Inserted);
        }Ok(())
    }).unwrap();
    assert_eq!(poller.poll(&mut mock,"mock-doc",|_|panic!("revision should be cached")).unwrap(),Poll::Unchanged);
    drop(q);
    let mock=Arc::new(Mutex::new(mock)); let barrier=Arc::new(Barrier::new(WORKERS));
    let seen=Arc::new(Mutex::new(HashSet::new()));
    let handles:Vec<_>=(0..WORKERS).map(|w|{
        let mock=mock.clone(); let barrier=barrier.clone();let seen=seen.clone();let db=db.clone();
        let ids=ids.clone(); let run_dir=temp.0.join(format!("worker-{w}"));
        std::thread::spawn(move ||{
            let mut q=Queue::reopen(&db).unwrap();let root=FixtureRoot::create(&run_dir).unwrap();
            barrier.wait();let started=Instant::now();
            loop {
                assert!(started.elapsed()<Duration::from_secs(20),"stress run deadline");
                if seen.lock().unwrap().len()==N{break}
                let Some(job)=q.claim(mode,&format!("worker-{w}"),0,100).unwrap()else{
                    std::thread::sleep(Duration::from_millis(3));continue;
                };
                let idx=ids.iter().position(|id|id==&job.id).unwrap();
                if idx>=WORKERS {assert_eq!(q.status(&ids[idx-WORKERS]).unwrap().as_deref(),Some("VERIFIED"))}
                // No path, command, or fixture derives from the document.
                let r=root.run_fixture(Path::new("."),Fixture::Success,RunLimits::default()).unwrap();
                assert_eq!(r.exit_code,Some(0));assert_eq!(r.stdout,b"fixture-ok");
                let result=receipt(true);
                assert!(q.finish(&job,1,true,&result.to_string()).unwrap());
                let mut doc=mock.lock().unwrap();
                assert_eq!(docs_sync::sync_chatgpt(&mut *doc,"mock-doc",&job.id,&result).unwrap(),Outcome::Applied);
                // Read the exact delivered slot, under the same mock transport lock.
                let snap=doc.fetch("mock-doc").unwrap();
                let raw=snap.runs.iter().map(|r|r.text.as_str()).collect::<String>();
                let slot=raw.split_once(docs_sync::CHAT_START).unwrap().1.split_once(docs_sync::CHAT_END).unwrap().0;
                let delivered:Value=serde_json::from_str(slot.trim()).unwrap();
                assert_eq!(delivered,json!({"id":job.id,"result":result}));
                assert_eq!(docs_sync::sync_chatgpt(&mut *doc,"mock-doc",&job.id,&result).unwrap(),Outcome::Unchanged);
                drop(doc);
                assert!(seen.lock().unwrap().insert(job.id));
            }
        })
    }).collect();
    for h in handles{h.join().unwrap()}
    assert_eq!(seen.lock().unwrap().len(),N);
    let mut q=Queue::reopen(&db).unwrap();
    for id in &ids{assert_eq!(q.status(id).unwrap().as_deref(),Some("VERIFIED"))}
    let mut doc=mock.lock().unwrap();
    assert_eq!(doc.writes.len(),N);
    assert!(doc.text.contains("🌿 Synthetic header"));
    assert_eq!(parse_document(&doc.text).unwrap().len(),N);
    // Forced restart loses revision cache but durable identities prevent replay.
    assert_eq!(Poller::default().poll(&mut *doc,"mock-doc",|body|admit_all(&mut q,body,mode)).unwrap(),Poll::Processed);
    assert!(q.claim(mode,"restart",5,100).unwrap().is_none());
}
#[test]
fn invalid_input_and_changed_duplicate_never_dispatch() {
    let mut q=Queue::memory().unwrap();let mode=Mode::LegacyFifo;
    let original=block("synthetic_dup_01","/root/projects/synthetic");
    let mut doc=MockDoc::new(&original);
    let mut poller=Poller::default();
    assert_eq!(poller.poll(&mut doc,"mock-doc",|body|admit_all(&mut q,body,mode)).unwrap(),Poll::Processed);
    doc.rev+=1;
    doc.text=MockDoc::new(&block("synthetic_dup_01","/root/projects/changed")).text;
    assert_eq!(poller.poll(&mut doc,"mock-doc",|body|admit_all(&mut q,body,mode)),Err(docs_sync::Error::Intake));
    for invalid in [
        block("synthetic_bad_01","/etc/passwd"),
        block("short","/root/projects/synthetic"),
        "<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n{broken\n<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>\n".into(),
        "<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n{\"id\":\"synthetic_bad_02\",\"action\":\"run\",\"command\":\"false\"}\n<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>\n".into(),
    ] {
        doc.rev+=1;doc.text=MockDoc::new(&invalid).text;
        assert_eq!(poller.poll(&mut doc,"mock-doc",|body|admit_all(&mut q,body,mode)),Err(docs_sync::Error::Intake));
    }
    let job=q.claim(mode,"worker",0,100).unwrap().unwrap();
    assert_eq!(job.id,"synthetic_dup_01");assert!(job.payload.contains("/root/projects/synthetic"));
    assert!(q.finish(&job,1,true,"fixture").unwrap());assert!(q.claim(mode,"worker",2,100).unwrap().is_none());
    assert_eq!(doc.writes.len(),0);
}
#[test]
fn restart_timeout_and_stale_owner_never_overwrites_attempt() {
    let temp=Temp::new();let db=temp.db();let mode=Mode::AgenticFifo;
    let mut q=Queue::create(&db).unwrap();let root=FixtureRoot::create(&temp.0.join("runner")).unwrap();
    let input=block("synthetic_retry_01","/root/projects/synthetic");
    let req=parse_document(&input).unwrap().pop().unwrap();
    let mut doc=MockDoc::new(&input);
    q.enqueue(&req.id,&req.fingerprint,&req.payload.to_string(),0,mode,&[],RetryPolicy::VerifiedReadOnly,2).unwrap();
    let first=q.claim(mode,"worker",0,10).unwrap().unwrap();
    let limits=RunLimits{timeout:Duration::from_millis(60),..RunLimits::default()};
    let timed=root.run_fixture(Path::new("."),Fixture::Timeout,limits).unwrap();
    assert_eq!(timed.reason,StopReason::Timeout);
    drop(q); // simulated interruption after timeout, before recording result.
    let mut q=Queue::reopen(&db).unwrap();assert_eq!(q.recover(11).unwrap(),1);
    let second=q.claim(mode,"worker",11,10).unwrap().unwrap();assert_eq!(second.attempt,2);
    assert!(!q.finish(&first,12,true,"late success").unwrap());
    let verified=root.run_fixture(Path::new("."),Fixture::Success,RunLimits::default()).unwrap();
    assert_eq!(verified.exit_code,Some(0));let result=receipt(true);
    assert!(q.finish(&second,12,true,&result.to_string()).unwrap());
    assert_eq!(docs_sync::sync_chatgpt(&mut doc,"mock-doc",&second.id,&result).unwrap(),Outcome::Applied);
    assert_eq!(q.status(&req.id).unwrap().as_deref(),Some("VERIFIED"));
    assert!(q.claim(mode,"worker",13,10).unwrap().is_none());
}
#[test]
fn ambiguous_mock_receipt_reconciles_without_reexecution() {
    let mut doc=MockDoc::new(&block("synthetic_ack_01","/root/projects/synthetic"));
    let mut q=Queue::memory().unwrap();let mode=Mode::LegacyFifo;
    admit_all(&mut q,&doc.text,mode).unwrap();
    let job=q.claim(mode,"fixture-worker",0,100).unwrap().unwrap();let result=receipt(true);
    assert!(q.finish(&job,1,true,&result.to_string()).unwrap());
    doc.lose_ack=true;
    assert_eq!(docs_sync::sync_chatgpt(&mut doc,"mock-doc",&job.id,&result),Err(docs_sync::Error::AmbiguousAcknowledgment));
    assert_eq!(doc.writes.len(),1);
    assert_eq!(docs_sync::sync_chatgpt(&mut doc,"mock-doc",&job.id,&result).unwrap(),Outcome::Unchanged);
    assert_eq!(doc.writes.len(),1);
    admit_all(&mut q,&doc.text,mode).unwrap();
    assert!(q.claim(mode,"restart",2,100).unwrap().is_none());
}

#[test]
fn four_fixed_fixture_executions_overlap_in_time() {
    const WORKERS:usize=4;
    let temp=Temp::new();let db=temp.db();let mode=Mode::AgenticFifo;
    let mut q=Queue::create(&db).unwrap();
    for i in 0..WORKERS {
        q.enqueue(&format!("synthetic_overlap_{i}"),"synthetic_fp","{}",0,mode,&[],RetryPolicy::NeverReplay,1).unwrap();
    }
    drop(q);
    let barrier=Arc::new(Barrier::new(WORKERS));
    let handles:Vec<_>=(0..WORKERS).map(|i|{
        let db=db.clone();let root_path=temp.0.join(format!("overlap-{i}"));let barrier=barrier.clone();
        std::thread::spawn(move ||{
            let mut q=Queue::reopen(&db).unwrap();
            let dir=FixtureRoot::create(&root_path).unwrap();
            let job=q.claim(mode,&format!("worker-{i}"),0,100).unwrap().unwrap();
            // Claimed tasks are outstanding before any worker launches a fixture.
            barrier.wait();
            let start=Instant::now();
            let result=dir.run_fixture(Path::new("."),Fixture::Timeout,RunLimits{
                timeout:Duration::from_millis(500),..RunLimits::default()
            }).unwrap();
            let end=Instant::now();
            assert_eq!(result.reason,StopReason::Timeout);
            assert!(q.finish(&job,1,false,"synthetic fixture timed out").unwrap());
            (job.id,start,end)
        })
    }).collect();
    let runs:Vec<_>=handles.into_iter().map(|h|h.join().unwrap()).collect();
    assert_eq!(runs.iter().map(|(id,_,_)|id).collect::<HashSet<_>>().len(),WORKERS);
    // Intersection of measured runner-call intervals, not claim timestamps.
    let latest_start=runs.iter().map(|(_,start,_)|*start).max().unwrap();
    let earliest_end=runs.iter().map(|(_,_,end)|*end).min().unwrap();
    assert!(latest_start<earliest_end,"runner calls did not overlap");
    let overlap=earliest_end.duration_since(latest_start);
    assert!(overlap>Duration::from_millis(50),"runner overlap too short: {overlap:?}");
    eprintln!("Four fixed runner-call intervals overlap for {overlap:?}");
    let mut q=Queue::reopen(&db).unwrap();
    for (id,_,_) in runs{assert_eq!(q.status(&id).unwrap().as_deref(),Some("FAILED"))}
    assert!(q.claim(mode,"restart",2,100).unwrap().is_none());
}
