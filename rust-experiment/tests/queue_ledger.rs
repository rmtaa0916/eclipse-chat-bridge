//! Queue/receipt tests using only synthetic databases and synthetic bodies.
use eclipse_bridge_rust_experiment::queue::{BatchEnqueue,Enqueue,EnqueueInput,Mode,Queue,RetryPolicy};
use std::{path::PathBuf,sync::{Arc,Barrier},time::{SystemTime,UNIX_EPOCH}};
struct Temp(PathBuf);
impl Temp {
 fn new()->Self {
    let dir=std::env::temp_dir().join(format!("rust-queue-ledger-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();Self(dir)
 }
 fn db(&self)->PathBuf{self.0.join("experiment.sqlite")}
}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn input<'a>(id:&'a str,fp:&'a str,deps:&'a [&'a str])->EnqueueInput<'a>{
    EnqueueInput{id,fingerprint:fp,payload:"{}",priority:0,mode:Mode::AgenticFifo,deps,retry:RetryPolicy::NeverReplay,max_attempts:2}
}
#[test]fn conflict_and_cycle_roll_back_entire_batch(){
    let mut q=Queue::memory().unwrap();
    assert_eq!(q.enqueue_batch(&[input("old","fp",&[])]).unwrap(),BatchEnqueue::Committed(vec![Enqueue::Inserted]));
    assert_eq!(q.enqueue_batch(&[input("new","fp",&[]),input("old","tampered",&[])]).unwrap(),
        BatchEnqueue::FingerprintConflict{index:1,id:"old".into()});
    assert!(q.status("new").unwrap().is_none());
    let changed=EnqueueInput{payload:"changed",..input("old","fp",&[])};
    assert_eq!(q.enqueue_batch(&[changed]).unwrap(),BatchEnqueue::FingerprintConflict{index:0,id:"old".into()});
    assert!(q.enqueue_batch(&[input("a","fp",&["b"]),input("b","fp",&["a"])]).is_err());
    assert!(q.status("a").unwrap().is_none());assert!(q.status("b").unwrap().is_none());
    assert_eq!(q.enqueue_batch(&[input("new","fp",&[]),input("old","fp",&[]),input("new","fp",&[])]).unwrap(),
        BatchEnqueue::Committed(vec![Enqueue::Inserted,Enqueue::Duplicate,Enqueue::Duplicate]));
    assert!(q.enqueue_batch(&[input("transient","fp",&[]),input("","fp",&[])]).is_err());
    assert!(q.status("transient").unwrap().is_none());
}
#[test]fn durable_retry_history_and_delivery_reconciliation(){
    let tmp=Temp::new();let db=tmp.db();let m=Mode::AgenticFifo;
    let mut q=Queue::create(&db).unwrap();
    let graph=EnqueueInput{retry:RetryPolicy::VerifiedReadOnly,max_attempts:3,..input("root","fp",&[])};
    q.enqueue_batch(&[graph,input("child","fp",&["root"])]).unwrap();
    let first=q.claim(m,"w",0,10).unwrap().unwrap();
    assert!(q.finish(&first,1,false,"failure").unwrap());
    let second=q.claim(m,"w",2,10).unwrap().unwrap();
    drop(q);
    let mut q=Queue::reopen(&db).unwrap();assert_eq!(q.recover(13).unwrap(),1);
    let third=q.claim(m,"w",13,10).unwrap().unwrap();
    assert!(!q.finish(&second,14,true,"stale").unwrap());
    assert!(q.finish(&third,14,true,"exact body").unwrap());
    let h=q.receipt_history("root").unwrap();
    assert_eq!(h.iter().map(|r|r.status.as_str()).collect::<Vec<_>>(),vec!["RETRY","EXPIRED_RETRY","VERIFIED"]);
    assert_eq!(h[0].body.as_deref(),Some("failure"));assert!(h[1].body.is_none());
    assert_eq!(h[2].body.as_deref(),Some("exact body"));
    assert_eq!(q.pending_receipts().unwrap(),vec![h[2].clone()]);
    assert!(!q.mark_receipt_delivered("root",2,"exact body").unwrap());
    assert!(!q.mark_receipt_delivered("root",3,"tampered body").unwrap());
    assert!(q.record_delivery_failure("root",3,"exact body","AMBIGUOUS_ACK").unwrap());
    drop(q);
    let mut q=Queue::reopen(&db).unwrap();
    let pending=q.pending_receipts().unwrap();assert_eq!(pending.len(),1);
    assert_eq!(pending[0].delivery_error.as_deref(),Some("AMBIGUOUS_ACK"));
    assert!(q.mark_receipt_delivered("root",3,"exact body").unwrap());
    assert!(q.mark_receipt_delivered("root",3,"exact body").unwrap());
    assert!(!q.record_delivery_failure("root",3,"exact body","LATE_FAILURE").unwrap());
    assert_eq!(q.delivery_diagnostics("root").unwrap().iter().map(|e|e.outcome.as_str()).collect::<Vec<_>>(),
        vec!["DELIVERY_FAILED","DELIVERED"]);
    assert!(q.pending_receipts().unwrap().is_empty());
    assert_eq!(q.claim(m,"w",15,10).unwrap().unwrap().id,"child");
}
#[test]fn migrated_v0_receipts_never_auto_deliver(){
    let tmp=Temp::new();let db=tmp.db();
    // Exact old experiment schema only, not a production DB.
    let c=rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("PRAGMA application_id=1380077893;
      CREATE TABLE jobs(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,fingerprint TEXT NOT NULL,payload TEXT NOT NULL,priority INTEGER NOT NULL,mode INTEGER NOT NULL,retry INTEGER NOT NULL,max_attempts INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL,worker TEXT,lease_expires INTEGER,receipt TEXT);
      CREATE TABLE dependencies(job_id TEXT NOT NULL,prerequisite TEXT NOT NULL,PRIMARY KEY(job_id,prerequisite));
      CREATE INDEX jobs_ready ON jobs(mode,status,priority,seq);
      INSERT INTO jobs(id,fingerprint,payload,priority,mode,retry,max_attempts,attempts,status,receipt)
          VALUES('old','fp','{}',0,0,0,1,1,'COMPLETED','old-body');
      INSERT INTO jobs(id,fingerprint,payload,priority,mode,retry,max_attempts,attempts,status,worker,lease_expires)
          VALUES('running','fp','{}',0,0,0,1,1,'RUNNING','w',100);").unwrap();
    drop(c);
    let mut q=Queue::reopen(&db).unwrap();
    assert_eq!(q.receipt_history("old").unwrap()[0].delivery,"UNKNOWN");
    assert!(q.pending_receipts().unwrap().is_empty());
    assert!(!q.mark_receipt_delivered("old",1,"old-body").unwrap());
    assert_eq!(q.recover(0).unwrap(),1);assert_eq!(q.receipt_history("running").unwrap()[0].status,"INTERRUPTED");
    drop(q);
    let q=Queue::reopen(&db).unwrap();assert_eq!(q.receipt_history("old").unwrap().len(),1);
}
#[test]fn sixtyfour_jobs_four_workers_dag_and_unique_ledger(){
    let tmp=Temp::new();let db=tmp.db();let mut q=Queue::create(&db).unwrap();
    let ids:Vec<_>=(0..64).map(|i|format!("job_{i:02}")).collect();
    let deps:Vec<Vec<_>>=(0..64).map(|i|if i<4{vec![]}else{vec![ids[i-4].as_str()]}).collect();
    let inputs:Vec<_>=ids.iter().zip(&deps).map(|(id,ds)|input(id,"fp",ds)).collect();
    assert_eq!(q.enqueue_batch(&inputs).unwrap(),BatchEnqueue::Committed(vec![Enqueue::Inserted;64]));
    drop(q);let ids=Arc::new(ids);let barrier=Arc::new(Barrier::new(4));
    let count=Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handles:Vec<_>=(0..4).map(|w|{
        let (db,ids,barrier,count)=(db.clone(),ids.clone(),barrier.clone(),count.clone());
        std::thread::spawn(move||{
            use std::sync::atomic::Ordering::SeqCst;
            let mut q=Queue::reopen(&db).unwrap();barrier.wait();
            let start=std::time::Instant::now();
            while count.load(SeqCst)<64{
                assert!(start.elapsed().as_secs()<20);
                if let Some(job)=q.claim(Mode::AgenticFifo,&format!("w{w}"),0,100).unwrap(){
                    let i=ids.iter().position(|id|id==&job.id).unwrap();
                    if i>=4{assert_eq!(q.status(&ids[i-4]).unwrap().as_deref(),Some("VERIFIED"));}
                    assert!(q.finish(&job,1,true,"terminal").unwrap());
                    count.fetch_add(1,SeqCst);
                }else{std::thread::yield_now();}
            }
        })
    }).collect();
    for h in handles{h.join().unwrap()}
    let q=Queue::reopen(&db).unwrap();
    let pending=q.pending_receipts().unwrap();assert_eq!(pending.len(),64);
    assert_eq!(pending.iter().map(|r|r.id.as_str()).collect::<Vec<_>>(),ids.iter().map(|s|s.as_str()).collect::<Vec<_>>());
    for id in ids.iter(){assert_eq!(q.receipt_history(id).unwrap().len(),1)}
}
#[test]fn migration_refuses_foreign_future_and_corrupt_schema_without_writes(){
    let tmp=Temp::new();
    let foreign=tmp.0.join("foreign.sqlite");let c=rusqlite::Connection::open(&foreign).unwrap();
    c.execute_batch("CREATE TABLE sentinel(value TEXT); INSERT INTO sentinel VALUES('untouched');").unwrap();
    drop(c);
    assert!(Queue::reopen(&foreign).is_err());
    let c=rusqlite::Connection::open(&foreign).unwrap();
    assert_eq!(c.query_row("SELECT value FROM sentinel",[],|r|r.get::<_,String>(0)).unwrap(),"untouched");
    assert_eq!(c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    let future=tmp.0.join("future.sqlite");let c=rusqlite::Connection::open(&future).unwrap();
    c.execute_batch("PRAGMA application_id=1380077893; PRAGMA user_version=99;").unwrap();drop(c);
    assert!(Queue::reopen(&future).is_err());
    let c=rusqlite::Connection::open(&future).unwrap();
    assert_eq!(c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).unwrap(),99);
    let corrupt=tmp.0.join("old-incomplete.sqlite");let c=rusqlite::Connection::open(&corrupt).unwrap();
    c.execute_batch("PRAGMA application_id=1380077893; CREATE TABLE jobs(id TEXT);").unwrap();drop(c);
    assert!(Queue::reopen(&corrupt).is_err());
    let c=rusqlite::Connection::open(&corrupt).unwrap();
    assert_eq!(c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('queue_receipts','queue_delivery_events')",[],|r|r.get::<_,i64>(0)).unwrap(),0);
}
