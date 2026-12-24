//! Offline Rust experiment. Distinct schema; never use a live Bridge database.
//! Caller supplies a synthetic clock and (for graph jobs) a trusted capability
//! decision. No external execution, authentication or receipt delivery occurs here.
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{path::Path, time::Duration};
const SCHEMA_VERSION: i64 = 1;

const APP_ID: i64 = 0x52425145;
pub type Result<T> = rusqlite::Result<T>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueue { Inserted, Duplicate, FingerprintConflict }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode { LegacyFifo, AgenticFifo, ExperimentalPriority }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryPolicy { NeverReplay, VerifiedReadOnly }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub payload: String,
    pub attempt: i64,
    pub worker: String,
    pub lease_expires: i64,
}
#[derive(Debug, Clone, Copy)]
pub struct EnqueueInput<'a> {
    pub id: &'a str, pub fingerprint: &'a str, pub payload: &'a str, pub priority: i64,
    pub mode: Mode, pub deps: &'a [&'a str], pub retry: RetryPolicy, pub max_attempts: i64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchEnqueue { Committed(Vec<Enqueue>), FingerprintConflict { index: usize, id: String } }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRecord {
    pub id: String, pub attempt: i64, pub worker: Option<String>,
    pub status: String, pub body: Option<String>, pub delivery: String,
    pub started_at: Option<i64>, pub finished_at: Option<i64>, pub delivery_error: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryDiagnostic {
    pub sequence: i64, pub id: String, pub attempt: i64, pub outcome: String, pub detail: Option<String>,
}
pub struct Queue { conn: Connection }

impl Queue {
    /// Fresh, explicitly isolated SQLite database. Existing files are refused.
    pub fn create(path: &Path) -> Result<Self> {
        if path.exists() { return Err(rusqlite::Error::InvalidQuery); }
        // Exclusive creation closes the check/open race.
        std::fs::OpenOptions::new().write(true).create_new(true).open(path)
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Self::initialize(Connection::open(path)?)
    }
    pub fn memory() -> Result<Self> { Self::initialize(Connection::open_in_memory()?) }
    /// Reopen only a known experiment DB; read-only identity check precedes writes.
    pub fn reopen(path: &Path) -> Result<Self> {
        let check=Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let id:i64=check.query_row("PRAGMA application_id", [], |r|r.get(0))?;
        if id!=APP_ID {return Err(rusqlite::Error::InvalidQuery);}
        drop(check);
        let mut conn=Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let id:i64=conn.query_row("PRAGMA application_id", [], |r|r.get(0))?;
        if id!=APP_ID {return Err(rusqlite::Error::InvalidQuery);}
        conn.pragma_update(None,"synchronous","FULL")?;
        Self::migrate(&mut conn)?;
        Ok(Self{conn})
    }
    fn initialize(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          BEGIN IMMEDIATE;
          CREATE TABLE jobs (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
              fingerprint TEXT NOT NULL, payload TEXT NOT NULL, priority INTEGER NOT NULL,
              mode INTEGER NOT NULL, retry INTEGER NOT NULL, max_attempts INTEGER NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
              worker TEXT, lease_expires INTEGER, receipt TEXT);
          CREATE TABLE dependencies (job_id TEXT NOT NULL, prerequisite TEXT NOT NULL,
              PRIMARY KEY(job_id, prerequisite));
          CREATE INDEX jobs_ready ON jobs(mode,status,priority,seq);
          COMMIT;")?;
        conn.pragma_update(None,"application_id",APP_ID)?;
        Self::migrate(&mut conn)?;
        Ok(Self{conn})
    }
    // Only experimental app-id DBs can reach this migration. Atomic version change,
    // old receipt delivery provenance is unknown; do not auto-send it.
    fn migrate(conn:&mut Connection)->Result<()> {
        let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ver:i64=tx.query_row("PRAGMA user_version",[],|r|r.get(0))?;
        if ver>SCHEMA_VERSION {return Err(rusqlite::Error::InvalidQuery)}
        if ver==0 {
            tx.execute_batch("CREATE TABLE queue_receipts (
                job_id TEXT NOT NULL, attempt INTEGER NOT NULL, worker TEXT,
                status TEXT NOT NULL, body TEXT, delivery TEXT NOT NULL,
                started_at INTEGER, finished_at INTEGER, delivery_error TEXT,
                PRIMARY KEY(job_id,attempt));
                CREATE INDEX queue_receipts_pending ON queue_receipts(delivery,job_id,attempt);
                CREATE TABLE queue_delivery_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL,
                attempt INTEGER NOT NULL, outcome TEXT NOT NULL, detail TEXT);
                INSERT INTO queue_receipts(job_id,attempt,worker,status,body,delivery)
                  SELECT id,attempts,worker,status,CASE WHEN status='RUNNING' THEN NULL ELSE receipt END,
                    CASE WHEN status='RUNNING' THEN 'NONE' WHEN receipt IS NULL THEN 'NONE' ELSE 'UNKNOWN' END
                  FROM jobs WHERE attempts>0;")?;
            tx.pragma_update(None,"user_version",SCHEMA_VERSION)?;
        }
        tx.commit()
    }
    fn tx(&mut self)->Result<Transaction<'_>> {
        self.conn.transaction_with_behavior(TransactionBehavior::Immediate)
    }
    fn mode(mode:Mode)->i64 {match mode{Mode::LegacyFifo=>0,Mode::AgenticFifo=>1,Mode::ExperimentalPriority=>2}}
    /// Fingerprint is the original protocol-provided identity; the caller is
    /// responsible for SHA-256 verification and canonical serialization.
    pub fn enqueue(&mut self, id:&str, fingerprint:&str, payload:&str, priority:i64,
                   mode:Mode, deps:&[&str], retry:RetryPolicy, max_attempts:i64)->Result<Enqueue> {
        let input=EnqueueInput{id,fingerprint,payload,priority,mode,deps,retry,max_attempts};
        match self.enqueue_batch(&[input])? {
            BatchEnqueue::Committed(v)=>Ok(v[0]),
            BatchEnqueue::FingerprintConflict{..}=>Ok(Enqueue::FingerprintConflict),
        }
    }
    /// The entire input list is one transaction. Conflicts, cycles and invalid
    /// inputs leave no newly admitted jobs or dependency edges behind.
    pub fn enqueue_batch(&mut self, inputs:&[EnqueueInput<'_>])->Result<BatchEnqueue> {
        let tx=self.tx()?;
        let mut results=Vec::with_capacity(inputs.len());
        for (index,input) in inputs.iter().enumerate() {
            let EnqueueInput{id,fingerprint,payload,priority,mode,deps,retry,max_attempts}=*input;
            if id.is_empty() || fingerprint.is_empty() || (mode==Mode::LegacyFifo && !deps.is_empty()) {
                return Err(rusqlite::Error::InvalidQuery)
            }
            let old:Option<(String,String)>=tx.query_row("SELECT fingerprint,payload FROM jobs WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
            if let Some((old,old_payload))=old {
                if old!=fingerprint || old_payload!=payload {
                    return Ok(BatchEnqueue::FingerprintConflict{index,id:id.to_owned()})
                }
                results.push(Enqueue::Duplicate);
                continue;
            }
            tx.execute("INSERT INTO jobs(id,fingerprint,payload,priority,mode,retry,max_attempts,status)
                VALUES (?1,?2,?3,?4,?5,?6,?7,'QUEUED')",params![id,fingerprint,payload,priority,Self::mode(mode),
                i64::from(retry==RetryPolicy::VerifiedReadOnly && mode!=Mode::LegacyFifo),max_attempts.max(1)])?;
            for dep in deps {
                if dep.is_empty() {return Err(rusqlite::Error::InvalidQuery)}
                tx.execute("INSERT OR IGNORE INTO dependencies(job_id,prerequisite) VALUES (?1,?2)",params![id,dep])?;
            }
            let cycle:bool=tx.query_row("WITH RECURSIVE reach(x) AS (
                SELECT prerequisite FROM dependencies WHERE job_id=?1
                UNION SELECT d.prerequisite FROM dependencies d JOIN reach r ON d.job_id=r.x)
                SELECT EXISTS(SELECT 1 FROM reach WHERE x=?1)",[id],|r|r.get(0))?;
            if cycle {return Err(rusqlite::Error::InvalidQuery)}
            results.push(Enqueue::Inserted);
        }
        tx.commit()?; Ok(BatchEnqueue::Committed(results))
    }
    pub fn status(&self,id:&str)->Result<Option<String>> {
        self.conn.query_row("SELECT status FROM jobs WHERE id=?1",[id],|r|r.get(0)).optional()
    }
    pub fn claim(&mut self, mode:Mode, worker:&str, now:i64, ttl:i64)->Result<Option<Job>> {
        if worker.is_empty() || ttl<=0 {return Err(rusqlite::Error::InvalidQuery)}
        let expires=now.checked_add(ttl).ok_or(rusqlite::Error::InvalidQuery)?;
        let tx=self.tx()?;
        let m=Self::mode(mode);
        // Preserve single-worker FIFO, and never skip a still-running legacy task.
        if mode==Mode::LegacyFifo {
            let running:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE mode=0 AND status='RUNNING')",[],|r|r.get(0))?;
            if running {return Ok(None)}
        }
        let selected:Option<(String,String,i64)>=tx.query_row(
          "SELECT j.id,j.payload,j.attempts FROM jobs j WHERE j.mode=?1 AND j.status='QUEUED'
           AND j.attempts<j.max_attempts AND NOT EXISTS (
             SELECT 1 FROM dependencies d LEFT JOIN jobs p ON d.prerequisite=p.id
             WHERE d.job_id=j.id AND (p.id IS NULL OR p.status NOT IN ('VERIFIED','SUPERSEDED')))
           ORDER BY CASE WHEN ?1=2 THEN j.priority ELSE 0 END DESC,j.seq ASC LIMIT 1",[m],
          |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let Some((id,payload,prior))=selected else {return Ok(None)};
        let attempt=prior+1;
        tx.execute("UPDATE jobs SET status='RUNNING',attempts=?1,worker=?2,lease_expires=?3
          WHERE id=?4 AND status='QUEUED'",params![attempt,worker,expires,id])?;
        tx.execute("INSERT INTO queue_receipts(job_id,attempt,worker,status,delivery,started_at)
            VALUES(?1,?2,?3,'RUNNING','NONE',?4)",params![id,attempt,worker,now])?;
        tx.commit()?;
        Ok(Some(Job{id,payload,attempt,worker:worker.to_owned(),lease_expires:expires}))
    }
    pub fn renew(&mut self,job:&Job,now:i64,ttl:i64)->Result<bool> {
        if ttl<=0 {return Err(rusqlite::Error::InvalidQuery)}
        let expires=now.checked_add(ttl).ok_or(rusqlite::Error::InvalidQuery)?;
        let tx=self.tx()?;
        let n=tx.execute("UPDATE jobs SET lease_expires=?1 WHERE id=?2 AND status='RUNNING'
          AND worker=?3 AND attempts=?4 AND lease_expires>?5",
          params![expires,job.id,job.worker,job.attempt,now])?;
        tx.commit()?; Ok(n==1)
    }
    /// Finish only the live owner/attempt. A graph retry requires a previously
    /// verified read-only policy; caller cannot request retry of legacy jobs.
    pub fn finish(&mut self,job:&Job,now:i64,success:bool,receipt:&str)->Result<bool> {
        let tx=self.tx()?;
        let n=tx.execute("UPDATE jobs SET status=CASE
            WHEN ?1 AND mode=0 THEN 'COMPLETED' WHEN ?1 THEN 'VERIFIED'
            WHEN retry=1 AND attempts<max_attempts THEN 'QUEUED' ELSE 'FAILED' END,
            receipt=?2,worker=NULL,lease_expires=NULL WHERE id=?3 AND status='RUNNING'
            AND worker=?4 AND attempts=?5 AND lease_expires>?6",
          params![success,receipt,job.id,job.worker,job.attempt,now])?;
        if n==1 {
            let status:String=tx.query_row("SELECT status FROM jobs WHERE id=?1",[&job.id],|r|r.get(0))?;
            let delivery=if status=="QUEUED" {"NONE"}else{"PENDING"};
            let attempt_status=if status=="QUEUED" {"RETRY"}else{&status};
            let updated=tx.execute("UPDATE queue_receipts SET status=?1,body=?2,delivery=?3,finished_at=?4
                WHERE job_id=?5 AND attempt=?6 AND status='RUNNING'",
                params![attempt_status,receipt,delivery,now,job.id,job.attempt])?;
            if updated!=1{return Err(rusqlite::Error::InvalidQuery);}
        }
        tx.commit()?; Ok(n==1)
    }
    /// Startup/reconciliation for local synthetic queue. Legacy RUNNING rows
    /// always become INTERRUPTED (including nonexpired leases). Graph tasks
    /// may replay only if explicitly classified read-only; uncertain blocked.
    pub fn recover(&mut self,now:i64)->Result<usize>{
        let tx=self.tx()?;
        let pending={
            let mut stmt=tx.prepare("SELECT id,attempts FROM jobs WHERE status='RUNNING' AND (mode=0 OR lease_expires<=?1) ORDER BY seq")?;
            let rows=stmt.query_map([now],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?)))?;
            rows.collect::<Result<Vec<_>>>()?
        };
        let n=tx.execute("UPDATE jobs SET status=CASE WHEN mode=0 THEN 'INTERRUPTED'
            WHEN attempts>=max_attempts THEN 'FAILED'
            WHEN retry=1 THEN 'QUEUED' ELSE 'BLOCKED' END,
            worker=NULL,lease_expires=NULL WHERE status='RUNNING'
            AND (mode=0 OR lease_expires<=?1)",[now])?;
        for (id,attempt) in pending {
            let status:String=tx.query_row("SELECT status FROM jobs WHERE id=?1",[&id],|r|r.get(0))?;
            let reason=if status=="QUEUED" {"EXPIRED_RETRY"}else{&status};
            if tx.execute("UPDATE queue_receipts SET status=?1,finished_at=?2,delivery='NONE'
                WHERE job_id=?3 AND attempt=?4 AND status='RUNNING'",params![reason,now,id,attempt])?!=1 {
                return Err(rusqlite::Error::InvalidQuery)
            }
        }
        tx.commit()?;Ok(n)
    }
    fn receipt_row(r:&rusqlite::Row<'_>)->Result<ReceiptRecord> {
        Ok(ReceiptRecord{id:r.get(0)?,attempt:r.get(1)?,worker:r.get(2)?,status:r.get(3)?,
            body:r.get(4)?,delivery:r.get(5)?,started_at:r.get(6)?,finished_at:r.get(7)?,delivery_error:r.get(8)?})
    }
    pub fn receipt_history(&self,id:&str)->Result<Vec<ReceiptRecord>> {
        let mut stmt=self.conn.prepare("SELECT job_id,attempt,worker,status,body,delivery,started_at,finished_at,delivery_error
            FROM queue_receipts WHERE job_id=?1 ORDER BY attempt")?;
        let rows=stmt.query_map([id],Self::receipt_row)?;
        rows.collect()
    }
    /// Terminal receipts stored atomically with terminal state. No execution
    /// replay needed for delivery. UNKNOWN migrated receipts excluded.
    pub fn pending_receipts(&self)->Result<Vec<ReceiptRecord>> {
        let mut stmt=self.conn.prepare("SELECT r.job_id,r.attempt,r.worker,r.status,r.body,r.delivery,r.started_at,r.finished_at,r.delivery_error
            FROM queue_receipts r JOIN jobs j ON j.id=r.job_id
            WHERE r.delivery='PENDING' ORDER BY j.seq,r.attempt")?;
        let rows=stmt.query_map([],Self::receipt_row)?;
        rows.collect()
    }
    /// The caller must verify exact remote receipt body before acknowledging.
    /// Idempotent for same body; wrong/stale attempt cannot acknowledge another.
    pub fn mark_receipt_delivered(&mut self,id:&str,attempt:i64,body:&str)->Result<bool> {
        let tx=self.tx()?;
        let state:Option<String>=tx.query_row("SELECT delivery FROM queue_receipts
            WHERE job_id=?1 AND attempt=?2 AND body=?3",params![id,attempt,body],|r|r.get(0)).optional()?;
        match state.as_deref() {
            Some("DELIVERED")=>return Ok(true),
            Some("PENDING")=>(),
            _=>return Ok(false)
        }
        tx.execute("UPDATE queue_receipts SET delivery='DELIVERED',delivery_error=NULL
            WHERE job_id=?1 AND attempt=?2",params![id,attempt])?;
        tx.execute("INSERT INTO queue_delivery_events(job_id,attempt,outcome) VALUES(?1,?2,'DELIVERED')",params![id,attempt])?;
        tx.commit()?;Ok(true)
    }
    /// Stores only caller-supplied safe diagnostic text. Ambiguous delivery
    /// retains PENDING; cannot authorize a repeat write or execution.
    pub fn record_delivery_failure(&mut self,id:&str,attempt:i64,body:&str,reason:&str)->Result<bool> {
        let tx=self.tx()?;
        let n=tx.execute("UPDATE queue_receipts SET delivery_error=?1 WHERE job_id=?2
            AND attempt=?3 AND body=?4 AND delivery='PENDING'",params![reason,id,attempt,body])?;
        if n==1 {
            tx.execute("INSERT INTO queue_delivery_events(job_id,attempt,outcome,detail) VALUES(?1,?2,'DELIVERY_FAILED',?3)",
                params![id,attempt,reason])?;
        }
        tx.commit()?;Ok(n==1)
    }
    pub fn delivery_diagnostics(&self,id:&str)->Result<Vec<DeliveryDiagnostic>> {
        let mut s=self.conn.prepare("SELECT seq,job_id,attempt,outcome,detail FROM queue_delivery_events WHERE job_id=?1 ORDER BY seq")?;
        let rows=s.query_map([id],|r|Ok(DeliveryDiagnostic{sequence:r.get(0)?,id:r.get(1)?,attempt:r.get(2)?,outcome:r.get(3)?,detail:r.get(4)?}))?;
        rows.collect()

    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn add(q:&mut Queue,id:&str,p:i64,m:Mode,deps:&[&str],retry:RetryPolicy)->Enqueue {
        q.enqueue(id,"fp","{}",p,m,deps,retry,2).unwrap()
    }
    #[test] fn fifo_fingerprint_and_interrupt() {
        let mut q=Queue::memory().unwrap(); let m=Mode::LegacyFifo;
        assert_eq!(add(&mut q,"a",0,m,&[],RetryPolicy::NeverReplay),Enqueue::Inserted);
        assert_eq!(add(&mut q,"a",9,m,&[],RetryPolicy::NeverReplay),Enqueue::Duplicate);
        assert_eq!(q.enqueue("a","changed","{}",0,m,&[],RetryPolicy::NeverReplay,2).unwrap(),Enqueue::FingerprintConflict);
        add(&mut q,"b",99,m,&[],RetryPolicy::NeverReplay);
        assert_eq!(q.claim(m,"w",0,20).unwrap().unwrap().id,"a");
        assert!(q.claim(m,"x",1,20).unwrap().is_none());
        assert_eq!(q.recover(2).unwrap(),1);
        assert_eq!(q.status("a").unwrap().as_deref(),Some("INTERRUPTED"));
        let b=q.claim(m,"w",3,20).unwrap().unwrap(); assert_eq!(b.id,"b");
        assert!(q.finish(&b,4,true,"ok").unwrap());
        assert_eq!(q.status("b").unwrap().as_deref(),Some("COMPLETED"));
    }
    #[test] fn priority_dependencies_and_cycle() {
        let mut q=Queue::memory().unwrap(); let m=Mode::ExperimentalPriority;
        add(&mut q,"child",99,m,&["parent"],RetryPolicy::NeverReplay);
        add(&mut q,"low",0,m,&[],RetryPolicy::NeverReplay);
        add(&mut q,"parent",5,m,&[],RetryPolicy::NeverReplay);
        let p=q.claim(m,"w",0,20).unwrap().unwrap(); assert_eq!(p.id,"parent");
        assert!(q.finish(&p,1,true,"verified").unwrap());
        assert_eq!(q.claim(m,"x",2,20).unwrap().unwrap().id,"child");
        add(&mut q,"a",0,m,&["b"],RetryPolicy::NeverReplay);
        assert!(q.enqueue("b","fp","{}",0,m,&["a"],RetryPolicy::NeverReplay,2).is_err());
        assert!(q.status("b").unwrap().is_none());
    }
    #[test] fn expired_owner_and_retry_budget() {
        let mut q=Queue::memory().unwrap(); let m=Mode::AgenticFifo;
        add(&mut q,"a",0,m,&[],RetryPolicy::VerifiedReadOnly);
        let first=q.claim(m,"w",0,10).unwrap().unwrap();
        assert!(q.renew(&first,5,10).unwrap()); assert_eq!(q.recover(10).unwrap(),0);
        assert_eq!(q.recover(16).unwrap(),1);
        let second=q.claim(m,"w",16,10).unwrap().unwrap(); assert_eq!(second.attempt,2);
        assert!(!q.finish(&first,17,true,"stale").unwrap()); 
        assert!(q.finish(&second,17,false,"failed").unwrap());
        assert_eq!(q.status("a").unwrap().as_deref(),Some("FAILED"));
        add(&mut q,"b",0,m,&[],RetryPolicy::NeverReplay);
        let b=q.claim(m,"w",18,10).unwrap().unwrap();
        assert_eq!(q.recover(29).unwrap(),1);
        assert_eq!(q.status("b").unwrap().as_deref(),Some("BLOCKED"));
        assert!(!q.finish(&b,30,true,"late").unwrap());
    }
    #[test] fn missing_dependencies_stay_queued_and_failed_prereq_blocks() {
        let mut q=Queue::memory().unwrap(); let m=Mode::AgenticFifo;
        add(&mut q,"child",5,m,&["missing"],RetryPolicy::NeverReplay);
        assert!(q.claim(m,"w",0,10).unwrap().is_none());
        add(&mut q,"missing",10,m,&[],RetryPolicy::NeverReplay);
        let parent=q.claim(m,"w",0,10).unwrap().unwrap();
        assert!(q.finish(&parent,1,false,"not verified").unwrap());
        assert_eq!(q.status("missing").unwrap().as_deref(),Some("FAILED"));
        assert!(q.claim(m,"w",2,10).unwrap().is_none());
    }
    #[test] fn explicit_safe_retry_requeues_failed_verification() {
        let mut q=Queue::memory().unwrap(); let m=Mode::AgenticFifo;
        add(&mut q,"task",0,m,&[],RetryPolicy::VerifiedReadOnly);
        let one=q.claim(m,"w",0,10).unwrap().unwrap();
        assert!(q.finish(&one,1,false,"rejected output").unwrap());
        assert_eq!(q.status("task").unwrap().as_deref(),Some("QUEUED"));
        let two=q.claim(m,"w",2,10).unwrap().unwrap();
        assert_eq!(two.attempt,2);
        assert!(!q.renew(&one,3,10).unwrap());
        assert!(q.finish(&two,3,true,"accepted output").unwrap());
    }
    #[test] fn simultaneous_workers_claim_distinct_tasks() {
        let path=std::env::temp_dir().join(format!("bridge-rust-queue-concurrent-{}-{}.sqlite",std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let m=Mode::AgenticFifo;
        let mut q=Queue::create(&path).unwrap();
        add(&mut q,"a",0,m,&[],RetryPolicy::NeverReplay);
        add(&mut q,"b",0,m,&[],RetryPolicy::NeverReplay);
        drop(q);
        let barrier=std::sync::Arc::new(std::sync::Barrier::new(2));
        let workers:Vec<_>=["w1","w2"].into_iter().map(|worker| {
            let path=path.clone(); let barrier=barrier.clone();
            std::thread::spawn(move || {
                let mut q=Queue::reopen(&path).unwrap();
                barrier.wait();
                q.claim(m,worker,0,10).unwrap().unwrap().id
            })
        }).collect();
        let mut ids:Vec<_>=workers.into_iter().map(|t|t.join().unwrap()).collect();
        ids.sort(); assert_eq!(ids,vec!["a".to_owned(),"b".to_owned()]);
        std::fs::remove_file(path).unwrap();
    }
    #[test] fn sqlite_persistence_and_competing_claims() {
       let path=std::env::temp_dir().join(format!("bridge-rust-queue-{}-{}.sqlite",std::process::id(),
           std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
       let m=Mode::AgenticFifo;
       let mut q=Queue::create(&path).unwrap();
       add(&mut q,"a",0,m,&[],RetryPolicy::NeverReplay);
       let mut other=Queue::reopen(&path).unwrap();
       let job=q.claim(m,"w",0,20).unwrap().unwrap();
       assert!(other.claim(m,"x",1,20).unwrap().is_none());
       drop(q);
       assert_eq!(other.status("a").unwrap().as_deref(),Some("RUNNING"));
       assert!(other.finish(&job,2,true,"ok").unwrap());
       drop(other); std::fs::remove_file(path).unwrap();
    }
}
