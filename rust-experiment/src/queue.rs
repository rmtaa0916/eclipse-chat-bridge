//! Offline Rust experiment. Distinct schema; never use a live Bridge database.
//! Caller supplies a synthetic clock and (for graph jobs) a trusted capability
//! decision. No external execution, authentication or receipt delivery occurs here.
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{path::Path, time::Duration};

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
        let conn=Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let id:i64=conn.query_row("PRAGMA application_id", [], |r|r.get(0))?;
        if id!=APP_ID {return Err(rusqlite::Error::InvalidQuery);}
        Ok(Self{conn})
    }
    fn initialize(conn: Connection) -> Result<Self> {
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
        Ok(Self{conn})
    }
    fn tx(&mut self)->Result<Transaction<'_>> {
        self.conn.transaction_with_behavior(TransactionBehavior::Immediate)
    }
    fn mode(mode:Mode)->i64 {match mode{Mode::LegacyFifo=>0,Mode::AgenticFifo=>1,Mode::ExperimentalPriority=>2}}
    /// Fingerprint is the original protocol-provided identity; the caller is
    /// responsible for SHA-256 verification and canonical serialization.
    pub fn enqueue(&mut self, id:&str, fingerprint:&str, payload:&str, priority:i64,
                   mode:Mode, deps:&[&str], retry:RetryPolicy, max_attempts:i64)->Result<Enqueue> {
        if id.is_empty() || fingerprint.is_empty() || (mode==Mode::LegacyFifo && !deps.is_empty()) {
            return Err(rusqlite::Error::InvalidQuery)
        }
        let tx=self.tx()?;
        let old:Option<String>=tx.query_row("SELECT fingerprint FROM jobs WHERE id=?1",[id],|r|r.get(0)).optional()?;
        if let Some(old)=old {return Ok(if old==fingerprint {Enqueue::Duplicate}else{Enqueue::FingerprintConflict});}
        tx.execute("INSERT INTO jobs(id,fingerprint,payload,priority,mode,retry,max_attempts,status)
          VALUES (?1,?2,?3,?4,?5,?6,?7,'QUEUED')",params![id,fingerprint,payload,priority,Self::mode(mode),
            i64::from(retry==RetryPolicy::VerifiedReadOnly && mode!=Mode::LegacyFifo), max_attempts.max(1)])?;
        for dep in deps {
            if dep.is_empty() {return Err(rusqlite::Error::InvalidQuery)}
            tx.execute("INSERT OR IGNORE INTO dependencies(job_id,prerequisite) VALUES (?1,?2)",params![id,dep])?;
        }
        // Supports forward references; reject cycles atomically even if the
        // last missing node is introduced later.
        let cycle:bool=tx.query_row("WITH RECURSIVE reach(x) AS (
            SELECT prerequisite FROM dependencies WHERE job_id=?1
            UNION SELECT d.prerequisite FROM dependencies d JOIN reach r ON d.job_id=r.x)
            SELECT EXISTS(SELECT 1 FROM reach WHERE x=?1)",[id],|r|r.get(0))?;
        if cycle {return Err(rusqlite::Error::InvalidQuery)}
        tx.commit()?; Ok(Enqueue::Inserted)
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
        tx.commit()?; Ok(n==1)
    }
    /// Startup/reconciliation for local synthetic queue. Legacy RUNNING rows
    /// always become INTERRUPTED (including nonexpired leases). Graph tasks
    /// may replay only if explicitly classified read-only; uncertain blocked.
    pub fn recover(&mut self,now:i64)->Result<usize>{
        let tx=self.tx()?;
        let n=tx.execute("UPDATE jobs SET status=CASE WHEN mode=0 THEN 'INTERRUPTED'
            WHEN attempts>=max_attempts THEN 'FAILED'
            WHEN retry=1 THEN 'QUEUED' ELSE 'BLOCKED' END,
            worker=NULL,lease_expires=NULL WHERE status='RUNNING'
            AND (mode=0 OR lease_expires<=?1)",[now])?;
        tx.commit()?;Ok(n)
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
