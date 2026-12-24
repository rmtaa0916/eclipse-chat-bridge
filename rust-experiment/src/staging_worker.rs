//! Opt-in, bounded staging orchestration. Never invokes real bridge actions.
//! State, document identity and a unique staging marker must all agree.
//! One worker owns an isolated state directory; receipt publication is serial.

use crate::{
    docs_sync::{self, Snapshot, Transport},
    protocol::{self, Action, Protocol, Request},
    queue::{BatchEnqueue, EnqueueInput, Enqueue, Job, Mode, Queue, RetryPolicy},
    runner::{Fixture, FixtureRoot, RunLimits, StopReason},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{fs::{MetadataExt, OpenOptionsExt, PermissionsExt}, io::AsRawFd},
    path::{Path, PathBuf},
    sync::{Arc, Barrier, atomic::{AtomicUsize, Ordering}},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const STAGING_MARKER: &str = "RUST_BRIDGE_STAGING_FIXTURES_V1";
const MAX_PER_CYCLE: usize = 4;
const MAX_INTAKE: usize = 32;
const MAX_STAGE_JOBS: usize = 256;
const MAX_WORKERS: usize = 4;
const LEASE_SECONDS: i64 = 30;
const ID_PREFIX: &str = "rustfixture-";
const STATE_VERSION: &str = "rust-bridge-fixture-worker-v1";
const QUEUE_NAME: &str = "fixture-queue.sqlite";
const OUTBOX_NAME: &str = "fixture-outbox.sqlite";

#[derive(Debug)]
pub enum Error {
    Config,
    UnsafeState,
    Busy,
    Protocol(protocol::Error),
    UnsupportedFixture,
    FingerprintConflict,
    Queue(rusqlite::Error),
    Io(io::Error),
    Docs(docs_sync::Error),
    AmbiguousReceipt,
    LostLease,
}
impl From<io::Error> for Error { fn from(e: io::Error) -> Self { Self::Io(e) } }
impl From<rusqlite::Error> for Error { fn from(e: rusqlite::Error) -> Self { Self::Queue(e) } }
impl From<docs_sync::Error> for Error { fn from(e: docs_sync::Error) -> Self { Self::Docs(e) } }
impl From<protocol::Error> for Error { fn from(e: protocol::Error) -> Self { Self::Protocol(e) } }
pub type Result<T> = std::result::Result<T, Error>;

/// Supply the owner-authorized staging document allowlist value independently
/// of the candidate target. There is no built-in document ID or production default.
pub struct StageConfig { id: String, workers: usize }
impl StageConfig {
    pub fn new(expected_staging_id: &str, target_doc_id: &str) -> Result<Self> {
        if expected_staging_id != target_doc_id || !(20..=128).contains(&target_doc_id.len())
            || !target_doc_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        { return Err(Error::Config); }
        Ok(Self { id: target_doc_id.to_owned(), workers: 2 })
    }
    pub fn id(&self) -> &str { &self.id }
    pub fn with_workers(mut self, workers: usize) -> Result<Self> {
        if !(1..=MAX_WORKERS).contains(&workers) { return Err(Error::Config); }
        self.workers = workers;
        Ok(self)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CycleReport {
    pub admitted: usize,
    pub duplicates: usize,
    pub interrupted: usize,
    pub executed: usize,
    pub receipts_confirmed: usize,
    pub peak_active_fixtures: usize,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn owner() -> u32 {
    unsafe extern "C" { fn geteuid() -> u32; }
    unsafe { geteuid() }
}

fn safe_owner_file(path: &Path) -> Result<()> {
    let md = fs::symlink_metadata(path)?;
    if !md.is_file() || md.file_type().is_symlink() || md.nlink() != 1
        || md.uid() != owner() || md.permissions().mode() & 0o077 != 0
    { return Err(Error::UnsafeState); }
    Ok(())
}
fn safe_root(path: &Path) -> Result<()> {
    let md = fs::symlink_metadata(path)?;
    if !path.is_absolute() || path.canonicalize()? != path || !md.is_dir()
        || md.file_type().is_symlink() || md.uid() != owner()
        || md.permissions().mode() & 0o777 != 0o700
    { return Err(Error::UnsafeState); }
    Ok(())
}
fn private_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)?)
}
// Explicit unlock on orderly drop avoids a transient inherited open-file
// description keeping the lock alive across another concurrent fork/exec.
// Preserve the exclusive nonblocking acquisition; never bypass a busy lock.
struct WorkerLock(File);
impl Drop for WorkerLock {
    fn drop(&mut self) {
        // Rust File descriptors are CLOEXEC; explicit LOCK_UN additionally
        // releases the shared open-file-description after orderly shutdown.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}
fn lock_root(path: &Path, create: bool) -> Result<WorkerLock> {
    let file = if create { private_file(path)? } else {
        safe_owner_file(path)?;
        OpenOptions::new().read(true).write(true).open(path)?
    };
    unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
    // LOCK_EX | LOCK_NB. Holding the file descriptor for Worker lifetime
    // excludes concurrent recovery, execution, and slot replacement.
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 { return Err(Error::Busy); }
    Ok(WorkerLock(file))
}

fn classify(request: &Request) -> Result<Fixture> {
    if request.protocol != Protocol::Chatgpt || !request.id.starts_with(ID_PREFIX) {
        return Err(Error::UnsupportedFixture);
    }
    let Action::ReadFile { path, start_line: 1, line_count: 120 } = &request.action else {
        return Err(Error::UnsupportedFixture);
    };
    // These are virtual selectors, NOT real filenames. All programs are
    // fixed in runner.rs. Request content can never select an executable/argv.
    match path.as_str() {
        "rust-fixture/success" => Ok(Fixture::Success),
        "rust-fixture/nonzero" => Ok(Fixture::Nonzero),
        "rust-fixture/timeout" => Ok(Fixture::Timeout),
        "rust-fixture/output-flood" => Ok(Fixture::OutputFlood),
        "rust-fixture/environment" => Ok(Fixture::Environment),
        "rust-fixture/cwd" => Ok(Fixture::Cwd),
        _ => Err(Error::UnsupportedFixture),
    }
}

fn checked_text(snapshot: &Snapshot, id: &str) -> docs_sync::Result<String> {
    if snapshot.id != id || snapshot.revision.is_empty() { return Err(docs_sync::Error::IdentityMismatch); }
    let mut end = 1usize;
    let mut body = String::new();
    for run in &snapshot.runs {
        if run.start != end || run.start.checked_add(run.text.encode_utf16().count()) != Some(run.end)
            || body.len().saturating_add(run.text.len()) > protocol::MAX_DOCUMENT_BYTES
        { return Err(docs_sync::Error::InvalidDocument); }
        end = run.end;
        body.push_str(&run.text);
    }
    if !body.ends_with('\n') || body.lines().filter(|l| *l == STAGING_MARKER).count() != 1
        || body.lines().filter(|l| *l == docs_sync::CHAT_START).count() != 1
        || body.lines().filter(|l| *l == docs_sync::CHAT_END).count() != 1
    { return Err(docs_sync::Error::InvalidMarker); }
    let mut lines = body.lines();
    if lines.find(|l| *l == docs_sync::CHAT_START).is_none()
        || lines.find(|l| *l == docs_sync::CHAT_END).is_none()
    { return Err(docs_sync::Error::InvalidMarker); }
    Ok(body)
}

// Every sync fetch repeats the identity/marker verification, not only intake.
struct StageTransport<'a, T> { inner: &'a mut T, id: &'a str }
impl<T: Transport> Transport for StageTransport<'_, T> {
    fn revision(&mut self, id: &str) -> docs_sync::Result<Option<String>> {
        if id != self.id { return Err(docs_sync::Error::IdentityMismatch); }
        self.inner.revision(id)
    }
    fn fetch(&mut self, id: &str) -> docs_sync::Result<Snapshot> {
        if id != self.id { return Err(docs_sync::Error::IdentityMismatch); }
        let doc = self.inner.fetch(id)?;
        checked_text(&doc, id)?;
        Ok(doc)
    }
    fn guarded_update(&mut self, id: &str, patch: &docs_sync::Patch) -> docs_sync::Result<String> {
        if id != self.id { return Err(docs_sync::Error::IdentityMismatch); }
        self.inner.guarded_update(id, patch)
    }
}

pub struct StagingWorker {
    root: PathBuf,
    config: StageConfig,
    queue: Queue,
    outbox: Connection,
    _lock: WorkerLock,
}
impl StagingWorker {
    pub fn document_id(&self) -> &str { self.config.id() }
    /// Must point to a nonexistent directory under an owned/safe parent.
    pub fn create(root: &Path, config: StageConfig) -> Result<Self> {
        FixtureRoot::create(root)?;
        safe_root(root)?;
        let lock = lock_root(&root.join("worker.lock"), true)?;
        let mut marker = private_file(&root.join("staging-identity"))?;
        writeln!(marker, "{STATE_VERSION}\n{}", config.id)?;
        marker.sync_all()?;
        let queue_path = root.join(QUEUE_NAME);
        let queue = Queue::create(&queue_path)?;
        fs::set_permissions(&queue_path, fs::Permissions::from_mode(0o600))?;
        private_file(&root.join(OUTBOX_NAME))?;
        let outbox = Connection::open(root.join(OUTBOX_NAME))?;
        outbox.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
          CREATE TABLE delivery(id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('INFLIGHT','ACKED')));")?;
        Ok(Self { root: root.to_owned(), config, queue, outbox, _lock: lock })
    }

    /// Refuses non-staging identity files, symlinked databases, shared roots,
    /// changed document IDs, and simultaneous workers.
    pub fn reopen(root: &Path, config: StageConfig) -> Result<Self> {
        safe_root(root)?;
        let lock = lock_root(&root.join("worker.lock"), false)?;
        let identity = root.join("staging-identity");
        safe_owner_file(&identity)?;
        if identity.metadata()?.len() > 512
            || fs::read_to_string(identity)? != format!("{STATE_VERSION}\n{}\n", config.id)
        { return Err(Error::UnsafeState); }
        for name in [QUEUE_NAME, OUTBOX_NAME] {
            safe_owner_file(&root.join(name))?;
            for suffix in ["-journal", "-wal", "-shm"] {
                let p = root.join(format!("{name}{suffix}"));
                match fs::symlink_metadata(&p) {
                    Ok(_) => safe_owner_file(&p)?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let queue = Queue::reopen(&root.join(QUEUE_NAME))?;
        let outbox = Connection::open_with_flags(root.join(OUTBOX_NAME), rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        outbox.execute_batch("PRAGMA synchronous=FULL;")?;
        // Validate schema before accepting work.
        outbox.query_row("SELECT count(*) FROM delivery", [], |_| Ok(()))?;
        Ok(Self { root: root.to_owned(), config, queue, outbox, _lock: lock })
    }

    fn queue_read(&self) -> Result<Connection> {
        Ok(Connection::open_with_flags(self.root.join(QUEUE_NAME), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?)
    }
    fn delivery_state(&self, id: &str) -> Result<Option<String>> {
        Ok(self.outbox.query_row("SELECT state FROM delivery WHERE id=?1", [id], |r| r.get(0)).optional()?)
    }
    fn mark(&self, id: &str, state: &str) -> Result<()> {
        self.outbox.execute("INSERT INTO delivery(id,state) VALUES (?1,?2)
          ON CONFLICT(id) DO UPDATE SET state=excluded.state", params![id,state])?;
        Ok(())
    }
    fn matching_slot(body: &str, id: &str, result: &Value) -> bool {
        let Some((_, after)) = body.split_once(&format!("{}\n", docs_sync::CHAT_START)) else { return false };
        let Some((slot, _)) = after.split_once(docs_sync::CHAT_END) else { return false };
        serde_json::from_str::<Value>(slot.trim()).ok().is_some_and(|v| v == json!({"id": id, "result": result}))
    }
    /// Result and queue terminal status are committed atomically by Queue::finish.
    /// Separate durable delivery journal marks INFLIGHT before any Docs update.
    /// A restart verifies an uncertain acknowledgement without republishing.
    fn deliver_pending<T: Transport>(&mut self, transport: &mut T, remaining: usize) -> Result<usize> {
        let db = self.queue_read()?;
        let mut stmt = db.prepare("SELECT id,status,attempts,receipt FROM jobs
          WHERE status IN ('COMPLETED','VERIFIED','FAILED','INTERRUPTED') ORDER BY seq")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?,r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,r.get::<_, Option<String>>(3)?)))?;
        let mut count = 0;
        for row in rows {
            if count >= remaining { break; }
            let (id, status, attempt, raw) = row?;
            if !protocol::valid_id(&id) || !id.starts_with(ID_PREFIX) { return Err(Error::UnsafeState); }
            let prior = self.delivery_state(&id)?;
            if prior.as_deref() == Some("ACKED") {
                // Reconcile ledger only from durable previously acknowledged
                // outbox state. Migrated UNKNOWN receipts remain historical.
                if let Some(ref body)=raw { let _=self.queue.mark_receipt_delivered(&id,attempt,body)?; }
                continue;
            }
            let result = if status == "INTERRUPTED" || (status == "FAILED" && raw.is_none()) {
                json!({"status":"interrupted","action":"fixture","attempt":attempt,
                    "note":"Interrupted before terminal receipt; not replayed."})
            } else {
                serde_json::from_str::<Value>(raw.as_deref().ok_or(Error::UnsafeState)?)
                    .map_err(|_| Error::UnsafeState)?
            };
            if result.to_string().chars().count() > 650 { return Err(Error::UnsafeState); }
            let doc_id = self.config.id();
            let mut guard = StageTransport { inner: transport, id: doc_id };
            if prior.as_deref() == Some("INFLIGHT") {
                let snapshot = guard.fetch(doc_id)?;
                let body = checked_text(&snapshot, doc_id)?;
                if !Self::matching_slot(&body, &id, &result) {
                    // Could have been applied then changed, or not applied at
                    // all. Never guess. Stop before executing any later jobs.
                    return Err(Error::AmbiguousReceipt);
                }
            } else {
                self.mark(&id, "INFLIGHT")?;
                // A definite conflict is also handled conservatively: any
                // error leaves INFLIGHT, requiring exact readback to resume.
                if let Err(e)=docs_sync::sync_chatgpt(&mut guard, doc_id, &id, &result) {
                    if let Some(ref body)=raw { let _=self.queue.record_delivery_failure(&id,attempt,body,"guarded Docs sync failed or uncertain")?; }
                    return Err(e.into())
                }
            }
            self.mark(&id, "ACKED")?;
            if let Some(ref body)=raw { let _=self.queue.mark_receipt_delivered(&id,attempt,body)?; }
            count += 1;
        }
        Ok(count)
    }

    pub fn cycle<T: Transport>(&mut self, transport: &mut T) -> Result<CycleReport> {
        let mut report = CycleReport::default();
        // Validate document and every request before mutation/authorization.
        let id = self.config.id();
        let mut guard = StageTransport { inner: transport, id };
        let snapshot = guard.fetch(id)?;
        let body = checked_text(&snapshot, id)?;
        let requests = protocol::parse_document(&body)?;
        if requests.len() > MAX_INTAKE { return Err(Error::UnsupportedFixture); }
        let db = self.queue_read()?;
        let total: usize = db.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))?;
        let mut new = 0usize;
        for request in &requests {
            classify(request)?;
            let prior: Option<String> = db.query_row("SELECT fingerprint FROM jobs WHERE id=?1",
                [&request.id], |r| r.get(0)).optional()?;
            if let Some(p) = prior {
                if p != request.fingerprint { return Err(Error::FingerprintConflict); }
            } else { new += 1; }
        }
        if total.saturating_add(new) > MAX_STAGE_JOBS { return Err(Error::UnsupportedFixture); }
        drop(db);
        // The staging flock excludes any other execution owner. Because every
        // claim uses one attempt with NeverReplay, advance the recovery clock
        // past this experiment's bounded lease so abandoned in-flight fixtures
        // become FAILED with no receipt, never replayed.
        report.interrupted = self.queue.recover(now().saturating_add(LEASE_SECONDS + 1))?;
        report.receipts_confirmed = self.deliver_pending(transport, MAX_PER_CYCLE)?;
        if report.receipts_confirmed >= MAX_PER_CYCLE { return Ok(report); }
        let payloads:Vec<String>=requests.iter().map(|r|r.payload.to_string()).collect();
        let inputs:Vec<EnqueueInput<'_>>=requests.iter().zip(payloads.iter()).map(|(r,p)|EnqueueInput {
            id:&r.id,fingerprint:&r.fingerprint,payload:p,priority:0,mode:Mode::AgenticFifo,
            deps:&[],retry:RetryPolicy::NeverReplay,max_attempts:1,
        }).collect();
        match self.queue.enqueue_batch(&inputs)? {
            BatchEnqueue::FingerprintConflict{..}=>return Err(Error::FingerprintConflict),
            BatchEnqueue::Committed(outcomes)=>for status in outcomes {
                match status {
                    Enqueue::Inserted=>report.admitted+=1,
                    Enqueue::Duplicate=>report.duplicates+=1,
                    Enqueue::FingerprintConflict=>return Err(Error::FingerprintConflict),
                }
            }
        }
        // Claim up to the explicit worker cap. Run only independent, fixed
        // read-only synthetic fixtures in parallel. Complete durable receipts
        // in claim order before publishing them serially to one diagnostic slot.
        while report.receipts_confirmed < MAX_PER_CYCLE {
            let width = self.config.workers.min(MAX_PER_CYCLE - report.receipts_confirmed);
            let mut jobs = Vec::new();
            for worker in 0..width {
                let label = format!("staging-fixture-{worker}");
                let Some(job) = self.queue.claim(Mode::AgenticFifo, &label, now(), LEASE_SECONDS)? else { break };
                jobs.push(job);
            }
            if jobs.is_empty() { break; }
            let root = &self.root;
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(jobs.len()));
            let results = thread::scope(|scope| {
                let mut handles = Vec::new();
                for job in &jobs {
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    let barrier = Arc::clone(&barrier);
                    handles.push(scope.spawn(move || {
                        barrier.wait();
                        execute_fixture(root, job, &active, &peak)
                    }));
                }
                handles.into_iter().map(|h| h.join().unwrap_or(Err(Error::UnsafeState))).collect::<Vec<_>>()
            });
            report.peak_active_fixtures = report.peak_active_fixtures.max(peak.load(Ordering::Relaxed));
            for (job, outcome) in jobs.iter().zip(results) {
                let (success, receipt, fixture_dir) = outcome?;
                if !self.queue.finish(job, now(), success, &receipt.to_string())? { return Err(Error::LostLease); }
                report.executed += 1;
                fs::remove_dir_all(&fixture_dir)?;
            }
            report.receipts_confirmed += self.deliver_pending(transport, MAX_PER_CYCLE - report.receipts_confirmed)?;
        }
        Ok(report)
    }
}

fn execute_fixture(root: &Path, job: &Job, active: &AtomicUsize, peak: &AtomicUsize)
    -> Result<(bool, Value, PathBuf)> {
    let request = protocol::parse_request(Protocol::Chatgpt, &job.payload)?;
    if request.id != job.id { return Err(Error::UnsafeState); }
    let fixture = classify(&request)?;
    let fixture_dir = root.join(format!("fixture-{}-{}", job.id, job.attempt));
    let fixture_root = FixtureRoot::create(&fixture_dir)?;
    let limits = RunLimits {
        timeout: Duration::from_millis(100), retained_bytes: 64, generated_bytes: 1024,
    };
    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
    peak.fetch_max(count, Ordering::SeqCst);
    let run = fixture_root.run_fixture(Path::new("."), fixture, limits);
    active.fetch_sub(1, Ordering::SeqCst);
    let run = run?;
    let success = run.reason == StopReason::Completed && run.exit_code == Some(0);
    let reason = match run.reason { StopReason::Completed => "completed",
        StopReason::Timeout => "timeout", StopReason::OutputLimit => "output-limit" };
    let stdout = if matches!(fixture, Fixture::Cwd) {
        if success { "[private fixture directory]".to_owned() } else { "".to_owned() }
    } else { String::from_utf8_lossy(&run.stdout).into_owned() };
    let receipt = json!({"status":if success {"completed"} else {"failed"},
        "action":"fixture","attempt":job.attempt,"result":{"reason":reason,"exit_code":run.exit_code,
            "signal":run.signal,"output":stdout,"stderr":String::from_utf8_lossy(&run.stderr),
            "truncated":run.truncated,"generated_bytes":run.generated_bytes}});
    Ok((success, receipt, fixture_dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docs_sync::{Patch, TextRun};

    const TEST_ID: &str = "synthetic-staging-doc-0123456";
    static SERIAL: AtomicUsize = AtomicUsize::new(0);

    fn config() -> StageConfig { StageConfig::new(TEST_ID,TEST_ID).unwrap() }
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let id = SERIAL.fetch_add(1,Ordering::Relaxed);
            Self(std::env::temp_dir().canonicalize().unwrap().join(format!("stage-worker-test-{}-{id}", std::process::id())))
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    fn frame(id: &str,path: &str) -> String {
        let (a,b) = Protocol::Chatgpt.markers();
        format!("{a}\n{}\n{b}\n", json!({"id":id,"action":"read_file","path":path}))
    }
    struct Mock {
        text: String, rev: usize, writes: usize,
        ambiguous: bool, apply_before_error: bool,
        wrong_id: bool,
    }
    impl Mock {
        fn new(frames: &[String]) -> Self {
            Self {
                text: format!("{STAGING_MARKER}\n{}\nold\n{}\n{}", docs_sync::CHAT_START, docs_sync::CHAT_END, frames.concat()),
                rev: 1, writes: 0, ambiguous: false, apply_before_error: false, wrong_id: false,
            }
        }
    }
    impl Transport for Mock {
        fn revision(&mut self,id:&str) -> docs_sync::Result<Option<String>> {
            assert_eq!(id, TEST_ID); Ok(Some(self.rev.to_string()))
        }
        fn fetch(&mut self,id:&str) -> docs_sync::Result<Snapshot> {
            assert_eq!(id, TEST_ID);
            Ok(Snapshot {
                id: if self.wrong_id { "wrong".into() } else { id.to_owned() },
                title: "Synthetic fixture staging only".into(), revision:self.rev.to_string(),
                runs:vec![TextRun { start:1,end:1+self.text.encode_utf16().count(),text:self.text.clone() }],
            })
        }
        fn guarded_update(&mut self,id:&str,patch:&Patch) -> docs_sync::Result<String> {
            assert_eq!(id, TEST_ID);
            assert_eq!(patch.required_revision,self.rev.to_string());
            self.writes+=1;
            if !self.ambiguous || self.apply_before_error {
                let mut units:Vec<u16>=self.text.encode_utf16().collect();
                units.splice(patch.start-1..patch.end-1,patch.insert.encode_utf16());
                self.text=String::from_utf16(&units).unwrap();
                self.rev+=1;
            }
            if self.ambiguous { Err(docs_sync::Error::AmbiguousAcknowledgment) } else { Ok(id.to_owned()) }
        }
    }

    #[test]
    fn exact_identity_marker_and_whole_document_validation() {
        assert!(StageConfig::new(TEST_ID,"different-document-123456").is_err());
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config()).unwrap();
        let mut mock=Mock::new(&[frame("rustfixture-0001","rust-fixture/success"),
            frame("rustfixture-0002","actual-project/private.txt")]);
        assert!(matches!(worker.cycle(&mut mock),Err(Error::UnsupportedFixture)));
        assert_eq!(worker.queue.status("rustfixture-0001").unwrap(),None);
        assert_eq!(mock.writes,0);
        let mut mock=Mock::new(&[frame("rustfixture-0001","rust-fixture/success")]);
        mock.text=mock.text.replacen(STAGING_MARKER,"not staging",1);
        assert!(worker.cycle(&mut mock).is_err());
        assert_eq!(mock.writes,0);
        mock=Mock::new(&[frame("rustfixture-0001","rust-fixture/success")]);
        mock.wrong_id=true;
        assert!(worker.cycle(&mut mock).is_err());
        assert_eq!(mock.writes,0);
    }

    #[test]
    fn success_receipt_duplicate_repoll_and_fingerprint_conflict() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config()).unwrap();
        let mut mock=Mock::new(&[frame("rustfixture-0001","rust-fixture/success")]);
        let report=worker.cycle(&mut mock).unwrap();
        assert_eq!((report.admitted,report.executed,report.receipts_confirmed),(1,1,1));
        assert!(mock.text.contains("fixture-ok"));
        assert_eq!(worker.queue.status("rustfixture-0001").unwrap().as_deref(),Some("VERIFIED"));
        let second=worker.cycle(&mut mock).unwrap();
        assert_eq!((second.duplicates,second.executed,second.receipts_confirmed),(1,0,0));
        assert_eq!(mock.writes,1);
        let mut edited=Mock::new(&[frame("rustfixture-0002","rust-fixture/success"),
            frame("rustfixture-0001","rust-fixture/nonzero")]);
        assert!(matches!(worker.cycle(&mut edited),Err(Error::FingerprintConflict)));
        assert_eq!(worker.queue.status("rustfixture-0002").unwrap(),None);
    }

    #[test]
    fn concurrent_real_fixture_invocations_serial_receipts() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config().with_workers(2).unwrap()).unwrap();
        let mut mock=Mock::new(&[frame("rustfixture-0010","rust-fixture/timeout"),
            frame("rustfixture-0011","rust-fixture/timeout"),
            frame("rustfixture-0012","rust-fixture/nonzero")]);
        let result=worker.cycle(&mut mock).unwrap();
        assert_eq!((result.executed,result.receipts_confirmed,result.peak_active_fixtures),(3,3,2));
        assert_eq!(mock.writes,3);
        assert!(mock.text.contains("fixture-error"));
        assert_eq!(worker.queue.status("rustfixture-0010").unwrap().as_deref(),Some("FAILED"));
        assert_eq!(worker.queue.status("rustfixture-0011").unwrap().as_deref(),Some("FAILED"));
        let db=worker.queue_read().unwrap();
        for id in ["rustfixture-0010","rustfixture-0011"] {
            let raw:String=db.query_row("SELECT receipt FROM jobs WHERE id=?1",[id],|r|r.get(0)).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&raw).unwrap()["result"]["reason"],"timeout");
        }
    }

    #[test]
    fn ambiguous_ack_exact_readback_after_restart_never_reexecutes() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config()).unwrap();
        let mut mock=Mock::new(&[frame("rustfixture-0020","rust-fixture/success")]);
        mock.ambiguous=true;
        mock.apply_before_error=true;
        assert!(worker.cycle(&mut mock).is_err());
        assert_eq!(worker.delivery_state("rustfixture-0020").unwrap().as_deref(),Some("INFLIGHT"));
        drop(worker);
        let mut worker=StagingWorker::reopen(&temp.0,config()).unwrap();
        mock.ambiguous=false;
        let report=worker.cycle(&mut mock).unwrap();
        assert_eq!((report.executed,report.receipts_confirmed,report.duplicates),(0,1,1));
        assert_eq!(mock.writes,1);
        let db=worker.queue_read().unwrap();
        let attempts:i64=db.query_row("SELECT attempts FROM jobs WHERE id='rustfixture-0020'",[],|r|r.get(0)).unwrap();
        assert_eq!(attempts,1);
    }

    #[test]
    fn ambiguous_no_readback_blocks_without_write_or_later_execution() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config().with_workers(1).unwrap()).unwrap();
        let mut mock=Mock::new(&[frame("rustfixture-0030","rust-fixture/success"),
            frame("rustfixture-0031","rust-fixture/success")]);
        mock.ambiguous=true;
        assert!(worker.cycle(&mut mock).is_err());
        mock.ambiguous=false;
        assert!(matches!(worker.cycle(&mut mock),Err(Error::AmbiguousReceipt)));
        assert_eq!(mock.writes,1);
        assert_eq!(worker.queue.status("rustfixture-0031").unwrap().as_deref(),Some("QUEUED"));
    }

    #[test]
    fn interrupted_claim_is_recovered_without_execution_and_reported() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config()).unwrap();
        let id="rustfixture-0040";
        let raw=json!({"id":id,"action":"read_file","path":"rust-fixture/success"}).to_string();
        let parsed=protocol::parse_request(Protocol::Chatgpt,&raw).unwrap();
        worker.queue.enqueue(id,&parsed.fingerprint,&raw,0,Mode::AgenticFifo,&[],RetryPolicy::NeverReplay,1).unwrap();
        worker.queue.claim(Mode::AgenticFifo,"staging-fixture-0",now(),LEASE_SECONDS).unwrap().unwrap();
        drop(worker);
        let mut worker=StagingWorker::reopen(&temp.0,config()).unwrap();
        let mut mock=Mock::new(&[frame(id,"rust-fixture/success")]);
        let report=worker.cycle(&mut mock).unwrap();
        assert_eq!((report.interrupted,report.executed,report.receipts_confirmed),(1,0,1));
        assert!(mock.text.contains("not replayed"));
    }

    #[test]
    fn exclusive_lock_denies_concurrent_start_and_reopen_checks_identity() {
        let temp=Temp::new();
        let worker=StagingWorker::create(&temp.0,config()).unwrap();
        assert!(matches!(StagingWorker::reopen(&temp.0,config()),Err(Error::Busy)));
        drop(worker);
        let different="another-staging-document-1234";
        assert!(matches!(StagingWorker::reopen(&temp.0,StageConfig::new(different,different).unwrap()),Err(Error::UnsafeState)));
    }

    #[test]
    fn per_cycle_cap_prevents_unbounded_dispatch() {
        let temp=Temp::new();
        let mut worker=StagingWorker::create(&temp.0,config()).unwrap();
        let frames=(0..6).map(|i|frame(&format!("rustfixture-cap{i}"),"rust-fixture/success")).collect::<Vec<_>>();
        let mut mock=Mock::new(&frames);
        let first=worker.cycle(&mut mock).unwrap();
        assert_eq!((first.admitted,first.executed,first.receipts_confirmed),(6,4,4));
        let second=worker.cycle(&mut mock).unwrap();
        assert_eq!((second.duplicates,second.executed,second.receipts_confirmed),(6,2,2));
    }
}
