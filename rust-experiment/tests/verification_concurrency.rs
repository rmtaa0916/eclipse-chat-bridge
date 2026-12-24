//! Regression tests of actual SQLite Queue implementation (not a formal proof).
//! All writes are under a unique temporary directory; no live services/credentials.
//! Race tests use independent SQLite connections and logical timestamps.
use eclipse_bridge_rust_experiment::queue::{BatchEnqueue, Enqueue, EnqueueInput, Mode, Queue, RetryPolicy};
use std::{fs, path::{Path, PathBuf}, sync::{Arc, Barrier, atomic::{AtomicU64, Ordering}}, thread, time::{SystemTime, UNIX_EPOCH}};

const MODE: Mode = Mode::AgenticFifo;
const NEVER: RetryPolicy = RetryPolicy::NeverReplay;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("eclipse-verify-{}-{stamp}-{n}", std::process::id()));
        fs::create_dir(&p).unwrap();
        let f = Self(p);
        drop(Queue::create(&f.path()).unwrap());
        f
    }
    fn path(&self) -> PathBuf { self.0.join("queue.sqlite") }
    fn open(&self) -> Queue { Queue::reopen(&self.path()).unwrap() }
}
impl Drop for Fixture {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn race<T, F>(path: &Path, f: F) -> Vec<T>
where T: Send + 'static, F: Fn(usize, Queue) -> T + Send + Sync + 'static {
    const WORKERS: usize = 4;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let f = Arc::new(f);
    let jobs: Vec<_> = (0..WORKERS).map(|i| {
        let barrier = Arc::clone(&barrier);
        let f = Arc::clone(&f);
        let path = path.to_owned();
        thread::spawn(move || {
            // Enter the barrier before any fallible SQLite operation.
            barrier.wait();
            f(i, Queue::reopen(&path).unwrap())
        })
    }).collect();
    jobs.into_iter().map(|j| j.join().unwrap()).collect()
}
fn add(q: &mut Queue, id: &str, fp: &str, body: &str, retry: RetryPolicy, budget: i64) -> Enqueue {
    q.enqueue(id, fp, body, 0, MODE, &[], retry, budget).unwrap()
}

#[test]
fn concurrent_duplicates_claim_and_exact_acknowledgment() {
    let f = Fixture::new();
    let results = race(&f.path(), |_, mut q| add(&mut q, "one", "fp", "payload", NEVER, 1));
    assert_eq!(results.iter().filter(|r| **r == Enqueue::Inserted).count(), 1);
    assert_eq!(results.iter().filter(|r| **r == Enqueue::Duplicate).count(), 3);

    // All workers race for the same single task: exactly one SQLite owner.
    let jobs = race(&f.path(), |i, mut q| q.claim(MODE, &format!("worker-{i}"), 100, 20).unwrap());
    let winners: Vec<_> = jobs.into_iter().flatten().collect();
    assert_eq!(winners.len(), 1);
    let winner = &winners[0];
    let mut q = f.open();
    let mut forged = winner.clone();
    forged.worker = "not-owner".to_owned();
    assert!(!q.finish(&forged, 105, true, "forged").unwrap());
    assert!(q.finish(winner, 105, true, "receipt").unwrap());
    assert!(!q.finish(winner, 106, true, "second completion").unwrap());
    drop(q);

    let outcomes = race(&f.path(), |i, mut q| {
        if i % 2 == 0 {
            q.mark_receipt_delivered("one", 1, "receipt").unwrap()
        } else {
            q.mark_receipt_delivered("one", 1, "wrong body").unwrap()
        }
    });
    assert_eq!(outcomes, [true, false, true, false]);
    let q = f.open();
    assert_eq!(q.status("one").unwrap().as_deref(), Some("VERIFIED"));
    let history = q.receipt_history("one").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].body.as_deref(), Some("receipt"));
    assert_eq!(history[0].delivery, "DELIVERED");
    assert!(q.pending_receipts().unwrap().is_empty());
    assert_eq!(q.delivery_diagnostics("one").unwrap().iter().filter(|e| e.outcome == "DELIVERED").count(), 1);
}

#[test]
fn concurrent_conflicting_identity_cannot_replace_payload() {
    let f = Fixture::new();
    let results = race(&f.path(), |i, mut q| {
        let (fp, body) = if i % 2 == 0 { ("a", "alpha") } else { ("b", "beta") };
        add(&mut q, "shared", fp, body, NEVER, 1)
    });
    assert_eq!(results.iter().filter(|r| **r == Enqueue::Inserted).count(), 1);
    assert_eq!(results.iter().filter(|r| **r == Enqueue::Duplicate).count(), 1);
    assert_eq!(results.iter().filter(|r| **r == Enqueue::FingerprintConflict).count(), 2);
    let winner = results.iter().position(|r| *r == Enqueue::Inserted).unwrap();
    let mut q = f.open();
    let job = q.claim(MODE, "reader", 1, 10).unwrap().unwrap();
    assert_eq!(job.payload, if winner % 2 == 0 { "alpha" } else { "beta" });
}

#[test]
fn conflicting_batch_rolls_back_every_new_row_and_dependency() {
    let f = Fixture::new();
    let mut q = f.open();
    add(&mut q, "already", "original", "body", NEVER, 1);
    let mk = |id, fp| EnqueueInput { id, fingerprint: fp, payload: "body", priority: 0, mode: MODE, deps: &[], retry: NEVER, max_attempts: 1 };
    let result = q.enqueue_batch(&[mk("first", "new"), mk("already", "conflict"), mk("last", "new")]).unwrap();
    assert_eq!(result, BatchEnqueue::FingerprintConflict { index: 1, id: "already".to_owned() });
    drop(q);
    let mut q = f.open();
    assert!(q.status("first").unwrap().is_none());
    assert!(q.status("last").unwrap().is_none());
    assert_eq!(q.status("already").unwrap().as_deref(), Some("QUEUED"));
    // An aborted dependency transaction must not retain the cycle edge.
    let cycle = [
        EnqueueInput { deps: &["child"], ..mk("parent", "fp") },
        EnqueueInput { deps: &["parent"], ..mk("child", "fp") }
    ];
    assert!(q.enqueue_batch(&cycle).is_err());
    assert!(q.status("parent").unwrap().is_none());
    assert!(q.status("child").unwrap().is_none());
    assert_eq!(q.enqueue_batch(&[mk("child", "fp")]).unwrap(), BatchEnqueue::Committed(vec![Enqueue::Inserted]));
}

#[test]
fn bounded_retry_budget_and_stale_owners_under_reopen() {
    // Exhaust small retry budgets in both explicit failure and expired lease cases.
    // This is deterministic property coverage, not exhaustive model checking.
    for budget in 1..=4 {
        for expire in [false, true] {
            let f = Fixture::new();
            let mut q = f.open();
            add(&mut q, "retry", "fp", "body", RetryPolicy::VerifiedReadOnly, budget);
            let mut earlier = Vec::new();
            for attempt in 1..=budget {
                let now = attempt * 20;
                let job = q.claim(MODE, "same-worker", now, 10).unwrap().unwrap();
                assert_eq!(job.attempt, attempt);
                for old in &earlier {
                    assert!(!q.renew(old, now + 1, 10).unwrap());
                    assert!(!q.finish(old, now + 1, true, "stale").unwrap());
                }
                if expire {
                    assert_eq!(q.recover(now + 9).unwrap(), 0);
                    drop(q);
                    q = f.open();
                    assert_eq!(q.recover(now + 10).unwrap(), 1);
                    assert!(!q.finish(&job, now + 10, true, "expired").unwrap());
                } else {
                    assert!(q.finish(&job, now + 1, false, "rejected").unwrap());
                }
                let expected = if attempt < budget { "QUEUED" } else { "FAILED" };
                assert_eq!(q.status("retry").unwrap().as_deref(), Some(expected));
                earlier.push(job);
            }
            assert!(q.claim(MODE, "same-worker", 200, 10).unwrap().is_none());
            let history = q.receipt_history("retry").unwrap();
            assert_eq!(history.len(), budget as usize);
            for (i, r) in history.iter().enumerate() {
                assert_eq!(r.attempt, i as i64 + 1);
                let last = i + 1 == budget as usize;
                let expected = if last { "FAILED" } else if expire { "EXPIRED_RETRY" } else { "RETRY" };
                assert_eq!(r.status, expected);
            }
        }
    }
}

#[test]
fn ambiguous_effect_is_not_replayed_and_wrong_receipt_cannot_clear_pending() {
    let f = Fixture::new();
    let mut q = f.open();
    add(&mut q, "external", "fp", "body", NEVER, 4);
    let job = q.claim(MODE, "owner", 1, 10).unwrap().unwrap();
    drop(q);
    let mut q = f.open();
    assert_eq!(q.recover(11).unwrap(), 1);
    assert_eq!(q.status("external").unwrap().as_deref(), Some("BLOCKED"));
    assert!(!q.finish(&job, 11, true, "late").unwrap());
    assert!(q.claim(MODE, "new", 12, 10).unwrap().is_none());

    add(&mut q, "acked", "fp", "body", NEVER, 1);
    let job = q.claim(MODE, "owner", 12, 10).unwrap().unwrap();
    assert!(q.finish(&job, 13, true, "remote-proof").unwrap());
    assert!(q.record_delivery_failure("acked", 1, "remote-proof", "synthetic ambiguous delivery").unwrap());
    assert!(!q.mark_receipt_delivered("acked", 2, "remote-proof").unwrap());
    assert!(!q.mark_receipt_delivered("acked", 1, "wrong").unwrap());
    drop(q);
    let mut q = f.open();
    assert_eq!(q.pending_receipts().unwrap().len(), 1);
    assert!(q.claim(MODE, "owner", 14, 10).unwrap().is_none());
    assert!(q.mark_receipt_delivered("acked", 1, "remote-proof").unwrap());
    assert!(q.pending_receipts().unwrap().is_empty());
}
