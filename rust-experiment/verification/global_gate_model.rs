//! Independent specification model for GlobalGate, commit db74b26.
//! Source mapping: global_admission.rs:329–357 (approve), 362–375
//! (admit), 379–400 (claim/owner), 419–433 (permit), 465–519
//! (receipt finalization/reconciliation), 521–525 (no replay).
//! This model assumes atomic SQLite transitions, trusted exact-match checks,
//! a monotonic clock and immutable historical index. It does not model actual
//! I/O, cryptography, SQL semantics, or exactly-once external execution.
//! Excludes synthetic fixture-only finish() and models ordinary production IDs.
//! Run: rustc --test verification/global_gate_model.rs -o /tmp/gate-model
//!      /tmp/gate-model --nocapture
//! Optional: kani verification/global_gate_model.rs --harness gate_safety
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Phase { New, Approved, Queued, Running, ExpiredHold, ConflictHold, HistoricalHold, UncertainHold, Completed, Failed }
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Gate {
    phase: Phase, claims: u8, starts: u8, owner: u8,
    root: u8, grant_live: bool, lease_live: bool, receipt: bool,
    terminal_verified: bool,
}
const INIT: Gate = Gate { phase: Phase::New, claims: 0, starts: 0, owner: 0,
    root: 0, grant_live: true, lease_live: false, receipt: false, terminal_verified: false };
const EVENTS: u8 = 30;
fn step(mut s: Gate, e: u8) -> Gate {
    use Phase::*;
    match e {
        0 if s.phase == New && s.grant_live => s.phase = Approved, // trusted approval
        1 if s.phase == New => s.phase = HistoricalHold, // historical ID
        2 if matches!(s.phase, Approved | Queued) => s.phase = ConflictHold, // conflicting local grant
        3 if matches!(s.phase, Approved | Queued) => { // exact remote admission
            s.phase = if s.grant_live { Queued } else { ExpiredHold };
        }
        4 | 5 if s.phase == Queued => { // exact claim by worker 1 or 2
            if s.grant_live {
                s.phase = Running; s.claims += 1; s.owner = e - 3; s.lease_live = true;
            } else { s.phase = ExpiredHold; }
        }
        6..=9 if s.phase == Running && s.lease_live && s.grant_live && s.starts == 0 => {
            // Exact worker 1/2; independently verified dispatcher root 1/2
            let worker = (e - 6) / 2 + 1;
            if worker == s.owner { s.starts += 1; s.root = (e - 6) % 2 + 1; }
        }
        10 => s.grant_live = false,
        11 if s.phase == Running => s.lease_live = false,
        12 if s.phase == Running && !s.lease_live => {
            s.phase = UncertainHold; s.owner = 0;
        }
        13 if s.phase == Running && s.lease_live => {
            s.phase = UncertainHold; s.owner = 0; s.lease_live = false;
        }
        // An independently verified, durable terminal receipt is observed,
        // never fabricated from a remote digest. It may arrive after expiry.
        14 if s.starts == 1 => s.receipt = true,
        15..=18 if s.phase == Running && s.lease_live && s.receipt => {
            let worker = (e - 15) / 2 + 1;
            let root = (e - 15) % 2 + 1;
            if worker == s.owner && root == s.root {
                s.phase = Completed; s.terminal_verified = true;
                s.owner = 0; s.lease_live = false;
            }
        }
        19 | 20 if s.phase == UncertainHold && s.receipt && e - 18 == s.root => {
            s.phase = Completed; s.terminal_verified = true;
        }
        // Same prerequisites as successful terminal receipt, failure outcome.
        21 | 22 if s.phase == UncertainHold && s.receipt && e - 20 == s.root => {
            s.phase = Failed; s.terminal_verified = true;
        }
        23..=26 if s.phase == Running && s.lease_live && s.receipt => {
            let worker = (e - 23) / 2 + 1;
            let root = (e - 23) % 2 + 1;
            if worker == s.owner && root == s.root {
                s.phase = Failed; s.terminal_verified = true;
                s.owner = 0; s.lease_live = false;
            }
        }
        // 27 = remote changed identity / forged receipt / stale token -> no mutation.
        // 28 = valid renewal while live (coarsened: lease remains live).
        // 29 = rejected invalid renewal, no mutation.
        _ => {}
    }
    s
}
fn invariant(s: Gate) {
    use Phase::*;
    assert!(s.claims <= 1 && s.starts <= 1 && s.starts <= s.claims);
    assert_eq!(s.root != 0, s.starts == 1);
    assert_eq!(s.owner != 0, s.phase == Running);
    assert!(!s.lease_live || s.phase == Running);
    assert!(!s.receipt || s.starts == 1);
    assert_eq!(s.terminal_verified, matches!(s.phase, Completed | Failed));
    assert!(!s.terminal_verified || (s.receipt && s.starts == 1 && s.claims == 1));
    assert!(!matches!(s.phase, New | Approved | Queued | ExpiredHold | ConflictHold | HistoricalHold) || s.claims == 0);
}
fn transition(before: Gate, after: Gate, e: u8) {
    use Phase::*;
    invariant(after);
    assert!(after.claims >= before.claims && after.starts >= before.starts);
    if after.starts > before.starts {
        assert!(before.phase == Running && before.grant_live && before.lease_live);
        assert!((6..=9).contains(&e));
        assert_eq!((e - 6) / 2 + 1, before.owner);
    }
    if before.phase == UncertainHold {
        assert!(matches!(after.phase, UncertainHold | Completed | Failed));
        assert_eq!(before.starts, after.starts);
    }
    if matches!(before.phase, ExpiredHold | ConflictHold | HistoricalHold | Completed | Failed) {
        assert_eq!(before.phase, after.phase);
    }
    if e == 27 { assert_eq!(before, after); }
}
#[test]
fn exhaustive_abstract_gate() {
    use std::collections::{HashSet, VecDeque};
    let mut seen = HashSet::from([INIT]);
    let mut pending = VecDeque::from([INIT]);
    let mut edges = 0;
    while let Some(before) = pending.pop_front() {
        invariant(before);
        for e in 0..EVENTS {
            let after = step(before, e);
            transition(before, after, e);
            edges += 1;
            if seen.insert(after) { pending.push_back(after); }
        }
    }
    assert!(seen.iter().any(|s| s.phase == Phase::Completed));
    assert!(seen.iter().any(|s| s.phase == Phase::UncertainHold && s.starts == 1));
    println!("abstract states={} transitions={}", seen.len(), edges);
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(15)]
fn gate_safety() {
    let mut s = INIT;
    for _ in 0..12 {
        let event: u8 = kani::any();
        kani::assume(event < EVENTS);
        let next = step(s, event);
        transition(s, next, event);
        s = next;
    }
    kani::cover!(s.phase == Phase::Completed);
    kani::cover!(s.phase == Phase::UncertainHold);
}
