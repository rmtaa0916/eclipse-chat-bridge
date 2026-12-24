//! Bounded abstract model of atomic admission/claim/permit/hold transitions.
//! This does NOT schedule SQLite itself or prove external execution semantics.
//! Production SQLite behavior is independently tested in verification_concurrency.
use loom::{sync::{Arc, Mutex}, thread};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State { Queued, Running(u8), Held, Completed }
#[derive(Debug)]
struct GateModel {
    state: State,
    permit_consumed: bool,
    starts: u8,
}
impl GateModel {
    fn claim(&mut self, owner: u8) -> bool {
        if self.state != State::Queued { return false; }
        self.state = State::Running(owner);
        true
    }
    fn permit(&mut self, owner: u8) -> bool {
        if self.state != State::Running(owner) || self.permit_consumed { return false; }
        self.permit_consumed = true;
        self.starts += 1;
        true
    }
    fn complete(&mut self, owner: u8) {
        if self.state == State::Running(owner) && self.permit_consumed {
            self.state = State::Completed;
        }
    }
    fn recover(&mut self) {
        if matches!(self.state, State::Running(_)) { self.state = State::Held; }
    }
}

#[test]
fn modeled_competing_workers_and_recovery_never_issue_two_permits() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(std::env::var("LOOM_MAX_PREEMPTIONS").ok().and_then(|s|s.parse::<usize>().ok()).unwrap_or(2).clamp(1,3));
    builder.max_branches = 1000;
    builder.check(|| {
        let gate = Arc::new(Mutex::new(GateModel { state: State::Queued, permit_consumed: false, starts: 0 }));
        let a = Arc::clone(&gate);
        let b = Arc::clone(&gate);
        let worker = thread::spawn(move || {
            let owns = a.lock().unwrap().claim(1);
            if owns {
                let permit = a.lock().unwrap().permit(1);
                if permit { a.lock().unwrap().complete(1); }
            }
        });
        let recovery = thread::spawn(move || {
            b.lock().unwrap().recover();
            let owns = b.lock().unwrap().claim(2);
            if owns {
                let permit = b.lock().unwrap().permit(2);
                if permit { b.lock().unwrap().complete(2); }
            }
        });
        worker.join().unwrap();
        recovery.join().unwrap();
        let mut g = gate.lock().unwrap();
        assert!(g.starts <= 1);
        assert_eq!(g.permit_consumed, g.starts == 1);
        assert!(matches!(g.state, State::Completed | State::Held));
        assert!(!g.claim(3));
        assert!(!g.permit(3));
    });
}
