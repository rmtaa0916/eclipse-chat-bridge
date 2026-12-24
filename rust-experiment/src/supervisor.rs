//! Bounded supervisor for synthetic staging fixtures only. Owns the existing
//! StagingWorker lock for the whole run. No service installation or production actions.
use crate::{
    auth::{AuthError, AuthProvider, GoogleRefresh},
    docs_http::{GoogleDocsTransport, HttpDiagnostic, HttpIssue, HttpOperation},
    docs_sync::{self, Snapshot, Transport},
    staging_worker::{self, CycleReport, StagingWorker},
};
use std::{path::Path, sync::atomic::{AtomicBool, Ordering}, thread, time::{Duration, Instant}};

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Failure {
    Network(Option<HttpDiagnostic>),
    Expired(HttpDiagnostic),
    Reconcile(Option<HttpDiagnostic>),
    Forbidden(HttpDiagnostic),
    Authorization,
    Document,
    ReceiptUncertain,
    State,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Decision { Backoff,Refresh,Stop }
impl Failure {
    fn decision(self)->Decision {
        match self {
            Self::Network(_) | Self::Reconcile(_) => Decision::Backoff,
            Self::Expired(_) => Decision::Refresh,
            _=>Decision::Stop,
        }
    }
}
#[derive(Debug, Eq, PartialEq)]
pub enum Step { IdleRevisionSkipped, Completed(CycleReport) }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Halt { CycleLimit, Deadline, Signal, RetryLimit, Failure(Failure) }
#[derive(Debug)]
pub struct Heartbeat {
    pub cycle:usize,
    pub elapsed:Duration,
    pub step:Result<Step,Failure>,
    pub consecutive_failures:usize,
    pub next_wait:Option<Duration>,
}
#[derive(Clone,Copy)]
pub struct Policy {interval:Duration,max_backoff:Duration,max_cycles:usize,max_run:Duration,max_failures:usize}
impl Policy {
    pub fn new(interval:Duration,max_backoff:Duration,max_cycles:usize,max_run:Duration,max_failures:usize)->Option<Self> {
        if !(Duration::from_secs(2)..=Duration::from_secs(60)).contains(&interval) ||
            !(interval..=Duration::from_secs(300)).contains(&max_backoff) ||
            !(1..=40000).contains(&max_cycles) ||
            !(Duration::from_secs(2)..=Duration::from_secs(86400)).contains(&max_run) ||
            !(1..=10).contains(&max_failures) {return None;}
        Some(Self{interval,max_backoff,max_cycles,max_run,max_failures})
    }
    fn backoff(&self, failures:usize)->Duration {
        self.interval.saturating_mul(1u32.checked_shl(failures.saturating_sub(1) as u32).unwrap_or(u32::MAX)).min(self.max_backoff)
    }
}
pub trait Driver {
    fn step(&mut self)->Result<Step,Failure>;
    fn invalidate_auth(&mut self);
}
pub trait Clock {
    fn elapsed(&self)->Duration;
    fn stopped(&self)->bool;
    fn wait(&mut self,for_time:Duration);
}
/// Never starts a cycle after shutdown/deadline. An already running bounded
/// fixture/API operation finishes or errors before the supervisor releases lock.
/// An ambiguous write is reconciled by the existing durable receipt journal,
/// not retransmitted.
pub fn supervise<D:Driver,C:Clock,F:FnMut(Heartbeat)>(driver:&mut D,clock:&mut C,policy:Policy,mut report:F)->Halt {
    let mut failures=0usize;
    let mut refreshed=false;
    for cycle in 1..=policy.max_cycles {
        if clock.stopped(){return Halt::Signal;}
        if clock.elapsed()>=policy.max_run{return Halt::Deadline;}
        let result=driver.step();
        let mut halt=None;
        let wait=match result.as_ref() {
            Ok(_)=>{failures=0;refreshed=false;policy.interval},
            Err(f)=>{
                failures+=1;
                match f.decision() {
                    Decision::Stop=>{halt=Some(Halt::Failure(*f));Duration::ZERO},
                    Decision::Refresh if refreshed=>{halt=Some(Halt::Failure(*f));Duration::ZERO},
                    Decision::Refresh=>{refreshed=true;driver.invalidate_auth();policy.backoff(failures)},
                    Decision::Backoff=>policy.backoff(failures),
                }
            }
        };
        if halt.is_none() && failures>=policy.max_failures {halt=Some(Halt::RetryLimit);}
        if halt.is_none() && clock.stopped(){halt=Some(Halt::Signal);}
        if halt.is_none() && clock.elapsed()>=policy.max_run {halt=Some(Halt::Deadline);}
        if halt.is_none() && cycle==policy.max_cycles {halt=Some(Halt::CycleLimit);}
        let remaining=policy.max_run.saturating_sub(clock.elapsed());
        let next_wait=halt.is_none().then_some(wait.min(remaining));
        report(Heartbeat{cycle,elapsed:clock.elapsed(),step:result,consecutive_failures:failures,next_wait});
        if let Some(h)=halt {return h;}
        // Always wait after a completed/error cycle, no zero-delay retry.
        clock.wait(wait.min(remaining));
    }
    Halt::CycleLimit
}
fn classify_stage(error:staging_worker::Error,diagnostic:Option<HttpDiagnostic>)->Failure {
    use staging_worker::Error as E;
    match error {
        E::AmbiguousReceipt=>Failure::ReceiptUncertain,
        E::Docs(e)=>match e {
            docs_sync::Error::AmbiguousAcknowledgment=>Failure::Reconcile(diagnostic),
            docs_sync::Error::Conflict => Failure::Reconcile(diagnostic),
            docs_sync::Error::Transport => match diagnostic {
                Some(d) if d.issue==HttpIssue::Status(403)=>Failure::Forbidden(d),
                Some(d) if d.issue==HttpIssue::Status(401)=>Failure::Expired(d),
                Some(d) if matches!(d.issue,HttpIssue::Network|HttpIssue::Status(429)|HttpIssue::Status(500..=599))=>{
                    if d.operation==HttpOperation::Write {Failure::Reconcile(Some(d))} else {Failure::Network(Some(d))}
                },
                _=>Failure::Document,
            },
            _=>Failure::Document,
        },
        _=>Failure::State,
    }
}
fn auth_error(error:AuthError)->Failure {
    if error==AuthError::Unavailable {Failure::Network(None)}else{Failure::Authorization}
}
struct Observed<'a> {transport:&'a mut GoogleDocsTransport,last_read:Option<String>}
impl Transport for Observed<'_> {
    fn revision(&mut self,id:&str)->docs_sync::Result<Option<String>>{self.transport.revision(id)}
    fn fetch(&mut self,id:&str)->docs_sync::Result<Snapshot>{
        let doc=self.transport.fetch(id)?;
        self.last_read=Some(doc.revision.clone());
        Ok(doc)
    }
    fn guarded_update(&mut self,id:&str,p:&docs_sync::Patch)->docs_sync::Result<String>{
        self.transport.guarded_update(id,p)
    }
}
/// No credentials in fields formatted via Debug. Existing state lock, exact
/// document config and durable queue/outbox remain owned by StagingWorker.
#[derive(Default)]
struct RevisionGate {idle:Option<String>}
impl RevisionGate {
    fn take(&mut self)->Option<String>{self.idle.take()}
    fn unchanged(&mut self,previous:String,current:Option<String>)->bool{
        if current.as_ref()==Some(&previous) {self.idle=Some(previous);true}else{false}
    }
    fn finish(&mut self,report:&CycleReport,last_read:Option<String>){
        self.idle=if report.admitted==0 && report.interrupted==0 && report.executed==0 && report.receipts_confirmed==0 {
            last_read
        }else{None};
    }
}
pub struct LiveDriver {
    worker:StagingWorker,
    auth:AuthProvider<GoogleRefresh>,
    transport:Option<GoogleDocsTransport>,
    expected:String,target:String,
    revision_gate:RevisionGate,
}
impl LiveDriver {
    /// Worker must already hold its private staging state directory lock.
    pub fn open(worker:StagingWorker,auth_dir:&Path,expected:&str,target:&str)->Result<Self,Failure> {
        if expected!=target || expected.is_empty() || worker.document_id()!=target {return Err(Failure::State);}
        let auth=AuthProvider::open(auth_dir,GoogleRefresh::default()).map_err(auth_error)?;
        Ok(Self{worker,auth,transport:None,expected:expected.into(),target:target.into(),revision_gate:RevisionGate::default()})
    }
}
impl Driver for LiveDriver {
    fn step(&mut self)->Result<Step,Failure>{
        let token=self.auth.access_token().map_err(auth_error)?.to_owned();
        if let Some(transport)=&mut self.transport {
            transport.replace_access_token(token).map_err(|_|Failure::Authorization)?;
        }else{
            self.transport=Some(GoogleDocsTransport::new(&self.expected,&self.target,token).map_err(|_|Failure::State)?);
        }
        let t=self.transport.as_mut().ok_or(Failure::State)?;
        // Only skip when the previous *fully processed* snapshot had no work.
        // Any mutation, pending delivery, intake/revision failure forces full cycle.
        if let Some(last)=self.revision_gate.take() {
            match t.revision(&self.target) {
                Ok(current)=>{
                    if self.revision_gate.unchanged(last,current){return Ok(Step::IdleRevisionSkipped);}
                }
                Err(e)=>return Err(classify_stage(staging_worker::Error::Docs(e),t.last_diagnostic())),
            }
        }
        let mut observed=Observed{transport:t,last_read:None};
        let outcome=self.worker.cycle(&mut observed);
        match outcome {
            Ok(report)=>{
                self.revision_gate.finish(&report,observed.last_read);
                Ok(Step::Completed(report))
            }
            Err(e)=>Err(classify_stage(e,observed.transport.last_diagnostic())),
        }
    }
    fn invalidate_auth(&mut self){self.auth.invalidate();self.revision_gate=RevisionGate::default();self.transport=None;}
}
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop_handler(_:libc::c_int){STOP.store(true,Ordering::Relaxed);}
pub struct WallClock {start:Instant}
impl WallClock {
    pub fn with_signal_handlers()->Result<Self,Failure>{
        STOP.store(false,Ordering::Relaxed);
        // A handler only sets one atomic; no I/O or allocations in signal context.
        let handler=stop_handler as *const () as libc::sighandler_t;
        if unsafe{libc::signal(libc::SIGINT,handler)}==libc::SIG_ERR ||
           unsafe{libc::signal(libc::SIGTERM,handler)}==libc::SIG_ERR {return Err(Failure::State);}
        Ok(Self{start:Instant::now()})
    }
}
impl Clock for WallClock {
    fn elapsed(&self)->Duration{self.start.elapsed()}
    fn stopped(&self)->bool{STOP.load(Ordering::Relaxed)}
    fn wait(&mut self,d:Duration){
        let until=Instant::now()+d;
        while !self.stopped(){let left=until.saturating_duration_since(Instant::now());if left.is_zero(){break;}thread::sleep(left.min(Duration::from_millis(200)));}
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct FakeDriver {steps:VecDeque<Result<Step,Failure>>,calls:usize,refresh:usize}
    impl Driver for FakeDriver {
        fn step(&mut self)->Result<Step,Failure>{self.calls+=1;self.steps.pop_front().expect("unexpected cycle")}
        fn invalidate_auth(&mut self){self.refresh+=1;}
    }
    #[derive(Default)]
    struct FakeClock{elapsed:Duration,waits:Vec<Duration>,stop_after:Option<usize>}
    impl Clock for FakeClock {
        fn elapsed(&self)->Duration{self.elapsed}
        fn stopped(&self)->bool{self.stop_after.is_some_and(|x|self.waits.len()>=x)}
        fn wait(&mut self,d:Duration){assert!(!d.is_zero());self.waits.push(d);self.elapsed+=d;}
    }
    fn p(cycles:usize,failures:usize,max_secs:u64)->Policy{Policy::new(Duration::from_secs(2),Duration::from_secs(8),cycles,Duration::from_secs(max_secs),failures).unwrap()}
    fn fake(steps:Vec<Result<Step,Failure>>)->FakeDriver{FakeDriver{steps:steps.into(),calls:0,refresh:0}}
    fn status(code:u16)->HttpDiagnostic{HttpDiagnostic{operation:HttpOperation::Read,issue:HttpIssue::Status(code)}}
    #[test] fn network_rate_limit_5xx_backoff_and_reset(){
        let mut d=fake(vec![Err(Failure::Network(None)),Err(Failure::Network(Some(status(429)))),Err(Failure::Network(Some(status(503)))),
            Ok(Step::IdleRevisionSkipped),Err(Failure::Network(None)),Ok(Step::Completed(CycleReport::default()))]);
        let mut c=FakeClock::default();
        assert_eq!(supervise(&mut d,&mut c,p(6,6,120), |_|{}),Halt::CycleLimit);
        assert_eq!(c.waits.iter().map(|x|x.as_secs()).collect::<Vec<_>>(),vec![2,4,8,2,2]);
    }
    #[test] fn forbidden_stops_no_retry_or_token_refresh(){
        let diag=status(403);
        let f=classify_stage(staging_worker::Error::Docs(docs_sync::Error::Transport),Some(diag));
        assert_eq!(f,Failure::Forbidden(diag));
        let mut d=fake(vec![Err(f)]);let mut c=FakeClock::default();
        assert_eq!(supervise(&mut d,&mut c,p(8,5,120), |_|{}),Halt::Failure(f));
        assert_eq!((d.calls,d.refresh,c.waits.len()),(1,0,0));
    }
    #[test] fn repeated_401_refreshes_once_then_stops(){
        let f=Failure::Expired(status(401));
        let mut d=fake(vec![Err(f),Err(f)]);let mut c=FakeClock::default();
        assert_eq!(supervise(&mut d,&mut c,p(8,5,120), |_|{}),Halt::Failure(f));
        assert_eq!((d.calls,d.refresh),(2,1));
    }
    #[test] fn write_ambiguity_reconciles_then_stops_if_no_exact_receipt(){
        let mut d=fake(vec![Err(Failure::Reconcile(None)),Err(Failure::ReceiptUncertain)]);
        let mut c=FakeClock::default();
        assert_eq!(supervise(&mut d,&mut c,p(8,5,120), |_|{}),Halt::Failure(Failure::ReceiptUncertain));
        assert_eq!(d.calls,2);
    }
    #[test] fn idle_revision_cache_invalidated_on_changed_revision_or_work(){
        let mut gate=RevisionGate::default();
        gate.finish(&CycleReport::default(),Some("old".into()));
        let last=gate.take().unwrap();
        assert!(gate.unchanged(last,Some("old".into())));
        let last=gate.take().unwrap();
        assert!(!gate.unchanged(last,Some("new".into())));
        assert_eq!(gate.take(),None);
        gate.finish(&CycleReport{admitted:1, ..Default::default()},Some("new".into()));
        assert_eq!(gate.take(),None);
        gate.finish(&CycleReport{receipts_confirmed:1,..Default::default()},Some("new".into()));
        assert_eq!(gate.take(),None);
        gate.finish(&CycleReport::default(),Some("new".into()));
        assert_eq!(gate.take(),Some("new".into()));
    }
    #[test] fn bounded_retries_and_signal(){
        let mut d=fake(vec![Err(Failure::Network(None)),Err(Failure::Network(None)),Err(Failure::Network(None))]);
        let mut c=FakeClock::default();assert_eq!(supervise(&mut d,&mut c,p(20,3,120), |_|{}),Halt::RetryLimit);
        let mut d=fake(vec![Ok(Step::IdleRevisionSkipped)]);
        let mut c=FakeClock{stop_after:Some(1),..Default::default()};
        assert_eq!(supervise(&mut d,&mut c,p(20,3,120), |_|{}),Halt::Signal);
        assert_eq!(d.calls,1);
    }
    #[test] fn deadline_bounds_wait_and_never_starts_next_step(){
        let mut d=fake(vec![Ok(Step::IdleRevisionSkipped)]);
        let mut c=FakeClock::default();
        let policy=Policy::new(Duration::from_secs(10),Duration::from_secs(20),9,Duration::from_secs(3),4).unwrap();
        assert_eq!(supervise(&mut d,&mut c,policy, |_|{}),Halt::Deadline);
        assert_eq!(c.waits,vec![Duration::from_secs(3)]);
    }
}
