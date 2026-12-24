//! Device lifecycle boundary. No ADB, PIN, shell, network or Android adapter is
//! implemented here. A future adapter needs separate review and must share the
//! incumbent device lease. Unit tests use an entirely fake device.
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},os::{fd::AsRawFd,unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt}},time::{SystemTime,UNIX_EPOCH}};
use crate::protocol::valid_id;
const MAX_GRANT:u64=16384;
const MAX_TTL:u64=900;
#[derive(Clone,Copy,Debug,Eq,PartialEq,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Requirement{Background,Awake,Authenticated}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Power{Awake,Asleep,Unknown}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct PowerSample{
    pub power:Power,pub wake:u64,pub slept:u64,pub activity:u64,pub quiet_activity:u64,pub safe_to_sleep:bool,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Observation {
    pub power:Power,pub user:Option<String>,pub unlocked:Option<bool>,pub sample:Option<PowerSample>,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct AuthEvidence{
    /// Verified helper receipt, not a guess. Missing receipt forbids restoration
    /// after an authentication attempt, even if the device later unlocks.
    pub receipt:Option<(String,PowerSample)>,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum AdapterError{Timeout,Unavailable,Denied}
/// Adapter calls MUST be bounded; this module has no way to interrupt a blocking
/// implementation. Real adapters are intentionally absent from this crate.
pub trait DeviceAdapter {
    fn observe(&mut self)->Result<Observation,AdapterError>;
    fn wake(&mut self)->Result<(),AdapterError>;
    fn authenticate(&mut self,expected_user:&str)->Result<AuthEvidence,AdapterError>;
    fn sleep(&mut self)->Result<(),AdapterError>;
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Restore{NotNeeded,Disabled,SkippedUnverified,Restored,Unverified}
#[derive(Clone,Debug,Eq,PartialEq)]
pub enum Outcome<T>{
    Executed{value:T,restore:Restore}, WaitingLease,
    WaitingAuth{user:Option<String>}, Blocked, Denied, AlreadyDispatched,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum DeviceError{InvalidState,InvalidGrant,Storage,Clock}
#[derive(Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct LocalGrant {
    schema_version:u32,grant_id:String,request_id:String,fingerprint:String,
    requirement:Requirement,expected_user:String,issued_at:u64,expires_at:u64,
    allow_wake:bool,allow_auth_attempt:bool,restore_sleep:bool,
}
pub struct Job<'a>{pub request_id:&'a str,pub fingerprint:&'a str,pub requirement:Requirement}
pub struct DeviceGate {root:PathBuf}
fn euid()->u32{unsafe{libc::geteuid()}}
fn private_dir(path:&Path)->Result<(),DeviceError>{
    let md=fs::symlink_metadata(path).map_err(|_|DeviceError::InvalidState)?;
    if !path.is_absolute()||!md.is_dir()||md.uid()!=euid()||md.permissions().mode()&0o777!=0o700||
      path.canonicalize().map_err(|_|DeviceError::InvalidState)?!=path{return Err(DeviceError::InvalidState)}
    Ok(())
}
fn private_file(f:&File)->bool {f.metadata().is_ok_and(|m|m.is_file()&&m.uid()==euid()&&m.nlink()==1&&m.permissions().mode()&0o777==0o600)}
fn safe_user(v:&str)->bool{!v.is_empty()&&v.len()<=16&&v.bytes().all(|x|x.is_ascii_digit())}
fn fingerprint(s:&str)->bool {s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn time_now()->Result<u64,DeviceError>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|DeviceError::Clock)}
fn read_grant(root:&Path)->Result<LocalGrant,DeviceError>{
    private_dir(root)?;
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(root.join("device-grant.json")).map_err(|_|DeviceError::InvalidGrant)?;
    if !private_file(&f)||f.metadata().map_err(|_|DeviceError::InvalidGrant)?.len()>MAX_GRANT{return Err(DeviceError::InvalidGrant)}
    let mut bytes=Vec::new();f.take(MAX_GRANT+1).read_to_end(&mut bytes).map_err(|_|DeviceError::InvalidGrant)?;
    if bytes.len() as u64>MAX_GRANT{return Err(DeviceError::InvalidGrant)}
    serde_json::from_slice(&bytes).map_err(|_|DeviceError::InvalidGrant)
}
impl LocalGrant{
    fn matches(&self,j:&Job,now:u64)->bool {
        self.schema_version==1&&valid_id(&self.grant_id)&&valid_id(j.request_id)&&
        self.request_id==j.request_id&&fingerprint(j.fingerprint)&&self.fingerprint==j.fingerprint&&
        self.requirement==j.requirement&&safe_user(&self.expected_user)&&
        self.issued_at<=now&&now<self.expires_at&&self.expires_at-self.issued_at<=MAX_TTL&&
        self.requirement!=Requirement::Background&&(!self.allow_auth_attempt||self.requirement==Requirement::Authenticated)
    }
}
struct Lease(File);
impl Drop for Lease {fn drop(&mut self){unsafe{libc::flock(self.0.as_raw_fd(),libc::LOCK_UN)};}}
fn acquire(root:&Path)->Result<Option<Lease>,DeviceError>{
    private_dir(root)?;
    let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
       .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(root.join("device.lock")).map_err(|_|DeviceError::Storage)?;
    if !private_file(&f){return Err(DeviceError::InvalidState)}
    if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0 {
        let e=std::io::Error::last_os_error();
        if e.kind()==std::io::ErrorKind::WouldBlock{return Ok(None)}
        return Err(DeviceError::Storage)
    }
    Ok(Some(Lease(f)))
}
fn marker(root:&Path,kind:&str,request_id:&str)->PathBuf{
    let digest=format!("{:x}",Sha256::digest(request_id.as_bytes()));
    root.join("device-journal").join(format!("{kind}-{digest}"))
}
fn exists(p:&Path)->Result<bool,DeviceError>{
    match fs::symlink_metadata(p){
        Ok(md) if md.is_file()&&md.uid()==euid()&&md.nlink()==1&&md.permissions().mode()&0o777==0o600=>Ok(true),
        Ok(_)=>Err(DeviceError::InvalidState),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>Err(DeviceError::Storage)
    }
}
fn record(p:&Path)->Result<bool,DeviceError>{
    let mut f=match OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p){
        Ok(f)=>f,Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>return if exists(p)?{Ok(false)}else{Err(DeviceError::Storage)},
        Err(_)=>return Err(DeviceError::Storage)
    };
    f.write_all(b"reserved\n").and_then(|_|f.sync_all()).map_err(|_|DeviceError::Storage)?;
    File::open(p.parent().ok_or(DeviceError::Storage)?).and_then(|d|d.sync_all()).map_err(|_|DeviceError::Storage)?;
    Ok(true)
}
fn verified(obs:&Observation,user:&str,required:Requirement)->bool {
    obs.power==Power::Awake&&obs.user.as_deref()==Some(user)&&
      (required!=Requirement::Authenticated||obs.unlocked==Some(true))
}
fn owned(before:&PowerSample,after:&PowerSample)->bool{
    before.power==Power::Asleep&&after.power==Power::Awake&&after.wake>before.wake&&
    before.slept==after.slept&&after.activity<=after.wake&&after.quiet_activity<=after.wake&&after.safe_to_sleep
}
fn observed_user(obs:&Observation,expected:&str)->Option<String>{
    if obs.user.as_deref()==Some(expected){Some(expected.to_owned())}else{None}
}
fn readiness_failure<T>(need:Requirement,user:Option<String>)->Outcome<T>{
    if need==Requirement::Authenticated{Outcome::WaitingAuth{user}}else{Outcome::Blocked}
}
impl DeviceGate {
    /// Explicit private synthetic root only; no production default or env lookup.
    /// All mock participants share this root and its flock. Future tablet adapter
    /// requires verified incumbent shared lock protocol, not this staging lock.
    pub fn open(root:&Path)->Result<Self,DeviceError>{
        if !root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-stage-")){return Err(DeviceError::InvalidState)}
        private_dir(root)?;
        let journal=root.join("device-journal");
        let mut b=fs::DirBuilder::new();b.mode(0o700);
        match b.create(&journal){Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(_)=>return Err(DeviceError::Storage)}
        private_dir(&journal)?;
        File::open(root).and_then(|d|d.sync_all()).map_err(|_|DeviceError::Storage)?;
        Ok(Self{root:root.to_owned()})
    }
    pub fn dispatch<T>(&self,job:Job,backend:&mut impl DeviceAdapter,execute:impl FnOnce()->T)->Result<Outcome<T>,DeviceError>{
        // Background execution does not even read device settings/lease/grant.
        // Caller independently authorizes the action and dedupes the queue.
        if job.requirement==Requirement::Background{return Ok(Outcome::Executed{value:execute(),restore:Restore::NotNeeded})}
        self.dispatch_with_clock(job,backend,execute,time_now)
    }
    #[cfg(test)]
    fn dispatch_at<T>(&self,job:Job,backend:&mut impl DeviceAdapter,execute:impl FnOnce()->T,now:u64)->Result<Outcome<T>,DeviceError>{
        self.dispatch_with_clock(job,backend,execute,||Ok(now))
    }
    fn dispatch_with_clock<T>(&self,job:Job,backend:&mut impl DeviceAdapter,execute:impl FnOnce()->T,clock:impl Fn()->Result<u64,DeviceError>)->Result<Outcome<T>,DeviceError>{
        let grant=match read_grant(&self.root){Ok(g) if g.matches(&job,clock()?)=>g,_=>return Ok(Outcome::Denied)};
        let still_granted=||read_grant(&self.root).is_ok_and(|g|g==grant)&&clock().is_ok_and(|now|grant.matches(&job,now));
        let _lease=match acquire(&self.root)?{Some(l)=>l,None=>return Ok(Outcome::WaitingLease)};
        private_dir(&self.root.join("device-journal"))?;
        // Recheck local grant after obtaining the lease to honor revocation.
        if !still_granted(){return Ok(Outcome::Denied)}
        let dispatched=marker(&self.root,"dispatch",job.request_id);
        if exists(&dispatched)?{return Ok(Outcome::AlreadyDispatched)}
        let attempted=marker(&self.root,"auth",job.request_id);
        let mut obs=match backend.observe(){Ok(o)=>o,Err(_)=>return Ok(readiness_failure(job.requirement,None))};
        if obs.user.as_deref().is_some_and(|u|u!=grant.expected_user){return Ok(Outcome::Denied)}
        let mut restore=if grant.restore_sleep{Restore::NotNeeded}else{Restore::Disabled};
        let mut initial=None;
        let mut woke=None;
        let mut baseline=None;
        match obs.power{
            Power::Unknown=>return Ok(readiness_failure(job.requirement,None)),
            Power::Asleep=>{
                if !grant.allow_wake{return Ok(readiness_failure(job.requirement,observed_user(&obs,&grant.expected_user)))}
                if grant.restore_sleep {restore=Restore::SkippedUnverified;initial=obs.sample.clone()}
                if !still_granted(){return Ok(Outcome::Denied)}
                if backend.wake().is_err(){return Ok(readiness_failure(job.requirement,None))}
                obs=match backend.observe(){Ok(o)=>o,Err(_)=>return Ok(readiness_failure(job.requirement,None))};
                if let (Some(before),Some(after))=(initial.as_ref(),obs.sample.as_ref()){
                    if owned(before,after){woke=Some(after.clone());baseline=Some(after.clone())}
                }
            }
            Power::Awake=>{}
        }
        if obs.user.as_deref().is_some_and(|u|u!=grant.expected_user){return Ok(Outcome::Denied)}
        if obs.power!=Power::Awake||obs.user.as_deref()!=Some(grant.expected_user.as_str()){
            return Ok(readiness_failure(job.requirement,None))
        }
        if job.requirement==Requirement::Authenticated&&obs.unlocked!=Some(true){
            // Unknown lock state must not authorize PIN entry. Preserve waiter.
            if obs.unlocked!=Some(false)||!grant.allow_auth_attempt||exists(&attempted)?{
                return Ok(Outcome::WaitingAuth{user:Some(grant.expected_user.clone())})
            }
            if !still_granted(){return Ok(Outcome::Denied)}
            if !record(&attempted)?{return Ok(Outcome::WaitingAuth{user:Some(grant.expected_user.clone())})}
            // Durable attempt marker is written BEFORE the adapter call. No
            // automatic repeat after error, timeout, restart or changed grant.
            baseline=None;
            let evidence=match backend.authenticate(&grant.expected_user){
                Ok(e)=>e,Err(_)=>return Ok(Outcome::WaitingAuth{user:Some(grant.expected_user.clone())})
            };
            obs=match backend.observe(){Ok(o)=>o,Err(_)=>return Ok(Outcome::WaitingAuth{user:Some(grant.expected_user.clone())})};
            if !verified(&obs,&grant.expected_user,job.requirement){
                return Ok(Outcome::WaitingAuth{user:observed_user(&obs,&grant.expected_user)})
            }
            if let (Some(after),Some((user,receipt)),Some(current))=(woke.as_ref(),evidence.receipt,obs.sample.as_ref()){
                if user==grant.expected_user&&&receipt==current&&receipt.wake==after.wake&&receipt.slept==after.slept&&
                  receipt.activity>=after.activity&&receipt.quiet_activity>=after.quiet_activity&&receipt.safe_to_sleep {
                    baseline=Some(receipt)
                }
            }
        }
        // Re-confirm state immediately before action; an unknown identity or
        // lock transition must preserve the request, not run it.
        let final_obs=match backend.observe(){Ok(o)=>o,Err(_)=>return Ok(readiness_failure(job.requirement,None))};
        if !verified(&final_obs,&grant.expected_user,job.requirement){
            return Ok(readiness_failure(job.requirement,observed_user(&final_obs,&grant.expected_user)))
        }
        if !still_granted(){return Ok(Outcome::Denied)}
        if !record(&dispatched)?{return Ok(Outcome::AlreadyDispatched)}
        let value=execute();
        // Sleep restoration best effort ONLY for initially asleep and owned
        // wake with unchanged observed counters, matching user and safe locks.
        // No restore on waiting/denied state to avoid disrupting human unlock.
        if let (Some(before),Some(after),Some(expected))=(initial.as_ref(),woke.as_ref(),baseline.as_ref()){
            if grant.restore_sleep&&still_granted()&&owned(before,after) {
                if let Ok(current)=backend.observe(){
                    if current.user.as_deref()==Some(grant.expected_user.as_str())&&current.power==Power::Awake&&
                      current.sample.as_ref()==Some(expected)&&expected.safe_to_sleep {
                        restore=match backend.sleep(){
                            Ok(())=>match backend.observe(){Ok(o) if o.power==Power::Asleep=>Restore::Restored,_=>Restore::Unverified},
                            Err(_)=>Restore::Unverified
                        };
                    }
                }
            }
        }
        Ok(Outcome::Executed{value,restore})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    const FP:&str="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ID:&str="request-001";
    struct Fixture(PathBuf);
    impl Fixture{
        fn new()->Self{let p=std::env::temp_dir().join(format!("rust-stage-device-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p)}
        fn gate(&self)->DeviceGate{DeviceGate::open(&self.0).unwrap()}
        fn grant(&self,need:Requirement,wake:bool,auth:bool,restore:bool){
            let v=serde_json::json!({"schema_version":1,"grant_id":"grant-001","request_id":ID,"fingerprint":FP,"requirement":match need {Requirement::Background=>"background",Requirement::Awake=>"awake",Requirement::Authenticated=>"authenticated"},"expected_user":"0","issued_at":100,"expires_at":200,"allow_wake":wake,"allow_auth_attempt":auth,"restore_sleep":restore});
            OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(self.0.join("device-grant.json")).unwrap().write_all(&serde_json::to_vec(&v).unwrap()).unwrap()
        }
    }
    impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn job(need:Requirement)->Job<'static>{Job{request_id:ID,fingerprint:FP,requirement:need}}
    fn sample(power:Power)->PowerSample{PowerSample{power,wake:1,slept:2,activity:1,quiet_activity:1,safe_to_sleep:true}}
    struct Fake {obs:Observation,observes:u32,wakes:u32,auths:u32,sleeps:u32,auth_success:bool,receipt:bool,change_at:Option<u32>}
    impl Fake{
        fn new(power:Power,unlocked:Option<bool>)->Self{Self{obs:Observation{power,user:Some("0".into()),unlocked,sample:Some(sample(power))},observes:0,wakes:0,auths:0,sleeps:0,auth_success:false,receipt:false,change_at:None}}
    }
    impl DeviceAdapter for Fake {
        fn observe(&mut self)->Result<Observation,AdapterError>{self.observes+=1;if self.change_at==Some(self.observes){self.obs.sample.as_mut().unwrap().activity+=1}Ok(self.obs.clone())}
        fn wake(&mut self)->Result<(),AdapterError>{self.wakes+=1;self.obs.power=Power::Awake;let p=self.obs.sample.as_mut().unwrap();p.power=Power::Awake;p.wake=4;Ok(())}
        fn authenticate(&mut self,_:&str)->Result<AuthEvidence,AdapterError>{self.auths+=1;if !self.auth_success{return Err(AdapterError::Timeout)}
            self.obs.unlocked=Some(true);self.obs.sample.as_mut().unwrap().activity=5;
            Ok(AuthEvidence{receipt:if self.receipt {Some(("0".into(),self.obs.sample.clone().unwrap()))}else{None}})}
        fn sleep(&mut self)->Result<(),AdapterError>{self.sleeps+=1;self.obs.power=Power::Asleep;Ok(())}
    }
    #[test] fn background_never_touches_device(){let f=Fixture::new();let g=f.gate();let mut b=Fake::new(Power::Unknown,None);
        assert_eq!(g.dispatch(job(Requirement::Background),&mut b,||7).unwrap(),Outcome::Executed{value:7,restore:Restore::NotNeeded});
        assert_eq!((b.observes,b.wakes,b.auths,b.sleeps),(0,0,0,0));}
    #[test] fn grant_scope_and_expiry_denied_before_adapter(){let f=Fixture::new();let g=f.gate();let mut b=Fake::new(Power::Asleep,None);
        assert_eq!(g.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::Denied);
        f.grant(Requirement::Awake,true,false,false);
        assert_eq!(g.dispatch_at(job(Requirement::Awake),&mut b,||(),200).unwrap(),Outcome::Denied);
        assert_eq!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::Denied);
        assert_eq!(b.observes,0);}
    #[test] fn busy_lease_and_restart_release(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Awake,false,false,false);
        let lease=acquire(&f.0).unwrap().unwrap();let mut b=Fake::new(Power::Awake,None);
        assert_eq!(g.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::WaitingLease);assert_eq!(b.observes,0);
        drop(lease);let g2=f.gate();assert!(matches!(g2.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::Executed{..}));}
    #[test] fn same_user_unlocked_dispatch_and_replay_after_reopen(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Authenticated,false,true,false);
        let mut b=Fake::new(Power::Awake,Some(true));assert!(matches!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||42,150).unwrap(),Outcome::Executed{value:42,..}));
        assert_eq!(b.auths,0);
        let g2=f.gate();assert_eq!(g2.dispatch_at(job(Requirement::Authenticated),&mut b,||0,150).unwrap(),Outcome::AlreadyDispatched);}
    #[test] fn unknown_and_wrong_user_wait_or_deny_without_auth(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Authenticated,true,true,false);
        let mut b=Fake::new(Power::Awake,None);assert!(matches!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::WaitingAuth{..}));assert_eq!(b.auths,0);
        b.obs.user=Some("10".into());assert_eq!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::Denied);
        b.obs.user=None;assert_eq!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::WaitingAuth{user:None});assert_eq!(b.auths,0);}
    #[test] fn failed_auth_preserved_then_manual_unlock_and_no_repeat(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Authenticated,false,true,false);
        let mut b=Fake::new(Power::Awake,Some(false));assert_eq!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::WaitingAuth{user:Some("0".into())});assert_eq!(b.auths,1);
        let g2=f.gate();b.auth_success=true;assert!(matches!(g2.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::WaitingAuth{..}));assert_eq!(b.auths,1);
        b.obs.unlocked=Some(true);assert!(matches!(g2.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::Executed{..}));assert_eq!(b.auths,1);}
    #[test] fn owned_wake_restores_and_initially_awake_never_sleeps(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Awake,true,false,true);
        let mut b=Fake::new(Power::Asleep,None);assert_eq!(g.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::Executed{value:(),restore:Restore::Restored});assert_eq!((b.wakes,b.sleeps),(1,1));
        let f2=Fixture::new();let g2=f2.gate();f2.grant(Requirement::Awake,true,false,true);let mut b=Fake::new(Power::Awake,None);
        assert_eq!(g2.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::Executed{value:(),restore:Restore::NotNeeded});assert_eq!(b.sleeps,0);}
    #[test] fn changed_activity_skips_restore(){let f=Fixture::new();let g=f.gate();f.grant(Requirement::Awake,true,false,true);
        let mut b=Fake::new(Power::Asleep,None);b.change_at=Some(4);assert_eq!(g.dispatch_at(job(Requirement::Awake),&mut b,||(),150).unwrap(),Outcome::Executed{value:(),restore:Restore::SkippedUnverified});assert_eq!(b.sleeps,0);}
    #[test] fn auth_restore_requires_exact_receipt(){for receipt in [false,true]{let f=Fixture::new();let g=f.gate();f.grant(Requirement::Authenticated,true,true,true);
        let mut b=Fake::new(Power::Asleep,Some(false));b.auth_success=true;b.receipt=receipt;
        assert_eq!(g.dispatch_at(job(Requirement::Authenticated),&mut b,||(),150).unwrap(),Outcome::Executed{value:(),restore:if receipt{Restore::Restored}else{Restore::SkippedUnverified}});assert_eq!(b.sleeps,u32::from(receipt));}}
}
