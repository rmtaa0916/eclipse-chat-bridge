//! Rust-owned durable device lifecycle. Android/owner state observation is read-only.
//! No credentials are entered; caller identity is authenticated by owner_run.
use std::{
    fs::{self, File, OpenOptions}, io::{self, Read, Write},
    os::unix::{fs::{OpenOptionsExt, PermissionsExt, MetadataExt, DirBuilderExt}, io::AsRawFd},
    path::Path, process::{Command, Stdio},
    time::Duration, thread,
};
use super::device_readiness::{observe_keyguard, probe, Power};

const NOFOLLOW: i32 = 0o400000;
const EXCLUSIVE_NONBLOCK: i32 = 2 | 4;
unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub power: Power, pub wake: u64, pub slept: u64, pub activity: u64,
    pub quiet: u64, pub safe: bool,
}
fn scalar<'a>(text:&'a str,key:&str)->Option<&'a str>{
    let vals:Vec<&str>=text.lines().filter_map(|line|line.trim().strip_prefix(key)
        .filter(|s|s.starts_with('=')).map(|s|s[1..].trim())).collect();
    if vals.len()!=1{None}else{Some(vals[0])}
}
pub fn parse_observation(report:&str)->Option<Observation>{
    let power=match scalar(report,"mWakefulness")?{
        "Awake"=>Power::Awake,"Asleep"=>Power::Asleep,
        "Dozing"|"Dreaming"=>return None,_=>return None,
    };
    let number=|key|->Option<u64>{
        scalar(report,key)?.split_whitespace().next()?.parse().ok()
    };
    let wake=number("mLastWakeTime")?;
    let slept=number("mLastSleepTime")?;
    let activity=number("lastUserActivityTime")?;
    let quiet=number("lastUserActivityTimeNoChangeLights")?;
    let stay=scalar(report,"mStayOn")?=="false";
    let locks:Vec<&str>=report.lines().filter_map(|s|
        s.trim().strip_prefix("mWakeLockSummary=")).collect();
    if locks.is_empty(){return None;}
    let safe=stay && locks.iter().all(|v|u64::from_str_radix(v.trim_start_matches("0x"),16)
        .map(|n|n & !1 == 0).unwrap_or(false));
    Some(Observation{power,wake,slept,activity,quiet,safe})
}
fn format_observation(o:&Observation)->String{
    format!("{}|{}|{}|{}|{}|{}",if o.power==Power::Awake{"Awake"}else{"Asleep"},
        o.wake,o.slept,o.activity,o.quiet,if o.safe{"1"}else{"0"})
}
fn decode_observation(s:&str)->Option<Observation>{
    let v:Vec<_>=s.split('|').collect();
    if v.len()!=6{return None;}
    let power=match v[0]{"Awake"=>Power::Awake,"Asleep"=>Power::Asleep,_=>return None};
    Some(Observation{power,wake:v[1].parse().ok()?,slept:v[2].parse().ok()?,
        activity:v[3].parse().ok()?,quiet:v[4].parse().ok()?,safe:v[5]=="1"})
}
fn wake_owned(before:&Observation,after:&Observation)->bool{
    before.power==Power::Asleep && after.power==Power::Awake &&
    after.wake>before.wake && after.slept==before.slept &&
    after.activity<=after.wake && after.quiet<=after.wake && after.safe
}
fn run_adb(args:&[&str])->io::Result<String>{
    let output=Command::new("timeout").arg("6").arg("adb").args(args)
        .stderr(Stdio::null()).output()?;
    if !output.status.success() || output.stdout.len()>1024*1024 {
        return Err(io::Error::other("ADB unavailable or bounded query failed"));
    }
    String::from_utf8(output.stdout).map_err(|_|io::Error::other("invalid ADB UTF-8"))
}
pub trait Device {
    fn power(&self)->Option<bool>;
    fn unlocked(&self)->Option<bool>;
    fn user(&self)->Option<u32>;
    fn observation(&self)->Option<Observation>;
    fn wake(&self)->io::Result<()>;
    fn sleep_display(&self)->io::Result<()>;
}
pub struct Android;
impl Device for Android {
    fn power(&self)->Option<bool>{ match probe(){Power::Awake=>Some(true),Power::Asleep=>Some(false),Power::Unknown=>None} }
    fn unlocked(&self)->Option<bool>{observe_keyguard().map(|locked|!locked)}
    fn user(&self)->Option<u32>{run_adb(&["shell","am","get-current-user"]).ok()?.trim().parse().ok()}
    fn observation(&self)->Option<Observation>{
        parse_observation(&run_adb(&["shell","dumpsys","power"]).ok()?)
    }
    fn wake(&self)->io::Result<()>{run_adb(&["shell","input","keyevent","KEYCODE_WAKEUP"]).map(|_|())}
    fn sleep_display(&self)->io::Result<()>{run_adb(&["shell","input","keyevent","KEYCODE_SLEEP"]).map(|_|())}
}
struct Lease(File);
impl Drop for Lease {fn drop(&mut self){unsafe{flock(self.0.as_raw_fd(),8)};}}
fn hold(path:&Path)->io::Result<Lease>{
    if let Some(dir)=path.parent(){fs::create_dir_all(dir)?;}
    let f=OpenOptions::new().read(true).write(true).create(true)
        .mode(0o600).custom_flags(NOFOLLOW).open(path)?;
    if unsafe{flock(f.as_raw_fd(),EXCLUSIVE_NONBLOCK)}!=0{
        return Err(io::Error::other("shared device lease busy"));
    }
    Ok(Lease(f))
}
fn secure_root(root:&Path)->io::Result<()>{
    fs::DirBuilder::new().recursive(true).mode(0o700).create(root)?;
    let metadata=fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() ||
        metadata.uid()!=unsafe{getuid()} || metadata.permissions().mode()&0o077!=0{
        return Err(io::Error::other("unsafe journal directory"));
    }
    Ok(())
}
unsafe extern "C"{fn getuid()->u32;}
fn valid_id(id:&str)->bool{
    id!="restoration-receipts" && id.len()>=8 && id.len()<=96 && id.bytes().next().is_some_and(|c|c.is_ascii_alphanumeric()) &&
        id.bytes().all(|c|c.is_ascii_alphanumeric()||b"._-".contains(&c))
}
fn read_journal(root:&Path,id:&str)->io::Result<Option<String>>{
    if !valid_id(id){return Err(io::Error::other("invalid operation ID"))}
    let file=root.join(id);
    let mut f=match OpenOptions::new().read(true).custom_flags(NOFOLLOW).open(&file){
        Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e)
    };
    let meta=f.metadata()?;
    if !meta.is_file() || meta.uid()!=unsafe{getuid()} || meta.mode()&0o077!=0 || meta.len()>4096{
        return Err(io::Error::other("unsafe journal record"))
    }
    let mut s=String::new();f.read_to_string(&mut s)?;Ok(Some(s))
}
fn save_journal(root:&Path,id:&str,body:&str)->io::Result<()>{
    if !valid_id(id) || body.len()>4096{return Err(io::Error::other("invalid journal record"))}
    secure_root(root)?;
    let path=root.join(id);
    let temp=root.join(format!(".{}.{}.tmp",id,std::process::id()));
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(NOFOLLOW).open(&temp)?;
    let result=(||{
        f.write_all(body.as_bytes())?;f.sync_all()?;
        fs::rename(&temp,&path)?;
        File::open(root)?.sync_all()
    })();
    if result.is_err(){let _=fs::remove_file(temp);}
    result
}
#[derive(Clone)]
struct Record {
    fingerprint:String,state:String,woke:bool,user:Option<u32>,
    before:Option<Observation>,after:Option<Observation>,
}
impl Record {
    fn new(fp:String)->Self{Self{fingerprint:fp,state:"STARTED".into(),woke:false,
        user:None,before:None,after:None}}
    fn encode(&self)->String{
        format!("v1\n{}\n{}\n{}\n{}\n{}\n{}\n",self.fingerprint,self.state,
            if self.woke{"1"}else{"0"},self.user.map(|n|n.to_string()).unwrap_or_default(),
            self.before.as_ref().map(format_observation).unwrap_or_default(),
            self.after.as_ref().map(format_observation).unwrap_or_default())
    }
    fn decode(s:&str)->Option<Self>{
        let v:Vec<_>=s.lines().collect();
        if v.len()!=7 || v[0]!="v1" || v[1].len()!=64 ||
            !v[1].bytes().all(|b|b.is_ascii_hexdigit()){return None}
        Some(Self{fingerprint:v[1].into(),state:v[2].into(),woke:v[3]=="1",
            user:if v[4].is_empty(){None}else{Some(v[4].parse().ok()?)},
            before:if v[5].is_empty(){None}else{Some(decode_observation(v[5])?)},
            after:if v[6].is_empty(){None}else{Some(decode_observation(v[6])?)}})
    }
}
fn fingerprint(request:&str)->io::Result<String>{
    let mut proc=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped())
        .stderr(Stdio::null()).spawn()?;
    proc.stdin.take().ok_or_else(||io::Error::other("no fingerprint pipe"))?
        .write_all(request.as_bytes())?;
    let got=proc.wait_with_output()?;
    let sum=String::from_utf8_lossy(&got.stdout);
    if !got.status.success(){return Err(io::Error::other("fingerprint failed"))}
    let fp=sum.split_whitespace().next().unwrap_or("");
    if fp.len()!=64{return Err(io::Error::other("invalid fingerprint"))}
    Ok(fp.into())
}
#[derive(Debug,Clone)]
pub struct ResultState{pub state:String,pub error:bool,pub woke:bool,pub duplicate:bool,
    pub awake:Option<bool>,pub unlocked:Option<bool>}
impl ResultState {
    pub fn new(s:&str)->Self{Self{state:s.into(),error:!matches!(s,"READY"|"NOT_REQUIRED"|"RESTORED"|"OBSERVED"),
        woke:false,duplicate:false,awake:None,unlocked:None}}
    pub fn json(&self)->String{
        let json_bool=|v:Option<bool>|match v{Some(true)=>"true",Some(false)=>"false",None=>"null"};
        format!(r#"{{"state":"{}","woke":{},"duplicate":{},"awake":{},"unlocked":{}}}"#,
            self.state,self.woke,self.duplicate,json_bool(self.awake),json_bool(self.unlocked))
    }
}
fn resume<D:Device>(d:&D,r:&mut Record,root:&Path,id:&str)->io::Result<ResultState>{
    if d.power()==Some(true) && d.user().is_some() && d.user()==r.user && d.unlocked()==Some(true){
        r.state="READY".into();save_journal(root,id,&r.encode())?;
        let mut result=ResultState::new("READY");result.woke=r.woke;result.duplicate=true;return Ok(result)
    }
    Ok(ResultState::new("OWNER_UNLOCK_REQUIRED"))
}
fn guard_restore<D:Device>(d:&D,before:&Observation,after:&Observation)->String{
    if !wake_owned(before,after){return "SKIPPED_ACTIVITY_OR_STATE".into()}
    if d.observation().as_ref()!=Some(after){return "SKIPPED_ACTIVITY_OR_STATE".into()}
    if d.sleep_display().is_err(){return "UNVERIFIED".into()}
    for _ in 0..3 {
        if d.power()==Some(false){return "RESTORED".into()}
        thread::sleep(Duration::from_millis(500))
    }
    "UNVERIFIED".into()
}
pub fn perform<D:Device>(d:&D,root:&Path,lease:&Path,name:&str,id:&str,
    requirement:&str,request:&str)->ResultState{
    if name=="device_status"{
        let awake=d.power();
        let mut r=ResultState::new(if awake.is_some(){"OBSERVED"}else{"OBSERVATION_UNAVAILABLE"});
        r.awake=awake;
        r.unlocked=if awake==Some(true){d.unlocked()}else{None};
        return r
    }
    if !valid_id(id){return ResultState::new("INVALID_OPERATION_ID")}
    let _guard=match hold(lease){Ok(g)=>g,Err(_)=>return ResultState::new("LEASE_UNAVAILABLE")};
    if secure_root(root).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
    if name=="device_restore"{
        let existing=match read_journal(root,id){Ok(Some(s))=>Record::decode(&s),_=>None};
        let record=match existing{Some(r)=>r,None=>return ResultState::new("OPERATION_NOT_FOUND")};
        let receipts=root.join("restoration-receipts");
        if secure_root(&receipts).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
        match read_journal(&receipts,id){
            Ok(Some(s))=>{
                if let Some(r)=Record::decode(&s){
                    let mut v=ResultState::new(&r.state);v.duplicate=true;return v
                }
                return ResultState::new("STATE_UNAVAILABLE")
            }
            Ok(None)=>(),Err(_)=>return ResultState::new("STATE_UNAVAILABLE"),
        }
        let mut receipt=Record::new(record.fingerprint.clone());
        if save_journal(&receipts,id,&receipt.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
        let state=if !record.woke && record.state=="READY"{"NOT_REQUIRED".to_owned()}
            else if record.user.is_none() || record.user!=d.user() {
                "SKIPPED_OWNER_CHANGED".to_owned()
            } else if let (Some(before),Some(after))=(&record.before,&record.after){
                guard_restore(d,before,after)
            }else{"SKIPPED_UNVERIFIED".to_owned()};
        receipt.state=state.clone();
        if save_journal(&receipts,id,&receipt.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
        return ResultState::new(&state)
    }
    let canonical;
    let request=if let Some((n,i,r))=decode_request(request){
        canonical=format!("{}\n{}\n{}",n,i,r);
        canonical.as_str()
    }else{request};
    let fp=match fingerprint(request){Ok(v)=>v,Err(_)=>return ResultState::new("FINGERPRINT_UNAVAILABLE")};
    match read_journal(root,id){
        Ok(Some(s))=>{
            let mut r=match Record::decode(&s){Some(v)=>v,None=>return ResultState::new("STATE_UNAVAILABLE")};
            if r.fingerprint!=fp{return ResultState::new("OPERATION_CONFLICT")}
            if r.state=="WAITING_AUTHENTICATION"{return resume(d,&mut r,root,id)
                .unwrap_or_else(|_|ResultState::new("STATE_UNAVAILABLE"))}
            if r.state=="STARTED"{return ResultState::new("OPERATION_UNCERTAIN_NO_REPLAY")}
            let mut v=ResultState::new(&r.state);v.woke=r.woke;v.duplicate=true;return v
        }
        Err(_)=>return ResultState::new("STATE_UNAVAILABLE"),
        Ok(None)=>(),
    };
    let mut r=Record::new(fp);
    if save_journal(root,id,&r.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
    match d.power(){
        None=>r.state="READINESS_UNAVAILABLE".into(),
        Some(awake)=>{
            if !awake {
                r.before=d.observation();
                if r.before.is_none(){r.state="READINESS_UNAVAILABLE".into();}
                else {
                    // Persist intent before attempting wake: a crash cannot silently replay.
                    r.state="STARTED".into();
                    if save_journal(root,id,&r.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
                    if d.wake().is_err(){r.state="READINESS_UNAVAILABLE".into();}
                    else {
                        r.woke=true;
                        if save_journal(root,id,&r.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
                        for _ in 0..5 {
                            if d.power()==Some(true){break}
                            thread::sleep(Duration::from_millis(500))
                        }
                    }
                }
            }
            if r.state=="STARTED" && d.power()==Some(true){
                if r.woke{r.after=d.observation();}
                r.user=d.user();
                r.state="READY".into();
                if name=="device_prepare" && requirement=="authenticated" &&
                    (r.user.is_none() || d.unlocked()!=Some(true)) {
                    r.state="WAITING_AUTHENTICATION".into();
                }
            }else if r.state=="STARTED"{r.state="WAKE_TIMEOUT".into();}
        }
    }
    if save_journal(root,id,&r.encode()).is_err(){return ResultState::new("STATE_UNAVAILABLE")}
    let mut result=ResultState::new(&r.state);result.woke=r.woke;result
}
pub fn decode_request(request:&str)->Option<(String,String,String)>{
    let filter=r#"select(type=="object" and (keys==["arguments","name"]) and (.name|type=="string") and (.arguments|type=="object") and
        ((.name=="device_status" and (.arguments|keys)==[]) or
         ((.name=="device_wake" or .name=="device_restore") and (.arguments|keys)==["operation_id"]) or
         (.name=="device_prepare" and (.arguments|keys)==["operation_id","requirement"] and
            (.arguments.requirement=="awake" or .arguments.requirement=="authenticated"))) and
        (.name=="device_status" or (.arguments.operation_id|type=="string" and test("^[A-Za-z0-9][A-Za-z0-9._-]{7,95}$"))))
        | [.name, (.arguments.operation_id//""),(.arguments.requirement//"")]|@tsv"#;
    let output=Command::new("jq").args(["-cer",filter]).stdin(Stdio::piped())
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok().and_then(|mut p|{
            p.stdin.take()?.write_all(request.as_bytes()).ok()?;
            p.wait_with_output().ok()
        })?;
    if !output.status.success(){return None}
    let t=String::from_utf8(output.stdout).ok()?;
    let fields:Vec<_>=t.trim_end_matches('\n').split('\t').collect();
    if fields.len()!=3{return None}
    Some((fields[0].to_owned(),fields[1].to_owned(),fields[2].to_owned()))
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Fake{awake:std::cell::Cell<bool>,wakes:std::cell::Cell<usize>}
    impl Device for Fake{
        fn power(&self)->Option<bool>{Some(self.awake.get())}
        fn unlocked(&self)->Option<bool>{Some(true)}
        fn user(&self)->Option<u32>{Some(0)}
        fn observation(&self)->Option<Observation>{Some(Observation{power:if self.awake.get(){Power::Awake}else{Power::Asleep},
            wake:if self.awake.get(){3}else{2},slept:1,activity:1,quiet:1,safe:true})}
        fn wake(&self)->io::Result<()>{self.wakes.set(self.wakes.get()+1);self.awake.set(true);Ok(())}
        fn sleep_display(&self)->io::Result<()>{self.awake.set(false);Ok(())}
    }
    fn fresh(name:&str)->(std::path::PathBuf,std::path::PathBuf){
        let base=std::env::temp_dir().join(format!("eclipse-rust-test-{}-{}",std::process::id(),name));
        let _=fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();fs::set_permissions(&base,fs::Permissions::from_mode(0o700)).unwrap();
        (base.join("operations"),base.join("device.lock"))
    }
    struct Filtered<'a>{
        inner:&'a Fake, power:Option<bool>, unlocked:Option<bool>, user:Option<u32>,
    }
    impl Device for Filtered<'_>{
        fn power(&self)->Option<bool>{self.power}
        fn unlocked(&self)->Option<bool>{self.unlocked}
        fn user(&self)->Option<u32>{self.user}
        fn observation(&self)->Option<Observation>{self.inner.observation()}
        fn wake(&self)->io::Result<()>{self.inner.wake()}
        fn sleep_display(&self)->io::Result<()>{self.inner.sleep_display()}
    }
    #[test]fn awake_status_has_grounded_flags(){
        let f=Fake{awake:std::cell::Cell::new(true),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("status");
        let result=perform(&f,&root,&lease,"device_status","","","");
        assert_eq!(result.state,"OBSERVED");
        assert_eq!(result.awake,Some(true));
        assert_eq!(result.unlocked,Some(true));
        assert!(result.json().contains(r#""awake":true"#));
        assert!(!lease.exists());
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn unknown_device_never_wakes(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let d=Filtered{inner:&f,power:None,unlocked:None,user:None};
        let (root,lease)=fresh("unknown");
        let out=perform(&d,&root,&lease,"device_wake","wake-12345678","","opaque");
        assert_eq!(out.state,"READINESS_UNAVAILABLE");
        assert_eq!(f.wakes.get(),0);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn locked_owner_is_never_bypassed(){
        let f=Fake{awake:std::cell::Cell::new(true),wakes:std::cell::Cell::new(0)};
        let d=Filtered{inner:&f,power:Some(true),unlocked:Some(false),user:Some(0)};
        let (root,lease)=fresh("locked");
        let out=perform(&d,&root,&lease,"device_prepare","prep-12345678","authenticated","opaque");
        assert_eq!(out.state,"WAITING_AUTHENTICATION");
        let resume=perform(&d,&root,&lease,"device_prepare","prep-12345678","authenticated","opaque");
        assert_eq!(resume.state,"OWNER_UNLOCK_REQUIRED");
        assert_eq!(f.wakes.get(),0);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn no_wake_for_already_awake(){
        let f=Fake{awake:std::cell::Cell::new(true),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("ready");
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","","opaque").state,"READY");
        assert_eq!(f.wakes.get(),0);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn restore_requires_original_record(){
        let f=Fake{awake:std::cell::Cell::new(true),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("no-origin");
        assert_eq!(perform(&f,&root,&lease,"device_restore","wake-12345678","","").state,
            "OPERATION_NOT_FOUND");
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn restore_refuses_different_owner(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("switch");
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","","opaque").state,"READY");
        let changed=Filtered{inner:&f,power:Some(true),unlocked:Some(true),user:Some(10)};
        let r=perform(&changed,&root,&lease,"device_restore","wake-12345678","","");
        assert_eq!(r.state,"SKIPPED_OWNER_CHANGED");
        assert_eq!(f.power(),Some(true));
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn crashed_started_record_never_replays(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("crash");
        let rec=Record::new(fingerprint("opaque").unwrap());
        save_journal(&root,"wake-12345678",&rec.encode()).unwrap();
        let r=perform(&f,&root,&lease,"device_wake","wake-12345678","","opaque");
        assert_eq!(r.state,"OPERATION_UNCERTAIN_NO_REPLAY");
        assert_eq!(f.wakes.get(),0);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn conflicting_lease_never_wakes(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("lease");
        let _held=hold(&lease).unwrap();
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","","opaque").state,
            "LEASE_UNAVAILABLE");
        assert_eq!(f.wakes.get(),0);
    }
    #[test]fn symbolic_link_journal_rejected(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("symlink");
        secure_root(&root).unwrap();
        std::os::unix::fs::symlink("/etc/passwd",root.join("wake-12345678")).unwrap();
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","","opaque").state,
            "STATE_UNAVAILABLE");
        assert_eq!(f.wakes.get(),0);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn duplicate_restoration_never_sleeps_twice(){
        let f=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("restore-twice");
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","","req").state,"READY");
        assert_eq!(perform(&f,&root,&lease,"device_restore","wake-12345678","","").state,"RESTORED");
        let duplicate=perform(&f,&root,&lease,"device_restore","wake-12345678","","");
        assert_eq!(duplicate.state,"RESTORED");assert!(duplicate.duplicate);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn equivalent_json_requests_share_identity(){
        let f=Fake{awake:std::cell::Cell::new(true),wakes:std::cell::Cell::new(0)};
        let (root,lease)=fresh("canonical");
        let a=r#"{"name":"device_wake","arguments":{"operation_id":"wake-12345678"}}"#;
        let b=r#"{"arguments":{"operation_id":"wake-12345678"},"name":"device_wake"}"#;
        assert_eq!(perform(&f,&root,&lease,"device_wake","wake-12345678","",a).state,"READY");
        assert!(perform(&f,&root,&lease,"device_wake","wake-12345678","",b).duplicate);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn canonical_json_rejects_extra_fields(){
        assert!(decode_request(r#"{"name":"device_wake","arguments":{"operation_id":"wake-12345678","unexpected":true}}"#).is_none());
        assert!(decode_request(r#"{"name":"device_prepare","arguments":{"operation_id":"wake-12345678","requirement":"bypass"}}"#).is_none());
        assert!(decode_request(r#"{"name":"device_status","arguments":{}}"#).is_some());
    }
    #[test]fn reserved_journal_namespace_rejected(){
        assert!(!valid_id("restoration-receipts"));
    }
    #[test]fn non_asleep_wakefulness_cannot_authorize_restoration(){
        for state in ["Dozing","Dreaming"] {
            let report=format!("mWakefulness={}\nmLastWakeTime=2\nmLastSleepTime=1\nlastUserActivityTime=1\nlastUserActivityTimeNoChangeLights=1\nmStayOn=false\nmWakeLockSummary=0x1",state);
            assert!(parse_observation(&report).is_none());
        }
    }
    #[test]fn unsafe_power_observation_rejected(){
        assert!(parse_observation("mWakefulness=Awake\nmStayOn=false\nmWakeLockSummary=0x1").is_none());
        assert!(parse_observation("mWakefulness=Awake\nmWakefulness=Asleep\nmStayOn=false\nmWakeLockSummary=0x1").is_none());
    }
    #[test]fn parser_fails_closed(){
        assert!(parse_observation("mWakefulness=Awake").is_none());
        assert!(!valid_id("../escape"));
        assert!(valid_id("operation-1234"));
        assert!(decode_request(r#"{"name":"device_prepare","arguments":{"operation_id":"run-12345678","requirement":"authenticated"}}"#).is_some());
        assert!(decode_request(r#"{"name":"device_wake","arguments":{"operation_id":"../escape"}}"#).is_none());
    }
    #[test]fn exact_duplicate(){
        let (root,lease)=fresh("dupe");
        let d=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let first=perform(&d,&root,&lease,"device_wake","wake-12345678","","request-A");
        assert_eq!(first.state,"READY");
        let second=perform(&d,&root,&lease,"device_wake","wake-12345678","","request-A");
        assert!(second.duplicate);assert_eq!(d.wakes.get(),1);
        let conflict=perform(&d,&root,&lease,"device_wake","wake-12345678","","request-B");
        assert_eq!(conflict.state,"OPERATION_CONFLICT");
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
    #[test]fn restore_owned_wake(){
        let (root,lease)=fresh("restore");
        let d=Fake{awake:std::cell::Cell::new(false),wakes:std::cell::Cell::new(0)};
        let first=perform(&d,&root,&lease,"device_prepare","prep-12345678","awake","req");
        assert_eq!(first.state,"READY");
        let second=perform(&d,&root,&lease,"device_restore","prep-12345678","","unused");
        assert_eq!(second.state,"RESTORED");
        let repeat=perform(&d,&root,&lease,"device_restore","prep-12345678","","unused");
        assert!(repeat.duplicate);
        let _=fs::remove_dir_all(root.parent().unwrap());
    }
}