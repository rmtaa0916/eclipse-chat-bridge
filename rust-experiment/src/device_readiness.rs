//! Native, read-only ADB readiness adapter for an already-running LOCAL server.
//! No ADB binary, pairing, server launch, key access, wake, sleep or unlock.
//! The only device commands are fixed query strings. Never wired automatically
//! from document intake; a local operator must bind device and shared lease.
use crate::device_policy::{AdapterError,AuthEvidence,DeviceAdapter,Observation,Power,PowerSample};
use std::{
    fs::{self,File,OpenOptions},io::{self,Read,Write},
    net::{Ipv4Addr,SocketAddr,SocketAddrV4,TcpStream},
    os::unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},io::AsRawFd},
    path::{Path,PathBuf},time::{Duration,Instant},
};
const TOTAL:Duration=Duration::from_secs(5);
const MAX_OUTPUT:usize=256*1024;
const MAX_PACKET:usize=64*1024;
const MAX_PACKETS:usize=4096;
type Result<T>=std::result::Result<T,AdapterError>;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Query{State,Power,User,Trust,Policy}
impl Query{
    fn command(self)->Option<&'static str>{
        match self{
            Self::State=>None,Self::Power=>Some("dumpsys power"),
            Self::User=>Some("am get-current-user"),Self::Trust=>Some("dumpsys trust"),
            Self::Policy=>Some("dumpsys window policy"),
        }
    }
}
/// Local exact ADB transport serial. No device discovery, implicit single-device
/// selection, remote address overrides or command arguments from a document.
pub struct LocalTarget{serial:String,expected_user:String}
impl LocalTarget{
    pub fn new(serial:&str,expected_user:&str)->Result<Self>{
        let base_ok=|v:&str|!v.is_empty()&&v.as_bytes()[0].is_ascii_alphanumeric()
            &&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'||b==b'.');
        let serial_ok=if let Some((host,port))=serial.split_once(':'){
            base_ok(host)&&port.bytes().all(|b|b.is_ascii_digit())&&port.parse::<u16>().is_ok_and(|p|p>0)
        }else{base_ok(serial)};
        if !serial_ok||serial.len()>128||!user_ok(expected_user){return Err(AdapterError::Denied)}
        Ok(Self{serial:serial.into(),expected_user:expected_user.into()})
    }
}
fn user_ok(s:&str)->bool{
    !s.is_empty()&&s.len()<=10&&s.bytes().all(|b|b.is_ascii_digit())&&s.parse::<u32>().is_ok()
}
fn owner()->u32{unsafe{libc::geteuid()}}
fn private_dir(path:&Path)->bool{
    fs::symlink_metadata(path).is_ok_and(|m|m.is_dir()&&m.uid()==owner()&&m.permissions().mode()&0o777==0o700)
        &&path.is_absolute()&&path.canonicalize().is_ok_and(|p|p==path)
}
fn private_file(m:&fs::Metadata)->bool{m.is_file()&&m.uid()==owner()&&m.nlink()==1&&m.permissions().mode()&0o777==0o600}
/// Acquire an EXISTING, explicitly provisioned shared device.lock. Never create
/// a new lock, steal an incumbent lock, or infer a production path from HOME.
/// Local integration must independently establish this is the incumbent lock.
pub struct ReadinessLease{file:File,path:PathBuf,dev:u64,ino:u64}
impl ReadinessLease{
    pub fn acquire_existing(path:&Path)->Result<Self>{
        if path.file_name().and_then(|s|s.to_str())!=Some("device.lock")
            ||!path.parent().is_some_and(private_dir){return Err(AdapterError::Denied)}
        let before=fs::symlink_metadata(path).map_err(|_|AdapterError::Unavailable)?;
        if !private_file(&before){return Err(AdapterError::Denied)}
        let file=OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|AdapterError::Unavailable)?;
        let md=file.metadata().map_err(|_|AdapterError::Unavailable)?;
        if !private_file(&md)||md.dev()!=before.dev()||md.ino()!=before.ino(){return Err(AdapterError::Denied)}
        if unsafe{libc::flock(file.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(AdapterError::Denied)}
        let lease=Self{file,path:path.to_owned(),dev:md.dev(),ino:md.ino()};
        lease.check()?;
        Ok(lease)
    }
    fn check(&self)->Result<()> {
        if !self.path.parent().is_some_and(private_dir){return Err(AdapterError::Denied)}
        let md=fs::symlink_metadata(&self.path).map_err(|_|AdapterError::Denied)?;
        let fd=self.file.metadata().map_err(|_|AdapterError::Denied)?;
        if !private_file(&md)||!private_file(&fd)||md.dev()!=self.dev||md.ino()!=self.ino||
            fd.dev()!=self.dev||fd.ino()!=self.ino{return Err(AdapterError::Denied)}
        Ok(())
    }
}
impl Drop for ReadinessLease{fn drop(&mut self){unsafe{libc::flock(self.file.as_raw_fd(),libc::LOCK_UN)};}}

trait TimedStream:Read+Write{
    fn set_budget(&mut self,remaining:Duration)->io::Result<()>;
}
impl TimedStream for TcpStream{
    fn set_budget(&mut self,remaining:Duration)->io::Result<()>{
        self.set_read_timeout(Some(remaining))?;self.set_write_timeout(Some(remaining))
    }
}
trait Connector{
    type Stream:TimedStream;
    fn connect(&mut self,deadline:Instant)->Result<Self::Stream>;
}
struct Loopback;
impl Connector for Loopback{
    type Stream=TcpStream;
    fn connect(&mut self,deadline:Instant)->Result<TcpStream>{
        // Fixed loopback ADB server, not device's wireless debug address.
        // No server start, environment lookup, hostname/DNS, or pairing.
        let endpoint=SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST,5037));
        TcpStream::connect_timeout(&endpoint,remaining(deadline)?).map_err(map_io)
    }
}
fn remaining(deadline:Instant)->Result<Duration>{
    deadline.checked_duration_since(Instant::now()).filter(|v|!v.is_zero()).ok_or(AdapterError::Timeout)
}
fn map_io(err:io::Error)->AdapterError{
    match err.kind(){io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock=>AdapterError::Timeout,_=>AdapterError::Unavailable}
}
fn read_exact(stream:&mut impl TimedStream,mut bytes:&mut [u8],deadline:Instant)->Result<()>{
    while !bytes.is_empty(){
        stream.set_budget(remaining(deadline)?).map_err(map_io)?;
        match stream.read(bytes){Ok(0)=>return Err(AdapterError::Unavailable),
            Ok(n)=>{let rest=bytes;bytes=&mut rest[n..]},Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(map_io(e))}
    }
    Ok(())
}
fn write_all(stream:&mut impl TimedStream,mut bytes:&[u8],deadline:Instant)->Result<()>{
    while !bytes.is_empty(){
        stream.set_budget(remaining(deadline)?).map_err(map_io)?;
        match stream.write(bytes){Ok(0)=>return Err(AdapterError::Unavailable),
            Ok(n)=>bytes=&bytes[n..],Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(map_io(e))}
    }
    Ok(())
}
fn service(stream:&mut impl TimedStream,name:&str,deadline:Instant)->Result<()>{
    if name.is_empty()||name.len()>512{return Err(AdapterError::Denied)}
    let mut frame=format!("{:04X}",name.len()).into_bytes();frame.extend(name.as_bytes());
    write_all(stream,&frame,deadline)?;
    let mut status=[0u8;4];read_exact(stream,&mut status,deadline)?;
    // Deliberately discard FAIL reason (may contain device identifiers).
    if &status!=b"OKAY"{return Err(AdapterError::Unavailable)}
    Ok(())
}
fn hex4_len(stream:&mut impl TimedStream,deadline:Instant)->Result<usize>{
    let mut raw=[0u8;4];read_exact(stream,&mut raw,deadline)?;
    if !raw.iter().all(u8::is_ascii_hexdigit){return Err(AdapterError::Unavailable)}
    usize::from_str_radix(std::str::from_utf8(&raw).map_err(|_|AdapterError::Unavailable)?,16)
        .map_err(|_|AdapterError::Unavailable)
}
fn shell_v2(stream:&mut impl TimedStream,deadline:Instant)->Result<Vec<u8>>{
    let mut output=Vec::new();let mut observed=0usize;let mut stderr=false;
    for _ in 0..MAX_PACKETS{
        let mut header=[0u8;5];read_exact(stream,&mut header,deadline)?;
        let len=u32::from_le_bytes(header[1..5].try_into().map_err(|_|AdapterError::Unavailable)?) as usize;
        observed=observed.checked_add(len).ok_or(AdapterError::Unavailable)?;
        if len>MAX_PACKET||observed>MAX_OUTPUT{return Err(AdapterError::Unavailable)}
        if !matches!(header[0],1|2|3)||header[0]==3&&len!=1{return Err(AdapterError::Unavailable)}
        let mut bytes=vec![0u8;len];read_exact(stream,&mut bytes,deadline)?;
        match header[0]{
            1=>output.extend_from_slice(&bytes),
            2=>stderr|=!bytes.is_empty(), // never retain raw stderr
            3=>return if bytes==[0]&&!stderr{Ok(output)}else{Err(AdapterError::Unavailable)},
            _=>unreachable!(),
        }
    }
    Err(AdapterError::Unavailable)
}
fn query<C:Connector>(transport:&mut C,target:&LocalTarget,kind:Query,deadline:Instant)->Result<String>{
    let mut stream=transport.connect(deadline)?;
    let output=if kind==Query::State{
        service(&mut stream,&format!("host-serial:{}:get-state",target.serial),deadline)?;
        let length=hex4_len(&mut stream,deadline)?;
        if length>64{return Err(AdapterError::Unavailable)}
        let mut output=vec![0u8;length];read_exact(&mut stream,&mut output,deadline)?;output
    }else{
        service(&mut stream,&format!("host:transport:{}",target.serial),deadline)?;
        let cmd=kind.command().ok_or(AdapterError::Denied)?;
        service(&mut stream,&format!("shell,v2,raw:{cmd}"),deadline)?;
        shell_v2(&mut stream,deadline)?
    };
    // Never log or persist raw device reports; immediate bounded parsing only.
    String::from_utf8(output).map_err(|_|AdapterError::Unavailable)
}
fn unique_field<'a>(text:&'a str,name:&str)->Option<&'a str>{
    let mut found=text.lines().filter_map(|l|l.trim().strip_prefix(name));
    let first=found.next()?;
    if found.next().is_some(){return None}
    Some(first.trim())
}
fn power_state(report:&str)->Result<Power>{
    match unique_field(report,"mWakefulness="){
        Some("Awake")=>Ok(Power::Awake),Some("Asleep")=>Ok(Power::Asleep),
        // Dozing/Dreaming and unknown do not grant awake or ownership evidence.
        _=>Err(AdapterError::Unavailable),
    }
}
fn counter(report:&str,key:&str)->Option<u64>{
    let value=unique_field(report,key)?;
    let raw=if let Some((n,tail))=value.split_once(" ("){if !tail.ends_with(')'){return None}n}else{value};
    if raw.is_empty()||!raw.bytes().all(|b|b.is_ascii_digit()){return None}
    raw.parse().ok()
}
fn sample(report:&str,power:Power)->Option<PowerSample>{
    let wake=counter(report,"mLastWakeTime=")?;
    let slept=counter(report,"mLastSleepTime=")?;
    let activity=counter(report,"lastUserActivityTime=")?;
    let quiet_activity=counter(report,"lastUserActivityTimeNoChangeLights=")?;
    let stay=match unique_field(report,"mStayOn=")?{"false"=>false,"true"=>true,_=>return None};
    let locks=report.lines().filter_map(|l|l.trim().strip_prefix("mWakeLockSummary="))
        .map(|v|u64::from_str_radix(v.strip_prefix("0x")?,16).ok()).collect::<Option<Vec<_>>>()?;
    if locks.is_empty(){return None}
    Some(PowerSample{power,wake,slept,activity,quiet_activity,safe_to_sleep:!stay&&locks.iter().all(|v|v&!1==0)})
}
fn current_user(report:&str)->Option<&str>{
    let s=report.trim();user_ok(s).then_some(s)
}
fn trust_header(line:&str)->Option<(&str,&str)>{
    let text=line.trim().strip_prefix("User \"")?;
    let (_,rest)=text.split_once("\" (id=")?;
    let (id,rest)=rest.split_once(", flags=")?;
    if !user_ok(id){return None}
    let (flags,suffix)=rest.split_once(')')?;
    let flags_ok=if let Some(h)=flags.strip_prefix("0x"){!h.is_empty()&&h.bytes().all(|b|b.is_ascii_hexdigit())}
        else{!flags.is_empty()&&flags.bytes().all(|b|b.is_ascii_digit())};
    flags_ok.then_some((id,suffix))
}
fn lock_value(s:&str)->Option<bool>{
    match s.trim(){"0"|"false"=>Some(false),"1"|"true"=>Some(true),_=>None}
}
fn trust_locked(report:&str,user:&str)->Option<bool>{
    let lines=report.lines().collect::<Vec<_>>();
    let mut headers=vec![];
    for (n,line) in lines.iter().enumerate(){
        if line.trim_start().starts_with("User \""){
            let (id,suffix)=trust_header(line)?;headers.push((n,id,suffix));
        }
    }
    let matching=headers.iter().enumerate().filter(|(_,(_,id,_))|*id==user).collect::<Vec<_>>();
    if matching.len()!=1{return None}
    if headers.iter().any(|(_,id,s)|s.starts_with(" (current):")&&*id!=user){return None}
    let (i,(n,_,suffix))=matching[0];
    if let Some(tail)=suffix.strip_prefix(" (current):"){
        if tail.matches("deviceLocked").count()!=1{return None}
        let mut values=tail.split(',').filter_map(|v|v.trim().strip_prefix("deviceLocked="));
        let v=lock_value(values.next()?)?;
        return values.next().is_none().then_some(v)
    }
    if *suffix!=":"{return None}
    let end=headers.get(i+1).map(|h|h.0).unwrap_or(lines.len());
    let section=&lines[n+1..end];
    let occurrences=section.iter().map(|s|s.matches("deviceLocked").count()).sum::<usize>();
    if occurrences!=1{return None}
    let value=section.iter().find_map(|s|s.trim().strip_prefix("deviceLocked="))?;
    match value{"true"=>Some(true),"false"=>Some(false),_=>None}
}
fn keyguard_showing(report:&str)->Option<bool>{
    match unique_field(report,"showing=")?{"true"=>Some(true),"false"=>Some(false),_=>None}
}
fn observe_with<C:Connector>(target:&LocalTarget,lease:&ReadinessLease,transport:&mut C)->Result<Observation>{
    // Whole observation, including all transport connections and identity/state
    // rechecks, is bounded to one wall clock deadline, not 5s per query.
    let end=Instant::now()+TOTAL;
    lease.check()?;
    if query(transport,target,Query::State,end)?.trim()!="device"{return Err(AdapterError::Unavailable)}
    let initial=query(transport,target,Query::Power,end)?;
    let power=power_state(&initial)?;
    let initial_sample=sample(&initial,power);
    let user=query(transport,target,Query::User,end)?;
    if current_user(&user)!=Some(target.expected_user.as_str()){return Err(AdapterError::Denied)}
    let unlocked=if power==Power::Awake{
        let trust=query(transport,target,Query::Trust,end)?;
        let showing=query(transport,target,Query::Policy,end)?;
        let locked=trust_locked(&trust,&target.expected_user).ok_or(AdapterError::Unavailable)?;
        let showing=keyguard_showing(&showing).ok_or(AdapterError::Unavailable)?;
        Some(!locked&&!showing)
    }else{None};
    let final_user=query(transport,target,Query::User,end)?;
    let final_report=query(transport,target,Query::Power,end)?;
    let final_power=power_state(&final_report)?;
    let final_sample=sample(&final_report,final_power);
    if current_user(&final_user)!=Some(target.expected_user.as_str())||final_power!=power{return Err(AdapterError::Denied)}
    // A changed wake/sleep generation invalidates the full observation. Missing
    // optional counters cannot establish sleep ownership; retain no sample.
    let evidence=match (initial_sample,final_sample){
        (Some(a),Some(b)) if a.wake==b.wake&&a.slept==b.slept=>if a==b{Some(b)}else{None},
        (Some(_),Some(_))=>return Err(AdapterError::Denied),
        _=>None,
    };
    lease.check()?;remaining(end)?;
    Ok(Observation{power,user:Some(target.expected_user.clone()),unlocked,sample:evidence})
}
/// Native DeviceAdapter is query-only. Construction does not contact Android;
/// any observe() must be explicitly invoked by a trusted local caller.
pub struct NativeReadiness{target:LocalTarget,lease:ReadinessLease,transport:Loopback}
impl NativeReadiness{
    pub fn new(target:LocalTarget,lease:ReadinessLease)->Self{Self{target,lease,transport:Loopback}}
}
impl DeviceAdapter for NativeReadiness{
    fn observe(&mut self)->Result<Observation>{observe_with(&self.target,&self.lease,&mut self.transport)}
    fn wake(&mut self)->Result<()>{Err(AdapterError::Denied)}
    fn authenticate(&mut self,_:&str)->Result<AuthEvidence>{Err(AdapterError::Denied)}
    fn sleep(&mut self)->Result<()>{Err(AdapterError::Denied)}
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{collections::VecDeque,io::Cursor,os::unix::fs::{DirBuilderExt,symlink},sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}}};
    static SERIAL:AtomicUsize=AtomicUsize::new(0);
    const POWER:&str="mWakefulness=Awake\nmLastWakeTime=20 (5 ms ago)\nmLastSleepTime=15 (10 ms ago)\nlastUserActivityTime=20 (5 ms ago)\nlastUserActivityTimeNoChangeLights=0 (25 ms ago)\nmStayOn=false\nmWakeLockSummary=0x1\nmWakeLockSummary=0x1\n";
    const TRUST:&str="User \"Synthetic\" (id=0, flags=0x13) (current): deviceLocked=0\n";
    const POLICY:&str=" showing=false\n";
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let n=SERIAL.fetch_add(1,Ordering::Relaxed);
            let path=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage-readiness-{}-{n}",std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join("device.lock")).unwrap();
            Self(path)
        }
        fn lease(&self)->ReadinessLease{ReadinessLease::acquire_existing(&self.0.join("device.lock")).unwrap()}
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    #[derive(Clone)]
    struct Trace(Arc<Mutex<Vec<u8>>>);
    impl Trace{
        fn new()->Self{Self(Arc::new(Mutex::new(Vec::new())))}
        fn data(&self)->Vec<u8>{self.0.lock().unwrap().clone()}
    }
    struct FakeStream{input:Cursor<Vec<u8>>,trace:Trace,timeout:bool}
    impl Read for FakeStream{
        fn read(&mut self,buf:&mut[u8])->io::Result<usize>{
            if self.timeout{return Err(io::ErrorKind::TimedOut.into())}
            // Exercise partial read framing.
            let count=buf.len().min(3);self.input.read(&mut buf[..count])
        }
    }
    impl Write for FakeStream{
        fn write(&mut self,buf:&[u8])->io::Result<usize>{
            let n=buf.len().min(5);self.trace.0.lock().unwrap().extend(&buf[..n]);Ok(n)
        }
        fn flush(&mut self)->io::Result<()>{Ok(())}
    }
    impl TimedStream for FakeStream{fn set_budget(&mut self,_:Duration)->io::Result<()>{Ok(())}}
    struct FakeConnector{replies:VecDeque<Vec<u8>>,traces:Vec<Trace>,timeout:bool}
    impl FakeConnector{
        fn new(replies:Vec<Vec<u8>>)->Self{Self{replies:replies.into(),traces:vec![],timeout:false}}
    }
    impl Connector for FakeConnector{
        type Stream=FakeStream;
        fn connect(&mut self,deadline:Instant)->Result<FakeStream>{
            remaining(deadline)?;
            let response=self.replies.pop_front().ok_or(AdapterError::Unavailable)?;
            let trace=Trace::new();self.traces.push(trace.clone());
            Ok(FakeStream{input:Cursor::new(response),trace,timeout:self.timeout})
        }
    }
    fn frame(id:u8,bytes:&[u8])->Vec<u8>{
        let mut data=vec![id];data.extend((bytes.len() as u32).to_le_bytes());data.extend(bytes);data
    }
    fn host_response(state:&str)->Vec<u8>{format!("OKAY{:04X}{state}",state.len()).into_bytes()}
    fn shell_response(out:&str)->Vec<u8>{
        let mut data=b"OKAYOKAY".to_vec();
        data.extend(frame(1,out.as_bytes()));data.extend(frame(3,&[0]));data
    }
    fn healthy()->Vec<Vec<u8>>{
        vec![host_response("device"),shell_response(POWER),shell_response("0\n"),
            shell_response(TRUST),shell_response(POLICY),shell_response("0\n"),shell_response(POWER)]
    }
    fn target()->LocalTarget{LocalTarget::new("synthetic-device-001","0").unwrap()}
    fn requests(trace:&Trace)->Vec<String>{
        let mut bytes=trace.data();let mut strings=vec![];
        while !bytes.is_empty(){
            let len=usize::from_str_radix(std::str::from_utf8(&bytes[..4]).unwrap(),16).unwrap();
            strings.push(String::from_utf8(bytes[4..4+len].to_vec()).unwrap());bytes.drain(..4+len);
        }
        strings
    }
    #[test]
    fn exact_adb_wire_allowlist_and_healthy_observation(){
        let tmp=Temp::new();let lease=tmp.lease();
        let mut mock=FakeConnector::new(healthy());
        let result=observe_with(&target(),&lease,&mut mock).unwrap();
        assert_eq!(result.power,Power::Awake);assert_eq!(result.user.as_deref(),Some("0"));
        assert_eq!(result.unlocked,Some(true));assert!(result.sample.unwrap().safe_to_sleep);
        assert!(mock.replies.is_empty());
        let expected=["dumpsys power","am get-current-user","dumpsys trust","dumpsys window policy","am get-current-user","dumpsys power"];
        assert_eq!(requests(&mock.traces[0]),vec!["host-serial:synthetic-device-001:get-state"]);
        for (trace,cmd) in mock.traces.iter().skip(1).zip(expected){
            assert_eq!(requests(trace),vec!["host:transport:synthetic-device-001".to_owned(),format!("shell,v2,raw:{cmd}")]);
        }
    }
    #[test]
    fn missing_offline_or_unauthorized_transport_refused_before_shell(){
        let tmp=Temp::new();let lease=tmp.lease();
        for response in [host_response("offline"),host_response("unauthorized"),b"FAIL0000".to_vec(),b"OKAYzzzz".to_vec()]{
            let mut mock=FakeConnector::new(vec![response]);
            assert!(observe_with(&target(),&lease,&mut mock).is_err());
            assert_eq!(mock.traces.len(),1);
        }
        let mut missing=FakeConnector::new(vec![]);
        assert!(observe_with(&target(),&lease,&mut missing).is_err());
    }
    #[test]
    fn strict_user_lock_power_and_ownership_parsers(){
        assert_eq!(trust_locked(TRUST,"0"),Some(false));
        assert_eq!(trust_locked(&TRUST.replace("deviceLocked=0","deviceLocked=1"),"0"),Some(true));
        assert_eq!(trust_locked("User \"Synthetic\" (id=0, flags=13):\n deviceLocked=false\n","0"),Some(false));
        assert_eq!(trust_locked(&format!("{TRUST}{TRUST}"),"0"),None);
        assert_eq!(trust_locked(&TRUST.replace("deviceLocked=0","deviceLocked=0, deviceLocked=1"),"0"),None);
        assert_eq!(trust_locked(TRUST,"10"),None);
        assert_eq!(keyguard_showing("showing=false\nshowing=true\n"),None);
        assert_eq!(current_user("0\n10"),None);
        assert!(power_state("mWakefulness=Dozing\n").is_err());
        assert!(power_state(&format!("{POWER}mWakefulness=Awake\n")).is_err());
        assert!(!sample(&POWER.replace("0x1","0x3"),Power::Awake).unwrap().safe_to_sleep);
        assert!(sample(&POWER.replace("mLastWakeTime=20","mLastWakeTime=bad"),Power::Awake).is_none());
    }
    #[test]
    fn state_and_user_recheck_or_ambiguous_keyguard_blocks_readiness(){
        let tmp=Temp::new();let lease=tmp.lease();
        let mut responses=healthy();responses[5]=shell_response("10");
        assert_eq!(observe_with(&target(),&lease,&mut FakeConnector::new(responses)),Err(AdapterError::Denied));
        let mut responses=healthy();responses[6]=shell_response(&POWER.replace("mLastWakeTime=20","mLastWakeTime=30"));
        assert_eq!(observe_with(&target(),&lease,&mut FakeConnector::new(responses)),Err(AdapterError::Denied));
        let mut responses=healthy();responses[4]=shell_response("showing=false\nshowing=true\n");
        assert!(observe_with(&target(),&lease,&mut FakeConnector::new(responses)).is_err());
        let mut responses=healthy();responses[3]=shell_response(&TRUST.replace("deviceLocked=0","deviceLocked=1"));
        let result=observe_with(&target(),&lease,&mut FakeConnector::new(responses)).unwrap();
        assert_eq!(result.unlocked,Some(false));
    }
    #[test]
    fn asleep_readiness_never_queries_trust_or_wakes(){
        let tmp=Temp::new();let lease=tmp.lease();
        let asleep=POWER.replace("mWakefulness=Awake","mWakefulness=Asleep");
        let mut mock=FakeConnector::new(vec![host_response("device"),shell_response(&asleep),
            shell_response("0"),shell_response("0"),shell_response(&asleep)]);
        let result=observe_with(&target(),&lease,&mut mock).unwrap();
        assert_eq!(result.power,Power::Asleep);assert_eq!(result.unlocked,None);
        assert_eq!(mock.traces.len(),5);
        let mut native=NativeReadiness::new(target(),lease);
        // No observe() on native transport. Mutation methods fail before any I/O.
        assert_eq!(native.wake(),Err(AdapterError::Denied));
        assert_eq!(native.sleep(),Err(AdapterError::Denied));
        assert_eq!(native.authenticate("0"),Err(AdapterError::Denied));
    }
    #[test]
    fn shell_protocol_exit_status_packet_limits_and_timeout(){
        let tmp=Temp::new();let lease=tmp.lease();
        for packet in [
            {let mut b=b"OKAYOKAY".to_vec();b.extend(frame(3,&[1]));b},
            {let mut b=b"OKAYOKAY".to_vec();b.extend(frame(2,b"arbitrary private stderr"));b.extend(frame(3,&[0]));b},
            {let mut b=b"OKAYOKAY".to_vec();b.extend([1]);b.extend(((MAX_PACKET+1) as u32).to_le_bytes());b},
            {let mut b=b"OKAYOKAY".to_vec();b.extend(frame(7,b"unsupported"));b},
            {let mut b=b"OKAYOKAY".to_vec();b.extend(frame(1,b"no exit"));b},
        ]{
            let mut m=FakeConnector::new(vec![host_response("device"),packet]);
            assert!(observe_with(&target(),&lease,&mut m).is_err());
        }
        let mut mock=FakeConnector::new(healthy());mock.timeout=true;
        assert_eq!(observe_with(&target(),&lease,&mut mock),Err(AdapterError::Timeout));
        let mut mock=FakeConnector::new(healthy());
        assert_eq!(query(&mut mock,&target(),Query::State,Instant::now()),Err(AdapterError::Timeout));
        assert!(mock.traces.is_empty());
    }
    #[test]
    fn lease_missing_busy_symlink_replaced_or_unsafe_serial_refuses(){
        let tmp=Temp::new();let lease=tmp.lease();
        assert!(ReadinessLease::acquire_existing(&tmp.0.join("device.lock")).is_err());
        fs::rename(tmp.0.join("device.lock"),tmp.0.join("device-old.lock")).unwrap();
        symlink(tmp.0.join("device-old.lock"),tmp.0.join("device.lock")).unwrap();
        let mut mock=FakeConnector::new(healthy());
        assert_eq!(observe_with(&target(),&lease,&mut mock),Err(AdapterError::Denied));
        assert!(mock.traces.is_empty());
        assert!(ReadinessLease::acquire_existing(&tmp.0.join("device.lock")).is_err());
        fs::remove_file(tmp.0.join("device.lock")).unwrap();
        assert!(ReadinessLease::acquire_existing(&tmp.0.join("device.lock")).is_err());
        assert!(!tmp.0.join("device.lock").exists());
        for invalid in ["","-s","serial\nkill","abc:kill","abc:1:2","serial;id","abc:99999"]{
            assert!(LocalTarget::new(invalid,"0").is_err())
        }
        assert!(LocalTarget::new("127.0.0.1:5555","0").is_ok());
        assert!(LocalTarget::new("serial","0\n10").is_err());
    }
}
