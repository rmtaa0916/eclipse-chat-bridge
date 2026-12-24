//! Local, owner-approved staged script execution. Not connected to document intake.
//! A parsed Doc request is a selector only: executed script bytes are loaded
//! exclusively from an independently provisioned single-use local approval.
//! Initial cwd/environment restrictions ARE NOT an operating-system sandbox.
//! Never use this on production or credential-bearing/device-connected hosts.
use crate::protocol::{
    self, extended::{parse_extended_request, ExtendedAction, ExtendedRequest, DeviceRequirement},
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest,Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd}, process::{CommandExt,ExitStatusExt}},
    path::{Path,PathBuf},
    process::{Child,Command,Stdio},
    thread,
    time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};

const DB:&str="approved-scripts.sqlite";
const MARKER:&str="rust-approved-script-staging-v1";
const MAX_SCRIPT:usize=24_000;
const MAX_OUTPUT:usize=24_000;
const HARD_OUTPUT:usize=1_000_000;
const MAX_TTL:u64=3600;
const MAX_GRANTS:i64=256;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error { InvalidApproval, InvalidRequest, WrongDocument, MissingGrant, GrantMismatch,
    Expired, Consumed, UnsafeState, UnsafeCwd, UnsupportedKernel, Storage, Clock, Capacity, Uncertain }
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error {fn from(_:rusqlite::Error)->Self{Self::Storage}}

#[derive(Clone)]
pub struct LocalApproval {
    grant_id:String,request_id:String,request_fingerprint:String,cwd:String,
    script:String,timeout_seconds:u64,expires_at:u64,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ExecutionRequest{
    pub grant_id:String,pub request_id:String,pub request_fingerprint:String,pub script_sha256:String,
    pub cwd:String,pub timeout_seconds:u64,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub enum Reason { Completed, Timeout, OutputLimit, SpawnError, SupervisionError }
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct Receipt {
    pub grant_id:String,pub request_id:String,pub request_fingerprint:String,pub script_sha256:String,
    pub reason:Reason,pub exit_code:Option<i32>,pub signal:Option<i32>,
    pub elapsed_ms:u64,pub stdout:String,pub stderr:String,pub output_truncated:bool,
    pub bytes_observed:usize,pub output_redacted:bool,pub pipe_cleanup_incomplete:bool,
}

pub fn unix_now()->Result<u64>{
    SystemTime::now().duration_since(UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|Error::Clock)
}
pub fn script_digest(script:&str)->String{format!("{:x}",Sha256::digest(script.as_bytes()))}
fn valid_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn valid_doc(s:&str)->bool{(8..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn script_ok(s:&str)->bool{!s.trim().is_empty()&&s.len()<=MAX_SCRIPT&&!s.contains('\0')}
fn safe_cwd(s:&str)->Result<String>{
    if s.is_empty()||s.len()>4096||s.trim()!=s||s.contains('\\')||s.chars().any(char::is_control){
        return Err(Error::UnsafeCwd)
    }
    let s=if s=="/root/projects" {""} else if let Some(v)=s.strip_prefix("/root/projects/"){v}
        else if s.starts_with('/')||s.starts_with('~'){return Err(Error::UnsafeCwd)}else{s};
    if s.is_empty(){return Ok(".".into())}
    if s.split('/').any(|p|{
        let v=p.to_ascii_lowercase();
        v.is_empty()||v.starts_with('.')||v.contains("secret")||v.contains("credential")||v.contains("token")
    }) {return Err(Error::UnsafeCwd)}
    Ok(s.into())
}
fn validated_run(request:&ExtendedRequest)->Result<(&str,&str,u64)>{
    if request.device_requirement!=DeviceRequirement::Background{return Err(Error::InvalidRequest)}
    let parsed=parse_extended_request(request.protocol,&request.payload.to_string()).map_err(|_|Error::InvalidRequest)?;
    if &parsed!=request{return Err(Error::InvalidRequest)}
    match &request.action {
        ExtendedAction::Run{script,cwd,timeout_seconds}=>{safe_cwd(cwd)?;Ok((script,cwd,*timeout_seconds))}
        _=>Err(Error::InvalidRequest),
    }
}
impl LocalApproval {
    /// Only a trusted local operator may call this with a separately reviewed
    /// request. Never call automatically on document intake.
    pub fn from_local_request(grant_id:&str,request:&ExtendedRequest,expires_at:u64)->Result<Self>{
        let (script,cwd,timeout_seconds)=validated_run(request)?;
        Ok(Self{grant_id:grant_id.into(),request_id:request.id.clone(),
            request_fingerprint:request.fingerprint.clone(),cwd:cwd.into(),script:script.into(),timeout_seconds,expires_at})
    }
}
impl ExecutionRequest{
    /// Converts validated but untrusted text to a selector. No script field exists
    /// in this type and its digest cannot authorize execution on its own.
    pub fn from_request(grant_id:&str,request:&ExtendedRequest)->Result<Self>{
        let (script,cwd,timeout_seconds)=validated_run(request)?;
        Ok(Self{grant_id:grant_id.into(),request_id:request.id.clone(),request_fingerprint:request.fingerprint.clone(),
            script_sha256:script_digest(script),cwd:cwd.into(),timeout_seconds})
    }
}

#[repr(C)]
struct OpenHow{flags:u64,mode:u64,resolve:u64}
fn owner()->u32{unsafe{libc::geteuid()}}
fn openat2(dir:&File,path:&[u8],flags:i32,no_xdev:bool,cwd:bool)->Result<File>{
    let path=CString::new(path).map_err(|_|Error::UnsafeState)?;
    let how=OpenHow{flags:(flags|libc::O_CLOEXEC) as u64,mode:0,resolve:0x02|0x04|0x08|if no_xdev{0x01}else{0}};
    let raw=unsafe{libc::syscall(libc::SYS_openat2,dir.as_raw_fd(),path.as_ptr(),&how,std::mem::size_of::<OpenHow>())};
    if raw<0 {
        let err=io::Error::last_os_error().raw_os_error();
        return Err(if matches!(err,Some(libc::ENOSYS|libc::EINVAL)){Error::UnsupportedKernel}
            else if cwd{Error::UnsafeCwd}else{Error::UnsafeState})
    }
    Ok(unsafe{File::from_raw_fd(raw as i32)})
}
fn abs_dir(path:&Path)->Result<File>{
    if !path.is_absolute()||path.as_os_str().as_bytes().split(|b|*b==b'/').any(|x|x==b".."||x==b"."){
        return Err(Error::UnsafeState)
    }
    let root=File::open("/").map_err(|_|Error::UnsafeState)?;
    let rel=path.strip_prefix("/").map_err(|_|Error::UnsafeState)?;
    if rel.as_os_str().is_empty(){return Ok(root)}
    openat2(&root,rel.as_os_str().as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,false,false)
}
fn private_dir(fd:&File)->Result<()>{
    let m=fd.metadata().map_err(|_|Error::UnsafeState)?;
    if !m.is_dir()||m.uid()!=owner()||m.mode()&0o777!=0o700{return Err(Error::UnsafeState)}
    Ok(())
}
fn local_marker(root:&File,doc:&str,create:bool)->Result<()> {
    let expected=format!("{MARKER}\n{doc}\n");
    let path=PathBuf::from(format!("/proc/self/fd/{}/staging-identity",root.as_raw_fd()));
    if create {
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|_|Error::Storage)?;
        file.write_all(expected.as_bytes()).and_then(|_|file.sync_all()).map_err(|_|Error::Storage)?;
    }
    let pin=openat2(root,b"staging-identity",libc::O_PATH,true,false)?;
    let md=pin.metadata().map_err(|_|Error::UnsafeState)?;
    if !md.is_file()||md.uid()!=owner()||md.mode()&0o777!=0o600||md.nlink()!=1||md.len()>512 {
        return Err(Error::UnsafeState)
    }
    let file=File::open(format!("/proc/self/fd/{}",pin.as_raw_fd())).map_err(|_|Error::UnsafeState)?;
    let mut bytes=Vec::new();file.take(512).read_to_end(&mut bytes).map_err(|_|Error::Storage)?;
    if bytes!=expected.as_bytes(){return Err(Error::WrongDocument)}
    Ok(())
}
fn safe_db(path:&Path)->Result<()>{
    let md=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if !md.is_file()||md.uid()!=owner()||md.mode()&0o777!=0o600||md.nlink()!=1{return Err(Error::UnsafeState)}
    Ok(())
}
fn prep_db(conn:&Connection)->Result<()>{
    conn.busy_timeout(Duration::from_secs(3))?;
    conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
    Ok(())
}
pub struct ApprovedRunner {conn:Connection,root:File,workspace:File,doc_id:String}
impl ApprovedRunner {
    pub fn create(path:&Path,expected_doc_id:&str)->Result<Self>{
        if !valid_doc(expected_doc_id){return Err(Error::WrongDocument)}
        let parent=abs_dir(path.parent().ok_or(Error::UnsafeState)?)?;
        let name=path.file_name().ok_or(Error::UnsafeState)?.as_bytes();
        let c=CString::new(name).map_err(|_|Error::UnsafeState)?;
        if unsafe{libc::mkdirat(parent.as_raw_fd(),c.as_ptr(),0o700)}!=0{return Err(Error::UnsafeState)}
        let root=openat2(&parent,name,libc::O_RDONLY|libc::O_DIRECTORY,true,false)?;
        private_dir(&root)?;
        local_marker(&root,expected_doc_id,true)?;
        let wp=CString::new("workspace").unwrap();
        if unsafe{libc::mkdirat(root.as_raw_fd(),wp.as_ptr(),0o700)}!=0{return Err(Error::Storage)}
        let db_path=PathBuf::from(format!("/proc/self/fd/{}/{}",root.as_raw_fd(),DB));
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&db_path).map_err(|_|Error::Storage)?;
        safe_db(&db_path)?;
        let conn=Connection::open(&db_path)?;
        prep_db(&conn)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE;
            CREATE TABLE identity(version TEXT NOT NULL, doc TEXT NOT NULL);
            CREATE TABLE approvals(grant_id TEXT PRIMARY KEY,request_id TEXT UNIQUE NOT NULL,
              fingerprint TEXT NOT NULL,digest TEXT NOT NULL,cwd TEXT NOT NULL,script TEXT NOT NULL,
              timeout INTEGER NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL,
              claimed_at INTEGER,receipt TEXT);")?;
        conn.execute("INSERT INTO identity VALUES (?1,?2)",params![MARKER,expected_doc_id])?;
        root.sync_all().map_err(|_|Error::Storage)?;
        let workspace=openat2(&root,b"workspace",libc::O_DIRECTORY|libc::O_RDONLY,true,true)?;
        private_dir(&workspace)?;
        Ok(Self{conn,root,workspace,doc_id:expected_doc_id.into()})
    }
    pub fn open(path:&Path,expected_doc_id:&str)->Result<Self>{
        if !valid_doc(expected_doc_id){return Err(Error::WrongDocument)}
        let root=abs_dir(path)?;private_dir(&root)?;
        local_marker(&root,expected_doc_id,false)?;
        let workspace=openat2(&root,b"workspace",libc::O_DIRECTORY|libc::O_RDONLY,true,true)?;
        private_dir(&workspace)?;
        let db_path=PathBuf::from(format!("/proc/self/fd/{}/{}",root.as_raw_fd(),DB));
        safe_db(&db_path)?;
        for sidecar in ["-journal","-wal","-shm"] {
            let p=PathBuf::from(format!("{}{sidecar}",db_path.display()));
            match fs::symlink_metadata(&p){Ok(_)=>safe_db(&p)?,
                Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::UnsafeState)}
        }
        let conn=Connection::open_with_flags(db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        prep_db(&conn)?;
        let marker_count:i64=conn.query_row("SELECT count(*) FROM identity WHERE version=?1 AND doc=?2",params![MARKER,expected_doc_id],|r|r.get(0))?;
        let total:i64=conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;
        if marker_count!=1||total!=1{return Err(Error::WrongDocument)}
        Ok(Self{conn,root,workspace,doc_id:expected_doc_id.into()})
    }
    /// Local provisioning only. Never automatically called based on a remote request.
    pub fn approve_local(&mut self,approval:LocalApproval)->Result<ExecutionRequest>{
        let now=unix_now()?;
        if !protocol::valid_id(&approval.grant_id)||!protocol::valid_id(&approval.request_id)
            ||!valid_digest(&approval.request_fingerprint)||!script_ok(&approval.script)
            || !(1..=120).contains(&approval.timeout_seconds)|| approval.expires_at<=now
            ||approval.expires_at-now>MAX_TTL {return Err(Error::InvalidApproval)}
        let rel=safe_cwd(&approval.cwd)?;
        self.pinned_cwd(&rel)?;
        let digest=script_digest(&approval.script);
        let selection=ExecutionRequest{grant_id:approval.grant_id.clone(),request_id:approval.request_id.clone(),
            request_fingerprint:approval.request_fingerprint.clone(),script_sha256:digest.clone(),
            cwd:approval.cwd.clone(),timeout_seconds:approval.timeout_seconds};
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count:i64=tx.query_row("SELECT count(*) FROM approvals",[],|r|r.get(0))?;
        if count>=MAX_GRANTS{return Err(Error::Capacity)}
        let already:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM approvals WHERE grant_id=?1 OR request_id=?2)",
            params![approval.grant_id,approval.request_id],|r|r.get(0))?;
        if already{return Err(Error::Consumed)}
        tx.execute("INSERT INTO approvals(grant_id,request_id,fingerprint,digest,cwd,script,timeout,expires,status)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'APPROVED')",
            params![approval.grant_id,approval.request_id,approval.request_fingerprint,digest,approval.cwd,
                approval.script,approval.timeout_seconds,approval.expires_at])?;
        tx.commit()?;
        Ok(selection)
    }
    fn pinned_cwd(&self,relative:&str)->Result<File>{
        private_dir(&self.root)?;private_dir(&self.workspace)?;
        let fd=openat2(&self.workspace,relative.as_bytes(),libc::O_DIRECTORY|libc::O_RDONLY,true,true)?;
        let md=fd.metadata().map_err(|_|Error::UnsafeCwd)?;
        if md.uid()!=owner()||md.mode()&0o022!=0{return Err(Error::UnsafeCwd)}
        Ok(fd)
    }
    pub fn receipt(&self,grant_id:&str)->Result<Option<Receipt>>{
        if !protocol::valid_id(grant_id){return Err(Error::InvalidRequest)}
        let row:Option<(String,Option<String>)>=self.conn.query_row("SELECT status,receipt FROM approvals WHERE grant_id=?1",
            [grant_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        match row {
            Some((s,_)) if s=="RUNNING"=>Err(Error::Uncertain),
            Some((s,Some(value))) if s=="TERMINAL"=>serde_json::from_str(&value).map(Some).map_err(|_|Error::Storage),
            Some((s,None)) if s=="APPROVED"=>Ok(None),
            None=>Err(Error::MissingGrant),
            _=>Err(Error::Storage),
        }
    }
    pub fn execute(&mut self,doc_id:&str,selection:&ExecutionRequest)->Result<Receipt>{
        if doc_id!=self.doc_id{return Err(Error::WrongDocument)}
        if !protocol::valid_id(&selection.grant_id)||!protocol::valid_id(&selection.request_id)
            ||!valid_digest(&selection.request_fingerprint)||!valid_digest(&selection.script_sha256)
            ||!(1..=120).contains(&selection.timeout_seconds){return Err(Error::InvalidRequest)}
        let relative=safe_cwd(&selection.cwd)?;
        let cwd=self.pinned_cwd(&relative)?;
        let now=unix_now()?;
        // Exact immutable fields and the local stored script are checked before
        // a single-use grant claim is durably committed. No restart/retry path.
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row:Option<(String,String,String,String,String,u64,u64,String)>=tx.query_row(
            "SELECT request_id,fingerprint,digest,cwd,script,timeout,expires,status FROM approvals WHERE grant_id=?1",
            [&selection.grant_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).optional()?;
        let (id,fp,digest,approved_cwd,script,timeout,expires,status)=row.ok_or(Error::MissingGrant)?;
        if status=="RUNNING"{return Err(Error::Uncertain)}
        if status!="APPROVED"{return Err(Error::Consumed)}
        if expires<=now{return Err(Error::Expired)}
        if id!=selection.request_id||fp!=selection.request_fingerprint||digest!=selection.script_sha256
            ||approved_cwd!=selection.cwd||timeout!=selection.timeout_seconds||!script_ok(&script)
            ||script_digest(&script)!=digest {return Err(Error::GrantMismatch)}
        let changed=tx.execute("UPDATE approvals SET status='RUNNING',claimed_at=?1 WHERE grant_id=?2 AND status='APPROVED'",
            params![now,selection.grant_id])?;
        if changed!=1{return Err(Error::Consumed)}
        tx.commit()?;
        let receipt=supervise(selection,&script,&cwd);
        let raw=serde_json::to_string(&receipt).map_err(|_|Error::Storage)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed=tx.execute("UPDATE approvals SET status='TERMINAL',receipt=?1 WHERE grant_id=?2 AND status='RUNNING'",
            params![raw,selection.grant_id])?;
        if changed!=1{return Err(Error::Uncertain)}
        tx.commit()?;
        Ok(receipt)
    }
}
fn kill_group(pid:u32)->io::Result<()>{
    let result=unsafe{libc::kill(-(pid as i32),libc::SIGKILL)};
    if result==0||io::Error::last_os_error().raw_os_error()==Some(libc::ESRCH){Ok(())}else{Err(io::Error::last_os_error())}
}
fn exited_without_reap(pid:u32)->io::Result<bool>{
    let mut info=std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    let rc=unsafe{libc::waitid(libc::P_PID,pid as libc::id_t,info.as_mut_ptr(),
        libc::WEXITED|libc::WNOHANG|libc::WNOWAIT)};
    if rc==0{Ok(unsafe{info.assume_init().si_pid()}!=0)}else{Err(io::Error::last_os_error())}
}
fn nonblocking<T:AsRawFd>(s:&T)->io::Result<()>{
    let fd=s.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{Err(io::Error::last_os_error())}else{Ok(())}
}
fn drain<R:Read>(pipe:&mut R,output:&mut Vec<u8>,total:&mut usize)->io::Result<bool>{
    let mut buf=[0u8;4096];
    for _ in 0..8{
        match pipe.read(&mut buf){
            Ok(0)=>return Ok(true),
            Ok(n)=>{
                let keep=MAX_OUTPUT.saturating_sub(*total).min(n);output.extend_from_slice(&buf[..keep]);*total+=n;
                if *total>HARD_OUTPUT{return Ok(false)}
            },
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Ok(false),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(e),
        }
    }
    Ok(false)
}
fn looks_sensitive(output:&[u8])->bool{
    let lower=output.to_ascii_lowercase();
    [b"private key-----".as_slice(),b"refresh_token",b"access_token",b"client_secret",b"authorization: bearer",
        b"api_key",b"password=",b"github_pat_",b"ghp_",b"ya29."].iter()
        .any(|needle|lower.windows(needle.len()).any(|w|w==*needle))
}
fn terminate(child:&mut Child)->(Option<i32>,Option<i32>,bool){
    // Always signal while the unreaped leader retains its PID; avoid signalling
    // an unrelated reused process group. Same-process-group descendants killed.
    let group_ok=kill_group(child.id()).is_ok();
    if !group_ok{let _=child.kill();}
    match child.wait(){Ok(s)=>(s.code(),s.signal(),group_ok),Err(_)=>(None,None,false)}
}
fn bounded_lossy(data:&[u8],limit:usize)->(String,bool){
    let mut value=String::from_utf8_lossy(data).into_owned();
    let truncated=value.len()>limit;
    if truncated {
        let mut at=limit;
        while !value.is_char_boundary(at){at-=1;}
        value.truncate(at);
    }
    (value,truncated)
}
fn supervise(selection:&ExecutionRequest,script:&str,cwd:&File)->Receipt{
    let started=Instant::now();
    let mut receipt=Receipt{grant_id:selection.grant_id.clone(),request_id:selection.request_id.clone(),
        request_fingerprint:selection.request_fingerprint.clone(),script_sha256:selection.script_sha256.clone(),
        reason:Reason::SpawnError,exit_code:None,signal:None,elapsed_ms:0,stdout:String::new(),stderr:String::new(),
        output_truncated:false,bytes_observed:0,output_redacted:false,pipe_cleanup_incomplete:false};
    let mut cmd=Command::new("/bin/bash");
    cmd.args(["--noprofile","--norc","-c",script]).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let fd=cwd.as_raw_fd();
    // Async-signal-safe fchdir of the pre-opened descriptor. Initial cwd is
    // pinned, but the approved shell can still access other host files.
    unsafe{cmd.pre_exec(move||{if libc::fchdir(fd)==0{Ok(())}else{Err(io::Error::last_os_error())}});}
    let mut child=match cmd.spawn(){Ok(v)=>v,Err(_)=>return receipt};
    let mut stdout=child.stdout.take().expect("configured stdout");
    let mut stderr=child.stderr.take().expect("configured stderr");
    if nonblocking(&stdout).is_err()||nonblocking(&stderr).is_err(){
        let (code,signal,_)=terminate(&mut child);receipt.exit_code=code;receipt.signal=signal;
        receipt.reason=Reason::SupervisionError;return receipt
    }
    let mut out=Vec::new();let mut err=Vec::new();let mut count=0;let mut o_eof=false;let mut e_eof=false;
    let reason=loop{
        if started.elapsed()>=Duration::from_secs(selection.timeout_seconds){break Reason::Timeout}
        if !o_eof{match drain(&mut stdout,&mut out,&mut count){Ok(v)=>o_eof=v,Err(_)=>break Reason::SupervisionError}}
        if count>HARD_OUTPUT{break Reason::OutputLimit}
        if !e_eof{match drain(&mut stderr,&mut err,&mut count){Ok(v)=>e_eof=v,Err(_)=>break Reason::SupervisionError}}
        if count>HARD_OUTPUT{break Reason::OutputLimit}
        match exited_without_reap(child.id()){
            Ok(true)=>break Reason::Completed,
            Ok(false)=>thread::sleep(Duration::from_millis(2)),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(_)=>break Reason::SupervisionError,
        }
    };
    let (code,signal,group_ok)=terminate(&mut child);
    receipt.exit_code=code;receipt.signal=signal;
    receipt.reason=if group_ok{reason}else{Reason::SupervisionError};
    // Bounded final drain: a deliberately detached descendant could retain a
    // pipe; do not hang or imply we cleaned escaped processes.
    let cleanup=Instant::now();
    while (!o_eof||!e_eof)&&count<=HARD_OUTPUT&&cleanup.elapsed()<Duration::from_millis(100){
        if !o_eof{match drain(&mut stdout,&mut out,&mut count){Ok(v)=>o_eof=v,Err(_)=>break}}
        if count>HARD_OUTPUT{break}
        if !e_eof{match drain(&mut stderr,&mut err,&mut count){Ok(v)=>e_eof=v,Err(_)=>break}}
        if !o_eof||!e_eof{thread::sleep(Duration::from_millis(1))}
    }
    if count>HARD_OUTPUT {receipt.reason=Reason::OutputLimit}
    receipt.pipe_cleanup_incomplete=(!o_eof||!e_eof)&&count<=HARD_OUTPUT;
    receipt.elapsed_ms=started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    receipt.bytes_observed=count;receipt.output_truncated=count>MAX_OUTPUT||receipt.pipe_cleanup_incomplete;
    let joined=[out.as_slice(),err.as_slice()].concat();
    receipt.output_redacted=looks_sensitive(&joined);
    if receipt.output_redacted{receipt.stdout="[output suppressed: credential-like marker]".into();}
    else {
        let (stdout,truncated_out)=bounded_lossy(&out,MAX_OUTPUT);
        let (stderr,truncated_err)=bounded_lossy(&err,MAX_OUTPUT-stdout.len());
        receipt.stdout=stdout;receipt.stderr=stderr;
        receipt.output_truncated|=truncated_out||truncated_err;
    }
    receipt
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::protocol::Protocol;
    use serde_json::json;
    use std::{os::unix::fs::symlink,sync::atomic::{AtomicUsize,Ordering}};
    const DOC:&str="staging-script-test-document";
    const GRANT:&str="grant-test01";
    static SERIAL:AtomicUsize=AtomicUsize::new(0);
    struct Stage(PathBuf);
    impl Stage{
        fn new()->Self{
            let n=SERIAL.fetch_add(1,Ordering::Relaxed);
            Self(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-approved-script-test-{}-{n}",std::process::id())))
        }
        fn create(&self)->ApprovedRunner{
            let runner=ApprovedRunner::create(&self.0,DOC).unwrap();
            fs::create_dir(self.0.join("workspace/trial")).unwrap();
            fs::create_dir(self.0.join("workspace/other")).unwrap();
            runner
        }
    }
    impl Drop for Stage{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn parsed(script:&str,cwd:&str,timeout:u64)->ExtendedRequest{
        parse_extended_request(Protocol::Chatgpt,&json!({"id":"rustfixture-run-script01",
            "action":"run","script":script,"cwd":cwd,"timeout_seconds":timeout}).to_string()).unwrap()
    }
    fn approve(runner:&mut ApprovedRunner,script:&str,timeout:u64)->ExecutionRequest{
        let req=parsed(script,"trial",timeout);
        let approval=LocalApproval::from_local_request(GRANT,&req,unix_now().unwrap()+300).unwrap();
        let selection=runner.approve_local(approval).unwrap();
        assert_eq!(selection,ExecutionRequest::from_request(GRANT,&req).unwrap());
        selection
    }
    #[test]
    fn exact_local_script_runs_once_and_terminal_receipt_survives_restart(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf '%s\\n' 'native rust approved script verified'",5);
        let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.reason,Reason::Completed);assert_eq!(result.exit_code,Some(0));
        assert_eq!(result.stdout,"native rust approved script verified\n");assert_eq!(result.stderr,"");
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::Consumed);
        drop(runner);
        let mut runner=ApprovedRunner::open(&stage.0,DOC).unwrap();
        assert_eq!(runner.receipt(GRANT).unwrap(),Some(result));
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::Consumed);
        assert!(ApprovedRunner::create(&stage.0,DOC).is_err());
        assert!(matches!(ApprovedRunner::open(&stage.0,"different-test-doc"),Err(Error::WrongDocument)));
    }
    #[test]
    fn wrong_doc_and_forged_id_fingerprint_hash_cwd_and_timeout_refused(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf approved",5);
        assert_eq!(runner.execute("wrong-document",&req).unwrap_err(),Error::WrongDocument);
        let mut bad=req.clone();bad.grant_id="grant-missing01".into();
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::MissingGrant);
        let mut bad=req.clone();bad.request_id="forged-request-001".into();
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        let mut bad=req.clone();bad.request_fingerprint="a".repeat(64);
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        let mut bad=req.clone();bad.script_sha256="a".repeat(64);
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        let mut bad=req.clone();bad.cwd="other".into();
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        let mut bad=req.clone();bad.timeout_seconds=6;
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        let unapproved=parsed("printf unapproved","trial",5);
        let bad=ExecutionRequest::from_request(GRANT,&unapproved).unwrap();
        assert_eq!(runner.execute(DOC,&bad).unwrap_err(),Error::GrantMismatch);
        assert_eq!(runner.receipt(GRANT).unwrap(),None);
        assert_eq!(runner.execute(DOC,&req).unwrap().stdout,"approved");
    }
    #[test]
    fn cwd_pin_and_sanitized_environment_and_exit_status(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf '%s|%s|%s' \"${PWD##*/}\" \"${HOME-unset}\" \"${GOOGLE_APPLICATION_CREDENTIALS-unset}\"; printf err >&2; exit 7",5);
        let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.exit_code,Some(7));
        assert_eq!(result.stdout,"trial|unset|unset");assert_eq!(result.stderr,"err");
    }
    #[test]
    fn symlink_cwd_and_stored_script_tampering_refused(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf approved",5);
        fs::rename(stage.0.join("workspace/trial"),stage.0.join("workspace/trial-old")).unwrap();
        symlink("/tmp",stage.0.join("workspace/trial")).unwrap();
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::UnsafeCwd);
        fs::remove_file(stage.0.join("workspace/trial")).unwrap();
        fs::rename(stage.0.join("workspace/trial-old"),stage.0.join("workspace/trial")).unwrap();
        runner.conn.execute("UPDATE approvals SET script='printf changed'",[]).unwrap();
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::GrantMismatch);
    }
    #[test]
    fn timeout_kills_group_and_reaps_leader(){
        let stage=Stage::new();let mut runner=stage.create();
        // Background child shares process group; non-detached shell waiting for it.
        let req=approve(&mut runner,"/bin/sleep 30 & wait",1);
        let started=Instant::now();let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.reason,Reason::Timeout);assert_eq!(result.signal,Some(9));
        assert!(!result.pipe_cleanup_incomplete);
        assert!(started.elapsed()<Duration::from_secs(4));
    }
    #[test]
    fn normal_exit_cleans_background_process_group(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"/bin/sleep 30 & printf done",5);
        let started=Instant::now();let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.reason,Reason::Completed);assert_eq!(result.exit_code,Some(0));
        assert_eq!(result.stdout,"done");assert!(!result.pipe_cleanup_incomplete);
        assert!(started.elapsed()<Duration::from_secs(3));
    }
    #[test]
    fn output_cap_bounds_both_pipes_and_returns_terminal_reason(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"while :; do printf '012345678901234567890123456789'; printf 'stderr0123456789' >&2; done",10);
        let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.reason,Reason::OutputLimit);
        assert!(result.stdout.len()+result.stderr.len()<=MAX_OUTPUT);
        assert!(result.bytes_observed<=HARD_OUTPUT+4096);
        assert!(result.output_truncated);
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn interrupted_state_is_uncertain_and_never_replayed(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf never-replay",5);
        // Synthetic crash after durable claim, before any command dispatch.
        runner.conn.execute("UPDATE approvals SET status='RUNNING',claimed_at=1",[]).unwrap();
        drop(runner);
        let mut runner=ApprovedRunner::open(&stage.0,DOC).unwrap();
        assert_eq!(runner.receipt(GRANT).unwrap_err(),Error::Uncertain);
        assert_eq!(runner.execute(DOC,&req).unwrap_err(),Error::Uncertain);
        let req2=parsed("printf never-replay","trial",5);
        let approval=LocalApproval::from_local_request("different-grant-01",&req2,unix_now().unwrap()+60).unwrap();
        assert_eq!(runner.approve_local(approval).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn expired_and_invalid_canonical_local_requests_refused(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=parsed("printf fixture","trial",5);
        let expired=LocalApproval::from_local_request(GRANT,&req,unix_now().unwrap()-1).unwrap();
        assert_eq!(runner.approve_local(expired).unwrap_err(),Error::InvalidApproval);
        let mut fake=req.clone();fake.fingerprint="a".repeat(64);
        assert!(matches!(LocalApproval::from_local_request(GRANT,&fake,unix_now().unwrap()+60),Err(Error::InvalidRequest)));
        let selection=approve(&mut runner,"printf fixture",5);
        runner.conn.execute("UPDATE approvals SET expires=1",[]).unwrap();
        assert_eq!(runner.execute(DOC,&selection).unwrap_err(),Error::Expired);
    }
    #[test]
    fn lossy_binary_preview_remains_bounded_and_missing_marker_refuses_reopen(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf '\\377%.0s' {1..10000}",5);
        let result=runner.execute(DOC,&req).unwrap();
        assert_eq!(result.bytes_observed,10_000);
        assert!(result.stdout.len()+result.stderr.len()<=MAX_OUTPUT);
        assert!(result.output_truncated);
        drop(runner);
        fs::remove_file(stage.0.join("staging-identity")).unwrap();
        assert!(ApprovedRunner::open(&stage.0,DOC).is_err());
    }
    #[test]
    fn concurrently_claimed_grant_only_executes_once(){
        let stage=Stage::new();let mut runner=stage.create();
        let req=approve(&mut runner,"printf once",5);
        drop(runner);
        let b=std::sync::Barrier::new(2);
        let results=thread::scope(|s|{
            let one=s.spawn(||{let mut r=ApprovedRunner::open(&stage.0,DOC).unwrap();b.wait();r.execute(DOC,&req)});
            let two=s.spawn(||{let mut r=ApprovedRunner::open(&stage.0,DOC).unwrap();b.wait();r.execute(DOC,&req)});
            [one.join().unwrap(),two.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|r|r.is_ok()).count(),1);
        assert!(results.iter().any(|r|matches!(r,Err(Error::Consumed|Error::Uncertain))));
    }
}
