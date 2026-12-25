//! Unified opt-in local staging action dispatcher. No Docs polling, no device
//! adapter, no production state. Local authorization is independent of input
//! documents; a request may only select an already-approved exact fingerprint.
use crate::{
    approved_runner::{self,ApprovedRunner,LocalApproval,ExecutionRequest,Reason},
    context_actions,policy::{Operation,Policy},
    protocol::{self,Action,Protocol,Request,extended::{self,DeviceRequirement,ExtendedAction,ExtendedRequest}},
    read_actions::ReadWorkspace,
    runtime_profile::RuntimeProfile,
    global_admission::{self,ApprovalBinding,ExecutionLease},
    legacy_docs_transport::LegacyTestGate,
    legacy_docs_compat::{ReviewedObservation,ObservationOrigin},
};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write},
    os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},io::AsRawFd},
    path::{Path,PathBuf},time::{Duration,Instant}};

const VERSION:&str="rust-unified-dispatch-staging-v1";
const LEGACY_PREFIX:&str="rust-stage-legacy-dispatch-";
const REVIEW_PREFIX:&str="rust-stage-review-dispatch-";
const REVIEW_VERSION:&str="rust-reviewed-dispatch-test-v1";
const LEGACY_VERSION:&str="rust-unified-dispatch-legacy-test-v1";
const DB:&str="dispatch.sqlite";
const MAX_GRANTS:i64=128;
const MAX_TTL:u64=900;
const MAX_RECEIPT:usize=1_048_576;
const MANIFEST:&str="policy-grants.json";
const READ_DIR:&str="read-state";
const SCRIPT_DIR:&str="script-state";

#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Error { UnsafeState,Busy,WrongDocument,InvalidRequest,DeviceDenied,InvalidGrant,MissingApproval,
    GrantMismatch,Expired,Consumed,Uncertain,PolicyDenied,Storage,Capacity,IndexUnavailable }
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Storage}}
impl Error {
    pub fn code(self)->&'static str{
        match self{Self::UnsafeState=>"UNSAFE_STAGING_STATE",Self::Busy=>"STAGING_STATE_BUSY",
            Self::WrongDocument=>"WRONG_DOCUMENT",Self::InvalidRequest=>"INVALID_REQUEST",
            Self::DeviceDenied=>"NON_BACKGROUND_DENIED",Self::InvalidGrant=>"INVALID_LOCAL_APPROVAL",
            Self::MissingApproval=>"MISSING_LOCAL_APPROVAL",Self::GrantMismatch=>"APPROVAL_MISMATCH",
            Self::Expired=>"APPROVAL_EXPIRED",Self::Consumed=>"APPROVAL_CONSUMED",
            Self::Uncertain=>"INTERRUPTED_OR_UNCERTAIN",Self::PolicyDenied=>"READ_POLICY_DENIED",
            Self::Storage=>"STAGING_STORAGE_ERROR",Self::Capacity=>"STAGING_CAPACITY_EXCEEDED",
            Self::IndexUnavailable=>"RESULT_INDEX_UNAVAILABLE"}
    }
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq)]
pub struct DispatchReceipt{
    pub request_id:String,pub fingerprint:String,pub action:String,pub status:String,
    pub elapsed_ms:u64,pub result:Value,
}
fn now()->Result<u64>{approved_runner::unix_now().map_err(|_|Error::InvalidGrant)}
fn owner()->u32{unsafe{libc::geteuid()}}
fn provider(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn valid_doc(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn valid_id(s:&str)->bool{protocol::valid_id(s)&&s.starts_with("rustfixture-")}
fn safe_dir(path:&Path)->Result<()>{
    let md=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if !path.is_absolute()||!md.is_dir()||md.uid()!=owner()||md.permissions().mode()&0o777!=0o700
        ||path.canonicalize().map_err(|_|Error::UnsafeState)?!=path{return Err(Error::UnsafeState)}
    Ok(())
}
fn safe_file(path:&Path)->Result<()>{
    let md=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if !md.is_file()||md.uid()!=owner()||md.permissions().mode()&0o777!=0o600||md.nlink()!=1{
        return Err(Error::UnsafeState)
    }
    Ok(())
}
fn new_private(path:&Path)->Result<File>{
    OpenOptions::new().read(true).write(true).mode(0o600).create_new(true)
        .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|Error::Storage)
}
fn read_private(path:&Path,limit:usize)->Result<Vec<u8>>{
    safe_file(path)?;
    let before=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if before.len()>limit as u64{return Err(Error::Capacity)}
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
        .open(path).map_err(|_|Error::UnsafeState)?;
    let after=file.metadata().map_err(|_|Error::UnsafeState)?;
    if before.ino()!=after.ino()||before.dev()!=after.dev()||after.nlink()!=1||!after.is_file()||after.uid()!=owner()||after.permissions().mode()&0o777!=0o600{return Err(Error::UnsafeState)}
    let mut data=Vec::new();file.take((limit+1) as u64).read_to_end(&mut data).map_err(|_|Error::Storage)?;
    if data.len()>limit{return Err(Error::Capacity)}
    Ok(data)
}
fn sync_dir(path:&Path)->Result<()>{File::open(path).and_then(|d|d.sync_all()).map_err(|_|Error::Storage)}
fn atomic_private(path:&Path,bytes:&[u8])->Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_)=>safe_file(path)?,
        Err(e) if e.kind()==io::ErrorKind::NotFound=>(),
        Err(_)=>return Err(Error::UnsafeState),
    }
    let parent=path.parent().ok_or(Error::UnsafeState)?;
    safe_dir(parent)?;
    let tmp=parent.join(format!(".dispatch-tmp-{}-{}",std::process::id(),path.file_name().ok_or(Error::UnsafeState)?.to_string_lossy()));
    let mut file=new_private(&tmp)?;
    let result=(||{file.write_all(bytes).and_then(|_|file.sync_all()).map_err(|_|Error::Storage)?;
        fs::rename(&tmp,path).map_err(|_|Error::Storage)?;
        sync_dir(parent)})();
    if result.is_err(){let _=fs::remove_file(&tmp);}
    result
}
fn write_once(path:&Path,bytes:&[u8])->Result<()> {
    // Reconciliation writes exact previously derived terminal bytes only. If a
    // prior write is present, check byte equality; never overwrite evidence.
    match fs::symlink_metadata(path){
        Ok(_)=>{if read_private(path,MAX_RECEIPT)?!=bytes{return Err(Error::IndexUnavailable)};Ok(())},
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{
            atomic_private(path,bytes)
        },
        Err(_)=>Err(Error::UnsafeState)
    }
}
fn lock(root:&Path,create:bool)->Result<File>{
    let path=root.join("dispatch.lock");
    let file=if create{new_private(&path)?}else{safe_file(&path)?;
        OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC)
            .open(path).map_err(|_|Error::UnsafeState)?};
    if unsafe{libc::flock(file.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(Error::Busy)}
    Ok(file)
}
fn prep_db(conn:&Connection)->Result<()>{
    conn.busy_timeout(Duration::from_secs(3))?;
    conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
    Ok(())
}
fn operation(action:&ExtendedAction)->&'static str{
    match action{ExtendedAction::Existing(a)=>match a{
        Action::ReadFile{..}=>"read_file",Action::ListFiles{..}=>"list_files",
        Action::ReadResult{..}=>"read_result",Action::FindResult{..}=>"find_result"},
        ExtendedAction::RunCapability{..}=>"run_capability",ExtendedAction::Run{..}=>"run",ExtendedAction::RunRust{..}=>"run_rust",ExtendedAction::RunRegistered{..}=>"run_registered",ExtendedAction::ContextSnapshot{..}=>"context_snapshot",
        ExtendedAction::ContextOverview{..}=>"context_overview",ExtendedAction::ContextSearch{..}=>"context_search"}
}
fn validate(req:&ExtendedRequest,scope:DispatchScope)->Result<()>{
    let parsed=extended::parse_extended_request(req.protocol,&req.payload.to_string()).map_err(|_|Error::InvalidRequest)?;
    if &parsed!=req||!scope.valid_id(&req.id)||matches!(&req.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..}){return Err(Error::InvalidRequest)}
    if let DispatchScope::Legacy(p)=scope{
        if req.protocol!=p||!matches!(&req.action,ExtendedAction::Existing(_)|ExtendedAction::Run{..}){return Err(Error::InvalidRequest)}
    }
    if let DispatchScope::Reviewed(p)=scope{
        if req.protocol!=p{return Err(Error::InvalidRequest)}
        if matches!(&req.action,ExtendedAction::Run{timeout_seconds,..} if *timeout_seconds>60){return Err(Error::InvalidRequest)}
    }
    if req.device_requirement!=DeviceRequirement::Background{return Err(Error::DeviceDenied)}
    Ok(())
}
fn narrow_read(req:&ExtendedRequest)->Result<Request>{
    let mut payload=req.payload.clone();
    payload.as_object_mut().ok_or(Error::InvalidRequest)?.remove("device_requirement");
    let parsed=protocol::parse_request(req.protocol,&payload.to_string()).map_err(|_|Error::InvalidRequest)?;
    if req.id!=parsed.id||req.action!=ExtendedAction::Existing(parsed.action.clone()){return Err(Error::InvalidRequest)}
    Ok(parsed)
}

fn valid_profile_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn optional_profile_binding(conn:&Connection,id:&str)->Result<Option<String>>{
    let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='dispatch_profile_bindings')",[],|r|r.get(0))?;
    if !exists{return Ok(None)}
    let digest:Option<String>=conn.query_row("SELECT digest FROM dispatch_profile_bindings WHERE id=?1",[id],|r|r.get(0)).optional()?;
    if digest.as_ref().is_some_and(|d|!valid_profile_digest(d)){return Err(Error::GrantMismatch)}
    Ok(digest)
}
fn profile_error(e:approved_runner::Error)->Error{
    match e{
        approved_runner::Error::Expired=>Error::Expired,
        approved_runner::Error::Consumed=>Error::Consumed,
        approved_runner::Error::Uncertain=>Error::Uncertain,
        approved_runner::Error::WrongDocument=>Error::WrongDocument,
        _=>Error::GrantMismatch,
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum DispatchScope{Fixture,Legacy(Protocol),Reviewed(Protocol)}
impl DispatchScope{
    fn valid_id(self,id:&str)->bool{match self{Self::Fixture=>valid_id(id),Self::Legacy(_)|Self::Reviewed(_)=>protocol::valid_id(id)}}
    fn valid_root(self,path:&Path)->bool{
        path.file_name().and_then(|x|x.to_str()).is_some_and(|s|match self{
            Self::Fixture=>s.starts_with("rust-stage-")&&!s.starts_with(LEGACY_PREFIX)&&!s.starts_with(REVIEW_PREFIX),
            Self::Legacy(_)=>s.starts_with(LEGACY_PREFIX),
            Self::Reviewed(_)=>s.starts_with(REVIEW_PREFIX),
        })
    }
    fn version(self,root:&Path)->Result<String>{match self{
        Self::Fixture=>Ok(VERSION.into()),
        Self::Legacy(p)|Self::Reviewed(p)=>{
            let version=if matches!(self,Self::Reviewed(_)){REVIEW_VERSION}else{LEGACY_VERSION};
            let md=fs::symlink_metadata(root).map_err(|_|Error::UnsafeState)?;
            Ok(format!("{version}:{}:{}:{}:{:x}",provider(p),md.dev(),md.ino(),Sha256::digest(root.as_os_str().as_encoded_bytes())))
        }
    }}
}
pub struct Dispatcher{
    root:PathBuf,doc_id:String,scope:DispatchScope,conn:Connection,read:ReadWorkspace,policy:Policy,scripts:ApprovedRunner,_lock:File
}
impl Dispatcher{
    /// Explicit local initialization only; requires a new, private staging root.
    pub fn create(root:&Path,expected_doc_id:&str)->Result<Self>{
        Self::create_scoped(root,expected_doc_id,DispatchScope::Fixture)
    }
    /// A separate local test-only identity. The gate must be provisioned from
    /// separately supplied live-ID deny list and test-ID configuration.
    pub fn create_legacy_test(root:&Path,gate:&LegacyTestGate)->Result<Self>{
        Self::create_scoped(root,gate.id(),DispatchScope::Legacy(gate.provider()))
    }
    /// Separate registry-reviewed test scope with bounded context actions.
    /// Exact grants can only be provisioned by the owner-local registry.
    pub fn create_reviewed_test(root:&Path,gate:&LegacyTestGate)->Result<Self>{
        Self::create_scoped(root,gate.id(),DispatchScope::Reviewed(gate.provider()))
    }
    fn create_scoped(root:&Path,expected_doc_id:&str,scope:DispatchScope)->Result<Self>{
        if !valid_doc(expected_doc_id){return Err(Error::WrongDocument)}
        if !root.is_absolute()||!scope.valid_root(root)
            ||root.parent().ok_or(Error::UnsafeState)?.canonicalize().map_err(|_|Error::UnsafeState)?!=root.parent().unwrap(){
            return Err(Error::UnsafeState)
        }
        fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::UnsafeState)?;
        safe_dir(root)?;
        let lock=lock(root,true)?;
        let version=scope.version(root)?;
        let mut marker=new_private(&root.join("dispatch-identity"))?;
        writeln!(marker,"{version}\n{expected_doc_id}").and_then(|_|marker.sync_all()).map_err(|_|Error::Storage)?;
        let read=ReadWorkspace::create(&root.join(READ_DIR)).map_err(|_|Error::UnsafeState)?;
        let scripts=ApprovedRunner::create(&root.join(SCRIPT_DIR),expected_doc_id).map_err(|_|Error::UnsafeState)?;
        let policy=Policy::open(root,expected_doc_id,&root.join(READ_DIR).join("workspace")).map_err(|_|Error::UnsafeState)?;
        new_private(&root.join(DB))?;
        let conn=Connection::open(root.join(DB))?;
        prep_db(&conn)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE;
            CREATE TABLE identity(version TEXT NOT NULL,doc TEXT NOT NULL);
            CREATE TABLE grants(grant_id TEXT UNIQUE NOT NULL,id TEXT PRIMARY KEY,provider TEXT NOT NULL,
                fingerprint TEXT NOT NULL,operation TEXT NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('PREPARING','APPROVED','RUNNING','TERMINAL')),receipt TEXT);")?;
        conn.execute("INSERT INTO identity VALUES (?1,?2)",params![version,expected_doc_id])?;
        if matches!(scope,DispatchScope::Legacy(_)|DispatchScope::Reviewed(_)){conn.execute_batch("CREATE TABLE legacy_approval_bindings(id TEXT PRIMARY KEY,digest TEXT NOT NULL);")?;}
        sync_dir(root)?;
        Ok(Self{root:root.to_owned(),doc_id:expected_doc_id.to_owned(),scope,conn,read,policy,scripts,_lock:lock})
    }
    pub fn open(root:&Path,expected_doc_id:&str)->Result<Self>{
        Self::open_scoped(root,expected_doc_id,DispatchScope::Fixture)
    }
    pub fn open_legacy_test(root:&Path,gate:&LegacyTestGate)->Result<Self>{
        Self::open_scoped(root,gate.id(),DispatchScope::Legacy(gate.provider()))
    }
    pub fn open_reviewed_test(root:&Path,gate:&LegacyTestGate)->Result<Self>{
        Self::open_scoped(root,gate.id(),DispatchScope::Reviewed(gate.provider()))
    }
    fn open_scoped(root:&Path,expected_doc_id:&str,scope:DispatchScope)->Result<Self>{
        if !valid_doc(expected_doc_id){return Err(Error::WrongDocument)}
        safe_dir(root)?;
        if !scope.valid_root(root){return Err(Error::UnsafeState)}
        let lock=lock(root,false)?;
        let version=scope.version(root)?;
        if read_private(&root.join("dispatch-identity"),512)?!=format!("{version}\n{expected_doc_id}\n").as_bytes(){
            return Err(Error::WrongDocument)
        }
        safe_file(&root.join(DB))?;
        for suffix in ["-journal","-wal","-shm"]{
            let p=root.join(format!("{DB}{suffix}"));
            match fs::symlink_metadata(&p){Ok(_)=>safe_file(&p)?,Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::UnsafeState)}
        }
        let conn=Connection::open_with_flags(root.join(DB),rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        prep_db(&conn)?;
        let matches:i64=conn.query_row("SELECT count(*) FROM identity WHERE version=?1 AND doc=?2",params![version,expected_doc_id],|r|r.get(0))?;
        let total:i64=conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;
        if matches!=1||total!=1{return Err(Error::WrongDocument)}
        let read=ReadWorkspace::open(&root.join(READ_DIR)).map_err(|_|Error::UnsafeState)?;
        let policy=Policy::open(root,expected_doc_id,&root.join(READ_DIR).join("workspace")).map_err(|_|Error::UnsafeState)?;
        let scripts=ApprovedRunner::open(&root.join(SCRIPT_DIR),expected_doc_id).map_err(|_|Error::UnsafeState)?;
        Ok(Self{root:root.to_owned(),doc_id:expected_doc_id.to_owned(),scope,conn,read,policy,scripts,_lock:lock})
    }
    /// Stable identity for one independently provisioned legacy test root.
    /// Checked against private filesystem identity and durable DB identity.
    pub fn dispatch_root_digest(&self)->Result<String>{
        if !matches!(self.scope,DispatchScope::Legacy(_)|DispatchScope::Reviewed(_)){return Err(Error::UnsafeState)}
        safe_dir(&self.root)?;let version=self.scope.version(&self.root)?;
        let marker=format!("{version}\n{}\n",self.doc_id);
        if read_private(&self.root.join("dispatch-identity"),512)?!=marker.as_bytes(){return Err(Error::UnsafeState)}
        let count:i64=self.conn.query_row("SELECT count(*) FROM identity WHERE version=?1 AND doc=?2",params![version,self.doc_id],|r|r.get(0))?;
        let total:i64=self.conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;
        if count!=1||total!=1{return Err(Error::UnsafeState)}
        Ok(format!("{:x}",Sha256::digest(marker.as_bytes())))
    }
    pub fn read_workspace_path(&self)->PathBuf{self.root.join(READ_DIR).join("workspace")}
    pub fn script_workspace_path(&self)->PathBuf{self.root.join(SCRIPT_DIR).join("workspace")}
    /// Called only by the trusted local review/provisioning interface. Never
    /// call it automatically from Docs or remote intake. Store exact canonical
    /// fingerprint and no untrusted script bytes in the dispatcher database.
    pub fn approve_local(&mut self,grant_id:&str,reviewed:&ExtendedRequest,expires_at:u64)->Result<()>{
        if self.scope!=DispatchScope::Fixture{return Err(Error::InvalidGrant)}
        self.approve_with_profile(grant_id,reviewed,expires_at,None,None)
    }
    /// Trusted LOCAL provisioning only. Store immutable profile JSON keyed by
    /// exact digest. Approval independently verifies all reviewed executable hashes.
    pub fn install_local_profile(&mut self,profile:&RuntimeProfile)->Result<String>{
        profile.verify_identities().map_err(|_|Error::InvalidGrant)?;
        let digest=profile.digest().map_err(|_|Error::InvalidGrant)?;
        let body=serde_json::to_string(profile).map_err(|_|Error::Storage)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS local_runtime_profiles(digest TEXT PRIMARY KEY,body TEXT NOT NULL);")?;
        let old:Option<String>=tx.query_row("SELECT body FROM local_runtime_profiles WHERE digest=?1",[&digest],|r|r.get(0)).optional()?;
        if let Some(old)=old{if old!=body{return Err(Error::GrantMismatch)}}
        else{
            let count:i64=tx.query_row("SELECT count(*) FROM local_runtime_profiles",[],|r|r.get(0))?;
            if count>=MAX_GRANTS{return Err(Error::Capacity)}
            tx.execute("INSERT INTO local_runtime_profiles VALUES (?1,?2)",params![digest,body])?;
        }
        tx.commit()?;Ok(digest)
    }
    fn load_local_profile(&self,digest:&str)->Result<RuntimeProfile>{
        if !valid_profile_digest(digest){return Err(Error::InvalidGrant)}
        let raw:Option<String>=self.conn.query_row("SELECT body FROM local_runtime_profiles WHERE digest=?1",[digest],|r|r.get(0)).optional()
            .map_err(|_|Error::InvalidGrant)?;
        let profile:RuntimeProfile=serde_json::from_str(&raw.ok_or(Error::InvalidGrant)?).map_err(|_|Error::InvalidGrant)?;
        if profile.digest().map_err(|_|Error::InvalidGrant)?!=digest{return Err(Error::GrantMismatch)}
        Ok(profile)
    }
    /// Separate locally approved profiled script. Digests never retrieved from
    /// a remote request field and cannot authorize by themselves.
    pub fn approve_local_profiled(&mut self,grant_id:&str,reviewed:&ExtendedRequest,expires_at:u64,digest:&str)->Result<()>{
        if self.scope!=DispatchScope::Fixture||!matches!(&reviewed.action,ExtendedAction::Run{..}){return Err(Error::InvalidGrant)}
        let profile=self.load_local_profile(digest)?;
        self.approve_with_profile(grant_id,reviewed,expires_at,Some((digest,&profile)),None)
    }
    /// Trusted LOCAL review only; independent of the global admission token
    /// and remotely observed text. Same immutable binding is stored separately.
    pub fn approve_legacy_local(&mut self,binding:&ApprovalBinding,reviewed:&ExtendedRequest)->Result<()> {
        if !matches!(self.scope,DispatchScope::Legacy(_)){return Err(Error::InvalidGrant)}
        self.approve_exact_binding(binding,reviewed)
    }
    pub(crate) fn verify_reviewed_scope(&self,doc:&str,p:Protocol,profile:Option<&str>)->Result<String>{
        if self.scope!=DispatchScope::Reviewed(p)||self.doc_id!=doc{return Err(Error::WrongDocument)}
        if let Some(digest)=profile{self.load_local_profile(digest)?.verify_identities().map_err(|_|Error::GrantMismatch)?;}
        self.dispatch_root_digest()
    }
    pub(crate) fn approve_registry_local(&mut self,binding:&ApprovalBinding,reviewed:&ExtendedRequest)->Result<()> {
        self.verify_reviewed_scope(&binding.doc_id,reviewed.protocol,binding.profile_digest.as_deref())?;
        self.approve_exact_binding(binding,reviewed)
    }
    fn approve_exact_binding(&mut self,binding:&ApprovalBinding,reviewed:&ExtendedRequest)->Result<()> {
        validate(reviewed,self.scope)?;
        if binding.doc_id!=self.doc_id||binding.provider!=provider(reviewed.protocol)||binding.request_id!=reviewed.id||
           binding.fingerprint!=reviewed.fingerprint||binding.action!=operation(&reviewed.action)||!protocol::valid_id(&binding.epoch)||
           binding.issued_at>now()?||binding.expires_at<=binding.issued_at||binding.expires_at-binding.issued_at>MAX_TTL{return Err(Error::GrantMismatch)}
        let digest=binding.digest().map_err(|_|Error::InvalidGrant)?;
        let profile=binding.profile_digest.as_deref().map(|d|self.load_local_profile(d)).transpose()?;
        if profile.is_some()&&!matches!(reviewed.action,ExtendedAction::Run{..}){return Err(Error::InvalidGrant)}
        self.approve_with_profile(&binding.grant_id,reviewed,binding.expires_at,
            binding.profile_digest.as_deref().zip(profile.as_ref()),Some(&digest))
    }
    fn approve_with_profile(&mut self,grant_id:&str,reviewed:&ExtendedRequest,expires_at:u64,profile:Option<(&str,&RuntimeProfile)>,legacy_digest:Option<&str>)->Result<()>{
        validate(reviewed,self.scope)?;
        let issued=now()?;
        if !protocol::valid_id(grant_id)||expires_at<=issued||expires_at-issued>MAX_TTL{return Err(Error::InvalidGrant)}
        let op=operation(&reviewed.action);
        // PREPARING is deliberately irrecoverable after partial provisioning:
        // no dispatch until all independent local gates are provisioned.
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count:i64=tx.query_row("SELECT count(*) FROM grants",[],|r|r.get(0))?;
        if count>=MAX_GRANTS{return Err(Error::Capacity)}
        let old:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM grants WHERE grant_id=?1 OR id=?2)",params![grant_id,reviewed.id],|r|r.get(0))?;
        if old{return Err(Error::Consumed)}
        tx.execute("INSERT INTO grants VALUES (?1,?2,?3,?4,?5,?6,?7,'PREPARING',NULL)",
            params![grant_id,reviewed.id,provider(reviewed.protocol),reviewed.fingerprint,op,issued,expires_at])?;
        if let Some((digest,_))=profile{
            tx.execute_batch("CREATE TABLE IF NOT EXISTS dispatch_profile_bindings(id TEXT PRIMARY KEY,digest TEXT NOT NULL);")?;
            tx.execute("INSERT INTO dispatch_profile_bindings VALUES (?1,?2)",params![reviewed.id,digest])?;
        }
        if let Some(digest)=legacy_digest{
            if !valid_profile_digest(digest){return Err(Error::InvalidGrant)}
            tx.execute_batch("CREATE TABLE IF NOT EXISTS legacy_approval_bindings(id TEXT PRIMARY KEY,digest TEXT NOT NULL);")?;
            tx.execute("INSERT INTO legacy_approval_bindings VALUES (?1,?2)",params![reviewed.id,digest])?;
        }
        tx.commit()?;
        match &reviewed.action{
            ExtendedAction::Existing(_)=>{
                // Read Policy independently binds the same extended fingerprint.
                // The narrower read parser may omit an explicit background field
                // only after the exact extended request has been authorized.
                narrow_read(reviewed)?;
                self.write_policy_manifest()?;
            },
            ExtendedAction::Run{..}=>{
                let grant=LocalApproval::from_local_request(grant_id,reviewed,expires_at).map_err(|_|Error::InvalidGrant)?;
                if let Some((digest,profile))=profile{
                    self.scripts.approve_local_profiled(grant,profile,digest).map_err(|_|Error::InvalidGrant)?;
                }else{
                    self.scripts.approve_local(grant).map_err(|_|Error::InvalidGrant)?;
                }
            },
            _=>(), // Context is a separate native, read-only exact DB approval.
        }
        if self.conn.execute("UPDATE grants SET state='APPROVED' WHERE id=?1 AND state='PREPARING'",[&reviewed.id])?!=1{return Err(Error::Uncertain)}
        Ok(())
    }
    fn write_policy_manifest(&self)->Result<()>{
        let mut query=self.conn.prepare("SELECT grant_id,id,fingerprint,operation,issued,expires FROM grants
          WHERE operation IN ('read_file','list_files','read_result','find_result') ORDER BY id")?;
        let mut grants=Vec::new();
        let workspace=self.read_workspace_path();
        for row in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,u64>(4)?,r.get::<_,u64>(5)?)))?{
            let (grant_id,request_id,fingerprint,operation,issued_at,expires_at)=row?;
            grants.push(json!({"grant_id":grant_id,"doc_id":self.doc_id,"workspace":workspace,
                "request_id":request_id,"fingerprint":fingerprint,"operation":operation,
                "issued_at":issued_at,"expires_at":expires_at}));
        }
        let bytes=serde_json::to_vec(&json!({"schema_version":1,"grants":grants})).map_err(|_|Error::Storage)?;
        if bytes.len()>65_536{return Err(Error::Capacity)}
        atomic_private(&self.root.join(MANIFEST),&bytes)
    }
    pub fn receipt(&self,request_id:&str)->Result<Option<DispatchReceipt>>{
        if !self.scope.valid_id(request_id){return Err(Error::InvalidRequest)}
        let row:Option<(String,Option<String>)>=self.conn.query_row("SELECT state,receipt FROM grants WHERE id=?1",[request_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        match row{
            Some((s,Some(raw))) if s=="TERMINAL"=>{
                let receipt:DispatchReceipt=serde_json::from_str(&raw).map_err(|_|Error::Storage)?;
                if receipt.request_id!=request_id{return Err(Error::Storage)}
                Ok(Some(receipt))
            },
            Some((s,None)) if s=="APPROVED"=>Ok(None),
            Some((s,_)) if s=="RUNNING"||s=="PREPARING"=>Err(Error::Uncertain),
            None=>Err(Error::MissingApproval),_=>Err(Error::Storage)
        }
    }
    /// Read-only exact approval check for local scheduler admission. Does not
    /// consume or execute a grant; dispatch independently repeats all checks.
    pub fn verify_approved(&self,doc_id:&str,request:&ExtendedRequest)->Result<()> {
        if doc_id!=self.doc_id{return Err(Error::WrongDocument)}
        validate(request,self.scope)?;
        let row:Option<(String,String,String,u64,String)>=self.conn.query_row(
            "SELECT provider,fingerprint,operation,expires,state FROM grants WHERE id=?1",
            [&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let (p,fp,op,expires,state)=row.ok_or(Error::MissingApproval)?;
        if p!=provider(request.protocol)||fp!=request.fingerprint||op!=operation(&request.action){return Err(Error::GrantMismatch)}
        if state=="RUNNING"||state=="PREPARING"{return Err(Error::Uncertain)}
        if state!="APPROVED"{return Err(Error::Consumed)}
        if now()?>=expires{return Err(Error::Expired)}
        Ok(())
    }
    /// Read-only exact local binding for scheduler/global admission. No hash
    /// preflight or grant consumption; dispatch independently checks again.
    pub fn approved_profile_digest(&self,doc_id:&str,request:&ExtendedRequest)->Result<Option<String>>{
        self.verify_approved(doc_id,request)?;
        let digest=optional_profile_binding(&self.conn,&request.id)?;
        if let Some(d)=digest.as_deref(){self.load_local_profile(d)?;}
        Ok(digest)
    }
    fn verify_legacy_binding(&self,doc:&str,request:&ExtendedRequest,grant_id:&str,profile_digest:Option<&str>,approval_digest:&str)->Result<()> {
        if !matches!(self.scope,DispatchScope::Legacy(_)|DispatchScope::Reviewed(_))||doc!=self.doc_id{return Err(Error::WrongDocument)}
        validate(request,self.scope)?;
        if !valid_profile_digest(approval_digest){return Err(Error::GrantMismatch)}
        let row:Option<(String,String,String,String,String)>=self.conn.query_row(
            "SELECT g.grant_id,g.provider,g.fingerprint,g.operation,b.digest FROM grants g JOIN legacy_approval_bindings b ON g.id=b.id WHERE g.id=?1",
            [&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let (grant,p,fp,op,digest)=row.ok_or(Error::MissingApproval)?;
        if grant!=grant_id||p!=provider(request.protocol)||fp!=request.fingerprint||op!=operation(&request.action)||digest!=approval_digest||
            optional_profile_binding(&self.conn,&request.id)?.as_deref()!=profile_digest{return Err(Error::GrantMismatch)}
        Ok(())
    }
    pub fn verify_approved_binding(&self,doc:&str,request:&ExtendedRequest,grant_id:&str,profile_digest:Option<&str>,approval_digest:&str)->Result<()> {
        self.verify_legacy_binding(doc,request,grant_id,profile_digest,approval_digest)?;
        self.verify_approved(doc,request)?;
        if let Some(d)=profile_digest{self.load_local_profile(d)?;}
        Ok(())
    }
    pub fn verified_terminal_receipt(&self,doc:&str,request:&ExtendedRequest,grant_id:&str,profile_digest:Option<&str>,approval_digest:&str)->Result<DispatchReceipt>{
        self.verify_legacy_binding(doc,request,grant_id,profile_digest,approval_digest)?;
        let receipt=self.receipt(&request.id)?.ok_or(Error::Uncertain)?;
        if receipt.fingerprint!=request.fingerprint||receipt.action!=operation(&request.action){return Err(Error::GrantMismatch)}
        if matches!(&request.action,ExtendedAction::Run{..})&&receipt.status=="completed"&&receipt.result.get("profile_digest").and_then(Value::as_str)!=profile_digest{return Err(Error::GrantMismatch)}
        Ok(receipt)
    }
    /// Orchestrator revalidates the fresh transport observation immediately
    /// before this call. Opaque observation never grants local approval.
    pub fn dispatch_legacy_test(&mut self,observation:&ReviewedObservation,global:&mut global_admission::Gate,lease:&ExecutionLease)->Result<DispatchReceipt>{
        if observation.origin()!=ObservationOrigin::NativeRead{return Err(Error::InvalidRequest)}
        self.dispatch_legacy_observation(observation,global,lease)
    }
    /// Explicit offline synthetic rehearsal route; cannot be used by native
    /// transport orchestration. Never accepts a native proof or production ID.
    pub fn dispatch_legacy_fixture_snapshot(&mut self,observation:&ReviewedObservation,global:&mut global_admission::Gate,lease:&ExecutionLease)->Result<DispatchReceipt>{
        if observation.origin()!=ObservationOrigin::OfflineSnapshot{return Err(Error::InvalidRequest)}
        self.dispatch_legacy_observation(observation,global,lease)
    }
    fn dispatch_legacy_observation(&mut self,observation:&ReviewedObservation,global:&mut global_admission::Gate,lease:&ExecutionLease)->Result<DispatchReceipt>{
        let request=observation.reviewed_request();let doc=observation.document_id();
        if !matches!(self.scope,DispatchScope::Legacy(p)|DispatchScope::Reviewed(p) if p==observation.provider())||observation.request_id()!=request.id||observation.fingerprint()!=request.fingerprint{return Err(Error::WrongDocument)}
        self.verify_approved_binding(doc,request,&lease.grant_id,lease.profile_digest.as_deref(),&lease.approval_digest)?;
        if !global.verify_execution_lease(lease,doc,request,&lease.grant_id,&lease.approval_digest,lease.profile_digest.as_deref(),now()?).map_err(|_|Error::GrantMismatch)?{
            return Err(Error::GrantMismatch)
        }
        self.dispatch_scoped(doc,request,Some((global,lease)))
    }
    /// A remote request is a selector only. Grant ID is looked up locally; it
    /// never comes from document text. Every action is at most once, even reads.
    pub fn dispatch(&mut self,doc_id:&str,request:&ExtendedRequest)->Result<DispatchReceipt>{
        if self.scope!=DispatchScope::Fixture{return Err(Error::InvalidRequest)}
        self.dispatch_scoped(doc_id,request,None)
    }
    fn dispatch_scoped(&mut self,doc_id:&str,request:&ExtendedRequest,legacy_lease:Option<(&mut global_admission::Gate,&ExecutionLease)>)->Result<DispatchReceipt>{
        if doc_id!=self.doc_id{return Err(Error::WrongDocument)}
        validate(request,self.scope)?;
        let op=operation(&request.action);
        let local_profile=self.approved_profile_digest(doc_id,request)?;
        // Full profile preflight can take time (e.g. 348MB executable). Do it
        // BEFORE committing outer RUNNING, so an interrupted/failed preflight
        // never burns an unused local script grant. Strict path no extra hash.
        let prepared=if let Some(digest)=local_profile.as_deref(){
            if !matches!(&request.action,ExtendedAction::Run{..}){return Err(Error::GrantMismatch)}
            let grant:String=self.conn.query_row("SELECT grant_id FROM grants WHERE id=?1",[&request.id],|r|r.get(0))?;
            let selector=ExecutionRequest::from_request(&grant,request).map_err(|_|Error::InvalidRequest)?;
            Some(self.scripts.prepare_profiled(doc_id,&selector,digest).map_err(profile_error)?)
        }else{None};
        let current=now()?;
        // Preflight can outlast a lease. Recheck the exact durable global
        // claim immediately before the irreversible local RUNNING transition.
        if let Some((global,lease))=legacy_lease{
            if !global.consume_dispatch_permit(lease,doc_id,request,&lease.grant_id,&lease.approval_digest,local_profile.as_deref(),&self.dispatch_root_digest()?,current).map_err(|_|Error::GrantMismatch)?{
                return Err(Error::GrantMismatch)
            }
        }
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior:Option<(String,String,String,String,u64,String)>=tx.query_row(
            "SELECT grant_id,provider,fingerprint,operation,expires,state FROM grants WHERE id=?1",
            [&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
        let (grant_id,p,fp,operation,expires,state)=prior.ok_or(Error::MissingApproval)?;
        if p!=provider(request.protocol)||fp!=request.fingerprint||operation!=op{return Err(Error::GrantMismatch)}
        if optional_profile_binding(&tx,&request.id)?!=local_profile{return Err(Error::GrantMismatch)}
        if state=="RUNNING"||state=="PREPARING"{return Err(Error::Uncertain)}
        if state!="APPROVED"{return Err(Error::Consumed)}
        if current>=expires{return Err(Error::Expired)}
        if tx.execute("UPDATE grants SET state='RUNNING' WHERE id=?1 AND state='APPROVED'",[&request.id])?!=1{return Err(Error::Consumed)}
        tx.commit()?;
        let start=Instant::now();
        let (status,result)=match &request.action{
            ExtendedAction::Existing(_)=>{
                let read=narrow_read(request)?;
                match self.policy.authorize_and_consume(doc_id,&self.read_workspace_path(),&request.id,
                    &request.fingerprint,Operation::from_action(&read.action)){
                    Err(_)=>("failed",json!({"code":"READ_POLICY_DENIED"})),
                    Ok(())=>match self.read.execute(&read){
                        Ok(value)=>("completed",value),Err(e)=>("failed",e.diagnostic())
                    }
                }
            },
            ExtendedAction::Run{..}=>{
                let selector=ExecutionRequest::from_request(&grant_id,request).map_err(|_|Error::InvalidRequest)?;
                let outcome=if let Some(prepared)=prepared{
                    self.scripts.execute_prepared(doc_id,&selector,prepared)
                }else{self.scripts.execute(doc_id,&selector)};
                match outcome{
                    Ok(receipt)=>{
                        let status=if receipt.reason==Reason::Completed&&receipt.exit_code==Some(0)&&!receipt.pipe_cleanup_incomplete{"completed"}else{"failed"};
                        (status,serde_json::to_value(receipt).map_err(|_|Error::Storage)?)
                    },
                    Err(approved_runner::Error::Uncertain|approved_runner::Error::Storage|approved_runner::Error::Consumed|approved_runner::Error::Clock)=>return Err(Error::Uncertain),
                    Err(_)=>("failed",json!({"code":"APPROVED_SCRIPT_REFUSED"})),
                }
            },
            _=>match context_actions::execute(&self.read,request){
                Ok(report)=>("completed",json!({"report":report.report,"sha256":report.sha256})),
                Err(_)=>("failed",json!({"code":"CONTEXT_ACTION_REFUSED"})),
            },
        };
        let receipt=DispatchReceipt{request_id:request.id.clone(),fingerprint:request.fingerprint.clone(),
            action:op.to_owned(),status:status.to_owned(),elapsed_ms:start.elapsed().as_millis().min(u64::MAX as u128) as u64,result};
        let encoded=serde_json::to_string(&receipt).map_err(|_|Error::Storage)?;
        if encoded.len()>MAX_RECEIPT{return Err(Error::Uncertain)}
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE grants SET state='TERMINAL',receipt=?1 WHERE id=?2 AND state='RUNNING'",params![encoded,request.id])?!=1{return Err(Error::Uncertain)}
        tx.commit()?;
        Ok(receipt)
    }

    /// Local result-index reconciliation, never script re-execution. Only
    /// terminal complete context snapshots or untruncated, nonredacted script
    /// receipts are eligible. Script output is explicitly a separated-stream
    /// JSON packet, NOT the Python interleaved full raw stream.
    pub fn index_completed(&self,request_id:&str)->Result<()>{
        let receipt=self.receipt(request_id)?.ok_or(Error::IndexUnavailable)?;
        if receipt.status!="completed"{return Err(Error::IndexUnavailable)}
        let (raw,format)=if receipt.action=="context_snapshot"{
            let report=receipt.result.get("report").ok_or(Error::IndexUnavailable)?;
            let raw=serde_json::to_vec(report).map_err(|_|Error::Storage)?;
            let digest=format!("{:x}",Sha256::digest(&raw));
            if receipt.result["sha256"].as_str()!=Some(&digest){return Err(Error::IndexUnavailable)}
            (raw,"context_snapshot-json")
        }else if receipt.action=="run"{
            let saved:approved_runner::Receipt=serde_json::from_value(receipt.result.clone()).map_err(|_|Error::IndexUnavailable)?;
            if saved.output_truncated||saved.output_redacted||saved.pipe_cleanup_incomplete||saved.reason!=Reason::Completed
                ||saved.exit_code!=Some(0){return Err(Error::IndexUnavailable)}
            (serde_json::to_vec(&json!({"stdout":saved.stdout,"stderr":saved.stderr})).map_err(|_|Error::Storage)?,"retained-separated-streams-json")
        }else{return Err(Error::IndexUnavailable)};
        if raw.len()>MAX_RECEIPT{return Err(Error::Capacity)}
        let read_root=self.root.join(READ_DIR);safe_dir(&read_root)?;
        let results=read_root.join("results");safe_dir(&results)?;
        let raw_path=results.join(format!("{request_id}.raw"));
        write_once(&raw_path,&raw)?;
        let metadata=json!({"status":"completed","action":receipt.action,"result":{"full_output_file":raw_path,
            "format":format,"source_fingerprint":receipt.fingerprint,"sha256":format!("{:x}",Sha256::digest(&raw))}});
        let packet=serde_json::to_vec(&metadata).map_err(|_|Error::Storage)?;
        write_once(&results.join(format!("{request_id}.json")),&packet)?;
        let state_path=read_root.join("requests.json");
        let mut states:Value=serde_json::from_slice(&read_private(&state_path,MAX_RECEIPT)?).map_err(|_|Error::Storage)?;
        let state=states.as_object_mut().ok_or(Error::Storage)?;
        let entry=json!({"status":"completed","fingerprint":receipt.fingerprint});
        if let Some(prior)=state.get(request_id){if prior!=&entry{return Err(Error::IndexUnavailable)};return Ok(())}
        if state.len()>=MAX_GRANTS as usize{return Err(Error::Capacity)}
        state.insert(request_id.to_owned(),entry);
        atomic_private(&state_path,&serde_json::to_vec(&states).map_err(|_|Error::Storage)?)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static SERIAL:AtomicUsize=AtomicUsize::new(0);
    const DOC:&str="synthetic-staging-doc-123456";
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let n=SERIAL.fetch_add(1,Ordering::Relaxed);
            Self(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage-dispatch-{}-{n}",std::process::id())))
        }
        fn prepare(&self)->Dispatcher{
            let d=Dispatcher::create(&self.0,DOC).unwrap();
            fs::write(d.read_workspace_path().join("demo.txt"),"first line\nsecond line\n").unwrap();
            fs::DirBuilder::new().mode(0o700).create(d.read_workspace_path().join("demo")).unwrap();
            fs::write(d.read_workspace_path().join("demo").join("README.md"),"Native staging example, fixture router details.\n").unwrap();
            fs::DirBuilder::new().mode(0o700).create(d.script_workspace_path().join("trial")).unwrap();
            d
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn req(id:&str,payload:Value)->ExtendedRequest{
        let mut p=json!({"id":id});
        p.as_object_mut().unwrap().extend(payload.as_object().unwrap().clone());
        extended::parse_extended_request(Protocol::Chatgpt,&p.to_string()).unwrap()
    }
    fn grant(d:&mut Dispatcher,id:&str,request:&ExtendedRequest){d.approve_local(id,request,now().unwrap()+300).unwrap();}
    pub(super) fn profile_for_dispatch(root:&Path)->RuntimeProfile{
        use crate::runtime_profile::{ReviewedPath,ReviewedTool};
        let bin=root.join("reviewed-bin");let imports=root.join("reviewed-imports");
        fs::DirBuilder::new().mode(0o700).create(&bin).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&imports).unwrap();
        let tool=bin.join("fixture-tool");fs::write(&tool,b"#!/bin/sh\nprintf profile-fixture").unwrap();
        fs::set_permissions(&tool,fs::Permissions::from_mode(0o700)).unwrap();
        let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
        RuntimeProfile::review_local("dispatch-profile-test01",&[review(&bin)],&[review(&imports)],None,
            &[ReviewedTool{alias:"fixture-tool".into(),executable:review(&tool)}]).unwrap()
    }
    #[test]
    fn dispatcher_profile_bound_before_claim_and_strict_old_route_unchanged(){
        let tmp=Temp::new();let mut d=tmp.prepare();let profile=profile_for_dispatch(&tmp.0);
        let digest=d.install_local_profile(&profile).unwrap();
        assert_eq!(d.install_local_profile(&profile).unwrap(),digest);
        let r=req("rustfixture-profile-run01",json!({"action":"run","script":"fixture-tool; printf '|%s|%s' \"$PYTHONPATH\" \"${HOME-unset}\"","cwd":"trial","timeout_seconds":5}));
        d.approve_local_profiled("grant-profile-run01",&r,now().unwrap()+60,&digest).unwrap();
        assert_eq!(d.approved_profile_digest(DOC,&r).unwrap().as_deref(),Some(digest.as_str()));
        let forged=req(&r.id,json!({"action":"run","script":"printf forged","cwd":"trial","timeout_seconds":5}));
        assert_eq!(d.dispatch(DOC,&forged).unwrap_err(),Error::GrantMismatch);
        let result=d.dispatch(DOC,&r).unwrap();
        assert_eq!(result.status,"completed");assert_eq!(result.result["profile_digest"],digest);
        assert_eq!(result.result["stdout"],format!("profile-fixture|{}|unset",tmp.0.join("reviewed-imports").display()));
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Consumed);
        drop(d);let mut d=Dispatcher::open(&tmp.0,DOC).unwrap();
        assert_eq!(d.receipt(&r.id).unwrap(),Some(result));
        let plain=req("rustfixture-profile-strict01",json!({"action":"run","script":"printf '%s' \"$PATH\"","cwd":"trial","timeout_seconds":5}));
        grant(&mut d,"grant-profile-strict01",&plain);
        assert_eq!(d.approved_profile_digest(DOC,&plain).unwrap(),None);
        let plain=d.dispatch(DOC,&plain).unwrap();
        assert_eq!(plain.result["stdout"],"/usr/bin:/bin");assert!(plain.result.get("profile_digest").is_none());
    }
    #[test]
    fn changed_profile_preflight_never_marks_outer_grant_running(){
        let tmp=Temp::new();let mut d=tmp.prepare();let profile=profile_for_dispatch(&tmp.0);
        let digest=d.install_local_profile(&profile).unwrap();
        let r=req("rustfixture-profile-change01",json!({"action":"run","script":"fixture-tool","cwd":"trial","timeout_seconds":5}));
        d.approve_local_profiled("grant-profile-change01",&r,now().unwrap()+60,&digest).unwrap();
        fs::write(tmp.0.join("reviewed-bin/fixture-tool"),b"#!/bin/sh\nprintf changed").unwrap();
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::GrantMismatch);
        assert_eq!(d.receipt(&r.id).unwrap(),None);
        let state:String=d.conn.query_row("SELECT state FROM grants WHERE id=?1",[&r.id],|row|row.get(0)).unwrap();
        assert_eq!(state,"APPROVED");
    }
    #[test]
    fn exact_read_policy_and_durable_receipt_no_replay(){
        let tmp=Temp::new();let mut d=tmp.prepare();
        let r=req("rustfixture-read01",json!({"action":"read_file","path":"demo.txt","start_line":2,"line_count":1,"device_requirement":"background"}));
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::MissingApproval);
        grant(&mut d,"grant-read01",&r);
        let changed=req(&r.id,json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}));
        assert_eq!(d.dispatch(DOC,&changed).unwrap_err(),Error::GrantMismatch);
        assert_eq!(d.dispatch("wrong-document-long-0123",&r).unwrap_err(),Error::WrongDocument);
        let receipt=d.dispatch(DOC,&r).unwrap();
        assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["content"],"2: second line");
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Consumed);
        assert!(tmp.0.join("policy-consumed").read_dir().unwrap().next().is_some());
        drop(d);let mut d=Dispatcher::open(&tmp.0,DOC).unwrap();
        assert_eq!(d.receipt(&r.id).unwrap(),Some(receipt));
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn all_context_and_list_routes_and_result_retrieval(){
        let tmp=Temp::new();let mut d=tmp.prepare();
        let list=req("rustfixture-list01",json!({"action":"list_files","path":"/root/projects"}));
        grant(&mut d,"grant-list01",&list);
        let list=d.dispatch(DOC,&list).unwrap();
        assert_eq!(list.result["entries"],json!(["demo.txt","demo/"])); // sorted names
        let snapshot=req("rustfixture-context01",json!({"action":"context_snapshot","project":"demo","goal":"Understand fixture router"}));
        grant(&mut d,"grant-context01",&snapshot);
        let snap=d.dispatch(DOC,&snapshot).unwrap();
        assert_eq!(snap.status,"completed");
        assert!(snap.result["report"].is_object());
        d.index_completed(&snapshot.id).unwrap();
        d.index_completed(&snapshot.id).unwrap();
        let read=req("rustfixture-result01",json!({"action":"read_result","source_id":snapshot.id,"max_bytes":64}));
        grant(&mut d,"grant-result01",&read);
        let packet=d.dispatch(DOC,&read).unwrap();
        assert_eq!(packet.status,"completed");assert_eq!(packet.result["source_id"],snapshot.id);
        assert_eq!(packet.result["sha256"],snap.result["sha256"]);
        let find=req("rustfixture-find01",json!({"action":"find_result","source_id":snapshot.id,"query":"router","max_bytes":128}));
        grant(&mut d,"grant-find01",&find);
        let found=d.dispatch(DOC,&find).unwrap();
        assert_eq!(found.status,"completed");assert_eq!(found.result["found"],true);
        for (id,action) in [("rustfixture-overview01","context_overview"),("rustfixture-search01","context_search")]{
            let r=req(id,json!({"action":action,"root":"demo","query":"router"}));
            grant(&mut d,&format!("grant-{action}"),&r);
            assert_eq!(d.dispatch(DOC,&r).unwrap().status,"completed");
        }
    }
    #[test]
    fn independently_approved_benign_script_and_indexed_separate_stream_receipt(){
        let tmp=Temp::new();let mut d=tmp.prepare();
        let script=req("rustfixture-script01",json!({"action":"run","script":"printf native-approved; printf err >&2","cwd":"trial","timeout_seconds":5}));
        grant(&mut d,"grant-script01",&script);
        let forged=req(&script.id,json!({"action":"run","script":"printf unapproved","cwd":"trial","timeout_seconds":5}));
        assert_eq!(d.dispatch(DOC,&forged).unwrap_err(),Error::GrantMismatch);
        let receipt=d.dispatch(DOC,&script).unwrap();
        assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["stdout"],"native-approved");
        assert_eq!(receipt.result["stderr"],"err");assert_eq!(receipt.result["exit_code"],0);
        assert_eq!(d.dispatch(DOC,&script).unwrap_err(),Error::Consumed);
        d.index_completed(&script.id).unwrap();
        let result=req("rustfixture-script-result01",json!({"action":"read_result","source_id":script.id,"max_bytes":128}));
        grant(&mut d,"grant-script-result01",&result);
        let r=d.dispatch(DOC,&result).unwrap();
        assert_eq!(r.status,"completed");
        assert!(r.result["content"].as_str().unwrap().contains("native-approved"));
        assert!(r.result["content"].as_str().unwrap().contains("err"));
    }
    #[test]
    fn device_gate_tamper_expiry_and_interrupted_no_replay(){
        let tmp=Temp::new();let mut d=tmp.prepare();
        let awake=req("rustfixture-awake01",json!({"action":"run","script":"printf never-run","cwd":"trial","timeout_seconds":5,"device_requirement":"awake"}));
        assert_eq!(d.approve_local("grant-awake01",&awake,now().unwrap()+100).unwrap_err(),Error::DeviceDenied);
        assert_eq!(d.dispatch(DOC,&awake).unwrap_err(),Error::DeviceDenied);
        let r=req("rustfixture-expire01",json!({"action":"read_file","path":"demo.txt"}));
        let mut forged=r.clone();forged.fingerprint="a".repeat(64);
        assert_eq!(d.approve_local("grant-tamper01",&forged,now().unwrap()+100).unwrap_err(),Error::InvalidRequest);
        grant(&mut d,"grant-expire01",&r);
        d.conn.execute("UPDATE grants SET expires=1 WHERE id=?1",[&r.id]).unwrap();
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Expired);
        let r=req("rustfixture-interrupt01",json!({"action":"read_file","path":"demo.txt"}));
        grant(&mut d,"grant-interrupt01",&r);
        d.conn.execute("UPDATE grants SET state='RUNNING' WHERE id=?1",[&r.id]).unwrap();
        drop(d);let mut d=Dispatcher::open(&tmp.0,DOC).unwrap();
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Uncertain);
        assert_eq!(d.receipt(&r.id).unwrap_err(),Error::Uncertain);
        assert_eq!(d.approve_local("grant-new-001",&r,now().unwrap()+100).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn state_lock_and_missing_policy_fail_closed(){
        let tmp=Temp::new();let mut d=tmp.prepare();
        assert!(matches!(Dispatcher::open(&tmp.0,DOC),Err(Error::Busy)));
        let r=req("rustfixture-no-policy01",json!({"action":"read_file","path":"demo.txt"}));
        grant(&mut d,"grant-no-policy01",&r);
        fs::remove_file(tmp.0.join(MANIFEST)).unwrap();
        let result=d.dispatch(DOC,&r).unwrap();assert_eq!(result.status,"failed");
        assert_eq!(result.result["code"],"READ_POLICY_DENIED");
        assert_eq!(d.dispatch(DOC,&r).unwrap_err(),Error::Consumed);
        drop(d);
        assert!(matches!(Dispatcher::open(&tmp.0,"different-staging-doc-123"),Err(Error::WrongDocument)));
    }
}

#[cfg(test)]
mod legacy_dispatch_tests{
    use super::*;
    use crate::{actual_history,docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END,GEM_START,GEM_END},global_admission::{Gate,Scope,HistoryBinding,Decision,Claim},legacy_docs_transport::NATIVE_TEST_MARKER};
    use std::sync::atomic::{AtomicUsize,Ordering};
    const CHAT:&str="synthetic-legacy-chat-stage11-001";
    const GEM:&str="synthetic-legacy-gem-stage11-002";
    const LIVE_C:&str="synthetic-deny-chat-live-001";
    const LIVE_G:&str="synthetic-deny-gem-live-002";
    static SERIAL:AtomicUsize=AtomicUsize::new(0);
    struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn init()->(Temp,Gate,Scope){
        let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-legacy-dispatch-tests-{}-{}",std::process::id(),SERIAL.fetch_add(1,Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let source_dir=root.join("source");fs::DirBuilder::new().mode(0o700).create(&source_dir).unwrap();
        let source=source_dir.join("queue.sqlite");let c=Connection::open(&source).unwrap();fs::set_permissions(&source,fs::Permissions::from_mode(0o600)).unwrap();
        c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").unwrap();drop(c);
        let hroot=root.join("rust-stage-history-rehearsal-fixture");actual_history::rehearse(&source,&hroot,None).unwrap();
        let path=hroot.join("history-rehearsal.sqlite");let history=HistoryBinding::new(&path,&format!("{:x}",Sha256::digest(fs::read(&path).unwrap()))).unwrap();
        let scope=Scope::new("synthetic-v1-epoch",CHAT,GEM).unwrap();let gate=Gate::create(&root.join("rust-global-admission-fixture"),scope.clone(),history).unwrap();
        (Temp(root),gate,scope)
    }
    fn route(p:Protocol)->LegacyTestGate{LegacyTestGate::new(Some(CHAT),Some(GEM),LIVE_C,LIVE_G,if p==Protocol::Chatgpt{CHAT}else{GEM},p).unwrap()}
    fn snapshot(g:&LegacyTestGate,r:&ExtendedRequest,marker:bool)->Snapshot{
        let latest=if r.protocol==Protocol::Chatgpt{format!("{CHAT_START}\n{{}}\n{CHAT_END}\n")}else{format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{GEM_END}\n",crate::legacy_docs_transport::fixture_previous(Protocol::Gemini).unwrap())};
        let (a,b)=r.protocol.markers();let text=format!("{MANAGED_START}\nProvider: {}\nTest fixture only\n{MANAGED_END}\n{}\n{latest}{a}\n{}\n{b}\n",provider(r.protocol),if marker{NATIVE_TEST_MARKER}else{"missing-marker"},r.payload);
        Snapshot{id:g.id().into(),title:g.route().expected_title().into(),revision:"fixture-rev-001".into(),runs:vec![TextRun{start:1,end:1+text.encode_utf16().count(),text}]}
    }
    fn request(p:Protocol,id:&str,payload:Value)->ExtendedRequest{let mut v=json!({"id":id});v.as_object_mut().unwrap().extend(payload.as_object().unwrap().clone());extended::parse_extended_request(p,&v.to_string()).unwrap()}
    fn approve(d:&mut Dispatcher,gate:&mut Gate,scope:&Scope,doc:&str,r:&ExtendedRequest,grant:&str,profile:Option<&str>)->(ApprovalBinding,ExecutionLease){
        let now=now().unwrap();let b=ApprovalBinding::reviewed(scope,doc,r,grant,profile,now,now+90).unwrap();let digest=b.digest().unwrap();
        d.approve_legacy_local(&b,r).unwrap();assert_eq!(gate.approve_local(&b,&digest,r,now).unwrap(),Decision::Approved);assert_eq!(gate.admit(doc,r,now).unwrap(),Decision::Queued);
        let Claim::Granted(lease)=gate.claim(doc,r,&digest,"synthetic-worker",now,60).unwrap() else {panic!("expected exact claim")};(b,lease)
    }
    #[test]fn ordinary_v1_both_providers_and_bound_receipts(){
        let (t,mut global,scope)=init();
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let g=route(p);let root=t.0.join(format!("{LEGACY_PREFIX}{}",provider(p)));let mut d=Dispatcher::create_legacy_test(&root,&g).unwrap();
            fs::write(d.read_workspace_path().join("demo.txt"),"ordinary V1 exact local read\n").unwrap();
            let r=request(p,&format!("ordinary-{}-read-001",provider(p)),json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}));
            assert!(g.observe_reviewed_snapshot(&snapshot(&g,&r,false),&r).is_err());
            let ob=g.observe_reviewed_snapshot(&snapshot(&g,&r,true),&r).unwrap();
            assert_eq!(d.dispatch(g.id(),&r).unwrap_err(),Error::InvalidRequest);
            assert_eq!(d.approve_local("legacy-local-plain",&r,now().unwrap()+60).unwrap_err(),Error::InvalidGrant);
            let grant=format!("legacy-grant-{}-001",provider(p));let (b,lease)=approve(&mut d,&mut global,&scope,g.id(),&r,&grant,None);
            let digest=b.digest().unwrap();
            let cloned_root=t.0.join(format!("{LEGACY_PREFIX}duplicate-{}",provider(p)));
            let mut duplicate=Dispatcher::create_legacy_test(&cloned_root,&g).unwrap();
            duplicate.approve_legacy_local(&b,&r).unwrap();assert_ne!(duplicate.dispatch_root_digest().unwrap(),d.dispatch_root_digest().unwrap());
            assert_eq!(d.verify_approved_binding(g.id(),&r,&grant,None,&"f".repeat(64)).unwrap_err(),Error::GrantMismatch);
            assert_eq!(d.dispatch_legacy_test(&ob,&mut global,&lease).unwrap_err(),Error::InvalidRequest);
            let receipt=d.dispatch_legacy_fixture_snapshot(&ob,&mut global,&lease).unwrap();assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["content"],"1: ordinary V1 exact local read");
            assert_eq!(duplicate.dispatch_legacy_fixture_snapshot(&ob,&mut global,&lease).unwrap_err(),Error::GrantMismatch);
            assert_eq!(duplicate.receipt(&r.id).unwrap(),None);
            let sha=format!("{:x}",Sha256::digest(serde_json::to_vec(&receipt).unwrap()));assert!(global.finish_dispatch_receipt(&lease,g.id(),&r,&d,&sha,now().unwrap()).unwrap());
            assert_eq!(d.dispatch_legacy_fixture_snapshot(&ob,&mut global,&lease).unwrap_err(),Error::Consumed);
            drop(d);assert!(Dispatcher::open(&root,g.id()).is_err());
            let d=Dispatcher::open_legacy_test(&root,&g).unwrap();assert_eq!(d.verified_terminal_receipt(g.id(),&r,&grant,None,&digest).unwrap(),receipt);
            assert_eq!(d.verified_terminal_receipt(g.id(),&r,"wrong-local-grant",None,&digest).unwrap_err(),Error::GrantMismatch);
            let other=request(if p==Protocol::Chatgpt{Protocol::Gemini}else{Protocol::Chatgpt},&r.id,r.payload.clone());assert!(d.verified_terminal_receipt(g.id(),&other,&grant,None,&digest).is_err());
        }
        let fixture=Dispatcher::create(&t.0.join("rust-stage-fixture-unchanged"),CHAT).unwrap();
        let r=request(Protocol::Chatgpt,"ordinary-fixture-denied",json!({"action":"read_file","path":"demo.txt"}));assert_eq!(fixture.verify_approved(CHAT,&r).unwrap_err(),Error::InvalidRequest);
        assert!(LegacyTestGate::new(Some(LIVE_C),Some(GEM),LIVE_C,LIVE_G,LIVE_C,Protocol::Chatgpt).is_err());
    }
    #[test]fn scoped_run_profile_and_path_policy_and_cross_provider(){
        let (t,mut global,scope)=init();let g=route(Protocol::Chatgpt);let root=t.0.join(format!("{LEGACY_PREFIX}fixture"));let mut d=Dispatcher::create_legacy_test(&root,&g).unwrap();
        let r=request(Protocol::Chatgpt,"ordinary-run-001",json!({"action":"run","script":"printf legacy-local-test","cwd":"trial","timeout_seconds":5}));
        fs::DirBuilder::new().mode(0o700).create(d.script_workspace_path().join("trial")).unwrap();
        let profile=super::tests::profile_for_dispatch(&root);let digest=d.install_local_profile(&profile).unwrap();
        let (b,lease)=approve(&mut d,&mut global,&scope,g.id(),&r,"legacy-run-grant",Some(&digest));
        let ob=g.observe_reviewed_snapshot(&snapshot(&g,&r,true),&r).unwrap();
        assert_eq!(d.verify_approved_binding(g.id(),&r,"legacy-run-grant",None,&b.digest().unwrap()).unwrap_err(),Error::GrantMismatch);
        let result=d.dispatch_legacy_fixture_snapshot(&ob,&mut global,&lease).unwrap();assert_eq!(result.status,"completed");assert_eq!(result.result["profile_digest"],digest);
        assert_eq!(result.result["stdout"],"legacy-local-test");
        assert!(extended::parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-path-traversal","action":"read_file","path":"../outside.txt"}).to_string()).is_err());
        let outside=t.0.join("outside.txt");fs::write(&outside,"not in approved private read workspace").unwrap();
        std::os::unix::fs::symlink(&outside,d.read_workspace_path().join("link.txt")).unwrap();
        let r=request(Protocol::Chatgpt,"ordinary-path-escape",json!({"action":"read_file","path":"link.txt"}));
        let (_,lease)=approve(&mut d,&mut global,&scope,g.id(),&r,"legacy-path-grant",None);
        let ob=g.observe_reviewed_snapshot(&snapshot(&g,&r,true),&r).unwrap();let receipt=d.dispatch_legacy_fixture_snapshot(&ob,&mut global,&lease).unwrap();assert_eq!(receipt.status,"failed");
        let r=request(Protocol::Chatgpt,"ordinary-context-denied",json!({"action":"context_snapshot","project":"demo","goal":"fixture"}));let b=ApprovalBinding::reviewed(&scope,g.id(),&r,"legacy-context-denied",None,now().unwrap(),now().unwrap()+60).unwrap();assert_eq!(d.approve_legacy_local(&b,&r).unwrap_err(),Error::InvalidRequest);
        drop(d);assert!(Dispatcher::open_legacy_test(&root,&route(Protocol::Gemini)).is_err());
    }
}
