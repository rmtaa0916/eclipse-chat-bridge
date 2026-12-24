//! Fail-closed *staging* authorization. Local grants bind exact immutable
//! requests and are admission-only; never load this configuration from Docs.
//! No write, arbitrary execution, device or network capability is implemented.
use serde::{Deserialize, Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},time::{SystemTime,UNIX_EPOCH}};
use std::os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt};
use crate::protocol::{Action, Request,valid_id};

const MAX_GRANTS:u64=65536;
const MAX_TTL:u64=900;
const MAX_FUTURE_CLOCK_SKEW:u64=0;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Operation { ReadFile,ListFiles,ReadResult,FindResult,Write,Run,Device,Network }
impl Operation {
    fn permitted(self)->bool {matches!(self,Self::ReadFile|Self::ListFiles|Self::ReadResult|Self::FindResult)}
    pub fn from_action(action:&Action)->Self {
        match action {Action::ReadFile{..}=>Self::ReadFile,Action::ListFiles{..}=>Self::ListFiles,
            Action::ReadResult{..}=>Self::ReadResult,Action::FindResult{..}=>Self::FindResult}
    }
}
#[derive(Debug, Eq,PartialEq)]
pub enum PolicyError {UnsafeState,InvalidManifest,DeniedScope,Expired,NoGrant,Replay,Storage,Clock}
impl std::fmt::Display for PolicyError {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str(match self {Self::UnsafeState=>"Unsafe local policy state",Self::InvalidManifest=>"Invalid local policy manifest",
            Self::DeniedScope=>"Operation or scope denied",Self::Expired=>"Local grant is expired or not active",
            Self::NoGrant=>"No exact local grant",Self::Replay=>"Grant already consumed",
            Self::Storage=>"Grant could not be recorded securely",Self::Clock=>"Local clock unavailable"})
    }
}
impl std::error::Error for PolicyError {}
type Result<T> = std::result::Result<T, PolicyError>;

#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version:u32,
    grants:Vec<Grant>,
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    grant_id:String, doc_id:String, workspace:PathBuf, request_id:String,
    fingerprint:String, operation:Operation, issued_at:u64, expires_at:u64,
}
pub struct Policy {
    state:PathBuf, workspace:PathBuf, doc_id:String,
}
fn euid()->u32 {unsafe {libc::geteuid()}}
fn valid_doc(v:&str)->bool {!v.is_empty()&&v.len()<=256&&v.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'_'||x==b'-')}
fn valid_fingerprint(v:&str)->bool {v.len()==64 && v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn safe_private_dir(path:&Path)->Result<()> {
    let md=fs::symlink_metadata(path).map_err(|_|PolicyError::UnsafeState)?;
    if !path.is_absolute()||!md.is_dir()||md.uid()!=euid()||md.permissions().mode()&0o777!=0o700||
        path.canonicalize().map_err(|_|PolicyError::UnsafeState)?!=path {return Err(PolicyError::UnsafeState)}
    Ok(())
}
fn check_workspace(state:&Path, workspace:&Path)->Result<()> {
    safe_private_dir(workspace)?;
    if workspace==state || !workspace.starts_with(state) {return Err(PolicyError::DeniedScope)}
    // Require a private, canonical chain below the state. The read dispatcher
    // still must enforce descriptor-safe final file access and own deny list.
    let mut current=workspace;
    while current!=state {
        safe_private_dir(current)?;
        current=current.parent().ok_or(PolicyError::UnsafeState)?;
    }
    Ok(())
}
fn read_private(path:&Path)->Result<Vec<u8>> {
    let before=fs::symlink_metadata(path).map_err(|e|if e.kind()==std::io::ErrorKind::NotFound{PolicyError::NoGrant}else{PolicyError::UnsafeState})?;
    let safe=|md:&fs::Metadata|md.is_file()&&md.uid()==euid()&&md.permissions().mode()&0o777==0o600
        &&md.nlink()==1&&md.len()<=MAX_GRANTS;
    if !safe(&before){return Err(PolicyError::UnsafeState)}
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(path).map_err(|_|PolicyError::UnsafeState)?;
    let md=file.metadata().map_err(|_|PolicyError::UnsafeState)?;
    if !safe(&md)||md.dev()!=before.dev()||md.ino()!=before.ino(){return Err(PolicyError::UnsafeState)}
    let mut data=Vec::new();
    file.take(MAX_GRANTS+1).read_to_end(&mut data).map_err(|_|PolicyError::Storage)?;
    if data.len() as u64>MAX_GRANTS{return Err(PolicyError::InvalidManifest)}
    Ok(data)
}
fn current_time()->Result<u64> {Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|PolicyError::Clock)?.as_secs())}
impl Policy {
    /// Explicit owner-provisioned state, document and workspace. The workspace
    /// must be a private canonical descendant of this rust-stage-* root.
    pub fn open(state_dir:&Path,expected_doc_id:&str,expected_workspace:&Path)->Result<Self> {
        if !state_dir.file_name().and_then(|n|n.to_str()).is_some_and(|x|x.starts_with("rust-stage-"))||
            !valid_doc(expected_doc_id) {return Err(PolicyError::DeniedScope)}
        safe_private_dir(state_dir)?;
        check_workspace(state_dir,expected_workspace)?;
        let used=state_dir.join("policy-consumed");
        let mut builder=fs::DirBuilder::new();builder.mode(0o700);
        match builder.create(&used) {
            Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},
            Err(_)=>return Err(PolicyError::Storage)
        }
        safe_private_dir(&used)?;
        File::open(state_dir).and_then(|d|d.sync_all()).map_err(|_|PolicyError::Storage)?;
        Ok(Self{state:state_dir.to_owned(),workspace:expected_workspace.to_owned(),doc_id:expected_doc_id.to_owned()})
    }
    /// Preferred adapter: the ID/fingerprint/operation comes from the already
    /// validated immutable request, not a grant ID supplied by request text.
    pub fn authorize_request(&self, doc_id:&str, workspace:&Path, request:&Request)->Result<()>{
        self.authorize_and_consume(doc_id,workspace,&request.id,&request.fingerprint,Operation::from_action(&request.action))
    }
    /// Does not execute a command. Caller must dispatch only this already
    /// validated immutable request and apply independent queue/filesystem gates.
    pub fn authorize_and_consume(&self,doc_id:&str,workspace:&Path,request_id:&str,fingerprint:&str,operation:Operation)->Result<()> {
        self.authorize_at(doc_id,workspace,request_id,fingerprint,operation,current_time()?)
    }
    fn authorize_at(&self,doc_id:&str,workspace:&Path,request_id:&str,fingerprint:&str,operation:Operation,now:u64)->Result<()> {
        if !operation.permitted() || doc_id!=self.doc_id || workspace!=self.workspace || !valid_id(request_id)||
            !valid_fingerprint(fingerprint){return Err(PolicyError::DeniedScope)}
        safe_private_dir(&self.state)?;
        check_workspace(&self.state,workspace)?;
        let raw=read_private(&self.state.join("policy-grants.json"))?;
        let manifest:Manifest=serde_json::from_slice(&raw).map_err(|_|PolicyError::InvalidManifest)?;
        if manifest.schema_version!=1 || manifest.grants.len()>128 {return Err(PolicyError::InvalidManifest)}
        let mut seen=std::collections::HashSet::new();
        let mut matches=Vec::new();
        for grant in &manifest.grants {
            // Reject ambiguous or overly broad manifests, even if unrelated.
            if !valid_id(&grant.grant_id)||!seen.insert(grant.grant_id.as_str())||
                !valid_doc(&grant.doc_id)||!valid_id(&grant.request_id)||!valid_fingerprint(&grant.fingerprint)||
                grant.doc_id!=self.doc_id||grant.workspace!=self.workspace||
                !grant.operation.permitted()||grant.expires_at<=grant.issued_at||
                grant.expires_at-grant.issued_at>MAX_TTL {return Err(PolicyError::InvalidManifest)}
            if grant.request_id==request_id && grant.fingerprint==fingerprint && grant.operation==operation {
                matches.push(grant);
            }
        }
        let grant=match matches.as_slice(){[g]=>*g,[]=>return Err(PolicyError::NoGrant),_=>return Err(PolicyError::InvalidManifest)};
        if now.saturating_add(MAX_FUTURE_CLOCK_SKEW)<grant.issued_at||now>=grant.expires_at {return Err(PolicyError::Expired)}
        // The trusted local operator must use a new grant_id for a new grant.
        // Do not allow reissuing a consumed grant under changed request fields.
        let used=self.state.join("policy-consumed");
        safe_private_dir(&used)?;
        let digest=format!("{:x}",Sha256::digest(grant.grant_id.as_bytes()));
        let path=used.join(digest);
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e|
                if e.kind()==std::io::ErrorKind::AlreadyExists {PolicyError::Replay}else{PolicyError::Storage})?;
        // A crash or any failure here leaves a consumed marker (fail closed).
        // Full details are deliberately not copied into logs or this marker.
        file.write_all(b"consumed\n").and_then(|_|file.sync_all()).map_err(|_|PolicyError::Storage)?;
        File::open(&used).and_then(|d|d.sync_all()).map_err(|_|PolicyError::Storage)?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    const DOC:&str="synthetic-doc"; const REQ:&str="request-42"; const GRANT:&str="grant-0001";
    const FP:&str="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    struct Fixture {state:PathBuf,work:PathBuf}
    impl Fixture {
        fn new()->Self {
            let state=std::env::temp_dir().join(format!("rust-stage-policy-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
            let work=state.join("workspace");fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
            Self{state,work}
        }
        fn policy(&self)->Policy {Policy::open(&self.state,DOC,&self.work).unwrap()}
        fn grant(&self)->Grant {Grant{grant_id:GRANT.into(),doc_id:DOC.into(),workspace:self.work.clone(),request_id:REQ.into(),
            fingerprint:FP.into(),operation:Operation::ReadFile,issued_at:100,expires_at:200}}
        fn write(&self, grants:Vec<Grant>){
            let path=self.state.join("policy-grants.json");
            let raw=serde_json::to_vec(&Manifest{schema_version:1,grants}).unwrap();
            OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).unwrap().write_all(&raw).unwrap();
        }
        fn call(&self,p:&Policy, op:Operation,now:u64)->Result<()> {p.authorize_at(DOC,&self.work,REQ,FP,op,now)}
    }
    impl Drop for Fixture {fn drop(&mut self){let _=fs::remove_dir_all(&self.state);}}
    #[test] fn absent_denied_and_exact_grant_consumed_once(){
        let f=Fixture::new();let p=f.policy();assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::NoGrant));
        f.write(vec![f.grant()]);assert_eq!(f.call(&p,Operation::ReadFile,150),Ok(()));
        let p2=f.policy();assert_eq!(f.call(&p2,Operation::ReadFile,150),Err(PolicyError::Replay));
    }
    #[test] fn stale_and_future_denied(){
        let f=Fixture::new();let p=f.policy();f.write(vec![f.grant()]);
        for now in [99,200,201]{assert_eq!(f.call(&p,Operation::ReadFile,now),Err(PolicyError::Expired));}
        assert_eq!(f.call(&p,Operation::ReadFile,100),Ok(()));
    }
    #[test] fn mismatched_request_and_scope_denied(){
        let f=Fixture::new();let p=f.policy();f.write(vec![f.grant()]);
        assert_eq!(p.authorize_at("another-doc",&f.work,REQ,FP,Operation::ReadFile,150),Err(PolicyError::DeniedScope));
        assert_eq!(p.authorize_at(DOC,&f.state,REQ,FP,Operation::ReadFile,150),Err(PolicyError::DeniedScope));
        assert_eq!(p.authorize_at(DOC,&f.work,"wrong-id",FP,Operation::ReadFile,150),Err(PolicyError::NoGrant));
        assert_eq!(p.authorize_at(DOC,&f.work,REQ,&"a".repeat(64),Operation::ReadFile,150),Err(PolicyError::NoGrant));
        assert_eq!(f.call(&p,Operation::ListFiles,150),Err(PolicyError::NoGrant));
        assert_eq!(f.call(&p,Operation::ReadFile,150),Ok(()));
    }
    #[test] fn high_risk_denied_even_granted(){
        let f=Fixture::new();let p=f.policy();
        for op in [Operation::Write,Operation::Run,Operation::Device,Operation::Network]{
            let mut g=f.grant();g.operation=op;f.write(vec![g]);assert_eq!(f.call(&p,op,150),Err(PolicyError::DeniedScope));
            assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::InvalidManifest));
        }
    }
    #[test] fn duplicate_and_long_grants_rejected(){
        let f=Fixture::new();let p=f.policy();let g=f.grant();f.write(vec![f.grant(),g]);
        assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::InvalidManifest));
        let mut g=f.grant();g.expires_at=100+MAX_TTL+1;f.write(vec![g]);
        assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::InvalidManifest));
    }
    #[test] fn reissued_grant_id_cannot_replay(){
        let f=Fixture::new();let p=f.policy();f.write(vec![f.grant()]);f.call(&p,Operation::ReadFile,150).unwrap();
        let mut g=f.grant();g.request_id="request-43".to_owned();f.write(vec![g]);
        assert_eq!(p.authorize_at(DOC,&f.work,"request-43",FP,Operation::ReadFile,150),Err(PolicyError::Replay));
    }
    #[test] fn revocation_is_reloaded_and_unsafe_manifest_rejected(){
        let f=Fixture::new();let p=f.policy();f.write(vec![f.grant()]);f.write(vec![]);
        assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::NoGrant));
        f.write(vec![f.grant()]);
        let path=f.state.join("policy-grants.json");
        fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::UnsafeState));
        fs::rename(&path,f.state.join("target")).unwrap();std::os::unix::fs::symlink(f.state.join("target"),path).unwrap();
        assert_eq!(f.call(&p,Operation::ReadFile,150),Err(PolicyError::UnsafeState));
    }
    #[test] fn simultaneous_grant_claim_is_single(){
        let f=Fixture::new();f.write(vec![f.grant()]);let p=f.policy();
        let results=std::thread::scope(|s|{
            let a=s.spawn(||f.call(&p,Operation::ReadFile,150));
            let b=s.spawn(||f.call(&p,Operation::ReadFile,150));[a.join().unwrap(),b.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|x|**x==Ok(())).count(),1);
        assert_eq!(results.iter().filter(|x|**x==Err(PolicyError::Replay)).count(),1);
    }
    #[test] fn untrusted_document_cannot_grant_itself_authority(){
        let f=Fixture::new();let p=f.policy();
        let request=crate::protocol::parse_request(crate::protocol::Protocol::Chatgpt,r#"{"id":"request-42","action":"read_file","path":"fixture.txt"}"#).unwrap();
        assert_eq!(p.authorize_request(DOC,&f.work,&request),Err(PolicyError::NoGrant));
        let mut grant=f.grant();grant.fingerprint=request.fingerprint.clone();grant.issued_at=current_time().unwrap();grant.expires_at=grant.issued_at+300;f.write(vec![grant]);
        assert_eq!(p.authorize_request(DOC,&f.work,&request),Ok(()));
    }
}
