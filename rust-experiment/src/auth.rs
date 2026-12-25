//! Rust staging OAuth token refresh. No production paths or automatic login.
//! Independently provision oauth-desktop.json and oauth-refresh.json in an
//! explicitly selected, owner-only staging directory. Never log HTTP bodies.
use serde::{Deserialize, Serialize};
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, path::{Path, PathBuf},
    time::{Duration, Instant}, fmt};
use std::os::{fd::AsRawFd,unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}};
use sha2::{Digest,Sha256};

pub const DOCS_SCOPE: &str = "https://www.googleapis.com/auth/documents";
pub(crate) const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub(crate) const MAX_FILE: u64 = 32768;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError { InvalidStorage, InvalidConfig, InvalidCredential, Scope, Unavailable, ConsentRequired, Rejected, Storage }
impl fmt::Display for AuthError {
    fn fmt(&self, f:&mut fmt::Formatter<'_>)->fmt::Result {
        f.write_str(match self {
            Self::InvalidStorage=>"Invalid private staging directory or file",
            Self::InvalidConfig=>"Invalid OAuth desktop client configuration",
            Self::InvalidCredential=>"Invalid staging credential",
            Self::Scope=>"Unexpected OAuth scope",
            Self::Unavailable=>"OAuth endpoint unavailable",
            Self::ConsentRequired=>"Staging OAuth consent required",
            Self::Rejected=>"OAuth request rejected",
            Self::Storage=>"Could not save staging credential securely",
        })
    }
}
impl std::error::Error for AuthError {}
type Result<T> = std::result::Result<T, AuthError>;

#[derive(Deserialize)]
struct Desktop { installed: OAuthConfig }
#[derive(Deserialize,PartialEq,Eq)]
pub struct OAuthConfig {
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    token_uri: String,
}
#[derive(Deserialize, Serialize)]
struct Credential { refresh_token: String, scope: String }
#[derive(Deserialize)]
pub struct TokenReply {
    access_token: String,
    expires_in: u64,
    token_type: String,
    #[serde(default)] refresh_token: Option<String>,
    #[serde(default)] scope: Option<String>,
}
impl fmt::Debug for TokenReply {
    fn fmt(&self, f:&mut fmt::Formatter<'_>)->fmt::Result { f.write_str("TokenReply([redacted])") }
}
pub trait RefreshTransport {
    fn refresh(&mut self, config:&OAuthConfig, refresh_token:&str)->Result<TokenReply>;
}
pub struct GoogleRefresh { agent: ureq::Agent }
impl Default for GoogleRefresh {
    fn default()->Self { Self { agent: ureq::AgentBuilder::new().redirects(0)
        .timeout_connect(Duration::from_secs(10)).timeout_read(Duration::from_secs(20))
        .timeout_write(Duration::from_secs(10)).timeout(Duration::from_secs(25)).build() } }
}
impl RefreshTransport for GoogleRefresh {
    fn refresh(&mut self, config:&OAuthConfig, refresh_token:&str)->Result<TokenReply> {
        let res = self.agent.post(TOKEN_URL).set("Accept","application/json").send_form(&[
            ("grant_type","refresh_token"), ("client_id",config.client_id.as_str()),
            ("client_secret",config.client_secret.as_str()), ("refresh_token",refresh_token)
        ]);
        let response = match res {
            Ok(r)=>r,
            Err(ureq::Error::Status(400, r))=>{
                // Only parse the standard error code; never return provider body.
                let mut data=Vec::new();
                if r.into_reader().take(MAX_FILE+1).read_to_end(&mut data).is_ok() {
                    if let Ok(v)=serde_json::from_slice::<serde_json::Value>(&data) {
                        if v.get("error").and_then(|v|v.as_str())==Some("invalid_grant") {
                            return Err(AuthError::ConsentRequired)
                        }
                    }
                }
                return Err(AuthError::Rejected)
            }
            Err(ureq::Error::Status(429|500..=599,_))=>return Err(AuthError::Unavailable),
            Err(ureq::Error::Status(_,_))=>return Err(AuthError::Rejected),
            Err(_)=>return Err(AuthError::Unavailable)
        };
        let mut data=Vec::new();
        response.into_reader().take(MAX_FILE+1).read_to_end(&mut data).map_err(|_|AuthError::Unavailable)?;
        if data.len() as u64 > MAX_FILE { return Err(AuthError::Rejected) }
        serde_json::from_slice(&data).map_err(|_|AuthError::Rejected)
    }
}
fn euid()->u32 { unsafe { libc::geteuid() } }
pub(crate) fn valid_scope(s:&str)->bool { s.split_ascii_whitespace().collect::<Vec<_>>()==vec![DOCS_SCOPE] }
pub(crate) fn valid_secret(s:&str)->bool { !s.is_empty() && s.len()<=8192 && !s.chars().any(char::is_control) }
fn private_dir(dir:&Path)->Result<()> {
    let md=fs::symlink_metadata(dir).map_err(|_|AuthError::InvalidStorage)?;
    if !md.is_dir() || md.uid()!=euid() || md.permissions().mode()&0o7777 !=0o700
       || fs::canonicalize(dir).map_err(|_|AuthError::InvalidStorage)?!=dir {
        return Err(AuthError::InvalidStorage)
    }
    Ok(())
}
fn private_read(dir:&Path, name:&str)->Result<Vec<u8>> {
    private_dir(dir)?;
    let path=dir.join(name);
    let before=fs::symlink_metadata(&path).map_err(|_|AuthError::InvalidStorage)?;
    if !before.is_file() || before.uid()!=euid() || before.permissions().mode()&0o7777!=0o600 ||
       before.nlink()!=1 || before.len()>MAX_FILE { return Err(AuthError::InvalidStorage) }
    // Nonblocking prevents hanging if a checked path is exchanged with a FIFO.
    let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(&path).map_err(|_|AuthError::InvalidStorage)?;
    let md=f.metadata().map_err(|_|AuthError::InvalidStorage)?;
    if !md.is_file() || md.uid()!=euid() || md.permissions().mode()&0o7777!=0o600 ||
       md.nlink()!=1 || md.ino()!=before.ino() || md.dev()!=before.dev() || md.len()>MAX_FILE {
        return Err(AuthError::InvalidStorage)
    }
    let mut data=Vec::new();
    (&mut f).take(MAX_FILE+1).read_to_end(&mut data).map_err(|_|AuthError::InvalidStorage)?;
    let after=f.metadata().map_err(|_|AuthError::InvalidStorage)?;let current=fs::symlink_metadata(&path).map_err(|_|AuthError::InvalidStorage)?;
    let identity=|m:&fs::Metadata|(m.dev(),m.ino(),m.len(),m.mode(),m.uid(),m.gid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    if data.len() as u64!=md.len()||data.len() as u64>MAX_FILE||identity(&before)!=identity(&md)||identity(&md)!=identity(&after)||identity(&after)!=identity(&current){return Err(AuthError::InvalidStorage)}
    Ok(data)
}
const REFRESH_LOCK_WAIT:Duration=Duration::from_secs(30);
struct RefreshLock(File);
impl Drop for RefreshLock{fn drop(&mut self){unsafe{libc::flock(self.0.as_raw_fd(),libc::LOCK_UN);}}}
fn refresh_lock(dir:&Path,wait:Duration)->Result<RefreshLock>{
    private_dir(dir)?;
    let path=dir.join(".oauth-refresh.lock");
    let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&path).map_err(|_|AuthError::InvalidStorage)?;
    let fd=f.metadata().map_err(|_|AuthError::InvalidStorage)?;
    let validate=||->Result<()>{
        private_dir(dir)?;let p=fs::symlink_metadata(&path).map_err(|_|AuthError::InvalidStorage)?;
        if !p.is_file()||p.uid()!=euid()||p.nlink()!=1||p.mode()&0o7777!=0o600||(p.dev(),p.ino())!=(fd.dev(),fd.ino()){return Err(AuthError::InvalidStorage)}
        Ok(())
    };
    validate()?;let until=Instant::now()+wait;
    loop{
        if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0{let guard=RefreshLock(f);validate()?;return Ok(guard)}
        let err=std::io::Error::last_os_error();
        if err.kind()!=std::io::ErrorKind::WouldBlock&&err.kind()!=std::io::ErrorKind::Interrupted{return Err(AuthError::Storage)}
        if Instant::now()>=until{return Err(AuthError::Unavailable)}
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn sha(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
fn sync_dir(dir:&Path)->Result<()>{File::open(dir).and_then(|f|f.sync_all()).map_err(|_|AuthError::Storage)}
fn decode_credential(raw:&[u8])->Result<Credential>{
    let c:Credential=serde_json::from_slice(raw).map_err(|_|AuthError::InvalidCredential)?;
    if !valid_secret(&c.refresh_token){return Err(AuthError::InvalidCredential)}
    if !valid_scope(&c.scope){return Err(AuthError::Scope)}Ok(c)
}
fn read_config(dir:&Path)->Result<(OAuthConfig,Vec<u8>)>{
    let raw=private_read(dir,"oauth-desktop.json")?;
    let Desktop{installed:c}=serde_json::from_slice(&raw).map_err(|_|AuthError::InvalidConfig)?;
    if c.token_uri!=TOKEN_URL||!valid_secret(&c.client_id)||!valid_secret(&c.client_secret){return Err(AuthError::InvalidConfig)}
    Ok((c,raw))
}
const PENDING:&str=".oauth-refresh.pending";
const COMMIT:&str=".oauth-refresh.commit";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotation{old_sha:String,config_sha:String,new_credential:Credential}
fn optional_private(dir:&Path,name:&str)->Result<Option<Vec<u8>>>{
    match fs::symlink_metadata(dir.join(name)){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),Ok(_)=>private_read(dir,name).map(Some),_=>Err(AuthError::InvalidStorage)}
}
fn write_private_new(dir:&Path,name:&str,data:&[u8])->Result<()>{
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(dir.join(name)).map_err(|_|AuthError::Storage)?;
    file.write_all(data).and_then(|_|file.sync_all()).map_err(|_|AuthError::Storage)?;
    sync_dir(dir)
}
/// Called only with the shared lock held. An interrupted rotation may be
/// completed only when the original exact credential and desktop client
/// bytes still match, or when the exact new credential is already installed.
/// Never discard a conflicting/partially-written journal or request consent.
fn recover_rotation(dir:&Path,config_raw:&[u8])->Result<()>{
    let Some(raw)=optional_private(dir,PENDING)? else {
        if optional_private(dir,COMMIT)?.is_some(){return Err(AuthError::Storage)}return Ok(())
    };
    let p:Rotation=serde_json::from_slice(&raw).map_err(|_|AuthError::Storage)?;
    if p.config_sha!=sha(config_raw)||p.old_sha.len()!=64||!valid_secret(&p.new_credential.refresh_token)||!valid_scope(&p.new_credential.scope){return Err(AuthError::Storage)}
    let new=serde_json::to_vec(&p.new_credential).map_err(|_|AuthError::Storage)?;
    let current=private_read(dir,"oauth-refresh.json")?;decode_credential(&current)?;
    if current!=new&&sha(&current)!=p.old_sha{return Err(AuthError::Storage)}
    let staged=optional_private(dir,COMMIT)?;
    if staged.as_ref().is_some_and(|v|v!=&new){return Err(AuthError::Storage)}
    if current!=new{
        if staged.is_none(){write_private_new(dir,COMMIT,&new)?;}
        if private_read(dir,"oauth-refresh.json")?!=current||private_read(dir,"oauth-desktop.json")?!=config_raw{return Err(AuthError::Storage)}
        fs::rename(dir.join(COMMIT),dir.join("oauth-refresh.json")).map_err(|_|AuthError::Storage)?;
        sync_dir(dir)?;
    }else if staged.is_some(){fs::remove_file(dir.join(COMMIT)).map_err(|_|AuthError::Storage)?;sync_dir(dir)?;}
    if private_read(dir,"oauth-refresh.json")?!=new{return Err(AuthError::Storage)}
    fs::remove_file(dir.join(PENDING)).map_err(|_|AuthError::Storage)?;sync_dir(dir)
}
fn save_credential(dir:&Path, credential:&Credential,expected_old:&[u8],config_raw:&[u8])->Result<()>{
    if private_read(dir,"oauth-refresh.json")?!=expected_old||private_read(dir,"oauth-desktop.json")?!=config_raw||
       optional_private(dir,PENDING)?.is_some()||optional_private(dir,COMMIT)?.is_some(){return Err(AuthError::Storage)}
    let record=Rotation{old_sha:sha(expected_old),config_sha:sha(config_raw),new_credential:Credential{refresh_token:credential.refresh_token.clone(),scope:credential.scope.clone()}};
    let raw=serde_json::to_vec(&record).map_err(|_|AuthError::Storage)?;
    write_private_new(dir,PENDING,&raw)?;
    recover_rotation(dir,config_raw)
}
// Bootstrap shares the same private staging-file checks as the refresh provider.
pub(crate) fn bootstrap_config(dir:&Path)->Result<OAuthConfig> {
    validate_dir_name(dir)?;
    private_dir(dir)?;
    match fs::symlink_metadata(dir.join("oauth-refresh.json")) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => (),
        _ => return Err(AuthError::InvalidStorage),
    }
    let Desktop {installed:config}=serde_json::from_slice(&private_read(dir,"oauth-desktop.json")?).map_err(|_|AuthError::InvalidConfig)?;
    if config.token_uri!=TOKEN_URL || !valid_secret(&config.client_id) || !valid_secret(&config.client_secret) {
        return Err(AuthError::InvalidConfig)
    }
    Ok(config)
}
pub(crate) fn bootstrap_save(dir:&Path, refresh:String, scope:String)->Result<()> {
    if !valid_secret(&refresh) || !valid_scope(&scope) { return Err(AuthError::InvalidCredential) }
    let _guard=refresh_lock(dir,REFRESH_LOCK_WAIT)?;
    bootstrap_config(dir)?;
    if optional_private(dir,PENDING)?.is_some()||optional_private(dir,COMMIT)?.is_some(){return Err(AuthError::Storage)}
    let tmp=dir.join(format!(".oauth-bootstrap.{}.tmp",std::process::id()));
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|_|AuthError::Storage)?;
    let result=(||{
        let data=serde_json::to_vec(&Credential{refresh_token:refresh,scope}).map_err(|_|AuthError::Storage)?;
        file.write_all(&data).and_then(|_|file.sync_all()).map_err(|_|AuthError::Storage)?;
        // Hard link, not rename: destination existence is an atomic refusal.
        fs::hard_link(&tmp,dir.join("oauth-refresh.json")).map_err(|_|AuthError::Storage)?;
        fs::remove_file(&tmp).map_err(|_|AuthError::Storage)?;
        File::open(dir).and_then(|d|d.sync_all()).map_err(|_|AuthError::Storage)?;
        Ok(())
    })();
    if result.is_err() { let _=fs::remove_file(&tmp); }
    result
}
pub struct AuthProvider<T> {
    dir: PathBuf, config: OAuthConfig, credential: Credential, transport:T,
    access:Option<(String,Instant)>,
}
impl<T:RefreshTransport> AuthProvider<T> {
    /// Creates only an explicit empty owner-owned staging directory. Paths must
    /// be absolute, normalized and basename rust-stage-*; no legacy default.
    pub fn prepare(dir:&Path)->Result<()> {
        validate_dir_name(dir)?;
        let parent=dir.parent().ok_or(AuthError::InvalidStorage)?;
        if fs::canonicalize(parent).map_err(|_|AuthError::InvalidStorage)? != parent { return Err(AuthError::InvalidStorage); }
        let mut builder=fs::DirBuilder::new(); builder.mode(0o700);
        match builder.create(dir) {
            Ok(())=>(), Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>(),
            Err(_)=>return Err(AuthError::InvalidStorage)
        }
        private_dir(dir)
    }
    pub fn open(dir:&Path,transport:T)->Result<Self> {
        validate_dir_name(dir)?;
        let _guard=refresh_lock(dir,REFRESH_LOCK_WAIT)?;
        let(config,config_raw)=read_config(dir)?;recover_rotation(dir,&config_raw)?;
        let credential=decode_credential(&private_read(dir,"oauth-refresh.json")?)?;
        Ok(Self {dir:dir.to_owned(),config,credential,transport,access:None})
    }
    pub fn invalidate(&mut self) { self.access=None; }
    pub fn access_token(&mut self)->Result<&str> {
        let refresh=self.access.as_ref().is_none_or(|(_,expiry)|*expiry<=Instant::now());
        if refresh {
            let _guard=refresh_lock(&self.dir,REFRESH_LOCK_WAIT)?;
            let(config,config_raw)=read_config(&self.dir)?;
            if config!=self.config{return Err(AuthError::InvalidConfig)}
            recover_rotation(&self.dir,&config_raw)?;
            let old=private_read(&self.dir,"oauth-refresh.json")?;
            self.credential=decode_credential(&old)?;
            let reply=self.transport.refresh(&self.config,&self.credential.refresh_token)?;
            let mut expected_after=old.clone();
            if !reply.token_type.eq_ignore_ascii_case("bearer") || !valid_secret(&reply.access_token) || reply.expires_in==0 || reply.expires_in>86400 { return Err(AuthError::Rejected) }
            if reply.scope.as_deref().is_some_and(|s|!valid_scope(s)) { return Err(AuthError::Scope) }
            if let Some(new)=reply.refresh_token {
                if !valid_secret(&new) { return Err(AuthError::InvalidCredential) }
                if new!=self.credential.refresh_token {
                    let credential=Credential{refresh_token:new,scope:DOCS_SCOPE.to_owned()};
                    save_credential(&self.dir,&credential,&old,&config_raw)?;
                    expected_after=serde_json::to_vec(&credential).map_err(|_|AuthError::Storage)?;
                    self.credential=credential;
                }
            }
            // A non-rotating reply may not overwrite a newer credential or
            // silently accept a changed client outside this cooperating lock.
            if private_read(&self.dir,"oauth-desktop.json")?!=config_raw{return Err(AuthError::InvalidConfig)}
            if private_read(&self.dir,"oauth-refresh.json")?!=expected_after{return Err(AuthError::Storage)}
            // Do not keep a token beyond its actual validity; renew early.
            let lifetime=reply.expires_in.saturating_sub(60).max(1);
            self.access=Some((reply.access_token,Instant::now()+Duration::from_secs(lifetime)));
        }
        Ok(self.access.as_ref().ok_or(AuthError::Unavailable)?.0.as_str())
    }
}
fn validate_dir_name(dir:&Path)->Result<()> {
    if !dir.is_absolute() || !dir.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("rust-stage-")) ||
       dir.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)) {
        return Err(AuthError::InvalidStorage)
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Drop for Fixture { fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); } }
    fn fixture()->Fixture {
        let p=PathBuf::from(format!("/tmp/rust-stage-auth-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)));
        AuthProvider::<Mock>::prepare(&p).unwrap();
        write(&p,"oauth-desktop.json",r#"{"installed":{"client_id":"synthetic-id","client_secret":"synthetic-secret","token_uri":"https://oauth2.googleapis.com/token"}}"#);
        write(&p,"oauth-refresh.json",&format!(r#"{{"refresh_token":"synthetic-refresh","scope":"{}"}}"#,DOCS_SCOPE));
        Fixture(p)
    }
    fn write(p:&Path,name:&str,data:&str) {
        let path=p.join(name);
        let mut f=OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(path).unwrap();
        f.write_all(data.as_bytes()).unwrap();
    }
    struct Mock{calls:usize, scope:Option<String>, error:Option<AuthError>, rotate:bool}
    impl Default for Mock{fn default()->Self{Self{calls:0,scope:Some(DOCS_SCOPE.to_owned()),error:None,rotate:false}}}
    impl RefreshTransport for Mock {
        fn refresh(&mut self,_:&OAuthConfig,_:&str)->Result<TokenReply>{
            self.calls+=1;
            if let Some(e)=self.error.take(){return Err(e)}
            Ok(TokenReply{access_token:"synthetic-access".to_owned(),expires_in:3600,token_type:"Bearer".to_owned(),
              scope:self.scope.clone(),refresh_token:self.rotate.then(||"synthetic-rotated".to_owned())})
        }
    }
    #[test] fn caches_and_invalidates(){let f=fixture();let mut p=AuthProvider::open(&f.0,Mock::default()).unwrap();
      assert_eq!(p.access_token().unwrap(),"synthetic-access");p.access_token().unwrap();assert_eq!(p.transport.calls,1);
      p.invalidate();p.access_token().unwrap();assert_eq!(p.transport.calls,2);}
    #[test] fn rotation_is_private_and_durable(){let f=fixture();let mut p=AuthProvider::open(&f.0,Mock{rotate:true,..Default::default()}).unwrap();
      p.access_token().unwrap();assert_eq!(p.credential.refresh_token,"synthetic-rotated");
      let q=AuthProvider::open(&f.0,Mock::default()).unwrap();assert_eq!(q.credential.refresh_token,"synthetic-rotated");
      assert_eq!(fs::metadata(f.0.join("oauth-refresh.json")).unwrap().mode()&0o777,0o600);}
    #[test] fn shared_refresh_reloads_rotated_token_before_second_network_call(){
      use std::sync::{Arc,Mutex,Barrier};
      struct Inspect(Arc<Mutex<Vec<String>>>);
      impl RefreshTransport for Inspect{
        fn refresh(&mut self,_:&OAuthConfig,token:&str)->Result<TokenReply>{
          self.0.lock().unwrap().push(token.into());std::thread::sleep(Duration::from_millis(40));
          Ok(TokenReply{access_token:"synthetic-access".into(),expires_in:3600,token_type:"Bearer".into(),scope:Some(DOCS_SCOPE.into()),refresh_token:(token=="synthetic-refresh").then(||"synthetic-rotated".into())})
        }
      }
      let f=fixture();let log=Arc::new(Mutex::new(Vec::new()));let barrier=Arc::new(Barrier::new(2));
      let mut p=AuthProvider::open(&f.0,Inspect(log.clone())).unwrap();let mut q=AuthProvider::open(&f.0,Inspect(log.clone())).unwrap();
      let a=barrier.clone();let t=std::thread::spawn(move||{a.wait();assert!(p.access_token().is_ok());});
      barrier.wait();assert!(q.access_token().is_ok());t.join().unwrap();
      assert_eq!(log.lock().unwrap().as_slice(),["synthetic-refresh","synthetic-rotated"]);
    }
    #[test] fn bounded_refresh_lock_refuses_busy_and_symlink(){
      let f=fixture();let guard=refresh_lock(&f.0,Duration::ZERO).unwrap();let start=Instant::now();
      assert!(matches!(refresh_lock(&f.0,Duration::from_millis(20)),Err(AuthError::Unavailable)));assert!(start.elapsed()<Duration::from_secs(1));drop(guard);
      assert!(refresh_lock(&f.0,Duration::ZERO).is_ok());let p=f.0.join(".oauth-refresh.lock");fs::remove_file(&p).unwrap();std::os::unix::fs::symlink(f.0.join("oauth-desktop.json"),p).unwrap();
      assert!(matches!(refresh_lock(&f.0,Duration::ZERO),Err(AuthError::InvalidStorage)));
    }
    fn pending_fixture(f:&Fixture)->(Vec<u8>,Vec<u8>){
      let old=private_read(&f.0,"oauth-refresh.json").unwrap();let config=private_read(&f.0,"oauth-desktop.json").unwrap();
      let c=Credential{refresh_token:"synthetic-rotated".into(),scope:DOCS_SCOPE.into()};
      let record=Rotation{old_sha:sha(&old),config_sha:sha(&config),new_credential:Credential{refresh_token:c.refresh_token.clone(),scope:c.scope.clone()}};
      let raw=serde_json::to_vec(&record).unwrap();let new=serde_json::to_vec(&c).unwrap();(raw,new)
    }
    #[test] fn interrupted_rotation_recovers_before_and_after_rename(){
      for already_installed in [false,true]{
        let f=fixture();let(raw,new)=pending_fixture(&f);let guard=refresh_lock(&f.0,Duration::ZERO).unwrap();
        write_private_new(&f.0,PENDING,&raw).unwrap();write_private_new(&f.0,COMMIT,&new).unwrap();
        if already_installed{fs::rename(f.0.join(COMMIT),f.0.join("oauth-refresh.json")).unwrap();sync_dir(&f.0).unwrap()}
        drop(guard);let p=AuthProvider::open(&f.0,Mock::default()).unwrap();
        assert_eq!(p.credential.refresh_token,"synthetic-rotated");assert_eq!(private_read(&f.0,"oauth-refresh.json").unwrap(),new);
        assert!(optional_private(&f.0,PENDING).unwrap().is_none());assert!(optional_private(&f.0,COMMIT).unwrap().is_none());
      }
    }
    #[test] fn conflicting_rotation_journal_preserved_and_never_replayed(){
      let f=fixture();let(raw,_)=pending_fixture(&f);write_private_new(&f.0,PENDING,&raw).unwrap();
      let changed=format!(r#"{{"refresh_token":"other-owner-material","scope":"{}"}}"#,DOCS_SCOPE);write(&f.0,"oauth-refresh.json",&changed);
      assert!(matches!(AuthProvider::open(&f.0,Mock::default()),Err(AuthError::Storage)));
      assert_eq!(private_read(&f.0,"oauth-refresh.json").unwrap(),changed.as_bytes());assert_eq!(private_read(&f.0,PENDING).unwrap(),raw);
    }
    #[test] fn rejects_scope_expansion(){let f=fixture();let mut p=AuthProvider::open(&f.0,Mock{scope:Some(format!("{} https://www.googleapis.com/auth/drive",DOCS_SCOPE)),..Default::default()}).unwrap();
      assert_eq!(p.access_token(),Err(AuthError::Scope));assert!(p.access.is_none());}
    #[test] fn invalid_grant_requires_consent(){let f=fixture();let mut p=AuthProvider::open(&f.0,Mock{error:Some(AuthError::ConsentRequired),..Default::default()}).unwrap();
      assert_eq!(p.access_token(),Err(AuthError::ConsentRequired));}
    #[test] fn rejects_symlink_and_world_read(){let f=fixture();let p=f.0.join("oauth-refresh.json");
      fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();assert!(AuthProvider::open(&f.0,Mock::default()).is_err());
      fs::remove_file(&p).unwrap();std::os::unix::fs::symlink(f.0.join("oauth-desktop.json"),p).unwrap();assert!(AuthProvider::open(&f.0,Mock::default()).is_err());}
    #[test] fn rejects_wrong_endpoint(){let f=fixture();write(&f.0,"oauth-desktop.json",r#"{"installed":{"client_id":"synthetic-id","client_secret":"synthetic-secret","token_uri":"https://example.invalid/token"}}"#);
      assert!(matches!(AuthProvider::open(&f.0,Mock::default()),Err(AuthError::InvalidConfig)));}
    #[test] fn refuses_non_staging_root(){assert_eq!(AuthProvider::<Mock>::prepare(Path::new("/tmp/non-stage")),Err(AuthError::InvalidStorage));}
}
