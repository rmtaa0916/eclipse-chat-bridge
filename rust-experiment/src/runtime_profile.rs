//! Opt-in local reviewed installed-runtime profile. No installer, discovery,
//! credential inheritance or document dispatch. The existing approved script
//! runner's strict environment is unchanged. This is not an OS sandbox.
use crate::protocol::valid_id;
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{
    ffi::CString,fs::{self,File,OpenOptions},io::{self,Read,Write},
    os::unix::{ffi::OsStrExt,fs::{DirBuilderExt,FileExt,MetadataExt,OpenOptionsExt,PermissionsExt},
        io::{AsRawFd,FromRawFd},process::{CommandExt,ExitStatusExt}},
    path::{Path,PathBuf},process::{Command,Stdio,Child},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};

#[path="profile_timestamp_rebind.rs"] pub mod profile_timestamp_rebind;

const VERSION:u32=1;
const MAX_TOOLS:usize=64;
const MAX_PATHS:usize=32;
const MAX_BINARY:u64=512*1024*1024;
const MAX_SCRIPT_PROFILE_BYTES:u64=4*1024*1024*1024;
const MAX_PROFILE:usize=128*1024;
const MAX_GRANTS:i64=128;
const MAX_TTL:u64=900;
const MAX_OUTPUT:usize=24_000;
const HARD_OUTPUT:usize=1_000_000;
const DB:&str="runtime-grants.sqlite";
const MARKER:&str="rust-installed-runtime-stage-v1";

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error {InvalidProfile,UnsafePath,Changed,UnsupportedKernel,Storage,UnsafeState,
    WrongDocument,InvalidRequest,MissingApproval,GrantMismatch,Expired,Consumed,Uncertain,Capacity}
pub type Result<T>=std::result::Result<T,Error>;
impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Storage}}
fn owner()->u32{unsafe{libc::geteuid()}}
pub fn unix_now()->Result<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|Error::Storage)}
fn sha(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn valid_hash(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn valid_doc(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn alias_ok(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'||b==b'.')}
fn reviewed_path(path:&Path)->bool{
    let Some(text)=path.to_str()else{return false};
    path.is_absolute()&&text.len()<=4096&&!text.contains(':')&&!text.chars().any(char::is_control)
        &&text.split('/').all(|c|c!="."&&c!=".."&&!matches!(c.to_ascii_lowercase().as_str(),
            ".ssh"|".gnupg"|".aws"|".kube"|".env"|"credentials.json"|"token.json"|".clasprc.json"))
}
/// Both lexical path (important for virtualenv and package launchers) and exact
/// expected canonical target must be supplied by the trusted local reviewer.
#[derive(Clone,Debug)]
pub struct ReviewedPath {pub path:PathBuf,pub canonical:PathBuf}
#[derive(Clone,Debug)]
pub struct ReviewedTool {pub alias:String,pub executable:ReviewedPath}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Identity{
    dev:u64,ino:u64,len:u64,mode:u32,uid:u32,nlink:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64,
}
impl Identity{fn from(m:&fs::Metadata)->Self{
    Self{dev:m.dev(),ino:m.ino(),len:m.len(),mode:m.mode(),uid:m.uid(),nlink:m.nlink(),
        mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()}
}}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct BoundPath{path:PathBuf,canonical:PathBuf,identity:Identity}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct BoundTool{alias:String,file:BoundPath,sha256:String}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct BoundVenv {root:BoundPath,config:BoundPath,config_sha256:String}
/// Explicit, freshly created private directory anchor. Only ownership, mode
/// and inode are bound here; approved probes may create harmless cache files
/// inside the initially empty directory. No real HOME is adopted.
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct IsolatedDir {path:PathBuf,dev:u64,ino:u64,uid:u32,mode:u32}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct IsolatedHome {home:IsolatedDir,xdg:IsolatedDir}
fn isolated_dir(path:&Path,require_empty:bool)->Result<IsolatedDir>{
    if path.canonicalize().map_err(|_|Error::UnsafeState)?!=path{return Err(Error::UnsafeState)}
    let fd=pin_absolute(path,true)?;
    let md=fd.metadata().map_err(|_|Error::UnsafeState)?;
    if !md.is_dir()||md.uid()!=owner()||md.mode()&0o777!=0o700{return Err(Error::UnsafeState)}
    if require_empty&&fs::read_dir(format!("/proc/self/fd/{}",fd.as_raw_fd())).map_err(|_|Error::UnsafeState)?.next().is_some(){
        return Err(Error::UnsafeState)
    }
    Ok(IsolatedDir{path:path.to_owned(),dev:md.dev(),ino:md.ino(),uid:md.uid(),mode:md.mode()})
}


/// No arbitrary environment map is accepted. PATH and optional PYTHONPATH are
/// explicit locally reviewed directories; VIRTUAL_ENV is derived from an
/// explicitly reviewed existing venv root and its exact pyvenv.cfg identity.
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    version:u32,id:String,path:Vec<BoundPath>,pythonpath:Vec<BoundPath>,venv:Option<BoundVenv>,tools:Vec<BoundTool>,
    // Omit None so previously digested strict/default profiles are byte-identical.
    #[serde(default,skip_serializing_if="Option::is_none")]
    isolated_home:Option<IsolatedHome>,
    // Authenticated in-memory effective identity. Never serialized and never
    // changes the existing logical profile digest or approval binding.
    #[serde(skip)]
    effective_timestamp_rebind:Option<profile_timestamp_rebind::EffectivePath>,
}
/// Bounded verification report safe to record with an approved script receipt.
/// No local executable paths or environment values are exposed.
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
pub struct ProfileVerification {pub unique_executables:usize,pub bytes_hashed:u64,pub elapsed_ms:u64}
#[repr(C)]struct OpenHow {flags:u64,mode:u64,resolve:u64}
fn open_profile_absolute(path:&Path,flags:i32)->Result<File>{
    if !reviewed_path(path){return Err(Error::UnsafePath)}
    let root=File::open("/").map_err(|_|Error::UnsafePath)?;
    let rel=path.strip_prefix("/").map_err(|_|Error::UnsafePath)?;
    if rel.as_os_str().is_empty(){return Err(Error::UnsafePath)}
    let path=CString::new(rel.as_os_str().as_bytes()).map_err(|_|Error::UnsafePath)?;
    let how=OpenHow{flags:(flags|libc::O_CLOEXEC) as u64,mode:0,resolve:0x02|0x04|0x08};
    let raw=unsafe{libc::syscall(libc::SYS_openat2,root.as_raw_fd(),path.as_ptr(),&how,std::mem::size_of::<OpenHow>())};
    if raw<0{
        return Err(if matches!(io::Error::last_os_error().raw_os_error(),Some(libc::ENOSYS|libc::EINVAL)){Error::UnsupportedKernel}else{Error::UnsafePath})
    }
    Ok(unsafe{File::from_raw_fd(raw as i32)})
}
fn pin_absolute(path:&Path,directory:bool)->Result<File>{
    if directory{return open_profile_absolute(path,libc::O_PATH|libc::O_DIRECTORY)}
    // O_PATH preflight classifies the exact no-link candidate before opening
    // a readable descriptor. Never read FIFO/device/socket/directory bytes.
    let guard=open_profile_absolute(path,libc::O_PATH)?;
    let before=guard.metadata().map_err(|_|Error::UnsafePath)?;
    if !before.is_file()||!allowed_owner(&before)||before.mode()&0o6000!=0{return Err(Error::UnsafePath)}
    // Use the same descriptor kind for the persisted identity, hashing,
    // subsequent reopening and sealing. Avoid opening /proc/self/fd/N for
    // bytes/metadata (a separate path translation under PRoot).
    let fd=open_profile_absolute(path,libc::O_RDONLY|libc::O_NONBLOCK|libc::O_NOCTTY)?;
    let after=fd.metadata().map_err(|_|Error::UnsafePath)?;
    if !after.is_file()||!allowed_owner(&after)||after.mode()&0o6000!=0||
        (after.mode()&0o111!=0&&before.mode()&0o111==0){return Err(Error::UnsafePath)}
    // Compare the complete guard/readable identity. The durable identity
    // is taken from the authoritative readable descriptor. Never normalize
    // or ignore a changed mode (or other metadata). Existing local grants
    // with a genuinely different descriptor identity must be re-reviewed.
    check_identity("guard-readable",&Identity::from(&before),&Identity::from(&after))?;
    Ok(fd)
}
/// Exact identity checks remain fail-closed. Test-only field names expose
/// neither paths nor metadata values in the diagnostic exporter.
fn check_identity(stage:&str,expected:&Identity,actual:&Identity)->Result<()>{
    if expected==actual{return Ok(())}
    #[cfg(test)]{
        let mut fields=Vec::new();
        macro_rules! field{($($f:ident),*)=>{$(if expected.$f!=actual.$f{fields.push(stringify!($f));})*}}
        field!(dev,ino,len,mode,uid,nlink,mtime,mtime_ns,ctime,ctime_ns);
        eprintln!("error: profile identity mismatch {stage} fields={}",fields.join(","));
    }
    #[cfg(not(test))]let _=stage;
    Err(Error::Changed)
}
fn pinned_read(fd:&File,buffer:&mut[u8],offset:u64)->Result<usize>{
    loop{match fd.read_at(buffer,offset){Ok(n)=>return Ok(n),Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>{
        #[cfg(test)]eprintln!("error: profile pinned read refusal errno={:?}",e.raw_os_error());
        #[cfg(not(test))]let _=e;
        return Err(Error::Storage)
    }}}
}
fn allowed_owner(m:&fs::Metadata)->bool{(m.uid()==0||m.uid()==owner())&&m.mode()&0o022==0}
fn bound_pin(candidate:&ReviewedPath,directory:bool)->Result<(BoundPath,File)>{
    if !reviewed_path(&candidate.path)||!reviewed_path(&candidate.canonical)
        ||candidate.path.canonicalize().map_err(|_|Error::UnsafePath)?!=candidate.canonical{return Err(Error::UnsafePath)}
    let fd=pin_absolute(&candidate.canonical,directory)?;
    let md=fd.metadata().map_err(|_|Error::UnsafePath)?;
    if !allowed_owner(&md)||if directory{!md.is_dir()}else{!md.is_file()} {return Err(Error::UnsafePath)}
    Ok((BoundPath{path:candidate.path.clone(),canonical:candidate.canonical.clone(),identity:Identity::from(&md)},fd))
}
fn reopen(bound:&BoundPath,directory:bool)->Result<File>{
    let candidate=ReviewedPath{path:bound.path.clone(),canonical:bound.canonical.clone()};
    let (fresh,fd)=bound_pin(&candidate,directory)?;
    if fresh.path!=bound.path||fresh.canonical!=bound.canonical{return Err(Error::Changed)}
    check_identity("reopen",&bound.identity,&fresh.identity)?;
    Ok(fd)
}
fn hash_pinned(fd:&File,expected:&Identity,limit:u64)->Result<String>{
    if expected.len>limit{return Err(Error::Capacity)}
    check_identity("hash-before",expected,&Identity::from(&fd.metadata().map_err(|_|Error::UnsafePath)?))?;
    let mut hash=Sha256::new();let mut count=0u64;let mut buf=vec![0u8;1024*1024];
    loop{
        let n=pinned_read(fd,&mut buf,count)?;if n==0{break}
        count=count.checked_add(n as u64).ok_or(Error::Capacity)?;
        if count>limit{return Err(Error::Capacity)}
        hash.update(&buf[..n]);
    }
    if count!=expected.len{
        #[cfg(test)]eprintln!("error: profile hash length mismatch");
        return Err(Error::Changed)
    }
    check_identity("hash-after",expected,&Identity::from(&fd.metadata().map_err(|_|Error::Storage)?))?;
    Ok(format!("{:x}",hash.finalize()))
}
fn bind_dir(v:&ReviewedPath)->Result<BoundPath>{Ok(bound_pin(v,true)?.0)}
fn bind_dirs(values:&[ReviewedPath])->Result<Vec<BoundPath>>{
    if values.len()>MAX_PATHS{return Err(Error::Capacity)}
    let mut paths=Vec::new();let mut seen=std::collections::BTreeSet::new();
    for v in values{if !seen.insert(v.path.clone()){return Err(Error::InvalidProfile)}paths.push(bind_dir(v)?);}
    Ok(paths)
}
impl RuntimeProfile{
    /// Trusted local review only. No filesystem search or PATH discovery.
    pub fn review_local(id:&str,paths:&[ReviewedPath],pythonpath:&[ReviewedPath],venv:Option<&ReviewedPath>,tools:&[ReviewedTool])->Result<Self>{
        if !valid_id(id)||paths.is_empty()||tools.is_empty()||tools.len()>MAX_TOOLS{return Err(Error::InvalidProfile)}
        let path=bind_dirs(paths)?;let pythonpath=bind_dirs(pythonpath)?;
        let venv=if let Some(candidate)=venv{
            let root=bind_dir(candidate)?;
            let cfg=ReviewedPath{path:root.path.join("pyvenv.cfg"),canonical:root.canonical.join("pyvenv.cfg")};
            let (config,fd)=bound_pin(&cfg,false)?;
            let config_sha256=hash_pinned(&fd,&config.identity,64*1024)?;
            Some(BoundVenv{root,config,config_sha256})
        }else{None};
        let mut aliases=std::collections::BTreeSet::new();let mut reviewed=Vec::new();
        let mut hashed=std::collections::BTreeMap::<(u64,u64),(Identity,String)>::new();
        for t in tools{
            if !alias_ok(&t.alias)||!aliases.insert(t.alias.clone()){return Err(Error::InvalidProfile)}
            let (file,fd)=bound_pin(&t.executable,false)?;
            if file.identity.mode&0o111==0||file.identity.mode&0o6000!=0{return Err(Error::UnsafePath)}
            let key=(file.identity.dev,file.identity.ino);
            let sha256=if let Some((identity,digest))=hashed.get(&key){
                if identity!=&file.identity{return Err(Error::Changed)}digest.clone()
            }else{
                let digest=hash_pinned(&fd,&file.identity,MAX_BINARY)?;
                hashed.insert(key,(file.identity.clone(),digest.clone()));digest
            };
            reviewed.push(BoundTool{alias:t.alias.clone(),file,sha256});
        }
        let profile=Self{version:VERSION,id:id.into(),path,pythonpath,venv,tools:reviewed,isolated_home:None,effective_timestamp_rebind:None};
        profile.verify_identities()?;
        Ok(profile)
    }
    /// Owner-local successor candidate only. The prior serialized digest is
    /// checked without treating stale tool metadata as executable authority.
    /// Only the observed Gemini replacement and first PATH timestamp drift
    /// are permitted in this proposed successor; old grants remain untouched.
    pub fn prepare_exact_gemini_refresh(root:&Path,doc:&str)->Result<(Self,serde_json::Value)>{
        if !valid_doc(doc){return Err(Error::WrongDocument)}
        private_dir(root)?;
        let raw=read_private(&root.join("identity"),512)?;
        let mut lines=std::str::from_utf8(&raw).map_err(|_|Error::InvalidProfile)?.lines();
        if lines.next()!=Some(MARKER)||lines.next()!=Some(doc){return Err(Error::WrongDocument)}
        let old_digest=lines.next().ok_or(Error::InvalidProfile)?;
        if !valid_hash(old_digest)||lines.next().is_some(){return Err(Error::InvalidProfile)}
        let old:Self=serde_json::from_slice(&read_private(&root.join("profile.json"),MAX_PROFILE)?).map_err(|_|Error::InvalidProfile)?;
        if old.version!=VERSION||old.digest()?!=old_digest{return Err(Error::Changed)}
        let review=|p:&BoundPath|ReviewedPath{path:p.path.clone(),canonical:p.canonical.clone()};
        let paths=old.path.iter().map(review).collect::<Vec<_>>();
        let py=old.pythonpath.iter().map(review).collect::<Vec<_>>();
        let venv=old.venv.as_ref().map(|v|review(&v.root));
        let tools=old.tools.iter().map(|t|ReviewedTool{alias:t.alias.clone(),executable:review(&t.file)}).collect::<Vec<_>>();
        let mut fresh=Self::review_local(&old.id,&paths,&py,venv.as_ref(),&tools)?;
        fresh.isolated_home=old.isolated_home.clone();
        fresh.verify_identities()?;
        if fresh.pythonpath!=old.pythonpath||fresh.venv!=old.venv||fresh.path.len()!=old.path.len()||fresh.tools.len()!=old.tools.len(){return Err(Error::Changed)}
        let mut first_path_changed=false;
        for (i,(a,b)) in old.path.iter().zip(&fresh.path).enumerate(){
            if a==b{continue}
            let (x,y)=(&a.identity,&b.identity);
            if i!=0||a.path!=b.path||a.canonical!=b.canonical||(x.dev,x.ino,x.len,x.mode,x.uid,x.nlink)!=(y.dev,y.ino,y.len,y.mode,y.uid,y.nlink){return Err(Error::Changed)}
            first_path_changed=true;
        }
        let mut gemini=serde_json::Value::Null;
        for (a,b) in old.tools.iter().zip(&fresh.tools){
            if a==b{continue}
            let (x,y)=(&a.file.identity,&b.file.identity);
            if a.alias!="gemini"||b.alias!="gemini"||a.file.path!=b.file.path||a.file.canonical!=b.file.canonical||(x.dev,x.mode,x.uid,x.nlink)!=(y.dev,y.mode,y.uid,y.nlink){return Err(Error::Changed)}
            gemini=serde_json::json!({"alias":"gemini","path":a.file.path,"canonical":a.file.canonical,"prior_sha256":a.sha256,"candidate_sha256":b.sha256,"prior_identity":x,"candidate_identity":y});
        }
        let new_digest=fresh.digest()?;
        let report=serde_json::json!({"prior_profile_digest":old_digest,"candidate_profile_digest":new_digest,"same_reviewed_tool_aliases":true,"first_path_timestamp_changed":first_path_changed,"first_path":old.path.first().map(|p|&p.path),"gemini_change":gemini});
        Ok((fresh,report))
    }
    /// Opt in to explicit freshly created empty private HOME and config
    /// directories, for separately authorized version-only trial tools.
    /// Default profiles retain env_clear without HOME/XDG inheritance.
    pub fn with_isolated_home(mut self,home:&Path,xdg_config:&Path)->Result<Self>{
        if self.isolated_home.is_some()||home==xdg_config||home.starts_with(xdg_config)||xdg_config.starts_with(home){
            return Err(Error::UnsafeState)
        }
        self.isolated_home=Some(IsolatedHome{home:isolated_dir(home,true)?,xdg:isolated_dir(xdg_config,true)?});
        self.verify_identities()?;
        Ok(self)
    }
    pub fn digest(&self)->Result<String>{
        let serialized=serde_json::to_vec(self).map_err(|_|Error::Storage)?;
        if serialized.len()>MAX_PROFILE{return Err(Error::Capacity)}
        Ok(sha(&serialized))
    }
    // Diagnostic only: an otherwise exact profile may be unavailable because
    // a reviewed PATH directory changed only timestamps. This clone never
    // leaves this method, creates no grant and cannot be used for execution.
    fn path_timestamp_drift_only(&self)->Result<bool>{
        let mut probe=self.clone();
        let mut changed=false;
        for (index,(old,slot)) in self.path.iter().zip(&mut probe.path).enumerate(){
            let fresh=bind_dir(&ReviewedPath{path:old.path.clone(),canonical:old.canonical.clone()})?;
            if &fresh==old{continue}
            let (a,b)=(&old.identity,&fresh.identity);
            let ordinary=(a.dev,a.ino,a.len,a.mode,a.uid,a.nlink)==(b.dev,b.ino,b.len,b.mode,b.uid,b.nlink);
            let local_bin_hold=index==3 && old.path==Path::new("/root/.local/bin") && old.canonical==old.path &&
                profile_timestamp_rebind::same_local_bin_directory(a,b);
            if old.path!=fresh.path||old.canonical!=fresh.canonical||!(ordinary||local_bin_hold){
                return Err(Error::Changed)
            }
            *slot=fresh;changed=true;
        }
        if changed{probe.verify_identities()?;}
        Ok(changed)
    }

    pub fn verify_identities(&self)->Result<()>{
        if self.version!=VERSION||!valid_id(&self.id)||self.path.is_empty()||self.path.len()>MAX_PATHS
            ||self.pythonpath.len()>MAX_PATHS||self.tools.is_empty()||self.tools.len()>MAX_TOOLS{return Err(Error::InvalidProfile)}
        if let Some(home)=&self.isolated_home{
            if home.home.path==home.xdg.path||home.home.path.starts_with(&home.xdg.path)||home.xdg.path.starts_with(&home.home.path)
                ||isolated_dir(&home.home.path,false)?!=home.home||isolated_dir(&home.xdg.path,false)?!=home.xdg {
                return Err(Error::Changed)
            }
        }
        let mut aliases=std::collections::BTreeSet::new();
        let mut seen=std::collections::BTreeSet::new();
        for (index,path) in self.path.iter().enumerate(){
            if !seen.insert(&path.path){return Err(Error::InvalidProfile)}
            let bound=if index==3{match &self.effective_timestamp_rebind{
                Some(e)=>e.select(self,index,path)?,None=>path
            }}else{path};
            reopen(bound,true)?;
        }
        let mut seen=std::collections::BTreeSet::new();
        for path in &self.pythonpath{if !seen.insert(&path.path){return Err(Error::InvalidProfile)}reopen(path,true)?;}
        if let Some(v)=&self.venv{
            reopen(&v.root,true)?;
            if v.config.path!=v.root.path.join("pyvenv.cfg")||v.config.canonical!=v.root.canonical.join("pyvenv.cfg"){
                return Err(Error::InvalidProfile)
            }
            let fd=reopen(&v.config,false)?;
            if hash_pinned(&fd,&v.config.identity,64*1024)?!=v.config_sha256{return Err(Error::Changed)}
        }
        for t in &self.tools{
            if !alias_ok(&t.alias)||!aliases.insert(&t.alias)||!valid_hash(&t.sha256)
                ||t.file.identity.mode&0o111==0||t.file.identity.mode&0o6000!=0{return Err(Error::InvalidProfile)}
            reopen(&t.file,false)?;
        }
        Ok(())
    }
    /// A script may call any of the explicitly reviewed tools. Verify every
    /// distinct executable identity/hash once per independent approval or
    /// execution, not merely metadata or a previously cached digest. Duplicate
    /// lexical aliases are independently resolved and checked, then hashed once
    /// if they still refer to the exact same inode/identity. Serial streaming
    /// is intentionally bounded to avoid CPU/memory spikes on a tablet.
    pub fn verify_script_tools(&self)->Result<ProfileVerification>{
        let start=Instant::now();
        self.verify_identities()?;
        let mut hashed=std::collections::BTreeMap::<(u64,u64),(Identity,String)>::new();
        let mut bytes=0u64;
        for tool in &self.tools{
            let pin=reopen(&tool.file,false)?;
            let key=(tool.file.identity.dev,tool.file.identity.ino);
            if let Some((identity,digest))=hashed.get(&key){
                if identity!=&tool.file.identity||digest!=&tool.sha256{return Err(Error::Changed)}
                continue
            }
            bytes=bytes.checked_add(tool.file.identity.len).ok_or(Error::Capacity)?;
            if bytes>MAX_SCRIPT_PROFILE_BYTES{return Err(Error::Capacity)}
            let digest=hash_pinned(&pin,&tool.file.identity,MAX_BINARY)?;
            if digest!=tool.sha256{return Err(Error::Changed)}
            hashed.insert(key,(tool.file.identity.clone(),digest));
        }
        // Catch identity changes to an earlier entry during a long full-set scan.
        self.verify_identities()?;
        Ok(ProfileVerification{unique_executables:hashed.len(),bytes_hashed:bytes,
            elapsed_ms:start.elapsed().as_millis().min(u64::MAX as u128) as u64})
    }
    fn tool_pin(&self,alias:&str)->Result<(&BoundTool,File)>{
        self.verify_identities()?;
        let t=self.tools.iter().find(|t|t.alias==alias).ok_or(Error::InvalidRequest)?;
        let pin=reopen(&t.file,false)?;
        if hash_pinned(&pin,&t.file.identity,MAX_BINARY)?!=t.sha256{return Err(Error::Changed)}
        Ok((t,pin))
    }
    pub(crate) fn apply_env(&self,cmd:&mut Command)->Result<()>{
        let join=|items:&[BoundPath]|std::env::join_paths(items.iter().map(|p|&p.path)).map_err(|_|Error::InvalidProfile);
        cmd.env_clear().env("PATH",join(&self.path)?).env("LC_ALL","C");
        if !self.pythonpath.is_empty(){cmd.env("PYTHONPATH",join(&self.pythonpath)?);}
        if let Some(v)=&self.venv{cmd.env("VIRTUAL_ENV",&v.root.path);}
        if let Some(home)=&self.isolated_home{
            cmd.env("HOME",&home.home.path).env("XDG_CONFIG_HOME",&home.xdg.path);
        }
        // No real HOME, CLASP credentials, tokens, arbitrary inherited environment,
        // shell rc, LD_LIBRARY_PATH or generic provider config.
        Ok(())
    }
}

/// Exact local-reviewed per-tool request. There is no protocol mapping or
/// automatic remote admission. Canonical fingerprint includes profile digest,
/// tool, all arguments, initial cwd, timeout, and unique ID.
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub id:String,pub profile_digest:String,pub tool:String,pub args:Vec<String>,
    pub cwd:String,pub timeout_seconds:u64,
}

/// Opt-in staged direct native task request. This is separate from the V1
/// Docs protocol, so existing script fingerprints and standing grants do not
/// acquire any new authority. A native ELF header does not establish provenance
/// or prove that a binary was compiled from Rust source; the local reviewer
/// supplies the independently trusted build artifact and exact digest.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeRustTask {
    pub schema_version:u32,
    pub id:String,
    pub artifact:String,
    pub artifact_sha256:String,
    pub profile_digest:String,
    pub argv:Vec<String>,
    pub cwd:String,
    pub timeout_seconds:u64,
}
impl NativeRustTask {
    pub fn parse(raw:&str)->Result<Self>{
        if raw.len()>24_000{return Err(Error::Capacity)}
        let task:Self=serde_json::from_str(raw).map_err(|_|Error::InvalidRequest)?;
        task.tool_request()?;
        Ok(task)
    }
    fn tool_request(&self)->Result<ToolRequest>{
        if self.schema_version!=1||!valid_hash(&self.artifact_sha256)||self.timeout_seconds>60{return Err(Error::InvalidRequest)}
        let request=ToolRequest{id:self.id.clone(),profile_digest:self.profile_digest.clone(),tool:self.artifact.clone(),
            args:self.argv.clone(),cwd:self.cwd.clone(),timeout_seconds:self.timeout_seconds};
        request.validate()?;
        Ok(request)
    }
}
/// Copy only the exact approved native image into a sealed executable memfd.
/// The copied bytes (not merely the path or inode) are checked against the
/// locally enrolled SHA-256. There is no fallback to shell execution or to an
/// unsealed file. The copy closes an in-place artifact modification race;
/// dynamic linker/library dependencies remain a separate local trust boundary.
fn seal_native_image(tool:&BoundTool,pin:&File,expected:&str)->Result<File>{
    if tool.sha256!=expected||!valid_hash(expected){return Err(Error::GrantMismatch)}
    if tool.file.identity.len>MAX_BINARY{return Err(Error::Capacity)}
    check_identity("seal-before",&tool.file.identity,&Identity::from(&pin.metadata().map_err(|_|Error::UnsafePath)?))?;
    let name=CString::new("reviewed-native-task").map_err(|_|Error::Storage)?;
    let raw=unsafe{libc::syscall(libc::SYS_memfd_create,name.as_ptr(),libc::MFD_CLOEXEC|libc::MFD_ALLOW_SEALING)};
    if raw<0{return Err(Error::UnsupportedKernel)}
    let mut image=unsafe{File::from_raw_fd(raw as i32)};
    let mut header=[0u8;4];let mut got=0;while got<header.len(){let n=pinned_read(pin,&mut header[got..],got as u64)?;if n==0{return Err(Error::InvalidRequest)}got+=n;}
    if &header!=b"\x7fELF"{return Err(Error::InvalidRequest)}
    let mut hash=Sha256::new();hash.update(header);
    image.write_all(&header).map_err(|_|Error::Storage)?;
    let mut total=4u64;let mut buf=vec![0u8;1024*1024];
    loop{
        let n=pinned_read(pin,&mut buf,total)?;
        if n==0{break}
        total=total.checked_add(n as u64).ok_or(Error::Capacity)?;
        if total>MAX_BINARY||total>tool.file.identity.len{return Err(Error::Changed)}
        hash.update(&buf[..n]);image.write_all(&buf[..n]).map_err(|_|Error::Storage)?;
    }
    if total!=tool.file.identity.len||format!("{:x}",hash.finalize())!=expected{
        #[cfg(test)]eprintln!("error: profile sealed image length or digest mismatch");
        return Err(Error::Changed)
    }
    check_identity("seal-after",&tool.file.identity,&Identity::from(&pin.metadata().map_err(|_|Error::Storage)?))?;
    let fd=image.as_raw_fd();
    if unsafe{libc::fchmod(fd,0o500)}!=0{return Err(Error::UnsafePath)}
    let seals=libc::F_SEAL_SEAL|libc::F_SEAL_SHRINK|libc::F_SEAL_GROW|libc::F_SEAL_WRITE;
    if unsafe{libc::fcntl(fd,libc::F_ADD_SEALS,seals)}!=0||
        unsafe{libc::fcntl(fd,libc::F_GET_SEALS)}!=seals{return Err(Error::UnsupportedKernel)}
    Ok(image)
}

fn cwd_ok(s:&str)->bool{
    if s=="."{return true}
    !s.is_empty()&&s.len()<=1024&&!s.starts_with('/')&&!s.contains('\\')&&!s.chars().any(char::is_control)
        &&s.split('/').all(|part|!part.is_empty()&&!part.starts_with('.')&&!part.contains(':'))
}
impl ToolRequest{
    fn validate(&self)->Result<()>{
        if !valid_id(&self.id)||!valid_hash(&self.profile_digest)||!alias_ok(&self.tool)||!cwd_ok(&self.cwd)
            ||!(1..=120).contains(&self.timeout_seconds)||self.args.len()>32||self.args.iter().any(|a|a.len()>4096||a.chars().any(char::is_control))
            ||self.args.iter().map(String::len).sum::<usize>()>16_384{return Err(Error::InvalidRequest)}
        Ok(())
    }
    pub fn fingerprint(&self)->Result<String>{
        self.validate()?;Ok(sha(&serde_json::to_vec(self).map_err(|_|Error::Storage)?))
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub enum Stop{Completed,Timeout,OutputLimit,SpawnError,SupervisionError}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct InlineRustCompileProof{
 pub compiler_sha256:String,pub stop:Stop,pub exit_code:Option<i32>,pub elapsed_ms:u64,
 pub diagnostic_sha256:String,pub artifact_sha256:Option<String>,pub run_started:bool
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct ToolReceipt{
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub rust_compile:Option<InlineRustCompileProof>,
    pub id:String,pub fingerprint:String,pub profile_digest:String,pub tool:String,pub stop:Stop,
    pub exit_code:Option<i32>,pub signal:Option<i32>,pub elapsed_ms:u64,pub stdout:String,pub stderr:String,
    pub bytes_observed:usize,pub truncated:bool,pub redacted:bool,pub cleanup_incomplete:bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub native_artifact_sha256:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub recipe_digest:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub recipe_scope_digest:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub recipe_grant_id:Option<String>,
}
fn bound_fingerprint(request:&ToolRequest,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>)->Result<String>{
    let legacy=request.fingerprint()?;
    match (native_hash,recipe_digest,scope){
        (None,None,None)=>Ok(legacy),
        (Some(expected),None,None) if valid_hash(expected)=>Ok(sha(format!("eclipse-direct-native-v1\n{legacy}\n{expected}").as_bytes())),
        (None,Some(expected),None) if valid_hash(expected)=>Ok(sha(format!("eclipse-installed-recipe-v1\n{legacy}\n{expected}").as_bytes())),
        (None,Some(recipe),Some(scope)) if valid_hash(recipe)&&valid_hash(scope)=>Ok(sha(format!("eclipse-installed-scoped-recipe-v1\n{legacy}\n{recipe}\n{scope}").as_bytes())),
        _=>Err(Error::InvalidRequest),
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
pub struct CompletedToolReceipt {pub id:String,pub fingerprint:String,pub profile_digest:String,pub tool:String,pub stop:Stop,pub exit_code:Option<i32>,pub elapsed_ms:u64}
fn private_dir(path:&Path)->Result<()>{
    let m=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if !path.is_absolute()||path.canonicalize().map_err(|_|Error::UnsafeState)?!=path||!m.is_dir()||m.uid()!=owner()
        ||m.permissions().mode()&0o777!=0o700{return Err(Error::UnsafeState)}
    Ok(())
}
fn private_file(path:&Path)->Result<()>{
    let m=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::UnsafeState)}
    Ok(())
}
fn new_private(path:&Path,data:&[u8])->Result<()>{
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC)
        .open(path).map_err(|_|Error::Storage)?;
    f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)
}
fn read_private(path:&Path,limit:usize)->Result<Vec<u8>>{
    private_file(path)?;
    let before=fs::symlink_metadata(path).map_err(|_|Error::UnsafeState)?;
    if before.len()>limit as u64{return Err(Error::Capacity)}
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
        .open(path).map_err(|_|Error::UnsafeState)?;
    if Identity::from(&f.metadata().map_err(|_|Error::UnsafeState)?)!=Identity::from(&before){return Err(Error::Changed)}
    let mut data=Vec::new();f.take((limit+1) as u64).read_to_end(&mut data).map_err(|_|Error::Storage)?;
    if data.len()>limit{return Err(Error::Capacity)}Ok(data)
}
pub(crate) fn read_owner_recipe(path:&Path)->Result<Vec<u8>>{
    private_dir(path.parent().ok_or(Error::UnsafeState)?)?;
    if path.canonicalize().map_err(|_|Error::UnsafeState)?!=path{return Err(Error::UnsafeState)}
    read_private(path,24_000)
}
/// Exact owner-signed combined activation review shares the release
/// checker's 64 KiB bound, not the unrelated 24,000-byte recipe bound.
/// No other file or reader is expanded.
pub(crate) fn read_owner_activation_review(path:&Path)->Result<Vec<u8>>{
    if path.file_name().and_then(|s|s.to_str())!=Some("activation-review.unapproved.json"){return Err(Error::UnsafeState)}
    private_dir(path.parent().ok_or(Error::UnsafeState)?)?;
    if path.canonicalize().map_err(|_|Error::UnsafeState)?!=path{return Err(Error::UnsafeState)}
    read_private(path,64*1024)
}
fn prep(conn:&Connection)->Result<()>{
    conn.busy_timeout(Duration::from_secs(3))?;conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;Ok(())
}
pub struct ProfileRunner{root:PathBuf,doc:String,digest:String,profile:RuntimeProfile,conn:Connection}
impl ProfileRunner{
    pub fn create(root:&Path,expected_doc:&str,profile:RuntimeProfile)->Result<Self>{
        if !valid_doc(expected_doc){return Err(Error::WrongDocument)}
        if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|v|v.starts_with("rust-runtime-"))
            ||root.parent().ok_or(Error::UnsafeState)?.canonicalize().map_err(|_|Error::UnsafeState)?!=root.parent().unwrap(){
            return Err(Error::UnsafeState)
        }
        profile.verify_identities()?;let digest=profile.digest()?;
        fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::UnsafeState)?;
        private_dir(root)?;
        fs::DirBuilder::new().mode(0o700).create(root.join("workspace")).map_err(|_|Error::Storage)?;
        new_private(&root.join("identity"),format!("{MARKER}\n{expected_doc}\n{digest}\n").as_bytes())?;
        let raw=serde_json::to_vec(&profile).map_err(|_|Error::Storage)?;
        new_private(&root.join("profile.json"),&raw)?;
        new_private(&root.join(DB),b"")?;
        let conn=Connection::open(root.join(DB))?;prep(&conn)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE identity(marker TEXT NOT NULL,doc TEXT NOT NULL,profile TEXT NOT NULL);
          CREATE TABLE grants(grant_id TEXT UNIQUE NOT NULL,id TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,request TEXT NOT NULL,
            expires INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('APPROVED','RUNNING','TERMINAL')),receipt TEXT);")?;
        conn.execute("INSERT INTO identity VALUES (?1,?2,?3)",params![MARKER,expected_doc,digest])?;
        File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
        Ok(Self{root:root.to_owned(),doc:expected_doc.into(),digest,profile,conn})
    }
    /// Owner-local existing profile discovery; no remote profile selection.
    pub fn open_existing(root:&Path,expected_doc:&str)->Result<Self>{
        if !valid_doc(expected_doc){return Err(Error::WrongDocument)}
        private_dir(root)?;
        let raw=read_private(&root.join("identity"),512)?;
        let text=std::str::from_utf8(&raw).map_err(|_|Error::InvalidProfile)?;
        let mut lines=text.lines();
        if lines.next()!=Some(MARKER)||lines.next()!=Some(expected_doc){return Err(Error::WrongDocument)}
        let digest=lines.next().ok_or(Error::InvalidProfile)?;
        if !valid_hash(digest)||lines.next().is_some(){return Err(Error::InvalidProfile)}
        Self::open(root,expected_doc,digest)
    }
    pub fn open(root:&Path,expected_doc:&str,expected_digest:&str)->Result<Self>{
        Self::open_bound(root,expected_doc,expected_digest,false,true)?.ok_or(Error::Changed)
    }
    /// Worker-only readiness: None means independently verified signed profile
    /// metadata and journal identity, but live PATH timestamps are stale.
    /// Never returns a runner for stale state. Strict callers use open().
    pub(crate) fn open_for_worker(root:&Path,expected_doc:&str,expected_digest:&str)->Result<Option<Self>>{
        Self::open_bound(root,expected_doc,expected_digest,true,true)
    }
    /// Rebind review must always measure the immutable original profile and
    /// never claim existing readiness from an earlier in-memory attestation.
    pub(crate) fn open_for_rebind_probe(root:&Path,expected_doc:&str,expected_digest:&str)->Result<Option<Self>>{
        Self::open_bound(root,expected_doc,expected_digest,true,false)
    }
    fn open_bound(root:&Path,expected_doc:&str,expected_digest:&str,allow_stale_hold:bool,attach_effective:bool)->Result<Option<Self>>{
        if !valid_doc(expected_doc)||!valid_hash(expected_digest){return Err(Error::WrongDocument)}
        private_dir(root)?;
        if read_private(&root.join("identity"),512)?!=format!("{MARKER}\n{expected_doc}\n{expected_digest}\n").as_bytes(){return Err(Error::WrongDocument)}
        let mut profile:RuntimeProfile=serde_json::from_slice(&read_private(&root.join("profile.json"),MAX_PROFILE)?).map_err(|_|Error::InvalidProfile)?;
        if profile.digest()?!=expected_digest{return Err(Error::Changed)}
        if attach_effective{profile.effective_timestamp_rebind=profile_timestamp_rebind::effective_for(root,expected_doc,expected_digest)?;}
        let stale=match profile.verify_identities(){
            Ok(())=>false,
            Err(Error::Changed) if allow_stale_hold && profile.path_timestamp_drift_only()?=>true,
            Err(e)=>return Err(e),
        };
        private_file(&root.join(DB))?;
        for suffix in ["-journal","-wal","-shm"]{
            let p=root.join(format!("{DB}{suffix}"));
            match fs::symlink_metadata(&p){Ok(_)=>private_file(&p)?,Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::UnsafeState)}
        }
        let conn=Connection::open_with_flags(root.join(DB),rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        prep(&conn)?;
        let count:i64=conn.query_row("SELECT count(*) FROM identity WHERE marker=?1 AND doc=?2 AND profile=?3",params![MARKER,expected_doc,expected_digest],|r|r.get(0))?;
        let total:i64=conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;
        if count!=1||total!=1{return Err(Error::WrongDocument)}
        private_dir(&root.join("workspace"))?;
        if stale{return Ok(None)}
        Ok(Some(Self{root:root.to_owned(),doc:expected_doc.into(),digest:expected_digest.into(),profile,conn}))
    }
    pub(crate) fn document_id(&self)->&str{&self.doc}
    pub fn workspace(&self)->PathBuf{self.root.join("workspace")}
    pub fn profile_digest(&self)->&str{&self.digest}
    pub fn reviewed_profile(&self)->Result<RuntimeProfile>{self.checked_profile()?;Ok(self.profile.clone())}
    /// Reverify a locally reviewed auxiliary executable (e.g. CLI JS wrapper)
    /// before an exact interpreter grant. No bytes or path are exposed.
    /// Only for a distinct staged generation before activation. No prior
    /// profile grant or receipt may be copied into a fresh journal.
    pub fn verify_empty_generation_profile(&self)->Result<()>{
        self.checked_profile()?;
        let count:i64=self.conn.query_row("SELECT count(*) FROM grants",[],|r|r.get(0))?;
        if count!=0{return Err(Error::UnsafeState)}Ok(())
    }
    pub fn verify_reviewed_tool_hash(&self,alias:&str)->Result<()>{
        self.checked_profile()?;
        self.profile.tool_pin(alias)?;
        Ok(())
    }
    /// Owner-local harmless compatibility probe: no grant writes, arbitrary
    /// source/argv or remote operation. It proves this exact reviewed compiler
    /// can compile and launch the fixed program under the same PRoot path,
    /// data seals, empty credential environment and resource bounds as a
    /// future trusted-inline capability. No activation or authority implied.
    pub fn verify_reviewed_rustc_fixture(&self)->Result<()>{
      self.checked_profile()?;
      let (compiler,pin)=self.profile.tool_pin("rustc")?;
      if compiler.file.canonical.file_name().and_then(|x|x.to_str())!=Some("rustc"){return Err(Error::InvalidProfile)}
      let limits=crate::trusted_workspace_script::Limits{address_space_mib:4096,file_size_mib:64};
      let source="fn main(){assert!(std::env::var_os(\"HOME\").is_none());print!(\"eclipse-inline-rust-fixture\");}";
      let digest=crate::trusted_workspace_script::source_digest(source.as_bytes());
      let input=crate::trusted_workspace_script::Snapshot::from_text(source,&digest,2048).and_then(|x|x.into_stdin(&digest)).map_err(|_|Error::UnsupportedKernel)?;
      let cwd=pin_absolute(&self.root,true)?;
      let local=ToolRequest{id:"owner-rustc-compatibility-fixture".into(),profile_digest:self.digest.clone(),tool:"rustc".into(),args:vec![],cwd:".".into(),timeout_seconds:10};
      let fp=local.fingerprint()?;
      let got=supervise_inline_rust(&self.root,&self.profile,compiler,&pin,&cwd,&local,&fp,None,input,limits)?;
      let proof=got.rust_compile.as_ref().ok_or(Error::UnsupportedKernel)?;
      if got.stop!=Stop::Completed||got.exit_code!=Some(0)||got.stdout!="eclipse-inline-rust-fixture"||got.cleanup_incomplete||proof.stop!=Stop::Completed||proof.exit_code!=Some(0)||!proof.run_started||proof.compiler_sha256!=compiler.sha256||!proof.artifact_sha256.as_deref().is_some_and(valid_hash){return Err(Error::UnsupportedKernel)}
      Ok(())
    }
    /// Local-only canonical location of an independently reverified tool.
    pub(crate) fn verify_trusted_rust_artifact(&self,alias:&str,expected_path:&Path,expected_sha:&str)->Result<()>{self.checked_profile()?;let(tool,pin)=self.profile.tool_pin(alias)?;if !alias.starts_with("trusted-rust-")||tool.file.canonical!=expected_path||tool.sha256!=expected_sha||tool.file.identity.uid!=unsafe{libc::geteuid()}||tool.file.identity.nlink!=1||tool.file.identity.mode&0o7022!=0||tool.file.identity.mode&0o100==0{return Err(Error::GrantMismatch)}let mut magic=[0u8;4];if std::os::unix::fs::FileExt::read_at(&pin,&mut magic,0).map_err(|_|Error::Changed)?!=4||magic!=*b"\x7fELF"{return Err(Error::InvalidProfile)}Ok(())}
    pub(crate) fn verified_tool_canonical_path(&self,alias:&str)->Result<PathBuf>{self.checked_profile()?;let(tool,_pin)=self.profile.tool_pin(alias)?;Ok(tool.file.canonical.clone())}
    fn checked_profile(&self)->Result<()>{
        private_dir(&self.root)?;
        if read_private(&self.root.join("identity"),512)?!=format!("{MARKER}\n{}\n{}\n",self.doc,self.digest).as_bytes(){return Err(Error::Changed)}
        let mut current:RuntimeProfile=serde_json::from_slice(&read_private(&self.root.join("profile.json"),MAX_PROFILE)?).map_err(|_|Error::InvalidProfile)?;
        current.effective_timestamp_rebind=profile_timestamp_rebind::effective_for(&self.root,&self.doc,&self.digest)?;
        if current.digest()?!=self.digest||current!=self.profile{return Err(Error::Changed)}
        current.verify_identities()
    }
    fn cwd_pin(&self,cwd:&str)->Result<File>{
        if !cwd_ok(cwd){return Err(Error::UnsafePath)}
        let root=self.workspace();private_dir(&root)?;
        let base=pin_absolute(&root,true)?;
        let relative=CString::new(cwd).map_err(|_|Error::UnsafePath)?;
        // Staging cwd must not traverse mounts, symlinks or magic links.
        let how=OpenHow{flags:(libc::O_PATH|libc::O_DIRECTORY|libc::O_CLOEXEC) as u64,mode:0,resolve:0x01|0x02|0x04|0x08};
        let raw=unsafe{libc::syscall(libc::SYS_openat2,base.as_raw_fd(),relative.as_ptr(),&how,std::mem::size_of::<OpenHow>())};
        if raw<0{return Err(Error::UnsafePath)}
        let pin=unsafe{File::from_raw_fd(raw as i32)};
        let md=pin.metadata().map_err(|_|Error::UnsafePath)?;
        if md.uid()!=owner()||md.mode()&0o022!=0{return Err(Error::UnsafePath)}
        Ok(pin)
    }
    /// Trusted local approval only; never create a grant from a Doc automatically.
    pub fn approve_local(&mut self,grant_id:&str,reviewed:&ToolRequest,expires_at:u64)->Result<()>{
        self.approve_bound(grant_id,reviewed,expires_at,None,None,None)
    }
    fn approve_bound(&mut self,grant_id:&str,reviewed:&ToolRequest,expires_at:u64,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>)->Result<()>{
        self.approve_bound_cwd(grant_id,reviewed,expires_at,native_hash,recipe_digest,scope,None)
    }
    fn approve_bound_cwd(&mut self,grant_id:&str,reviewed:&ToolRequest,expires_at:u64,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>,external:Option<File>)->Result<()>{
        let now=unix_now()?;let fp=bound_fingerprint(reviewed,native_hash,recipe_digest,scope)?;
        if !valid_id(grant_id)||reviewed.profile_digest!=self.digest||expires_at<=now||expires_at-now>MAX_TTL{return Err(Error::InvalidRequest)}
        self.checked_profile()?;self.profile.tool_pin(&reviewed.tool)?;
        let cwd=match external{Some(c)=>{exact_cwd(&c,&c)?;c},None=>self.cwd_pin(&reviewed.cwd)?};drop(cwd);
        let payload=serde_json::to_string(reviewed).map_err(|_|Error::Storage)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let used:i64=tx.query_row("SELECT count(*) FROM grants",[],|r|r.get(0))?;
        if used>=MAX_GRANTS{return Err(Error::Capacity)}
        let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM grants WHERE grant_id=?1 OR id=?2)",params![grant_id,reviewed.id],|r|r.get(0))?;
        if exists{return Err(Error::Consumed)}
        tx.execute("INSERT INTO grants VALUES (?1,?2,?3,?4,?5,'APPROVED',NULL)",params![grant_id,reviewed.id,fp,payload,expires_at])?;
        tx.commit()?;Ok(())
    }
    pub fn completed_receipts(&self,limit:usize)->Result<Vec<CompletedToolReceipt>>{
        if !(1..=128).contains(&limit){return Err(Error::Capacity)}
        private_dir(&self.root)?;
        if read_private(&self.root.join("identity"),512)?!=format!("{MARKER}\n{}\n{}\n",self.doc,self.digest).as_bytes(){return Err(Error::Changed)}
        let mut q=self.conn.prepare("SELECT id,fingerprint,receipt FROM grants WHERE state='TERMINAL' ORDER BY id LIMIT ?1")?;
        let rows=q.query_map([limit as i64],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?;
        let mut result=Vec::new();
        for row in rows{
            let(id,fingerprint,raw)=row?;
            if raw.len()>131072{return Err(Error::Capacity)}
            let receipt:ToolReceipt=serde_json::from_str(&raw).map_err(|_|Error::Storage)?;
            if receipt.id!=id||receipt.fingerprint!=fingerprint||receipt.profile_digest!=self.digest{return Err(Error::GrantMismatch)}
            result.push(CompletedToolReceipt{id,fingerprint,profile_digest:receipt.profile_digest,tool:receipt.tool,stop:receipt.stop,exit_code:receipt.exit_code,elapsed_ms:receipt.elapsed_ms});
        }
        Ok(result)
    }
    pub fn receipt(&self,id:&str)->Result<Option<ToolReceipt>>{
        if !valid_id(id){return Err(Error::InvalidRequest)}
        let row:Option<(String,Option<String>)>=self.conn.query_row("SELECT state,receipt FROM grants WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        match row{
            Some((s,Some(raw))) if s=="TERMINAL"=>serde_json::from_str(&raw).map(Some).map_err(|_|Error::Storage),
            Some((s,None)) if s=="APPROVED"=>Ok(None),Some((s,_)) if s=="RUNNING"=>Err(Error::Uncertain),
            None=>Err(Error::MissingApproval),_=>Err(Error::Storage)
        }
    }
    /// Owner-local approval only. Exact native task approval is deliberately
    /// kept separate from general tool grants with a domain-separated fingerprint. No remote frame grants authority.
    pub fn approve_native_local(&mut self,grant_id:&str,reviewed:&NativeRustTask,expires_at:u64)->Result<()>{
        let request=reviewed.tool_request()?;
        self.checked_profile()?;
        let (tool,pin)=self.profile.tool_pin(&request.tool)?;
        let _sealed=seal_native_image(tool,&pin,&reviewed.artifact_sha256)?;
        self.approve_bound(grant_id,&request,expires_at,Some(&reviewed.artifact_sha256),None,None)
    }
    pub fn execute_native(&mut self,doc:&str,request:&NativeRustTask)->Result<ToolReceipt>{
        self.execute_bound(doc,&request.tool_request()?,Some(&request.artifact_sha256),None,None)
    }
    /// Private recipe binding. Only the local recipe registry may construct
    /// this exact digest; generic or native-image grants cannot activate it.
    pub(crate) fn approve_recipe_local(&mut self,grant_id:&str,request:&ToolRequest,expires:u64,digest:&str)->Result<()>{
        self.approve_bound(grant_id,request,expires,None,Some(digest),None)
    }
    pub(crate) fn execute_recipe_local(&mut self,doc:&str,request:&ToolRequest,digest:&str)->Result<ToolReceipt>{
        self.execute_bound(doc,request,None,Some(digest),None)
    }
    pub(crate) fn scoped_recipe_binding(&self,policy:&crate::production_review::RootPolicy,alias:&str)->Result<String>{
        private_dir(&self.root)?;
        if read_private(&self.root.join("identity"),512)?!=format!("{MARKER}\n{}\n{}\n",self.doc,self.digest).as_bytes(){return Err(Error::Changed)}
        let root=fs::symlink_metadata(&self.root).map_err(|_|Error::UnsafeState)?;
        let workspace=self.workspace();private_dir(&workspace)?;
        let bound=policy.recipe_workspace_binding(alias,&workspace,&self.digest).map_err(|_|Error::GrantMismatch)?;
        Ok(sha(format!("registered-recipe-runner-v1\n{}\n{}\n{}\n{}\n{}\n{}",self.doc,self.digest,bound,root.dev(),root.ino(),self.root.display()).as_bytes()))
    }
    /// The live route binds an already enrolled physical root, not a new
    /// workspace. This separate domain cannot consume an old fixture grant.
    pub(crate) fn production_recipe_scope(&self,policy:&crate::production_review::RootPolicy,alias:&str,request:&ToolRequest)->Result<(String,File)>{
        private_dir(&self.root)?;
        if read_private(&self.root.join("identity"),512)?!=format!("{MARKER}\n{}\n{}\n",self.doc,self.digest).as_bytes()||request.profile_digest!=self.digest{return Err(Error::Changed)}
        request.fingerprint()?;
        if request.timeout_seconds>60{return Err(Error::InvalidRequest)}
        let root=fs::symlink_metadata(&self.root).map_err(|_|Error::UnsafeState)?;
        let relative=if request.cwd=="."{""}else{request.cwd.as_str()};
        let (bound,cwd)=policy.recipe_production_cwd(alias,&self.digest,relative).map_err(|_|Error::GrantMismatch)?;
        let md=cwd.metadata().map_err(|_|Error::UnsafePath)?;
        let scope=sha(format!("registered-production-recipe-runner-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",self.doc,self.digest,bound,root.dev(),root.ino(),self.root.display(),md.dev(),md.ino()).as_bytes());
        Ok((scope,cwd))
    }
    pub(crate) fn approve_production_recipe(&mut self,grant:&str,request:&ToolRequest,expires:u64,digest:&str,scope:&str,cwd:File)->Result<()>{
        self.approve_bound_cwd(grant,request,expires,None,Some(digest),Some(scope),Some(cwd))
    }
    pub(crate) fn execute_production_recipe(&mut self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str,cwd:File)->Result<ToolReceipt>{
        let expected:String=self.conn.query_row("SELECT grant_id FROM grants WHERE id=?1",[&request.id],|r|r.get(0)).optional()?.ok_or(Error::MissingApproval)?;
        if expected!=grant{return Err(Error::GrantMismatch)}
        self.execute_bound_cwd(doc,request,None,Some(digest),Some(scope),Some(cwd),None)
    }
    pub(crate) fn execute_checkpoint_production_recipe(&mut self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str,cwd:File,checkpoint:&crate::checkpoint_guard::CheckedCheckpoint)->Result<ToolReceipt>{
        let expected:String=self.conn.query_row("SELECT grant_id FROM grants WHERE id=?1",[&request.id],|r|r.get(0)).optional()?.ok_or(Error::MissingApproval)?;
        if expected!=grant{return Err(Error::GrantMismatch)}
        self.execute_bound_cwd(doc,request,None,Some(digest),Some(scope),Some(cwd),Some(checkpoint))
    }
    pub(crate) fn approve_scoped_recipe(&mut self,grant:&str,request:&ToolRequest,expires:u64,digest:&str,scope:&str)->Result<()>{
        self.approve_bound(grant,request,expires,None,Some(digest),Some(scope))
    }
    pub(crate) fn verify_scoped_recipe_approved(&self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str,expires:u64)->Result<()>{
        if doc!=self.doc||request.profile_digest!=self.digest{return Err(Error::GrantMismatch)}
        let fp=bound_fingerprint(request,None,Some(digest),Some(scope))?;
        let row:Option<(String,String,String,u64,String)>=self.conn.query_row("SELECT grant_id,fingerprint,request,expires,state FROM grants WHERE id=?1",[&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let(stored,actual,raw,expiry,state)=row.ok_or(Error::MissingApproval)?;
        let local:ToolRequest=serde_json::from_str(&raw).map_err(|_|Error::Storage)?;
        if state!="APPROVED"||stored!=grant||actual!=fp||local!=*request||expiry!=expires||unix_now()?>=expiry{return Err(Error::GrantMismatch)}
        self.checked_profile()?;Ok(())
    }
    /// Read back exact expired, unused runtime grant. No approval or execution.
    pub(crate) fn verify_scoped_recipe_unused(&self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str,expires:u64)->Result<()>{
        if doc!=self.doc||request.profile_digest!=self.digest||unix_now()?<expires{return Err(Error::GrantMismatch)}
        let fp=bound_fingerprint(request,None,Some(digest),Some(scope))?;
        let row:(String,String,String,u64,String,Option<String>)=self.conn.query_row("SELECT grant_id,fingerprint,request,expires,state,receipt FROM grants WHERE id=?1",[&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        let local:ToolRequest=serde_json::from_str(&row.2).map_err(|_|Error::Storage)?;
        if row.0!=grant||row.1!=fp||local!=*request||row.3!=expires||row.4!="APPROVED"||row.5.is_some(){return Err(Error::GrantMismatch)}
        self.checked_profile()?;Ok(())
    }
    pub(crate) fn execute_scoped_recipe(&mut self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str)->Result<ToolReceipt>{
        let expected:String=self.conn.query_row("SELECT grant_id FROM grants WHERE id=?1",[&request.id],|r|r.get(0)).optional()?.ok_or(Error::MissingApproval)?;
        if expected!=grant{return Err(Error::GrantMismatch)}
        self.execute_bound(doc,request,None,Some(digest),Some(scope))
    }
    /// Exact independently stored terminal receipt; no execution or expiry
    /// reset. Scope must have been re-derived from the same local root policy.
    pub(crate) fn verify_scoped_recipe_terminal(&self,doc:&str,grant:&str,request:&ToolRequest,digest:&str,scope:&str)->Result<ToolReceipt>{
        if doc!=self.doc||request.profile_digest!=self.digest{return Err(Error::GrantMismatch)}
        let fp=bound_fingerprint(request,None,Some(digest),Some(scope))?;
        let row:Option<(String,String,String,String)>=self.conn.query_row("SELECT grant_id,fingerprint,request,state FROM grants WHERE id=?1",[&request.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let (stored_grant,stored_fp,raw,state)=row.ok_or(Error::MissingApproval)?;
        let local:ToolRequest=serde_json::from_str(&raw).map_err(|_|Error::Storage)?;
        if stored_grant!=grant||stored_fp!=fp||local!=*request||state!="TERMINAL"{return Err(Error::GrantMismatch)}
        let receipt=self.receipt(&request.id)?.ok_or(Error::Uncertain)?;
        if receipt.fingerprint!=fp||receipt.profile_digest!=self.digest||receipt.tool!=request.tool||receipt.recipe_digest.as_deref()!=Some(digest)||receipt.recipe_scope_digest.as_deref()!=Some(scope)||receipt.recipe_grant_id.as_deref()!=Some(grant){return Err(Error::GrantMismatch)}
        Ok(receipt)
    }
    /// Fixed local read-only checks for a trusted owner tool proposal; no
    /// arbitrary argv, no output publication. No external mutation here.
    pub(crate) fn reviewed_tool_preflight(&self,cwd:&File,kind:crate::reviewed_tool_execution::PreflightKind,env:&std::collections::BTreeMap<String,String>)->Result<String>{
      self.checked_profile()?;let (alias,args)=kind.command();let (tool,pin)=self.profile.tool_pin(alias)?;
      let request=ToolRequest{id:"local-reviewed-preflight".into(),profile_digest:self.digest.clone(),tool:alias.into(),args,cwd:".".into(),timeout_seconds:15};
      let fp=request.fingerprint()?;let receipt=supervise_env(&self.profile,tool,&pin,cwd,&request,&fp,None,false,Some(env),None);
      if receipt.stop!=Stop::Completed||receipt.exit_code!=Some(0)||receipt.truncated||receipt.redacted||receipt.cleanup_incomplete{return Err(Error::Changed)}Ok(receipt.stdout.trim().to_owned())
    }
    pub(crate) fn execute_production_reviewed_tool(&mut self,permit:crate::production_dispatch::ReviewedToolRunPermit,doc:&str,grant:&str,request:&ToolRequest,binding:&str,scope:&str,cwd:File,env:&std::collections::BTreeMap<String,String>)->Result<ToolReceipt>{
      if !permit.matches(grant,binding,scope){return Err(Error::GrantMismatch)}
      self.verify_scoped_recipe_approved(doc,grant,request,binding,scope,permit.expires())?;
      self.execute_bound_cwd_env(doc,request,None,Some(binding),Some(scope),Some(cwd),None,Some(env),None)
    }
    /// Exact owner-reviewed or explicitly trusted signed inline source is
    /// consumed only after the same production one-use permit. The sealed
    /// data fd is interpreter stdin, never an executable memfd.
    pub(crate) fn execute_production_workspace_script(&mut self,permit:crate::production_dispatch::ReviewedToolRunPermit,doc:&str,grant:&str,request:&ToolRequest,binding:&str,scope:&str,cwd:File,snapshot:crate::trusted_workspace_script::Snapshot,script_sha:&str,limits:crate::trusted_workspace_script::Limits)->Result<ToolReceipt>{
      if !permit.matches(grant,binding,scope)||!limits.valid(){return Err(Error::GrantMismatch)}
      self.verify_scoped_recipe_approved(doc,grant,request,binding,scope,permit.expires())?;
      let input=snapshot.into_stdin(script_sha).map_err(|_|Error::Changed)?;
      // No provider credential environment may be selected for scripts.
      let env=std::collections::BTreeMap::new();
      self.execute_bound_cwd_env(doc,request,None,Some(binding),Some(scope),Some(cwd),None,Some(&env),Some((input,limits)))
    }
    pub fn execute(&mut self,doc:&str,request:&ToolRequest)->Result<ToolReceipt>{
        self.execute_bound(doc,request,None,None,None)
    }
    fn execute_bound(&mut self,doc:&str,request:&ToolRequest,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>)->Result<ToolReceipt>{
        self.execute_bound_cwd(doc,request,native_hash,recipe_digest,scope,None,None)
    }
    fn execute_bound_cwd(&mut self,doc:&str,request:&ToolRequest,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>,external:Option<File>,checkpoint:Option<&crate::checkpoint_guard::CheckedCheckpoint>)->Result<ToolReceipt>{
        self.execute_bound_cwd_env(doc,request,native_hash,recipe_digest,scope,external,checkpoint,None,None)
    }
    fn execute_bound_cwd_env(&mut self,doc:&str,request:&ToolRequest,native_hash:Option<&str>,recipe_digest:Option<&str>,scope:Option<&str>,external:Option<File>,checkpoint:Option<&crate::checkpoint_guard::CheckedCheckpoint>,env:Option<&std::collections::BTreeMap<String,String>>,script:Option<(File,crate::trusted_workspace_script::Limits)>)->Result<ToolReceipt>{
        if doc!=self.doc{return Err(Error::WrongDocument)}
        let fp=bound_fingerprint(request,native_hash,recipe_digest,scope)?;
        if request.profile_digest!=self.digest{return Err(Error::GrantMismatch)}
        self.checked_profile()?;
        let (tool,pin)=self.profile.tool_pin(&request.tool)?;
        let sealed=native_hash.map(|expected|seal_native_image(tool,&pin,expected)).transpose()?;
        let exec=sealed.as_ref().unwrap_or(&pin);
        let production=external.is_some()&&scope.is_some()&&recipe_digest.is_some();
        let cwd=match external{Some(c)=>{exact_cwd(&c,&c)?;c},None=>self.cwd_pin(&request.cwd)?};
        if let Some(c)=checkpoint{c.verify_pinned_cwd(&cwd).map_err(|_|Error::Changed)?;c.verify_after().map_err(|_|Error::Changed)?;}
        let now=unix_now()?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous:Option<(String,String,String,u64,String)>=tx.query_row("SELECT grant_id,fingerprint,request,expires,state FROM grants WHERE id=?1",[&request.id],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let (grant_id,bound_fp,local_raw,expires,state)=previous.ok_or(Error::MissingApproval)?;
        let local:ToolRequest=serde_json::from_str(&local_raw).map_err(|_|Error::Storage)?;
        if state=="RUNNING"{return Err(Error::Uncertain)}if state!="APPROVED"{return Err(Error::Consumed)}
        if expires<=now{return Err(Error::Expired)}
        if &local!=request||bound_fp!=fp||bound_fingerprint(&local,native_hash,recipe_digest,scope)?!=fp{return Err(Error::GrantMismatch)}
        if tx.execute("UPDATE grants SET state='RUNNING' WHERE id=?1 AND state='APPROVED'",[&request.id])?!=1{return Err(Error::Consumed)}
        tx.commit()?;
        // Actual command arguments are loaded from the local stored approval.
        let mut receipt=match script{
            Some((input,limits)) if local.tool=="rustc"=>{
                if !production||native_hash.is_some()||checkpoint.is_some(){return Err(Error::GrantMismatch)}
                supervise_inline_rust(&self.root,&self.profile,tool,exec,&cwd,&local,&fp,Some(&grant_id),input,limits)?
            }
            other=>supervise_env(&self.profile,tool,exec,&cwd,&local,&fp,if production{Some(grant_id.as_str())}else{None},checkpoint.is_some_and(|c|c.is_git()),env,other)
        };
        // A changed checkpoint after launch is uncertain, never a successful terminal receipt or replay.
        if let Some(c)=checkpoint{c.verify_after().map_err(|_|Error::Uncertain)?;c.verify_pinned_cwd(&cwd).map_err(|_|Error::Uncertain)?;}
        receipt.native_artifact_sha256=native_hash.map(str::to_owned);
        receipt.recipe_digest=recipe_digest.map(str::to_owned);
        receipt.recipe_scope_digest=scope.map(str::to_owned);
        receipt.recipe_grant_id=if scope.is_some(){Some(grant_id.clone())}else{None};
        let raw=serde_json::to_string(&receipt).map_err(|_|Error::Uncertain)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE grants SET state='TERMINAL',receipt=?1 WHERE id=?2 AND state='RUNNING'",params![raw,request.id])?!=1{return Err(Error::Uncertain)}
        tx.commit()?;Ok(receipt)
    }
}


/// Exact production-native selection. Provider/document, root policy and
/// request fingerprint are independently bound by the production dispatcher
/// and global gate; no Doc text can construct the one-use execution permit.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct NativeSelection {
    grant_id:String,
    request_fingerprint:String,
    task:NativeRustTask,
}
impl NativeSelection {
    pub(crate) fn from_request(grant:&str,r:&crate::protocol::extended::ExtendedRequest,profile:&str,relative:&str)->Result<Self>{
        use crate::protocol::extended::{self,DeviceRequirement,ExtendedAction};
        if !valid_id(grant)||!valid_hash(&r.fingerprint)||r.device_requirement!=DeviceRequirement::Background||
            extended::parse_extended_request(r.protocol,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?!=*r{
            return Err(Error::InvalidRequest)
        }
        let ExtendedAction::RunRust{artifact,artifact_sha256,argv_json,timeout_seconds,..}=&r.action else{return Err(Error::InvalidRequest)};
        let argv=extended::parse_rust_argv(argv_json).map_err(|_|Error::InvalidRequest)?;
        let task=NativeRustTask{schema_version:1,id:r.id.clone(),artifact:artifact.clone(),artifact_sha256:artifact_sha256.clone(),
            profile_digest:profile.into(),argv,cwd:if relative.is_empty(){".".into()}else{relative.into()},timeout_seconds:*timeout_seconds};
        task.tool_request()?;
        Ok(Self{grant_id:grant.into(),request_fingerprint:r.fingerprint.clone(),task})
    }
    pub(crate) fn grant_id(&self)->&str{&self.grant_id}
    pub(crate) fn request_fingerprint(&self)->&str{&self.request_fingerprint}
    pub(crate) fn profile_digest(&self)->&str{&self.task.profile_digest}
}
/// Own the verified image and pinned working directory; no path re-resolution
/// is used for the executable at launch. Unsupported sealing fails closed.
pub(crate) struct PreparedProductionNative{
    selection:NativeSelection,
    profile:RuntimeProfile,
    image:File,
    cwd:File,
    verified_at:Instant,
}
fn exact_cwd(a:&File,b:&File)->Result<()>{
    let a=a.metadata().map_err(|_|Error::UnsafePath)?;
    let b=b.metadata().map_err(|_|Error::UnsafePath)?;
    if !a.is_dir()||!b.is_dir()||a.dev()!=b.dev()||a.ino()!=b.ino()||a.uid()!=owner()||a.mode()&0o022!=0{
        return Err(Error::UnsafePath)
    }
    Ok(())
}
impl PreparedProductionNative{
    pub(crate) fn verify_ready(&self,selection:&NativeSelection,cwd:&File)->Result<()>{
        if &self.selection!=selection||self.verified_at.elapsed()>Duration::from_secs(5)||
            self.profile.digest()?!=selection.profile_digest(){return Err(Error::GrantMismatch)}
        exact_cwd(&self.cwd,cwd)?;
        self.profile.verify_identities()
    }
}
pub(crate) fn prepare_production_native(selection:NativeSelection,cwd:File,profile:&RuntimeProfile)->Result<PreparedProductionNative>{
    if profile.digest()?!=selection.profile_digest(){return Err(Error::GrantMismatch)}
    exact_cwd(&cwd,&cwd)?;
    let request=selection.task.tool_request()?;
    let (tool,pin)=profile.tool_pin(&request.tool)?;
    let image=seal_native_image(tool,&pin,&selection.task.artifact_sha256)?;
    profile.verify_identities()?;
    Ok(PreparedProductionNative{selection,profile:profile.clone(),image,cwd,verified_at:Instant::now()})
}
/// The opaque production permit is minted only after the same global and
/// local single-use claims as shell execution. Native execution does not
/// use the independent ProfileRunner local test journal or invoke a shell.
pub(crate) fn execute_production_native(permit:crate::production_dispatch::NativeRunPermit,prepared:PreparedProductionNative)->Result<ToolReceipt>{
    if !permit.matches(&prepared.selection){return Err(Error::GrantMismatch)}
    prepared.verify_ready(&prepared.selection,&prepared.cwd)?;
    let local=prepared.selection.task.tool_request()?;
    let tool=prepared.profile.tools.iter().find(|t|t.alias==local.tool).ok_or(Error::GrantMismatch)?;
    if tool.sha256!=prepared.selection.task.artifact_sha256{return Err(Error::GrantMismatch)}
    let mut receipt=supervise(&prepared.profile,tool,&prepared.image,&prepared.cwd,&local,&prepared.selection.request_fingerprint,Some(prepared.selection.grant_id()),false);
    receipt.native_artifact_sha256=Some(prepared.selection.task.artifact_sha256.clone());
    Ok(receipt)
}

fn kill_group(pid:u32)->io::Result<()>{
    let rc=unsafe{libc::kill(-(pid as i32),libc::SIGKILL)};
    if rc==0||io::Error::last_os_error().raw_os_error()==Some(libc::ESRCH){Ok(())}else{Err(io::Error::last_os_error())}
}
fn exited_unreaped(pid:u32)->io::Result<bool>{
    let mut info=std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    if unsafe{libc::waitid(libc::P_PID,pid as libc::id_t,info.as_mut_ptr(),libc::WEXITED|libc::WNOHANG|libc::WNOWAIT)}==0{
        Ok(unsafe{info.assume_init().si_pid()}!=0)
    }else{Err(io::Error::last_os_error())}
}
fn nonblocking<T:AsRawFd>(s:&T)->io::Result<()>{
    let fd=s.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{Err(io::Error::last_os_error())}else{Ok(())}
}
fn drain<R:Read>(pipe:&mut R,out:&mut Vec<u8>,count:&mut usize)->io::Result<bool>{
    let mut buf=[0u8;4096];
    for _ in 0..8{match pipe.read(&mut buf){
        Ok(0)=>return Ok(true),Ok(n)=>{let keep=MAX_OUTPUT.saturating_sub(*count).min(n);out.extend_from_slice(&buf[..keep]);*count+=n;if *count>HARD_OUTPUT{return Ok(false)}},
        Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Ok(false),Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(e),
    }}
    Ok(false)
}
fn terminate(child:&mut Child)->(Option<i32>,Option<i32>,bool){
    let group=kill_group(child.id()).is_ok();if !group{let _=child.kill();}
    match child.wait(){Ok(s)=>(s.code(),s.signal(),group),Err(_)=>(None,None,false)}
}
fn credential_marker(bytes:&[u8])->bool{
    let lower=bytes.to_ascii_lowercase();
    [b"private key-----".as_slice(),b"refresh_token",b"access_token",b"client_secret",b"authorization: bearer",
        b"api_key",b"password=",b"github_pat_",b"ghp_",b"ya29."].iter().any(|x|lower.windows(x.len()).any(|w|w==*x))
}
fn bounded_lossy(data:&[u8],max:usize)->(String,bool){
    let mut s=String::from_utf8_lossy(data).into_owned();let truncated=s.len()>max;
    if truncated{let mut n=max;while !s.is_char_boundary(n){n-=1}s.truncate(n)}
    (s,truncated)
}
fn supervise(profile:&RuntimeProfile,tool:&BoundTool,pin:&File,cwd:&File,local:&ToolRequest,fp:&str,production_grant:Option<&str>,fixed_linked_git:bool)->ToolReceipt{supervise_env(profile,tool,pin,cwd,local,fp,production_grant,fixed_linked_git,None,None)}
fn supervise_env(profile:&RuntimeProfile,tool:&BoundTool,pin:&File,cwd:&File,local:&ToolRequest,fp:&str,production_grant:Option<&str>,fixed_linked_git:bool,env:Option<&std::collections::BTreeMap<String,String>>,script:Option<(File,crate::trusted_workspace_script::Limits)>)->ToolReceipt{
    let start=Instant::now();
    let mut receipt=ToolReceipt{rust_compile:None,id:local.id.clone(),fingerprint:fp.into(),profile_digest:local.profile_digest.clone(),
        tool:local.tool.clone(),stop:Stop::SpawnError,exit_code:None,signal:None,elapsed_ms:0,stdout:String::new(),stderr:String::new(),
        bytes_observed:0,truncated:false,redacted:false,cleanup_incomplete:false,native_artifact_sha256:None,recipe_digest:None,recipe_scope_digest:None,recipe_grant_id:None};
    // Pinned fd path prevents swapping the executable between validation and
    // exec. Lexical argv[0] is supplied when possible for interpreter semantics.
    // Shebang interpreter needs the pinned descriptor to survive exec; this
    // intentionally leaks ONLY the approved executable descriptor to the child.
    let execfd=pin.as_raw_fd();let cwd_fd=cwd.as_raw_fd();
    let mut cmd=Command::new(format!("/proc/self/fd/{execfd}"));
    let (input,script_limits)=match script{Some((input,limits))=>(Stdio::from(input),Some(limits)),None=>(Stdio::null(),None)};
    let script_timeout=local.timeout_seconds;let is_script=script_limits.is_some();
    cmd.arg0(&tool.file.path).args(&local.args).stdin(input).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    if profile.apply_env(&mut cmd).is_err(){return receipt}
    if let Some(env)=env{cmd.env_remove("HOME").env_remove("XDG_CONFIG_HOME");for(k,v)in env{if !matches!(k.as_str(),"GH_CONFIG_DIR"|"GH_HOST"|"GH_PROMPT_DISABLED"|"GIT_TERMINAL_PROMPT"|"GIT_CONFIG_NOSYSTEM"|"GIT_CONFIG_GLOBAL"|"GIT_CONFIG_SYSTEM"){return receipt}cmd.env(k,v);}}
    if fixed_linked_git{cmd.env("GIT_CONFIG_NOSYSTEM","1").env("GIT_CONFIG_GLOBAL","/dev/null").env("GIT_ATTR_NOSYSTEM","1").env("GIT_OPTIONAL_LOCKS","0").env("GIT_NO_LAZY_FETCH","1").env("GIT_ALLOW_PROTOCOL","").env("GIT_TERMINAL_PROMPT","0").env_remove("GIT_CONFIG_COUNT").env_remove("GIT_CONFIG_PARAMETERS").env("GIT_NO_REPLACE_OBJECTS","1").env_remove("GIT_DIR").env_remove("GIT_COMMON_DIR").env_remove("GIT_WORK_TREE").env_remove("GIT_INDEX_FILE").env_remove("GIT_OBJECT_DIRECTORY").env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");}
    if is_script{for name in ["HOME","XDG_CONFIG_HOME","GH_TOKEN","GITHUB_TOKEN","GOOGLE_APPLICATION_CREDENTIALS","BASH_ENV","ENV","PYTHONSTARTUP","NODE_OPTIONS","LD_PRELOAD"]{cmd.env_remove(name);}}
    unsafe{cmd.pre_exec(move||{
        if let Some(limits)=&script_limits{limits.apply(script_timeout)?;libc::umask(0o077); }
        if libc::fchdir(cwd_fd)!=0{return Err(io::Error::last_os_error())}
        let flags=libc::fcntl(execfd,libc::F_GETFD);
        if flags<0||libc::fcntl(execfd,libc::F_SETFD,flags&!libc::FD_CLOEXEC)<0{return Err(io::Error::last_os_error())}
        Ok(())
    });}
    let mut child=match cmd.spawn(){Ok(c)=>c,Err(_)=>return receipt};
    let notice=production_grant.and_then(|grant|crate::android_notifications::ExecutionLifecycle::started(grant,fp));
    let mut stdout=child.stdout.take().expect("stdout configured");let mut stderr=child.stderr.take().expect("stderr configured");
    if nonblocking(&stdout).is_err()||nonblocking(&stderr).is_err(){
        let (code,signal,_)=terminate(&mut child);receipt.exit_code=code;receipt.signal=signal;receipt.stop=Stop::SupervisionError;if let Some(n)=notice{n.finished(false);}return receipt
    }
    let mut out=Vec::new();let mut err=Vec::new();let mut count=0;let mut oe=false;let mut ee=false;
    let stop=loop{
        if start.elapsed()>=Duration::from_secs(local.timeout_seconds){break Stop::Timeout}
        if !oe{match drain(&mut stdout,&mut out,&mut count){Ok(v)=>oe=v,Err(_)=>break Stop::SupervisionError}}
        if count>HARD_OUTPUT{break Stop::OutputLimit}
        if !ee{match drain(&mut stderr,&mut err,&mut count){Ok(v)=>ee=v,Err(_)=>break Stop::SupervisionError}}
        if count>HARD_OUTPUT{break Stop::OutputLimit}
        match exited_unreaped(child.id()){Ok(true)=>break Stop::Completed,Ok(false)=>thread::sleep(Duration::from_millis(2)),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(_)=>break Stop::SupervisionError}
    };
    let (code,signal,group)=terminate(&mut child);
    receipt.exit_code=code;receipt.signal=signal;receipt.stop=if group{stop}else{Stop::SupervisionError};
    let cleanup=Instant::now();
    while (!oe||!ee)&&count<=HARD_OUTPUT&&cleanup.elapsed()<Duration::from_millis(100){
        if !oe{match drain(&mut stdout,&mut out,&mut count){Ok(v)=>oe=v,Err(_)=>break}}
        if count>HARD_OUTPUT{break}
        if !ee{match drain(&mut stderr,&mut err,&mut count){Ok(v)=>ee=v,Err(_)=>break}}
        if !oe||!ee{thread::sleep(Duration::from_millis(1))}
    }
    if count>HARD_OUTPUT{receipt.stop=Stop::OutputLimit}
    receipt.cleanup_incomplete=(!oe||!ee)&&count<=HARD_OUTPUT;
    receipt.elapsed_ms=start.elapsed().as_millis().min(u64::MAX as u128) as u64;receipt.bytes_observed=count;
    receipt.truncated=count>MAX_OUTPUT||receipt.cleanup_incomplete;
    receipt.redacted=credential_marker(&[out.as_slice(),err.as_slice()].concat());
    if receipt.redacted{receipt.stdout="[output suppressed: credential-like marker]".into();}
    else{
        let (a,ta)=bounded_lossy(&out,MAX_OUTPUT);let (b,tb)=bounded_lossy(&err,MAX_OUTPUT-a.len());
        receipt.stdout=a;receipt.stderr=b;receipt.truncated|=ta||tb;
    }
    if let Some(n)=notice{n.finished(receipt.stop==Stop::Completed&&receipt.exit_code==Some(0)&&!receipt.cleanup_incomplete);}
    receipt
}

/// Trusted local-UID Rust source: compiler stdin is sealed data, generated ELF
/// is an ordinary owner-private file (not an executable memfd), exact digest
/// and pinned descriptor used at launch. This is not confinement against the
/// source author's same-UID access or a general untrusted compilation sandbox.
fn supervise_inline_rust(root:&Path,profile:&RuntimeProfile,compiler:&BoundTool,compiler_pin:&File,cwd:&File,local:&ToolRequest,fp:&str,grant:Option<&str>,input:File,limits:crate::trusted_workspace_script::Limits)->Result<ToolReceipt>{
    let start=Instant::now();
    private_dir(root)?;
    if compiler.alias!="rustc"||local.tool!="rustc"||!limits.valid()||!valid_hash(&compiler.sha256){return Err(Error::GrantMismatch)}
    // A rustup proxy can fail closed here, since ambient HOME/RUSTUP_HOME are
    // intentionally not passed. Owner must review its actual rustc compiler.
    let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|Error::Storage)?;
    let stage=root.join(format!("inline-rust-{}",sha(&nonce)));
    fs::DirBuilder::new().mode(0o700).create(&stage).map_err(|_|Error::UnsafeState)?;
    struct Cleanup{path:PathBuf,identity:Identity}
    impl Drop for Cleanup{fn drop(&mut self){
      if let Ok(md)=fs::symlink_metadata(&self.path){
       if md.is_dir()&&md.uid()==owner()&&md.mode()&0o7777==0o700&&(md.dev(),md.ino())==(self.identity.dev,self.identity.ino){
        // No recursive deletion, no following target links. Unexpected files
        // remain privately retained for owner review rather than auto-removal.
        let _=fs::remove_file(self.path.join("program"));
        let _=fs::remove_dir(&self.path);
       }
      }
    }}
    let stage_md=fs::symlink_metadata(&stage).map_err(|_|Error::UnsafeState)?;
    let _cleanup=Cleanup{path:stage.clone(),identity:Identity::from(&stage_md)};
    if !stage_md.is_dir()||stage_md.uid()!=owner()||stage_md.mode()&0o7777!=0o700||stage.canonicalize().map_err(|_|Error::UnsafeState)?!=stage{return Err(Error::UnsafeState)}
    let build_cwd=pin_absolute(&stage,true)?;exact_cwd(&build_cwd,&build_cwd)?;
    let image=stage.join("program");
    if fs::symlink_metadata(&image).is_ok(){return Err(Error::UnsafeState)}
    let mut compile=local.clone();
    compile.cwd=".".into();
    compile.args=vec!["--crate-name".into(),"eclipse_inline".into(),"--crate-type".into(),"bin".into(),"--edition=2024".into(),"--error-format=short".into(),"--color=never".into(),"--emit=link".into(),"-C".into(),"opt-level=0".into(),"-C".into(),"debuginfo=0".into(),"-o".into(),image.to_str().ok_or(Error::UnsafePath)?.into(),"-".into()];
    let empty=std::collections::BTreeMap::new();
    // One shared grant remains RUNNING for both compile and execution.
    let mut compiled=supervise_env(profile,compiler,compiler_pin,&build_cwd,&compile,fp,None,false,Some(&empty),Some((input,limits.clone())));
    let mut witness=InlineRustCompileProof{compiler_sha256:compiler.sha256.clone(),stop:compiled.stop.clone(),exit_code:compiled.exit_code,elapsed_ms:compiled.elapsed_ms,diagnostic_sha256:sha(&serde_json::to_vec(&(&compiled.stdout,&compiled.stderr,compiled.bytes_observed,compiled.truncated,compiled.redacted)).map_err(|_|Error::Uncertain)?),artifact_sha256:None,run_started:false};
    if compiled.cleanup_incomplete||compiled.stop==Stop::SupervisionError{return Err(Error::Uncertain)}
    if compiled.stop!=Stop::Completed||compiled.exit_code!=Some(0){compiled.rust_compile=Some(witness);return Ok(compiled)}
    let remaining=Duration::from_secs(local.timeout_seconds).checked_sub(start.elapsed()).unwrap_or_default().as_secs();
    if remaining==0{compiled.stop=Stop::Timeout;compiled.exit_code=None;compiled.rust_compile=Some(witness);return Ok(compiled)}
    profile.verify_identities()?;
    // Re-open exactly the private generated artifact. PRoot does not
    // guarantee sandboxing; these checks guard ordinary artifact drift.
    let m=fs::symlink_metadata(&image).map_err(|_|Error::Uncertain)?;
    if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.mode()&0o7022!=0||m.len()==0||m.len()>limits.file_size_mib*1024*1024||image.canonicalize().map_err(|_|Error::Uncertain)?!=image{return Err(Error::Uncertain)}
    fs::set_permissions(&image,fs::Permissions::from_mode(0o700)).map_err(|_|Error::Uncertain)?;
    let pin=pin_absolute(&image,false).map_err(|_|Error::Uncertain)?;
    let identity=Identity::from(&pin.metadata().map_err(|_|Error::Uncertain)?);
    if identity.uid!=owner()||identity.mode&0o7777!=0o700||identity.nlink!=1{return Err(Error::Uncertain)}
    let digest=hash_pinned(&pin,&identity,limits.file_size_mib*1024*1024).map_err(|_|Error::Uncertain)?;
    let mut magic=[0u8;4];if pin.read_at(&mut magic,0).map_err(|_|Error::Uncertain)?!=4||magic!=*b"\x7fELF"{return Err(Error::Uncertain)}
    check_identity("inline-rust-path",&identity,&Identity::from(&fs::symlink_metadata(&image).map_err(|_|Error::Uncertain)?)).map_err(|_|Error::Uncertain)?;
    let generated=BoundTool{alias:local.tool.clone(),file:BoundPath{path:image.clone(),canonical:image.clone(),identity},sha256:digest.clone()};
    witness.artifact_sha256=Some(digest);
    let mut request=local.clone();request.timeout_seconds=remaining;
    let null=File::open("/dev/null").map_err(|_|Error::Uncertain)?;
    let mut ran=supervise_env(profile,&generated,&pin,cwd,&request,fp,grant,false,Some(&empty),Some((null,limits)));
    ran.elapsed_ms=start.elapsed().as_millis().min(u64::MAX as u128)as u64;
    witness.run_started=ran.stop!=Stop::SpawnError;ran.rust_compile=Some(witness);
    Ok(ran)
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{os::unix::fs::symlink,sync::atomic::{AtomicUsize,Ordering}};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    const DOC:&str="synthetic-runtime-profile-doc";
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let n=NEXT.fetch_add(1,Ordering::Relaxed);
            let root=std::env::temp_dir().canonicalize().unwrap().join(format!("runtime-profile-tests-{}-{n}",std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
        fn mkdir(&self,name:&str)->PathBuf{
            let p=self.0.join(name);fs::DirBuilder::new().mode(0o700).create(&p).unwrap();p
        }
        fn executable(&self,name:&str,script:&str)->PathBuf{
            let p=self.0.join(name);fs::write(&p,script).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();p
        }
        fn profile(&self)->RuntimeProfile{
            let bin=self.mkdir("bin");
            let script=self.executable("bin/fake-tool","#!/bin/sh\nprintf '%s|%s|%s' \"$1\" \"${HOME-unset}\" \"${GOOGLE_APPLICATION_CREDENTIALS-unset}\"\n");
            RuntimeProfile::review_local("profile-test01",&[review(&bin)],&[],None,
              &[ReviewedTool{alias:"fake".into(),executable:review(&script)}]).unwrap()
        }
        fn runner(&self,p:RuntimeProfile)->ProfileRunner{
            ProfileRunner::create(&self.0.join("rust-runtime-stage"),DOC,p).unwrap()
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn review(p:&Path)->ReviewedPath{ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()}}
    fn request(r:&ProfileRunner,id:&str,arg:&str)->ToolRequest{
        ToolRequest{id:id.into(),profile_digest:r.profile_digest().into(),tool:"fake".into(),
            args:vec![arg.into()],cwd:".".into(),timeout_seconds:5}
    }

    #[test]
    fn worker_profile_hold_is_timestamp_only_and_never_returns_runner(){
        let t=Temp::new();let stale=t.runner(t.profile());
        let stale_root=stale.root.clone();let digest=stale.profile_digest().to_owned();drop(stale);
        let independent=Temp::new();let other=independent.runner(independent.profile());
        let other_root=other.root.clone();let other_digest=other.profile_digest().to_owned();drop(other);
        std::thread::sleep(Duration::from_millis(20));
        let marker=t.0.join("bin/temporary-marker");
        fs::write(&marker,b"temporary").unwrap();fs::remove_file(marker).unwrap();
        assert!(ProfileRunner::open_for_worker(&stale_root,DOC,&digest).unwrap().is_none());
        assert!(matches!(ProfileRunner::open(&stale_root,DOC,&digest),Err(Error::Changed)));
        assert!(ProfileRunner::open_for_worker(&other_root,DOC,&other_digest).unwrap().is_some());
        fs::write(t.0.join("bin/fake-tool"),b"changed bytes").unwrap();
        assert!(ProfileRunner::open_for_worker(&stale_root,DOC,&digest).is_err());
        assert!(ProfileRunner::open_for_worker(&other_root,DOC,&other_digest).unwrap().is_some());
    }

    #[test]
    fn exact_gemini_refresh_preserves_prior_profile_and_refuses_other_tool_drift(){
        let tmp=Temp::new();let bin=tmp.mkdir("refresh-bin");
        let gemini=tmp.executable("refresh-bin/gemini","#!/bin/sh\nprintf old\n");
        let git=tmp.executable("refresh-bin/git","#!/bin/sh\nprintf git\n");
        let profile=RuntimeProfile::review_local("refresh-test",&[review(&bin)],&[],None,&[
          ReviewedTool{alias:"gemini".into(),executable:review(&gemini)},ReviewedTool{alias:"git".into(),executable:review(&git)}]).unwrap();
        let old_hash=profile.digest().unwrap();let r=tmp.runner(profile);let old_root=r.root.clone();drop(r);
        let before=fs::read(old_root.join("profile.json")).unwrap();
        fs::write(&gemini,b"#!/bin/sh\nprintf updated-gemini\n").unwrap();
        let (fresh,report)=RuntimeProfile::prepare_exact_gemini_refresh(&old_root,DOC).unwrap();
        assert_ne!(fresh.digest().unwrap(),old_hash);assert!(report["gemini_change"]["candidate_sha256"].is_string());
        let next=ProfileRunner::create(&tmp.0.join("rust-runtime-successor"),DOC,fresh).unwrap();
        assert_eq!(fs::read(old_root.join("profile.json")).unwrap(),before);
        assert!(matches!(ProfileRunner::open_existing(&old_root,DOC),Err(Error::Changed)));
        assert!(next.verify_reviewed_tool_hash("git").is_ok());
        fs::write(&git,b"#!/bin/sh\nprintf changed-other-tool\n").unwrap();
        assert!(matches!(RuntimeProfile::prepare_exact_gemini_refresh(&old_root,DOC),Err(Error::Changed)));
    }

    // The child executable is the Rust test harness itself: no /bin/bash,
    // interpreter, rustup installation, network call or external tool needed.
    #[test]
    #[ignore = "invoked explicitly by native direct-task tests"]
    fn native_task_child_print(){
        println!("native-rust-fixture: {}", 6*7);
        assert!(std::env::var_os("HOME").is_none());
        assert!(std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").is_none());
    }
    #[test]
    #[ignore = "invoked explicitly by native direct-task tests"]
    fn native_task_child_sleep(){
        std::thread::sleep(Duration::from_secs(10));
    }
    fn direct_fixture(tmp:&Temp)->(ProfileRunner,PathBuf,String){
        let bin=tmp.mkdir("native-bin");
        let binary=bin.join("rust-fixture");
        fs::copy(std::env::current_exe().unwrap(),&binary).unwrap();
        fs::set_permissions(&binary,fs::Permissions::from_mode(0o500)).unwrap();
        let profile=RuntimeProfile::review_local("native-fixture-profile",&[review(&bin)],&[],None,
            &[ReviewedTool{alias:"rust-fixture".into(),executable:review(&binary)}]).unwrap();
        let digest=profile.tools[0].sha256.clone();
        (tmp.runner(profile),binary,digest)
    }
    fn native_task(r:&ProfileRunner,id:&str,digest:&str,child:&str,timeout:u64)->NativeRustTask{
        let module=module_path!().split_once("::").unwrap().1;
        NativeRustTask{schema_version:1,id:id.into(),artifact:"rust-fixture".into(),
            artifact_sha256:digest.into(),profile_digest:r.profile_digest().into(),
            argv:vec!["--ignored".into(),"--exact".into(),format!("{module}::{child}"),"--nocapture".into()],
            cwd:".".into(),timeout_seconds:timeout}
    }
    #[test]
    fn direct_native_rust_exact_approval_receipt_and_replay(){
        let tmp=Temp::new();let (mut r,_binary,digest)=direct_fixture(&tmp);
        let task=native_task(&r,"native-fixture-one",&digest,"native_task_child_print",5);
        let raw=serde_json::to_string(&task).unwrap();
        assert_eq!(NativeRustTask::parse(&raw).unwrap(),task);
        assert!(NativeRustTask::parse(&raw.replacen("\"schema_version\":1","\"schema_version\":1,\"schema_version\":1",1)).is_err());
        assert!(r.execute_native(DOC,&task).is_err());
        r.approve_native_local("native-grant-one",&task,unix_now().unwrap()+60).unwrap();
        let mut changed=task.clone();changed.argv.push("--list".into());
        assert_eq!(r.execute_native(DOC,&changed).unwrap_err(),Error::GrantMismatch);
        let mut changed=task.clone();changed.artifact_sha256="0".repeat(64);
        assert_eq!(r.execute_native(DOC,&changed).unwrap_err(),Error::GrantMismatch);
        assert_eq!(r.execute(DOC,&task.tool_request().unwrap()).unwrap_err(),Error::GrantMismatch);
        let receipt=r.execute_native(DOC,&task).unwrap();
        assert_eq!(receipt.stop,Stop::Completed);assert_eq!(receipt.exit_code,Some(0));
        assert!(receipt.stdout.contains("native-rust-fixture: 42"));
        assert_eq!(receipt.native_artifact_sha256.as_deref(),Some(digest.as_str()));
        assert_eq!(r.execute_native(DOC,&task).unwrap_err(),Error::Consumed);
        let profile=r.profile_digest().to_owned();drop(r);
        let mut r=ProfileRunner::open(&tmp.0.join("rust-runtime-stage"),DOC,&profile).unwrap();
        assert_eq!(r.receipt(&task.id).unwrap(),Some(receipt));
        assert_eq!(r.execute_native(DOC,&task).unwrap_err(),Error::Consumed);
        let generic=native_task(&r,"native-generic-two",&digest,"native_task_child_print",5);
        r.approve_local("native-generic-grant",&generic.tool_request().unwrap(),unix_now().unwrap()+60).unwrap();
        assert_eq!(r.execute_native(DOC,&generic).unwrap_err(),Error::GrantMismatch);
    }
    #[test]
    fn direct_native_rust_timeout_and_modified_artifact_fail_closed(){
        let tmp=Temp::new();let (mut r,binary,digest)=direct_fixture(&tmp);
        let task=native_task(&r,"native-timeout-one",&digest,"native_task_child_sleep",1);
        r.approve_native_local("native-timeout-grant",&task,unix_now().unwrap()+60).unwrap();
        let receipt=r.execute_native(DOC,&task).unwrap();
        assert_eq!(receipt.stop,Stop::Timeout);
        assert!(!receipt.cleanup_incomplete);
        let task=native_task(&r,"native-tamper-one",&digest,"native_task_child_print",5);
        r.approve_native_local("native-tamper-grant",&task,unix_now().unwrap()+60).unwrap();
        fs::set_permissions(&binary,fs::Permissions::from_mode(0o700)).unwrap();
        let mut file=OpenOptions::new().append(true).open(&binary).unwrap();
        file.write_all(b"modified").unwrap();drop(file);
        assert!(matches!(r.execute_native(DOC,&task),Err(Error::Changed|Error::UnsafePath)));
        assert_eq!(r.receipt(&task.id).unwrap(),None);
    }
    #[test]
    fn direct_native_refuses_interpreter_scripts_even_if_reviewed(){
        let tmp=Temp::new();let mut r=tmp.runner(tmp.profile());
        let digest=r.profile.tools[0].sha256.clone();
        let mut task=native_task(&r,"native-not-elf",&digest,"native_task_child_print",5);
        task.artifact="fake".into();
        assert_eq!(r.approve_native_local("native-not-elf-grant",&task,unix_now().unwrap()+60).unwrap_err(),Error::InvalidRequest);
    }


    #[test]
    fn native_readable_descriptor_hash_repeated_large_and_mutation_refused(){
        use std::io::{Seek,SeekFrom};
        let tmp=Temp::new();let bin=tmp.mkdir("native-reader-bin");
        let file=bin.join("reviewed-bytes");
        let size=16*1024*1024_u64;
        let mut writer=OpenOptions::new().create_new(true).write(true).mode(0o700).open(&file).unwrap();
        writer.write_all(b"native-test").unwrap();writer.set_len(size).unwrap();drop(writer);
        let (bound,fd)=bound_pin(&review(&file),false).unwrap();
        let expected=sha(&fs::read(&file).unwrap());
        // A duplicate file descriptor shares the cursor; read_at must ignore
        // the shared cursor and hash the full approved bytes each time.
        let mut cursor=fd.try_clone().unwrap();cursor.seek(SeekFrom::Start(4096)).unwrap();
        assert_eq!(hash_pinned(&fd,&bound.identity,MAX_BINARY).unwrap(),expected);
        assert_eq!(cursor.stream_position().unwrap(),4096);
        assert_eq!(hash_pinned(&fd,&bound.identity,MAX_BINARY).unwrap(),expected);
        let mut changed=OpenOptions::new().write(true).open(&file).unwrap();
        changed.seek(SeekFrom::End(0)).unwrap();changed.write_all(b"x").unwrap();drop(changed);
        assert_eq!(hash_pinned(&fd,&bound.identity,MAX_BINARY).unwrap_err(),Error::Changed);
        assert!(matches!(reopen(&bound,false),Err(Error::Changed)));
    }
    #[test]
    fn native_readable_descriptor_rejects_symlink_nonregular_and_unsafe_mode(){
        let tmp=Temp::new();let dir=tmp.mkdir("native-reader-unsafe");
        let file=tmp.executable("native-reader-unsafe/exe","synthetic");
        let link=dir.join("link");symlink(&file,&link).unwrap();
        // Absolute canonical object opener must not follow symbolic links.
        assert!(pin_absolute(&link,false).is_err());
        let fifo=dir.join("fifo");let name=CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);
        assert!(pin_absolute(&fifo,false).is_err());
        assert!(pin_absolute(&dir,false).is_err());
        fs::set_permissions(&file,fs::Permissions::from_mode(0o722)).unwrap();
        assert!(pin_absolute(&file,false).is_err());
    }

    #[test]
    fn large_reviewed_aliases_rehashed_once_per_preflight_without_skipping_identity(){
        let tmp=Temp::new();
        let bin=tmp.mkdir("large-bin");
        let executable=tmp.executable("large-bin/tool","#!/bin/sh\nexit 0\n");
        // A sparse synthetic 32MiB executable fixture: never executed.
        let bytes=32*1024*1024_u64;
        OpenOptions::new().write(true).open(&executable).unwrap().set_len(bytes).unwrap();
        let alias=bin.join("alias");
        symlink(&executable,&alias).unwrap();
        let profile=RuntimeProfile::review_local("profile-large-alias",&[review(&bin)],&[],None,&[
            ReviewedTool{alias:"tool".into(),executable:review(&executable)},
            ReviewedTool{alias:"alias".into(),executable:review(&alias)},
        ]).unwrap();
        for _ in 0..2{
            let stats=profile.verify_script_tools().unwrap();
            assert_eq!(stats.unique_executables,1);
            assert_eq!(stats.bytes_hashed,bytes);
        }
        let mut changed=OpenOptions::new().write(true).open(&executable).unwrap();
        changed.write_all(b"changed").unwrap();
        assert!(profile.verify_script_tools().is_err());
    }
    #[test]
    fn isolated_home_is_digest_bound_private_empty_and_default_digest_unchanged(){
        let tmp=Temp::new();let profile=tmp.profile();
        let serialized=serde_json::to_vec(&profile).unwrap();
        assert!(!String::from_utf8_lossy(&serialized).contains("isolated_home"));
        let home=tmp.mkdir("isolated-home");let xdg=tmp.mkdir("isolated-config");
        fs::write(xdg.join("preexisting"),b"synthetic").unwrap();
        assert!(profile.clone().with_isolated_home(&home,&xdg).is_err());
        fs::remove_file(xdg.join("preexisting")).unwrap();
        let isolated=profile.clone().with_isolated_home(&home,&xdg).unwrap();
        assert_ne!(profile.digest().unwrap(),isolated.digest().unwrap());
        let mut runner=tmp.runner(isolated);
        let request=request(&runner,"runtime-isolated01","safe");
        runner.approve_local("grant-isolated01",&request,unix_now().unwrap()+60).unwrap();
        let receipt=runner.execute(DOC,&request).unwrap();
        assert_eq!(receipt.stop,Stop::Completed);
        assert_eq!(receipt.stdout,format!("safe|{}|unset",home.display()));
        fs::set_permissions(&xdg,fs::Permissions::from_mode(0o755)).unwrap();
        assert!(runner.profile.verify_identities().is_err());
    }
    #[test]
    fn exact_tool_profile_argv_env_and_one_use_receipt(){
        if std::env::var_os("RUNTIME_PROFILE_ENV_TEST_CHILD").is_none(){
            let name=format!("{}::exact_tool_profile_argv_env_and_one_use_receipt",module_path!().split_once("::").unwrap().1);
            let status=Command::new(std::env::current_exe().unwrap()).args(["--exact",&name])
                .env("RUNTIME_PROFILE_ENV_TEST_CHILD","1").env("HOME","synthetic-home")
                .env("GOOGLE_APPLICATION_CREDENTIALS","synthetic-secret-path").status().unwrap();
            assert!(status.success());return
        }
        let tmp=Temp::new();let profile=tmp.profile();let mut runner=tmp.runner(profile);
        let r=request(&runner,"runtime-request01","literal ; not shell");
        runner.approve_local("grant-runtime01",&r,unix_now().unwrap()+120).unwrap();
        let mut forged=r.clone();forged.args=vec!["different".into()];
        assert_eq!(runner.execute(DOC,&forged).unwrap_err(),Error::GrantMismatch);
        let result=runner.execute(DOC,&r).unwrap();
        assert_eq!(result.stop,Stop::Completed);assert_eq!(result.exit_code,Some(0));
        assert_eq!(result.stdout,"literal ; not shell|unset|unset");
        assert_eq!(runner.execute(DOC,&r).unwrap_err(),Error::Consumed);
        let digest=runner.profile_digest().to_owned();drop(runner);
        let mut runner=ProfileRunner::open(&tmp.0.join("rust-runtime-stage"),DOC,&digest).unwrap();
        assert_eq!(runner.receipt(&r.id).unwrap(),Some(result));
        assert_eq!(runner.execute(DOC,&r).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn explicit_paths_symlink_targets_venv_and_env_keys(){
        let tmp=Temp::new();let actual=tmp.mkdir("real-bin");let venv=tmp.mkdir("venv");
        let bin=tmp.mkdir("venv/bin");let imports=tmp.mkdir("imports");
        fs::write(venv.join("pyvenv.cfg"),"home = /synthetic\n").unwrap();
        let tool=tmp.executable("real-bin/fake","#!/bin/sh\nprintf '%s|%s|%s' \"$VIRTUAL_ENV\" \"$PYTHONPATH\" \"$PATH\"\n");
        symlink(&tool,bin.join("fake")).unwrap();
        let profile=RuntimeProfile::review_local("profile-venv01",&[review(&bin),review(&actual)],&[review(&imports)],Some(&review(&venv)),
            &[ReviewedTool{alias:"fake".into(),executable:review(&bin.join("fake"))}]).unwrap();
        assert_eq!(profile.tools[0].file.canonical,tool);
        let env=profile.clone();let mut runner=tmp.runner(profile);
        let r=request(&runner,"runtime-venv01","unused");
        runner.approve_local("grant-venv01",&r,unix_now().unwrap()+60).unwrap();
        let receipt=runner.execute(DOC,&r).unwrap();
        assert_eq!(receipt.stop,Stop::Completed);
        assert_eq!(receipt.stdout,format!("{}|{}|{}:{}",venv.display(),imports.display(),bin.display(),actual.display()));
        // No alias auto-discovery. Canonical target has to be approved exactly.
        let wrong=ReviewedPath{path:bin.join("fake"),canonical:actual.join("wrong")};
        assert!(RuntimeProfile::review_local("profile-invalid01",&[review(&bin)],&[],None,&[ReviewedTool{alias:"fake".into(),executable:wrong}]).is_err());
        fs::write(venv.join("pyvenv.cfg"),"home = /changed\n").unwrap();
        assert!(env.verify_identities().is_err());
    }
    #[test]
    fn binary_or_symlink_change_after_approval_denied_no_replay(){
        let tmp=Temp::new();let profile=tmp.profile();let mut runner=tmp.runner(profile);
        let r=request(&runner,"runtime-change01","ok");runner.approve_local("grant-change01",&r,unix_now().unwrap()+60).unwrap();
        fs::write(tmp.0.join("bin/fake-tool"),"#!/bin/sh\nprintf changed\n").unwrap();
        assert!(matches!(runner.execute(DOC,&r),Err(Error::Changed|Error::UnsafePath)));
        assert_eq!(runner.receipt(&r.id).unwrap(),None);
    }
    #[test]
    fn profile_file_change_and_wrong_digest_or_doc_refused(){
        let tmp=Temp::new();let profile=tmp.profile();let mut runner=tmp.runner(profile);
        let r=request(&runner,"runtime-profile01","safe");runner.approve_local("grant-profile01",&r,unix_now().unwrap()+60).unwrap();
        let mut changed=r.clone();changed.profile_digest="a".repeat(64);
        assert_eq!(runner.execute(DOC,&changed).unwrap_err(),Error::GrantMismatch);
        assert_eq!(runner.execute("wrong-test-doc-12345",&r).unwrap_err(),Error::WrongDocument);
        let mut profile=runner.profile.clone();profile.id="another-profile".into();
        fs::write(runner.root.join("profile.json"),serde_json::to_vec(&profile).unwrap()).unwrap();
        assert_eq!(runner.execute(DOC,&r).unwrap_err(),Error::Changed);
        let digest=runner.digest.clone();drop(runner);
        assert!(matches!(ProfileRunner::open(&tmp.0.join("rust-runtime-stage"),DOC,&digest),Err(Error::Changed)));
    }
    #[test]
    fn expiry_and_uncertain_claim_never_replayed(){
        let tmp=Temp::new();let profile=tmp.profile();let mut runner=tmp.runner(profile);
        let r=request(&runner,"runtime-expire01","safe");runner.approve_local("grant-expire01",&r,unix_now().unwrap()+60).unwrap();
        runner.conn.execute("UPDATE grants SET expires=1 WHERE id=?1",[&r.id]).unwrap();
        assert_eq!(runner.execute(DOC,&r).unwrap_err(),Error::Expired);
        let r=request(&runner,"runtime-interrupt01","safe");runner.approve_local("grant-interrupt01",&r,unix_now().unwrap()+60).unwrap();
        runner.conn.execute("UPDATE grants SET state='RUNNING' WHERE id=?1",[&r.id]).unwrap();
        let digest=runner.digest.clone();drop(runner);
        let mut runner=ProfileRunner::open(&tmp.0.join("rust-runtime-stage"),DOC,&digest).unwrap();
        assert_eq!(runner.execute(DOC,&r).unwrap_err(),Error::Uncertain);
        assert_eq!(runner.receipt(&r.id).unwrap_err(),Error::Uncertain);
        assert_eq!(runner.approve_local("grant-new-001",&r,unix_now().unwrap()+60).unwrap_err(),Error::Consumed);
    }
    #[test]
    fn unsafe_paths_and_directory_tamper_fail_closed(){
        let tmp=Temp::new();let profile=tmp.profile();
        let other=tmp.mkdir("unreviewed");
        let wrong=ReviewedPath{path:tmp.0.join("bin/fake-tool"),canonical:other};
        assert!(RuntimeProfile::review_local("profile-wrong01",&[review(&tmp.0.join("bin"))],&[],None,&[ReviewedTool{alias:"fake".into(),executable:wrong}]).is_err());
        fs::set_permissions(tmp.0.join("bin"),fs::Permissions::from_mode(0o777)).unwrap();
        assert!(profile.verify_identities().is_err());
        let mut bad=ToolRequest{id:"runtime-invalid01".into(),profile_digest:"a".repeat(64),tool:"fake".into(),args:vec![],cwd:"../other".into(),timeout_seconds:5};
        assert!(bad.fingerprint().is_err());bad.cwd=".".into();bad.args=vec!["bad\0arg".into()];
        assert!(bad.fingerprint().is_err());
    }
    #[test]
    fn timeout_and_sensitive_output_redacted(){
        let tmp=Temp::new();let bin=tmp.mkdir("bin");
        let tool=tmp.executable("bin/fake","#!/bin/sh\nif [ \"$1\" = timeout ]; then /bin/sleep 30 & wait; else printf 'access_token=synthetic-marker'; fi\n");
        let profile=RuntimeProfile::review_local("profile-timeout01",&[review(&bin)],&[],None,
            &[ReviewedTool{alias:"fake".into(),executable:review(&tool)}]).unwrap();
        let mut runner=tmp.runner(profile);
        let mut r=request(&runner,"runtime-timeout01","timeout");r.timeout_seconds=1;
        runner.approve_local("grant-timeout01",&r,unix_now().unwrap()+60).unwrap();
        let receipt=runner.execute(DOC,&r).unwrap();assert_eq!(receipt.stop,Stop::Timeout);assert_eq!(receipt.signal,Some(9));assert!(!receipt.cleanup_incomplete);
        let r=request(&runner,"runtime-redacted01","redact");
        runner.approve_local("grant-redacted01",&r,unix_now().unwrap()+60).unwrap();
        let receipt=runner.execute(DOC,&r).unwrap();assert!(receipt.redacted);assert!(!receipt.stdout.contains("synthetic-marker"));
    }
}
