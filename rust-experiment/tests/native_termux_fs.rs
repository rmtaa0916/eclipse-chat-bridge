//! Staged native POSIX filesystem primitives. NOT a request handler or an
//! authorization grant. Compile outside PRoot for Android's native ABI.
//! An owner must select and pin a private, non-secret physical workspace.
//! Caller must enforce the shared exact one-use dispatch grant, expiry, receipt
//! and recovery gates before using any primitive. No independent network/CLI.
//!
//! POSIX component pins avoid symlink following, but do not provide a sandbox
//! against a malicious process with the same UID moving/mounting directories.
//! Require owner-controlled directory topology and no concurrent outside moves
//! or mounts; revalidate root/parent identity before and after use. Same-device
//! bind mounts cannot be identified by st_dev alone. Do not enable on PRoot.
use std::{
    ffi::{CStr, CString}, fs::{File, Metadata},
    io::{Read, Write}, os::unix::{ffi::OsStrExt, fs::MetadataExt, io::{AsRawFd, FromRawFd, IntoRawFd}},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_BYTES: usize = 2_000_000;
const MAX_SCAN: usize = 10_000;
const MAX_ENTRIES: usize = 300;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsafePath, Root, Changed, UnsupportedHost, Io, TooLarge, Sensitive,
    WriteUnavailable, AlreadyExists, PublishedUncertain,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootIdentity { pub device: u64, pub inode: u64, pub uid: u32 }
impl RootIdentity {
    fn from(m: &Metadata) -> Self { Self { device: m.dev(), inode: m.ino(), uid: m.uid() } }
}
fn uid() -> u32 { unsafe { libc::geteuid() } }
fn protected(name: &str) -> bool {
    let s = name.to_ascii_lowercase();
    s.starts_with('.') || ["credential","password","secret","token","oauth","keyring","gcloud","ssh","cookie"].iter().any(|x| s.contains(x))
        || ["id_rsa","id_ed25519","id_ecdsa","id_dsa","authorized_keys","known_hosts","login data"].contains(&s.as_str())
        || [".pem",".key",".p12",".pfx",".sqlite",".db"].iter().any(|x|s.ends_with(x))
}
fn safe_bytes(bytes: &[u8]) -> Result<()> {
    // Defense in depth only; owner selection must exclude confidential data.
    if std::str::from_utf8(bytes).is_err() || bytes.contains(&0) { return Err(Error::Sensitive); }
    let l = bytes.to_ascii_lowercase();
    for p in ["private key-----","refresh_token","access_token","client_secret","authorization: bearer","api_key","password=","ghp_","github_pat_","ya29."] {
        if l.windows(p.len()).any(|w|w == p.as_bytes()) { return Err(Error::Sensitive); }
    }
    Ok(())
}
fn strict_parts(path: &str, allow_root: bool) -> Result<Vec<&str>> {
    if path == "" && allow_root { return Ok(vec![]); }
    if path.is_empty() || path.len()>4096 || path.trim()!=path || path.starts_with('~') || path.contains('\\') || path.chars().any(char::is_control) { return Err(Error::UnsafePath); }
    let parts: Vec<_> = path.split('/').collect();
    if parts.len()>64 || parts.iter().any(|p| p.is_empty() || *p=="." || *p==".." || protected(p)) {return Err(Error::UnsafePath)}
    Ok(parts)
}
fn cstr(s: &[u8]) -> Result<CString> { CString::new(s).map_err(|_|Error::UnsafePath) }
fn call_error() -> Error {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ELOOP | libc::ENOTDIR | libc::EXDEV) => Error::UnsafePath,
        Some(libc::EEXIST) => Error::AlreadyExists,
        _ => Error::Io,
    }
}
fn open_at(dir: &File, name: &[u8], flags: libc::c_int, mode: libc::mode_t) -> Result<File> {
    let name = cstr(name)?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(),name.as_ptr(),flags|libc::O_CLOEXEC|libc::O_NOFOLLOW,mode) };
    if fd < 0 { return Err(call_error()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}
// The Android app sandbox may forbid linkat, even for private files. Use
// Bionic's documented API-30 renameat2 entry point with RENAME_NOREPLACE,
// never raw syscalls or a fallback to clobbering rename. The dynamic lookup
// allows older Android versions to report capability absence safely.
#[cfg(target_os="android")]
fn publish_no_replace(dir:&File,from:&CStr,to:&CStr)->Result<bool>{
    type RenameAt2=unsafe extern "C" fn(libc::c_int,*const libc::c_char,libc::c_int,*const libc::c_char,libc::c_uint)->libc::c_int;
    let symbol=unsafe {libc::dlsym(libc::RTLD_DEFAULT,b"renameat2\0".as_ptr().cast())};
    if symbol.is_null(){
        #[cfg(test)] eprintln!("native-create publish=renameat2 symbol unavailable");
        return Err(Error::WriteUnavailable)
    }
    let rename:RenameAt2=unsafe{std::mem::transmute(symbol)};
    // RENAME_NOREPLACE=(1<<0), public Bionic stdio.h API. No other flags.
    let rc=unsafe{rename(dir.as_raw_fd(),from.as_ptr(),dir.as_raw_fd(),to.as_ptr(),1)};
    if rc==0{return Ok(false)}
    let errno=std::io::Error::last_os_error().raw_os_error();
    #[cfg(test)] eprintln!("native-create publish=renameat2 errno={errno:?}");
    match errno{
        Some(libc::EEXIST)=>Err(Error::AlreadyExists),
        Some(libc::EACCES | libc::EPERM | libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)=>Err(Error::WriteUnavailable),
        _=>Err(Error::Io),
    }
}
#[cfg(target_os="linux")]
fn publish_no_replace(dir:&File,from:&CStr,to:&CStr)->Result<bool>{
    if unsafe{libc::linkat(dir.as_raw_fd(),from.as_ptr(),dir.as_raw_fd(),to.as_ptr(),0)}==0 {return Ok(true)}
    #[cfg(test)] eprintln!("native-create publish=linkat errno={:?}",std::io::Error::last_os_error().raw_os_error());
    Err(call_error())
}
fn met(f: &File) -> Result<Metadata> { f.metadata().map_err(|_|Error::Io) }
fn safe_dir(m: &Metadata, device: u64) -> bool {
    m.is_dir() && m.uid()==uid() && m.dev()==device && m.mode()&0o022==0
}
fn safe_regular(m: &Metadata, device: u64) -> bool {
    m.is_file() && m.uid()==uid() && m.dev()==device && m.nlink()==1 && m.mode()&0o022==0
}
fn same(a:&Metadata,b:&Metadata) -> bool {
    RootIdentity::from(a)==RootIdentity::from(b) && a.len()==b.len() && a.mode()==b.mode()
      && a.mtime()==b.mtime() && a.mtime_nsec()==b.mtime_nsec() && a.ctime()==b.ctime()
      && a.ctime_nsec()==b.ctime_nsec() && a.nlink()==b.nlink()
}
fn native_host() -> Result<()> {
    // Traced processes (including normal PRoot) must never use this adapter.
    // Android build target is mandatory at integration time; Linux for tests.
    let status = std::fs::read_to_string("/proc/self/status").map_err(|_|Error::UnsupportedHost)?;
    if status.lines().find_map(|line|line.strip_prefix("TracerPid:")).map(str::trim)!=Some("0") {
        return Err(Error::UnsupportedHost);
    }
    Ok(())
}
fn absolute_root(path: &Path) -> Result<File> {
    if !path.is_absolute() || path==Path::new("/") {return Err(Error::Root)}
    let raw = path.as_os_str().as_bytes();
    let components = raw[1..].split(|b|*b==b'/').collect::<Vec<_>>();
    if components.len()>128 || components.iter().any(|p|p.is_empty()||*p==b"."||*p==b"..") {return Err(Error::Root)}
    // Android may grant directory search but deny reading/listing ancestors
    // (notably / and /data). O_PATH pins them without requiring directory
    // read access. Still require O_DIRECTORY + O_NOFOLLOW for every component;
    // never use canonicalization on remotely supplied paths.
    let slash=cstr(b"/")?;
    let rawfd=unsafe {libc::open(slash.as_ptr(),libc::O_PATH|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC)};
    if rawfd<0 {
        #[cfg(test)] eprintln!("native-root anchor failed errno={:?}",std::io::Error::last_os_error().raw_os_error());
        return Err(Error::Root)
    }
    let mut fd=unsafe {File::from_raw_fd(rawfd)};
    for (index,p) in components.into_iter().enumerate() {
        fd=match open_at(&fd,p,libc::O_PATH|libc::O_DIRECTORY,0) {
            Ok(f)=>f,
            Err(e)=>{
                #[cfg(test)] eprintln!("native-root component={} refused code={:?}",index,e);
                return Err(e)
            }
        };
        if !met(&fd)?.is_dir(){return Err(Error::Root)}
    }
    Ok(fd)
}
pub struct NativeRoot {
    physical: PathBuf,
    identity: RootIdentity,
    fd: File,
}
impl NativeRoot {
    /// Call only with the authority's enrolled physical root/device/inode/UID.
    /// Not a mechanism for arbitrary callers to enroll themselves.
    pub fn open(physical: &Path, identity: RootIdentity) -> Result<Self> {
        native_host()?;
        let fd = absolute_root(physical)?;
        let m=met(&fd)?;
        if !safe_dir(&m,identity.device) || RootIdentity::from(&m)!=identity {
            #[cfg(test)] eprintln!("native-root identity: directory={} owner={} device={} inode={} private={}",m.is_dir(),m.uid()==identity.uid && m.uid()==uid(),m.dev()==identity.device,m.ino()==identity.inode,m.mode()&0o022==0);
            return Err(Error::Root);
        }
        Ok(Self{physical:physical.to_owned(),identity,fd})
    }
    fn root_current(&self) -> Result<()> {
        let actual=absolute_root(&self.physical)?;
        let m=met(&actual)?;
        if !safe_dir(&m,self.identity.device) || RootIdentity::from(&m)!=self.identity { return Err(Error::Changed); }
        Ok(())
    }
    fn dir(&self, parts: &[&str]) -> Result<File> {
        self.root_current()?;
        let mut fd=open_at(&self.fd,b".",libc::O_RDONLY|libc::O_DIRECTORY,0)?;
        for p in parts {
            fd=open_at(&fd,p.as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,0)?;
            if !safe_dir(&met(&fd)?,self.identity.device) {return Err(Error::UnsafePath)}
        }
        Ok(fd)
    }
    fn parent_current(&self, parts:&[&str], pin:&File) -> Result<()> {
        let again=self.dir(parts)?;
        if RootIdentity::from(&met(&again)?)!=RootIdentity::from(&met(pin)?) {return Err(Error::Changed)}
        Ok(())
    }
    pub fn read_text(&self, relative:&str, limit:usize) -> Result<Vec<u8>> {
        if limit==0 || limit>MAX_BYTES {return Err(Error::TooLarge)}
        let parts=strict_parts(relative,false)?;
        let (name,parents)=parts.split_last().ok_or(Error::UnsafePath)?;
        let parent=self.dir(parents)?;
        // O_PATH pins without triggering a FIFO/device open. O_NOFOLLOW may
        // return a symlink descriptor; safe_regular must explicitly reject it.
        let pin=open_at(&parent,name.as_bytes(),libc::O_PATH,0)?;
        let before=met(&pin)?;
        if !safe_regular(&before,self.identity.device) {return Err(Error::UnsafePath)}
        if before.len()>limit as u64 {return Err(Error::TooLarge)}
        let mut file=File::open(format!("/proc/self/fd/{}",pin.as_raw_fd())).map_err(|_|Error::UnsupportedHost)?;
        if !same(&before,&met(&file)?) {return Err(Error::Changed)}
        let mut result=Vec::new();
        Read::by_ref(&mut file).take((limit+1) as u64).read_to_end(&mut result).map_err(|_|Error::Io)?;
        let re=open_at(&parent,name.as_bytes(),libc::O_PATH,0)?;
        if result.len()>limit || result.len() as u64!=before.len() || !same(&before,&met(&file)?) || !same(&before,&met(&re)?) {return Err(Error::Changed)}
        self.parent_current(parents,&parent)?;
        safe_bytes(&result)?;
        Ok(result)
    }
    pub fn list(&self, relative:&str) -> Result<(Vec<String>,bool)> {
        let parts=strict_parts(relative,true)?;
        let parent=self.dir(&parts)?;
        let copy=open_at(&parent,b".",libc::O_RDONLY|libc::O_DIRECTORY,0)?;
        let raw=copy.into_raw_fd();
        let ptr=unsafe { libc::fdopendir(raw) };
        if ptr.is_null() {unsafe {libc::close(raw)};return Err(Error::Io)}
        let stream=DirStream(ptr);
        let mut names=Vec::new();
        let mut scanned=0;
        loop {
            unsafe {*errno_ptr()=0};
            let entry=unsafe {libc::readdir(stream.0)};
            if entry.is_null() {
                if unsafe {*errno_ptr()}!=0 {return Err(Error::Io)}
                break
            }
            scanned+=1;
            if scanned>MAX_SCAN {return Err(Error::TooLarge)}
            let name=unsafe {CStr::from_ptr((*entry).d_name.as_ptr())};
            let Ok(name)=name.to_str() else {continue};
            if strict_parts(name,false).is_err() {continue}
            let Ok(pin)=open_at(&parent,name.as_bytes(),libc::O_PATH,0) else {continue};
            let Ok(m)=met(&pin) else {continue};
            if safe_regular(&m,self.identity.device) {names.push(name.to_string())}
            else if safe_dir(&m,self.identity.device) {names.push(format!("{name}/"))}
        }
        self.parent_current(&parts,&parent)?;
        names.sort(); let truncated=names.len()>MAX_ENTRIES; names.truncate(MAX_ENTRIES);
        Ok((names,truncated))
    }
    /// Atomic create-only write. Existing targets (even links) are not touched.
    /// A post-publication failure is uncertain and MUST NOT be replayed automatically.
    /// Existing files require a separate reviewed replacement protocol.
    pub fn create_text(&self, relative:&str, bytes:&[u8]) -> Result<()> {
        if bytes.len()>MAX_BYTES {return Err(Error::TooLarge)}
        safe_bytes(bytes)?;
        let parts=strict_parts(relative,false)?;
        let (name,parents)=parts.split_last().ok_or(Error::UnsafePath)?;
        let parent=self.dir(parents)?;
        let dest=cstr(name.as_bytes())?;
        let temp=format!(".eclipse-native-stage-{}-{}",std::process::id(),TEMP_ID.fetch_add(1,Ordering::Relaxed));
        let tmp=cstr(temp.as_bytes())?;
        let mut file=open_at(&parent,temp.as_bytes(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600).map_err(|e|{
            #[cfg(test)] eprintln!("native-create stage-open failed code={e:?}");
            e
        })?;
        let clean=|dir:&File| unsafe {libc::unlinkat(dir.as_raw_fd(),tmp.as_ptr(),0)};
        let prepared=(|| {
            file.write_all(bytes).and_then(|_|file.sync_all()).map_err(|_e|{
                #[cfg(test)] eprintln!("native-create stage-write-sync failed errno={:?}",_e.raw_os_error());
                Error::Io
            })?;
            let m=met(&file)?;
            let pin=open_at(&parent,temp.as_bytes(),libc::O_PATH,0)?;
            if !safe_regular(&m,self.identity.device) || !same(&m,&met(&pin)?) {return Err(Error::Changed)}
            self.parent_current(parents,&parent)?;
            Ok(RootIdentity::from(&m))
        })();
        let expected=match prepared {Ok(v)=>v,Err(e)=>{
            #[cfg(test)] eprintln!("native-create pre-publication failed code={e:?}");
            clean(&parent);return Err(e)
        }};
        // No atomic publication fallback may overwrite an existing target.
        let staging_link=match publish_no_replace(&parent,&tmp,&dest){
            Ok(v)=>v,Err(e)=>{clean(&parent);return Err(e)}
        };
        if staging_link && clean(&parent)!=0 {return Err(Error::PublishedUncertain)}
        let confirmed=(||{
            let final_pin=open_at(&parent,name.as_bytes(),libc::O_PATH,0)?;
            let m=met(&final_pin)?;
            if RootIdentity::from(&m)!=expected || !safe_regular(&m,self.identity.device) || m.len()!=bytes.len() as u64 {
                return Err(Error::Changed)
            }
            self.parent_current(parents,&parent)?;
            parent.sync_all().map_err(|_|Error::Io)
        })();
        confirmed.map_err(|_e|{
            #[cfg(test)] eprintln!("native-create post-publication verification failed code={_e:?}");
            Error::PublishedUncertain
        })
    }
    /// INTERNAL receipt housekeeping only. No remote filesystem delete
    /// operation. Caller must first persist the authenticated exact ACK from
    /// the shared publication gate. No arbitrary path, traversal, wildcard,
    /// symlink, hardlink or mismatch accepted; absence is idempotent. Keep the
    /// adapter's owner-private journal/IPC topology trusted.
    pub fn internal_record_absent(&self,relative:&str)->Result<bool>{
        if !internal_record_name(relative){return Err(Error::UnsafePath)}
        let parent=self.dir(&[])?;
        let name=cstr(relative.as_bytes())?;
        let raw=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_PATH|libc::O_NOFOLLOW|libc::O_CLOEXEC,0)};
        if raw<0{
            if std::io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT){
                self.parent_current(&[],&parent)?;return Ok(true)
            }
            return Err(call_error())
        }
        let _file=unsafe{File::from_raw_fd(raw)};
        self.parent_current(&[],&parent)?;Ok(false)
    }
    pub fn retire_internal_exact(&self,relative:&str,expected:&[u8])->Result<bool>{
        if !internal_record_name(relative)||expected.len()>MAX_BYTES{return Err(Error::UnsafePath)}
        let parent=self.dir(&[])?;
        let name=cstr(relative.as_bytes())?;
        let raw=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_PATH|libc::O_NOFOLLOW|libc::O_CLOEXEC,0)};
        if raw<0{
            if std::io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT){
                self.parent_current(&[],&parent)?;return Ok(false)
            }
            return Err(call_error())
        }
        let file=unsafe{File::from_raw_fd(raw)};
        let before=met(&file)?;
        if !safe_regular(&before,self.identity.device){return Err(Error::UnsafePath)}
        let current=self.read_text(relative,MAX_BYTES)?;
        let fresh=open_at(&parent,relative.as_bytes(),libc::O_PATH,0)?;
        if current!=expected||!same(&before,&met(&fresh)?){return Err(Error::Changed)}
        self.parent_current(&[],&parent)?;
        if unsafe{libc::unlinkat(parent.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(call_error())}
        // A crash or error after unlink is uncertain. Reconciliation may only
        // repeat this same exact retirement; it can never recreate a grant.
        parent.sync_all().map_err(|_|Error::PublishedUncertain)?;
        self.parent_current(&[],&parent).map_err(|_|Error::PublishedUncertain)?;
        Ok(true)
    }
}
fn internal_record_name(relative:&str)->bool{
    ["request-","response-","grant-","receipt-","ack-"].iter().any(|p|{
        relative.strip_prefix(p).and_then(|s|s.strip_suffix(".json")).is_some_and(|s|{
            s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        })
    })
}
struct DirStream(*mut libc::DIR);
impl Drop for DirStream {fn drop(&mut self){unsafe{libc::closedir(self.0);}} }
#[cfg(target_os="linux")]
unsafe fn errno_ptr()->*mut libc::c_int{libc::__errno_location()}
#[cfg(target_os="android")]
unsafe fn errno_ptr()->*mut libc::c_int{libc::__errno()}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::{symlink, PermissionsExt}};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new()->Self{
            let p=std::env::temp_dir().join(format!("eclipse-native-fixture-{}-{}",std::process::id(),TEMP_ID.fetch_add(1,Ordering::Relaxed)));
            fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();
            // Local fixture bootstrap only: resolve Android's owner-controlled
            // platform aliases (e.g. /data/data or /data/user/0). The actual
            // NativeRoot constructor still rejects symlink paths, and remote
            // input is never canonicalized or used to enroll a physical root.
            let physical=fs::canonicalize(&p).expect("local fixture physical path");
            eprintln!("fixture-local-path-alias={}",physical!=p);
            Self(physical)
        }
        fn root(&self)->NativeRoot {
            NativeRoot::open(&self.0,RootIdentity::from(&fs::metadata(&self.0).unwrap())).unwrap()
        }
    }
    impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    #[test] fn authorized_read_and_list_independent_of_create(){
        let f=Fixture::new();let r=f.root();
        fs::write(f.0.join("fixture.txt"),b"pre-existing fixture").unwrap();
        assert_eq!(r.read_text("fixture.txt",100).unwrap(),b"pre-existing fixture");
        assert_eq!(r.list("").unwrap(),(vec!["fixture.txt".to_owned()],false));
        eprintln!("NATIVE_READ_LIST=PASS");
    }
    #[test] fn authorized_create_and_verify(){
        let f=Fixture::new(); let r=f.root();
        r.create_text("data.txt",b"approved fixture").unwrap();
        assert_eq!(r.read_text("data.txt",100).unwrap(),b"approved fixture");
        assert_eq!(r.list("").unwrap(),(vec!["data.txt".to_owned()],false));
        assert_eq!(r.create_text("data.txt",b"overwrite"),Err(Error::AlreadyExists));
        assert_eq!(fs::read(f.0.join("data.txt")).unwrap(),b"approved fixture");
        assert_eq!(fs::read_dir(&f.0).unwrap().count(),1);
        eprintln!("NATIVE_ATOMIC_CREATE=PASS");
    }
    #[test] fn rejects_symlink_and_parent_escapes(){
        let f=Fixture::new();let outside=Fixture::new();let r=f.root();
        fs::write(outside.0.join("outside.txt"),b"unchanged").unwrap();
        symlink(outside.0.join("outside.txt"),f.0.join("link.txt")).unwrap();
        symlink(&outside.0,f.0.join("elsewhere")).unwrap();
        for p in ["../outside.txt","./data.txt","/etc/passwd","elsewhere/outside.txt","link.txt"]{
            assert!(r.read_text(p,100).is_err());assert!(r.create_text(p,b"forbidden").is_err());
        }
        assert!(r.list("elsewhere").is_err());
        assert!(r.list("").unwrap().0.is_empty());
        assert_eq!(fs::read(outside.0.join("outside.txt")).unwrap(),b"unchanged");
    }
    #[test] fn rejects_hardlink_or_records_kernel_denial(){
        let f=Fixture::new();let x=Fixture::new();let r=f.root();
        fs::write(x.0.join("plain.txt"),b"outside").unwrap();
        match fs::hard_link(x.0.join("plain.txt"),f.0.join("hard.txt")){
            Ok(())=>{
                assert!(r.read_text("hard.txt",100).is_err());
                eprintln!("NATIVE_HARDLINK=ADAPTER_REJECTED");
            },
            Err(e) if cfg!(target_os="android") && matches!(e.raw_os_error(),Some(libc::EPERM|libc::EACCES|libc::EOPNOTSUPP|libc::ENOSYS))=>{
                assert!(!f.0.join("hard.txt").exists());
                eprintln!("NATIVE_HARDLINK=KERNEL_DENIED_ADAPTER_BRANCH_NOT_EXERCISED errno={:?}",e.raw_os_error());
            },
            Err(e)=>panic!("hardlink fixture creation failed: {e}"),
        }
    }
    #[test] fn rejects_sensitive_and_oversize_independent_of_hardlinks(){
        let f=Fixture::new();let r=f.root();
        assert!(r.create_text(".hidden",b"x").is_err());
        assert!(r.create_text("token.txt",b"x").is_err());
        fs::write(f.0.join("contents.txt"),b"access_token=fixture").unwrap();
        assert_eq!(r.read_text("contents.txt",100),Err(Error::Sensitive));
        assert_eq!(r.read_text("contents.txt",1),Err(Error::TooLarge));
        assert!(r.create_text("data.txt",b"refresh_token=fixture").is_err());
    }
    #[test] fn rejects_replaced_owner_root(){
        let f=Fixture::new();let r=f.root();let old=f.0.join("..").join(format!("eclipse-old-{}-{}",std::process::id(),TEMP_ID.fetch_add(1,Ordering::Relaxed)));
        fs::rename(&f.0,&old).unwrap();fs::create_dir(&f.0).unwrap();fs::set_permissions(&f.0,fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(r.create_text("new.txt",b"x"),Err(Error::Changed));
        assert!(fs::read_dir(&f.0).unwrap().next().is_none());
        fs::remove_dir_all(old).unwrap();
    }
    #[test] fn concurrent_create_exactly_one_visible_file(){
        let f=Fixture::new();let root=std::sync::Arc::new(f.root());
        let gate=std::sync::Arc::new(std::sync::Barrier::new(4));
        let threads=(0..4).map(|i|{
            let root=root.clone(); let gate=gate.clone();
            std::thread::spawn(move|| {
                let bytes=format!("fixture {i}");gate.wait();
                (i,root.create_text("race.txt",bytes.as_bytes()))
            })
        }).collect::<Vec<_>>();
        let results=threads.into_iter().map(|t|t.join().unwrap()).collect::<Vec<_>>();
        let winners=results.iter().filter(|(_,outcome)|outcome.is_ok()).collect::<Vec<_>>();
        assert_eq!(winners.len(),1);
        assert_eq!(results.iter().filter(|(_,outcome)|*outcome==Err(Error::AlreadyExists)).count(),3);
        let expected=format!("fixture {}",winners[0].0);
        assert_eq!(root.read_text("race.txt",100).unwrap(),expected.as_bytes());
        assert_eq!(fs::read_dir(&f.0).unwrap().count(),1);
    }
    #[test] fn rejects_symlink_root_and_wrong_identity(){
        let f=Fixture::new();let g=Fixture::new();
        let identity=RootIdentity::from(&fs::metadata(&f.0).unwrap());
        let link=g.0.join("fixture");
        symlink(&f.0,&link).unwrap();
        assert!(NativeRoot::open(&link,identity).is_err());
        let mut wrong=identity;wrong.inode=wrong.inode.wrapping_add(1);
        assert!(NativeRoot::open(&f.0,wrong).is_err());
    }
    #[test] fn internal_retirement_requires_exact_record_bytes(){
        let f=Fixture::new();let r=f.root();
        let name=format!("receipt-{}.json","a".repeat(64));
        r.create_text(&name,b"receipt fixture").unwrap();
        assert_eq!(r.retire_internal_exact(&name,b"wrong"),Err(Error::Changed));
        assert_eq!(r.retire_internal_exact("data.txt",b"anything"),Err(Error::UnsafePath));
        assert_eq!(r.read_text(&name,100).unwrap(),b"receipt fixture");
        assert_eq!(r.retire_internal_exact(&name,b"receipt fixture"),Ok(true));
        assert_eq!(r.retire_internal_exact(&name,b"receipt fixture"),Ok(false));
    }
    #[test] fn rejects_fifo_without_blocking(){
        let f=Fixture::new();let r=f.root();
        let name=cstr(f.0.join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe {libc::mkfifo(name.as_ptr(),0o600)},0);
        assert_eq!(r.read_text("pipe",100),Err(Error::UnsafePath));
        assert!(r.list("").unwrap().0.is_empty());
    }
}
