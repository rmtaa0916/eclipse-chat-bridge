//! Linux-only native read actions for a fresh, explicitly provisioned staging
//! workspace. No remote command execution, writes, device access, or production
//! data. Requires kernel openat2 support; unsupported kernels fail closed.
use crate::protocol::{self, Action, Request};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, io::{AsRawFd, FromRawFd, IntoRawFd}},
    path::{Path, PathBuf},
};

const MAX_FILE: usize = 2_000_000;
const MAX_RAW: usize = 1_048_576;
const MAX_META: usize = 8_000_000;
const MAX_OUTPUT: usize = 24_000;
const MAX_SCAN: usize = 10_000;
const MARKER: &str = "rust-read-actions-staging-v1\n";
const SLOT: usize = 620;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsafePath, UnsafeStagingRoot, UnsupportedKernel, Unavailable, UnsafeFile,
    TooLarge, ChangedDuringRead, SensitiveData, Binary, InvalidRequest,
    InvalidMetadata, NotCompleted, ResultPathMismatch, OffsetBeyondEnd,
    SlotTooSmall, SearchMatchTooLarge, DirectoryTooLarge,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnsafePath=>"UNSAFE_PATH", Self::UnsafeStagingRoot=>"UNSAFE_STAGING_ROOT",
            Self::UnsupportedKernel=>"OPENAT2_UNSUPPORTED", Self::Unavailable=>"UNAVAILABLE",
            Self::UnsafeFile=>"UNSAFE_FILE", Self::TooLarge=>"FILE_TOO_LARGE",
            Self::ChangedDuringRead=>"CHANGED_DURING_READ", Self::SensitiveData=>"SENSITIVE_DATA_REFUSED",
            Self::Binary=>"BINARY_NOT_SUPPORTED", Self::InvalidRequest=>"INVALID_REQUEST",
            Self::InvalidMetadata=>"INVALID_METADATA", Self::NotCompleted=>"RESULT_NOT_COMPLETED",
            Self::ResultPathMismatch=>"RESULT_PATH_MISMATCH", Self::OffsetBeyondEnd=>"OFFSET_BEYOND_END",
            Self::SlotTooSmall=>"RESULT_SLOT_BUDGET_TOO_SMALL", Self::SearchMatchTooLarge=>"SEARCH_MATCH_TOO_LARGE_FOR_SLOT",
            Self::DirectoryTooLarge=>"DIRECTORY_SCAN_LIMIT",
        }
    }
    pub fn diagnostic(self) -> Value { json!({"status":"error","code":self.code()}) }
}
pub type Result<T> = std::result::Result<T, Error>;

#[repr(C)]
struct OpenHow { flags: u64, mode: u64, resolve: u64 }
const NO_XDEV: u64 = 0x01;
const NO_MAGIC: u64 = 0x02;
const NO_SYMLINKS: u64 = 0x04;
const BENEATH: u64 = 0x08;
fn cstr(value: &[u8]) -> Result<CString> { CString::new(value).map_err(|_| Error::UnsafePath) }
fn owner() -> u32 { unsafe { libc::geteuid() } }
fn io_error() -> Error {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOSYS | libc::EINVAL) => Error::UnsupportedKernel,
        Some(libc::ELOOP | libc::EXDEV) => Error::UnsafePath,
        _ => Error::Unavailable,
    }
}
fn openat2(dir: &File, path: &[u8], flags: i32, mode: u64, no_xdev: bool) -> Result<File> {
    let path = cstr(path)?;
    let how=OpenHow { flags:(flags | libc::O_CLOEXEC) as u64, mode,
        resolve:BENEATH|NO_MAGIC|NO_SYMLINKS|if no_xdev {NO_XDEV} else {0} };
    let fd=unsafe { libc::syscall(libc::SYS_openat2,dir.as_raw_fd(),path.as_ptr(),&how,std::mem::size_of::<OpenHow>()) };
    if fd<0 { return Err(io_error()); }
    Ok(unsafe {File::from_raw_fd(fd as i32)})
}
fn absolute_dir(path: &Path) -> Result<File> {
    if !path.is_absolute() || path.as_os_str().as_bytes().split(|b| *b==b'/').any(|s| s==b".." || s==b".") {
        return Err(Error::UnsafeStagingRoot);
    }
    let root=File::open("/").map_err(|_|Error::Unavailable)?;
    let relative=path.strip_prefix("/").map_err(|_|Error::UnsafeStagingRoot)?;
    if relative.as_os_str().is_empty() { return Ok(root); }
    openat2(&root,relative.as_os_str().as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,0,false)
}
fn private_dir(fd: &File) -> Result<()> {
    let m=fd.metadata().map_err(|_|Error::Unavailable)?;
    if !m.is_dir() || m.uid()!=owner() || m.mode()&0o777!=0o700 {return Err(Error::UnsafeStagingRoot)}
    Ok(())
}
fn mkdir(dir:&File,name:&[u8]) -> Result<()> {
    let name=cstr(name)?;
    if unsafe {libc::mkdirat(dir.as_raw_fd(),name.as_ptr(),0o700)} != 0 {return Err(Error::UnsafeStagingRoot)}
    Ok(())
}
fn new_text(dir:&File,name:&[u8],text:&[u8]) -> Result<()> {
    let mut file=openat2(dir,name,libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600,true)?;
    file.write_all(text).and_then(|_|file.sync_all()).map_err(|_|Error::Unavailable)
}
fn denied(part:&str) -> bool {
    let s=part.to_ascii_lowercase();
    s.starts_with('.') || s.contains("secret") || s.contains("credential") || s.contains("token")
        || ["id_rsa","id_ed25519","id_ecdsa","id_dsa","authorized_keys","known_hosts","cookies","login data"].contains(&s.as_str())
        || [".pem",".key",".p12",".pfx",".sqlite",".db"].iter().any(|x|s.ends_with(x))
}
fn valid_relative(path:&str) -> Result<String> {
    if path.is_empty() || path.len()>4096 || path.trim()!=path || path.chars().any(char::is_control)
        || path.contains('\\') || path.starts_with('~') { return Err(Error::UnsafePath); }
    // Legacy virtual path is mapped into staging; never opened in the host root.
    let relative=if path=="/root/projects" {""} else if let Some(p)=path.strip_prefix("/root/projects/") {p}
        else if path.starts_with('/') {return Err(Error::UnsafePath)} else {path};
    if relative.is_empty() {return Ok(".".into())}
    let parts=relative.split('/').collect::<Vec<_>>();
    if parts.len()>64 || parts.iter().any(|p|p.is_empty() || *p=="." || *p==".." || denied(p)) {
        return Err(Error::UnsafePath);
    }
    Ok(parts.join("/"))
}
fn virtual_path(relative:&str)->String {
    if relative=="." {"/root/projects".into()} else {format!("/root/projects/{relative}")}
}
fn same_file(a:&fs::Metadata,b:&fs::Metadata)->bool {
    (a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec(),a.nlink(),a.mode(),a.uid())
      ==(b.dev(),b.ino(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec(),b.nlink(),b.mode(),b.uid())
}
fn read_regular(dir:&File,path:&[u8],limit:usize)->Result<Vec<u8>> {
    // O_PATH checks type without opening a FIFO/device/socket for I/O.
    // openat2 resolves the entire path in one kernel operation; symlinks,
    // mount crossings, magic links and path escapes are refused atomically.
    let pin=openat2(dir,path,libc::O_PATH,0,true)?;
    let before=pin.metadata().map_err(|_|Error::Unavailable)?;
    if !before.is_file() || before.nlink()!=1 || before.uid()!=owner() || before.mode()&0o022!=0 {
        return Err(Error::UnsafeFile);
    }
    if before.len()>limit as u64 {return Err(Error::TooLarge)}
    // The pathname is derived only from our still-open descriptor (never input).
    // Reopen exactly that inode via procfs to prevent a replacement race after
    // type check; a missing procfs is a refusal, not a fallback to unsafe lookup.
    let proc_path=format!("/proc/self/fd/{}",pin.as_raw_fd());
    let mut readable=File::open(proc_path).map_err(|_|Error::Unavailable)?;
    let opened=readable.metadata().map_err(|_|Error::Unavailable)?;
    if !same_file(&before,&opened){return Err(Error::ChangedDuringRead)}
    let mut data=Vec::new();
    Read::by_ref(&mut readable).take((limit+1) as u64).read_to_end(&mut data).map_err(|_|Error::Unavailable)?;
    let after=readable.metadata().map_err(|_|Error::Unavailable)?;
    if data.len()>limit || data.len() as u64!=before.len() || !same_file(&before,&after) {
        return Err(Error::ChangedDuringRead);
    }
    Ok(data)
}
fn sensitive(data:&[u8]) -> bool {
    // Conservative staging-only defense in depth, NOT a proof that arbitrary
    // content is secret-free; provision only approved non-sensitive fixtures.
    let lower=data.to_ascii_lowercase();
    [b"private key-----".as_slice(),b"refresh_token",b"access_token",b"client_secret",
      b"authorization: bearer",b"api_key",b"password=",b"ghp_",b"github_pat_",b"ya29."].iter()
      .any(|needle|lower.windows(needle.len()).any(|window|window==*needle))
}
fn safe_content(data:&[u8])->Result<()> {
    if sensitive(data) {return Err(Error::SensitiveData)}
    if data.contains(&0) {return Err(Error::Binary)}
    Ok(())
}

struct DirStream(*mut libc::DIR);
impl Drop for DirStream { fn drop(&mut self) {unsafe {libc::closedir(self.0);}} }
fn list(dir: File)->Result<(Vec<String>,bool)> {
    let raw=dir.into_raw_fd();
    let stream=unsafe {libc::fdopendir(raw)};
    if stream.is_null() {unsafe {libc::close(raw)}; return Err(Error::Unavailable)}
    let stream=DirStream(stream);
    let mut items=Vec::new(); let mut scanned=0;
    loop {
        // Linux readdir signals end with null and leaves errno unchanged.
        unsafe {*libc::__errno_location()=0}
        let entry=unsafe {libc::readdir(stream.0)};
        if entry.is_null() {
            if unsafe {*libc::__errno_location()} != 0 {return Err(Error::Unavailable)}
            break;
        }
        scanned+=1;
        if scanned>MAX_SCAN {return Err(Error::DirectoryTooLarge)}
        let cname=unsafe {CStr::from_ptr((*entry).d_name.as_ptr())};
        let Ok(name)=cname.to_str() else {continue};
        if denied(name) || name.chars().any(char::is_control) {continue}
        let mut stat=std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {libc::fstatat(raw,cname.as_ptr(),stat.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0 {continue}
        let stat=unsafe {stat.assume_init()};
        if stat.st_uid!=owner() || stat.st_mode&0o022!=0 {continue}
        let kind=stat.st_mode & libc::S_IFMT;
        if kind==libc::S_IFDIR {items.push(format!("{name}/"))}
        else if kind==libc::S_IFREG && stat.st_nlink==1 {items.push(name.to_owned())}
    }
    items.sort();
    let truncated=items.len()>300;
    items.truncate(300);
    Ok((items,truncated))
}

// Crate-local owner-reviewed production root pin; existing staging APIs unchanged.
pub(crate) fn production_pin_root(root:&Path,device:u64,inode:u64)->Result<File>{let fd=absolute_dir(root)?;let m=fd.metadata().map_err(|_|Error::UnsafeStagingRoot)?;if !m.is_dir()||m.uid()!=owner()||m.mode()&0o022!=0||m.dev()!=device||m.ino()!=inode{return Err(Error::UnsafeStagingRoot)}Ok(fd)}
pub(crate) fn production_pin_dir(root:&File,relative:&str)->Result<File>{let rel=if relative.is_empty(){".".into()}else{valid_relative(relative)?};let fd=openat2(root,rel.as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,0,true)?;let m=fd.metadata().map_err(|_|Error::UnsafePath)?;if !m.is_dir()||m.uid()!=owner()||m.mode()&0o022!=0{return Err(Error::UnsafePath)}Ok(fd)}
pub(crate) fn production_read(root:&File,relative:&str,action:&Action)->Result<Value>{match action{Action::ReadFile{path,start_line,line_count}=>{let rel=valid_relative(relative)?;if rel=="."||*start_line==0||*line_count==0{return Err(Error::InvalidRequest)}let data=read_regular(root,rel.as_bytes(),MAX_FILE)?;safe_content(&data)?;let decoded=String::from_utf8_lossy(&data);let lines=python_lines(&decoded);let selected=lines.iter().skip((*start_line-1) as usize).take(*line_count as usize).enumerate().map(|(i,line)|format!("{}: {}",i as u64+*start_line,line)).collect::<Vec<_>>().join("\n");Ok(json!({"path":path,"total_lines":lines.len(),"start_line":start_line,"content":selected.chars().take(MAX_OUTPUT).collect::<String>(),"truncated":selected.chars().count()>MAX_OUTPUT}))},Action::ListFiles{path}=>{let fd=production_pin_dir(root,relative)?;let (mut items,truncated)=list(fd)?;items.retain(|n|{let n=n.to_ascii_lowercase();!["password","oauth","keyring","gcloud","ssh","cookie"].iter().any(|p|n.contains(p))});Ok(json!({"path":path,"entries":items,"truncated":truncated}))},_=>Err(Error::InvalidRequest)}}
pub struct ReadWorkspace { root: File, workspace: File, results: File, root_path: PathBuf }
impl ReadWorkspace {
    /// Only creates a new directory. No arbitrary existing project adoption.
    /// Root creation is local configuration, not remotely requested action.
    pub fn create(path:&Path)->Result<Self> {
        let parent=path.parent().ok_or(Error::UnsafeStagingRoot)?;
        let name=path.file_name().ok_or(Error::UnsafeStagingRoot)?.as_bytes();
        if name==b"." || name==b".." || name.is_empty() {return Err(Error::UnsafeStagingRoot)}
        let parent_fd=absolute_dir(parent)?;
        mkdir(&parent_fd,name)?;
        let root=openat2(&parent_fd,name,libc::O_RDONLY|libc::O_DIRECTORY,0,true)?;
        private_dir(&root)?;
        mkdir(&root,b"workspace")?; mkdir(&root,b"results")?;
        new_text(&root,b"staging-identity",MARKER.as_bytes())?;
        new_text(&root,b"requests.json",b"{}\n")?;
        Self::from_root(root,path)
    }
    pub fn open(path:&Path)->Result<Self> {
        let root=absolute_dir(path)?;
        private_dir(&root)?;
        Self::from_root(root,path)
    }
    fn from_root(root:File,path:&Path)->Result<Self> {
        if read_regular(&root,b"staging-identity",128)?!=MARKER.as_bytes(){return Err(Error::UnsafeStagingRoot)}
        let workspace=openat2(&root,b"workspace",libc::O_DIRECTORY|libc::O_RDONLY,0,true)?;
        let results=openat2(&root,b"results",libc::O_DIRECTORY|libc::O_RDONLY,0,true)?;
        private_dir(&workspace)?; private_dir(&results)?;
        Ok(Self{root,workspace,results,root_path:path.to_owned()})
    }
    pub fn execute(&self,request:&Request)->Result<Value>{
        // Reject manually fabricated requests; verify exact validated payload,
        // fingerprint and typed action before the dispatcher opens anything.
        let parsed=protocol::parse_request(request.protocol,&request.payload.to_string()).map_err(|_|Error::InvalidRequest)?;
        if &parsed!=request {return Err(Error::InvalidRequest)}
        match &request.action {
            Action::ReadFile{path,start_line,line_count}=>self.read_file(path,*start_line,*line_count),
            Action::ListFiles{path}=>self.list_files(path),
            Action::ReadResult{source_id,offset,max_bytes}=>{
                let raw=self.load_completed(source_id)?;
                read_packet(&raw,&request.id,source_id,*offset as usize,*max_bytes as usize)
            },
            Action::FindResult{source_id,query,start_offset,max_bytes}=>{
                let raw=self.load_completed(source_id)?;
                find_packet(&raw,&request.id,source_id,query,*start_offset as usize,*max_bytes as usize)
            },
        }
    }
    fn read_file(&self,path:&str,start:u64,count:u64)->Result<Value>{
        let rel=valid_relative(path)?;
        if rel=="." {return Err(Error::UnsafeFile)}
        let data=read_regular(&self.workspace,rel.as_bytes(),MAX_FILE)?;
        safe_content(&data)?;
        let decoded=String::from_utf8_lossy(&data);
        let lines=python_lines(&decoded);
        let selected=lines.iter().skip((start-1) as usize).take(count as usize)
            .enumerate().map(|(i,line)|format!("{}: {}",i as u64+start,line)).collect::<Vec<_>>().join("\n");
        Ok(json!({"path":virtual_path(&rel),"total_lines":lines.len(),"start_line":start,
            "content":selected.chars().take(MAX_OUTPUT).collect::<String>(),
            "truncated":selected.chars().count()>MAX_OUTPUT}))
    }
    fn list_files(&self,path:&str)->Result<Value>{
        let rel=valid_relative(path)?;
        let fd=openat2(&self.workspace,rel.as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,0,true)?;
        let (items,truncated)=list(fd)?;
        Ok(json!({"path":virtual_path(&rel),"entries":items,"truncated":truncated}))
    }
    // Context scans only use these descriptor-safe operations. They never
    // reopen a resolved host path, and never return unscreened file content.
    pub(crate) fn context_list(&self,path:&str)->Result<(Vec<String>,bool)>{
        let rel=valid_relative(path)?;
        let dir=openat2(&self.workspace,rel.as_bytes(),libc::O_RDONLY|libc::O_DIRECTORY,0,true)?;
        list(dir)
    }
    pub(crate) fn context_read(&self,path:&str,max_bytes:usize)->Result<Vec<u8>>{
        let rel=valid_relative(path)?;
        if rel=="." || max_bytes==0 || max_bytes>MAX_FILE{return Err(Error::UnsafeFile);}
        let data=read_regular(&self.workspace,rel.as_bytes(),max_bytes)?;
        safe_content(&data)?;
        if std::str::from_utf8(&data).is_err(){return Err(Error::Binary);}
        Ok(data)
    }
    fn load_completed(&self,id:&str)->Result<Vec<u8>>{
        if !protocol::valid_id(id){return Err(Error::InvalidRequest)}
        let state=parse_object(&read_regular(&self.root,b"requests.json",MAX_META)?)?;
        if state.get(id).and_then(|v|v.get("status")).and_then(Value::as_str)!=Some("completed"){
            return Err(Error::NotCompleted)
        }
        let receipt=parse_object(&read_regular(&self.results,format!("{id}.json").as_bytes(),MAX_META)?)?;
        if receipt.get("status").and_then(Value::as_str)!=Some("completed") ||
            !matches!(receipt.get("action").and_then(Value::as_str),Some("run"|"context_snapshot")) {
            return Err(Error::NotCompleted)
        }
        let expected=self.root_path.join("results").join(format!("{id}.raw"));
        if receipt.pointer("/result/full_output_file").and_then(Value::as_str)!=expected.to_str(){
            return Err(Error::ResultPathMismatch)
        }
        let data=read_regular(&self.results,format!("{id}.raw").as_bytes(),MAX_RAW)?;
        safe_content(&data)?;
        Ok(data)
    }
}
fn parse_object(data:&[u8])->Result<Value>{
    let value:Value=serde_json::from_slice(data).map_err(|_|Error::InvalidMetadata)?;
    if !value.is_object(){return Err(Error::InvalidMetadata)}
    Ok(value)
}
fn python_lines(text:&str)->Vec<&str>{
    let mut lines=Vec::new(); let mut start=0;
    let mut it=text.char_indices().peekable();
    while let Some((i,c))=it.next(){
        if matches!(c,'\n'|'\r'|'\u{b}'|'\u{c}'|'\u{1c}'|'\u{1d}'|'\u{1e}'|'\u{85}'|'\u{2028}'|'\u{2029}') {
            lines.push(&text[start..i]); start=i+c.len_utf8();
            if c=='\r' && it.peek().is_some_and(|(_,next)|*next=='\n') {
                let (j,next)=it.next().unwrap(); start=j+next.len_utf8();
            }
        }
    }
    if start<text.len(){lines.push(&text[start..])}
    lines
}
fn fits(current:&str,action:&str,payload:&Value)->bool{
    serde_json::to_string_pretty(&json!({"id":current,"result":{"status":"completed","action":action,"result":payload}}))
        .is_ok_and(|s|s.chars().count()<=SLOT)
}
fn fit_window<F:Fn(usize)->Value>(current:&str,action:&str,budget:usize,packet:F)->Result<Value>{
    // UTF-8 replacement sequences at the final byte can change encoded size
    // non-monotonically. Scan bounded 1024-byte windows backward to find the
    // maximal fitting packet, rather than assuming monotonicity.
    for n in (0..=budget).rev(){
        let value=packet(n);
        if fits(current,action,&value){return Ok(value)}
    }
    Err(Error::SlotTooSmall)
}
fn read_packet(raw:&[u8],current:&str,id:&str,at:usize,requested:usize)->Result<Value>{
    if at>raw.len(){return Err(Error::OffsetBeyondEnd)}
    let digest=format!("{:x}",Sha256::digest(raw));
    let budget=requested.min(raw.len()-at);
    let value=fit_window(current,"read_result",budget,|n|{
        let end=at+n;
        json!({"source_id":id,"offset":at,"next_offset":end,"total_bytes":raw.len(),
            "sha256":digest,"eof":end==raw.len(),"content":String::from_utf8_lossy(&raw[at..end])})
    })?;
    if budget>0 && value["next_offset"].as_u64()==Some(at as u64){return Err(Error::SlotTooSmall)}
    Ok(value)
}
fn find_packet(raw:&[u8],current:&str,id:&str,query:&str,at:usize,requested:usize)->Result<Value>{
    if at>raw.len(){return Err(Error::OffsetBeyondEnd)}
    let digest=format!("{:x}",Sha256::digest(raw));
    let needle=query.as_bytes();
    let Some(matched)=raw[at..].windows(needle.len()).position(|w|w.eq_ignore_ascii_case(needle)).map(|p|p+at) else {
        let value=json!({"source_id":id,"found":false,"total_bytes":raw.len(),"sha256":digest});
        return if fits(current,"find_result",&value){Ok(value)}else{Err(Error::SlotTooSmall)}
    };
    let window=|start:usize| fit_window(current,"find_result",requested.min(raw.len()-start),|n|{
        let end=start+n;
        json!({"source_id":id,"found":true,"match_offset":matched,"next_search_offset":matched+needle.len(),
            "offset":start,"next_offset":end,"total_bytes":raw.len(),"sha256":digest,
            "content":String::from_utf8_lossy(&raw[start..end])})
    });
    let mut value=window(matched.saturating_sub(24))?;
    if value["next_offset"].as_u64().unwrap_or(0)<(matched+needle.len()) as u64{value=window(matched)?}
    if value["next_offset"].as_u64().unwrap_or(0)<(matched+needle.len()) as u64{ return Err(Error::SearchMatchTooLarge) }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Protocol;
    use std::{os::unix::fs::{symlink, PermissionsExt}, sync::atomic::{AtomicUsize,Ordering}};
    static SERIAL:AtomicUsize=AtomicUsize::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new()->Self{
            let n=SERIAL.fetch_add(1,Ordering::Relaxed);
            Self(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-read-staging-{}-{n}",std::process::id())))
        }
        fn seed(&self,path:&str,data:impl AsRef<[u8]>) {fs::write(self.0.join(path),data).unwrap();}
        fn workspace(&self)->ReadWorkspace{ReadWorkspace::create(&self.0).unwrap()}
        fn completed(&self,id:&str,data:&[u8]){
            self.seed("requests.json",json!({id:{"status":"completed"}}).to_string());
            self.seed(&format!("results/{id}.json"),json!({"status":"completed","action":"run",
                "result":{"full_output_file":self.0.join("results").join(format!("{id}.raw"))}}).to_string());
            self.seed(&format!("results/{id}.raw"),data);
        }
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn request(action:Value)->Request{
        let mut value=json!({"id":"rustread-00001"});
        value.as_object_mut().unwrap().extend(action.as_object().unwrap().clone());
        protocol::parse_request(Protocol::Chatgpt,&value.to_string()).unwrap()
    }
    #[test]
    fn fresh_private_root_and_reopen_only_marked_state(){
        let tmp=Temp::new();
        let ws=tmp.workspace();
        assert_eq!(fs::metadata(&tmp.0).unwrap().permissions().mode()&0o777,0o700);
        assert!(ReadWorkspace::create(&tmp.0).is_err());
        assert!(ReadWorkspace::open(&tmp.0).is_ok());
        let other=Temp::new();
        fs::create_dir(&other.0).unwrap();
        fs::set_permissions(&other.0,fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ReadWorkspace::open(&other.0).is_err());
        fs::remove_file(tmp.0.join("staging-identity")).unwrap();
        assert!(ReadWorkspace::open(&tmp.0).is_err());
        drop(ws);
    }
    #[test]
    fn read_line_range_unicode_and_virtual_absolute_path(){
        let tmp=Temp::new(); let ws=tmp.workspace();
        tmp.seed("workspace/demo.txt","one\r\ntwo\u{2028}three\n\nlast\r");
        let req=request(json!({"action":"read_file","path":"/root/projects/demo.txt","start_line":2,"line_count":3}));
        let res=ws.execute(&req).unwrap();
        assert_eq!(res,json!({"path":"/root/projects/demo.txt","total_lines":5,"start_line":2,
            "content":"2: two\n3: three\n4: ","truncated":false}));
        let beyond=ws.execute(&request(json!({"action":"read_file","path":"demo.txt","start_line":6}))).unwrap();
        assert_eq!(beyond["content"],"");
        tmp.seed("workspace/large.txt","x".repeat(24_010));
        let truncated=ws.execute(&request(json!({"action":"read_file","path":"large.txt"}))).unwrap();
        assert_eq!(truncated["truncated"],true);
        assert_eq!(truncated["content"].as_str().unwrap().chars().count(),24_000);
    }
    #[test]
    fn list_sorted_filtered_and_bounded(){
        let tmp=Temp::new(); let ws=tmp.workspace();
        fs::create_dir(tmp.0.join("workspace/b")).unwrap();
        tmp.seed("workspace/a.txt",b"a");
        tmp.seed("workspace/.hidden",b"hidden");
        tmp.seed("workspace/token.json",b"synthetic");
        symlink("/tmp",tmp.0.join("workspace/link")).unwrap();
        let value=ws.execute(&request(json!({"action":"list_files"}))).unwrap();
        assert_eq!(value["entries"],json!(["a.txt","b/"]));
        for n in 0..305{tmp.seed(&format!("workspace/z{n:03}.txt"),b"fixture");}
        let value=ws.execute(&request(json!({"action":"list_files","path":"/root/projects"}))).unwrap();
        assert_eq!(value["entries"].as_array().unwrap().len(),300);
        assert_eq!(value["truncated"],true);
    }
    #[test]
    fn blocks_symlink_hardlink_fifo_and_lexical_escape(){
        let tmp=Temp::new(); let ws=tmp.workspace();
        tmp.seed("workspace/target.txt",b"safe");
        symlink(tmp.0.join("workspace/target.txt"),tmp.0.join("workspace/link.txt")).unwrap();
        symlink("/tmp",tmp.0.join("workspace/outside")).unwrap();
        fs::hard_link(tmp.0.join("workspace/target.txt"),tmp.0.join("workspace/hard.txt")).unwrap();
        let fifo=cstr(tmp.0.join("workspace/pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe{libc::mkfifo(fifo.as_ptr(),0o600)},0);
        for path in ["link.txt","outside/something","target.txt","hard.txt","pipe"] {
            assert!(ws.execute(&request(json!({"action":"read_file","path":path}))).is_err(),"{path}");
        }
        for path in ["../test","/etc/passwd","/root/projects/../../etc/passwd","token.json"]{
            assert!(protocol::parse_request(Protocol::Chatgpt,&json!({"id":"rustread-00001","action":"read_file","path":path}).to_string()).is_err());
        }
        let mut fake=request(json!({"action":"read_file","path":"target.txt"}));
        fake.action=Action::ReadFile{path:"/etc/passwd".into(),start_line:1,line_count:120};
        assert_eq!(ws.execute(&fake).unwrap_err(),Error::InvalidRequest);
    }
    #[test]
    fn binary_oversize_and_secret_content_redacted(){
        let tmp=Temp::new();let ws=tmp.workspace();
        tmp.seed("workspace/binary.txt",b"abc\0z");
        tmp.seed("workspace/big.txt",vec![b'x';MAX_FILE+1]);
        tmp.seed("workspace/example.txt",b"refresh_token: synthetic-only");
        for (name,err) in [("binary.txt",Error::Binary),("big.txt",Error::TooLarge),("example.txt",Error::SensitiveData)]{
            assert_eq!(ws.execute(&request(json!({"action":"read_file","path":name}))).unwrap_err(),err);
        }
        assert_eq!(Error::SensitiveData.diagnostic(),json!({"status":"error","code":"SENSITIVE_DATA_REFUSED"}));
    }
    #[test]
    fn result_chunks_are_bounded_lossless_and_match_source_hash(){
        let tmp=Temp::new();let ws=tmp.workspace();
        let id="rustsource-0001";
        let raw=("line \u{1f642}\n\\\" ".repeat(120)).into_bytes();
        tmp.completed(id,&raw);
        let mut offset=0usize;
        while offset<raw.len(){
            let req=request(json!({"action":"read_result","source_id":id,"offset":offset,"max_bytes":1024}));
            let result=ws.execute(&req).unwrap();
            let next=result["next_offset"].as_u64().unwrap() as usize;
            assert!(next>offset && next-offset<=1024);
            // Independent Python result_reader.py oracle at f24ab3a2:
            // identical source data, request ID and 1024-byte requested chunk.
            if offset==0 {
                assert_eq!(next,261);
                assert_eq!(result["sha256"],"3af7641d87d003802c62f352a49b86356a689e0571fbf6f8779f73d9a0220d69");
            }
            assert_eq!(result["content"],String::from_utf8_lossy(&raw[offset..next]).as_ref());
            assert_eq!(result["sha256"],format!("{:x}",Sha256::digest(&raw)));
            assert!(fits(&req.id,"read_result",&result));
            offset=next;
        }
        let found=ws.execute(&request(json!({"action":"find_result","source_id":id,"query":"LINE","max_bytes":1024}))).unwrap();
        assert_eq!(found["match_offset"],0);
        assert_eq!(found["next_search_offset"],4);
        assert_eq!(found["next_offset"],205);
        let eof=ws.execute(&request(json!({"action":"read_result","source_id":id,"offset":raw.len()}))).unwrap();
        assert_eq!(eof["eof"],true);
        assert_eq!(eof["content"],"");
        assert_eq!(ws.execute(&request(json!({"action":"read_result","source_id":id,"offset":raw.len()+1}))).unwrap_err(),Error::OffsetBeyondEnd);
    }
    #[test]
    fn find_case_insensitive_literal_and_resume(){
        let tmp=Temp::new();let ws=tmp.workspace();
        let id="rustsource-0002";
        let raw=b"Some text [ERR] and later [err] final.";
        tmp.completed(id,raw);
        let first=ws.execute(&request(json!({"action":"find_result","source_id":id,"query":"[eRR]"}))).unwrap();
        assert_eq!(first["found"],true);
        assert_eq!(first["match_offset"],10);
        let second=ws.execute(&request(json!({"action":"find_result","source_id":id,"query":"[ERR]","start_offset":first["next_search_offset"]}))).unwrap();
        assert_eq!(second["match_offset"],26);
        let absent=ws.execute(&request(json!({"action":"find_result","source_id":id,"query":"unseen"}))).unwrap();
        assert_eq!(absent["found"],false);
        assert_eq!(ws.execute(&request(json!({"action":"find_result","source_id":id,"query":"[ERR]","max_bytes":2}))).unwrap_err(),Error::SearchMatchTooLarge);
    }
    #[test]
    fn result_requires_complete_state_receipt_and_exact_raw_path(){
        let tmp=Temp::new();let ws=tmp.workspace();
        let id="rustsource-0003";
        tmp.completed(id,b"fixture-result");
        let req=request(json!({"action":"read_result","source_id":id}));
        tmp.seed("requests.json",json!({id:{"status":"running"}}).to_string());
        assert_eq!(ws.execute(&req).unwrap_err(),Error::NotCompleted);
        tmp.completed(id,b"fixture-result");
        tmp.seed(&format!("results/{id}.json"),json!({"status":"completed","action":"run","result":{"full_output_file":"/etc/passwd"}}).to_string());
        assert_eq!(ws.execute(&req).unwrap_err(),Error::ResultPathMismatch);
        tmp.completed(id,b"fixture-result");
        fs::remove_file(tmp.0.join(format!("results/{id}.raw"))).unwrap();
        symlink("/etc/passwd",tmp.0.join(format!("results/{id}.raw"))).unwrap();
        assert!(ws.execute(&req).is_err());
    }
    #[test]
    fn pinned_workspace_cannot_be_redirected_by_renaming_path(){
        let tmp=Temp::new();let ws=tmp.workspace();
        tmp.seed("workspace/demo.txt",b"safe fixture");
        fs::rename(tmp.0.join("workspace"),tmp.0.join("old-workspace")).unwrap();
        symlink("/tmp",tmp.0.join("workspace")).unwrap();
        let result=ws.execute(&request(json!({"action":"read_file","path":"demo.txt"}))).unwrap();
        assert_eq!(result["content"],"1: safe fixture");
        assert!(ReadWorkspace::open(&tmp.0).is_err());
    }
}
