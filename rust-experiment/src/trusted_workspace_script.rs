//! Trusted owner-user-level script execution input.
//! This is not a filesystem, network or credential sandbox. PRoot does not
//! provide such isolation. Only an explicitly owner-reviewed capability may
//! reach these helpers after the existing production one-use dispatch gate.
use sha2::{Digest,Sha256};
use serde::{Serialize,Deserialize};
use std::{fs::{self,File,OpenOptions},io::{Read,Write,Seek,SeekFrom},os::unix::{fs::{MetadataExt,OpenOptionsExt,FileExt},io::{AsRawFd,FromRawFd}},path::{Path,PathBuf}};
const MAX_SCRIPT:usize=16*1024;
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Interpreter{Bash,Sh,Python3,Python,Node,Rustc}
impl Interpreter{
 pub fn tool(self)->&'static str{match self{Self::Bash=>"bash",Self::Sh=>"sh",Self::Python3=>"python3",Self::Python=>"python",Self::Node=>"node",Self::Rustc=>"rustc"}}
 /// Fixed stdin invocation, remote argv never supplies interpreter options.
 pub fn arguments(self,args:&[String])->Vec<String>{
  let prefix:&[&str]=match self{Self::Bash|Self::Sh=>&["-s","--"],Self::Python3|Self::Python=>&["-E","-s","-"],Self::Node=>&["-"],Self::Rustc=>&[]};
  prefix.iter().map(|s|s.to_string()).chain(args.iter().cloned()).collect()
 }
 pub fn accepts_path(self,p:&str)->bool{match self{Self::Bash|Self::Sh=>p.ends_with(".sh"),Self::Python3|Self::Python=>p.ends_with(".py"),Self::Node=>p.ends_with(".js"),Self::Rustc=>false}}
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits{pub address_space_mib:u64,pub file_size_mib:u64}
impl Limits{
 pub fn valid(&self)->bool{(128..=8192).contains(&self.address_space_mib)&&(1..=512).contains(&self.file_size_mib)}
 /// Inherited process limits, not cgroups or an OS sandbox. Fail if host
 /// cannot set these restrictions; do not silently execute unrestricted.
 pub(crate) fn apply(&self,timeout:u64)->std::io::Result<()>{
  fn lower(resource:libc::__rlimit_resource_t,want:u64)->std::io::Result<()>{
   let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};if unsafe{libc::getrlimit(resource,&mut old)}!=0{return Err(std::io::Error::last_os_error())}
   let bound=want.min(old.rlim_cur).min(old.rlim_max);let new=libc::rlimit{rlim_cur:bound,rlim_max:bound};
   if unsafe{libc::setrlimit(resource,&new)}!=0{return Err(std::io::Error::last_os_error())}Ok(())
  }
  if !self.valid()||!(1..=60).contains(&timeout){return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"script limits"))}
  lower(libc::RLIMIT_AS,self.address_space_mib*1024*1024)?;lower(libc::RLIMIT_FSIZE,self.file_size_mib*1024*1024)?;lower(libc::RLIMIT_CPU,timeout+2)?;lower(libc::RLIMIT_NOFILE,256)
 }
}
pub fn source_digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
/// Refuse obvious credential material in stored command text. This is not a
/// detector for every possible secret or for malicious arbitrary code.
pub fn valid_text(text:&str,max:u64)->bool{
 !text.is_empty()&&text.len()<=MAX_SCRIPT&&text.len()as u64<=max&&!text.contains('\0')&&
 !["-----BEGIN PRIVATE KEY-----","-----BEGIN RSA PRIVATE KEY-----","-----BEGIN OPENSSH PRIVATE KEY-----","-----BEGIN EC PRIVATE KEY-----","ghp_","github_pat_","AIza","sk-proj-"].iter().any(|m|text.contains(m))
}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub(crate) enum Error{Scope,Changed,UnsupportedKernel,Storage}
type R<T>=Result<T,Error>;
fn stamp(m:&fs::Metadata)->(u64,u64,u64,u64,u32,u32,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.nlink(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn relative(path:&str)->bool{!path.is_empty()&&path.len()<=512&&path.split('/').all(|p|!p.is_empty()&&!p.starts_with('.')&&!p.starts_with('-')&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))&&!matches!(p.to_ascii_lowercase().as_str(),"credentials.json"|"token.json"|"id_rsa"|"id_ed25519"))}
pub(crate) struct Snapshot{file:File,digest:String,bytes:usize}
impl Snapshot{
 pub(crate) fn from_text(text:&str,expected:&str,max:u64)->R<Self>{
  if !valid_text(text,max)||source_digest(text.as_bytes())!=expected{return Err(Error::Changed)}
  // Data-only, no fchmod or execve of a memfd. The reviewed interpreter
  // reads sealed stdin. Failure is explicit; no unsealed tempfile fallback.
  let name=std::ffi::CString::new("eclipse-reviewed-script-data").map_err(|_|Error::Storage)?;
  let raw=unsafe{libc::syscall(libc::SYS_memfd_create,name.as_ptr(),libc::MFD_CLOEXEC|libc::MFD_ALLOW_SEALING)};
  if raw<0{return Err(Error::UnsupportedKernel)}
  let mut file=unsafe{File::from_raw_fd(raw as i32)};file.write_all(text.as_bytes()).map_err(|_|Error::Storage)?;
  let seals=libc::F_SEAL_WRITE|libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_SEAL;
  if unsafe{libc::fcntl(file.as_raw_fd(),libc::F_ADD_SEALS,seals)}!=0{return Err(Error::UnsupportedKernel)}
  file.seek(SeekFrom::Start(0)).map_err(|_|Error::Storage)?;
  let value=Self{file,digest:expected.to_owned(),bytes:text.len()};value.verify(expected)?;Ok(value)
 }
 pub(crate) fn from_owner_file(policy:&crate::production_review::RootPolicy,alias:&str,path:&str,expected:&str)->R<Self>{
  if !relative(path){return Err(Error::Scope)}
  let(root,dev,ino,_)=policy.owner_scope_root_metadata(alias).map_err(|_|Error::Scope)?;
  let current=fs::symlink_metadata(&root).map_err(|_|Error::Scope)?;if !current.is_dir()||current.dev()!=dev||current.ino()!=ino||root.canonicalize().map_err(|_|Error::Scope)?!=root{return Err(Error::Scope)}
  let file_path:PathBuf=root.join(path);if file_path.canonicalize().map_err(|_|Error::Scope)?!=file_path{return Err(Error::Scope)}
  let before=fs::symlink_metadata(&file_path).map_err(|_|Error::Scope)?;
  if !before.is_file()||before.nlink()!=1||before.uid()!=unsafe{libc::geteuid()}||before.mode()&0o7022!=0||before.len()>MAX_SCRIPT as u64{return Err(Error::Scope)}
  let fd=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(&file_path).map_err(|_|Error::Scope)?;
  if stamp(&before)!=stamp(&fd.metadata().map_err(|_|Error::Scope)?){return Err(Error::Changed)}
  let mut raw=vec![];(&fd).take(MAX_SCRIPT as u64+1).read_to_end(&mut raw).map_err(|_|Error::Storage)?;
  if raw.len()as u64!=before.len()||stamp(&before)!=stamp(&fd.metadata().map_err(|_|Error::Scope)?)||stamp(&before)!=stamp(&fs::symlink_metadata(&file_path).map_err(|_|Error::Scope)?)||source_digest(&raw)!=expected{return Err(Error::Changed)}
  let text=std::str::from_utf8(&raw).map_err(|_|Error::Scope)?;Self::from_text(text,expected,MAX_SCRIPT as u64)
 }
 pub(crate) fn verify(&self,expected:&str)->R<()> {
  let seals=libc::F_SEAL_WRITE|libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_SEAL;
  let actual=unsafe{libc::fcntl(self.file.as_raw_fd(),libc::F_GET_SEALS)};
  if self.digest!=expected||actual<0||actual&seals!=seals||self.file.metadata().map_err(|_|Error::Storage)?.len()!=self.bytes as u64{return Err(Error::Changed)}
  let mut bytes=vec![0;self.bytes];self.file.read_exact_at(&mut bytes,0).map_err(|_|Error::Storage)?;
  if source_digest(&bytes)!=expected{return Err(Error::Changed)}Ok(())
 }
 pub(crate) fn into_stdin(mut self,expected:&str)->R<File>{self.verify(expected)?;self.file.seek(SeekFrom::Start(0)).map_err(|_|Error::Storage)?;Ok(self.file)}
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn exact_sealed_data_and_literal_interpreter_args(){let source="printf '%s\\n' \"$1\"";let digest=source_digest(source.as_bytes());let snapshot=Snapshot::from_text(source,&digest,1024).unwrap();assert!(snapshot.verify(&digest).is_ok());assert!(Snapshot::from_text(source,&"0".repeat(64),1024).is_err());assert!(Snapshot::from_text("-----BEGIN PRIVATE KEY-----",&source_digest(b"-----BEGIN PRIVATE KEY-----"),1024).is_err());assert_eq!(Interpreter::Bash.arguments(&["-c".to_owned()]),["-s","--","-c"]);let mut fd=snapshot.into_stdin(&digest).unwrap();let mut raw=String::new();fd.read_to_string(&mut raw).unwrap();assert_eq!(raw,source);assert!(fd.write_all(b"bad").is_err());}
}
