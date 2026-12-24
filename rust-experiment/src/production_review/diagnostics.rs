//! Owner-local, purpose-specific diagnostics publication. It uses the physical
//! root already validated by RootPolicy, never a Doc path or remote grant.
//! No raw log export, root-policy mutation, execution, or standing approvals.
use super::{RootPolicy,read_local,sha,uid,stamp};
use crate::read_actions;
use serde::{Deserialize,Serialize};
use std::{ffi::CString,fs::{self,File},io::{self,Read,Write},os::unix::{fs::MetadataExt,io::{AsRawFd,FromRawFd}},path::Path};
const SOURCE:&str="/root/.local/state/eclipse-rust-native-trial-61a00b8";
const COMMIT:&str="61a00b89cf407b53eb1f6269bb99c346a126fa22";
const NAME:&str="native-rehearsal-diagnostics-61a00b8.txt";
const MAX_LOG:usize=256*1024;
const DIAG_LIMIT:usize=12_000;
const STAGES:&[&str]=&["cargo-native-test","checkout","fetch","clone","commit"];
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum PublishError {Registration,Policy,Source,Storage,Exists,Capacity}
type Result<T>=std::result::Result<T,PublishError>;
/// Closed list: adding another source is an intentional code/review change.
#[derive(Clone,Copy,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(rename_all="snake_case")]
enum SourceKind { NativeRehearsal61a00b8 }
#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Enrollment {schema_version:u32,source:SourceKind,alias:String,virtual_root:String,policy_digest:String,root_digest:String,report_name:String}
/// Prepared only from exact private owner-supplied enrollment file. The
/// launcher still requires explicit local operation; no remote parser calls it.
pub struct DiagnosticRegistration {e:Enrollment,path:std::path::PathBuf,file_digest:String}
#[derive(Clone,Debug,Serialize,Eq,PartialEq)]
pub struct PublishedDiagnostic{pub virtual_path:String,pub report_sha256:String,pub bytes:usize}
fn enrollment(policy:&RootPolicy,alias:&str)->Result<Enrollment>{
 let root=policy.root(alias).map_err(|_|PublishError::Policy)?;
 Ok(Enrollment{schema_version:1,source:SourceKind::NativeRehearsal61a00b8,alias:alias.into(),
  virtual_root:root.virtual_root.clone(),policy_digest:policy.digest().into(),
  root_digest:root.digest().map_err(|_|PublishError::Policy)?,report_name:NAME.into()})
}
/// Draft only. The local owner must independently review and save this JSON to
/// a private 0600 file within a private 0700 directory. No file is created and
/// no permission is granted by this method.
pub fn enrollment_template(policy:&RootPolicy,alias:&str)->Result<String>{
 serde_json::to_string_pretty(&enrollment(policy,alias)?).map_err(|_|PublishError::Registration)
}
impl DiagnosticRegistration{
 pub fn load_private(path:&Path,policy:&RootPolicy)->Result<Self>{
  let raw=read_local(path).map_err(|_|PublishError::Registration)?;
  let e:Enrollment=serde_json::from_slice(&raw).map_err(|_|PublishError::Registration)?;
  if e!=enrollment(policy,&e.alias)?{return Err(PublishError::Policy)}
  Ok(Self{e,path:path.into(),file_digest:sha(&raw)})
 }
 fn pin_destination(&self,policy:&RootPolicy)->Result<File>{
  let live=Self::load_private(&self.path,policy)?;
  if live.e!=self.e||live.file_digest!=self.file_digest{return Err(PublishError::Registration)}
  let root=policy.root(&self.e.alias).map_err(|_|PublishError::Policy)?;
  read_actions::production_pin_root(&root.path,root.device,root.inode).map_err(|_|PublishError::Policy)
 }
}
fn c(s:&str)->Result<CString>{CString::new(s).map_err(|_|PublishError::Storage)}
fn source_pin(path:&Path)->Result<File>{
 let meta=fs::symlink_metadata(path).map_err(|_|PublishError::Source)?;
 if !meta.is_dir()||meta.uid()!=uid()||meta.mode()&0o777!=0o700||path.canonicalize().map_err(|_|PublishError::Source)?!=path{return Err(PublishError::Source)}
 read_actions::production_pin_root(path,meta.dev(),meta.ino()).map_err(|_|PublishError::Source)
}
fn read_diag_log(dir:&File,name:&str)->Result<Option<String>>{
 let name=c(name)?;
 let fd=unsafe{libc::openat(dir.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
 if fd<0{if io::Error::last_os_error().kind()==io::ErrorKind::NotFound{return Ok(None)}return Err(PublishError::Source)}
 let f=unsafe{File::from_raw_fd(fd)};
 let a=f.metadata().map_err(|_|PublishError::Source)?;
 if !a.is_file()||a.uid()!=uid()||a.nlink()!=1||a.mode()&0o777!=0o600||a.len()>MAX_LOG as u64{return Err(PublishError::Source)}
 let mut bytes=Vec::new();(&f).take((MAX_LOG+1) as u64).read_to_end(&mut bytes).map_err(|_|PublishError::Source)?;
 let b=f.metadata().map_err(|_|PublishError::Source)?;
 if bytes.len()>MAX_LOG||bytes.len() as u64!=a.len()||stamp(&a)!=stamp(&b)||a.mode()!=b.mode()||a.uid()!=b.uid()||a.nlink()!=b.nlink(){return Err(PublishError::Source)}
 Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}
fn safe_diag_line(line:&str,panic_context:bool)->Option<String>{
 let line=line.trim();let low=line.to_ascii_lowercase();
 let ordinary=["error:","error[","fatal:","warning:","caused by:","failed to ","no matching package","test result:","could not ","did not exit successfully","process didn't exit successfully"].iter().any(|p|low.starts_with(p));
 let panic_header=low.starts_with("thread '")&&low.contains(" panicked at ");
 let test_header=low.starts_with("---- ")&&low.ends_with(" stdout ----");
 let test_failed=low.starts_with("test ")&&low.ends_with(" ... failed");
 let panic_detail=panic_context&&(low.starts_with("assertion ")||low.starts_with("called ")&&low.contains("unwrap()")||
     low.starts_with("left:")||low.starts_with("right:")||low.starts_with("assertion failed:")||low.starts_with("panic:"));
 if !(ordinary||panic_header||test_header||test_failed||panic_detail){return None}
 if ["authorization","bearer","token","password","credential","secret","api_key","private key","cookie","oauth","ghp_","github_pat","ya29.","session_id"].iter().any(|needle|low.contains(needle)){return Some("[sensitive diagnostic suppressed]".into())}
 if line.chars().any(|c|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')){return Some("[unsafe diagnostic suppressed]".into())}
 let mut out=String::new();
 for word in line.split_whitespace(){
  let w=word.trim_start_matches(|c:char|matches!(c,'"'|'\''|'('| '['| '=' )||c=='\u{60}');
  let opaque=w.split(|c:char|!c.is_ascii_alphanumeric()&&c!='-'&&c!='_'&&c!='=').any(|p|p.len()>=32);
  let safe=if w.starts_with('/')||w.starts_with("~/")||w.contains("://")||w.contains('@')||w.contains("/root/")||w.contains("/home/")||w.contains("/data/")||opaque {"[redacted]"}else{word};
  if out.len()+safe.len()+1>280{out.push_str(" [clipped]");break}
  if !out.is_empty(){out.push(' ')}out.push_str(safe);
 }
 Some(out)
}
fn report_text(dir:&File)->String{
 let mut report=format!("diagnostic_schema=1\ntrial_commit={COMMIT}\nresult=prior run: completion unverified\nsource=enumerated rehearsal logs only\n");
 let mut selections=0usize;
 for stage in STAGES{
  for suffix in ["out","err"]{
   let name=format!("{stage}.{suffix}");
   match read_diag_log(dir,&name){
    Ok(None)=>report.push_str(&format!("{name}: not created\n")),
    Err(e)=>report.push_str(&format!("{name}: unavailable or unsafe ({e:?})\n")),
    Ok(Some(raw))=>{
     report.push_str(&format!("{name}: {} bytes examined\n",raw.len()));
     let mut priority=Vec::new();let mut ordinary=Vec::new();let mut panic_context=0usize;
     for line in raw.lines(){
      let trimmed=line.trim();let low=trimmed.to_ascii_lowercase();
      let header=low.starts_with("thread '")&&low.contains(" panicked at ")||low.starts_with("---- ")&&low.ends_with(" stdout ----");
      if header{panic_context=8}
      let context=panic_context>0;
      if let Some(s)=safe_diag_line(line,context){
       let detail=context&&(header||low.starts_with("assertion ")||low.starts_with("called ")||low.starts_with("left:")||low.starts_with("right:")||low.starts_with("panic:"));
       let list=if detail{&mut priority}else{&mut ordinary};
       if list.len()<48&&(detail||!list.contains(&s)){list.push(s)}
      }
      panic_context=panic_context.saturating_sub(1);
     }
     // Preserve separate panic blocks, not only the file's last six messages.
     // The cargo test stdout is enumerated first; continuations are bounded
     // to eight source lines after a recognized libtest header.
     for s in priority.into_iter().chain(ordinary.into_iter().take(10)){
      if selections>=60||report.len()+s.len()+8>DIAG_LIMIT-1000{break}
      report.push_str("  ");report.push_str(&s);report.push('\n');selections+=1;
     }
    }
   }
  }
 }
 report.push_str("Raw logs retained privately. A prior export does not verify completion or rerun commands.\n");
 report
}

fn atomic_report(dir:&File,report:&str)->Result<()>{
 if report.len()>DIAG_LIMIT{return Err(PublishError::Capacity)}
 let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|PublishError::Storage)?;
 let temporary=c(&format!(".{NAME}.tmp-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()))?;
 let final_name=c(NAME)?;
 let fd=unsafe{libc::openat(dir.as_raw_fd(),temporary.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC,0o600u32)};
 if fd<0{return Err(PublishError::Storage)}
 let mut f=unsafe{File::from_raw_fd(fd)};
 let result=(||->Result<()>{
  f.write_all(report.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|PublishError::Storage)?;
  if unsafe{libc::linkat(dir.as_raw_fd(),temporary.as_ptr(),dir.as_raw_fd(),final_name.as_ptr(),0)}!=0{
   return Err(if io::Error::last_os_error().raw_os_error()==Some(libc::EEXIST){PublishError::Exists}else{PublishError::Storage})
  }
  Ok(())
 })();
 if unsafe{libc::unlinkat(dir.as_raw_fd(),temporary.as_ptr(),0)}!=0{return Err(PublishError::Storage)}
 result?;dir.sync_all().map_err(|_|PublishError::Storage)?;Ok(())
}
fn publish_inner(reg:&DiagnosticRegistration,policy:&RootPolicy,source:&File)->Result<PublishedDiagnostic>{
 let commit=read_diag_log(source,"commit.out")?.ok_or(PublishError::Source)?;
 if commit.trim()!=COMMIT{return Err(PublishError::Source)}
 let report=report_text(source);
 let dest=reg.pin_destination(policy)?;
 atomic_report(&dest,&report)?;
 Ok(PublishedDiagnostic{virtual_path:format!("{}/{}",reg.e.virtual_root,NAME),report_sha256:sha(report.as_bytes()),bytes:report.len()})
}
/// Local operator only. Reads the closed, exact prior-trial source and writes a
/// fixed report to the owner-enrolled physical root. No chosen source path,
/// free-form report bytes or remote action can reach this entry point.
pub fn publish_known_rehearsal(reg:&DiagnosticRegistration,policy:&RootPolicy)->Result<PublishedDiagnostic>{
 let source=source_pin(Path::new(SOURCE))?;
 publish_inner(reg,policy,&source)
}
#[cfg(test)]
mod tests{
 use super::*;
 use serde_json::json;
 use std::{fs::{DirBuilder,OpenOptions},os::unix::fs::{DirBuilderExt,OpenOptionsExt,symlink},path::PathBuf,sync::atomic::{AtomicUsize,Ordering}};
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 static NEXT:AtomicUsize=AtomicUsize::new(0);
 fn directory(path:&Path){DirBuilder::new().mode(0o700).create(path).unwrap()}
 fn write(path:&Path,data:&str){let mut f=OpenOptions::new().create_new(true).mode(0o600).write(true).open(path).unwrap();f.write_all(data.as_bytes()).unwrap()}
 fn fixture()->(Temp,RootPolicy,PathBuf,PathBuf,PathBuf){
  let dir=Path::new("/tmp").canonicalize().unwrap().join(format!("native-diagnostic-registry-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  directory(&dir);let source=dir.join("source");let dest=dir.join("physical-project");directory(&source);directory(&dest);
  let config=dir.join("roots.json");write(&config,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":dest,"virtual_root":"/root/projects/fixture-root","profile_digests":[]}]}).to_string());
  let policy=RootPolicy::load_private(&config).unwrap();
  let register=dir.join("registration.json");write(&register,&enrollment_template(&policy,"fixture-root").unwrap());
  write(&source.join("commit.out"),COMMIT);
  write(&source.join("cargo-native-test.out"),"---- runtime_profile::test_fixture stdout ----\nthread 'runtime_profile::test_fixture' panicked at src/lib.rs:19:7:\ncalled Result::unwrap() on an Err value: Changed\nleft: Err(Changed)\nright: Ok(())\nerror: access_token=not-for-report\n");
  write(&source.join("unrelated.txt"),"error: unrelated private data");
  symlink(source.join("unrelated.txt"),source.join("fetch.err")).unwrap();
  (Temp(dir),policy,register,source,dest)
 }
 #[test]fn virtual_to_enrolled_physical_root_exact_report_no_overwrite(){
  let(_temp,policy,reg_path,source,dest)=fixture();
  assert!(enrollment_template(&policy,"missing-root").is_err());
  let reg=DiagnosticRegistration::load_private(&reg_path,&policy).unwrap();
  let receipt=publish_inner(&reg,&policy,&source_pin(&source).unwrap()).unwrap();
  assert_eq!(receipt.virtual_path,format!("/root/projects/fixture-root/{NAME}"));
  let report=fs::read_to_string(dest.join(NAME)).unwrap();
  assert!(report.contains("src/lib.rs:19:7")&&report.contains("Err value: Changed"));
  assert!(!report.contains("not-for-report")&&!report.contains("unrelated private data"));
  assert!(report.contains("fetch.err: unavailable or unsafe"));
  assert_eq!(receipt.report_sha256,sha(report.as_bytes()));
  assert_eq!(publish_inner(&reg,&policy,&source_pin(&source).unwrap()),Err(PublishError::Exists));
  assert_eq!(fs::read_to_string(dest.join(NAME)).unwrap(),report);
 }
 #[test]fn registration_symlink_and_destination_identity_change_are_refused(){
  let(temp,policy,reg_path,source,dest)=fixture();
  let reg=DiagnosticRegistration::load_private(&reg_path,&policy).unwrap();
  let linked=temp.0.join("linked.json");symlink(&reg_path,&linked).unwrap();
  assert!(DiagnosticRegistration::load_private(&linked,&policy).is_err());
  fs::rename(&dest,temp.0.join("moved-project")).unwrap();symlink(temp.0.join("moved-project"),&dest).unwrap();
  assert!(publish_inner(&reg,&policy,&source_pin(&source).unwrap()).is_err());
  assert!(!temp.0.join("moved-project").join(NAME).exists());
 }
}
