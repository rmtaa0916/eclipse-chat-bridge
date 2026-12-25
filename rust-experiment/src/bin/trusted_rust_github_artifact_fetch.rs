//! Fixed GitHub Actions artifact fetcher. Invoked as a pinned, reviewed Rust
//! artifact; never place a token or download URL in script arguments/receipts.
//! No extraction, execution, overwrite, arbitrary URL, or repository allowlist.
#![cfg(target_os="linux")]
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write},os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt},process::CommandExt}},path::{Path,PathBuf},process::{Command,Stdio},time::Duration};
use url::Url;
const LIMIT:u64=64*1024*1024;
type R<T>=Result<T,&'static str>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerConfig{schema_version:u32,gh_executable:PathBuf,gh_executable_sha256:String,gh_config_dir:PathBuf,expected_login:String}
fn sha(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn login(s:&str)->bool{(1..=39).contains(&s.len())&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.as_bytes()[s.len()-1].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')}
fn repo(s:&str)->bool{let Some((o,r))=s.split_once('/')else{return false};login(o)&&(1..=100).contains(&r.len())&&r!="."&&r!=".."&&!r.starts_with('-')&&r.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))}
fn number(s:&str,max:u64)->R<u64>{let n=s.parse::<u64>().map_err(|_|"invalid number")?;if n==0||n>max||n.to_string()!=s{return Err("invalid number")}Ok(n)}
fn uid()->u32{unsafe{libc::geteuid()}}
fn same(a:&Metadata,b:&Metadata)->bool{(a.dev(),a.ino(),a.mode(),a.uid(),a.len(),a.nlink(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.dev(),b.ino(),b.mode(),b.uid(),b.len(),b.nlink(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec())}
fn owner_dir(p:&Path)->R<Metadata>{if !p.is_absolute()||p.canonicalize().ok().as_deref()!=Some(p){return Err("owner directory identity refused")}let m=fs::symlink_metadata(p).map_err(|_|"owner directory unavailable")?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o777!=0o700{return Err("owner directory permissions refused")}Ok(m)}
fn checked_file(p:&Path,max:u64,private:bool)->R<(File,Metadata)>{
 if !p.is_absolute()||p.canonicalize().ok().as_deref()!=Some(p){return Err("file identity refused")}
 let m=fs::symlink_metadata(p).map_err(|_|"file unavailable")?;
 if !m.is_file()||m.uid()!=uid()||m.nlink()!=1||m.len()==0||m.len()>max||if private{m.mode()&0o777!=0o600}else{m.mode()&0o7022!=0||m.mode()&0o100==0}{return Err("file permissions refused")}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|"file open refused")?;
 if !same(&m,&f.metadata().map_err(|_|"file metadata refused")?){return Err("file changed")}Ok((f,m))
}
fn bounded(mut r:impl Read,n:u64)->R<Vec<u8>>{let mut b=Vec::new();r.by_ref().take(n+1).read_to_end(&mut b).map_err(|_|"bounded read failed")?;if b.len()as u64>n{return Err("byte limit exceeded")}Ok(b)}
fn config(p:&Path,want:&str)->R<OwnerConfig>{if !digest(want){return Err("invalid config digest")}owner_dir(p.parent().ok_or("invalid config parent")?)?;let(f,m)=checked_file(p,8192,true)?;let raw=bounded(&f,8192)?;
 if sha(&raw)!=want||!same(&m,&f.metadata().map_err(|_|"config metadata refused")?){return Err("owner config digest/identity refused")}
 let c:OwnerConfig=serde_json::from_slice(&raw).map_err(|_|"invalid owner config")?;if c.schema_version!=1||!login(&c.expected_login)||!digest(&c.gh_executable_sha256)||c.gh_config_dir.file_name().and_then(|s|s.to_str())!=Some("gh"){return Err("invalid owner config")}Ok(c)
}
fn token(c:&OwnerConfig)->R<String>{
 owner_dir(&c.gh_config_dir)?;let hosts=c.gh_config_dir.join("hosts.yml");let(_f,_m)=checked_file(&hosts,1024*1024,true)?;
 let (gh,m)=checked_file(&c.gh_executable,128*1024*1024,false)?;
 let mut h=Sha256::new();let mut reader=&gh;io::copy(&mut reader,&mut h).map_err(|_|"gh hash failed")?;
 if format!("{:x}",h.finalize())!=c.gh_executable_sha256||!same(&m,&gh.metadata().map_err(|_|"gh metadata refused")?){return Err("gh identity refused")}
 let fd=gh.as_raw_fd();let mut cmd=Command::new(format!("/proc/self/fd/{fd}"));
 cmd.arg0(&c.gh_executable).args(["auth","token","--hostname","github.com","--user",&c.expected_login])
 .env_clear().env("GH_HOST","github.com").env("GH_CONFIG_DIR",&c.gh_config_dir).env("GH_PROMPT_DISABLED","1").env("NO_COLOR","1")
 .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
 unsafe{cmd.pre_exec(move||{let f=libc::fcntl(fd,libc::F_GETFD);if f<0||libc::fcntl(fd,libc::F_SETFD,f&!libc::FD_CLOEXEC)<0{return Err(io::Error::last_os_error())}Ok(())});}
 let out=cmd.output().map_err(|_|"owner gh authentication unavailable")?;
 if !out.status.success()||!same(&m,&gh.metadata().map_err(|_|"gh metadata refused")?){return Err("owner gh authentication refused")}
 let s=std::str::from_utf8(&out.stdout).map_err(|_|"invalid authentication data")?.trim();if !(8..=2048).contains(&s.len())||!s.bytes().all(|b|b.is_ascii_graphic()){return Err("invalid authentication data")}Ok(s.to_owned())
}
fn storage_redirect(s:&str)->R<Url>{let u=Url::parse(s).map_err(|_|"artifact redirect refused")?;
 let host=u.host_str().ok_or("artifact redirect refused")?;let azure=host.strip_suffix(".blob.core.windows.net").is_some_and(|n|n.starts_with("productionresultssa")&&(18..=63).contains(&n.len())&&n.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()));
 let actions=host.strip_suffix(".actions.githubusercontent.com").is_some_and(|n|!n.is_empty()&&n.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'));
 if u.scheme()!="https"||!u.username().is_empty()||u.password().is_some()||u.port().is_some()||u.fragment().is_some()||u.path()=="/"||!(azure||actions){return Err("artifact redirect refused")}Ok(u)
}
fn agent()->ureq::Agent{ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(8)).timeout_read(Duration::from_secs(20)).timeout(Duration::from_secs(30)).build()}
fn api(a:&ureq::Agent,path:&str,token:Option<&str>)->Result<ureq::Response,u16>{
 let mut r=a.get(&format!("https://api.github.com/{path}")).set("User-Agent","Eclipse-reviewed-artifact").set("Accept","application/vnd.github+json").set("X-GitHub-Api-Version","2022-11-28");if let Some(t)=token{r=r.set("Authorization",&format!("Bearer {t}"))}
 r.call().map_err(|e|match e{ureq::Error::Status(n,_)=>n,_=>0})
}
fn download(c:&OwnerConfig,repository:&str,id:u64,max:u64)->R<Vec<u8>>{
 let a=agent();let path=format!("repos/{repository}/actions/artifacts/{id}/zip");
 let response=match api(&a,&path,None){Ok(r)=>r,Err(401|403|404)=>{
  let t=token(c)?;let user=api(&a,"user",Some(&t)).map_err(|_|"owner account verification refused")?;
  let raw=bounded(user.into_reader(),32*1024)?;let value:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|"owner account verification refused")?;
  if value["login"].as_str()!=Some(c.expected_login.as_str()){return Err("owner account verification refused")}
  api(&a,&path,Some(&t)).map_err(|_|"artifact unavailable to owner account")?
 },Err(_)=>return Err("artifact unavailable")};
 if response.status()!=302{return Err("unexpected artifact API response")}
 let location=storage_redirect(response.header("Location").ok_or("artifact redirect absent")?)?;
 // New agent and request: Authorization and GitHub account data are never
 // included at the storage host, and another redirect is never followed.
 let blob=agent().get(location.as_str()).set("User-Agent","Eclipse-reviewed-artifact").call().map_err(|_|"artifact storage unavailable")?;
 if blob.status()!=200||blob.header("Content-Encoding").is_some_and(|v|v!="identity"){return Err("unexpected artifact storage response")}
 if let Some(n)=blob.header("Content-Length"){if number(n,max).is_err(){return Err("artifact size refused")}}
 bounded(blob.into_reader(),max)
}
fn publish(root:&Path,id:u64,want:&str,max:u64,data:&[u8])->R<String>{
 if max==0||max>LIMIT||data.is_empty()||data.len()as u64>max||sha(data)!=want{return Err("artifact size or digest mismatch")}
 let m=fs::symlink_metadata(root).map_err(|_|"workspace unavailable")?;if !m.is_dir()||m.uid()!=uid()||m.mode()&0o022!=0||root.canonicalize().ok().as_deref()!=Some(root){return Err("workspace identity refused")}
 let dir=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(root).map_err(|_|"workspace open refused")?;if !same(&m,&dir.metadata().map_err(|_|"workspace metadata refused")?){return Err("workspace changed")}
 let name=format!("artifact-{id}-{want}.zip");let n=std::ffi::CString::new(name.as_str()).map_err(|_|"invalid filename")?;
 use std::os::fd::FromRawFd;
 let fd=unsafe{libc::openat(dir.as_raw_fd(),n.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC,0o600)};
 if fd<0{return Err("artifact destination exists or create refused")}
 let mut f=unsafe{File::from_raw_fd(fd)};f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"artifact write failed; no success receipt")?;
 let meta=f.metadata().map_err(|_|"artifact metadata refused")?;let actual=fs::symlink_metadata(root.join(&name)).map_err(|_|"artifact readback refused")?;
 if !same(&meta,&actual)||meta.len()!=data.len()as u64||!meta.is_file()||meta.nlink()!=1||meta.mode()&0o777!=0o600{return Err("artifact publication identity refused")}
 dir.sync_all().map_err(|_|"workspace sync failed")?;Ok(name)
}
fn run()->R<()>{let args=std::env::args().skip(1).collect::<Vec<_>>();if args.len()!=6||!repo(&args[2])||!digest(&args[4]){return Err("usage: CONFIG CONFIG_SHA OWNER/REPO ARTIFACT_ID ZIP_SHA MAX_BYTES")}
 let c=config(Path::new(&args[0]),&args[1])?;let id=number(&args[3],i64::MAX as u64)?;let max=number(&args[5],LIMIT)?;let root=std::env::current_dir().map_err(|_|"workspace unavailable")?;
 let data=download(&c,&args[2],id,max)?;let name=publish(&root,id,&args[4],max,&data)?;println!("GITHUB_ARTIFACT_FETCH_OK {name} {} {}",data.len(),args[4]);Ok(())}
fn main(){if let Err(e)=run(){eprintln!("GITHUB_ARTIFACT_FETCH_REFUSED: {e}");std::process::exit(2)}}
#[cfg(test)]mod tests{use super::*;
 #[test]fn strict_repositories_and_redirects(){for s in ["octocat/Hello-World","any-owner/.github","org/private.repo"]{assert!(repo(s))}for s in ["https://github.com/o/r","a/b/c","a/..","a/%2f","-a/r","a/r?x","a/r@x"]{assert!(!repo(s))}
 for s in ["https://productionresultssa0.blob.core.windows.net/workflow/artifact?sig=abc","https://pipelines.actions.githubusercontent.com/download/a?sig=z"]{assert!(storage_redirect(s).is_ok(),"{s}")}
 for s in ["http://pipelines.actions.githubusercontent.com/x","https://evil.actions.githubusercontent.com.evil.net/x","https://user@pipelines.actions.githubusercontent.com/x","https://arbitrary.blob.core.windows.net/x","https://pipelines.actions.githubusercontent.com:8443/x","https://api.github.com/artifacts/x","https://127.0.0.1/x"]{assert!(storage_redirect(s).is_err(),"{s}")}}
 #[test]fn publication_exact_create_new_no_overwrite(){let d=std::env::temp_dir().join(format!("eclipse-artifact-test-{}",std::process::id()));fs::create_dir(&d).unwrap();let raw=b"fixture";let h=sha(raw);assert!(publish(&d,1,&"0".repeat(64),10,raw).is_err());assert!(fs::read_dir(&d).unwrap().next().is_none());let n=publish(&d,1,&h,10,raw).unwrap();assert_eq!(fs::read(d.join(n)).unwrap(),raw);assert!(publish(&d,1,&h,10,raw).is_err());fs::remove_dir_all(d).unwrap();}
}
