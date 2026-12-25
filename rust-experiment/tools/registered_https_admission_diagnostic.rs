//! Exact read-only live registered HTTPS admission diagnostic. No DB writes,
//! dispatch, refresh, request replay, command execution, credential access,
//! payload/envelope/proof/receipt or unrelated process output.
use std::{ffi::{CStr,CString,c_void,c_char,c_int},fs::{self,OpenOptions},io::{Read,Write},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::Path,process::{Command,Stdio},time::{SystemTime,UNIX_EPOCH}};
const WORK:&str="/root/.local/state/rust-background-worker-production-62aad0f";
const INGRESS:&str="/root/.local/state/eclipse-https-adapter-staging-20261225/registered-only-owner-config/rust-https-ingress-owner";
const PROFILE_DB:&str="/root/.local/state/rust-production-cutover-20261224-1934/rust-production-profiles-main/rust-runtime-chatgpt/runtime-grants.sqlite";
const REGISTRY:&str="/root/.local/state/rust-production-cutover-20261224-1934/rust-production-profiles-main/registered-recipes.json";
const LEGACY_LOCK:&str="/root/.local/state/eclipse-chat-bridge/legacy-launch.lock";
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=1<<15;
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=1<<17;
const CLOEXEC:i32=1<<19;
unsafe extern "C"{fn dlopen(name:*const c_char,flag:c_int)->*mut c_void;fn dlsym(handle:*mut c_void,name:*const c_char)->*mut c_void;fn dlclose(handle:*mut c_void)->c_int;fn geteuid()->u32;fn flock(fd:i32,operation:i32)->i32;}
type Ptr=*mut c_void;
struct Api{handle:Ptr,open:unsafe extern "C" fn(*const c_char,*mut Ptr,c_int,*const c_char)->c_int,close:unsafe extern "C" fn(Ptr)->c_int,busy:unsafe extern "C" fn(Ptr,c_int)->c_int,prepare:unsafe extern "C" fn(Ptr,*const c_char,c_int,*mut Ptr,*mut *const c_char)->c_int,bind:unsafe extern "C" fn(Ptr,c_int,*const c_char,c_int,Option<unsafe extern "C" fn(*mut c_void)>)->c_int,step:unsafe extern "C" fn(Ptr)->c_int,columns:unsafe extern "C" fn(Ptr)->c_int,text:unsafe extern "C" fn(Ptr,c_int)->*const u8,finalize:unsafe extern "C" fn(Ptr)->c_int}
impl Api{
 fn load()->Result<Self,String>{
  let name=CString::new("libsqlite3.so.0").unwrap();let h=unsafe{dlopen(name.as_ptr(),2)};
  if h.is_null(){return Err("Existing SQLite shared library unavailable; no installation performed".into())}
  macro_rules! sym{($n:literal,$t:ty)=>{{let k=CString::new($n).unwrap();let p=unsafe{dlsym(h,k.as_ptr())};if p.is_null(){unsafe{dlclose(h)};return Err("Existing SQLite read-only API unavailable".into())}unsafe{std::mem::transmute::<Ptr,$t>(p)}}};}
  Ok(Self{handle:h,open:sym!("sqlite3_open_v2",unsafe extern "C" fn(*const c_char,*mut Ptr,c_int,*const c_char)->c_int),close:sym!("sqlite3_close",unsafe extern "C" fn(Ptr)->c_int),busy:sym!("sqlite3_busy_timeout",unsafe extern "C" fn(Ptr,c_int)->c_int),prepare:sym!("sqlite3_prepare_v2",unsafe extern "C" fn(Ptr,*const c_char,c_int,*mut Ptr,*mut *const c_char)->c_int),bind:sym!("sqlite3_bind_text",unsafe extern "C" fn(Ptr,c_int,*const c_char,c_int,Option<unsafe extern "C" fn(*mut c_void)>)->c_int),step:sym!("sqlite3_step",unsafe extern "C" fn(Ptr)->c_int),columns:sym!("sqlite3_column_count",unsafe extern "C" fn(Ptr)->c_int),text:sym!("sqlite3_column_text",unsafe extern "C" fn(Ptr,c_int)->*const u8),finalize:sym!("sqlite3_finalize",unsafe extern "C" fn(Ptr)->c_int)})
 }
}
impl Drop for Api{fn drop(&mut self){unsafe{dlclose(self.handle)};}}
fn private(path:&Path)->Result<(),String>{let m=fs::symlink_metadata(path).map_err(|_|"Expected private metadata unavailable")?;if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{geteuid()}||m.mode()&0o077!=0||path.canonicalize().map_err(|_|"Canonical path unavailable")?!=path{return Err("Private file identity refused".into())}Ok(())}
struct Db<'a>{api:&'a Api,p:Ptr}
impl<'a> Db<'a>{
 fn open(api:&'a Api,path:&Path)->Result<Self,String>{private(path)?;let path=CString::new(path.to_str().ok_or("Path encoding refused")?).map_err(|_|"Path encoding refused")?;let mut p=std::ptr::null_mut();let rc=unsafe{(api.open)(path.as_ptr(),&mut p,1,std::ptr::null())};if rc!=0{if !p.is_null(){unsafe{(api.close)(p)};}return Err(format!("Read-only SQLite open refused ({rc})"))}unsafe{(api.busy)(p,1200)};Ok(Self{api,p})}
 fn q(&self,sql:&str,args:&[&str])->Result<Option<Vec<String>>,String>{
  let query=CString::new(sql).map_err(|_|"Fixed query refused")?;let values=args.iter().map(|s|CString::new(*s).map_err(|_|"Parameter refused".to_string())).collect::<Result<Vec<_>,_>>()?;
  let mut p=std::ptr::null_mut();let rc=unsafe{(self.api.prepare)(self.p,query.as_ptr(),-1,&mut p,std::ptr::null_mut())};if rc!=0{return Err(format!("Metadata query unavailable ({rc})"))}
  struct St<'a>{api:&'a Api,p:Ptr}impl Drop for St<'_>{fn drop(&mut self){unsafe{(self.api.finalize)(self.p)};}}
  let stmt=St{api:self.api,p};
  for(i,v)in values.iter().enumerate(){let rc=unsafe{(self.api.bind)(stmt.p,(i+1)as i32,v.as_ptr(),-1,None)};if rc!=0{return Err("Fixed metadata parameter refused".into())}}
  let rc=unsafe{(self.api.step)(stmt.p)};if rc==101{return Ok(None)}if rc!=100{return Err(format!("Metadata read refused ({rc})"))}
  let n=unsafe{(self.api.columns)(stmt.p)};if !(1..=12).contains(&n){return Err("Metadata column count refused".into())}
  let mut out=Vec::new();for i in 0..n{let p=unsafe{(self.api.text)(stmt.p,i)};if p.is_null(){out.push("-".into())}else{let b=unsafe{CStr::from_ptr(p.cast())}.to_bytes();if b.len()>96{return Err("Unexpected metadata size refused".into())}out.push(String::from_utf8(b.to_vec()).map_err(|_|"Metadata encoding refused")?)}}
  if unsafe{(self.api.step)(stmt.p)}!=101{return Err("Unexpected additional metadata rows refused".into())}Ok(Some(out))
 }
}
impl Drop for Db<'_>{fn drop(&mut self){unsafe{(self.api.close)(self.p)};}}
fn n(v:&str)->String{if v.parse::<i64>().is_ok(){v.into()}else{"unknown".into()}}
fn state(v:&str)->&str{if ["APPROVED","QUEUED","RUNNING","RESERVED","TERMINAL","COMPLETED","UNCERTAIN_HOLD","NOT_EXECUTED_HOLD","FAILED","CANCELLED","LATEST","PENDING","PRESERVED","INFLIGHT","CONFIRMED","REJECTED"].contains(&v){v}else{"unknown"}}
fn query_out(out:&mut String,label:&str,result:Result<Option<Vec<String>>,String>,states:&[usize]){
 match result{Ok(Some(v))=>{let values=v.iter().enumerate().map(|(i,v)|if states.contains(&i){state(v).to_string()}else{n(v)}).collect::<Vec<_>>();out.push_str(&format!("{label}={}\n",values.join(",")))},Ok(None)=>out.push_str(&format!("{label}=absent\n")),Err(_)=>out.push_str(&format!("{label}=unavailable\n"))}
}
fn inspect(api:&Api,out:&mut String,id:&str,fp:&str,registry_sha:&str){
 let now=SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).unwrap_or(0);let ts=now.to_string();out.push_str(&format!("now_unix={now}\n"));
 let ingress=Path::new(INGRESS).join("proposals.sqlite");
 if let Ok(db)=Db::open(api,&ingress){
  query_out(out,"proposal(fingerprint_match,chatgpt_match,expiry_unix,seconds_remaining)",db.q("SELECT fingerprint=?2,provider='chatgpt',expires_at,expires_at-CAST(?3 AS INTEGER) FROM proposals WHERE id=?1",&[id,fp,&ts]),&[]);
  query_out(out,"unexpired_proposals",db.q("SELECT count(*) FROM proposals WHERE expires_at>CAST(?1 AS INTEGER)",&[&ts]),&[]);
  query_out(out,"older_unexpired_proposals",db.q("SELECT count(*) FROM proposals WHERE expires_at>CAST(?2 AS INTEGER) AND seq<(SELECT seq FROM proposals WHERE id=?1)",&[id,&ts]),&[]);
  let p=Path::new(REGISTRY);
  if private(p).is_ok(){
   if let Ok(o)=Command::new("/usr/bin/sha256sum").arg(p).output(){let hash=String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_owned();out.push_str(&format!("registry_digest_match={}\n",o.status.success()&&hash==registry_sha));}
   if let Ok(mut f)=OpenOptions::new().read(true).custom_flags(NOFOLLOW|CLOEXEC).open(p){let mut raw=String::new();if Read::by_ref(&mut f).take(65537).read_to_string(&mut raw).is_ok()&&raw.len()<=65536{
    query_out(out,"registry(expiry_unix,seconds_remaining,exact_standing_git_rules)",db.q("SELECT json_extract(?1,'$.expires_at'),json_extract(?1,'$.expires_at')-CAST(?2 AS INTEGER),(SELECT count(*) FROM json_each(?1,'$.rules') WHERE json_extract(value,'$.provider')='chatgpt' AND json_extract(value,'$.recipe_id')='registered-git-version' AND json_extract(value,'$.root_alias')='fixture-root' AND json_extract(value,'$.standing')=1)",&[&raw,&ts]),&[]);
   }}
  }
 }else{out.push_str("proposal_db=unavailable\n")}
 let root=Path::new(WORK);
 if let Ok(db)=Db::open(api,&root.join("rust-prod-review-main/background-review.sqlite")){
  query_out(out,"exact_approval(state,confirmed_unix,expiry_unix)",db.q("SELECT state,confirmed,json_extract(body,'$.expires_at') FROM approvals WHERE id=?1",&[id]),&[0]);
  query_out(out,"queue_approved_total_and_unexpired",db.q("SELECT count(*),COALESCE(SUM(json_extract(body,'$.expires_at')>CAST(?1 AS INTEGER)),0) FROM approvals WHERE state='APPROVED'",&[&ts]),&[]);
  query_out(out,"queue_reserved_total",db.q("SELECT count(*) FROM approvals WHERE state='RESERVED'",&[]),&[]);
 }else{out.push_str("review_db=unavailable\n")}
 if let Ok(db)=Db::open(api,&root.join("rust-global-admission-production-main/global.sqlite")){
  query_out(out,"global_exact_state",db.q("SELECT state FROM requests WHERE id=?1",&[id]),&[0]);
  query_out(out,"exact_dispatch_permits",db.q("SELECT count(*) FROM dispatch_permits WHERE id=?1",&[id]),&[]);
  query_out(out,"exact_global_events",db.q("SELECT count(*) FROM events WHERE id=?1",&[id]),&[]);
  query_out(out,"exact_consumed_permit_root_match",db.q("SELECT count(*) FROM dispatch_permits p JOIN production_grants g ON p.id=g.id AND p.root_digest=g.dispatcher_root_digest WHERE p.id=?1",&[id]),&[]);
  query_out(out,"exact_expected_five_event_chain",db.q("SELECT (SELECT group_concat(kind,'>') FROM (SELECT kind FROM events WHERE id=?1 ORDER BY seq))='LOCAL_APPROVED>QUEUED>CLAIMED>DISPATCH_PERMIT_CONSUMED>UNCERTAIN_HOLD'",&[id]),&[]);
 }else{out.push_str("global_db=unavailable\n")}
 let mut dispatch_grant=None;
 if let Ok(db)=Db::open(api,&root.join("rust-prod-dispatch-main/production-dispatch.sqlite")){
  query_out(out,"exact_dispatch_state_and_receipt_presence",db.q("SELECT state,receipt IS NOT NULL FROM grants WHERE id=?1",&[id]),&[0]);
  query_out(out,"registered_binding_exact_grant_match",db.q("SELECT count(*) FROM registered_bindings b JOIN grants g ON b.id=g.id AND b.grant_id=g.grant_id AND b.profile_digest=g.profile_digest WHERE b.id=?1",&[id]),&[]);
  dispatch_grant=db.q("SELECT grant_id FROM grants WHERE id=?1 AND fingerprint=?2",&[id,fp]).ok().flatten().and_then(|v|v.into_iter().next());
 }else{out.push_str("dispatch_db=unavailable\n")}
 if let Ok(db)=Db::open(api,Path::new(PROFILE_DB)){
  query_out(out,"runtime_profile_state_receipt_expiry",db.q("SELECT state,receipt IS NOT NULL,expires FROM grants WHERE id=?1",&[id]),&[0]);
  if let Some(grant)=dispatch_grant.as_deref(){query_out(out,"runtime_exact_dispatch_grant_match",db.q("SELECT count(*) FROM grants WHERE id=?1 AND grant_id=?2",&[id,grant]),&[]);}
 }else{out.push_str("runtime_profile_db=unavailable\n")}
 if let Ok(db)=Db::open(api,&root.join("rust-prod-receipts-main/production-receipts.sqlite")){
  query_out(out,"exact_receipt_state",db.q("SELECT state FROM receipts WHERE id=?1",&[id]),&[0]);
  query_out(out,"exact_publication_intents",db.q("SELECT count(*) FROM intents WHERE id=?1",&[id]),&[]);
  query_out(out,"exact_https_origin_metadata",db.q("SELECT count(*) FROM https_transport WHERE id=?1 AND fingerprint=?2",&[id,fp]),&[]);
  query_out(out,"chatgpt_pending_receipts",db.q("SELECT count(*) FROM receipts WHERE provider='chatgpt' AND state='PENDING'",&[]),&[]);
 }else{out.push_str("receipt_db=unavailable\n")}
 let mut worker=0u32;let mut child=0u32;let mut linked=0u32;
 if let Ok(entries)=fs::read_dir("/proc"){for entry in entries.flatten(){if entry.file_name().to_string_lossy().parse::<u32>().is_err(){continue}
  let p=entry.path();let Ok(comm)=fs::read_to_string(p.join("comm"))else{continue};if !comm.starts_with("production_bri"){continue}
  let Ok(raw)=fs::read(p.join("cmdline"))else{continue};let a=raw.split(|v|*v==0).collect::<Vec<_>>();if a.is_empty()||!a[0].ends_with(b"/production_bridge_visual"){continue}
  if a.get(1)==Some(&b"resume".as_slice()){worker+=1;if a.get(2)==Some(&WORK.as_bytes())&&a.get(13)==Some(&INGRESS.as_bytes()){linked+=1}}
  if a.get(1)==Some(&b"managed-transport".as_slice())&&a.get(3)==Some(&WORK.as_bytes())&&a.get(14)==Some(&INGRESS.as_bytes()){child+=1}
 }}
 out.push_str(&format!("observed_worker={worker};exact_worker_ingress_link={linked};exact_managed_child={child}\n"));
 let lock=Path::new(LEGACY_LOCK);
 if private(lock).is_ok(){if let Ok(f)=OpenOptions::new().read(true).custom_flags(NOFOLLOW|CLOEXEC).open(lock){let rc=unsafe{flock(f.as_raw_fd(),2|4)};if rc==0{unsafe{flock(f.as_raw_fd(),8)};out.push_str("worker_lock=free\n")}else if std::io::Error::last_os_error().kind()==std::io::ErrorKind::WouldBlock{out.push_str("worker_lock=held\n")}else{out.push_str("worker_lock=unknown\n")}}}
 let p=root.join("worker-timing.jsonl");
 if private(&p).is_ok(){if let Ok(m)=fs::metadata(&p){if let Ok(t)=m.modified().and_then(|v|v.duration_since(UNIX_EPOCH).map_err(std::io::Error::other)){out.push_str(&format!("timing_log_seconds_since_write={}\n",now.saturating_sub(t.as_secs())));}}}
}
fn clipboard(report:&str){let p=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");if p.is_file(){if let Ok(mut c)=Command::new(p).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut input)=c.stdin.take(){let _=input.write_all(report.as_bytes());}let until=std::time::Instant::now()+std::time::Duration::from_secs(2);while std::time::Instant::now()<until{if matches!(c.try_wait(),Ok(Some(_))){return}std::thread::sleep(std::time::Duration::from_millis(50));}let _=c.kill();let _=c.wait();}}}
fn main(){let mut report=String::from("REGISTERED_HTTPS_EXACT_ADMISSION_DIAGNOSTIC\n");let args:Vec<String>=std::env::args().skip(1).collect();let hex=|v:&str|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));if args.len()!=3||!args[0].starts_with("auto-")||args[0].len()>128||!args[0].bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')||!hex(&args[1])||!hex(&args[2]){report.push_str("diagnostic_unavailable=exact request ID, fingerprint and expected registry digest required\n");}else{match Api::load(){Ok(a)=>inspect(&a,&mut report,&args[0],&args[1],&args[2]),Err(e)=>report.push_str(&format!("diagnostic_unavailable={e}\n"))}}report.push_str("Read-only metadata snapshot. No request replay, approvals, dispatch or database writes.\n");print!("{report}");clipboard(&report);}
