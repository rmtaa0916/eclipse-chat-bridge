//! Exact incident-only read-only diagnostic. Never invokes a job, opens a
//! database for writing, or exports credentials/request bodies/receipt text.
use std::{ffi::{c_char,c_void,CStr,CString},path::Path,os::unix::fs::MetadataExt,fs,io::Write,process::{Command,Stdio}};
const ID:&str="auto-registered-solo-20261225-0900-gemini-1";
const WORK:&str="/root/.local/state/rust-background-worker-production-62aad0f";
const PROFILE:&str="/root/.local/state/rust-production-cutover-20261224-1934/rust-production-profiles-main/rust-runtime-gemini/runtime-grants.sqlite";
unsafe extern "C"{fn dlopen(name:*const c_char,flags:i32)->*mut c_void;fn dlsym(handle:*mut c_void,name:*const c_char)->*mut c_void;fn geteuid()->u32;}
type Open=unsafe extern "C" fn(*const c_char,*mut *mut c_void,i32,*const c_char)->i32;
type Close=unsafe extern "C" fn(*mut c_void)->i32;
type Callback=unsafe extern "C" fn(*mut c_void,i32,*mut *mut c_char,*mut *mut c_char)->i32;
type Exec=unsafe extern "C" fn(*mut c_void,*const c_char,Option<Callback>,*mut c_void,*mut *mut c_char)->i32;
type Busy=unsafe extern "C" fn(*mut c_void,i32)->i32;
unsafe extern "C" fn row(ctx:*mut c_void,n:i32,values:*mut *mut c_char,names:*mut *mut c_char)->i32{
 let out=unsafe{&mut *(ctx as *mut String)};
 for i in 0..n as isize{let name=unsafe{CStr::from_ptr(*names.offset(i))}.to_string_lossy();let v=unsafe{*values.offset(i)};
 let value=if v.is_null(){"NULL".into()}else{unsafe{CStr::from_ptr(v)}.to_string_lossy()};
 if value.len()>120||!value.bytes().all(|b|b.is_ascii_alphanumeric()||b" _:-.".contains(&b)){out.push_str(&format!("{name}=REDACTED "));}else{out.push_str(&format!("{name}={value} "));}}
 out.push('\n');0
}
fn report()->Result<String,String>{
 let lib=unsafe{dlopen(c"libsqlite3.so.0".as_ptr(),2)};if lib.is_null(){return Err("Existing SQLite library unavailable".into())}
 macro_rules! sym{($name:literal,$t:ty)=>{{let ptr=unsafe{dlsym(lib,concat!($name,"\0").as_ptr().cast())};if ptr.is_null(){return Err(concat!("SQLite symbol missing: ",$name).into())}unsafe{std::mem::transmute::<*mut c_void,$t>(ptr)}}}}
 let open=sym!("sqlite3_open_v2",Open);let close=sym!("sqlite3_close",Close);let exec=sym!("sqlite3_exec",Exec);let busy=sym!("sqlite3_busy_timeout",Busy);
 let mut out=format!("Exact request: {ID}\nread_only=true\n");
 let queries=[
 ("review",format!("{WORK}/rust-prod-review-main/background-review.sqlite"),vec!["SELECT state,confirmed FROM approvals"]),
 ("global",format!("{WORK}/rust-global-admission-production-main/global.sqlite"),vec!["SELECT state,action,expires,lease_expires,receipt_digest IS NOT NULL AS receipt_digest_present FROM requests","SELECT kind,at FROM events","SELECT started_at FROM dispatch_permits","SELECT count(*) AS production_grant_count FROM production_grants"]),
 ("dispatch",format!("{WORK}/rust-prod-dispatch-main/production-dispatch.sqlite"),vec!["SELECT state,action,receipt IS NOT NULL AS receipt_present,CASE WHEN json_valid(receipt) THEN json_extract(receipt,'$.status') END AS receipt_status FROM grants","SELECT count(*) AS registered_binding_count FROM registered_bindings"]),
 ("profile",PROFILE.into(),vec!["SELECT state,receipt IS NOT NULL AS receipt_present,CASE WHEN json_valid(receipt) THEN json_extract(receipt,'$.stop') END AS stop,CASE WHEN json_valid(receipt) THEN json_extract(receipt,'$.exit_code') END AS exit_code,CASE WHEN json_valid(receipt) THEN json_extract(receipt,'$.cleanup_incomplete') END AS cleanup_incomplete FROM grants"]),
 ("publication",format!("{WORK}/rust-prod-receipts-main/production-receipts.sqlite"),vec!["SELECT state FROM receipts","SELECT state,operation FROM intents"])];
 for (label,p,sqls) in queries{out.push_str(&format!("--- {label} ---\n"));let path=Path::new(&p);
 let m=match fs::symlink_metadata(path){Ok(m)=>m,Err(_)=>{out.push_str("database unavailable\n");continue}};
 if !m.is_file()||m.uid()!=unsafe{geteuid()}||path.canonicalize().ok().as_deref()!=Some(path)||m.mode()&0o022!=0{out.push_str("database identity refused\n");continue}
 let name=CString::new(p).map_err(|_|"path")?;let mut db=std::ptr::null_mut();let rc=unsafe{open(name.as_ptr(),&mut db,1,std::ptr::null())};if rc!=0{if !db.is_null(){unsafe{close(db)};}out.push_str(&format!("read-only open refused: {rc}\n"));continue}
 unsafe{busy(db,1000)};
 for query in sqls{let before=out.len();let q=CString::new(format!("{query} WHERE id='{ID}' LIMIT 30")).map_err(|_|"query")?;
 let rc=unsafe{exec(db,q.as_ptr(),Some(row),(&mut out as *mut String).cast(),std::ptr::null_mut())};if rc!=0{out.push_str(&format!("query refused: {rc}\n"));}else if out.len()==before{out.push_str("no matching row\n");}}
 unsafe{close(db)};
 }out.push_str("No database writes, no job execution.\n");Ok(out)
}
fn main(){let text=match report(){Ok(s)=>s,Err(e)=>format!("Diagnostic stopped: {e}\n")};print!("{text}");let p="/data/data/com.termux/files/usr/bin/termux-clipboard-set";if Path::new(p).is_file(){if let Ok(mut c)=Command::new(p).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut i)=c.stdin.take(){let _=i.write_all(text.as_bytes());}let until=std::time::Instant::now()+std::time::Duration::from_secs(2);loop{match c.try_wait(){Ok(Some(_))=>break,Ok(None) if std::time::Instant::now()<until=>std::thread::sleep(std::time::Duration::from_millis(40)),_=>{let _=c.kill();let _=c.wait();break}}}}}}
