//! Candidate only: stream a read-only SQLite queue snapshot into the legacy JSON
//! shape, maintaining a single database read snapshot and atomic publication.
//! The existing watcher must not call this until an owner-reviewed release.
use std::{env,ffi::{c_char,c_int,c_void,CString},fs::{self,File,OpenOptions},io::{self,BufWriter,Write},os::unix::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf},ptr,slice,time::{SystemTime,UNIX_EPOCH}};
type R<T> = Result<T,Box<dyn std::error::Error>>;
#[link(name="sqlite3")]
extern "C" {
    fn sqlite3_open_v2(name:*const c_char,db:*mut *mut c_void,flags:c_int,vfs:*const c_char)->c_int;
    fn sqlite3_close_v2(db:*mut c_void)->c_int;
    fn sqlite3_busy_timeout(db:*mut c_void,ms:c_int)->c_int;
    fn sqlite3_prepare_v2(db:*mut c_void,sql:*const c_char,n:c_int,stmt:*mut *mut c_void,tail:*mut *const c_char)->c_int;
    fn sqlite3_step(stmt:*mut c_void)->c_int;
    fn sqlite3_column_text(stmt:*mut c_void,col:c_int)->*const u8;
    fn sqlite3_column_bytes(stmt:*mut c_void,col:c_int)->c_int;
    fn sqlite3_column_type(stmt:*mut c_void,col:c_int)->c_int;
    fn sqlite3_finalize(stmt:*mut c_void)->c_int;
}
extern "C" { fn geteuid()->u32; fn flock(fd:c_int,op:c_int)->c_int; }
const SQLITE_OPEN_READONLY:c_int=1;
const SQLITE_OPEN_NOFOLLOW:c_int=0x01000000;
const SQLITE_ROW:c_int=100;
const SQLITE_DONE:c_int=101;
const SQLITE_TEXT:c_int=3;
const O_NOFOLLOW:i32=0o400000;
const MAX_TEXT:usize=4096;
struct Db(*mut c_void);
impl Drop for Db {fn drop(&mut self){unsafe{sqlite3_close_v2(self.0);}}}
struct Statement(*mut c_void);
impl Drop for Statement {fn drop(&mut self){unsafe{sqlite3_finalize(self.0);}}}
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p)?;
 if !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o077!=0{return Err("snapshot directory not private owner directory".into())}
 Ok(())
}
fn regular(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p)?;
 if !m.is_file()||m.uid()!=unsafe{geteuid()}||m.nlink()!=1||m.mode()&0o077!=0{return Err("snapshot file not private owner regular file".into())}Ok(())
}
fn queue_regular(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p)?;
 // Existing SQLite databases may have read bits outside owner; the parent
 // directory is already strictly owner-private. Never allow other writers.
 if !m.is_file()||m.uid()!=unsafe{geteuid()}||m.nlink()!=1||m.mode()&0o022!=0{return Err("queue database identity unverified".into())}Ok(())
}
fn quote(w:&mut impl Write,s:&str)->io::Result<()>{
 w.write_all(b"\"")?;
 for c in s.chars(){match c{
  '"'=>w.write_all(b"\\\"")?,'\\'=>w.write_all(b"\\\\")?,'\u{8}'=>w.write_all(b"\\b")?,'\u{c}'=>w.write_all(b"\\f")?,'\n'=>w.write_all(b"\\n")?,'\r'=>w.write_all(b"\\r")?,'\t'=>w.write_all(b"\\t")?,
  '\0'..='\u{1f}'=>write!(w,"\\u{:04x}",c as u32)?,
  _=>{let mut b=[0;4];w.write_all(c.encode_utf8(&mut b).as_bytes())?}
 }}w.write_all(b"\"")
}
fn col(s:&Statement,i:c_int)->R<String>{
 unsafe{
  if sqlite3_column_type(s.0,i)!=SQLITE_TEXT{return Err("non-text snapshot field".into())}
  let p=sqlite3_column_text(s.0,i);let n=sqlite3_column_bytes(s.0,i);
  if p.is_null()||n<0||n as usize>MAX_TEXT{return Err("snapshot field unavailable or exceeds bound".into())}
  Ok(std::str::from_utf8(slice::from_raw_parts(p,n as usize))?.to_owned())
 }
}
fn write_snapshot(db:&Path,out:&Path)->R<usize>{
 let parent=out.parent().ok_or("missing output parent")?;
 // Candidate only accepts the existing sibling private queue paths. A future
 // owner-reviewed integration must pass these fixed, authenticated paths.
 if db.parent()!=Some(parent)||db.file_name().and_then(|s|s.to_str())!=Some("bridge_queue.db")||out.file_name().and_then(|s|s.to_str())!=Some("requests.json"){return Err("unexpected snapshot paths".into())}
 private_dir(parent)?;queue_regular(db)?;
 match fs::symlink_metadata(out){Ok(_)=>regular(out)?,Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(e)=>return Err(e.into())}
 // Single candidate writer; nonblocking to avoid competing snapshots. The
 // existing watcher owns its separate lifetime lock; never mix installations.
 let lock_path=parent.join(".requests-stream.lock");
 let lock=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(O_NOFOLLOW).open(&lock_path)?;
 regular(&lock_path)?;
 if unsafe{flock(lock.as_raw_fd(),2|4)}!=0{return Err("snapshot writer already active".into())}
 let name=CString::new(db.as_os_str().as_bytes())?;
 let mut handle=ptr::null_mut();
 let rc=unsafe{sqlite3_open_v2(name.as_ptr(),&mut handle,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,ptr::null())};
 let conn=Db(handle);if rc!=0||handle.is_null(){return Err("readonly sqlite open failed".into())}
 if unsafe{sqlite3_busy_timeout(conn.0,5000)}!=0{return Err("sqlite timeout setup failed".into())}
 let sql=CString::new("SELECT id, sha256, status FROM queue")?;
 let mut st=ptr::null_mut();
 let rc=unsafe{sqlite3_prepare_v2(conn.0,sql.as_ptr(),-1,&mut st,ptr::null_mut())};
 let stmt=Statement(st);if rc!=0||st.is_null(){return Err("sqlite snapshot statement failed".into())}
 let nonce=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
 let temp=Temp(parent.join(format!(".requests-stream-{}-{nonce}.tmp",std::process::id())));
 let file=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(O_NOFOLLOW).open(&temp.0)?;
 let mut w=BufWriter::with_capacity(64*1024,file);
 w.write_all(b"{")?;
 let mut rows=0usize;
 loop{
  match unsafe{sqlite3_step(stmt.0)}{
   SQLITE_DONE=>break,
   SQLITE_ROW=>(),
   _=>return Err("sqlite snapshot iteration failed; predecessor preserved".into()),
  }
  let id=col(&stmt,0)?;let sha=col(&stmt,1)?;let status=col(&stmt,2)?.to_lowercase();
  if rows==0{w.write_all(b"\n")?}else{w.write_all(b",\n")?}
  w.write_all(b"  ")?;quote(&mut w,&id)?;w.write_all(b": {\n    \"sha256\": ")?;quote(&mut w,&sha)?;
  w.write_all(b",\n    \"status\": ")?;quote(&mut w,&status)?;w.write_all(b"\n  }")?;
  rows=rows.checked_add(1).ok_or("row count overflow")?;
 }
 if rows>0{w.write_all(b"\n")?}
 w.write_all(b"}")?;w.flush()?;w.get_ref().sync_all()?;
 drop(w);drop(stmt);drop(conn);
 // Recheck target identity and private directory immediately before publication.
 private_dir(parent)?;
 match fs::symlink_metadata(out){Ok(_)=>regular(out)?,Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(e)=>return Err(e.into())}
 fs::rename(&temp.0,out)?;
 File::open(parent).and_then(|f|f.sync_all()).map_err(|_|"SNAPSHOT_PUBLISHED_DURABILITY_UNKNOWN; reconcile before retry")?;
 Ok(rows)
}
fn main(){
 let args:Vec<_>=env::args_os().skip(1).collect();
 if args.len()!=2{eprintln!("usage: bridge-snapshot-stream BRIDGE_QUEUE_DB REQUESTS_JSON");std::process::exit(2)}
 match write_snapshot(Path::new(&args[0]),Path::new(&args[1])){Ok(n)=>println!("SNAPSHOT_STREAM_PASS rows={n}"),Err(e)=>{eprintln!("SNAPSHOT_STREAM_BLOCKED: {e}");std::process::exit(1)}}
}
