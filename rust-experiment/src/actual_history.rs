//! Private actual-schema metadata rehearsal. Explicit source only; SELECT
//! metadata from a consistent read-only transaction, never payload/result/doc
//! ID/auth user. Every preserved identity is non-runnable and HOLD.
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,Statement};
use serde::{Deserialize,Serialize,de::{self,MapAccess,Visitor}};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::Read,os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt},path::Path,time::Duration};
use crate::protocol::valid_id;
const APP:i64=0x52424841;
const VERSION:i64=1;
const MAX_ROWS:i64=100_000;
const MAX_TEXT:i64=256;
const MAX_PROJECTION:u64=32*1024*1024;
const DEST:&str="history-rehearsal.sqlite";
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Error{Scope,Schema,Corrupt,Capacity,Storage,Projection}
impl Error{pub fn code(self)->&'static str{match self{Self::Scope=>"REHEARSAL_SCOPE_DENIED",Self::Schema=>"LEGACY_SCHEMA_MISMATCH",Self::Corrupt=>"LEGACY_METADATA_INVALID",Self::Capacity=>"REHEARSAL_CAPACITY",Self::Storage=>"REHEARSAL_STORAGE",Self::Projection=>"LEGACY_PROJECTION_INVALID"}}}
type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Serialize,Default)]
pub struct Summary{
pub queue_rows:u64,pub auth_wait_rows:u64,pub orphan_auth_rows:u64,pub identity_rows:u64,pub invalid_identity_rows:u64,pub unknown_fingerprint_rows:u64,
pub status_counts:BTreeMap<String,u64>,pub provider_counts:BTreeMap<String,u64>,pub disposition_counts:BTreeMap<String,u64>,
pub claimed_synced_rows:u64,pub unsynced_rows:u64,pub unknown_synced_rows:u64,pub projection_supplied:bool,pub projection_rows:u64,
pub projection_matched:u64,pub projection_only:u64,pub queue_without_projection:u64,pub projection_fingerprint_mismatch:u64,pub projection_status_mismatch:u64,
pub projection_changed_during_read:bool,pub projection_comparison_is_cross_snapshot:bool,pub consistent_db_read_transaction:bool,pub all_identities_hold:bool,pub runnable:bool}
fn euid()->u32{unsafe{libc::geteuid()}}
fn private_dir(p:&Path)->Result<()>{
let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
if !p.is_absolute()||!m.is_dir()||m.uid()!=euid()||m.permissions().mode()&0o777!=0o700||p.canonicalize().map_err(|_|Error::Scope)?!=p{return Err(Error::Scope)}Ok(())}
fn source_meta(p:&Path)->Result<fs::Metadata>{
if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=p{return Err(Error::Scope)}
private_dir(p.parent().ok_or(Error::Scope)?)?;
let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
if !m.is_file()||m.uid()!=euid()||m.nlink()!=1||m.permissions().mode()&0o022!=0{return Err(Error::Scope)}Ok(m)}
fn valid_dest(source:&Path,dst:&Path,projection:Option<&Path>)->Result<()>{
let parent=dst.parent().ok_or(Error::Scope)?;
if !dst.is_absolute()||!dst.file_name().and_then(|n|n.to_str()).is_some_and(|v|v.starts_with("rust-stage-history-rehearsal-"))||parent.canonicalize().map_err(|_|Error::Scope)?!=parent||source.starts_with(dst)||dst.starts_with(source.parent().ok_or(Error::Scope)?)||projection.is_some_and(|p|p.starts_with(dst)){return Err(Error::Scope)}
match fs::symlink_metadata(dst){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),_=>Err(Error::Scope)}}
fn bounded(db:&Connection,ro:bool)->Result<()>{
db.busy_timeout(Duration::from_secs(2)).map_err(|_|Error::Storage)?;
db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;").map_err(|_|Error::Storage)?;
if ro{db.execute_batch("PRAGMA query_only=ON;").map_err(|_|Error::Storage)?}Ok(())}
type Column=(String,String,i64,Option<String>,i64);
fn cols(db:&Connection,table:&str,expected:&[(&str,&str,i64,Option<&str>,i64)])->Result<()>{
let mut s=db.prepare(&format!("PRAGMA table_info({table})")).map_err(|_|Error::Schema)?;
let a=s.query_map([],|r|Ok((r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(|_|Error::Schema)?.collect::<rusqlite::Result<Vec<Column>>>().map_err(|_|Error::Schema)?;
if a.len()!=expected.len()||a.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2||a.3.as_deref()!=b.3||a.4!=b.4){return Err(Error::Schema)}Ok(())}
fn schema(db:&Connection)->Result<()>{
let app:i64=db.query_row("PRAGMA application_id",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
let ver:i64=db.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
if app!=0||ver!=0{return Err(Error::Schema)}
let mut s=db.prepare("SELECT type,name,tbl_name FROM sqlite_master ORDER BY name").map_err(|_|Error::Schema)?;
let objects=s.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(|_|Error::Schema)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Schema)?;
let expected=[("table","authentication_wait","authentication_wait"),("index","idx_queue_status_enqueued","queue"),("table","queue","queue"),("index","sqlite_autoindex_authentication_wait_1","authentication_wait"),("index","sqlite_autoindex_queue_1","queue")];
if objects.len()!=expected.len()||objects.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2){return Err(Error::Schema)}
cols(db,"queue",&[("id","TEXT",0,None,1),("protocol","TEXT",1,None,0),("doc_id","TEXT",1,None,0),("sha256","TEXT",1,None,0),("action","TEXT",1,None,0),("payload","TEXT",1,None,0),("status","TEXT",1,None,0),("result","TEXT",0,None,0),("error_msg","TEXT",0,None,0),("enqueued_at","REAL",1,None,0),("started_at","REAL",0,None,0),("completed_at","REAL",0,None,0),("doc_synced","INTEGER",1,Some("0"),0),("delivery_channel","TEXT",0,None,0)])?;
cols(db,"authentication_wait",&[("request_id","TEXT",0,None,1),("user_id","TEXT",0,None,0),("attempted_at","REAL",1,None,0)])?;
let mut ix=db.prepare("PRAGMA index_info(idx_queue_status_enqueued)").map_err(|_|Error::Schema)?;
let a=ix.query_map([],|r|r.get::<_,String>(2)).map_err(|_|Error::Schema)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Schema)?;
if a!=["status","enqueued_at"]{return Err(Error::Schema)}Ok(())}
fn valid_fp(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn status(v:&str)->&'static str{match v.to_ascii_uppercase().as_str(){"QUEUED"=>"QUEUED","RUNNING"=>"RUNNING","INTERRUPTED"=>"INTERRUPTED","WAITING_AUTH"=>"WAITING_AUTH","COMPLETED"=>"COMPLETED","FAILED"=>"FAILED","ERROR"=>"ERROR","DECLINED"=>"DECLINED",_=>"OTHER"}}
fn provider(v:&str)->&'static str{match v{"chatgpt"=>"CHATGPT","gemini"=>"GEMINI",_=>"OTHER"}}
fn disposition(st:&str,sync:i64,identity_ok:bool)->&'static str{match status(st){
"RUNNING"|"INTERRUPTED"=>"INTERRUPTED_NEVER_REPLAY","WAITING_AUTH"=>"WAITING_AUTH_REVIEW","ERROR"=>"LEGACY_ERROR_REVIEW","DECLINED"=>"TERMINAL_DECLINED",
_ if !identity_ok=>"UNKNOWN_IDENTITY_HOLD","COMPLETED"|"FAILED"=>match sync{1=>"TERMINAL_CLAIMED_DELIVERED",0=>"TERMINAL_RECEIPT_REVIEW",_=>"UNKNOWN_DELIVERY_HOLD"},
"QUEUED"=>"QUEUED_FRESH_ADMISSION_REVIEW",_=>"UNKNOWN_STATUS_HOLD"}}
fn inc(m:&mut BTreeMap<String,u64>,k:&str){*m.entry(k.to_owned()).or_insert(0)+=1;}
fn count(db:&Connection,sql:&str)->Result<u64>{let n:i64=db.query_row(sql,[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;u64::try_from(n).map_err(|_|Error::Corrupt)}
fn migrate_queue(src:&Connection,dst:&Connection,s:&mut Summary)->Result<()>{
s.queue_rows=count(src,"SELECT count(*) FROM queue")?;s.auth_wait_rows=count(src,"SELECT count(*) FROM authentication_wait")?;
if s.queue_rows+s.auth_wait_rows>MAX_ROWS as u64{return Err(Error::Capacity)}
let mut read=src.prepare("SELECT q.id,q.protocol,q.sha256,q.status,q.doc_synced, EXISTS(SELECT 1 FROM authentication_wait a WHERE a.request_id=q.id) FROM queue q WHERE length(CAST(q.id AS BLOB))<=?1 AND length(CAST(q.protocol AS BLOB))<=?1 AND length(CAST(q.sha256 AS BLOB))<=?1 AND length(CAST(q.status AS BLOB))<=?1").map_err(|_|Error::Schema)?;
let mut rows=read.query([MAX_TEXT]).map_err(|_|Error::Corrupt)?;
let mut add=dst.prepare("INSERT INTO history_identity VALUES(?1,?2,?3,?4,?5,?6,?7,'QUEUE',?8,'HOLD')").map_err(|_|Error::Storage)?;
let mut seen=0;
while let Some(r)=rows.next().map_err(|_|Error::Corrupt)?{
let id:String=r.get(0).map_err(|_|Error::Corrupt)?;let p:String=r.get(1).map_err(|_|Error::Corrupt)?;let fp:String=r.get(2).map_err(|_|Error::Corrupt)?;let st:String=r.get(3).map_err(|_|Error::Corrupt)?;let sync:i64=r.get(4).map_err(|_|Error::Corrupt)?;let auth:bool=r.get(5).map_err(|_|Error::Corrupt)?;
let ok=valid_id(&id)&&provider(&p)!="OTHER"&&valid_fp(&fp);
if !valid_id(&id){s.invalid_identity_rows+=1}if !valid_fp(&fp){s.unknown_fingerprint_rows+=1}
inc(&mut s.status_counts,status(&st));inc(&mut s.provider_counts,provider(&p));match sync{1=>s.claimed_synced_rows+=1,0=>s.unsynced_rows+=1,_=>s.unknown_synced_rows+=1}
let d=disposition(&st,sync,ok);inc(&mut s.disposition_counts,d);
add.execute(params![id,p,fp,st,sync,i64::from(auth),i64::from(!ok),d]).map_err(|_|Error::Corrupt)?;seen+=1;
}
if seen!=s.queue_rows{return Err(Error::Capacity)}
let expected=count(src,"SELECT count(*) FROM authentication_wait a WHERE NOT EXISTS(SELECT 1 FROM queue q WHERE q.id=a.request_id)")?;
let mut st=src.prepare("SELECT a.request_id FROM authentication_wait a WHERE NOT EXISTS(SELECT 1 FROM queue q WHERE q.id=a.request_id) AND length(CAST(a.request_id AS BLOB))<=?1").map_err(|_|Error::Schema)?;
let mut rr=st.query([MAX_TEXT]).map_err(|_|Error::Corrupt)?;
while let Some(r)=rr.next().map_err(|_|Error::Corrupt)?{
let id:String=r.get(0).map_err(|_|Error::Corrupt)?;
dst.execute("INSERT INTO history_identity VALUES(?1,NULL,NULL,NULL,NULL,1,1,'AUTH_ORPHAN','ORPHAN_AUTH_REVIEW','HOLD')",[id]).map_err(|_|Error::Corrupt)?;
s.orphan_auth_rows+=1;inc(&mut s.disposition_counts,"ORPHAN_AUTH_REVIEW");}
if s.orphan_auth_rows!=expected{return Err(Error::Capacity)}Ok(())}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Projected{sha256:String,status:String}
struct ProjectionVisitor<'a,'b>{insert:&'a mut Statement<'b>,count:&'a mut u64}
impl<'de> Visitor<'de> for ProjectionVisitor<'_,'_>{type Value=();
fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("legacy ID to sha256/status map")}
fn visit_map<M:MapAccess<'de>>(self,mut map:M)->std::result::Result<(),M::Error>{
while let Some((id,r))=map.next_entry::<String,Projected>()?{
if id.len()>MAX_TEXT as usize||r.sha256.len()>MAX_TEXT as usize||r.status.len()>MAX_TEXT as usize||*self.count>=MAX_ROWS as u64{return Err(de::Error::custom("projection bound exceeded"))}
self.insert.execute(params![id,r.sha256,r.status]).map_err(|_|de::Error::custom("projection duplicate or invalid"))?;*self.count+=1;}Ok(())}}
fn projection(source:&Path,path:&Path,dst:&Connection,s:&mut Summary)->Result<()>{
if path.parent()!=source.parent(){return Err(Error::Scope)}
let before=source_meta(path)?;if before.len()>MAX_PROJECTION{return Err(Error::Capacity)}
let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|Error::Projection)?;
let opened=f.metadata().map_err(|_|Error::Projection)?;
if opened.dev()!=before.dev()||opened.ino()!=before.ino()||opened.len()>MAX_PROJECTION{return Err(Error::Projection)}
let mut stmt=dst.prepare("INSERT INTO projection_identity VALUES(?1,?2,?3)").map_err(|_|Error::Storage)?;
let mut input=serde_json::Deserializer::from_reader((&f).take(MAX_PROJECTION+1));use serde::de::Deserializer as _;
input.deserialize_map(ProjectionVisitor{insert:&mut stmt,count:&mut s.projection_rows}).map_err(|_|Error::Projection)?;input.end().map_err(|_|Error::Projection)?;drop(stmt);
let after=f.metadata().map_err(|_|Error::Projection)?;
s.projection_changed_during_read=match fs::symlink_metadata(path){Ok(m)=>m.dev()!=opened.dev()||m.ino()!=opened.ino()||m.len()!=opened.len()||m.mtime()!=opened.mtime()||m.mtime_nsec()!=opened.mtime_nsec()||after.len()!=opened.len()||after.mtime()!=opened.mtime()||after.mtime_nsec()!=opened.mtime_nsec(),Err(_)=>true};
s.projection_supplied=true;s.projection_comparison_is_cross_snapshot=true;
s.projection_matched=count(dst,"SELECT count(*) FROM projection_identity p JOIN history_identity h ON p.id=h.id WHERE h.origin='QUEUE'")?;
s.projection_only=count(dst,"SELECT count(*) FROM projection_identity p WHERE NOT EXISTS(SELECT 1 FROM history_identity h WHERE h.id=p.id AND h.origin='QUEUE')")?;
s.queue_without_projection=count(dst,"SELECT count(*) FROM history_identity h WHERE h.origin='QUEUE' AND NOT EXISTS(SELECT 1 FROM projection_identity p WHERE p.id=h.id)")?;
s.projection_fingerprint_mismatch=count(dst,"SELECT count(*) FROM history_identity h JOIN projection_identity p ON p.id=h.id WHERE h.origin='QUEUE' AND h.fingerprint<>p.fingerprint")?;
s.projection_status_mismatch=count(dst,"SELECT count(*) FROM history_identity h JOIN projection_identity p ON p.id=h.id WHERE h.origin='QUEUE' AND upper(h.original_status)<>upper(p.original_status)")?;
dst.execute_batch("UPDATE history_identity SET ambiguous=1 WHERE origin='QUEUE' AND EXISTS(SELECT 1 FROM projection_identity p WHERE p.id=history_identity.id AND (p.fingerprint<>history_identity.fingerprint OR upper(p.original_status)<>upper(history_identity.original_status))); INSERT INTO history_identity SELECT p.id,NULL,p.fingerprint,p.original_status,NULL,0,1,'PROJECTION_ONLY','PROJECTION_ONLY_REVIEW','HOLD' FROM projection_identity p WHERE NOT EXISTS(SELECT 1 FROM history_identity h WHERE h.id=p.id);").map_err(|_|Error::Storage)?;
let n=count(dst,"SELECT count(*) FROM history_identity WHERE origin='PROJECTION_ONLY'")?;if n>0{s.disposition_counts.insert("PROJECTION_ONLY_REVIEW".into(),n);}Ok(())}
pub fn rehearse(source:&Path,destination_root:&Path,projection_path:Option<&Path>)->Result<Summary>{
source_meta(source)?;valid_dest(source,destination_root,projection_path)?;if let Some(p)=projection_path{source_meta(p)?;}
let src=Connection::open_with_flags(source,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Corrupt)?;
bounded(&src,true)?;src.execute_batch("BEGIN DEFERRED").map_err(|_|Error::Storage)?;schema(&src)?;
fs::DirBuilder::new().mode(0o700).create(destination_root).map_err(|_|Error::Storage)?;private_dir(destination_root)?;
let tmp=destination_root.join(".history-rehearsal.tmp");let dest=destination_root.join(DEST);
OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|_|Error::Storage)?;
let result=(||{
let mut db=Connection::open_with_flags(&tmp,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Storage)?;
bounded(&db,false)?;db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA max_page_count=65536;").map_err(|_|Error::Storage)?;
let tx=db.transaction().map_err(|_|Error::Storage)?;
tx.execute_batch("CREATE TABLE history_identity(id TEXT PRIMARY KEY,provider TEXT,fingerprint TEXT,original_status TEXT,doc_synced INTEGER,auth_attempted INTEGER NOT NULL,ambiguous INTEGER NOT NULL CHECK(ambiguous IN(0,1)),origin TEXT NOT NULL,disposition TEXT NOT NULL,state TEXT NOT NULL CHECK(state='HOLD')); CREATE TABLE projection_identity(id TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,original_status TEXT NOT NULL); CREATE TABLE rehearsal_meta(kind TEXT NOT NULL CHECK(kind='PRIVATE_METADATA_HOLD'),version INTEGER NOT NULL); INSERT INTO rehearsal_meta VALUES('PRIVATE_METADATA_HOLD',1);").map_err(|_|Error::Storage)?;
tx.pragma_update(None,"application_id",APP).map_err(|_|Error::Storage)?;tx.pragma_update(None,"user_version",VERSION).map_err(|_|Error::Storage)?;
let mut s=Summary::default();migrate_queue(&src,&tx,&mut s)?;
src.execute_batch("COMMIT").map_err(|_|Error::Storage)?;s.consistent_db_read_transaction=true;
if let Some(path)=projection_path{projection(source,path,&tx,&mut s)?}
s.identity_rows=count(&tx,"SELECT count(*) FROM history_identity")?;if s.identity_rows>MAX_ROWS as u64{return Err(Error::Capacity)}
s.all_identities_hold=count(&tx,"SELECT count(*) FROM history_identity WHERE state='HOLD'")?==s.identity_rows;
if !s.all_identities_hold{return Err(Error::Corrupt)}tx.commit().map_err(|_|Error::Storage)?;db.close().map_err(|_|Error::Storage)?;
File::open(&tmp).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;fs::hard_link(&tmp,&dest).map_err(|_|Error::Storage)?;
fs::remove_file(&tmp).map_err(|_|Error::Storage)?;File::open(destination_root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(s)
})();if result.is_err(){let _=fs::remove_file(&tmp);}result}
#[derive(Debug,Eq,PartialEq)]pub enum Lookup{HistoricalExact,HistoricalConflictOrUnknown,NotFound}
pub fn lookup_private(path:&Path,id:&str,p:&str,fp:&str)->Result<Lookup>{
let parent=path.parent().ok_or(Error::Scope)?;private_dir(parent)?;
if path!=parent.join(DEST)||!valid_id(id)||provider(p)=="OTHER"||!valid_fp(fp){return Err(Error::Scope)}
let m=fs::symlink_metadata(path).map_err(|_|Error::Scope)?;
if !m.is_file()||m.uid()!=euid()||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::Scope)}
let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Corrupt)?;bounded(&c,true)?;
let app:i64=c.query_row("PRAGMA application_id",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;let v:i64=c.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;if app!=APP||v!=VERSION{return Err(Error::Schema)}
let r:Option<(Option<String>,Option<String>,i64)>=c.query_row("SELECT provider,fingerprint,ambiguous FROM history_identity WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|Error::Corrupt)?;
Ok(match r{None=>Lookup::NotFound,Some((Some(pp),Some(ff),0)) if pp==p&&ff==fp=>Lookup::HistoricalExact,_=>Lookup::HistoricalConflictOrUnknown})}
#[cfg(test)]
mod tests{
    use super::*;use std::{io::Write,sync::atomic::{AtomicUsize,Ordering}};
    use sha2::{Digest,Sha256};
    static N:AtomicUsize=AtomicUsize::new(0);const FP:&str="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);
      CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);
      CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
    struct F{root:std::path::PathBuf,source:std::path::PathBuf,dst:std::path::PathBuf}
    impl Drop for F{fn drop(&mut self){let _=fs::remove_dir_all(&self.root);let _=fs::remove_dir_all(&self.dst);}}
    impl F{
        fn new()->Self{let n=N.fetch_add(1,Ordering::SeqCst);let root=std::env::temp_dir().join(format!("actual-history-source-{}-{n}",std::process::id()));
            let dst=std::env::temp_dir().join(format!("rust-stage-history-rehearsal-{}-{n}",std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let source=root.join("test.sqlite");
            OpenOptions::new().create_new(true).write(true).mode(0o600).open(&source).unwrap();
            Connection::open(&source).unwrap().execute_batch(SCHEMA).unwrap();Self{root,source,dst}}
        fn db(&self)->Connection{Connection::open(&self.source).unwrap()}
        fn row(c:&Connection,id:&str,p:&str,fp:&str,st:&str,sync:i64){
            c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,result,error_msg,enqueued_at,doc_synced) VALUES(?1,?2,'DO-NOT-COPY-DOC',?3,'fixture','DO-NOT-COPY-PAYLOAD',?4,'DO-NOT-COPY-RESULT','DO-NOT-COPY-ERROR',100,?5)",params![id,p,fp,st,sync]).unwrap();
        }
        fn projection(&self,body:&str)->std::path::PathBuf{let p=self.root.join("local-projection.json");OpenOptions::new().create_new(true).write(true).mode(0o600).open(&p).unwrap().write_all(body.as_bytes()).unwrap();p}
    }
    fn hash(p:&Path)->String{format!("{:x}",Sha256::digest(fs::read(p).unwrap()))}
    #[test] fn large_regular_ids_snapshot_no_content_copy(){
        let f=F::new();let mut db=f.db();let tx=db.transaction().unwrap();
        for i in 0..12000{let id=format!("request-{i:05}");let (st,sync)=match i%100{0=>("RUNNING",0),1=>("INTERRUPTED",0),2=>("ERROR",0),3=>("FAILED",0),_=>("COMPLETED",1)};
          F::row(&tx,&id,if i%50==0{"gemini"}else{"chatgpt"},FP,st,sync);}tx.commit().unwrap();drop(db);
        let before=hash(&f.source);let s=rehearse(&f.source,&f.dst,None).unwrap();
        assert_eq!((s.queue_rows,s.identity_rows),(12000,12000));assert_eq!(s.disposition_counts["INTERRUPTED_NEVER_REPLAY"],240);
        assert!(s.all_identities_hold&&s.consistent_db_read_transaction&&!s.runnable);assert_eq!(hash(&f.source),before);
        let p=f.dst.join(DEST);assert_eq!(lookup_private(&p,"request-00000","gemini",FP).unwrap(),Lookup::HistoricalExact);
        assert_eq!(lookup_private(&p,"request-00000","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrUnknown);
        assert!(crate::queue::Queue::reopen(&p).is_err());
        let raw=fs::read(&p).unwrap();for secret in ["DO-NOT-COPY-DOC","DO-NOT-COPY-PAYLOAD","DO-NOT-COPY-RESULT","DO-NOT-COPY-ERROR"]{assert!(!raw.windows(secret.len()).any(|x|x==secret.as_bytes()));}
    }
    #[test] fn projection_union_conflicts_and_orphan_auth(){
        let f=F::new();let c=f.db();F::row(&c,"request-match","chatgpt",FP,"COMPLETED",1);
        F::row(&c,"request-conflict","gemini",FP,"FAILED",0);F::row(&c,"request-db-only","chatgpt",FP,"WAITING_AUTH",0);
        c.execute("INSERT INTO authentication_wait VALUES('request-db-only','DO-NOT-COPY-USER',101),('request-orphan','DO-NOT-COPY-USER',102)",[]).unwrap();drop(c);
        let p=f.projection(&serde_json::json!({"request-match":{"sha256":FP,"status":"completed"},"request-conflict":{"sha256":"a".repeat(64),"status":"completed"},
          "request-projection-only":{"sha256":FP,"status":"completed"}}).to_string());
        let before=hash(&p);let s=rehearse(&f.source,&f.dst,Some(&p)).unwrap();
        assert_eq!((s.queue_rows,s.auth_wait_rows,s.orphan_auth_rows,s.identity_rows),(3,2,1,5));
        assert_eq!((s.projection_rows,s.projection_matched,s.projection_only,s.queue_without_projection),(3,2,1,1));
        assert_eq!((s.projection_fingerprint_mismatch,s.projection_status_mismatch),(1,1));
        assert!(s.projection_comparison_is_cross_snapshot);assert_eq!(hash(&p),before);
        let d=f.dst.join(DEST);assert_eq!(lookup_private(&d,"request-conflict","gemini",FP).unwrap(),Lookup::HistoricalConflictOrUnknown);
        assert_eq!(lookup_private(&d,"request-projection-only","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrUnknown);
        assert_eq!(lookup_private(&d,"request-orphan","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrUnknown);
        let raw=fs::read(d).unwrap();assert!(!raw.windows(16).any(|x|x==b"DO-NOT-COPY-USER"));
    }
    #[test] fn native_artifact_history_is_identity_only_and_never_runnable(){
        use crate::protocol::{Protocol,extended::parse_extended_request};
        let f=F::new();let c=f.db();
        for (provider,p) in [("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)]{
            let id=format!("native-history-{provider}");
            let request=serde_json::json!({"id":id,"action":"run_rust","artifact":"native-task","artifact_sha256":"a".repeat(64),"argv_json":"[\"hello\"]","cwd":"/root/projects/native-demo","timeout_seconds":5,"device_requirement":"background"});
            let parsed=parse_extended_request(p,&request.to_string()).unwrap();
            F::row(&c,&id,provider,&parsed.fingerprint,"RUNNING",0);
            c.execute("UPDATE queue SET action='run_rust',payload=?1 WHERE id=?2",params![request.to_string(),id]).unwrap();
        }
        drop(c);let summary=rehearse(&f.source,&f.dst,None).unwrap();
        assert_eq!(summary.identity_rows,2);
        assert_eq!(summary.disposition_counts["INTERRUPTED_NEVER_REPLAY"],2);
        assert!(summary.all_identities_hold&&!summary.runnable);
        let dest=f.dst.join(DEST);
        for (provider,p) in [("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)]{
            let id=format!("native-history-{provider}");
            let mut request=serde_json::json!({"id":id,"action":"run_rust","artifact":"native-task","artifact_sha256":"a".repeat(64),"argv_json":"[\"hello\"]","cwd":"/root/projects/native-demo","timeout_seconds":5,"device_requirement":"background"});
            let parsed=parse_extended_request(p,&request.to_string()).unwrap();
            assert_eq!(lookup_private(&dest,&id,provider,&parsed.fingerprint).unwrap(),Lookup::HistoricalExact);
            request["artifact_sha256"]=serde_json::json!("b".repeat(64));
            let changed=parse_extended_request(p,&request.to_string()).unwrap();
            assert_eq!(lookup_private(&dest,&id,provider,&changed.fingerprint).unwrap(),Lookup::HistoricalConflictOrUnknown);
        }
        // The history index should not contain the working directory or arguments.
        let raw=fs::read(&dest).unwrap();let artifact=b"/root/projects/native-demo";
        assert!(!raw.windows(artifact.len()).any(|x|x==artifact));
    }
    #[test] fn active_wal_read_snapshot_never_checkpoint(){
        let f=F::new();let c=f.db();c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").unwrap();
        F::row(&c,"request-wal","chatgpt",FP,"COMPLETED",1);
        let wal=f.source.with_file_name("test.sqlite-wal");
        let before=(hash(&f.source),hash(&wal));let s=rehearse(&f.source,&f.dst,None).unwrap();
        assert_eq!(s.queue_rows,1);assert_eq!((hash(&f.source),hash(&wal)),before);drop(c);
    }
    #[test] fn malformed_bounded_identity_preserved_and_schema_mismatch_refused(){
        let f=F::new();let c=f.db();F::row(&c,"short","unknown","","OTHER",-1);drop(c);
        let s=rehearse(&f.source,&f.dst,None).unwrap();assert_eq!((s.identity_rows,s.invalid_identity_rows,s.unknown_fingerprint_rows),(1,1,1));
        let g=F::new();g.db().execute_batch("ALTER TABLE queue ADD COLUMN unexpected TEXT;").unwrap();
        assert!(matches!(rehearse(&g.source,&g.dst,None),Err(Error::Schema)));assert!(!g.dst.exists());
    }
    #[test] fn malformed_projection_fails_no_ledger_and_no_inputs_changed(){
        let f=F::new();F::row(&f.db(),"request-good","chatgpt",FP,"QUEUED",0);
        let p=f.projection(r#"{"request-good":{"sha256":"x","status":"queued","unexpected":"not allowed"}}"#);
        let before=(hash(&f.source),hash(&p));assert!(matches!(rehearse(&f.source,&f.dst,Some(&p)),Err(Error::Projection)));
        assert!(!f.dst.join(DEST).exists());assert_eq!((hash(&f.source),hash(&p)),before);
    }
    #[test] fn oversized_metadata_not_silently_skipped_and_existing_dest_refused(){
        let f=F::new();F::row(&f.db(),"request-long","chatgpt",&"x".repeat(300),"QUEUED",0);
        assert!(matches!(rehearse(&f.source,&f.dst,None),Err(Error::Capacity)));assert!(!f.dst.join(DEST).exists());
        let g=F::new();F::row(&g.db(),"request-existing","chatgpt",FP,"QUEUED",0);rehearse(&g.source,&g.dst,None).unwrap();
        let before=hash(&g.dst.join(DEST));assert!(matches!(rehearse(&g.source,&g.dst,None),Err(Error::Scope)));assert_eq!(hash(&g.dst.join(DEST)),before);
    }
}
