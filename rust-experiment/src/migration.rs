//! Synthetic-only Python queue compatibility planner and quarantine import.
//! Never opens the live queue, never creates a runnable Rust queue, and never
//! copies payloads, result bodies, tokens, config, or credentials. All records
//! remain HOLD until a separately approved reconciliation workflow.
use rusqlite::{params, Connection,OpenFlags};
use sha2::{Digest,Sha256};
use serde::Serialize;
use serde_json::Value;
use std::{collections::{BTreeMap,HashSet},fs::{self,File,OpenOptions},io::Read,os::unix::fs::{MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf},time::Duration};
use crate::protocol::{self,Protocol};
#[cfg(test)] use std::io::Write;
const APP_ID:i64=0x524d4947; // RMIG, intentionally incompatible with Queue
const VERSION:i64=1;
const MAX_DB:u64=16*1024*1024;
const MAX_ROWS:i64=2000;
const MARKER:&[u8]=b"SYNTHETIC_MIGRATION_FIXTURE_V1\n";
#[derive(Debug,Eq,PartialEq)]
pub enum Error{Scope,Schema,Corrupt,Capacity,SourceChanged,DestinationExists,Storage}
type Result<T>=std::result::Result<T,Error>;
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(match self{
    Self::Scope=>"Source is not an explicit private synthetic fixture",Self::Schema=>"Unsupported Python queue schema/version",
    Self::Corrupt=>"Source queue is corrupt or structurally inconsistent",Self::Capacity=>"Synthetic migration bounds exceeded",
    Self::SourceChanged=>"Source snapshot changed",Self::DestinationExists=>"Destination already exists",
    Self::Storage=>"Private migration storage unavailable"})}}
impl std::error::Error for Error{}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum Disposition{NeedsFreshAdmission,InterruptedNeverReplay,WaitingAuthReview,TerminalClaimedDelivered,TerminalReceiptReconcile,TerminalDeclined,LegacyTombstone,Unresolved}
impl Disposition{fn name(self)->&'static str{match self{
    Self::NeedsFreshAdmission=>"NEEDS_FRESH_ADMISSION",Self::InterruptedNeverReplay=>"INTERRUPTED_NEVER_REPLAY",
    Self::WaitingAuthReview=>"WAITING_AUTH_REVIEW",Self::TerminalClaimedDelivered=>"TERMINAL_CLAIMED_DELIVERED",
    Self::TerminalReceiptReconcile=>"TERMINAL_RECEIPT_RECONCILE",Self::TerminalDeclined=>"TERMINAL_DECLINED",
    Self::LegacyTombstone=>"LEGACY_TOMBSTONE",Self::Unresolved=>"UNRESOLVED"}}}
#[derive(Clone,Debug,Serialize)]
pub struct PlanRow{
    pub id:String,pub protocol:String,pub doc_id:String,pub fingerprint:Option<String>,
    pub original_status:String,pub disposition:Disposition,pub reason:&'static str,
    pub raw_payload_sha256:String,pub raw_result_sha256:Option<String>,pub auth_attempted:bool,
    pub claimed_doc_synced:bool,pub enqueued_at:Option<f64>,pub started_at:Option<f64>,pub completed_at:Option<f64>,
}
#[derive(Clone,Debug,Serialize)]
pub struct MigrationPlan{pub source_sha256:String,pub rows:Vec<PlanRow>,pub counts:BTreeMap<String,usize>}
fn euid()->u32{unsafe{libc::geteuid()}}
fn safe_dir(dir:&Path)->Result<()>{
    let md=fs::symlink_metadata(dir).map_err(|_|Error::Scope)?;
    if !dir.is_absolute()||!dir.file_name().and_then(|n|n.to_str()).is_some_and(|s|s.starts_with("rust-stage-migration-"))||
      !md.is_dir()||md.uid()!=euid()||md.permissions().mode()&0o777!=0o700||dir.canonicalize().map_err(|_|Error::Scope)?!=dir{return Err(Error::Scope)}
    Ok(())
}
fn read_file(dir:&Path,name:&str,limit:u64)->Result<Vec<u8>>{
    safe_dir(dir)?;
    let path=dir.join(name);
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(&path).map_err(|_|Error::Scope)?;
    let md=f.metadata().map_err(|_|Error::Scope)?;
    if !md.is_file()||md.uid()!=euid()||md.permissions().mode()&0o777!=0o600||md.nlink()!=1{return Err(Error::Scope)}
    if md.len()>limit{return Err(Error::Capacity)}
    let mut out=Vec::new();f.take(limit+1).read_to_end(&mut out).map_err(|_|Error::Storage)?;
    if out.len() as u64>limit{return Err(Error::Capacity)}Ok(out)
}
fn check_source(source:&Path)->Result<PathBuf>{
    let dir=source.parent().ok_or(Error::Scope)?;
    safe_dir(dir)?;
    if source.file_name().and_then(|n|n.to_str())!=Some("synthetic-python-queue.db")||
      source.canonicalize().map_err(|_|Error::Scope)?!=source||
      read_file(dir,"SYNTHETIC_ONLY",64)?.as_slice()!=MARKER{return Err(Error::Scope)}
    for suffix in ["-wal","-shm","-journal"]{
        match fs::symlink_metadata(dir.join(format!("synthetic-python-queue.db{suffix}"))){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::Scope)
        }
    }
    Ok(dir.to_owned())
}
fn hash(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn fingerprint(s:&str)->bool{s.len()==64&&s.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))}
fn synth_id(s:&str)->bool{protocol::valid_id(s)&&s.starts_with("synthetic-")}
fn doc_ok(s:&str)->bool{s.starts_with("synthetic-")&&s.len()<=128&&s.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'-'||x==b'_')}
fn time_ok(v:f64)->bool{v.is_finite()&&v>=0.0}
fn user_ok(s:&str)->bool{!s.is_empty()&&s.len()<=16&&s.bytes().all(|x|x.is_ascii_digit())}
type Column=(String,String,i64,Option<String>,i64);
fn columns(conn:&Connection,table:&str)->Result<Vec<Column>>{
    // table names are static internal constants.
    let mut st=conn.prepare(&format!("PRAGMA table_info({table})")).map_err(|_|Error::Schema)?;
    let rows=st.query_map([],|r|Ok((r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(|_|Error::Schema)?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Schema)
}
fn expect_columns(actual:Vec<Column>,expected:&[(&str,&str,i64,Option<&str>,i64)])->bool{
    actual.len()==expected.len()&&actual.iter().zip(expected).all(|(a,b)|a.0==b.0&&a.1==b.1&&a.2==b.2&&a.3.as_deref()==b.3&&a.4==b.4)
}
fn schema(conn:&Connection)->Result<()>{
    let v:i64=conn.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    let app:i64=conn.query_row("PRAGMA application_id",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if v!=0||app!=0{return Err(Error::Schema)}
    let mut stmt=conn.prepare("SELECT type,name,tbl_name FROM sqlite_master ORDER BY name").map_err(|_|Error::Schema)?;
    let objs=stmt.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(|_|Error::Schema)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Schema)?;
    let expected=[
        ("table","authentication_wait","authentication_wait"),
        ("index","idx_queue_status_enqueued","queue"),
        ("table","queue","queue"),
        ("index","sqlite_autoindex_authentication_wait_1","authentication_wait"),
        ("index","sqlite_autoindex_queue_1","queue"),
    ];
    if objs.len()!=expected.len()||objs.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2){return Err(Error::Schema)}
    let queue=[
        ("id","TEXT",0,None,1),("protocol","TEXT",1,None,0),("doc_id","TEXT",1,None,0),
        ("sha256","TEXT",1,None,0),("action","TEXT",1,None,0),("payload","TEXT",1,None,0),
        ("status","TEXT",1,None,0),("result","TEXT",0,None,0),("error_msg","TEXT",0,None,0),
        ("enqueued_at","REAL",1,None,0),("started_at","REAL",0,None,0),("completed_at","REAL",0,None,0),
        ("doc_synced","INTEGER",1,Some("0"),0),("delivery_channel","TEXT",0,None,0)];
    let auth=[("request_id","TEXT",0,None,1),("user_id","TEXT",0,None,0),("attempted_at","REAL",1,None,0)];
    if !expect_columns(columns(conn,"queue")?,&queue)||!expect_columns(columns(conn,"authentication_wait")?,&auth){return Err(Error::Schema)}
    let mut s=conn.prepare("PRAGMA index_info(idx_queue_status_enqueued)").map_err(|_|Error::Schema)?;
    let idx=s.query_map([],|r|r.get::<_,String>(2)).map_err(|_|Error::Schema)?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Schema)?;
    if idx!=["status","enqueued_at"]{return Err(Error::Schema)}
    Ok(())
}
struct RawRow{id:String,provider:String,doc:String,fp:String,action:String,payload:String,status:String,result:Option<String>,
    enqueued:f64,started:Option<f64>,completed:Option<f64>,synced:i64,channel:Option<String>}
fn classify(row:&RawRow, auth:Option<&(Option<String>,f64)>)->(Disposition,&'static str){
    use Disposition::*;
    if !matches!(row.provider.as_str(),"chatgpt"|"gemini")||!matches!(row.synced,0|1)||
      !time_ok(row.enqueued)||row.started.is_some_and(|v|!time_ok(v)||v<row.enqueued)||
      row.completed.is_some_and(|v|!time_ok(v)||v<row.enqueued||row.started.is_some_and(|s|v<s)) {
        return (Unresolved,"INVALID_ROW_METADATA")
    }
    if row.action=="legacy"&&row.doc=="legacy" {
        return (LegacyTombstone,"HISTORICAL_ID_ONLY_NEVER_REPLAY")
    }
    if !fingerprint(&row.fp){return (Unresolved,"INVALID_FINGERPRINT")}
    let Ok(payload)=serde_json::from_str::<Value>(&row.payload) else{return (Unresolved,"INVALID_PAYLOAD_JSON")};
    if payload.get("id").and_then(Value::as_str)!=Some(row.id.as_str())||
       payload.get("action").and_then(Value::as_str)!=Some(row.action.as_str()) {return (Unresolved,"PAYLOAD_ID_OR_ACTION_MISMATCH")}
    // The existing Rust parser verifies exact Python fingerprints only for its
    // supported wire subset. Unported scripts/actions remain HOLD and are never
    // treated as validated by the migration.
    let provider=if row.provider=="chatgpt"{Protocol::Chatgpt}else{Protocol::Gemini};
    if let Ok(parsed)=protocol::parse_request(provider,&row.payload){
        if parsed.fingerprint!=row.fp{return (Unresolved,"FINGERPRINT_MISMATCH")}
    }
    if matches!(row.status.as_str(),"QUEUED"|"RUNNING"|"INTERRUPTED"|"WAITING_AUTH")&&
       (row.result.is_some()||row.completed.is_some()||row.synced!=0){
        return (Unresolved,"NONTERMINAL_RESULT_OR_DELIVERY_CONFLICT_NEVER_REPLAY")
    }
    match row.status.as_str(){
        "RUNNING"|"INTERRUPTED"=>(InterruptedNeverReplay,"MAY_HAVE_SIDE_EFFECTS_RECONCILE"),
        "WAITING_AUTH"=>match auth{
            Some((Some(user),at)) if user_ok(user)&&time_ok(*at)&&*at>=row.enqueued=>(WaitingAuthReview,"PRIOR_ATTEMPT_SAME_USER_REVIEW"),
            Some((None,at)) if time_ok(*at)&&*at>=row.enqueued=>(WaitingAuthReview,"UNKNOWN_USER_INSPECT_ONLY"),
            _=>(Unresolved,"MISSING_OR_INVALID_AUTH_ATTEMPT"),
        },
        "QUEUED"=>(NeedsFreshAdmission,"NO_AUTO_ADMISSION"),
        "DECLINED"=>if row.completed.is_some()&&(row.result.is_none()||row.result.as_ref().is_some_and(|r|serde_json::from_str::<Value>(r).ok().and_then(|v|v.get("status").and_then(Value::as_str).map(str::to_owned)).as_deref()==Some("declined"))){
            (TerminalDeclined,"DECLINED_TOMBSTONE_NEVER_REPLAY")
        }else{(Unresolved,"DECLINED_TERMINAL_METADATA_CONFLICT")},
        "COMPLETED"|"FAILED"=>{
            let Some(result)=row.result.as_ref().and_then(|s|serde_json::from_str::<Value>(s).ok()) else{return (Unresolved,"TERMINAL_RESULT_MISSING_OR_INVALID")};
            let expected=if row.status=="COMPLETED"{"completed"}else{"error"};
            if row.completed.is_none()||result.get("status").and_then(Value::as_str)!=Some(expected)||
              result.get("action").and_then(Value::as_str)!=Some(row.action.as_str()){
                return (Unresolved,"TERMINAL_RESULT_STATUS_OR_ACTION_CONFLICT")
            }
            if row.synced==1 {
                (TerminalClaimedDelivered,"DELIVERY_FLAG_NOT_INDEPENDENT_RECEIPT")
            }else if result.get("result").is_some() && row.result.as_ref().is_some_and(|r|r.len()<=16384){
                (TerminalReceiptReconcile,"VERIFY_LOCAL_ARTIFACT_AND_REMOTE_RECEIPT_ONLY")
            }else{(Unresolved,"TERMINAL_RECEIPT_NOT_ELIGIBLE_FOR_AUTOMATED_RECOVERY")}
        }
        _=>(Unresolved,"UNKNOWN_STATUS_NEVER_REPLAY")
    }
}
/// Read only, no changes to source. Static synthetic snapshots only, no WAL.
pub fn inspect(source:&Path)->Result<MigrationPlan>{
    let root=check_source(source)?;
    let before=hash(&read_file(&root,"synthetic-python-queue.db",MAX_DB)?);
    let conn=Connection::open_with_flags(source,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Corrupt)?;
    conn.busy_timeout(Duration::from_secs(2)).map_err(|_|Error::Corrupt)?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(|_|Error::Corrupt)?;
    let integrity:String=conn.query_row("PRAGMA quick_check(1)",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if integrity!="ok"{return Err(Error::Corrupt)}
    schema(&conn)?;
    let count:i64=conn.query_row("SELECT count(*) FROM queue",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    let auth_count:i64=conn.query_row("SELECT count(*) FROM authentication_wait",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if count>MAX_ROWS||auth_count>MAX_ROWS{return Err(Error::Capacity)}
    let mut auth=BTreeMap::new();
    let mut a=conn.prepare("SELECT request_id,user_id,attempted_at FROM authentication_wait").map_err(|_|Error::Corrupt)?;
    for row in a.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,f64>(2)?))).map_err(|_|Error::Corrupt)?{
        let (id,user,at)=row.map_err(|_|Error::Corrupt)?;
        if !synth_id(&id)||auth.insert(id,(user,at)).is_some(){return Err(Error::Scope)}
    }
    let mut st=conn.prepare("SELECT id,protocol,doc_id,sha256,action,payload,status,result,enqueued_at,started_at,completed_at,doc_synced,delivery_channel FROM queue ORDER BY enqueued_at,id").map_err(|_|Error::Corrupt)?;
    let mut plan=MigrationPlan{source_sha256:before.clone(),rows:Vec::new(),counts:BTreeMap::new()};
    let mut seen=HashSet::new();
    for row in st.query_map([],|r|Ok(RawRow{id:r.get(0)?,provider:r.get(1)?,doc:r.get(2)?,fp:r.get(3)?,action:r.get(4)?,payload:r.get(5)?,status:r.get(6)?,result:r.get(7)?,enqueued:r.get(8)?,started:r.get(9)?,completed:r.get(10)?,synced:r.get(11)?,channel:r.get(12)?})).map_err(|_|Error::Corrupt)?{
        let row=row.map_err(|_|Error::Corrupt)?;
        if !synth_id(&row.id)||!(doc_ok(&row.doc)||(row.doc=="legacy"&&row.action=="legacy")){return Err(Error::Scope)}
        if !seen.insert(row.id.clone()){return Err(Error::Corrupt)}
        if row.payload.len()>32768||row.result.as_ref().is_some_and(|r|r.len()>262144)||row.status.len()>64||row.provider.len()>32||
          row.action.len()>64||row.channel.as_ref().is_some_and(|s|s.len()>128){return Err(Error::Capacity)}
        let auth_row=auth.remove(&row.id);let (disposition,reason)=classify(&row,auth_row.as_ref());
        *plan.counts.entry(disposition.name().to_owned()).or_default()+=1;
        plan.rows.push(PlanRow{id:row.id,protocol:if matches!(row.provider.as_str(),"chatgpt"|"gemini"){row.provider}else{"UNKNOWN".into()},
            doc_id:row.doc,fingerprint:fingerprint(&row.fp).then_some(row.fp),original_status:if matches!(row.status.as_str(),"QUEUED"|"RUNNING"|"INTERRUPTED"|"WAITING_AUTH"|"COMPLETED"|"FAILED"|"DECLINED"){row.status}else{"UNKNOWN".into()},
            disposition,reason,raw_payload_sha256:hash(row.payload.as_bytes()),raw_result_sha256:row.result.map(|x|hash(x.as_bytes())),
            auth_attempted:auth_row.is_some(),claimed_doc_synced:row.synced==1,
            enqueued_at:time_ok(row.enqueued).then_some(row.enqueued),started_at:row.started.filter(|v|time_ok(*v)),completed_at:row.completed.filter(|v|time_ok(*v))});
    }
    if !auth.is_empty(){return Err(Error::Corrupt)} // orphan wait records cannot be silently discarded
    drop(st);drop(a);drop(conn);
    check_source(source)?;
    if before!=hash(&read_file(&root,"synthetic-python-queue.db",MAX_DB)?){return Err(Error::SourceChanged)}
    Ok(plan)
}
/// Atomic quarantine ledger; destination must be nonexisting fixed file in the
/// same private synthetic root. This schema has no runnable job table.
pub fn import_synthetic(source:&Path,destination:&Path)->Result<MigrationPlan>{
    let root=check_source(source)?;
    if destination!=root.join("migration-plan.db"){return Err(Error::Scope)}
    match fs::symlink_metadata(destination){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::DestinationExists)}
    let plan=inspect(source)?;
    let tmp=root.join(format!(".migration-plan-{}.tmp",std::process::id()));
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|_|Error::Storage)?;
    let outcome=(||{
        let mut conn=Connection::open_with_flags(&tmp,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Storage)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;").map_err(|_|Error::Storage)?;
        let tx=conn.transaction().map_err(|_|Error::Storage)?;
        tx.execute_batch("CREATE TABLE migration_meta(source_sha256 TEXT NOT NULL, synthetic_only INTEGER NOT NULL CHECK(synthetic_only=1));
            CREATE TABLE quarantined_row(id TEXT PRIMARY KEY,original_status TEXT NOT NULL,disposition TEXT NOT NULL,reason TEXT NOT NULL,
              state TEXT NOT NULL CHECK(state='HOLD'),metadata TEXT NOT NULL);").map_err(|_|Error::Storage)?;
        tx.pragma_update(None,"application_id",APP_ID).map_err(|_|Error::Storage)?;
        tx.pragma_update(None,"user_version",VERSION).map_err(|_|Error::Storage)?;
        tx.execute("INSERT INTO migration_meta VALUES (?1,1)",[&plan.source_sha256]).map_err(|_|Error::Storage)?;
        for row in &plan.rows{
            let metadata=serde_json::to_string(row).map_err(|_|Error::Storage)?;
            tx.execute("INSERT INTO quarantined_row VALUES(?1,?2,?3,?4,'HOLD',?5)",params![row.id,row.original_status,row.disposition.name(),row.reason,metadata]).map_err(|_|Error::Storage)?;
        }
        tx.commit().map_err(|_|Error::Storage)?;
        conn.close().map_err(|_|Error::Storage)?;
        File::open(&tmp).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
        if plan.source_sha256!=hash(&read_file(&root,"synthetic-python-queue.db",MAX_DB)?){return Err(Error::SourceChanged)}
        fs::hard_link(&tmp,destination).map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{Error::DestinationExists}else{Error::Storage})?;
        fs::remove_file(&tmp).map_err(|_|Error::Storage)?;
        File::open(&root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
        Ok(())
    })();
    if outcome.is_err(){let _=fs::remove_file(&tmp);}
    outcome?;Ok(plan)
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static N:AtomicUsize=AtomicUsize::new(0);
    const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);
      CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);
      CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
    struct F(PathBuf);
    impl Drop for F{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    impl F{
        fn new()->Self{let root=std::env::temp_dir().join(format!("rust-stage-migration-{}-{}",std::process::id(),N.fetch_add(1,Ordering::SeqCst)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();private(&root.join("SYNTHETIC_ONLY"),MARKER);
            private(&root.join("synthetic-python-queue.db"),b"");let conn=Connection::open(root.join("synthetic-python-queue.db")).unwrap();conn.execute_batch(SCHEMA).unwrap();drop(conn);Self(root)}
        fn source(&self)->PathBuf{self.0.join("synthetic-python-queue.db")}
        fn dest(&self)->PathBuf{self.0.join("migration-plan.db")}
        fn connect(&self)->Connection{Connection::open(self.source()).unwrap()}
        fn row(&self,id:&str,status:&str,result:Option<&str>,sync:i64) {
            let payload=serde_json::json!({"id":id,"action":"read_file","path":"fixture.txt"}).to_string();
            let fp=protocol::parse_request(Protocol::Chatgpt,&payload).unwrap().fingerprint;
            let terminal=matches!(status,"COMPLETED"|"FAILED"|"DECLINED");
            self.connect().execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,result,enqueued_at,started_at,completed_at,doc_synced) VALUES (?1,'chatgpt','synthetic-doc',?2,'read_file',?3,?4,?5,100,NULL,?6,?7)",
              params![id,fp,payload,status,result,if terminal{Some(110f64)}else{None},sync]).unwrap();
        }
    }
    fn private(p:&Path,b:&[u8]){OpenOptions::new().create_new(true).write(true).mode(0o600).open(p).unwrap().write_all(b).unwrap()}
    const OK:&str=r#"{"status":"completed","action":"read_file","result":{"output":"synthetic fixture"}}"#;
    const FAIL:&str=r#"{"status":"error","action":"read_file","error":"synthetic failure"}"#;
    #[test] fn hold_inventory_and_no_replay(){
        let f=F::new();for (id,status,r,sync) in [
            ("synthetic-queued","QUEUED",None,0),("synthetic-running","RUNNING",None,0),("synthetic-interrupted","INTERRUPTED",None,0),
            ("synthetic-done","COMPLETED",Some(OK),1),("synthetic-undelivered","COMPLETED",Some(OK),0),
            ("synthetic-auth","WAITING_AUTH",None,0),("synthetic-declined","DECLINED",None,0),("synthetic-failed","FAILED",Some(FAIL),0)]{f.row(id,status,r,sync)}
        f.connect().execute("INSERT INTO authentication_wait VALUES('synthetic-auth','0',105)",[]).unwrap();
        let before=fs::read(f.source()).unwrap();let p=import_synthetic(&f.source(),&f.dest()).unwrap();assert_eq!(p.rows.len(),8);
        assert_eq!(p.counts["INTERRUPTED_NEVER_REPLAY"],2);assert_eq!(p.counts["WAITING_AUTH_REVIEW"],1);assert_eq!(p.counts["TERMINAL_CLAIMED_DELIVERED"],1);assert_eq!(p.counts["TERMINAL_RECEIPT_RECONCILE"],1);
        assert_eq!(p.counts["UNRESOLVED"],1);assert_eq!(fs::read(f.source()).unwrap(),before);
        let c=Connection::open(f.dest()).unwrap();let hold:i64=c.query_row("SELECT count(*) FROM quarantined_row WHERE state='HOLD'",[],|r|r.get(0)).unwrap();assert_eq!(hold,8);
        assert!(crate::queue::Queue::reopen(&f.dest()).is_err());
        assert!(matches!(import_synthetic(&f.source(),&f.dest()),Err(Error::DestinationExists)));
    }
    #[test] fn corrupt_source_and_no_destination(){let f=F::new();fs::write(f.source(),b"not a sqlite db").unwrap();assert!(matches!(import_synthetic(&f.source(),&f.dest()),Err(Error::Corrupt)));assert!(!f.dest().exists());}
    #[test] fn unsupported_schema_and_duplicate_prevention(){let f=F::new();f.row("synthetic-dup","QUEUED",None,0);
      assert!(f.connect().execute("INSERT INTO queue SELECT * FROM queue",[]).is_err());
      f.connect().execute_batch("ALTER TABLE queue RENAME TO original; CREATE TABLE queue AS SELECT * FROM original UNION ALL SELECT * FROM original;").unwrap();
      assert!(matches!(import_synthetic(&f.source(),&f.dest()),Err(Error::Schema)));assert!(!f.dest().exists());}
    #[test] fn malformed_receipt_and_fingerprint_quarantined(){let f=F::new();f.row("synthetic-bad-result","COMPLETED",Some(FAIL),0);f.row("synthetic-bad-fp","QUEUED",None,0);
      f.connect().execute("UPDATE queue SET sha256=? WHERE id='synthetic-bad-fp'",["a".repeat(64)]).unwrap();
      let p=inspect(&f.source()).unwrap();assert_eq!(p.counts["UNRESOLVED"],2);}
    #[test] fn orphan_auth_refused(){let f=F::new();f.connect().execute("INSERT INTO authentication_wait VALUES('synthetic-orphan',NULL,100)",[]).unwrap();assert!(matches!(inspect(&f.source()),Err(Error::Corrupt)));}
    #[test] fn wrong_version_live_names_and_wal_refused(){let f=F::new();f.connect().pragma_update(None,"user_version",5).unwrap();assert!(matches!(inspect(&f.source()),Err(Error::Schema)));
      f.connect().pragma_update(None,"user_version",0).unwrap();f.row("synthetic-job","QUEUED",None,0);
      f.connect().execute("UPDATE queue SET doc_id='not-synthetic'",[]).unwrap();assert!(matches!(inspect(&f.source()),Err(Error::Scope)));
      private(&f.0.join("synthetic-python-queue.db-wal"),b"mock");assert!(matches!(inspect(&f.source()),Err(Error::Scope)));}
    #[test] fn rollback_does_not_touch_existing_target(){let f=F::new();private(&f.dest(),b"existing");let before=fs::read(f.source()).unwrap();
      assert!(matches!(import_synthetic(&f.source(),&f.dest()),Err(Error::DestinationExists)));assert_eq!(fs::read(f.dest()).unwrap(),b"existing");assert_eq!(fs::read(f.source()).unwrap(),before);}
}
