//! Scalable synthetic-only legacy metadata quarantine. This is a durable
//! global ID tombstone index, never a runnable queue or an approval mechanism.
//! No payload, result body, document ID, credential, or user identifier enters
//! this format. Source fixtures must be independently and explicitly synthetic.
use crate::protocol::valid_id;
use rusqlite::{params,Connection,OpenFlags,OptionalExtension};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::Read,path::{Path,PathBuf},os::unix::fs::{MetadataExt,PermissionsExt,OpenOptionsExt},time::Duration};
const SOURCE_APP:i64=0x4c484d31; // LHM1, synthetic metadata fixture
const DEST_APP:i64=0x52424849; // RBHI, never Queue::reopen compatible
const VERSION:i64=1;
const MAX_ROWS:i64=100_000;
const MAX_SOURCE:u64=256*1024*1024;
const MAX_DEST:u64=256*1024*1024;
const HASH_CHUNK:usize=64*1024;
const CACHE_KIB:i64=2048;
const ATTESTATION:&[u8]=b"SYNTHETIC_HISTORY_METADATA_V1\n";
const SOURCE:&str="synthetic-legacy-history.sqlite";
const DEST:&str="legacy-history-index.sqlite";
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Scope,Schema,Corrupt,Capacity,SourceChanged,DestinationExists,Storage}
type Result<T>=std::result::Result<T,Error>;
impl std::fmt::Display for Error {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(match self{
        Self::Scope=>"Explicit owner-only synthetic history root required",Self::Schema=>"History schema or version mismatch",
        Self::Corrupt=>"Invalid history metadata",Self::Capacity=>"History fixture exceeds bounds",
        Self::SourceChanged=>"Synthetic source changed",Self::DestinationExists=>"History index already exists",
        Self::Storage=>"History index storage unavailable"})}
}
impl std::error::Error for Error {}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Lookup {
    /// No historical ID. This is NOT approval or queue authorization.
    NotFound,
    /// Exact historical identity, regardless of its old execution outcome. Deny.
    HistoricalExact,
    /// Existing ID has different identity, unknown metadata, or conflicting observations. Deny.
    HistoricalConflictOrAmbiguous,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Disposition {
    TerminalClaimedDelivered,TerminalReceiptReview,TerminalDeclined,TerminalErrorReview,
    InterruptedNeverReplay,WaitingAuthReview,QueuedFreshAdmissionReview,UnknownHold,
}
impl Disposition {
    fn as_str(self)->&'static str {match self{
        Self::TerminalClaimedDelivered=>"TERMINAL_CLAIMED_DELIVERED",
        Self::TerminalReceiptReview=>"TERMINAL_RECEIPT_REVIEW",
        Self::TerminalDeclined=>"TERMINAL_DECLINED",
        Self::TerminalErrorReview=>"TERMINAL_ERROR_REVIEW",
        Self::InterruptedNeverReplay=>"INTERRUPTED_NEVER_REPLAY",
        Self::WaitingAuthReview=>"WAITING_AUTH_REVIEW",
        Self::QueuedFreshAdmissionReview=>"QUEUED_FRESH_ADMISSION_REVIEW",
        Self::UnknownHold=>"UNKNOWN_HOLD",
    }}
}
#[derive(Debug,Clone,Serialize)]
pub struct Summary {
    pub source_sha256:String,pub observations:u64,pub unique_ids:u64,pub duplicate_observations:u64,
    pub ambiguous_ids:u64,pub held_or_tombstoned:u64,pub dispositions:BTreeMap<String,u64>,
    pub max_row_bytes:usize,pub max_rows_in_memory:usize,pub hash_chunk_bytes:usize,pub sqlite_cache_kib:i64,
}
fn owner()->u32{unsafe{libc::geteuid()}}
fn safe_root(path:&Path)->Result<()>{
    let md=fs::symlink_metadata(path).map_err(|_|Error::Scope)?;
    if !path.is_absolute()||!path.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-stage-history-"))||
       !md.is_dir()||md.uid()!=owner()||md.permissions().mode()&0o777!=0o700||
       path.canonicalize().map_err(|_|Error::Scope)?!=path{return Err(Error::Scope)}
    Ok(())
}
fn private_open(path:&Path,max:u64)->Result<File>{
    let before=fs::symlink_metadata(path).map_err(|_|Error::Scope)?;
    let safe=|m:&fs::Metadata|m.is_file()&&m.uid()==owner()&&m.nlink()==1&&m.permissions().mode()&0o777==0o600;
    if !safe(&before){return Err(Error::Scope)}
    if before.len()>max{return Err(Error::Capacity)}
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(|_|Error::Scope)?;
    let m=f.metadata().map_err(|_|Error::Scope)?;
    if !safe(&m)||m.dev()!=before.dev()||m.ino()!=before.ino(){return Err(Error::Scope)}
    if m.len()>max{return Err(Error::Capacity)}Ok(f)
}
fn root_for(path:&Path,name:&str)->Result<PathBuf>{
    let root=path.parent().ok_or(Error::Scope)?;safe_root(root)?;
    if path!=root.join(name){return Err(Error::Scope)}
    let mut marker=Vec::new();
    private_open(&root.join("SYNTHETIC_ONLY"),64)?.take(65).read_to_end(&mut marker).map_err(|_|Error::Storage)?;
    if marker!=ATTESTATION{return Err(Error::Scope)}
    for ending in ["-wal","-shm","-journal"]{
        match fs::symlink_metadata(root.join(format!("{name}{ending}"))){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::Scope)
        }
    }
    Ok(root.into())
}
fn file_hash(path:&Path,max:u64)->Result<String>{
    let mut f=private_open(path,max)?;
    let mut sha=Sha256::new();let mut buf=[0u8;HASH_CHUNK];let mut bytes=0u64;
    loop{let n=f.read(&mut buf).map_err(|_|Error::Storage)?;if n==0{break}
        bytes=bytes.checked_add(n as u64).ok_or(Error::Capacity)?;
        if bytes>max{return Err(Error::Capacity)}sha.update(&buf[..n]);}
    Ok(format!("{:x}",sha.finalize()))
}
fn fingerprint(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn synthetic_id(v:&str)->bool{valid_id(v)&&v.starts_with("synthetic-")}
fn safe_token(v:&str,max:usize)->bool{!v.is_empty()&&v.len()<=max&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn known_provider(s:&str)->bool{matches!(s,"chatgpt"|"gemini")}
fn bounded(conn:&Connection,readonly:bool)->Result<()>{
    conn.busy_timeout(Duration::from_secs(2)).map_err(|_|Error::Storage)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA mmap_size=0;").map_err(|_|Error::Storage)?;
    if readonly{conn.execute_batch("PRAGMA query_only=ON;").map_err(|_|Error::Storage)?}
    Ok(())
}
fn header(conn:&Connection,app:i64)->Result<()>{
    let a:i64=conn.query_row("PRAGMA application_id",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    let v:i64=conn.query_row("PRAGMA user_version",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if a!=app||v!=VERSION{return Err(Error::Schema)}
    let integrity:String=conn.query_row("PRAGMA quick_check(1)",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if integrity!="ok"{return Err(Error::Corrupt)}Ok(())
}
type Column=(String,String,i64,i64);
fn exact_columns(c:&Connection,table:&str,expected:&[(&str,&str,i64,i64)])->Result<()>{
    let mut st=c.prepare(&format!("PRAGMA table_info({table})")).map_err(|_|Error::Schema)?;
    let columns=st.query_map([],|r|Ok((r.get(1)?,r.get(2)?,r.get(3)?,r.get(5)?))).map_err(|_|Error::Schema)?
        .collect::<rusqlite::Result<Vec<Column>>>().map_err(|_|Error::Schema)?;
    if columns.len()!=expected.len()||columns.iter().zip(expected).any(|(a,b)|a.0!=b.0||a.1!=b.1||a.2!=b.2||a.3!=b.3){return Err(Error::Schema)}Ok(())
}
fn source_schema(c:&Connection)->Result<()>{
    header(c,SOURCE_APP)?;
    let count:i64=c.query_row("SELECT count(*) FROM sqlite_master WHERE NOT(type='table' AND name='legacy_metadata')",[],|r|r.get(0)).map_err(|_|Error::Schema)?;
    if count!=0{return Err(Error::Schema)}
    exact_columns(c,"legacy_metadata",&[
        ("seq","INTEGER",0,1),("id","TEXT",1,0),("provider","TEXT",1,0),
        ("fingerprint","TEXT",1,0),("original_status","TEXT",1,0),
        ("doc_synced","INTEGER",1,0),("auth_attempted","INTEGER",1,0)])
}
fn classify(provider:&str,fp:&str,status:&str,sync:i64,auth:i64)->Disposition {
    use Disposition::*;
    if !known_provider(provider)||!fingerprint(fp)||!matches!(sync,0|1)||!matches!(auth,0|1){return UnknownHold}
    match status.to_ascii_uppercase().as_str(){
        "COMPLETED"|"FAILED"=>if sync==1{TerminalClaimedDelivered}else{TerminalReceiptReview},
        "DECLINED"=>TerminalDeclined,
        "ERROR"=>TerminalErrorReview, // legacy imported status, never assume delivery
        "RUNNING"|"INTERRUPTED"=>InterruptedNeverReplay,
        "WAITING_AUTH"=>WaitingAuthReview,
        "QUEUED"=>QueuedFreshAdmissionReview,
        _=>UnknownHold,
    }
}
/// Create an atomic, non-runnable global history index from generated synthetic
/// metadata. The caller may never reuse this function on the active queue.
pub fn import_synthetic(source:&Path,destination:&Path)->Result<Summary>{
    let root=root_for(source,SOURCE)?;
    if destination!=root.join(DEST){return Err(Error::Scope)}
    match fs::symlink_metadata(destination){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err(Error::DestinationExists)}
    let before=file_hash(source,MAX_SOURCE)?;
    let mut header_bytes=[0u8;16];
    private_open(source,MAX_SOURCE)?.read_exact(&mut header_bytes).map_err(|_|Error::Corrupt)?;
    if &header_bytes!=b"SQLite format 3\0"{return Err(Error::Corrupt)}
    let src=Connection::open_with_flags(source,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Corrupt)?;
    bounded(&src,true)?;source_schema(&src)?;
    let count:i64=src.query_row("SELECT count(*) FROM legacy_metadata",[],|r|r.get(0)).map_err(|_|Error::Corrupt)?;
    if count>MAX_ROWS{return Err(Error::Capacity)}
    let tmp=root.join(format!(".legacy-history-index-{}.tmp",std::process::id()));
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|_|Error::Storage)?;
    let outcome=(||{
        let mut db=Connection::open_with_flags(&tmp,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Storage)?;
        bounded(&db,false)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA max_page_count=65536;").map_err(|_|Error::Storage)?;
        let tx=db.transaction().map_err(|_|Error::Storage)?;
        tx.execute_batch("CREATE TABLE history_meta(source_sha256 TEXT NOT NULL, synthetic_only INTEGER NOT NULL CHECK(synthetic_only=1));
          CREATE TABLE history_observations(seq INTEGER PRIMARY KEY,id TEXT NOT NULL,provider TEXT NOT NULL,fingerprint TEXT NOT NULL,
             original_status TEXT NOT NULL,doc_synced INTEGER NOT NULL,auth_attempted INTEGER NOT NULL,disposition TEXT NOT NULL,state TEXT NOT NULL CHECK(state='HOLD'));
          CREATE INDEX history_by_id ON history_observations(id);
          CREATE TABLE history_identity(id TEXT PRIMARY KEY,first_provider TEXT NOT NULL,first_fingerprint TEXT NOT NULL,
             ambiguous INTEGER NOT NULL CHECK(ambiguous IN (0,1)),observation_count INTEGER NOT NULL);").map_err(|_|Error::Storage)?;
        tx.pragma_update(None,"application_id",DEST_APP).map_err(|_|Error::Storage)?;
        tx.pragma_update(None,"user_version",VERSION).map_err(|_|Error::Storage)?;
        tx.execute("INSERT INTO history_meta VALUES(?1,1)",[&before]).map_err(|_|Error::Storage)?;
        let mut summary=Summary{source_sha256:before.clone(),observations:0,unique_ids:0,duplicate_observations:0,ambiguous_ids:0,held_or_tombstoned:0,
            dispositions:BTreeMap::new(),max_row_bytes:0,max_rows_in_memory:1,hash_chunk_bytes:HASH_CHUNK,sqlite_cache_kib:CACHE_KIB};
        {
            // Reject oversized SQL values *before materializing* them in Rust.
            let mut source_rows=src.prepare("SELECT seq,id,provider,fingerprint,original_status,doc_synced,auth_attempted FROM legacy_metadata
                WHERE length(CAST(id AS BLOB))<=64 AND length(CAST(provider AS BLOB))<=32 AND length(CAST(fingerprint AS BLOB))<=64 AND
                     length(CAST(original_status AS BLOB))<=64 ORDER BY seq").map_err(|_|Error::Corrupt)?;
            let mut rows=source_rows.query([]).map_err(|_|Error::Corrupt)?;
            let mut add_row=tx.prepare("INSERT INTO history_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'HOLD')").map_err(|_|Error::Storage)?;
            let mut add_identity=tx.prepare("INSERT INTO history_identity VALUES(?1,?2,?3,?4,1) ON CONFLICT(id) DO UPDATE SET
                ambiguous=CASE WHEN ambiguous=1 OR first_provider<>excluded.first_provider OR first_fingerprint<>excluded.first_fingerprint OR excluded.ambiguous=1 THEN 1 ELSE 0 END,
                observation_count=observation_count+1").map_err(|_|Error::Storage)?;
            while let Some(r)=rows.next().map_err(|_|Error::Corrupt)?{
                let seq:i64=r.get(0).map_err(|_|Error::Corrupt)?;
                let id:String=r.get(1).map_err(|_|Error::Corrupt)?;
                let provider:String=r.get(2).map_err(|_|Error::Corrupt)?;
                let fp:String=r.get(3).map_err(|_|Error::Corrupt)?;
                let status:String=r.get(4).map_err(|_|Error::Corrupt)?;
                let sync:i64=r.get(5).map_err(|_|Error::Corrupt)?;
                let auth:i64=r.get(6).map_err(|_|Error::Corrupt)?;
                // Unknown metadata remains HOLD; no raw field capable of
                // holding filenames, arbitrary strings or secrets is accepted.
                if seq<=0||!synthetic_id(&id)||!safe_token(&provider,32)||!safe_token(&status,64)||
                    !fp.bytes().all(|b|b.is_ascii_hexdigit())||!matches!(sync,-1..=1)||!matches!(auth,-1..=1){return Err(Error::Scope)}
                let disposition=classify(&provider,&fp,&status,sync,auth);
                let uncertain=!known_provider(&provider)||!fingerprint(&fp);
                add_row.execute(params![seq,id,provider,fp,status,sync,auth,disposition.as_str()]).map_err(|_|Error::Storage)?;
                add_identity.execute(params![id,provider,fp,i64::from(uncertain)]).map_err(|_|Error::Storage)?;
                summary.observations+=1;
                summary.max_row_bytes=summary.max_row_bytes.max(id.len()+provider.len()+fp.len()+status.len()+24);
                *summary.dispositions.entry(disposition.as_str().to_owned()).or_default()+=1;
            }
        }
        if summary.observations!=count as u64{return Err(Error::Capacity)}
        let (unique,ambiguous):(i64,i64)=tx.query_row("SELECT count(*),coalesce(sum(ambiguous),0) FROM history_identity",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|Error::Storage)?;
        summary.unique_ids=unique as u64;summary.ambiguous_ids=ambiguous as u64;
        summary.duplicate_observations=summary.observations-summary.unique_ids;summary.held_or_tombstoned=summary.observations;
        tx.commit().map_err(|_|Error::Storage)?;
        db.close().map_err(|_|Error::Storage)?;
        if tmp.metadata().map_err(|_|Error::Storage)?.len()>MAX_DEST{return Err(Error::Capacity)}
        File::open(&tmp).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
        root_for(source,SOURCE)?;
        if file_hash(source,MAX_SOURCE)?!=before{return Err(Error::SourceChanged)}
        fs::hard_link(&tmp,destination).map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{Error::DestinationExists}else{Error::Storage})?;
        fs::remove_file(&tmp).map_err(|_|Error::Storage)?;
        File::open(&root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;
        Ok(summary)
    })();
    if outcome.is_err(){let _=fs::remove_file(&tmp);}
    outcome
}
/// Read-only ID lookup. It deliberately accepts an ordinary, valid future ID
/// for lookup even though imported records are synthetic-only. NotFound is not
/// an authorization and must be followed by existing approval/queue admission.
pub struct HistoryIndex{db:Connection}
impl HistoryIndex {
    pub fn open(path:&Path)->Result<Self>{
        root_for(path,DEST)?;private_open(path,MAX_DEST)?;
        let c=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|_|Error::Corrupt)?;
        bounded(&c,true)?;header(&c,DEST_APP)?;
        exact_columns(&c,"history_identity",&[("id","TEXT",0,1),("first_provider","TEXT",1,0),("first_fingerprint","TEXT",1,0),
            ("ambiguous","INTEGER",1,0),("observation_count","INTEGER",1,0)])?;
        let marker:i64=c.query_row("SELECT count(*) FROM history_meta WHERE synthetic_only=1",[],|r|r.get(0)).map_err(|_|Error::Schema)?;
        if marker!=1{return Err(Error::Schema)}
        Ok(Self{db:c})
    }
    pub fn lookup(&self,id:&str,provider:&str,fp:&str)->Result<Lookup>{
        if !valid_id(id)||!known_provider(provider)||!fingerprint(fp){return Err(Error::Scope)}
        let row:Option<(String,String,i64,i64)>=self.db.query_row("SELECT first_provider,first_fingerprint,ambiguous,observation_count FROM history_identity WHERE id=?1",[id],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|_|Error::Corrupt)?;
        Ok(match row{
            None=>Lookup::NotFound,
            Some((p,f,0,n)) if n>0&&p==provider&&f==fp=>Lookup::HistoricalExact,
            Some(_)=>Lookup::HistoricalConflictOrAmbiguous,
        })
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::{io::Write,os::unix::fs::DirBuilderExt,sync::atomic::{AtomicUsize,Ordering}};
    const FP:&str="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static N:AtomicUsize=AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn write_private(p:&Path,b:&[u8]){OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap().write_all(b).unwrap()}
    impl Fixture{
        fn new()->Self{let p=std::env::temp_dir().join(format!("rust-stage-history-test-{}-{}",std::process::id(),N.fetch_add(1,Ordering::SeqCst)));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();write_private(&p.join("SYNTHETIC_ONLY"),ATTESTATION);write_private(&p.join(SOURCE),b"");
            let c=Connection::open(p.join(SOURCE)).unwrap();
            c.execute_batch("CREATE TABLE legacy_metadata(seq INTEGER PRIMARY KEY,id TEXT NOT NULL,provider TEXT NOT NULL,fingerprint TEXT NOT NULL,original_status TEXT NOT NULL,doc_synced INTEGER NOT NULL,auth_attempted INTEGER NOT NULL);").unwrap();
            c.pragma_update(None,"application_id",SOURCE_APP).unwrap();c.pragma_update(None,"user_version",VERSION).unwrap();drop(c);Self(p)}
        fn src(&self)->PathBuf{self.0.join(SOURCE)}
        fn dst(&self)->PathBuf{self.0.join(DEST)}
        fn connect(&self)->Connection{Connection::open(self.src()).unwrap()}
        fn add(&self,id:&str,p:&str,fp:&str,s:&str,sync:i64,auth:i64){
            self.connect().execute("INSERT INTO legacy_metadata(id,provider,fingerprint,original_status,doc_synced,auth_attempted) VALUES(?1,?2,?3,?4,?5,?6)",params![id,p,fp,s,sync,auth]).unwrap();
        }
    }
    #[test] fn large_12000_records_stream_and_preserve_global_history(){
        let f=Fixture::new();
        let mut c=f.connect();let tx=c.transaction().unwrap();{
            let mut st=tx.prepare("INSERT INTO legacy_metadata(id,provider,fingerprint,original_status,doc_synced,auth_attempted) VALUES(?1,?2,?3,?4,?5,0)").unwrap();
            for i in 0..12000{
                let id=format!("synthetic-record-{i:05}");let p=if i%50==0{"gemini"}else{"chatgpt"};
                let (status,sync)=match i%100{0=>("INTERRUPTED",0),1=>("RUNNING",0),2=>("ERROR",0),3=>("COMPLETED",0),4=>("WAITING_AUTH",0),_=>("COMPLETED",1)};
                st.execute(params![id,p,FP,status,sync]).unwrap();
            }
        }tx.commit().unwrap();drop(c);
        let before=file_hash(&f.src(),MAX_SOURCE).unwrap();
        let s=import_synthetic(&f.src(),&f.dst()).unwrap();
        assert_eq!((s.observations,s.unique_ids,s.held_or_tombstoned),(12000,12000,12000));
        assert_eq!(s.dispositions["INTERRUPTED_NEVER_REPLAY"],240);
        assert_eq!(s.dispositions["TERMINAL_ERROR_REVIEW"],120);
        assert_eq!((s.max_rows_in_memory,s.hash_chunk_bytes,s.sqlite_cache_kib),(1,65536,2048));
        assert!(s.max_row_bytes<=248);
        assert_eq!(file_hash(&f.src(),MAX_SOURCE).unwrap(),before);assert_eq!(s.source_sha256,before);
        let idx=HistoryIndex::open(&f.dst()).unwrap();
        assert_eq!(idx.lookup("synthetic-record-00000","gemini",FP).unwrap(),Lookup::HistoricalExact);
        assert_eq!(idx.lookup("synthetic-record-11999","chatgpt",FP).unwrap(),Lookup::HistoricalExact);
        assert_eq!(idx.lookup("synthetic-record-00000","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrAmbiguous);
        assert_eq!(idx.lookup("new-request-id","chatgpt",FP).unwrap(),Lookup::NotFound);
        assert!(crate::queue::Queue::reopen(&f.dst()).is_err());
    }
    #[test] fn cross_provider_ambiguity_and_historical_duplicate_refusal(){
        let f=Fixture::new();
        f.add("synthetic-dupe","chatgpt",FP,"COMPLETED",1,0);
        f.add("synthetic-dupe","gemini",FP,"COMPLETED",1,0);
        f.add("synthetic-exact","chatgpt",FP,"FAILED",0,0);
        f.add("synthetic-exact","chatgpt",FP,"FAILED",0,0);
        f.add("synthetic-changed","chatgpt",FP,"QUEUED",0,0);
        f.add("synthetic-changed","chatgpt",&"a".repeat(64),"COMPLETED",1,0);
        let s=import_synthetic(&f.src(),&f.dst()).unwrap();
        assert_eq!((s.observations,s.unique_ids,s.duplicate_observations,s.ambiguous_ids),(6,3,3,2));
        let index=HistoryIndex::open(&f.dst()).unwrap();
        for p in ["chatgpt","gemini"]{assert_eq!(index.lookup("synthetic-dupe",p,FP).unwrap(),Lookup::HistoricalConflictOrAmbiguous);}
        assert_eq!(index.lookup("synthetic-exact","chatgpt",FP).unwrap(),Lookup::HistoricalExact);
        assert_eq!(index.lookup("synthetic-changed","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrAmbiguous);
    }
    #[test] fn unknown_and_legacy_states_are_held(){
        let f=Fixture::new();f.add("synthetic-legacy","chatgpt","","Error",1,0);
        f.add("synthetic-unknown","other",FP,"SOMETHING",0,0);
        f.add("synthetic-wait","gemini",FP,"WAITING_AUTH",0,1);
        let s=import_synthetic(&f.src(),&f.dst()).unwrap();assert_eq!(s.dispositions["UNKNOWN_HOLD"],2);assert_eq!(s.dispositions["WAITING_AUTH_REVIEW"],1);
        let idx=HistoryIndex::open(&f.dst()).unwrap();assert_eq!(idx.lookup("synthetic-legacy","chatgpt",FP).unwrap(),Lookup::HistoricalConflictOrAmbiguous);
    }
    #[test] fn schema_and_version_mismatch_rejected(){
        let f=Fixture::new();f.connect().pragma_update(None,"user_version",2).unwrap();
        assert!(matches!(import_synthetic(&f.src(),&f.dst()),Err(Error::Schema)));assert!(!f.dst().exists());
        f.connect().pragma_update(None,"user_version",1).unwrap();f.connect().execute_batch("CREATE TABLE forbidden(body TEXT);").unwrap();
        assert!(matches!(import_synthetic(&f.src(),&f.dst()),Err(Error::Schema)));assert!(!f.dst().exists());
    }
    #[test] fn non_synthetic_and_large_field_refused_no_destination(){
        let f=Fixture::new();f.add("real-request-id","chatgpt",FP,"COMPLETED",1,0);
        assert!(matches!(import_synthetic(&f.src(),&f.dst()),Err(Error::Scope)));assert!(!f.dst().exists());
        let g=Fixture::new();g.add("synthetic-large","chatgpt",FP,&"x".repeat(100000),0,0);
        assert!(matches!(import_synthetic(&g.src(),&g.dst()),Err(Error::Capacity)));assert!(!g.dst().exists());
    }
    #[test] fn duplicate_import_and_corrupt_source_preserve_existing_index(){
        let f=Fixture::new();f.add("synthetic-one","gemini",FP,"COMPLETED",1,0);import_synthetic(&f.src(),&f.dst()).unwrap();
        let old=file_hash(&f.dst(),MAX_DEST).unwrap();
        assert!(matches!(import_synthetic(&f.src(),&f.dst()),Err(Error::DestinationExists)));assert_eq!(file_hash(&f.dst(),MAX_DEST).unwrap(),old);
        let g=Fixture::new();fs::write(g.src(),b"corrupt").unwrap();assert!(matches!(import_synthetic(&g.src(),&g.dst()),Err(Error::Corrupt)));assert!(!g.dst().exists());
    }
}
