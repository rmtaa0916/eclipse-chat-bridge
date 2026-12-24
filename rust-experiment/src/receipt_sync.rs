//! Staging-only durable receipt history and revision-safe document panels.
//! This module is transport-neutral; the existing live staging adapter rejects
//! these new section writes. No production publisher or credential access here.
use crate::{docs_sync::{self, Patch, Snapshot, Transport},protocol::{valid_id,Protocol}};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,path::Path,time::Duration};
const APP_ID:i64=0x52524350;
const MAX_LOCAL:usize=1024*1024;
const MAX_DOC:usize=1024*1024;
const MAX_SECTION:usize=128*1024;
const MAX_ITEMS:usize=256;
const STAGING:&str="RUST_BRIDGE_STAGING_FIXTURES_V1";
pub const QS:&str="<<<ECLIPSE_STATUS_QUERIES_V1>>>";
pub const QE:&str="<<<END_ECLIPSE_STATUS_QUERIES_V1>>>";
pub const RS:&str="<<<ECLIPSE_RUST_STAGE_STATUS_REPLIES_V1>>>";
pub const RE:&str="<<<END_ECLIPSE_RUST_STAGE_STATUS_REPLIES_V1>>>";
#[derive(Debug)]
pub enum Error { Invalid, Capacity, Scope, Conflict, Uncertain, Docs(docs_sync::Error), Db(rusqlite::Error), Io(std::io::Error) }
impl From<rusqlite::Error> for Error {fn from(e:rusqlite::Error)->Self{Self::Db(e)}}
impl From<std::io::Error> for Error {fn from(e:std::io::Error)->Self{Self::Io(e)}}
impl From<docs_sync::Error> for Error {fn from(e:docs_sync::Error)->Self{Self::Docs(e)}}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum State {Pending,Inflight,Confirmed,ArchiveCopyInflight,ArchiveCopied,ArchiveRemoveInflight,Archived}
impl State {
    fn name(self)->&'static str {match self{
        Self::Pending=>"PENDING",Self::Inflight=>"INFLIGHT",Self::Confirmed=>"CONFIRMED",
        Self::ArchiveCopyInflight=>"ARCHIVE_COPY_INFLIGHT",Self::ArchiveCopied=>"ARCHIVE_COPIED",Self::ArchiveRemoveInflight=>"ARCHIVE_REMOVE_INFLIGHT",Self::Archived=>"ARCHIVED"}}
    fn parse(s:&str)->Result<Self>{[Self::Pending,Self::Inflight,Self::Confirmed,Self::ArchiveCopyInflight,Self::ArchiveCopied,Self::ArchiveRemoveInflight,Self::Archived].into_iter().find(|e|e.name()==s).ok_or(Error::Invalid)}
}
fn provider(p:Protocol)->&'static str {match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn id_ok(s:&str)->bool {valid_id(s)&&s.starts_with("rustfixture-")}
fn fingerprint(s:&str)->bool{s.len()==64 && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn sha(s:&str)->String{format!("{:x}",Sha256::digest(s.as_bytes()))}
pub struct Scope {id:String,protocol:Protocol}
impl Scope {
    pub fn new(expected:&str,target:&str,protocol:Protocol)->Result<Self> {
        if expected!=target || !(20..=128).contains(&target.len()) || !target.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err(Error::Scope);}
        Ok(Self{id:target.into(),protocol})
    }
    pub fn markers(&self,archive:bool)->(&'static str,&'static str) {
        match(self.protocol,archive){
            (Protocol::Chatgpt,false)=>("<<<ECLIPSE_RUST_STAGE_CHATGPT_RECEIPTS_V1>>>","<<<END_ECLIPSE_RUST_STAGE_CHATGPT_RECEIPTS_V1>>>"),
            (Protocol::Chatgpt,true)=>("<<<ECLIPSE_RUST_STAGE_CHATGPT_ARCHIVE_V1>>>","<<<END_ECLIPSE_RUST_STAGE_CHATGPT_ARCHIVE_V1>>>"),
            (Protocol::Gemini,false)=>("<<<ECLIPSE_RUST_STAGE_GEMINI_RECEIPTS_V1>>>","<<<END_ECLIPSE_RUST_STAGE_GEMINI_RECEIPTS_V1>>>"),
            (Protocol::Gemini,true)=>("<<<ECLIPSE_RUST_STAGE_GEMINI_ARCHIVE_V1>>>","<<<END_ECLIPSE_RUST_STAGE_GEMINI_ARCHIVE_V1>>>"),
        }
    }
    fn response_markers(&self)->(&'static str,&'static str){match self.protocol{
        Protocol::Chatgpt=>("<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>","<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>"),
        Protocol::Gemini=>("<<<ECLIPSE_GEMINI_RESPONSE_V1>>>","<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>"),
    }}
}
#[derive(Debug,Eq,PartialEq)]
pub enum Insert {Inserted,Duplicate}
#[derive(Debug,Eq,PartialEq)]
pub enum Sync {Applied,AlreadyConfirmed,Reconciled}
#[derive(Debug)]
pub struct Event {pub sequence:i64,pub id:String,pub state:State}
pub struct Ledger {db:Connection}
impl Ledger {
    pub fn memory()->Result<Self>{Self::init(Connection::open_in_memory()?)}
    /// Explicit dedicated new DB; never opens/changes a production queue.
    pub fn create(path:&Path)->Result<Self>{
        let mut opts=std::fs::OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        opts.open(path)?;
        Self::init(Connection::open(path)?)
    }
    pub fn reopen(path:&Path)->Result<Self>{
        let md=std::fs::symlink_metadata(path)?;
        if !md.is_file()||md.file_type().is_symlink(){return Err(Error::Scope);}
        #[cfg(unix)]{use std::os::unix::fs::{MetadataExt,PermissionsExt};if md.nlink()!=1||md.permissions().mode()&0o077!=0{return Err(Error::Scope);}}
        let read=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let app:i64=read.query_row("PRAGMA application_id",[],|r|r.get(0))?;
        if app!=APP_ID{return Err(Error::Scope);}
        let version:i64=read.query_row("PRAGMA user_version",[],|r|r.get(0))?;
        if version!=1{return Err(Error::Scope);}
        drop(read);
        let db=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let app:i64=db.query_row("PRAGMA application_id",[],|r|r.get(0))?;
        if app!=APP_ID{return Err(Error::Scope);}
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        Ok(Self{db})
    }
    fn init(db:Connection)->Result<Self>{
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            BEGIN IMMEDIATE;
            CREATE TABLE receipt(provider TEXT NOT NULL,doc TEXT NOT NULL,id TEXT NOT NULL,fingerprint TEXT NOT NULL,full TEXT NOT NULL,state TEXT NOT NULL,
              PRIMARY KEY(provider, doc, id));
            CREATE TABLE delivery_event(seq INTEGER PRIMARY KEY AUTOINCREMENT,provider TEXT NOT NULL,doc TEXT NOT NULL,id TEXT NOT NULL,state TEXT NOT NULL);
            COMMIT;")?;
        db.pragma_update(None,"application_id",APP_ID)?;
        db.pragma_update(None,"user_version",1)?;
        Ok(Self{db})
    }
    pub fn record(&mut self,scope:&Scope,id:&str,fp:&str,receipt:&Value)->Result<Insert>{
        if !id_ok(id)||!fingerprint(fp){return Err(Error::Invalid);}
        let full=receipt.to_string();
        if full.len()>MAX_LOCAL{return Err(Error::Capacity);}
        let p=provider(scope.protocol);
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior:Option<(String,String)>=tx.query_row("SELECT fingerprint,full FROM receipt WHERE provider=?1 AND doc=?2 AND id=?3",params![p,scope.id,id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((old,body))=prior{
            if old==fp&&body==full{return Ok(Insert::Duplicate);}
            return Err(Error::Conflict);
        }
        let count:i64=tx.query_row("SELECT count(*) FROM receipt WHERE provider=?1 AND doc=?2",params![p,scope.id],|r|r.get(0))?;
        if count>=MAX_ITEMS as i64{return Err(Error::Capacity);}
        tx.execute("INSERT INTO receipt VALUES (?1,?2,?3,?4,?5,'PENDING')",params![p,scope.id,id,fp,full])?;
        tx.execute("INSERT INTO delivery_event(provider,doc,id,state) VALUES(?1,?2,?3,'PENDING')",params![p,scope.id,id])?;
        tx.commit()?;Ok(Insert::Inserted)
    }
    fn row(&self,scope:&Scope,id:&str)->Result<(State,String,String)>{
        let (state,fp,full):(String,String,String)=self.db.query_row("SELECT state,fingerprint,full FROM receipt WHERE provider=?1 AND doc=?2 AND id=?3",params![provider(scope.protocol),scope.id,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        Ok((State::parse(&state)?,fp,full))
    }
    fn transition(&mut self,scope:&Scope,id:&str,expected:State,next:State)->Result<()> {
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let p=provider(scope.protocol);
        let updated=tx.execute("UPDATE receipt SET state=?1 WHERE provider=?2 AND doc=?3 AND id=?4 AND state=?5",params![next.name(),p,scope.id,id,expected.name()])?;
        if updated!=1{return Err(Error::Conflict);}
        tx.execute("INSERT INTO delivery_event(provider,doc,id,state) VALUES(?1,?2,?3,?4)",params![p,scope.id,id,next.name()])?;
        tx.commit()?;Ok(())
    }
    pub fn state(&self,scope:&Scope,id:&str)->Result<State>{self.row(scope,id).map(|r|r.0)}
    pub fn full_receipt(&self,scope:&Scope,id:&str)->Result<Value>{serde_json::from_str(&self.row(scope,id)?.2).map_err(|_|Error::Invalid)}
    pub fn history(&self,scope:&Scope,after:i64,limit:usize)->Result<Vec<Event>>{
        if limit==0||limit>MAX_ITEMS{return Err(Error::Capacity);}
        let mut stmt=self.db.prepare("SELECT seq,id,state FROM delivery_event WHERE provider=?1 AND doc=?2 AND seq>?3 ORDER BY seq LIMIT ?4")?;
        let rows=stmt.query_map(params![provider(scope.protocol),scope.id,after,limit],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?;
        let mut events=vec![];for r in rows{let (sequence,id,state)=r?;events.push(Event{sequence,id,state:State::parse(&state)?});}Ok(events)
    }
    fn counts(&self,scope:&Scope)->Result<BTreeMap<String,u64>>{
        let mut stmt=self.db.prepare("SELECT state,count(*) FROM receipt WHERE provider=?1 AND doc=?2 GROUP BY state")?;
        let mut counts=BTreeMap::new();
        for r in stmt.query_map(params![provider(scope.protocol),scope.id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?)))?{let (s,n)=r?;State::parse(&s)?;counts.insert(s,n);}
        Ok(counts)
    }
}
fn text(scope:&Scope,doc:&Snapshot)->Result<String>{
    if doc.id!=scope.id||doc.revision.is_empty(){return Err(Error::Scope);}
    let mut body=String::new();let mut end=1usize;
    for run in &doc.runs{
        if run.start!=end||run.start.checked_add(run.text.encode_utf16().count())!=Some(run.end){return Err(Error::Invalid);}
        if body.len().saturating_add(run.text.len())>MAX_DOC{return Err(Error::Capacity);}
        body.push_str(&run.text);end=run.end;
    }
    if !body.ends_with('\n')||body.lines().filter(|v|*v==STAGING).count()!=1{return Err(Error::Scope);}
    Ok(body)
}
fn span(body:&str,markers:(&str,&str))->Result<(usize,usize)>{
    let (start,end)=markers;let mut a=vec![];let mut b=vec![];let mut pos=0;
    for l in body.split_inclusive('\n'){
        let t=l.strip_suffix('\n').unwrap_or(l);
        if t==start{a.push(pos+t.len());}
        if t==end{b.push(pos);}
        pos+=l.len();
    }
    if a.len()!=1||b.len()!=1||a[0]>=b[0]||b[0]-a[0]>MAX_SECTION{return Err(Error::Invalid);}
    // Never permit staging sections inside the managed instructions.
    let header_end=body.find(docs_sync::MANAGED_END);
    if body.contains(docs_sync::MANAGED_START) && (body.matches(docs_sync::MANAGED_START).count()!=1||
        body.matches(docs_sync::MANAGED_END).count()!=1||header_end.is_none_or(|e|a[0]<=e)){return Err(Error::Invalid);}
    // No staging/managed marker nesting inside a mutable range.
    let inner=&body[a[0]..b[0]];
    if inner.contains(STAGING)||inner.contains(docs_sync::MANAGED_START)||inner.contains(docs_sync::MANAGED_END){return Err(Error::Invalid);}
    Ok((a[0],b[0]))
}
#[derive(Clone)]
struct Entry {id:String,frame:String}
fn entries(scope:&Scope,body:&str,range:(usize,usize))->Result<Vec<Entry>>{
    let inner=&body[range.0..range.1];
    if !inner.starts_with('\n')||!inner.ends_with('\n'){return Err(Error::Invalid);}
    let ls:Vec<_>=inner.trim_matches('\n').split('\n').collect();
    if ls==[""]{return Ok(vec![]);}
    let (start,end)=scope.response_markers();
    if ls.len()%3!=0||ls.len()/3>MAX_ITEMS{return Err(Error::Invalid);}
    let mut found=vec![];
    for c in ls.chunks_exact(3){
        if c[0]!=start||c[2]!=end{return Err(Error::Invalid);}
        let v:Value=serde_json::from_str(c[1]).map_err(|_|Error::Invalid)?;
        let id=v.get("id").and_then(Value::as_str).filter(|s|id_ok(s)).ok_or(Error::Invalid)?;
        if found.iter().any(|r:&Entry|r.id==id){return Err(Error::Conflict);}
        found.push(Entry{id:id.into(),frame:c.join("\n")});
    }
    Ok(found)
}
fn receipt_entry(scope:&Scope,id:&str,fp:&str,full:&str)->Result<Entry>{
    let result:Value=serde_json::from_str(full).map_err(|_|Error::Invalid)?;
    let original_status=result.get("status").and_then(Value::as_str).unwrap_or("completed").chars().take(32).collect::<String>();
    let original_action=result.get("action").and_then(Value::as_str).unwrap_or("").chars().take(64).collect::<String>();
    let wrap=|result:Value|match scope.protocol{
        Protocol::Chatgpt=>json!({"id":id,"result":result,"receipt_fingerprint":fp,"receipt_sha256":sha(full)}),
        Protocol::Gemini=>json!({"id":id,"status":original_status,
            "action":original_action,"result":result,"receipt_fingerprint":fp,"receipt_sha256":sha(full)}),
    };
    let (start,end)=scope.response_markers();let bound=if scope.protocol==Protocol::Chatgpt{2048}else{32768};
    let mut body=wrap(result).to_string();
    if body.len()+start.len()+end.len()+2>bound{
        body=wrap(json!({"truncated":true,"full_receipt_retained_locally":true,"sha256":sha(full)})).to_string();
    }
    if body.len()+start.len()+end.len()+2>bound{return Err(Error::Capacity);}
    Ok(Entry{id:id.into(),frame:format!("{start}\n{body}\n{end}")})
}
fn current(entries:&[Entry],expected:&Entry)->Result<bool>{
    match entries.iter().find(|r|r.id==expected.id){None=>Ok(false),Some(e) if e.frame==expected.frame=>Ok(true),Some(_)=>Err(Error::Conflict)}
}
fn patch(doc:&Snapshot,body:&str,range:(usize,usize),insert:String)->Result<Patch>{
    if insert.len()>MAX_SECTION||body.len()-(range.1-range.0)+insert.len()>MAX_DOC{return Err(Error::Capacity);}
    Ok(Patch{required_revision:doc.revision.clone(),start:1+body[..range.0].encode_utf16().count(),
        end:1+body[..range.1].encode_utf16().count(),insert})
}
fn formatted(list:&[Entry])->String{
    if list.is_empty(){"\n".into()}else{format!("\n{}\n",list.iter().map(|r|r.frame.as_str()).collect::<Vec<_>>().join("\n"))}
}
fn load<T:Transport>(t:&mut T,scope:&Scope,archive:bool)->Result<(Snapshot,String,(usize,usize),Vec<Entry>)>{
    let doc=t.fetch(&scope.id)?;let body=text(scope,&doc)?;
    let r=span(&body,scope.markers(archive))?;let list=entries(scope,&body,r)?;
    // Both explicitly marked sections must exist and not overlap.
    let other=span(&body,scope.markers(!archive))?;
    if r.0<other.1 && other.0<r.1{return Err(Error::Invalid);}
    Ok((doc,body,r,list))
}
/// A typed mutation generated only after the receipt ledger's safety state
/// transition (or status query validation). Fields are deliberately private.
/// A caller holding a generic Docs Patch cannot construct this permit.
pub struct ReceiptWrite<'a>{
    scope:&'a Scope,operation:WriteOperation<'a>,patch:&'a Patch,
}
#[derive(Clone,Copy)]
enum WriteOperation<'a>{
    Append(&'a Entry),ArchiveCopy(&'a Entry),ArchiveRemove(&'a Entry),Status,
}
impl ReceiptWrite<'_>{
    pub fn patch(&self)->&Patch{self.patch}
    pub fn provider(&self)->Protocol{self.scope.protocol}
}
pub trait ReceiptTransport:Transport{
    fn guarded_receipt_update(&mut self,id:&str,write:&ReceiptWrite<'_>)->docs_sync::Result<String>;
}
fn overlap(a:(usize,usize),b:(usize,usize))->bool{a.0<b.1&&b.0<a.1}
fn protected_ranges(body:&str,markers:(&str,&str))->Result<Vec<(usize,usize)>>{
    let mut ranges=vec![];let mut open=None;let mut pos=0usize;
    for line in body.split_inclusive('\n'){
        let token=line.strip_suffix('\n').unwrap_or(line);
        let token=token.strip_suffix('\r').unwrap_or(token);
        if token==markers.0{
            if open.is_some(){return Err(Error::Invalid);}
            open=Some(pos);
        }else if token==markers.1{
            let start=open.take().ok_or(Error::Invalid)?;
            ranges.push((start,pos+line.len()));
        }
        pos+=line.len();
    }
    if open.is_some(){return Err(Error::Invalid);}
    Ok(ranges)
}
fn protect_ranges(body:&str,ranges:&[(usize,usize)])->Result<()>{
    let mut pos=0usize;let mut stage=None;
    for line in body.split_inclusive('\n'){
        if line.trim_end_matches(['\r','\n'])==STAGING{stage=Some((pos,pos+line.len()));}
        pos+=line.len();
    }
    let stage=stage.ok_or(Error::Scope)?;
    if ranges.iter().any(|r|overlap(*r,stage)){return Err(Error::Invalid);}
    let marker_pairs=[Protocol::Chatgpt.markers(),Protocol::Gemini.markers(),
        (docs_sync::CHAT_START,docs_sync::CHAT_END),(docs_sync::GEM_START,docs_sync::GEM_END),
        (docs_sync::MANAGED_START,docs_sync::MANAGED_END),(QS,QE)];
    for pair in marker_pairs{
        for p in protected_ranges(body,pair)?{
            if ranges.iter().any(|r|overlap(*r,p))||overlap(stage,p){return Err(Error::Invalid);}
        }
    }
    Ok(())
}
fn entry_valid(scope:&Scope,entry:&Entry)->Result<()>{
    let inner=format!("\n{}\n",entry.frame);
    let parsed=entries(scope,&inner,(0,inner.len()))?;
    if parsed.len()!=1||parsed[0].id!=entry.id||parsed[0].frame!=entry.frame{return Err(Error::Invalid);}
    let value:Value=serde_json::from_str(entry.frame.lines().nth(1).ok_or(Error::Invalid)?).map_err(|_|Error::Invalid)?;
    if !value.get("receipt_fingerprint").and_then(Value::as_str).is_some_and(fingerprint)||
       !value.get("receipt_sha256").and_then(Value::as_str).is_some_and(fingerprint)||
       value.get("result").is_none(){return Err(Error::Invalid);}
    Ok(())
}
/// Independently rederive the exact allowed operation from one current
/// snapshot, including proof that an archive source/destination is identical.
fn validate_write_inner(doc:&Snapshot,write:&ReceiptWrite<'_>)->Result<()>{
    let scope=write.scope;let body=text(scope,doc)?;
    let active=span(&body,scope.markers(false))?;
    let archive=span(&body,scope.markers(true))?;
    if overlap(active,archive){return Err(Error::Invalid);}
    protect_ranges(&body,&[active,archive])?;
    let active_entries=entries(scope,&body,active)?;
    let archive_entries=entries(scope,&body,archive)?;
    let (range,desired)=match write.operation{
        WriteOperation::Append(entry)=>{
            entry_valid(scope,entry)?;
            if current(&active_entries,entry)?||current(&archive_entries,entry)?{return Err(Error::Conflict);}
            let mut list=active_entries;
            if list.len()>=MAX_ITEMS{return Err(Error::Capacity);}
            list.push(entry.clone());(active,formatted(&list))
        }
        WriteOperation::ArchiveCopy(entry)=>{
            entry_valid(scope,entry)?;
            if !current(&active_entries,entry)?||current(&archive_entries,entry)?{return Err(Error::Conflict);}
            let mut list=archive_entries;
            if list.len()>=MAX_ITEMS{return Err(Error::Capacity);}
            list.push(entry.clone());(archive,formatted(&list))
        }
        WriteOperation::ArchiveRemove(entry)=>{
            entry_valid(scope,entry)?;
            if !current(&active_entries,entry)?||!current(&archive_entries,entry)?{return Err(Error::Conflict);}
            let mut list=active_entries;list.retain(|r|r.id!=entry.id);(active,formatted(&list))
        }
        WriteOperation::Status=>{
            let q=span(&body,(QS,QE))?;let r=span(&body,(RS,RE))?;
            if q.1>=r.0||overlap(q,active)||overlap(q,archive)||overlap(r,active)||overlap(r,archive){return Err(Error::Invalid);}
            protect_ranges(&body,&[r])?;
            let original:Value=serde_json::from_str(body[q.0..q.1].trim()).map_err(|_|Error::Invalid)?;
            let previous:Value=serde_json::from_str(body[r.0..r.1].trim()).map_err(|_|Error::Invalid)?;
            if !previous.is_object(){return Err(Error::Invalid);}
            let desired=&write.patch.insert;
            if desired.len()>16384||!desired.starts_with('\n')||!desired.ends_with('\n') {return Err(Error::Capacity);}
            let payload:Value=serde_json::from_str(desired.trim()).map_err(|_|Error::Invalid)?;
            let queries=payload.get("queries").and_then(Value::as_array).ok_or(Error::Invalid)?;
            let replies=payload.get("replies").and_then(Value::as_array).ok_or(Error::Invalid)?;
            if payload.as_object().map(|v|v.len())!=Some(3)||payload.get("queries")!=Some(&original)||queries.len()>8||replies.len()!=queries.len(){return Err(Error::Invalid);}
            let heartbeat=payload.get("heartbeat").and_then(Value::as_object).ok_or(Error::Invalid)?;
            if heartbeat.len()!=3||["cycle","elapsed_ms","observed_at"].iter().any(|k|heartbeat.get(*k).and_then(Value::as_u64).is_none()){return Err(Error::Invalid);}
            let mut ids=std::collections::BTreeSet::new();
            for (query,reply) in queries.iter().zip(replies){
                let id=query.get("id").and_then(Value::as_str).filter(|s|valid_id(s)).ok_or(Error::Invalid)?;
                if !ids.insert(id)||reply.get("id").and_then(Value::as_str)!=Some(id)||reply.get("action")!=query.get("action"){return Err(Error::Invalid);}
                match query.get("action").and_then(Value::as_str){
                    Some("request_status") if query.as_object().map(|o|o.len())==Some(3)=>{
                        let rid=query.get("request_id").and_then(Value::as_str).filter(|s|id_ok(s)).ok_or(Error::Invalid)?;
                        let state=reply.get("delivery_state").and_then(Value::as_str).ok_or(Error::Invalid)?;
                        if reply.as_object().map(|o|o.len())!=Some(4)||reply.get("request_id").and_then(Value::as_str)!=Some(rid)||
                           (state!="NOT_FOUND"&&State::parse(state).is_err()){return Err(Error::Invalid);}
                    }
                    Some("queue_status") if query.as_object().map(|o|o.len())==Some(2)=>{
                        let counts=reply.get("counts").and_then(Value::as_object).ok_or(Error::Invalid)?;
                        let delivery=reply.get("delivery_counts").and_then(Value::as_object).ok_or(Error::Invalid)?;
                        if reply.as_object().map(|o|o.len())!=Some(5)||reply.get("scope").and_then(Value::as_str)!=Some("staging")||
                           counts.len()!=4||["queued","running","completed","failed"].iter().any(|k|counts.get(*k).and_then(Value::as_u64).is_none())||
                           delivery.iter().any(|(k,v)|State::parse(k).is_err()||v.as_u64().is_none()){return Err(Error::Invalid);}
                    }
                    _=>return Err(Error::Invalid),
                }
            }
            (r,desired.clone())
        }
    };
    if &patch(doc,&body,range,desired)?!=write.patch{return Err(Error::Invalid);}
    Ok(())
}
/// Read-only staging preflight. Verify receipt, archive and status sections
/// before any locally authorized action may be admitted.
pub fn validate_staging_layout(scope:&Scope,doc:&Snapshot)->Result<()>{
    let body=text(scope,doc)?;
    let active=span(&body,scope.markers(false))?;
    let archive=span(&body,scope.markers(true))?;
    let q=span(&body,(QS,QE))?;
    let r=span(&body,(RS,RE))?;
    if q.1>=r.0||overlap(active,archive)||overlap(active,q)||overlap(archive,q)||
       overlap(active,r)||overlap(archive,r){return Err(Error::Invalid);}
    protect_ranges(&body,&[active,archive,r])?;
    entries(scope,&body,active)?;
    entries(scope,&body,archive)?;
    let old:Value=serde_json::from_str(body[r.0..r.1].trim()).map_err(|_|Error::Invalid)?;
    if !old.is_object(){return Err(Error::Invalid);}
    let raw=body[q.0..q.1].trim();
    if raw.len()>8192{return Err(Error::Capacity);}
    let queries:Vec<Value>=serde_json::from_str(raw).map_err(|_|Error::Invalid)?;
    if queries.len()>8{return Err(Error::Capacity);}
    let mut ids=std::collections::BTreeSet::new();
    for query in queries{
        let v=query.as_object().ok_or(Error::Invalid)?;
        let id=v.get("id").and_then(Value::as_str).filter(|s|valid_id(s)).ok_or(Error::Invalid)?;
        if !ids.insert(id.to_owned()){return Err(Error::Conflict);}
        match v.get("action").and_then(Value::as_str){
            Some("queue_status") if v.len()==2=>{},
            Some("request_status") if v.len()==3&&v.get("request_id").and_then(Value::as_str).is_some_and(id_ok)=>{},
            _=>return Err(Error::Invalid),
        }
    }
    Ok(())
}
/// Strict evidence matching against the immutable local ledger before any
/// new dispatch. Transitional archive states may exist only when both exact
/// copies/proofs agree; they HOLD execution until explicitly reconciled.
/// Missing confirmed evidence is an error, never repaired automatically.
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum LedgerEvidence{Clean,ReceiptReconcile,ArchiveHold}
pub fn validate_ledger_evidence(ledger:&Ledger,scope:&Scope,doc:&Snapshot)->Result<LedgerEvidence>{
    validate_staging_layout(scope,doc)?;
    let body=text(scope,doc)?;
    let active=entries(scope,&body,span(&body,scope.markers(false))?)?;
    let archive=entries(scope,&body,span(&body,scope.markers(true))?)?;
    let mut stmt=ledger.db.prepare("SELECT id,state,fingerprint,full FROM receipt WHERE provider=?1 AND doc=?2 ORDER BY id LIMIT ?3")?;
    let rows=stmt.query_map(params![provider(scope.protocol),scope.id,MAX_ITEMS+1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?;
    let mut expected=BTreeMap::new();
    for row in rows{
        let (id,state,fp,full)=row?;
        if expected.len()>=MAX_ITEMS||!id_ok(&id)||!fingerprint(&fp)||full.len()>MAX_LOCAL{return Err(Error::Invalid);}
        expected.insert(id.clone(),(State::parse(&state)?,receipt_entry(scope,&id,&fp,&full)?));
    }
    // Every remote frame must be known and byte-for-byte canonical, not just
    // a matching ID or claimed hash supplied by the document.
    for e in active.iter().chain(archive.iter()){
        let (_,local)=expected.get(&e.id).ok_or(Error::Conflict)?;
        if e.frame!=local.frame{return Err(Error::Conflict);}
    }
    let mut evidence=LedgerEvidence::Clean;
    for (_, (state,entry)) in expected{
        let a=current(&active,&entry)?;let b=current(&archive,&entry)?;
        match state{
            State::Pending if !a&&!b=>{},
            State::Inflight if !b=>{
                // The recovery path may inspect exact active readback. If
                // absent, keep INFLIGHT and HOLD; never send again.
                if evidence==LedgerEvidence::Clean{evidence=LedgerEvidence::ReceiptReconcile;}
            }
            State::Confirmed if a&&!b=>{},
            State::ArchiveCopyInflight if a=>{
                evidence=LedgerEvidence::ArchiveHold;
            }
            State::ArchiveCopied if a&&b=>{
                evidence=LedgerEvidence::ArchiveHold;
            }
            State::ArchiveRemoveInflight if b=>{
                evidence=LedgerEvidence::ArchiveHold;
            }
            State::Archived if !a&&b=>{},
            // Includes unexpected duplicate across the two sections and
            // missing confirmed/archived evidence. Never restore/replay it.
            _=>return Err(Error::Uncertain),
        }
    }
    Ok(evidence)
}
pub(crate) fn validate_receipt_write(doc:&Snapshot,write:&ReceiptWrite<'_>)->docs_sync::Result<()>{
    if doc.revision!=write.patch.required_revision{return Err(docs_sync::Error::Conflict);}
    validate_write_inner(doc,write).map_err(|e|match e{
        Error::Scope=>docs_sync::Error::IdentityMismatch,
        Error::Conflict=>docs_sync::Error::ConcurrentSlotEdit,
        _=>docs_sync::Error::InvalidPayload,
    })
}
pub(crate) fn verify_receipt_readback(doc:&Snapshot,write:&ReceiptWrite<'_>)->docs_sync::Result<()>{
    let scope=write.scope;
    let check=(||->Result<()>{
        let body=text(scope,doc)?;
        let marks=match write.operation{
            WriteOperation::ArchiveCopy(_)=>scope.markers(true),
            WriteOperation::Status=>(RS,RE),
            _=>scope.markers(false),
        };
        let range=span(&body,marks)?;
        let active=span(&body,scope.markers(false))?;let archive=span(&body,scope.markers(true))?;
        if overlap(active,archive){return Err(Error::Invalid);}
        protect_ranges(&body,&[active,archive,range])?;
        if body[range.0..range.1]!=write.patch.insert{return Err(Error::Uncertain);}
        if let WriteOperation::ArchiveRemove(entry)=write.operation{
            let a=span(&body,scope.markers(true))?;
            if !current(&entries(scope,&body,a)?,entry)?{return Err(Error::Uncertain);}
        }
        Ok(())
    })();
    check.map_err(|_|docs_sync::Error::AmbiguousAcknowledgment)
}
fn change<T:ReceiptTransport>(ledger:&Ledger,t:&mut T,scope:&Scope,archive:bool,expected:&Entry,remove:bool)->Result<()>{
    for _ in 0..3{
        let (doc,body,range,mut records)=load(t,scope,archive)?;
        validate_ledger_evidence(ledger,scope,&doc)?;
        let present=current(&records,expected)?;
        if !archive&&!remove {
            let other=span(&body,scope.markers(true))?;
            if current(&entries(scope,&body,other)?,expected)?{return Err(Error::Conflict);}
        }
        if archive||remove {
            // Same revision proof of the source (copy) or destination (remove).
            let other=span(&body,scope.markers(!archive))?;
            if !current(&entries(scope,&body,other)?,expected)?{return Err(Error::Uncertain);}
        }
        if present!=remove{return Ok(());} // desired state already proven
        if remove{records.retain(|r|r.id!=expected.id);}else{
            if records.len()>=MAX_ITEMS{return Err(Error::Capacity);}
            records.push(expected.clone());
        }
        let desired=formatted(&records);let p=patch(&doc,&body,range,desired.clone())?;
        let operation=if archive{WriteOperation::ArchiveCopy(expected)}else if remove{WriteOperation::ArchiveRemove(expected)}else{WriteOperation::Append(expected)};
        let write=ReceiptWrite{scope,operation,patch:&p};
        match t.guarded_receipt_update(&scope.id,&write){
            Ok(ack) if ack==scope.id=>{
                let (_,after,rr,recs)=load(t,scope,archive)?;
                if remove {
                    let other=span(&after,scope.markers(true))?;
                    if !current(&entries(scope,&after,other)?,expected)?{return Err(Error::Uncertain);}
                }
                if current(&recs,expected)?==remove||after[rr.0..rr.1]!=desired{return Err(Error::Uncertain);}
                return Ok(())
            }
            Ok(_)=>return Err(Error::Uncertain),
            Err(docs_sync::Error::Conflict)=>continue,
            Err(_)=>return Err(Error::Uncertain),
        }
    }
    Err(Error::Docs(docs_sync::Error::Conflict))
}
/// Durable publication. Unknown ack leaves INFLIGHT. Subsequent invocation
/// reads, never resends without exact evidence. Local full receipt is retained.
pub fn deliver<T:ReceiptTransport>(ledger:&mut Ledger,t:&mut T,scope:&Scope,id:&str)->Result<Sync>{
    let (state,fp,full)=ledger.row(scope,id)?;
    let doc=t.fetch(&scope.id)?;
    validate_ledger_evidence(ledger,scope,&doc)?;
    if matches!(state,State::Confirmed|State::ArchiveCopyInflight|State::ArchiveCopied|State::ArchiveRemoveInflight|State::Archived){return Ok(Sync::AlreadyConfirmed);}
    let expected=receipt_entry(scope,id,&fp,&full)?;
    let (_,_,_,records)=load(t,scope,false)?;
    if current(&records,&expected)?{
        ledger.transition(scope,id,state,State::Confirmed)?;
        return Ok(Sync::Reconciled);
    }
    if state==State::Inflight{return Err(Error::Uncertain);}
    if records.len()>=MAX_ITEMS{return Err(Error::Capacity);}
    // Persist intention before any potential update.
    ledger.transition(scope,id,State::Pending,State::Inflight)?;
    match change(ledger,t,scope,false,&expected,false){
        Ok(())=>{ledger.transition(scope,id,State::Inflight,State::Confirmed)?;Ok(Sync::Applied)},
        // A known conflict never applied the write; safe to retry later.
        Err(Error::Docs(docs_sync::Error::Conflict))=>{ledger.transition(scope,id,State::Inflight,State::Pending)?;Err(Error::Conflict)},
        Err(e)=>Err(e),
    }
}
/// Archive only confirmed records and only when explicitly authorized. Copy
/// first, prove matching archive receipt, then delete confirmed original.
/// Each unknown stage is reconciled with readback; absent evidence stops.
pub fn archive_confirmed<T:ReceiptTransport>(ledger:&mut Ledger,t:&mut T,scope:&Scope,id:&str,permit:bool)->Result<Sync>{
    if !permit{return Err(Error::Scope);}
    let (mut state,fp,full)=ledger.row(scope,id)?;
    let doc=t.fetch(&scope.id)?;
    validate_ledger_evidence(ledger,scope,&doc)?;
    let expected=receipt_entry(scope,id,&fp,&full)?;
    if state==State::Archived{return Ok(Sync::AlreadyConfirmed);}
    if !matches!(state,State::Confirmed|State::ArchiveCopyInflight|State::ArchiveCopied|State::ArchiveRemoveInflight){return Err(Error::Conflict);}
    let (_,_,_,arch)=load(t,scope,true)?;
    let archived=current(&arch,&expected)?;
    if state==State::Confirmed{
        let (_,_,_,active)=load(t,scope,false)?;
        if !current(&active,&expected)?{return Err(Error::Uncertain);}
        ledger.transition(scope,id,state,State::ArchiveCopyInflight)?;state=State::ArchiveCopyInflight;
        if !archived{
            match change(ledger,t,scope,true,&expected,false){
                Ok(())=>{},
                Err(Error::Docs(docs_sync::Error::Conflict))=>{ledger.transition(scope,id,state,State::Confirmed)?;return Err(Error::Conflict);},
                Err(e)=>return Err(e),
            }
        }
        ledger.transition(scope,id,state,State::ArchiveCopied)?;state=State::ArchiveCopied;
    }else if state==State::ArchiveCopyInflight{
        if !archived{return Err(Error::Uncertain);}
        ledger.transition(scope,id,state,State::ArchiveCopied)?;state=State::ArchiveCopied;
    }else if !archived{return Err(Error::Uncertain);}
    let (_,body,_,active)=load(t,scope,false)?;
    let archive_range=span(&body,scope.markers(true))?;
    if !current(&entries(scope,&body,archive_range)?,&expected)?{return Err(Error::Uncertain);}
    let still=current(&active,&expected)?;
    if state==State::ArchiveRemoveInflight{
        if still{return Err(Error::Uncertain);}
        ledger.transition(scope,id,state,State::Archived)?;
        return Ok(Sync::Reconciled);
    }
    if !still{return Err(Error::Uncertain);}
    ledger.transition(scope,id,State::ArchiveCopied,State::ArchiveRemoveInflight)?;
    match change(ledger,t,scope,false,&expected,true){
        Ok(())=>{ledger.transition(scope,id,State::ArchiveRemoveInflight,State::Archived)?;Ok(Sync::Applied)},
        Err(Error::Docs(docs_sync::Error::Conflict))=>{ledger.transition(scope,id,State::ArchiveRemoveInflight,State::ArchiveCopied)?;Err(Error::Conflict)},
        Err(e)=>Err(e),
    }
}
#[derive(Clone,Copy)]
pub struct Heartbeat{pub cycle:u64,pub elapsed_ms:u64,pub observed_at:u64,pub queued:u64,pub running:u64,pub completed:u64,pub failed:u64}
/// Read-only queries, capped at eight, provider scoped. Status panel writes are
/// allowed only inside separately marked staging replies, never query sections.
pub fn sync_status<T:ReceiptTransport>(ledger:&Ledger,t:&mut T,scope:&Scope,h:Heartbeat)->Result<Sync>{
    let doc=t.fetch(&scope.id)?;let body=text(scope,&doc)?;
    let q=span(&body,(QS,QE))?;let r=span(&body,(RS,RE))?;
    if q.1>=r.0{return Err(Error::Invalid);}
    for archive in [false,true]{let other=span(&body,scope.markers(archive))?;if r.0<other.1&&other.0<r.1{return Err(Error::Invalid);}}
    let previous:Value=serde_json::from_str(body[r.0..r.1].trim()).map_err(|_|Error::Invalid)?;
    if !previous.is_object(){return Err(Error::Invalid);}
    let raw=body[q.0..q.1].trim();if raw.len()>8192{return Err(Error::Capacity);}
    let queries:Vec<Value>=serde_json::from_str(raw).map_err(|_|Error::Invalid)?;
    if queries.len()>8{return Err(Error::Capacity);}
    let mut ids=std::collections::BTreeSet::new();let mut replies=vec![];
    for query in &queries{
        let v=query.as_object().ok_or(Error::Invalid)?;
        let qid=v.get("id").and_then(Value::as_str).filter(|s|valid_id(s)).ok_or(Error::Invalid)?;
        if !ids.insert(qid){return Err(Error::Conflict);}
        match v.get("action").and_then(Value::as_str){
            Some("queue_status") if v.len()==2=>replies.push(json!({"id":qid,"action":"queue_status","scope":"staging","counts":{"queued":h.queued,"running":h.running,"completed":h.completed,"failed":h.failed},"delivery_counts":ledger.counts(scope)?})),
            Some("request_status") if v.len()==3=>{
                let rid=v.get("request_id").and_then(Value::as_str).filter(|s|id_ok(s)).ok_or(Error::Invalid)?;
                let state=match ledger.state(scope,rid){Ok(s)=>s.name(),Err(Error::Db(rusqlite::Error::QueryReturnedNoRows))=>"NOT_FOUND",Err(e)=>return Err(e)};
                replies.push(json!({"id":qid,"action":"request_status","request_id":rid,"delivery_state":state}));
            }
            _=>return Err(Error::Invalid),
        }
    }
    let desired=format!("\n{}\n",json!({"queries":queries,"replies":replies,"heartbeat":{"cycle":h.cycle,"elapsed_ms":h.elapsed_ms,"observed_at":h.observed_at}}));
    if desired.len()>16384{return Err(Error::Capacity);}
    if body[r.0..r.1]==desired{return Ok(Sync::AlreadyConfirmed);}
    // No automatic retry: changed queries or receipt may invalidate reply.
    let p=patch(&doc,&body,r,desired.clone())?;
    let write=ReceiptWrite{scope,operation:WriteOperation::Status,patch:&p};
    match t.guarded_receipt_update(&scope.id,&write){
        Ok(ack) if ack==scope.id=>{
            let after=text(scope,&t.fetch(&scope.id)?)?;let rr=span(&after,(RS,RE))?;
            if after[rr.0..rr.1]!=desired{return Err(Error::Uncertain);}
            Ok(Sync::Applied)
        }
        Err(docs_sync::Error::Conflict)=>Err(Error::Conflict),
        _=>Err(Error::Uncertain),
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::docs_sync::TextRun;
    const DOC:&str="synthetic-doc-for-stage-0001";
    const RID:&str="rustfixture-receipt001";
    const RID2:&str="rustfixture-receipt002";
    fn scope(p:Protocol)->Scope{Scope::new(DOC,DOC,p).unwrap()}
    fn fixture(scope:&Scope)->String{
        let (s,e)=scope.markers(false);let (a,b)=scope.markers(true);
        format!("{}\nProvider: {}\nInstructions preserved 😀\n{}\n{STAGING}\n{s}\n{e}\n{a}\n{b}\n{QS}\n[]\n{QE}\n{RS}\n{{}}\n{RE}\nrequest text stays\n",
            docs_sync::MANAGED_START,provider(scope.protocol),docs_sync::MANAGED_END)
    }
    struct Mock{body:String,rev:usize,writes:usize,conflicts:usize,unknown_at:Option<usize>,apply_unknown:bool}
    impl Mock{fn new(scope:&Scope)->Self{Self{body:fixture(scope),rev:1,writes:0,conflicts:0,unknown_at:None,apply_unknown:true}}}
    impl Transport for Mock{
        fn revision(&mut self,_:&str)->docs_sync::Result<Option<String>>{Ok(Some(self.rev.to_string()))}
        fn fetch(&mut self,_:&str)->docs_sync::Result<Snapshot>{Ok(Snapshot{id:DOC.into(),title:"staging".into(),revision:self.rev.to_string(),runs:vec![TextRun{start:1,end:1+self.body.encode_utf16().count(),text:self.body.clone()}]})}
        fn guarded_update(&mut self,_:&str,p:&Patch)->docs_sync::Result<String>{
            self.writes+=1;
            if self.conflicts>0{self.conflicts-=1;self.rev+=1;self.body.push_str("concurrent edit 😀\n");return Err(docs_sync::Error::Conflict);}
            assert_eq!(p.required_revision,self.rev.to_string());
            let unknown=self.unknown_at==Some(self.writes);
            if !unknown||self.apply_unknown{let mut u:Vec<u16>=self.body.encode_utf16().collect();u.splice(p.start-1..p.end-1,p.insert.encode_utf16());self.body=String::from_utf16(&u).unwrap();self.rev+=1;}
            if unknown{Err(docs_sync::Error::AmbiguousAcknowledgment)}else{Ok(DOC.into())}
        }
    }
    impl ReceiptTransport for Mock{
        fn guarded_receipt_update(&mut self,id:&str,write:&ReceiptWrite<'_>)->docs_sync::Result<String>{
            let doc=self.fetch(id)?;
            validate_receipt_write(&doc,write)?;
            self.guarded_update(id,write.patch())
        }
    }
    fn record(l:&mut Ledger,s:&Scope,id:&str){assert_eq!(l.record(s,id,&"a".repeat(64),&json!({"status":"completed","result":"full 😀"})).unwrap(),Insert::Inserted);}
    #[test] fn typed_guard_rejects_wrong_range_wrong_revision_and_unproven_archive(){
        let s=scope(Protocol::Chatgpt);let mut m=Mock::new(&s);
        let doc=m.fetch(DOC).unwrap();let body=text(&s,&doc).unwrap();
        let entry=receipt_entry(&s,RID,&"a".repeat(64),&json!({"status":"completed"}).to_string()).unwrap();
        let range=span(&body,s.markers(false)).unwrap();
        let good=patch(&doc,&body,range,formatted(&[entry.clone()])).unwrap();
        let mut bad=good.clone();bad.start=1;
        let w=ReceiptWrite{scope:&s,operation:WriteOperation::Append(&entry),patch:&bad};
        assert_eq!(validate_receipt_write(&doc,&w),Err(docs_sync::Error::InvalidPayload));
        let mut stale=good.clone();stale.required_revision="stale".into();
        let w=ReceiptWrite{scope:&s,operation:WriteOperation::Append(&entry),patch:&stale};
        assert_eq!(validate_receipt_write(&doc,&w),Err(docs_sync::Error::Conflict));
        let w=ReceiptWrite{scope:&s,operation:WriteOperation::ArchiveRemove(&entry),patch:&good};
        assert_eq!(validate_receipt_write(&doc,&w),Err(docs_sync::Error::ConcurrentSlotEdit));
        let w=ReceiptWrite{scope:&s,operation:WriteOperation::Append(&entry),patch:&good};
        assert_eq!(validate_receipt_write(&doc,&w),Ok(()));
    }
    #[test] fn typed_guard_refuses_receipt_section_nested_in_request(){
        let s=scope(Protocol::Chatgpt);let mut m=Mock::new(&s);
        let (start,end)=s.markers(false);let (request_start,request_end)=Protocol::Chatgpt.markers();
        m.body=m.body.replace(start,&format!("{request_start}\n{start}")).replace(end,&format!("{end}\n{request_end}"));
        let doc=m.fetch(DOC).unwrap();let body=text(&s,&doc).unwrap();let entry=receipt_entry(&s,RID,&"a".repeat(64),"{}").unwrap();
        let range=span(&body,s.markers(false)).unwrap();let p=patch(&doc,&body,range,formatted(&[entry.clone()])).unwrap();
        let w=ReceiptWrite{scope:&s,operation:WriteOperation::Append(&entry),patch:&p};
        assert_eq!(validate_receipt_write(&doc,&w),Err(docs_sync::Error::InvalidPayload));
    }
    #[test] fn both_providers_append_and_exact_dedup(){
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let s=scope(p);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);
            record(&mut l,&s,RID);record(&mut l,&s,RID2);
            m.conflicts=1;
            assert_eq!(deliver(&mut l,&mut m,&s,RID).unwrap(),Sync::Applied);
            assert_eq!(deliver(&mut l,&mut m,&s,RID2).unwrap(),Sync::Applied);
            assert_eq!(deliver(&mut l,&mut m,&s,RID).unwrap(),Sync::AlreadyConfirmed);
            assert_eq!(m.writes,3);assert!(m.body.contains("Instructions preserved 😀"));assert!(m.body.contains("concurrent edit 😀"));
            assert!(m.body.contains("request text stays"));assert_eq!(m.body.matches(s.response_markers().0).count(),2);
            assert_eq!(l.history(&s,0,40).unwrap().len(),6);
        }
    }
    #[test] fn durable_unknown_ack_reconciliation_without_resend(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        m.unknown_at=Some(1);
        assert!(matches!(deliver(&mut l,&mut m,&s,RID),Err(Error::Uncertain)));
        assert_eq!(l.state(&s,RID).unwrap(),State::Inflight);
        assert_eq!(deliver(&mut l,&mut m,&s,RID).unwrap(),Sync::Reconciled);
        assert_eq!(m.writes,1);
    }
    #[test] fn persistent_unknown_ack_survives_reopen(){
        static SEQ:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
        let path=std::env::temp_dir().join(format!("rust-receipts-{}-{}.sqlite",std::process::id(),SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        let s=scope(Protocol::Chatgpt);let mut m=Mock::new(&s);
        {
            let mut l=Ledger::create(&path).unwrap();record(&mut l,&s,RID);
            m.unknown_at=Some(1);assert!(matches!(deliver(&mut l,&mut m,&s,RID),Err(Error::Uncertain)));
        }
        {
            let mut l=Ledger::reopen(&path).unwrap();assert_eq!(l.state(&s,RID).unwrap(),State::Inflight);
            assert_eq!(deliver(&mut l,&mut m,&s,RID).unwrap(),Sync::Reconciled);
            assert_eq!(m.writes,1);
        }
        std::fs::remove_file(path).unwrap();
    }
    #[test] fn unknown_not_applied_never_resends(){
        let s=scope(Protocol::Gemini);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        m.unknown_at=Some(1);m.apply_unknown=false;
        for _ in 0..2{assert!(matches!(deliver(&mut l,&mut m,&s,RID),Err(Error::Uncertain)));}
        assert_eq!(m.writes,1);assert_eq!(l.state(&s,RID).unwrap(),State::Inflight);
    }
    #[test] fn known_conflict_bounded_and_preserves_pending(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);m.conflicts=9;
        assert!(matches!(deliver(&mut l,&mut m,&s,RID),Err(Error::Conflict)));assert_eq!(m.writes,3);assert_eq!(l.state(&s,RID).unwrap(),State::Pending);
    }
    #[test] fn archive_confirmed_copy_then_remove_only_one(){
        let s=scope(Protocol::Gemini);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);record(&mut l,&s,RID2);
        assert!(matches!(archive_confirmed(&mut l,&mut m,&s,RID,true),Err(Error::Conflict)));
        deliver(&mut l,&mut m,&s,RID).unwrap();deliver(&mut l,&mut m,&s,RID2).unwrap();
        assert!(matches!(archive_confirmed(&mut l,&mut m,&s,RID,false),Err(Error::Scope)));
        archive_confirmed(&mut l,&mut m,&s,RID,true).unwrap();
        assert_eq!(l.state(&s,RID).unwrap(),State::Archived);assert_eq!(l.state(&s,RID2).unwrap(),State::Confirmed);
        let (_,_,_,active)=load(&mut m,&s,false).unwrap();let (_,_,_,archive)=load(&mut m,&s,true).unwrap();
        assert_eq!(active.iter().map(|r|r.id.as_str()).collect::<Vec<_>>(),vec![RID2]);
        assert_eq!(archive.iter().map(|r|r.id.as_str()).collect::<Vec<_>>(),vec![RID]);
        assert_eq!(l.full_receipt(&s,RID).unwrap()["result"],"full 😀");
    }
    #[test] fn archive_unknown_copy_keeps_active_until_proof(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        deliver(&mut l,&mut m,&s,RID).unwrap();m.unknown_at=Some(2);m.apply_unknown=false;
        assert!(matches!(archive_confirmed(&mut l,&mut m,&s,RID,true),Err(Error::Uncertain)));
        assert!(matches!(archive_confirmed(&mut l,&mut m,&s,RID,true),Err(Error::Uncertain)));
        assert_eq!(load(&mut m,&s,false).unwrap().3.len(),1);assert_eq!(m.writes,2);
    }
    #[test] fn archive_removal_unknown_readback_reconciles(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        deliver(&mut l,&mut m,&s,RID).unwrap();m.unknown_at=Some(3);
        assert!(matches!(archive_confirmed(&mut l,&mut m,&s,RID,true),Err(Error::Uncertain)));
        assert_eq!(archive_confirmed(&mut l,&mut m,&s,RID,true).unwrap(),Sync::Reconciled);assert_eq!(m.writes,3);
    }
    #[test] fn large_local_receipt_bounded_remote_and_exact_hash(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);
        let value=json!({"result":"Z".repeat(40000)});l.record(&s,RID,&"b".repeat(64),&value).unwrap();
        deliver(&mut l,&mut m,&s,RID).unwrap();
        assert!(m.body.len()<5000);assert!(m.body.contains(&sha(&value.to_string())));assert_eq!(l.full_receipt(&s,RID).unwrap(),value);
    }
    #[test] fn forbidden_malformed_sections_and_reused_identity(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        assert!(matches!(l.record(&s,RID,&"b".repeat(64),&json!({})),Err(Error::Conflict)));
        assert_eq!(l.record(&s,RID,&"a".repeat(64),&json!({"status":"completed","result":"full 😀"})).unwrap(),Insert::Duplicate);
        m.body=m.body.replace(STAGING,"not staging");
        assert!(matches!(deliver(&mut l,&mut m,&s,RID),Err(Error::Scope)));assert_eq!(m.writes,0);
    }
    #[test] fn status_query_scoped_and_managed_header_preserved(){
        let s=scope(Protocol::Chatgpt);let mut l=Ledger::memory().unwrap();let mut m=Mock::new(&s);record(&mut l,&s,RID);
        m.body=m.body.replace("\n[]\n",&format!("\n{}\n",json!([{"id":"query-001","action":"request_status","request_id":RID},{"id":"query-002","action":"queue_status"}])));
        let h=Heartbeat{cycle:1,elapsed_ms:123,observed_at:42,queued:1,running:0,completed:0,failed:0};
        let before=m.body.split(docs_sync::MANAGED_END).next().unwrap().to_owned();
        assert_eq!(sync_status(&l,&mut m,&s,h).unwrap(),Sync::Applied);
        assert_eq!(sync_status(&l,&mut m,&s,h).unwrap(),Sync::AlreadyConfirmed);
        assert!(m.body.starts_with(&before));assert!(m.body.contains("\"delivery_state\":\"PENDING\""));assert_eq!(m.writes,1);
    }
}
