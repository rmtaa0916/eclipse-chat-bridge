//! Authenticated GitHub V3 carrier, durable four-slot queue and scheduler.
//! The locally enrolled Executor remains the authorization boundary. Never
//! interpret a GitHub comment as executable code or an execution grant.
use crate::{github_slot_queue::SlotQueue, scheduler::{self, Scheduler, Lane, Capability, TaskInput, Lease, Completion, ResourceSample}};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Serialize, Deserialize};
use serde_json::{Value, json};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet}, fs::{self,File,OpenOptions}, io::Read,
 os::unix::fs::{OpenOptionsExt,MetadataExt},path::{Path,PathBuf}, sync::atomic::{AtomicBool,Ordering},
 time::{Duration,SystemTime,UNIX_EPOCH},thread};

const API:&str="https://api.github.com/repos/rmtaa0916/eclipse-transport";
const REQUEST:&str="ECLIPSE_V3_REQUEST\n";
const ACK:&str="ECLIPSE_V3_ACK\n";
const RECEIPT:&str="ECLIPSE_V3_RECEIPT\n";
const SLOT:&str="ECLIPSE_V3_SLOT\n";
const WORKERS:usize=4;
const MAX_REQUEST:usize=48*1024;
const MAX_RECEIPT:usize=60*1024;
const MAX_PAGE:usize=2_000_000;
const MAX_PAGES:u32=128;
const MAX_TTL:i64=300;
const EXECUTION_LEASE:i64=3600;
type Res<T>=Result<T,String>;
fn db<T>(r:rusqlite::Result<T>)->Res<T>{r.map_err(|_|"V3_DB_OPERATION_REFUSED".into())}
fn valid_id(s:&str)->bool{(8..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn now()->Res<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|v|i64::try_from(v.as_secs()).ok()).ok_or("CLOCK_UNAVAILABLE".into())}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig{
 pub issue:u64,pub owner_id:u64,pub session:String,pub slots:[u64;4],
 pub journal:PathBuf,pub scheduler:PathBuf,pub worker_lock:PathBuf,pub legacy_db:PathBuf,
}
impl BrokerConfig{
 fn validate(&self)->Res<()>{
  if self.issue==0||self.owner_id==0||!valid_id(&self.session)
   ||self.slots.contains(&0)||self.slots.iter().collect::<BTreeSet<_>>().len()!=4
   ||![&self.journal,&self.scheduler,&self.worker_lock,&self.legacy_db].iter().all(|p|p.is_absolute())
   ||self.journal==self.scheduler||self.journal==self.worker_lock||self.scheduler==self.worker_lock
   ||self.legacy_db==self.journal||self.legacy_db==self.scheduler||self.legacy_db==self.worker_lock
  {return Err("V3_OWNER_CONFIG_REFUSED".into())}
  Ok(())
 }
 fn empty(&self,s:i64)->String{format!("{SLOT}{}:{s}",self.session)}
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V3Request{pub version:u8,pub session:String,pub id:String,pub issued_at:i64,pub expires_at:i64,pub action:Value}
impl V3Request{
 fn parse(raw:&str,session:&str,t:i64)->Res<Self>{
  if raw.len()>MAX_REQUEST{return Err("REQUEST_SIZE_REFUSED".into())}
  let r:Self=serde_json::from_str(raw).map_err(|_|"REQUEST_JSON_REFUSED")?;
  if r.version!=3||r.session!=session||!valid_id(&r.id)||!r.action.is_object()||
     r.issued_at<0||r.issued_at>t.saturating_add(5)||r.expires_at<=r.issued_at||
     r.expires_at.saturating_sub(r.issued_at)>MAX_TTL{return Err("REQUEST_SCOPE_OR_TTL_REFUSED".into())}
  // Exact canonical serialization: no duplicate keys, unusual whitespace or
  // ambiguity between the reviewed object and the durable fingerprint.
  if serde_json::to_string(&r).map_err(|_|"REQUEST_SERIALIZE_REFUSED")?!=raw{return Err("REQUEST_NOT_CANONICAL".into())}
  Ok(r)
 }
 fn encoded(&self)->Res<String>{serde_json::to_string(self).map_err(|_|"REQUEST_SERIALIZE_REFUSED".into())}
 fn active(&self,t:i64)->bool{self.issued_at<=t.saturating_add(5)&&t<self.expires_at}
}
#[derive(Clone,Debug)]
pub struct ExecutionPlan{pub lane:Lane,pub resources:Vec<String>,pub estimated_mem_kib:i64}
/// Verified means the exact locally approved carrier/dispatcher receipt was
/// obtained. A carrier reply is not necessarily an inner execution receipt.
/// Rejected means a definite terminal denial (no uncertain effect).
#[derive(Debug)]
pub enum ExecutionOutcome{Verified(Value),Rejected(Value),Uncertain}
pub trait Executor:Sync{
 fn authorize(&self,request:&V3Request,now:i64)->Option<ExecutionPlan>;
 fn execute(&self,request:&V3Request)->ExecutionOutcome;
 /// Optional independent exact receipt lookup. Never rerun a command.
 fn recover(&self,_request:&V3Request)->Option<ExecutionOutcome>{None}
 fn expired_status_hello(&self,_request:&V3Request,_now:i64)->bool{false}
 fn expired_status_envelope(&self,_request:&V3Request,_hello:&V3Request,_reply:&Value,_now:i64)->bool{false}
 fn transport_deadline(&self,_request:&V3Request,_hello:&V3Request,_reply:&Value)->Option<i64>{None}
 fn execute_bound(&self,request:&V3Request,_clock_floor:i64,_deadline:Option<i64>)->ExecutionOutcome{self.execute(request)}
}
fn lane_num(l:Lane)->i64{match l{Lane::ReadOnly=>0,Lane::Lightweight=>1,Lane::Heavy=>2,Lane::Device=>3,Lane::Verification=>4,Lane::Delivery=>5}}
fn lane_from(n:i64)->Res<Lane>{match n{0=>Ok(Lane::ReadOnly),1=>Ok(Lane::Lightweight),2=>Ok(Lane::Heavy),3=>Ok(Lane::Device),4=>Ok(Lane::Verification),5=>Ok(Lane::Delivery),_=>Err("CORRUPT_LANE".into())}}
fn plan_valid(p:&ExecutionPlan)->bool{p.estimated_mem_kib>0&&p.resources.len()<=32&&p.resources.iter().all(|s|!s.is_empty()&&s.len()<=256&&!s.chars().any(char::is_control))}
fn same_plan(a:&ExecutionPlan,b:&ExecutionPlan)->bool{let mut ares=a.resources.clone();let mut bres=b.resources.clone();ares.sort();ares.dedup();bres.sort();bres.dedup();a.lane==b.lane&&a.estimated_mem_kib==b.estimated_mem_kib&&ares==bres}
#[derive(Debug,Clone)]
struct Job{request:V3Request,payload:String,fp:String,slot:i64,generation:i64,state:String,receipt:Option<String>,published:bool,plan:ExecutionPlan}
struct Journal{c:Connection}
#[derive(Debug,PartialEq,Eq)]
enum Insert{Inserted,Duplicate,Conflict,Full}
impl Journal{
 fn open(cfg:&BrokerConfig)->Res<Self>{
  // Reuse the established slots + requests WAL schema; extra tables bind
  // V3 payloads, exact remote slots and verified publication state.
  if cfg.journal.exists()&&!cfg.journal.is_file(){return Err("JOURNAL_PATH_REFUSED".into())}
  let _=db(SlotQueue::open(&cfg.journal))?;
  let mut c=db(Connection::open(&cfg.journal))?;
  db(c.busy_timeout(Duration::from_secs(3)))?;
  db(c.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS v3_control(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL, floor INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS v3_payloads(id TEXT PRIMARY KEY REFERENCES requests(id),payload TEXT NOT NULL,lane INTEGER NOT NULL,res TEXT NOT NULL,mem INTEGER NOT NULL,published INTEGER NOT NULL DEFAULT 0 CHECK(published IN(0,1)));
  CREATE TABLE IF NOT EXISTS v3_bindings(slot INTEGER PRIMARY KEY REFERENCES slots(slot),remote INTEGER NOT NULL UNIQUE,prior_body TEXT NOT NULL);"))?;
  let identity=serde_json::to_string(cfg).map_err(|_|"CONFIG_SERIALIZE_REFUSED")?;
  let tx=db(c.transaction_with_behavior(TransactionBehavior::Immediate))?;
  let old:Option<String>=db(tx.query_row("SELECT identity FROM v3_control WHERE singleton=1",[],|r|r.get(0)).optional())?;
  if let Some(old)=old{if old!=identity{return Err("V3_BOUND_CONFIG_CHANGED".into())}}
  else{
   let old_jobs:i64=db(tx.query_row("SELECT count(*) FROM requests",[],|r|r.get(0)))?;
   if old_jobs!=0{return Err("V3_JOURNAL_NOT_EMPTY; PRESERVE_PRIOR_HISTORY".into())}
   db(tx.execute("INSERT INTO v3_control VALUES(1,?1,0)",[identity]))?;
   for (i,remote) in cfg.slots.iter().enumerate(){
    let slot=(i+1) as i64;let remote=i64::try_from(*remote).map_err(|_|"SLOT_ID_REFUSED")?;
    db(tx.execute("INSERT INTO v3_bindings(slot,remote,prior_body) VALUES(?1,?2,?3)",params![slot,remote,cfg.empty(slot)]))?;
   }
  }
  let count:i64=db(tx.query_row("SELECT count(*) FROM slots",[],|r|r.get(0)))?;
  let bound:i64=db(tx.query_row("SELECT count(*) FROM v3_bindings",[],|r|r.get(0)))?;
  if count!=4||bound!=4{return Err("V3_SLOT_COUNT_INTEGRITY".into())}
  for i in 0..4{let actual:i64=db(tx.query_row("SELECT remote FROM v3_bindings WHERE slot=?1",[(i+1) as i64],|r|r.get(0)))?;
   if u64::try_from(actual).ok()!=Some(cfg.slots[i]){return Err("V3_SLOT_BINDING_CHANGED".into())}}
  db(tx.commit())?;Ok(Self{c})
 }
 fn clock(&mut self,t:i64)->Res<()>{
  let changed=db(self.c.execute("UPDATE v3_control SET floor=?1 WHERE singleton=1 AND floor<=?1",[t]))?;
  if changed!=1{return Err("CLOCK_ROLLBACK_HOLD".into())}Ok(())
 }
 fn admit(&mut self,r:&V3Request,p:&ExecutionPlan,t:i64)->Res<Insert>{
  if !r.active(t)||!plan_valid(p){return Err("EXPIRED_OR_UNAPPROVED_ADMISSION".into())}
  let payload=r.encoded()?;let fp=digest(payload.as_bytes());let res=serde_json::to_string(&p.resources).map_err(|_|"RESOURCE_SERIALIZE_REFUSED")?;
  let tx=db(self.c.transaction_with_behavior(TransactionBehavior::Immediate))?;
  if db(tx.execute("UPDATE v3_control SET floor=?1 WHERE singleton=1 AND floor<=?1",[t]))?!=1{return Err("CLOCK_ROLLBACK_HOLD".into())}
  let previous:Option<(String,String)>=db(tx.query_row("SELECT r.fingerprint,p.payload FROM requests r JOIN v3_payloads p ON p.id=r.id WHERE r.id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?))).optional())?;
  if let Some((f,b))=previous{return Ok(if f==fp&&b==payload{Insert::Duplicate}else{Insert::Conflict})}
  let free:Option<(i64,i64)>=db(tx.query_row("SELECT slot,generation FROM slots WHERE request_id IS NULL ORDER BY slot LIMIT 1",[],|row|Ok((row.get(0)?,row.get(1)?))).optional())?;
  let Some((slot,g))=free else{return Ok(Insert::Full)};
  let generation=g.checked_add(1).ok_or("GENERATION_OVERFLOW")?;
  if db(tx.execute("UPDATE slots SET generation=?1,request_id=?2 WHERE slot=?3 AND request_id IS NULL",params![generation,r.id,slot]))?!=1{return Err("SLOT_RACE_HOLD".into())}
  db(tx.execute("INSERT INTO requests(id,fingerprint,slot,generation,state)VALUES(?1,?2,?3,?4,'queued')",params![r.id,fp,slot,generation]))?;
  db(tx.execute("INSERT INTO v3_payloads(id,payload,lane,res,mem)VALUES(?1,?2,?3,?4,?5)",params![r.id,payload,lane_num(p.lane),res,p.estimated_mem_kib]))?;
  db(tx.commit())?;Ok(Insert::Inserted)
 }
 fn jobs(&self)->Res<Vec<Job>>{
  let mut s=db(self.c.prepare("SELECT r.id,r.fingerprint,r.slot,r.generation,r.state,r.receipt,p.payload,p.lane,p.res,p.mem,p.published FROM slots s JOIN requests r ON r.id=s.request_id AND r.generation=s.generation AND r.slot=s.slot JOIN v3_payloads p ON p.id=r.id ORDER BY r.slot"))?;
  let mut rows=db(s.query([]))?;let mut jobs=vec![];
  while let Some(row)=db(rows.next())?{
   let id:String=db(row.get(0))?;let fp:String=db(row.get(1))?;let payload:String=db(row.get(6))?;
   let request:V3Request=serde_json::from_str(&payload).map_err(|_|"CORRUPT_PAYLOAD")?;
   if request.id!=id||digest(payload.as_bytes())!=fp{return Err("CORRUPT_PAYLOAD_FINGERPRINT".into())}
   let plan=ExecutionPlan{lane:lane_from(db(row.get(7))?)?,resources:serde_json::from_str(&db(row.get::<_,String>(8))?).map_err(|_|"CORRUPT_RESOURCES")?,estimated_mem_kib:db(row.get(9))?};
   if !plan_valid(&plan){return Err("CORRUPT_PLAN".into())}
   jobs.push(Job{request,payload,fp,slot:db(row.get(2))?,generation:db(row.get(3))?,state:db(row.get(4))?,receipt:db(row.get(5))?,published:db(row.get::<_,i64>(10))?!=0,plan});
  }
  let count:i64=db(self.c.query_row("SELECT count(*) FROM slots WHERE request_id IS NOT NULL",[],|r|r.get(0)))?;
  if jobs.len()>4||count!=jobs.len() as i64||jobs.iter().any(|j|!(1..=4).contains(&j.slot)){return Err("SLOT_LIMIT_INTEGRITY".into())}Ok(jobs)
 }
 fn claim(&mut self,j:&Job,_t:i64)->Res<bool>{
  let tx=db(self.c.transaction_with_behavior(TransactionBehavior::Immediate))?;
  let t=now()?;
  if db(tx.execute("UPDATE v3_control SET floor=?1 WHERE singleton=1 AND floor<=?1",[t]))?!=1{return Err("CLOCK_ROLLBACK_HOLD".into())}
  if !j.request.active(t){return Ok(false)}
  let n=db(tx.execute("UPDATE requests SET state='running' WHERE id=?1 AND fingerprint=?2 AND generation=?3 AND state='queued' AND EXISTS(SELECT 1 FROM slots WHERE request_id=?1 AND generation=?3)",params![j.request.id,j.fp,j.generation]))?;
  db(tx.commit())?;Ok(n==1)
 }
 fn uncertain(&mut self,j:&Job)->Res<()>{db(self.c.execute("UPDATE requests SET state='uncertain' WHERE id=?1 AND generation=?2 AND state IN('queued','running')",params![j.request.id,j.generation]))?;Ok(())}
 fn terminal(&mut self,j:&Job,body:&str)->Res<()>{
  check_receipt(j,body)?;
  let n=db(self.c.execute("UPDATE requests SET state='complete',receipt=?3 WHERE id=?1 AND generation=?2 AND state IN('queued','running','uncertain')",params![j.request.id,j.generation,body]))?;
  if n!=1{
   let old:Option<String>=db(self.c.query_row("SELECT receipt FROM requests WHERE id=?1 AND generation=?2 AND state='complete'",params![j.request.id,j.generation],|r|r.get(0)).optional())?;
   if old.as_deref()!=Some(body){return Err("TERMINAL_CONFLICT_HOLD".into())}
  }Ok(())
 }
 fn binding(&self,j:&Job)->Res<(u64,String)>{
  let (remote,body):(i64,String)=db(self.c.query_row("SELECT b.remote,b.prior_body FROM v3_bindings b JOIN slots s ON s.slot=b.slot WHERE b.slot=?1 AND s.request_id=?2 AND s.generation=?3",params![j.slot,j.request.id,j.generation],|r|Ok((r.get(0)?,r.get(1)?))))?;
  Ok((u64::try_from(remote).map_err(|_|"CORRUPT_SLOT")?,body))
 }
 fn mark_published(&mut self,j:&Job,body:&str)->Res<()>{
  if db(self.c.execute("UPDATE v3_payloads SET published=1 WHERE id=?1 AND EXISTS(SELECT 1 FROM requests r JOIN slots s ON s.request_id=r.id AND s.generation=r.generation WHERE r.id=?1 AND r.generation=?2 AND r.state='complete' AND r.receipt=?3)",params![j.request.id,j.generation,body]))?!=1{return Err("PUBLICATION_STATE_CONFLICT".into())}Ok(())
 }
 fn acknowledge(&mut self,j:&Job,body:&str)->Res<bool>{
  check_receipt(j,body)?;
  let tx=db(self.c.transaction_with_behavior(TransactionBehavior::Immediate))?;
  let n=db(tx.execute("UPDATE slots SET request_id=NULL WHERE slot=?1 AND generation=?2 AND request_id=?3 AND EXISTS(SELECT 1 FROM requests r JOIN v3_payloads p ON p.id=r.id WHERE r.id=?3 AND r.generation=?2 AND r.state='complete' AND r.receipt=?4 AND p.published=1)",params![j.slot,j.generation,j.request.id,body]))?;
  if n==1{db(tx.execute("UPDATE v3_bindings SET prior_body=?1 WHERE slot=?2",params![body,j.slot]))?;}
  db(tx.commit())?;Ok(n==1)
 }
}
fn check_receipt(j:&Job,b:&str)->Res<()>{
 if b.len()>MAX_RECEIPT{return Err("RECEIPT_BOUND_REFUSED".into())}
 let v:Value=serde_json::from_str(b.strip_prefix(RECEIPT).ok_or("RECEIPT_MARKER_REFUSED")?).map_err(|_|"RECEIPT_FORMAT_REFUSED")?;
 if v.get("session").and_then(Value::as_str)!=Some(j.request.session.as_str())||v.get("id").and_then(Value::as_str)!=Some(j.request.id.as_str())||v.get("fingerprint").and_then(Value::as_str)!=Some(j.fp.as_str())||v.get("slot").and_then(Value::as_i64)!=Some(j.slot)||v.get("generation").and_then(Value::as_i64)!=Some(j.generation)||!matches!(v.get("status").and_then(Value::as_str),Some("verified"|"rejected"|"retired_uncertain")){
  return Err("RECEIPT_IDENTITY_MISMATCH".into())
 }
 if v["status"]=="retired_uncertain"{let r=&v["result"];if j.request.action["kind"]!="registered_encrypted"||j.request.action["operation"]!="submit"||r["classification"]!="outer_transport_retired_unknown"||r["inner_plaintext_binding"]!="unverified"||r["outcome_unknown"]!=true||r["execution_confirmed"]!=false||r["transport_attempted"]!=true||r["replay_performed"]!=false||["evidence_sha256","signed_witness_sha256","owner_review_sha256"].iter().any(|k|r[*k].as_str().is_none_or(|s|!hex64(s))){return Err("UNKNOWN_RETIREMENT_RECEIPT_REFUSED".into())}}
 Ok(())
}
fn receipt(j:&Job,status:&str,result:Value)->Res<String>{
 let b=format!("{RECEIPT}{}",json!({"session":j.request.session,"id":j.request.id,"fingerprint":j.fp,"slot":j.slot,"generation":j.generation,"status":status,"result":result}));
 check_receipt(j,&b)?;Ok(b)
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Ack{version:u8,session:String,id:String,slot:i64,generation:i64,fingerprint:String,receipt_sha256:String}
impl Ack{
 fn matches(raw:&str,j:&Job,body:&str)->bool{
  if raw.len()>1024{return false}
  let Ok(a)=serde_json::from_str::<Ack>(raw)else{return false};
  a.version==3&&a.session==j.request.session&&a.id==j.request.id&&a.slot==j.slot&&a.generation==j.generation
   &&hex64(&a.fingerprint)&&hex64(&a.receipt_sha256)&&a.fingerprint==j.fp&&a.receipt_sha256==digest(body.as_bytes())
 }
}
#[derive(Clone,Deserialize)]
struct User{id:u64}
#[derive(Clone,Deserialize)]
struct Comment{id:u64,body:String,user:User,issue_url:String}
struct Page{etag:Option<String>,next:bool,comments:Vec<Comment>}
struct Http{agent:ureq::Agent,token:String,issue:u64,pages:BTreeMap<u32,Page>,delay:u64}
enum ApiError{Retry(u64),Fatal}
type Api<T>=Result<T,ApiError>;
impl Http{
 fn new(token:String,issue:u64)->Res<Self>{
  if token.is_empty()||token.len()>4096||token.bytes().any(|b|b.is_ascii_control())||issue==0{return Err("GITHUB_CONFIG_REFUSED".into())}
  Ok(Self{agent:ureq::AgentBuilder::new().https_only(true).try_proxy_from_env(false).redirects(0).timeout_connect(Duration::from_secs(5)).timeout_read(Duration::from_secs(10)).timeout_write(Duration::from_secs(10)).timeout(Duration::from_secs(20)).build(),token,issue,pages:BTreeMap::new(),delay:1})
 }
 fn request(&self,method:&str,url:&str)->ureq::Request{self.agent.request(method,url).set("Authorization",&format!("Bearer {}",self.token)).set("Accept","application/vnd.github+json").set("User-Agent","Eclipse-Rust-V3").set("X-GitHub-Api-Version","2022-11-28")}
 fn status(e:ureq::Error)->ApiError{
  match e{
   ureq::Error::Status(code,response) if code==429||(code==403&&(response.header("X-RateLimit-Remaining")==Some("0")||response.header("Retry-After").is_some()))=>{
    let delay=response.header("Retry-After").and_then(|v|v.parse::<u64>().ok()).or_else(||response.header("X-RateLimit-Reset").and_then(|v|v.parse::<i64>().ok()).and_then(|reset|now().ok().map(|t|reset.saturating_sub(t).max(1) as u64))).unwrap_or(60);
    // Respect advertised reset, with a safety floor; no busy looping.
    ApiError::Retry(delay.max(1).min(86_400))
   },
   ureq::Error::Status(code,_) if (500..=599).contains(&code)=>ApiError::Retry(5),
   ureq::Error::Transport(_)=>ApiError::Retry(5),_=>ApiError::Fatal
  }
 }
 fn decode<T:serde::de::DeserializeOwned>(r:ureq::Response,cap:usize)->Api<T>{
  if r.header("Content-Length").and_then(|v|v.parse::<usize>().ok()).is_some_and(|n|n>cap){return Err(ApiError::Fatal)}
  let mut bytes=Vec::new();r.into_reader().take((cap+1) as u64).read_to_end(&mut bytes).map_err(|_|ApiError::Retry(5))?;
  if bytes.len()>cap{return Err(ApiError::Fatal)}serde_json::from_slice(&bytes).map_err(|_|ApiError::Fatal)
 }
 fn poll(&mut self,owner:u64,stop:&AtomicBool)->Api<Vec<Comment>>{
  let mut out=Vec::new();let mut seen=BTreeSet::new();let mut total=0usize;
  for page in 1..=MAX_PAGES{
   if stop.load(Ordering::Relaxed){return Err(ApiError::Retry(1))}
   let url=format!("{API}/issues/{}/comments?per_page=100&page={page}",self.issue);
   let mut req=self.request("GET",&url);
   // Revalidate every cached page. Always fetch the last known page
   // unconditionally, since a new page may have appeared.
   if let Some(tag)=self.pages.get(&page).filter(|p|p.next).and_then(|p|p.etag.as_ref()){req=req.set("If-None-Match",tag)}
   let response=match req.call(){Ok(r)=>r,Err(ureq::Error::Status(304,r))=>r,Err(e)=>return Err(Self::status(e))};
   if response.status()==304{
    if !self.pages.contains_key(&page){return Err(ApiError::Fatal)}
   }else if response.status()==200{
    let next=response.header("Link").is_some_and(|v|v.contains("rel=\"next\""));
    let etag=response.header("ETag").filter(|v|v.len()<=256&&!v.bytes().any(|b|b.is_ascii_control())).map(str::to_string);
    let mut comments:Vec<Comment>=Self::decode(response,MAX_PAGE)?;
    if comments.iter().any(|c|c.issue_url!=format!("{API}/issues/{}",self.issue)){return Err(ApiError::Fatal)}
    // Store only relevant owner markers, not unrelated private comments.
    comments.retain(|c|c.user.id==owner&&(c.body.starts_with(REQUEST)||c.body.starts_with(ACK))&&c.body.len()<=MAX_REQUEST+128);
    self.pages.insert(page,Page{etag,next,comments});
   }else{return Err(ApiError::Fatal)}
   let p=self.pages.get(&page).ok_or(ApiError::Fatal)?;
   let next=p.next;let comments=p.comments.clone();
   for c in &comments{
    // Pagination can shift during concurrent user writes. Refuse a
    // conflicted scan instead of dispatching a partial/ambiguous set.
    if !seen.insert(c.id){self.pages.clear();return Err(ApiError::Retry(1))}
    total=total.checked_add(c.body.len()).ok_or(ApiError::Fatal)?;
    if total>16*1024*1024{return Err(ApiError::Fatal)}
    out.push(c.clone());
   }
   if !next{self.pages.retain(|n,_|*n<=page);return Ok(out)}
  }
  // No partial page is admitted. Owner can close/archive old issue and
  // explicitly bind a reviewed successor when repository history is huge.
  Err(ApiError::Fatal)
 }
 fn get(&self,id:u64)->Api<Comment>{
  let url=format!("{API}/issues/comments/{id}");let r=self.request("GET",&url).call().map_err(Self::status)?;
  if r.status()!=200{return Err(ApiError::Fatal)}
  let c:Comment=Self::decode(r,MAX_PAGE)?;if c.id!=id||c.issue_url!=format!("{API}/issues/{}",self.issue){return Err(ApiError::Fatal)}Ok(c)
 }
 fn publish(&self,id:u64,owner:u64,prior:&str,body:&str)->Api<()>{
  let current=self.get(id)?;if current.user.id!=owner{return Err(ApiError::Fatal)}
  if current.body==body{return Ok(())}
  if current.body!=prior{return Err(ApiError::Fatal)}
  let url=format!("{API}/issues/comments/{id}");
  // GitHub PATCH is not assumed to have an external CAS guarantee.
  // One local worker owns the slots; no remote editor may write receipts.
  let response=self.request("PATCH",&url).send_json(json!({"body":body}));
  let failure=match response{
   Ok(r) if r.status()==200=>None,Ok(_)=>Some(ApiError::Fatal),Err(e)=>Some(Self::status(e)),
  };
  // Exact read-back is required after any outcome, including a disconnect.
  let after=self.get(id)?;
  if after.user.id!=owner{return Err(ApiError::Fatal)}
  if after.body==body{return Ok(())}
  if after.body==prior{return Err(match failure{Some(ApiError::Retry(d))=>ApiError::Retry(d),_=>ApiError::Fatal})}
  Err(ApiError::Fatal)
 }
}
struct HeldLock(File);
impl HeldLock{
 fn acquire(p:&Path)->Res<Self>{
  if !p.is_absolute(){return Err("LOCK_PATH_REFUSED".into())}
  let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"LOCK_OPEN_REFUSED")?;
  let a=f.metadata().map_err(|_|"LOCK_METADATA_REFUSED")?;
  let b=fs::symlink_metadata(p).map_err(|_|"LOCK_PATH_REFUSED")?;
  if !a.is_file()||!b.is_file()||a.dev()!=b.dev()||a.ino()!=b.ino()||a.mode()&0o022!=0{return Err("LOCK_IDENTITY_REFUSED".into())}
  use std::os::fd::AsRawFd;
  if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("EXISTING_WORKER_LOCKED".into())}
  let b=fs::symlink_metadata(p).map_err(|_|"LOCK_PATH_REFUSED")?;
  if !b.is_file()||a.dev()!=b.dev()||a.ino()!=b.ino(){return Err("LOCK_REPLACED".into())}Ok(Self(f))
 }
}
impl Drop for HeldLock{fn drop(&mut self){use std::os::fd::AsRawFd;unsafe{libc::flock(self.0.as_raw_fd(),libc::LOCK_UN)};}}
fn resource_sample()->Res<ResourceSample>{
 let mem=fs::read_to_string("/proc/meminfo").map_err(|_|"RESOURCE_SAMPLE_UNAVAILABLE")?;
 let available=mem.lines().find_map(|l|l.strip_prefix("MemAvailable:").and_then(|r|r.split_whitespace().next()).and_then(|v|v.parse::<i64>().ok())).ok_or("RESOURCE_SAMPLE_UNAVAILABLE")?;
 let load=fs::read_to_string("/proc/loadavg").map_err(|_|"RESOURCE_SAMPLE_UNAVAILABLE")?;
 let load:f64=load.split_whitespace().next().ok_or("RESOURCE_SAMPLE_UNAVAILABLE")?.parse().map_err(|_|"RESOURCE_SAMPLE_UNAVAILABLE")?;
 if !load.is_finite()||load<0.0||available<0{return Err("RESOURCE_SAMPLE_INVALID".into())}
 let cores=thread::available_parallelism().map_err(|_|"RESOURCE_SAMPLE_UNAVAILABLE")?.get();
 Ok(ResourceSample{available_kib:(available-64*1024).max(0),cpu_load_per_cpu_milli:((load/cores as f64)*1000.0).min(i64::MAX as f64) as i64})
}
fn legacy_open(cfg:&BrokerConfig)->Res<Connection>{
 let meta=fs::symlink_metadata(&cfg.legacy_db).map_err(|_|"LEGACY_DB_UNAVAILABLE")?;
 if !meta.is_file()||meta.mode()&0o022!=0{return Err("LEGACY_DB_REFUSED".into())}
 let c=db(Connection::open_with_flags(&cfg.legacy_db,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
 db(c.busy_timeout(Duration::from_secs(3)))?;
 let _:i64=db(c.query_row("SELECT count(*) FROM executions",[],|r|r.get(0)))?;
 Ok(c)
}
fn legacy_has(c:&Connection,id:&str)->Res<bool>{
 db(c.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE id=?1)",[id],|r|r.get(0)))
}
fn verify_live_slots(cfg:&BrokerConfig,http:&Http,j:&Journal)->Api<()>{
 for i in 0..4{
  let slot=(i+1) as i64;
  let (prior,body):(String,Option<String>)=j.c.query_row("SELECT b.prior_body,r.receipt FROM v3_bindings b JOIN slots s ON s.slot=b.slot LEFT JOIN requests r ON r.id=s.request_id AND r.generation=s.generation WHERE b.slot=?1",[slot],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|ApiError::Fatal)?;
  let c=http.get(cfg.slots[i])?;
  if c.user.id!=cfg.owner_id||(c.body!=prior&&body.as_deref()!=Some(c.body.as_str())){return Err(ApiError::Fatal)}
 }Ok(())
}
/// Owner local, no writes to GitHub or SQLite; the old service may still run.
pub fn preflight(cfg:&BrokerConfig,token:String)->Res<()>{
 cfg.validate()?;let _=legacy_open(cfg)?;
 let meta=fs::symlink_metadata(&cfg.worker_lock).map_err(|_|"LEGACY_WORKER_LOCK_UNAVAILABLE")?;
 if !meta.is_file()||meta.mode()&0o022!=0{return Err("LEGACY_WORKER_LOCK_REFUSED".into())}
 let http=Http::new(token,cfg.issue)?;
 if cfg.journal.exists(){
  // Repeated installs may read a previously initialized V3 journal,
  // but must not change it. Use only the immutable owner identity and
  // exact saved prior/receipt state for this preflight.
  let c=db(Connection::open_with_flags(&cfg.journal,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
  let owner:String=db(c.query_row("SELECT identity FROM v3_control WHERE singleton=1",[],|r|r.get(0)))?;
  if owner!=serde_json::to_string(cfg).map_err(|_|"CONFIG_SERIALIZE_REFUSED")?{return Err("V3_BOUND_CONFIG_CHANGED".into())}
  let j=Journal{c};verify_live_slots(cfg,&http,&j).map_err(|_|"PREFLIGHT_SLOT_READBACK_REFUSED")?;
 }else{
  for i in 0..4{let remote=http.get(cfg.slots[i]).map_err(|_|"PREFLIGHT_SLOT_UNAVAILABLE")?;
   if remote.user.id!=cfg.owner_id||remote.body!=cfg.empty((i+1) as i64){return Err("PREFLIGHT_SLOT_NOT_EXACT_EMPTY".into())}}
 }
 println!("V3_PREFLIGHT_PASS");Ok(())
}
/// No rollback while any admitted V3 request or uncertain receipt is held.
/// Called after the managed V3 worker has stopped, under its shared lock.
pub fn rollback_check(cfg:&BrokerConfig)->Res<()>{
 cfg.validate()?;let m=fs::symlink_metadata(&cfg.worker_lock).map_err(|_|"LEGACY_WORKER_LOCK_UNAVAILABLE")?;
 if !m.is_file(){return Err("LEGACY_WORKER_LOCK_REFUSED".into())}
 match (cfg.journal.exists(),cfg.scheduler.exists()){
  (false,false)=>{println!("V3_ROLLBACK_SAFE");return Ok(())},
  (true,true)=>(),
  _=>return Err("V3_PARTIAL_DB_CREATION_HOLD".into())
 }
 let c=db(Connection::open_with_flags(&cfg.journal,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
 let pending:i64=db(c.query_row("SELECT count(*) FROM slots WHERE request_id IS NOT NULL",[],|r|r.get(0)))?;
 if pending!=0{return Err("V3_PENDING_OR_UNCERTAIN_RECEIPT_HOLD".into())}
 if cfg.scheduler.exists(){
  let s=db(Connection::open_with_flags(&cfg.scheduler,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
  let r:i64=db(s.query_row("SELECT count(*) FROM reservations",[],|r|r.get(0)))?;
  let active:i64=db(s.query_row("SELECT count(*) FROM tasks WHERE objective=?1 AND status IN('RUNNING','QUEUED','BLOCKED')",[&cfg.session],|r|r.get(0)))?;
  if r!=0||active!=0{return Err("V3_SCHEDULER_RESERVATION_HELD".into())}
 }
 println!("V3_ROLLBACK_SAFE");Ok(())
}
fn scheduler_open(cfg:&BrokerConfig)->Res<Scheduler>{
 if cfg.scheduler.exists(){db(Scheduler::reopen(&cfg.scheduler))}else{db(Scheduler::create(&cfg.scheduler,WORKERS as i64))}
}
fn caps<'a>(jobs:&'a [Job])->Vec<Capability<'a>>{
 jobs.iter().map(|j|Capability{name:&j.request.id,lane:j.plan.lane,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:j.plan.estimated_mem_kib}).collect()
}
fn enqueue(s:&mut Scheduler,cfg:&BrokerConfig,j:&Job,t:i64)->Res<()>{
 let resources:Vec<_>=j.plan.resources.iter().map(String::as_str).collect();
 let a=db(s.enqueue(TaskInput{objective:&cfg.session,id:&j.request.id,fingerprint:&j.fp,payload:&j.payload,lane:j.plan.lane,capability:&j.request.id,dependencies:&[],resources:&resources,priority:0,retry_allowed:false,max_attempts:1,now:t}))?;
 if a==scheduler::Admission::Conflict{return Err("SCHEDULER_ID_CONFLICT".into())}Ok(())
}
fn reconcile<E:Executor>(cfg:&BrokerConfig,s:&mut Scheduler,journal:&mut Journal,exec:&E,t:i64,startup:bool)->Res<()>{
 let jobs=journal.jobs()?;let registry=caps(&jobs);
 db(s.recover_expired_for_objective(&cfg.session,t,&registry))?;
 for j in jobs.iter(){
  if j.state=="complete"{continue}
  let status=db(s.status(&cfg.session,&j.request.id))?;
  if let Some((kind,body))=db(s.terminal_receipt(&cfg.session,&j.request.id))?{
   if matches!(kind.as_str(),"VERIFIED"|"FAILED"){
    if let Some(body)=body{journal.terminal(j,&body)?;continue}
   }
   if kind=="BLOCKED"{
    // Only an independent exact execution-engine receipt may lift a hold.
    if let Some(outcome)=exec.recover(&j.request){
     let (verified,result)=match outcome{ExecutionOutcome::Verified(v)=>(true,v),ExecutionOutcome::Rejected(v)=>(false,v),ExecutionOutcome::Uncertain=>{journal.uncertain(j)?;continue}};
     let b=receipt(j,if verified{"verified"}else{"rejected"},result)?;
     let holds=db(s.held_receipt_candidates(&cfg.session))?;
     if let Some((_,attempt,_))=holds.iter().find(|(id,_,p)|id==&j.request.id&&p==&j.payload){
      if db(s.reconcile_exact_terminal(&cfg.session,&j.request.id,*attempt,&j.payload,t,verified,&b))?{journal.terminal(j,&b)?;continue}
     }
    }
    journal.uncertain(j)?;continue
   }
   if kind=="CANCELLED"&&j.state=="queued"{
    journal.terminal(j,&receipt(j,"rejected",json!({"reason":"cancelled_before_execution"}))?)?;continue
   }
   journal.uncertain(j)?;continue
  }
  // Restart after a prior scheduler claim: never start this logical job
  // again. Expiry recovery will conservatively hold its reservation.
  if j.state=="running"||(startup&&status.as_deref()==Some("RUNNING")){journal.uncertain(j)?;continue}
  if j.state=="uncertain"{continue}
  if !j.request.active(t)||!exec.authorize(&j.request,t).is_some_and(|p|same_plan(&p,&j.plan)){
   if status.as_deref()==Some("QUEUED"){if !db(s.cancel_queued(&cfg.session,&j.request.id,t))?{journal.uncertain(j)?;continue}}
   else if status.is_some(){journal.uncertain(j)?;continue}
   journal.terminal(j,&receipt(j,"rejected",json!({"reason":"expired_or_authority_changed_before_execution"}))?)?;continue
  }
  enqueue(s,cfg,j,t)?;
 }Ok(())
}

#[derive(Debug,PartialEq,Eq)]enum TransportGate{NotRequired,Deadline(i64),Rejected(&'static str)}
fn first_transport_clock(j:&mut Journal)->Res<i64>{
 let tx=db(j.c.transaction_with_behavior(TransactionBehavior::Immediate))?;
 let t=now()?;
 if db(tx.execute("UPDATE v3_control SET floor=?1 WHERE singleton=1 AND floor<=?1",[t]))?!=1{return Err("CLOCK_ROLLBACK_HOLD".into())}
 db(tx.commit())?;Ok(t)
}
fn before_first_transport<E:Executor>(j:&Journal,job:&Job,exec:&E,t:i64)->Res<TransportGate>{
 let a=&job.request.action;
 if a["kind"]!="registered_encrypted"||!matches!(a["operation"].as_str(),Some("submit"|"status")){return Ok(TransportGate::NotRequired)}
 let Some(sid)=a["message"]["session_id"].as_str().filter(|x|hex64(x))else{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))};
 // Search exact retained completed hello, across receipt slots. Bound result
 // count; do not infer identity from a substring or a ciphertext.
 let mut q=db(j.c.prepare("SELECT p.payload,r.fingerprint,r.receipt,r.slot,r.generation,r.id FROM requests r JOIN v3_payloads p ON p.id=r.id WHERE r.state='complete' AND p.published=1 AND r.receipt IS NOT NULL AND json_extract(p.payload,'$.action.operation')='hello' AND json_extract(substr(r.receipt,?1),'$.result.response.session_id')=?2 LIMIT 2"))?;
 let rows=db(q.query_map(params![(RECEIPT.len()+1)as i64,sid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?))))?;
 let data=db(rows.collect::<rusqlite::Result<Vec<_>>>())?;
 if data.len()!=1{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))}
 let (payload,fp,body,slot,generation,id)=&data[0];
 let Ok(h)=serde_json::from_str::<V3Request>(payload)else{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))};
 let Some(v)=body.strip_prefix(RECEIPT).and_then(|x|serde_json::from_str::<Value>(x).ok())else{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))};
 if &h.id!=id||h.encoded()?!=*payload||digest(payload.as_bytes())!=*fp||v["id"]!=*id||v["session"]!=h.session||v["slot"]!=*slot||v["generation"]!=*generation||v["fingerprint"]!=*fp||v["status"]!="verified"||v["result"]["carrier"]!="registered_encrypted"||v["result"]["operation"]!="hello"||v["result"]["execution_confirmed"]!=false{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))}
 let Some(expiry)=exec.transport_deadline(&job.request,&h,&v["result"]["response"])else{return Ok(TransportGate::Rejected("session_challenge_unverified_before_transport"))};
 if expiry<=t{Ok(TransportGate::Rejected("session_expired_before_transport"))}else{Ok(TransportGate::Deadline(expiry))}
}

fn worker<E:Executor>(cfg:&BrokerConfig,job:&Job,lease:&Lease,exec:&E)->Res<()>{
 let mut j=Journal::open(cfg)?;let mut s=scheduler_open(cfg)?;
 let registry=caps(std::slice::from_ref(job));let t=now()?;
 if !job.request.active(t)||!exec.authorize(&job.request,t).is_some_and(|p|same_plan(&p,&job.plan)){
  let b=receipt(job,"rejected",json!({"reason":"expired_or_authority_changed_before_execution"}))?;
  if db(s.complete(lease,t,Completion::Failed,&b,&registry))?{j.terminal(job,&b)?}else{j.uncertain(job)?}return Ok(())
 }
 if !j.claim(job,t)?{j.uncertain(job)?;return Err("CLAIM_REFUSED_HOLD".into())}
 let t=now()?;
 // Check once again at actual dispatch. Executor independently enforces
 // exact local approval and its own deadline immediately before effects.
 let outcome=if !job.request.active(t)||!exec.authorize(&job.request,t).is_some_and(|p|same_plan(&p,&job.plan)){
  ExecutionOutcome::Rejected(json!({"reason":"expired_or_authority_changed_before_execution"}))
 }else{
  let t=first_transport_clock(&mut j)?;
  match before_first_transport(&j,job,exec,t)?{
   TransportGate::Rejected(reason)=>ExecutionOutcome::Rejected(json!({"reason":reason,"transport_attempted":false,"execution_confirmed":false})),
   gate=>{let deadline=if let TransportGate::Deadline(v)=gate{Some(v)}else{None};std::panic::catch_unwind(std::panic::AssertUnwindSafe(||exec.execute_bound(&job.request,t,deadline))).unwrap_or(ExecutionOutcome::Uncertain)}
  }
 };
 let (completion,b)=match outcome{
  ExecutionOutcome::Verified(v)=>(Completion::Verified,receipt(job,"verified",v)),
  ExecutionOutcome::Rejected(v)=>(Completion::Failed,receipt(job,"rejected",v)),
  ExecutionOutcome::Uncertain=>(Completion::Uncertain,Err("UNCERTAIN_EXECUTION".into()))
 };
 let t=now()?;
 if let Ok(b)=b{
  // Scheduler terminal receipt commits FIRST, then the slot view.
  // Startup repairs a missing slot receipt from this exact durable copy.
  if db(s.complete(lease,t,completion,&b,&registry))?{j.terminal(job,&b)?}else{j.uncertain(job)?}
 }else{
  let _=db(s.complete(lease,t,Completion::Uncertain,"",&registry))?;
  j.uncertain(job)?;
 }Ok(())
}
fn dispatch_wave<E:Executor>(cfg:&BrokerConfig,s:&mut Scheduler,j:&mut Journal,exec:&E,stop:&AtomicBool)->Res<usize>{
 dispatch_wave_with_metrics(cfg,s,j,exec,stop,resource_sample()?)
}
fn dispatch_wave_with_metrics<E:Executor>(cfg:&BrokerConfig,s:&mut Scheduler,j:&mut Journal,exec:&E,stop:&AtomicBool,metrics:ResourceSample)->Res<usize>{
 let pending:Vec<_>=j.jobs()?.into_iter().filter(|j|j.state=="queued").collect();
 let registry=caps(&pending);let mut leases=vec![];
 for n in 0..WORKERS{
  if stop.load(Ordering::Relaxed){break}
  let t=now()?;j.clock(t)?;
  let name=format!("github-v3-{}-{n}",std::process::id());
  let d=db(s.claim_for_objective(&cfg.session,&name,t,EXECUTION_LEASE,metrics,&registry))?;
  let Some(lease)=d.lease else{break};
  let Some(job)=pending.iter().find(|j|j.request.id==lease.id&&j.payload==lease.payload)else{return Err("SCHEDULER_LEASE_IDENTITY_REFUSED".into())};
  leases.push((job.clone(),lease));
 }
 let count=leases.len();
 thread::scope(|scope|{
  let handles:Vec<_>=leases.iter().map(|(job,lease)|scope.spawn(move||worker(cfg,job,lease,exec))).collect();
  for h in handles{match h.join(){Ok(Ok(()))=>(),_=>return Err("WORKER_UNCERTAIN_HOLD".to_string())}}
  Ok(())
 })?;Ok(count)
}
fn wait(stop:&AtomicBool,seconds:u64){for _ in 0..seconds.saturating_mul(4){if stop.load(Ordering::Relaxed){break}thread::sleep(Duration::from_millis(250))}}
fn publish_and_ack(cfg:&BrokerConfig,http:&Http,j:&mut Journal,comments:&[Comment],stop:&AtomicBool)->Result<bool,ApiError>{
 let mut changed=false;
 for job in j.jobs().map_err(|_|ApiError::Fatal)?{
  if stop.load(Ordering::Relaxed){break}
  let Some(body)=job.receipt.as_deref().filter(|_|job.state=="complete")else{continue};
  check_receipt(&job,body).map_err(|_|ApiError::Fatal)?;
  let (remote,prior)=j.binding(&job).map_err(|_|ApiError::Fatal)?;
  if !(1..=4).contains(&job.slot)||remote!=cfg.slots[(job.slot-1) as usize]{return Err(ApiError::Fatal)}
  if !job.published{http.publish(remote,cfg.owner_id,&prior,body)?;j.mark_published(&job,body).map_err(|_|ApiError::Fatal)?;changed=true}
  let ack=comments.iter().any(|c|c.user.id==cfg.owner_id&&c.body.strip_prefix(ACK).is_some_and(|r|Ack::matches(r,&job,body)));
  if ack{
   let observed=http.get(remote)?;
   if observed.user.id!=cfg.owner_id||observed.body!=body{return Err(ApiError::Fatal)}
   changed|=j.acknowledge(&job,body).map_err(|_|ApiError::Fatal)?;
  }
 }Ok(changed)
}
/// Owner-local continuous worker. One shared legacy lock is held for every
/// thread's lifetime, and one additional exact journal lock prevents duplicate
/// V3 supervisors with different legacy-lock arguments.
pub fn serve<E:Executor>(cfg:BrokerConfig,token:String,exec:&E,stop:&AtomicBool)->Res<()>{
 cfg.validate()?;
 let _legacy=HeldLock::acquire(&cfg.worker_lock)?;
 let legacy=legacy_open(&cfg)?;
 let _own=HeldLock::acquire(&cfg.journal.with_extension("v3.lock"))?;
 let mut j=Journal::open(&cfg)?;let mut s=scheduler_open(&cfg)?;
 let t=now()?;j.clock(t)?;reconcile(&cfg,&mut s,&mut j,exec,t,true)?;
 let mut http=Http::new(token,cfg.issue)?;
 verify_live_slots(&cfg,&http,&j).map_err(|_|"STARTUP_SLOT_READBACK_REFUSED")?;
 let boot=std::env::var("ECLIPSE_V3_BOOT_TOKEN").map_err(|_|"BOOT_TOKEN_REQUIRED")?;
 if !hex64(&boot){return Err("BOOT_TOKEN_REFUSED".into())}
 println!("V3_WORKER_READY {boot}");
 while !stop.load(Ordering::Relaxed){
  let comments=match http.poll(cfg.owner_id,stop){
   Ok(c)=>c,Err(ApiError::Retry(delay))=>{http.delay=(http.delay*2).min(60);wait(stop,delay.max(http.delay));continue},
   Err(ApiError::Fatal)=>return Err("GITHUB_POLL_REFUSED_NO_PARTIAL_DISPATCH".into())
  };
  let mut active=match publish_and_ack(&cfg,&http,&mut j,&comments,stop){
   Ok(v)=>v,Err(ApiError::Retry(delay))=>{wait(stop,delay);continue},Err(ApiError::Fatal)=>return Err("RECEIPT_SLOT_CONFLICT_HOLD".into())
  };
  let t=now()?;j.clock(t)?;
  for comment in &comments{
   if stop.load(Ordering::Relaxed){break}
   let Some(raw)=comment.body.strip_prefix(REQUEST)else{continue};
   let Ok(r)=V3Request::parse(raw,&cfg.session,t)else{continue};
   let current=now()?;if !r.active(current){continue}
   if legacy_has(&legacy,&r.id)?{continue}
   let Some(plan)=exec.authorize(&r,current)else{continue};
   if !plan_valid(&plan){continue}
   match j.admit(&r,&plan,current)?{
    Insert::Inserted=>active=true,Insert::Duplicate=>(),Insert::Full=>break,Insert::Conflict=>return Err("REQUEST_ID_CONFLICT_HOLD".into())
   }
  }
  reconcile(&cfg,&mut s,&mut j,exec,now()?,false)?;
  if !stop.load(Ordering::Relaxed){active|=dispatch_wave(&cfg,&mut s,&mut j,exec,stop)?>0}
  match publish_and_ack(&cfg,&http,&mut j,&comments,stop){
   Ok(v)=>active|=v,Err(ApiError::Retry(delay))=>{wait(stop,delay);continue},Err(ApiError::Fatal)=>return Err("RECEIPT_SLOT_CONFLICT_HOLD".into())
  };
  http.delay=if active{1}else{(http.delay+1).min(15)};wait(stop,http.delay);
 }
 println!("V3_BROKER_STOPPED");Ok(())
}

/// Owner-local recovery for an expired *status-only signed hello*. No
/// network execution, no submit, no new grants. Terminal abandonment says
/// only that the client will not use the expired handshake response.
fn abandoned_status_receipt<E:Executor>(exec:&E,j:&Job,t:i64)->Res<String>{
 if j.state!="uncertain"||j.published||j.receipt.is_some()||j.plan.lane!=Lane::ReadOnly
  ||!j.plan.resources.is_empty()||j.request.active(t)||j.request.action["kind"]!="registered_encrypted"||j.request.action["operation"]!="hello"||j.request.action["message"]["operation"]!="status"||j.request.action["message"]["expires_at"].as_i64().is_none_or(|x|x>t)||!exec.expired_status_hello(&j.request,t)
  ||j.request.encoded()?!=j.payload||digest(j.payload.as_bytes())!=j.fp{return Err("NOT_EXACT_EXPIRED_STATUS_HELLO_HOLD".into())}
 receipt(j,"rejected",json!({"reason":"expired_status_handshake_abandoned","execution_confirmed":false,"hello_response_known":false,"replay_performed":false}))
}
pub fn abandon_expired_status_hello<E:Executor>(cfg:&BrokerConfig,token:String,exec:&E,id:&str,comment_id:u64)->Res<()>{
 use std::io::{BufRead,Write,IsTerminal};
 cfg.validate()?;if !valid_id(id)||comment_id==0{return Err("REQUEST_ID_REFUSED".into())}
 let _legacy=HeldLock::acquire(&cfg.worker_lock)?;
 let _own=HeldLock::acquire(&cfg.journal.with_extension("v3.lock"))?;
 if !cfg.journal.is_file()||!cfg.scheduler.is_file(){return Err("EXISTING_STATE_REQUIRED".into())}
 let mut j=Journal::open(cfg)?;let mut s=scheduler_open(cfg)?;
 let job=j.jobs()?.into_iter().find(|x|x.request.id==id).ok_or("EXACT_HELD_JOB_NOT_FOUND")?;
 let t=now()?;let body=abandoned_status_receipt(exec,&job,t)?;
 let candidates=db(s.held_receipt_candidates(&cfg.session))?;
 if !candidates.iter().any(|(i,a,p)|i==id&&*a==1&&p==&job.payload)
  ||db(s.terminal_receipt(&cfg.session,id))?!=Some(("BLOCKED".to_owned(),Some(String::new()))){return Err("SCHEDULER_HOLD_NOT_EXACT".into())}
 let http=Http::new(token,cfg.issue)?;
 let comment=http.get(comment_id).map_err(|_|"EXACT_OWNER_REQUEST_READBACK_REFUSED")?;
 if comment.user.id!=cfg.owner_id||comment.body!=format!("{REQUEST}{}",job.payload){return Err("REQUEST_COMMENT_CHANGED".into())}
 let (remote,prior)=j.binding(&job)?;
 if !(1..=4).contains(&job.slot)||remote!=cfg.slots[(job.slot-1) as usize]{return Err("SLOT_IDENTITY_REFUSED".into())}
 let marker=http.get(remote).map_err(|_|"SLOT_READBACK_REFUSED")?;
 if marker.user.id!=cfg.owner_id||marker.body!=prior{return Err("SLOT_PRIOR_PUBLICATION_MISMATCH".into())}
 let confirm=format!("ABANDON EXPIRED STATUS HELLO {}",job.fp);
 let tty=OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|"LOCAL_OWNER_TERMINAL_REQUIRED")?;
 if !tty.is_terminal(){return Err("LOCAL_OWNER_TERMINAL_REQUIRED".into())}
 let mut out=&tty;writeln!(out,"Expired status-only handshake, slot {}, generation {}, exact request {}. The prior hello response is unknown and will not be reused. No external command was authorized by this handshake. Record abandonment without replay; resume V3 to publish rejection and obtain exact ACK. Type {confirm} or Enter to cancel.",job.slot,job.generation,id).map_err(|_|"OWNER_REVIEW_REFUSED")?;
 out.flush().map_err(|_|"OWNER_REVIEW_REFUSED")?;
 let mut line=String::new();std::io::BufReader::new(&tty).take(180).read_line(&mut line).map_err(|_|"OWNER_REVIEW_REFUSED")?;
 if line.trim_matches([' ','\r','\n','\t'])!=confirm{return Err("CANCELLED_NO_CHANGE".into())}
 let t=now()?;if abandoned_status_receipt(exec,&job,t)?!=body{return Err("AUTHORITY_CHANGED".into())}
 let current=http.get(comment_id).map_err(|_|"REQUEST_RECHECK_REFUSED")?;
 let slot=http.get(remote).map_err(|_|"SLOT_RECHECK_REFUSED")?;
 if current.user.id!=cfg.owner_id||current.body!=comment.body||slot.user.id!=cfg.owner_id||slot.body!=prior{return Err("REVIEW_SNAPSHOT_CHANGED".into())}
 j.clock(t)?;
 if !db(s.abandon_expired_status_hello(&cfg.session,id,&job.payload,t,&body))?{return Err("EXPIRED_STATUS_HELLO_ABANDONMENT_REFUSED".into())}
 // Crash recovery already copies the exact scheduler FAILED receipt to
 // the journal. Normal publication and owner ACK free the slot.
 j.terminal(&job,&body)?;
 println!("V3_EXPIRED_STATUS_HELLO_ABANDONED; no replay; resume normal publication and ACK");
 Ok(())
}


fn status_readonly_journal(cfg:&BrokerConfig)->Res<Journal>{
 cfg.validate()?;let c=db(Connection::open_with_flags(&cfg.journal,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;db(c.busy_timeout(Duration::from_secs(3)))?;
 let identity:String=db(c.query_row("SELECT identity FROM v3_control WHERE singleton=1",[],|r|r.get(0)))?;
 if identity!=serde_json::to_string(cfg).map_err(|_|"CONFIG_SERIALIZE_REFUSED")?{return Err("V3_BOUND_CONFIG_CHANGED".into())}Ok(Journal{c})
}
fn exact_status_envelope_hold<E:Executor>(cfg:&BrokerConfig,j:&Journal,exec:&E,id:&str,t:i64)->Res<(Job,String,u64,String)>{
 let jobs=j.jobs()?;if jobs.len()!=1{return Err("ONLY_EXACT_HELD_STATUS_REQUIRED".into())}
 let job=jobs.into_iter().next().ok_or("EXACT_HELD_JOB_NOT_FOUND")?;
 if job.request.id!=id||job.state!="uncertain"||job.published||job.receipt.is_some()||job.plan.lane!=Lane::ReadOnly||!job.plan.resources.is_empty()||job.request.active(t)||job.request.action["kind"]!="registered_encrypted"||job.request.action["operation"]!="status"||job.request.encoded()?!=job.payload||digest(job.payload.as_bytes())!=job.fp{return Err("NOT_EXACT_EXPIRED_STATUS_ENVELOPE_HOLD".into())}
 let(remote,prior)=j.binding(&job)?;
 if !(1..=4).contains(&job.slot)||remote!=cfg.slots[(job.slot-1)as usize]{return Err("SLOT_IDENTITY_REFUSED".into())}
 let prior_value:Value=serde_json::from_str(prior.strip_prefix(RECEIPT).ok_or("PRIOR_HELLO_RECEIPT_REQUIRED")?).map_err(|_|"PRIOR_HELLO_RECEIPT_INVALID")?;
 let prior_id=prior_value["id"].as_str().ok_or("PRIOR_HELLO_ID_REQUIRED")?;
 let (payload,fp,slot,gen,receipt_body,published):(String,String,i64,i64,String,i64)=db(j.c.query_row("SELECT p.payload,r.fingerprint,r.slot,r.generation,r.receipt,p.published FROM requests r JOIN v3_payloads p ON p.id=r.id WHERE r.id=?1 AND r.state='complete'",[prior_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))))?;
 let hello:V3Request=serde_json::from_str(&payload).map_err(|_|"PRIOR_HELLO_PAYLOAD_INVALID")?;
 if hello.id!=prior_id||hello.session!=cfg.session||hello.encoded()?!=payload||digest(payload.as_bytes())!=fp||slot!=job.slot||gen.checked_add(1)!=Some(job.generation)||receipt_body!=prior||published!=1||prior_value["session"]!=cfg.session||prior_value["fingerprint"]!=fp||prior_value["slot"]!=slot||prior_value["generation"]!=gen||prior_value["status"]!="verified"||prior_value["result"]["carrier"]!="registered_encrypted"||prior_value["result"]["operation"]!="hello"||prior_value["result"]["execution_confirmed"]!=false{return Err("PRIOR_HELLO_BINDING_REFUSED".into())}
 if !exec.expired_status_envelope(&job.request,&hello,&prior_value["result"]["response"],t){return Err("SIGNED_STATUS_HELLO_PROOF_REFUSED".into())}
 let s=db(Connection::open_with_flags(&cfg.scheduler,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;db(s.busy_timeout(Duration::from_secs(3)))?;
 let count:i64=db(s.query_row("SELECT count(*) FROM tasks WHERE status IN('QUEUED','RUNNING','BLOCKED')",[],|r|r.get(0)))?;
 let reservations:i64=db(s.query_row("SELECT count(*) FROM reservations",[],|r|r.get(0)))?;
 let eligible:bool=db(s.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.attempt=1 AND t.attempts=1 AND t.max_attempts=1 AND t.payload=?3 AND r.state='HOLD' AND t.status='BLOCKED' AND t.retry=0 AND t.lane=0 AND r.lane=0 AND t.receipt='')",params![cfg.session,id,job.payload],|r|r.get(0)))?;
 if count!=1||reservations!=1||!eligible{return Err("SCHEDULER_EXACT_SOLE_HOLD_REFUSED".into())}
 let body=receipt(&job,"rejected",json!({"reason":"expired_status_envelope_abandoned","execution_confirmed":false,"status_response_known":false,"replay_performed":false}))?;
 Ok((job,body,remote,prior))
}
fn readback_status_hold(cfg:&BrokerConfig,http:&Http,job:&Job,remote:u64,prior:&str,comment_id:u64)->Res<()>{
 let c=http.get(comment_id).map_err(|_|"EXACT_OWNER_REQUEST_READBACK_REFUSED")?;
 let s=http.get(remote).map_err(|_|"SLOT_READBACK_REFUSED")?;
 if c.user.id!=cfg.owner_id||c.body!=format!("{REQUEST}{}",job.payload)||s.user.id!=cfg.owner_id||s.body!=prior{return Err("STATUS_REQUEST_OR_PRIOR_SLOT_CHANGED".into())}Ok(())
}
pub fn status_envelope_maintenance_preflight<E:Executor>(cfg:&BrokerConfig,token:String,exec:&E,id:&str,comment_id:u64)->Res<()>{
 if !valid_id(id)||comment_id==0{return Err("REQUEST_ID_REFUSED".into())}
 let j=status_readonly_journal(cfg)?;let(job,_body,remote,prior)=exact_status_envelope_hold(cfg,&j,exec,id,now()?)?;
 let http=Http::new(token,cfg.issue)?;readback_status_hold(cfg,&http,&job,remote,&prior,comment_id)?;
 println!("V3_STATUS_ENVELOPE_MAINTENANCE_PREFLIGHT_PASS");Ok(())
}
pub fn abandon_expired_status_envelope<E:Executor>(cfg:&BrokerConfig,token:String,exec:&E,id:&str,comment_id:u64)->Res<()>{
 use std::io::{BufRead,Write,IsTerminal};
 cfg.validate()?;if !valid_id(id)||comment_id==0{return Err("REQUEST_ID_REFUSED".into())}
 let _legacy=HeldLock::acquire(&cfg.worker_lock)?;let _own=HeldLock::acquire(&cfg.journal.with_extension("v3.lock"))?;
 let j=status_readonly_journal(cfg)?;let(job,body,remote,prior)=exact_status_envelope_hold(cfg,&j,exec,id,now()?)?;
 let http=Http::new(token,cfg.issue)?;readback_status_hold(cfg,&http,&job,remote,&prior,comment_id)?;
 let confirm=format!("ABANDON EXPIRED STATUS ENVELOPE {}",job.fp);
 let tty=OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|"LOCAL_OWNER_TERMINAL_REQUIRED")?;if !tty.is_terminal(){return Err("LOCAL_OWNER_TERMINAL_REQUIRED".into())}
 let mut out=&tty;writeln!(out,"Expired status-only envelope, slot {}, generation {}, exact request {}. Prior signed status challenge matches the opaque session; the status response is unknown. This abandons only the read-only transport request, not any underlying execution or receipt. No replay. Type {confirm} or Enter to cancel.",job.slot,job.generation,id).map_err(|_|"OWNER_REVIEW_REFUSED")?;
 out.flush().map_err(|_|"OWNER_REVIEW_REFUSED")?;
 let mut line=String::new();std::io::BufReader::new(&tty).take(180).read_line(&mut line).map_err(|_|"OWNER_REVIEW_REFUSED")?;
 if line.trim_matches([' ','\r','\n','\t'])!=confirm{return Err("CANCELLED_NO_CHANGE".into())}
 let t=now()?;let (again,body2,r2,p2)=exact_status_envelope_hold(cfg,&j,exec,id,t)?;
 if again.fp!=job.fp||again.generation!=job.generation||body2!=body||r2!=remote||p2!=prior{return Err("REVIEW_SNAPSHOT_CHANGED".into())}
 readback_status_hold(cfg,&http,&again,remote,&prior,comment_id)?;drop(j);
 let mut j=Journal::open(cfg)?;let mut s=scheduler_open(cfg)?;
 j.clock(t)?;
 if !db(s.abandon_expired_status_envelope(&cfg.session,id,&job.payload,t,&body))?{return Err("EXPIRED_STATUS_ENVELOPE_ABANDONMENT_REFUSED".into())}
 j.terminal(&job,&body)?;
 println!("V3_EXPIRED_STATUS_ENVELOPE_ABANDONED; no replay; resume normal publication and ACK");Ok(())
}



/// Read-only same-rights successor witness. Retain every exact uncertain
/// Delivery reservation, never make it available or requeue it. Caller
/// repeats under the existing exclusive legacy+V3 cutover guard.
pub fn renewal_retained_delivery_holds(cfg:&BrokerConfig)->Res<Value>{
 let j=status_readonly_journal(cfg)?;let jobs=j.jobs()?;
 let s=db(Connection::open_with_flags(&cfg.scheduler,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;db(s.busy_timeout(Duration::from_secs(3)))?;
 let active:i64=db(s.query_row("SELECT count(*) FROM tasks WHERE status IN('QUEUED','RUNNING')",[],|r|r.get(0)))?;
 let reservations:i64=db(s.query_row("SELECT count(*) FROM reservations",[],|r|r.get(0)))?;
 let blocked:i64=db(s.query_row("SELECT count(*) FROM tasks WHERE status='BLOCKED'",[],|r|r.get(0)))?;
 let inflight:i64=db(j.c.query_row("SELECT count(*) FROM requests WHERE state IN('queued','running')",[],|r|r.get(0)))?;
 if active!=0||inflight!=0||reservations!=jobs.len()as i64||blocked!=jobs.len()as i64{return Err("V3_RENEWAL_INFLIGHT_OR_UNACCOUNTED_HOLD".into())}
 let mut out=vec![];
 for job in jobs{
  if job.state!="uncertain"||job.published||job.receipt.is_some()||job.plan.lane!=Lane::Delivery||!job.plan.resources.is_empty()||job.request.action["kind"]!="registered_encrypted"||job.request.action["operation"]!="submit"||job.request.encoded()?!=job.payload||digest(job.payload.as_bytes())!=job.fp{return Err("V3_RENEWAL_UNSUPPORTED_OCCUPIED_SLOT".into())}
  let (task_state,attempt,lane,res_state,res_attempt,res_exp,empty,matching):(String,i64,i64,String,i64,i64,bool,bool)=db(s.query_row("SELECT t.status,t.attempts,t.lane,r.state,r.attempt,r.expires,t.receipt='',t.payload=?3 AND t.retry=0 AND t.max_attempts=1 AND r.lane=t.lane FROM tasks t JOIN reservations r ON t.objective=r.o AND t.id=r.id WHERE t.objective=?1 AND t.id=?2",params![cfg.session,job.request.id,job.payload],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))))?;
  if task_state!="BLOCKED"||attempt!=1||lane!=5||res_state!="HOLD"||res_attempt!=1||!empty||!matching{return Err("V3_RENEWAL_EXACT_DELIVERY_HOLD_REFUSED".into())}
  out.push(json!({"id":job.request.id,"fingerprint":job.fp,"slot":job.slot,"generation":job.generation,"request_state":job.state,"published":false,"receipt_present":false,"lane":lane,"task_status":task_state,"attempt":attempt,"reservation_state":res_state,"reservation_attempt":res_attempt,"reservation_expires":res_exp}));
 }
 Ok(Value::Array(out))
}

pub fn delivery_queue_status(cfg:&BrokerConfig)->Res<()>{
 let j=status_readonly_journal(cfg)?;let jobs=j.jobs()?;
 let queued=jobs.iter().filter(|j|j.plan.lane==Lane::Delivery&&j.state=="queued").count();
 let running=jobs.iter().filter(|j|j.plan.lane==Lane::Delivery&&j.state=="running").count();
 let uncertain=jobs.iter().filter(|j|j.plan.lane==Lane::Delivery&&j.state=="uncertain").count();
 let s=db(Connection::open_with_flags(&cfg.scheduler,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;db(s.busy_timeout(Duration::from_secs(3)))?;
 let held:i64=db(s.query_row("SELECT count(*) FROM reservations WHERE lane=5 AND state='HOLD'",[],|r|r.get(0)))?;
 let active:i64=db(s.query_row("SELECT count(*) FROM reservations WHERE lane=5 AND state='ACTIVE'",[],|r|r.get(0)))?;
 let status=if held>0{"DELIVERY_HOLD"}else if active>0{"DELIVERY_ACTIVE"}else if queued>0{"DELIVERY_QUEUED"}else{"DELIVERY_IDLE"};
 println!("V3_DELIVERY_QUEUE_STATUS state={status} queued={queued} running={running} uncertain={uncertain} active_reservations={active} held_reservations={held}"); Ok(())
}


#[path="github_v3_outer_retirement_model.rs"]
mod outer_retirement;
/// Read-only exact evidence collection for owner-reviewed unknown-outcome
/// outer quarantine. This does not assert absence of inner effects.
fn exact_outer_retirement_evidence<E:Executor>(cfg:&BrokerConfig,j:&Journal,exec:&E,id:&str,t:i64)->Res<(Job,outer_retirement::HeldOuterEvidence,u64,String)>{
 let holds=renewal_retained_delivery_holds(cfg)?;
 if holds.as_array().is_none_or(|a|a.len()!=1||a[0]["id"]!=id){return Err("EXACT_SOLE_DELIVERY_HOLD_REQUIRED".into())}
 let job=j.jobs()?.into_iter().next().ok_or("HELD_JOB_NOT_FOUND")?;
 if job.request.id!=id||job.request.active(t)||job.request.encoded()?!=job.payload||digest(job.payload.as_bytes())!=job.fp{return Err("EXACT_EXPIRED_DELIVERY_HOLD_REQUIRED".into())}
 let (remote,prior)=j.binding(&job)?;
 if !(1..=4).contains(&job.slot)||cfg.slots[(job.slot-1)as usize]!=remote{return Err("SLOT_IDENTITY_REFUSED".into())}
 let sid=job.request.action["message"]["session_id"].as_str().filter(|s|hex64(s)).ok_or("OPAQUE_SESSION_REFUSED")?;
 let mut q=db(j.c.prepare("SELECT p.payload,r.fingerprint,r.receipt,r.slot,r.generation,r.id FROM requests r JOIN v3_payloads p ON p.id=r.id WHERE r.state='complete' AND p.published=1 AND r.receipt IS NOT NULL AND json_extract(p.payload,'$.action.operation')='hello' AND json_extract(substr(r.receipt,?1),'$.result.response.session_id')=?2 LIMIT 2"))?;
 let rows=db(q.query_map(params![(RECEIPT.len()+1)as i64,sid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?))))?;
 let data=db(rows.collect::<rusqlite::Result<Vec<_>>>())?;
 if data.len()!=1{return Err("EXACT_PRIOR_SIGNED_HELLO_REQUIRED".into())}
 let (payload,fp,body,slot,generation,hello_id)=&data[0];
 let h:V3Request=serde_json::from_str(payload).map_err(|_|"PRIOR_HELLO_FORMAT_REFUSED")?;
 let v:Value=serde_json::from_str(body.strip_prefix(RECEIPT).ok_or("PRIOR_HELLO_MARKER_REFUSED")?).map_err(|_|"PRIOR_HELLO_RECEIPT_REFUSED")?;
 if &h.id!=hello_id||h.session!=cfg.session||h.encoded()?!=*payload||digest(payload.as_bytes())!=*fp||v["id"]!=*hello_id||v["session"]!=h.session||v["slot"]!=*slot||v["generation"]!=*generation||v["fingerprint"]!=*fp||v["status"]!="verified"||v["result"]["carrier"]!="registered_encrypted"||v["result"]["operation"]!="hello"||v["result"]["execution_confirmed"]!=false{return Err("PRIOR_HELLO_IDENTITY_REFUSED".into())}
 let expiry=exec.transport_deadline(&job.request,&h,&v["result"]["response"]).ok_or("SIGNED_SUBMIT_HELLO_PROOF_REFUSED")?;
 if expiry>=job.request.issued_at||expiry>=t{return Err("STRICT_PREOUTER_EXPIRY_REQUIRED".into())}
 let s=db(Connection::open_with_flags(&cfg.scheduler,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY))?;
 db(s.busy_timeout(Duration::from_secs(3)))?;
 let mut q=db(s.prepare("SELECT event,at FROM events WHERE o=?1 AND id=?2 AND attempt=1 ORDER BY seq"))?;
 let rows=db(q.query_map(params![cfg.session,id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))))?;
 let events=db(rows.collect::<rusqlite::Result<Vec<_>>>())?;
 if events.len()!=2||events[0].0!="CLAIMED"||events[1].0!="BLOCKED"||events[0].1<job.request.issued_at||events[1].1<events[0].1||events[1].1>t{return Err("EXACT_SINGLE_ATTEMPT_HOLD_EVENTS_REQUIRED".into())}
 let e=outer_retirement::HeldOuterEvidence{schema_version:1,outer_id:id.into(),broker_session:cfg.session.clone(),fingerprint:job.fp.clone(),slot:u8::try_from(job.slot).map_err(|_|"SLOT_REFUSED")?,generation:u64::try_from(job.generation).map_err(|_|"GENERATION_REFUSED")?,outer_payload_sha256:digest(job.payload.as_bytes()),signed_hello_request_sha256:digest(payload.as_bytes()),signed_hello_receipt_sha256:digest(body.as_bytes()),server_session_id:sid.into(),signed_session_expiry:expiry,outer_issued_at:job.request.issued_at,scheduler_claimed_at:events[0].1,scheduler_blocked_at:events[1].1,scheduler_attempt:1,scheduler_state:"BLOCKED".into(),reservation_state:"HOLD".into(),outer_response_known:false};
 e.digest()?;
 Ok((job,e,remote,prior))
}
/// Observational only; signer must re-read exact evidence under authoritative
/// core/V3 guards before any commit. No local held state changes.
pub fn outer_retirement_evidence<E:Executor>(cfg:&BrokerConfig,token:String,exec:&E,id:&str,comment_id:u64)->Res<Vec<u8>>{
 if !valid_id(id)||comment_id==0{return Err("REQUEST_ID_REFUSED".into())}
 let j=status_readonly_journal(cfg)?;let(job,e,remote,prior)=exact_outer_retirement_evidence(cfg,&j,exec,id,now()?)?;
 let http=Http::new(token,cfg.issue)?;readback_status_hold(cfg,&http,&job,remote,&prior,comment_id)?;
 e.digest()?;serde_json::to_vec(&e).map_err(|_|"EVIDENCE_ENCODING_REFUSED".into())
}


/// Exact unknown-outcome retirement. Invoked only by the pinned core guard
/// coordinator; a standalone signed drain witness cannot authorize mutation.
pub fn retire_outer_under_core_guard<E:Executor>(cfg:&BrokerConfig,token:String,exec:&E,id:&str,comment_id:u64,witness_json:&[u8],expected_evidence:&str,pin:&str,scope:&str,manifest:&str)->Res<()>{
 use std::io::{BufRead,Write};
 use ring::rand::{SecureRandom,SystemRandom};
 if !valid_id(id)||comment_id==0||!hex64(expected_evidence)||witness_json.len()>8192{return Err("OUTER_RETIREMENT_ARGS_REFUSED".into())}
 let _legacy=HeldLock::acquire(&cfg.worker_lock)?;let _own=HeldLock::acquire(&cfg.journal.with_extension("v3.lock"))?;
 let j=status_readonly_journal(cfg)?;let(job,e,remote,prior)=exact_outer_retirement_evidence(cfg,&j,exec,id,now()?)?;
 if e.digest()?!=expected_evidence{return Err("RETIREMENT_EVIDENCE_CHANGED".into())}
 let w:outer_retirement::SignedDrainedWitness=serde_json::from_slice(witness_json).map_err(|_|"DRAIN_WITNESS_FORMAT_REFUSED")?;
 let review=outer_retirement::retirement_review(&e,&w,pin,scope,manifest,now()?)?;
 let http=Http::new(token,cfg.issue)?;readback_status_hold(cfg,&http,&job,remote,&prior,comment_id)?;
 let mut bytes=[0u8;32];SystemRandom::new().fill(&mut bytes).map_err(|_|"LIVE_GUARD_NONCE_REFUSED")?;
 let nonce:String=bytes.iter().map(|x|format!("{x:02x}")).collect();
 println!("V3_DRAIN_CHALLENGE {nonce} {expected_evidence}");std::io::stdout().flush().map_err(|_|"LIVE_GUARD_CHANNEL_REFUSED")?;
 let mut line=String::new();let count=std::io::stdin().lock().take(8193).read_line(&mut line).map_err(|_|"LIVE_GUARD_CHANNEL_REFUSED")?;
 if count==0||count>8192||!line.ends_with('\n'){return Err("LIVE_GUARD_CHANNEL_REFUSED".into())}
 let guard:outer_retirement::SignedLiveGuard=serde_json::from_str(&line).map_err(|_|"LIVE_GUARD_FORMAT_REFUSED")?;
 let owner_review=outer_retirement::verify_live_guard(&guard,&review,&nonce,pin)?;
 let t=now()?;
 let (again,e2,r2,p2)=exact_outer_retirement_evidence(cfg,&j,exec,id,t)?;
 if e2!=e||again.fp!=job.fp||r2!=remote||p2!=prior||outer_retirement::retirement_review(&e2,&w,pin,scope,manifest,t)?!=review{return Err("RETIREMENT_REVIEW_CHANGED".into())}
 readback_status_hold(cfg,&http,&again,remote,&prior,comment_id)?;
 let t=now()?;if outer_retirement::retirement_review(&e2,&w,pin,scope,manifest,t)?!=review{return Err("DRAIN_WITNESS_EXPIRED".into())}
 let value=outer_retirement::preview_terminal_receipt(&review,&cfg.session,&owner_review)?;
 let body=format!("{RECEIPT}{value}");check_receipt(&job,&body)?;
 let checkpoint=json!({"schema_version":1,"classification":"outer_transport_retired_unknown","evidence":e,"witness":w,"live_guard":guard,"owner_review_sha256":owner_review,"receipt":body});
 let raw=serde_json::to_string(&checkpoint).map_err(|_|"RETIREMENT_CHECKPOINT_REFUSED")?;
 drop(j);let mut j=Journal::open(cfg)?;let mut s=scheduler_open(cfg)?;j.clock(t)?;
 if !db(s.retire_exact_unknown_outer_delivery(&cfg.session,id,&job.payload,t,&body,&raw))?{return Err("RETIREMENT_TRANSACTION_REFUSED".into())}
 // Scheduler and immutable checkpoint commit first; normal restart
 // reconciliation copies exact stored receipt if slot write is interrupted.
 j.terminal(&job,&body)?;
 println!("V3_RETIREMENT_COMMITTED {}",digest(raw.as_bytes()));Ok(())
}

#[cfg(test)]
mod tests{
 use super::*;
 use std::sync::atomic::{AtomicUsize,Ordering};
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn setup()->(Temp,BrokerConfig){
  static N:AtomicUsize=AtomicUsize::new(0);
  let p=std::env::temp_dir().join(format!("eclipse-v3-broker-fixture-{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed)));
  fs::create_dir(&p).unwrap();
  let c=BrokerConfig{issue:1,owner_id:7,session:"fixture-session".into(),slots:[11,12,13,14],journal:p.join("queue.sqlite"),scheduler:p.join("scheduler.sqlite"),worker_lock:p.join("worker.lock"),legacy_db:p.join("legacy.sqlite")};(Temp(p),c)
 }
 fn request(n:usize,t:i64)->V3Request{V3Request{version:3,session:"fixture-session".into(),id:format!("request-{n:02}"),issued_at:t,expires_at:t+300,action:json!({"fixture":n})}}
 fn plan(n:usize)->ExecutionPlan{ExecutionPlan{lane:if n==3{Lane::Delivery}else{Lane::ReadOnly},resources:vec![format!("fixture-{n}")],estimated_mem_kib:65536}}
 #[test]fn v3_four_slots_and_exact_ack_reuse(){
  let (_p,c)=setup();let mut j=Journal::open(&c).unwrap();let n=now().unwrap();
  for i in 0..4{assert_eq!(j.admit(&request(i,n),&plan(i),n).unwrap(),Insert::Inserted)}
  assert_eq!(j.admit(&request(4,n),&plan(4),n).unwrap(),Insert::Full);
  let job=j.jobs().unwrap().remove(0);assert!(j.claim(&job,n).unwrap());let b=receipt(&job,"verified",json!({"reply":"fixture"})).unwrap();j.terminal(&job,&b).unwrap();
  assert!(!j.acknowledge(&job,&b).unwrap());
  j.mark_published(&job,&b).unwrap();assert!(j.acknowledge(&job,&b).unwrap());
  assert_eq!(j.admit(&request(4,n),&plan(4),n).unwrap(),Insert::Inserted);
  assert_eq!(j.admit(&request(0,n),&plan(0),n).unwrap(),Insert::Duplicate);
  let latest=j.jobs().unwrap().remove(0);assert_eq!(latest.generation,2);
 }
 #[test]fn v3_ttl_canonical_and_clock_fence(){
  let (_p,c)=setup();let mut j=Journal::open(&c).unwrap();let n=now().unwrap();let r=request(1,n);
  assert!(V3Request::parse(&r.encoded().unwrap(),&c.session,n).is_ok());
  assert!(V3Request::parse(&(r.encoded().unwrap()+" "),&c.session,n).is_err());
  let mut bad=r.clone();bad.expires_at=n+301;
  assert!(V3Request::parse(&bad.encoded().unwrap(),&c.session,n).is_err());
  assert!(j.admit(&r,&plan(1),n+300).is_err());j.clock(n+1).unwrap();assert!(j.clock(n).is_err());
 }
 #[test]fn v3_restart_recovers_exact_terminal_receipt_without_execution(){
  struct Never;
  impl Executor for Never{fn authorize(&self,_:&V3Request,_:i64)->Option<ExecutionPlan>{Some(plan(0))}fn execute(&self,_:&V3Request)->ExecutionOutcome{panic!("must not execute")}}
  let (_p,c)=setup();let n=now().unwrap();let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  j.admit(&request(0,n),&plan(0),n).unwrap();let job=j.jobs().unwrap().remove(0);enqueue(&mut s,&c,&job,n).unwrap();
  let jobs=vec![job.clone()];let reg=caps(&jobs);
  let l=s.claim_for_objective(&c.session,"fixture-worker",n,60,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
  assert!(j.claim(&job,n).unwrap());let b=receipt(&job,"verified",json!({"reply":"stored"})).unwrap();
  assert!(s.complete(&l,n,Completion::Verified,&b,&reg).unwrap());drop(j);drop(s);
  let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();reconcile(&c,&mut s,&mut j,&Never,n+1,true).unwrap();
  assert_eq!(j.jobs().unwrap()[0].receipt.as_deref(),Some(b.as_str()));
 }
 #[test]fn v3_ack_identity_and_duplicate_lock(){
  let (_p,c)=setup();let _l=HeldLock::acquire(&c.worker_lock).unwrap();assert!(HeldLock::acquire(&c.worker_lock).is_err());
  let n=now().unwrap();let mut j=Journal::open(&c).unwrap();j.admit(&request(1,n),&plan(1),n).unwrap();let job=j.jobs().unwrap().remove(0);let b=receipt(&job,"verified",json!({})).unwrap();
  let mut a=Ack{version:3,session:c.session.clone(),id:job.request.id.clone(),slot:job.slot,generation:job.generation,fingerprint:job.fp.clone(),receipt_sha256:digest(b.as_bytes())};
  assert!(Ack::matches(&serde_json::to_string(&a).unwrap(),&job,&b));a.generation+=1;assert!(!Ack::matches(&serde_json::to_string(&a).unwrap(),&job,&b));
 }
 #[test]fn v3_four_worker_scheduler_wave_executes_each_once(){
  struct Fixture{active:AtomicUsize,peak:AtomicUsize,starts:AtomicUsize}
  impl Executor for Fixture{
   fn authorize(&self,r:&V3Request,_:i64)->Option<ExecutionPlan>{Some(plan(r.action["fixture"].as_u64()? as usize))}
   fn execute(&self,r:&V3Request)->ExecutionOutcome{
    self.starts.fetch_add(1,Ordering::SeqCst);let active=self.active.fetch_add(1,Ordering::SeqCst)+1;
    self.peak.fetch_max(active,Ordering::SeqCst);
    // Bounded rendezvous, no unconditional barrier hang if dispatch fails.
    let began=std::time::Instant::now();
    while self.starts.load(Ordering::SeqCst)<4&&began.elapsed()<Duration::from_secs(5){thread::sleep(Duration::from_millis(10))}
    thread::sleep(Duration::from_millis(50));self.active.fetch_sub(1,Ordering::SeqCst);
    ExecutionOutcome::Verified(json!({"fixture":r.action["fixture"]}))
   }
  }
  let (_p,c)=setup();let n=now().unwrap();let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  let f=Fixture{active:AtomicUsize::new(0),peak:AtomicUsize::new(0),starts:AtomicUsize::new(0)};
  for i in 0..4{j.admit(&request(i,n),&plan(i),n).unwrap();}
  reconcile(&c,&mut s,&mut j,&f,n,false).unwrap();
  let stop=AtomicBool::new(false);let metrics=ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:0};
  assert_eq!(dispatch_wave_with_metrics(&c,&mut s,&mut j,&f,&stop,metrics).unwrap(),4);
  assert_eq!(f.starts.load(Ordering::SeqCst),4);assert_eq!(f.peak.load(Ordering::SeqCst),4);
  assert!(j.jobs().unwrap().iter().all(|job|job.state=="complete"));
  assert_eq!(dispatch_wave_with_metrics(&c,&mut s,&mut j,&f,&stop,metrics).unwrap(),0);
  assert_eq!(f.starts.load(Ordering::SeqCst),4);
 }
 #[test]fn v3_interruption_holds_without_replay_and_legacy_tombstone(){
  struct Never;
  impl Executor for Never{fn authorize(&self,_:&V3Request,_:i64)->Option<ExecutionPlan>{Some(plan(0))}fn execute(&self,_:&V3Request)->ExecutionOutcome{panic!("must not replay")}}
  let (_p,c)=setup();let n=now().unwrap();let prior=Connection::open(&c.legacy_db).unwrap();
  prior.execute_batch("CREATE TABLE executions(id TEXT PRIMARY KEY); INSERT INTO executions VALUES('legacy-id-01');").unwrap();drop(prior);
  let legacy=legacy_open(&c).unwrap();assert!(legacy_has(&legacy,"legacy-id-01").unwrap());assert!(!legacy_has(&legacy,"request-00").unwrap());
  let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();j.admit(&request(0,n),&plan(0),n).unwrap();let job=j.jobs().unwrap().remove(0);
  enqueue(&mut s,&c,&job,n).unwrap();let jobs=vec![job.clone()];let reg=caps(&jobs);
  let _l=s.claim_for_objective(&c.session,"fixture-worker",n,1,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
  assert!(j.claim(&job,n).unwrap());drop(j);drop(s);
  let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();reconcile(&c,&mut s,&mut j,&Never,n+2,true).unwrap();
  assert_eq!(j.jobs().unwrap()[0].state,"uncertain");assert_eq!(s.status(&c.session,&job.request.id).unwrap().as_deref(),Some("BLOCKED"));
  assert_eq!(dispatch_wave_with_metrics(&c,&mut s,&mut j,&Never,&AtomicBool::new(false),ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:0}).unwrap(),0);
 }


 #[test]fn v3_exact_expired_status_hello_abandonment_preserves_other_holds(){
  struct VerifiedFixture;
  impl Executor for VerifiedFixture{
   fn authorize(&self,_:&V3Request,_:i64)->Option<ExecutionPlan>{None}
   fn execute(&self,_:&V3Request)->ExecutionOutcome{panic!("must never execute")}
   // Independent signature verification is exercised in carrier tests.
   fn expired_status_hello(&self,_:&V3Request,_:i64)->bool{true}
  }
  let (_p,c)=setup();let now=now().unwrap();let old=now-60;let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  let p=ExecutionPlan{lane:Lane::ReadOnly,resources:vec![],estimated_mem_kib:4096};
  for (i,op) in ["status","submit","unknown"].iter().enumerate(){
   let mut r=request(i,old);r.expires_at=old+45;r.action=json!({"kind":"registered_encrypted","operation":"hello","message":{"operation":op,"expires_at":old+30}});
   j.admit(&r,&p,old).unwrap();let job=j.jobs().unwrap().into_iter().find(|x|x.request.id==r.id).unwrap();
   enqueue(&mut s,&c,&job,old).unwrap();let jobs=vec![job.clone()];let reg=caps(&jobs);
   let l=s.claim_for_objective(&c.session,"fixture-admin",old,90,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
   assert!(s.complete(&l,old+1,Completion::Uncertain,"",&reg).unwrap());j.uncertain(&job).unwrap();
  }
  let jobs=j.jobs().unwrap();
  let good=&jobs[0];let body=abandoned_status_receipt(&VerifiedFixture,good,now).unwrap();
  assert!(abandoned_status_receipt(&VerifiedFixture,good,old+20).is_err());
  for bad in &jobs[1..]{
   assert!(abandoned_status_receipt(&VerifiedFixture,bad,now).is_err());
   let false_body=receipt(bad,"rejected",json!({"reason":"expired_status_handshake_abandoned","execution_confirmed":false,"hello_response_known":false})).unwrap();
   assert!(!s.abandon_expired_status_hello(&c.session,&bad.request.id,&bad.payload,now,&false_body).unwrap());
   assert_eq!(s.status(&c.session,&bad.request.id).unwrap().as_deref(),Some("BLOCKED"));
  }
  assert!(s.abandon_expired_status_hello(&c.session,&good.request.id,&good.payload,now,&body).unwrap());
  assert!(!s.abandon_expired_status_hello(&c.session,&good.request.id,&good.payload,now,&body).unwrap());
  drop(j);drop(s);
  // Simulate interruption between durable scheduler commit and slot commit.
  let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  reconcile(&c,&mut s,&mut j,&VerifiedFixture,now,true).unwrap();
  let jobs=j.jobs().unwrap();
  assert_eq!(jobs[0].receipt.as_deref(),Some(body.as_str()));assert_eq!(jobs[0].state,"complete");
  assert!(jobs[1..].iter().all(|x|x.state=="uncertain"&&x.receipt.is_none()));
 }

 #[test]fn status_envelope_scheduler_rejects_submit_and_unknown(){
 let (_p,c)=setup();let n=now().unwrap();let old=n-60;let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
 let p=ExecutionPlan{lane:Lane::ReadOnly,resources:vec![],estimated_mem_kib:4096};
 for (i,op) in ["status","submit","unknown"].iter().enumerate(){
  let mut r=request(i,old);r.expires_at=old+45;r.action=json!({"kind":"registered_encrypted","operation":op,"message":{"version":2,"session_id":"a".repeat(64),"ciphertext":"opaque"}});
  j.admit(&r,&p,old).unwrap();let job=j.jobs().unwrap().into_iter().find(|x|x.request.id==r.id).unwrap();enqueue(&mut s,&c,&job,old).unwrap();let a=vec![job.clone()];let reg=caps(&a);
  let l=s.claim_for_objective(&c.session,"fixture-admin",old,90,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
  assert!(s.complete(&l,old+1,Completion::Uncertain,"",&reg).unwrap());j.uncertain(&job).unwrap();
  let body=receipt(&job,"rejected",json!({"reason":"expired_status_envelope_abandoned","execution_confirmed":false,"status_response_known":false,"replay_performed":false})).unwrap();
  assert_eq!(s.abandon_expired_status_envelope(&c.session,&r.id,&job.payload,n,&body).unwrap(),i==0);
  assert_eq!(s.status(&c.session,&r.id).unwrap().as_deref(),Some(if i==0{"FAILED"}else{"BLOCKED"}));
 }
 }

 #[test]fn first_transport_expiry_and_mismatch_never_call_executor(){
  struct TestExec{expiry:i64,calls:AtomicUsize}
  impl Executor for TestExec{
   fn authorize(&self,r:&V3Request,_:i64)->Option<ExecutionPlan>{Some(ExecutionPlan{lane:if r.action["operation"]=="submit"{Lane::Delivery}else{Lane::ReadOnly},resources:vec![],estimated_mem_kib:4096})}
   fn execute(&self,_:&V3Request)->ExecutionOutcome{panic!("must use exact transport bound")}
   fn transport_deadline(&self,_:&V3Request,_:&V3Request,_:&Value)->Option<i64>{Some(self.expiry)}
   fn execute_bound(&self,_:&V3Request,t:i64,deadline:Option<i64>)->ExecutionOutcome{assert_eq!(deadline,Some(self.expiry));assert!(self.expiry>t);self.calls.fetch_add(1,Ordering::SeqCst);ExecutionOutcome::Verified(json!({"fixture":true}))}
  }
  for mode in ["expired","valid","mismatch"]{
   let (_p,c)=setup();let n=now().unwrap();let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
   let f=TestExec{expiry:if mode=="expired"{n-1}else{n+120},calls:AtomicUsize::new(0)};
   let sid="a".repeat(64);let mut h=request(0,n);h.action=json!({"kind":"registered_encrypted","operation":"hello","message":{}});
   j.admit(&h,&f.authorize(&h,n).unwrap(),n).unwrap();let prior=j.jobs().unwrap().remove(0);
   let receipt_body=receipt(&prior,"verified",json!({"carrier":"registered_encrypted","operation":"hello","execution_confirmed":false,"response":{"session_id":sid}})).unwrap();
   j.terminal(&prior,&receipt_body).unwrap();j.mark_published(&prior,&receipt_body).unwrap();assert!(j.acknowledge(&prior,&receipt_body).unwrap());
   let mut r=request(1,n);r.action=json!({"kind":"registered_encrypted","operation":"submit","message":{"version":2,"session_id":if mode=="mismatch"{"b".repeat(64)}else{sid.clone()},"ciphertext":"fixture"}});
   j.admit(&r,&f.authorize(&r,n).unwrap(),n).unwrap();reconcile(&c,&mut s,&mut j,&f,n,false).unwrap();
   assert_eq!(dispatch_wave_with_metrics(&c,&mut s,&mut j,&f,&AtomicBool::new(false),ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0}).unwrap(),1);
   let job=j.jobs().unwrap().remove(0);let body:Value=serde_json::from_str(job.receipt.as_ref().unwrap().strip_prefix(RECEIPT).unwrap()).unwrap();
   if mode=="valid"{assert_eq!(f.calls.load(Ordering::SeqCst),1);assert_eq!(body["status"],"verified")}else{assert_eq!(f.calls.load(Ordering::SeqCst),0);assert_eq!(body["status"],"rejected");assert_eq!(body["result"]["transport_attempted"],false);assert_eq!(body["result"]["reason"],if mode=="expired"{"session_expired_before_transport"}else{"session_challenge_unverified_before_transport"});}
  }
 }

 #[test]fn renewal_retained_delivery_hold_is_readonly_and_exact(){
  let (_p,c)=setup();let n=now().unwrap();let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  let p=ExecutionPlan{lane:Lane::Delivery,resources:vec![],estimated_mem_kib:4096};let mut r=request(0,n);r.action=json!({"kind":"registered_encrypted","operation":"submit","message":{"version":2,"session_id":"a".repeat(64),"ciphertext":"fixture"}});
  j.admit(&r,&p,n).unwrap();let job=j.jobs().unwrap().remove(0);enqueue(&mut s,&c,&job,n).unwrap();let jobs=vec![job.clone()];let reg=caps(&jobs);let l=s.claim_for_objective(&c.session,"fixture-worker",n,60,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
  assert!(s.complete(&l,n,Completion::Uncertain,"",&reg).unwrap());j.uncertain(&job).unwrap();
  let got=renewal_retained_delivery_holds(&c).unwrap();assert_eq!(got.as_array().unwrap().len(),1);assert_eq!(got[0]["slot"],job.slot);assert_eq!(got[0]["fingerprint"],job.fp);assert_eq!(got[0]["reservation_state"],"HOLD");assert_eq!(renewal_retained_delivery_holds(&c).unwrap(),got);
  assert_eq!(j.jobs().unwrap()[0].state,"uncertain");assert_eq!(s.status(&c.session,&job.request.id).unwrap().as_deref(),Some("BLOCKED"));
  let mut next=request(1,n);next.action=json!({"kind":"registered_encrypted","operation":"submit","message":{}});j.admit(&next,&p,n).unwrap();assert!(renewal_retained_delivery_holds(&c).is_err());
 }

 #[test]fn exact_outer_retirement_keeps_held_state_and_checks_signed_expiry(){
  struct Proof(i64);
  impl Executor for Proof{fn authorize(&self,_:&V3Request,_:i64)->Option<ExecutionPlan>{None}
   fn execute(&self,_:&V3Request)->ExecutionOutcome{panic!("No execution in evidence collection")}
   fn transport_deadline(&self,_:&V3Request,_:&V3Request,_:&Value)->Option<i64>{Some(self.0)}}
  let (_p,c)=setup();let n=now().unwrap();let mut j=Journal::open(&c).unwrap();let mut s=scheduler_open(&c).unwrap();
  let sid="a".repeat(64);let mut h=request(0,n);h.action=json!({"kind":"registered_encrypted","operation":"hello","message":{}});
  let p=ExecutionPlan{lane:Lane::ReadOnly,resources:vec![],estimated_mem_kib:4096};
  j.admit(&h,&p,n).unwrap();let old=j.jobs().unwrap().remove(0);
  let body=receipt(&old,"verified",json!({"carrier":"registered_encrypted","operation":"hello","response":{"session_id":sid},"execution_confirmed":false})).unwrap();
  j.terminal(&old,&body).unwrap();j.mark_published(&old,&body).unwrap();assert!(j.acknowledge(&old,&body).unwrap());
  let mut r=request(1,n+10);r.action=json!({"kind":"registered_encrypted","operation":"submit","message":{"version":2,"session_id":"a".repeat(64),"ciphertext":"fixture"}});
  let p=ExecutionPlan{lane:Lane::Delivery,resources:vec![],estimated_mem_kib:4096};
  j.admit(&r,&p,n+10).unwrap();let job=j.jobs().unwrap().remove(0);enqueue(&mut s,&c,&job,n+10).unwrap();
  let binding=[job.clone()];let reg=caps(&binding);let l=s.claim_for_objective(&c.session,"fixture-worker",n+10,60,ResourceSample{available_kib:1_000_000,cpu_load_per_cpu_milli:0},&reg).unwrap().lease.unwrap();
  assert!(s.complete(&l,n+11,Completion::Uncertain,"",&reg).unwrap());j.uncertain(&job).unwrap();
  let (_,e,_,_)=exact_outer_retirement_evidence(&c,&j,&Proof(n+9),&r.id,n+311).unwrap();
  assert_eq!(e.outer_id,r.id);assert_eq!(e.signed_session_expiry,n+9);assert!(!e.outer_response_known);
  assert!(exact_outer_retirement_evidence(&c,&j,&Proof(n+10),&r.id,n+311).is_err());
  assert_eq!(j.jobs().unwrap()[0].state,"uncertain");assert_eq!(s.status(&c.session,&r.id).unwrap().as_deref(),Some("BLOCKED"));

  let finger=e.fingerprint.clone();let expected=e.digest().unwrap();let owner="7".repeat(64);let wh="8".repeat(64);
  // Scheduler is a private state machine; signature/guard checks are
  // independently tested in the model, before this transaction is reached.
  let review=outer_retirement::OuterRetirementReview{schema_version:1,evidence_sha256:expected.clone(),signed_witness_sha256:wh.clone(),core_guard_witness_sha256:"9".repeat(64),outer_id:r.id.clone(),fingerprint:finger,slot:e.slot,generation:e.generation,classification:"outer_transport_retired_unknown".into(),inner_plaintext_binding:"unverified".into(),outcome_unknown:true,execution_confirmed:false,replay_performed:false};
  let value=outer_retirement::preview_terminal_receipt(&review,&c.session,&owner).unwrap();
  let body=format!("{RECEIPT}{value}");check_receipt(&job,&body).unwrap();
  let checkpoint=json!({"schema_version":1,"classification":"outer_transport_retired_unknown","evidence":e,"witness":{"body":{"evidence_sha256":expected}},"live_guard":{"body":{"evidence_sha256":expected,"witness_sha256":wh,"owner_review_sha256":owner}},"owner_review_sha256":owner,"receipt":body});
  let mut bad=checkpoint.clone();bad["evidence"]["generation"]=json!(999);
  assert!(!s.retire_exact_unknown_outer_delivery(&c.session,&r.id,&job.payload,n+311,&body,&bad.to_string()).unwrap());
  assert!(s.retire_exact_unknown_outer_delivery(&c.session,&r.id,&job.payload,n+311,&body,&checkpoint.to_string()).unwrap());
  assert!(!s.retire_exact_unknown_outer_delivery(&c.session,&r.id,&job.payload,n+312,&body,&checkpoint.to_string()).unwrap());
  // Simulate interruption before outer terminal slot update. The broker
  // copies the exact durable receipt, publishes, and then frees on ACK.
  reconcile(&c,&mut s,&mut j,&Proof(n+9),n+312,true).unwrap();
  let done=j.jobs().unwrap().remove(0);assert_eq!(done.receipt.as_deref(),Some(body.as_str()));
  assert!(!j.acknowledge(&done,&body).unwrap());j.mark_published(&done,&body).unwrap();assert!(j.acknowledge(&done,&body).unwrap());
  assert_eq!(j.admit(&r,&p,n+312).unwrap_err(),"EXPIRED_OR_UNAPPROVED_ADMISSION");
  assert_eq!(s.status(&c.session,&r.id).unwrap().as_deref(),Some("FAILED"));

 }

}
