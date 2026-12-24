#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{actual_history,global_admission::*,protocol::{Protocol,extended::{parse_extended_request,ExtendedRequest}}};
use sha2::{Digest,Sha256};
use serde_json::json;
use std::{path::PathBuf,os::unix::fs::{DirBuilderExt,PermissionsExt},sync::{Arc,Barrier},time::{SystemTime,UNIX_EPOCH}};
const CHAT:&str="synthetic-fresh-chatgpt-doc-01";
const GEM:&str="synthetic-fresh-gemini-doc-01";
const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);
CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);
CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
struct Temp{path:PathBuf,history:HistoryBinding}
impl Temp{
 fn new()->Self{
  let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let path=std::env::temp_dir().canonicalize().unwrap().join(format!("global-admission-fixtures-{}-{n}",std::process::id()));
  std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
  let src=path.join("source");std::fs::DirBuilder::new().mode(0o700).create(&src).unwrap();
  let source=src.join("queue.sqlite");let c=rusqlite::Connection::open(&source).unwrap();
  std::fs::set_permissions(&source,std::fs::Permissions::from_mode(0o600)).unwrap();c.execute_batch(SCHEMA).unwrap();
  for (id,status) in [("ordinary-history-01","COMPLETED"),("ordinary-history-02","RUNNING"),("ordinary-history-03","QUEUED")]{
   let r=req(Protocol::Chatgpt,id);
   c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at,doc_synced) VALUES(?1,'chatgpt','synthetic-old-doc',?2,'read_file','synthetic fixture payload',?3,0.0,0)",rusqlite::params![id,r.fingerprint,status]).unwrap();
  }
  c.execute("INSERT INTO authentication_wait(request_id,user_id,attempted_at)VALUES('ordinary-orphan-01','synthetic-user',0)",[]).unwrap();
  drop(c);
  let projection=src.join("requests.json");
  std::fs::write(&projection,serde_json::to_vec(&json!({
    "ordinary-history-03":{"sha256":"0".repeat(64),"status":"FAILED"},
    "ordinary-projection-01":{"sha256":"1".repeat(64),"status":"COMPLETED"}
  })).unwrap()).unwrap();std::fs::set_permissions(&projection,std::fs::Permissions::from_mode(0o600)).unwrap();
  let dst=path.join("rust-stage-history-rehearsal-fixture");
  let summary=actual_history::rehearse(&source,&dst,Some(&projection)).unwrap();
  assert_eq!(summary.identity_rows,5);assert!(summary.all_identities_hold&&!summary.runnable);
  let index=dst.join("history-rehearsal.sqlite");let history=HistoryBinding::new(&index,&hash(&std::fs::read(&index).unwrap())).unwrap();
  Self{path,history}
 }
 fn root(&self)->PathBuf{self.path.join("rust-global-admission-fixture")}
 fn gate(&self)->Gate{Gate::create(&self.root(),scope(),self.history.clone()).unwrap()}
}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.path);}}
fn scope()->Scope{Scope::new("fresh-epoch-01",CHAT,GEM).unwrap()}
fn req(p:Protocol,id:&str)->ExtendedRequest{parse_extended_request(p,&json!({"id":id,"action":"read_file","path":"sample.txt","start_line":1,"line_count":1}).to_string()).unwrap()}
fn approve(g:&mut Gate,p:Protocol,id:&str,grant:&str)->(ExtendedRequest,String){
 let r=req(p,id);let doc=if p==Protocol::Chatgpt{CHAT}else{GEM};
 let b=ApprovalBinding::reviewed(&scope(),doc,&r,grant,None,10,110).unwrap();let digest=b.digest().unwrap();
 assert_eq!(g.approve_local(&b,&digest,&r,10).unwrap(),Decision::Approved);(r,digest)
}
#[test]fn actual_history_schema_all_prior_ids_denied_across_providers_and_durable(){
 let t=Temp::new();let mut g=t.gate();
 for (id,want) in [("ordinary-history-01",Decision::HistoricalExact),("ordinary-history-02",Decision::HistoricalExact),
    ("ordinary-history-03",Decision::HistoricalConflictOrUnknown),("ordinary-orphan-01",Decision::HistoricalConflictOrUnknown),
    ("ordinary-projection-01",Decision::HistoricalConflictOrUnknown)]{
  let r=req(Protocol::Chatgpt,id);assert_eq!(g.admit(CHAT,&r,10).unwrap(),want);
  let b=ApprovalBinding::reviewed(&scope(),CHAT,&r,&format!("grant-{id}"),None,10,110).unwrap();
  assert_eq!(g.approve_local(&b,&b.digest().unwrap(),&r,11).unwrap(),want);
  assert_eq!(g.state(id).unwrap().as_deref(),Some("HISTORICAL_HOLD"));
  let other=req(Protocol::Gemini,id);assert_eq!(g.admit(GEM,&other,11).unwrap(),Decision::HistoricalConflictOrUnknown);
 }
 drop(g);let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(g.state("ordinary-history-01").unwrap().as_deref(),Some("HISTORICAL_HOLD"));
 assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,"ordinary-history-01"),12).unwrap(),Decision::HistoricalExact);
}
#[test]fn one_global_identity_namespace_and_local_conflict_hold(){
 let t=Temp::new();let mut g=t.gate();let (r,d)=approve(&mut g,Protocol::Chatgpt,"ordinary-fresh-01","grant-fresh-01");
 let cross=req(Protocol::Gemini,&r.id);
 assert_eq!(g.admit(GEM,&cross,11).unwrap(),Decision::Conflict);assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("APPROVED"));
 assert_eq!(g.admit(CHAT,&r,11).unwrap(),Decision::Queued);assert_eq!(g.admit(CHAT,&r,11).unwrap(),Decision::Duplicate);
 let changed=ApprovalBinding::reviewed(&scope(),GEM,&cross,"grant-fresh-02",None,12,110).unwrap();
 assert_eq!(g.approve_local(&changed,&changed.digest().unwrap(),&cross,12).unwrap(),Decision::Conflict);
 assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("CONFLICT_HOLD"));
 assert_eq!(g.claim(CHAT,&r,&d,"worker-01",13,10).unwrap(),Claim::Denied(Decision::Held));
 let (gem,d)=approve(&mut g,Protocol::Gemini,"ordinary-fresh-02","grant-fresh-03");
 assert_eq!(g.admit(GEM,&gem,11).unwrap(),Decision::Queued);
 assert!(matches!(g.claim(GEM,&gem,&d,"worker-02",12,10).unwrap(),Claim::Granted(_)));
}
#[test]fn locally_reviewed_digest_doc_profile_expiration_and_unapproved_no_squat(){
 let t=Temp::new();let mut g=t.gate();let r=req(Protocol::Chatgpt,"ordinary-new-001");
 assert_eq!(g.admit(CHAT,&r,10).unwrap(),Decision::MissingApproval);assert_eq!(g.state(&r.id).unwrap(),None);
 assert_eq!(g.admit(GEM,&r,10),Err(Error::Scope));
 let b=ApprovalBinding::reviewed(&scope(),CHAT,&r,"grant-new-001",None,10,20).unwrap();
 assert_eq!(g.approve_local(&b,&"0".repeat(64),&r,10),Err(Error::InvalidApproval));
 assert_eq!(g.approve_local(&b,&b.digest().unwrap(),&r,10).unwrap(),Decision::Approved);
 assert_eq!(g.admit(CHAT,&r,20).unwrap(),Decision::Expired);assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("EXPIRED_HOLD"));
 let run=parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-run-001","action":"run","script":"printf SYNTHETIC_PRIVATE_SCRIPT_MARKER","cwd":"trial","timeout_seconds":3}).to_string()).unwrap();
 let profile="a".repeat(64);let grant=ApprovalBinding::reviewed(&scope(),CHAT,&run,"grant-run-001",Some(&profile),10,100).unwrap();
 let d=grant.digest().unwrap();assert_eq!(g.approve_local(&grant,&d,&run,10).unwrap(),Decision::Approved);
 assert_eq!(g.admit(CHAT,&run,11).unwrap(),Decision::Queued);
 let Claim::Granted(l)=g.claim(CHAT,&run,&d,"worker-03",12,10).unwrap()else{panic!("claim")};assert_eq!(l.profile_digest.as_deref(),Some(profile.as_str()));
 assert!(!std::fs::read(t.root().join("global.sqlite")).unwrap().windows(b"SYNTHETIC_PRIVATE_SCRIPT_MARKER".len()).any(|s|s==b"SYNTHETIC_PRIVATE_SCRIPT_MARKER"));
}
#[test]fn crash_expiry_stale_fencing_and_receipt_digest_only(){
 let t=Temp::new();let mut g=t.gate();let (r,d)=approve(&mut g,Protocol::Chatgpt,"ordinary-crash-01","grant-crash-01");
 assert_eq!(g.admit(CHAT,&r,11).unwrap(),Decision::Queued);
 let Claim::Granted(l)=g.claim(CHAT,&r,&d,"worker-01",12,10).unwrap()else{panic!("claim")};
 assert!(g.renew(&l,15,10).unwrap());drop(g);
 let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(g.recover_expired(22).unwrap(),0);assert_eq!(g.recover_expired(25).unwrap(),1);
 assert!(!g.finish(&l,26,Completion::Completed,Some(&hash(b"synthetic-receipt"))).unwrap());
 assert!(!g.renew(&l,26,10).unwrap());assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
 assert_eq!(g.claim(CHAT,&r,&d,"worker-02",27,10).unwrap(),Claim::Denied(Decision::Held));
 let (r,d)=approve(&mut g,Protocol::Gemini,"ordinary-finish-01","grant-finish-01");
 assert_eq!(g.admit(GEM,&r,11).unwrap(),Decision::Queued);
 let Claim::Granted(l)=g.claim(GEM,&r,&d,"worker-02",12,10).unwrap()else{panic!("claim")};
 let receipt=hash(b"verified-synthetic-receipt");
 assert!(g.finish(&l,13,Completion::Completed,Some(&receipt)).unwrap());
 assert!(!g.finish(&l,14,Completion::Completed,Some(&receipt)).unwrap());
 assert_eq!(g.terminal_digest(GEM,&r).unwrap(),Some(TerminalDigest{state:"COMPLETED".into(),receipt_digest:receipt.clone()}));
 assert_eq!(g.admit(GEM,&r,15).unwrap(),Decision::Consumed);
 assert_eq!(g.terminal_digest(CHAT,&req(Protocol::Chatgpt,&r.id)).unwrap(),None);
}
#[test]fn concurrent_claim_exactly_once_across_connections(){
 let t=Temp::new();let mut g=t.gate();let (r,d)=approve(&mut g,Protocol::Gemini,"ordinary-race-01","grant-race-01");
 g.admit(GEM,&r,11).unwrap();drop(g);
 let b=Arc::new(Barrier::new(2));let mut hs=vec![];
 for worker in ["worker-01","worker-02"]{
  let path=t.root();let h=t.history.clone();let b=b.clone();let r=r.clone();let d=d.clone();
  hs.push(std::thread::spawn(move||{let mut g=Gate::reopen(&path,scope(),h).unwrap();b.wait();g.claim(GEM,&r,&d,worker,12,10).unwrap()}));
 }
 let a=hs.remove(0).join().unwrap();let b=hs.remove(0).join().unwrap();
 assert!(matches!((a,b),(Claim::Granted(_),Claim::Denied(Decision::Consumed))|(Claim::Denied(Decision::Consumed),Claim::Granted(_))));
}
#[test]fn pinned_history_change_or_scope_mismatch_fails_closed(){
 let t=Temp::new();let mut g=t.gate();
 let wrong_scope=Scope::new("different-epoch",CHAT,GEM).unwrap();
 assert!(matches!(Gate::reopen(&t.root(),wrong_scope,t.history.clone()),Err(Error::Scope)));
 let c=rusqlite::Connection::open(&t.history.path).unwrap();
 c.execute("DELETE FROM history_identity WHERE id='ordinary-history-01'",[]).unwrap();drop(c);
 let r=req(Protocol::Chatgpt,"ordinary-fresh-03");
 assert_eq!(g.admit(CHAT,&r,10),Err(Error::HistoryChanged));
 assert!(g.state(&r.id).unwrap().is_none());
 assert!(matches!(Gate::reopen(&t.root(),scope(),t.history.clone()),Err(Error::HistoryChanged)));
}
#[test]
fn representative_9291_synthetic_prior_ids_remain_non_runnable(){
 let t=Temp::new();
 let src=t.path.join("large-source");std::fs::DirBuilder::new().mode(0o700).create(&src).unwrap();
 let source=src.join("queue.sqlite");let mut c=rusqlite::Connection::open(&source).unwrap();
 std::fs::set_permissions(&source,std::fs::Permissions::from_mode(0o600)).unwrap();c.execute_batch(SCHEMA).unwrap();
 let mut projection=serde_json::Map::new();
 let tx=c.transaction().unwrap();
 for n in 0..9291{
   let id=format!("ordinary-large-{n:05}");let request=req(Protocol::Chatgpt,&id);
   tx.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at,doc_synced) VALUES(?1,'chatgpt','synthetic-old-doc',?2,'read_file','fixture','COMPLETED',0.0,1)",rusqlite::params![id,request.fingerprint]).unwrap();
   projection.insert(id,json!({"sha256":request.fingerprint,"status":"COMPLETED"}));
 }
 tx.commit().unwrap();drop(c);
 let projection_file=src.join("requests.json");std::fs::write(&projection_file,serde_json::to_vec(&projection).unwrap()).unwrap();
 std::fs::set_permissions(&projection_file,std::fs::Permissions::from_mode(0o600)).unwrap();
 let dest=t.path.join("rust-stage-history-rehearsal-large");
 let s=actual_history::rehearse(&source,&dest,Some(&projection_file)).unwrap();assert_eq!(s.identity_rows,9291);assert_eq!(s.projection_matched,9291);assert!(s.all_identities_hold&&!s.runnable);
 let index=dest.join("history-rehearsal.sqlite");let h=HistoryBinding::new(&index,&hash(&std::fs::read(&index).unwrap())).unwrap();
 let mut g=Gate::create(&t.root(),scope(),h).unwrap();
 for n in [0,4645,9290]{let id=format!("ordinary-large-{n:05}");assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,&id),10).unwrap(),Decision::HistoricalExact);assert_eq!(g.admit(GEM,&req(Protocol::Gemini,&id),11).unwrap(),Decision::HistoricalConflictOrUnknown);}
 assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,"ordinary-large-09291"),12).unwrap(),Decision::MissingApproval);
}
