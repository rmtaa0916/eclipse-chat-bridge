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
fn scope()->Scope{Scope::new("synthetic-fresh-epoch-01",CHAT,GEM).unwrap()}
fn req(p:Protocol,id:&str)->ExtendedRequest{parse_extended_request(p,&json!({"id":id,"action":"read_file","path":"sample.txt","start_line":1,"line_count":1}).to_string()).unwrap()}
fn approve(g:&mut Gate,p:Protocol,id:&str,grant:&str)->(ExtendedRequest,String){
 let r=req(p,id);let doc=if p==Protocol::Chatgpt{CHAT}else{GEM};
 let now=g.trusted_clock_floor().unwrap().max(10);let b=ApprovalBinding::reviewed(&scope(),doc,&r,grant,None,now,now+100).unwrap();let digest=b.digest().unwrap();
 assert_eq!(g.approve_local(&b,&digest,&r,now).unwrap(),Decision::Approved);(r,digest)
}
#[test]fn actual_history_schema_all_prior_ids_denied_across_providers_and_durable(){
 let t=Temp::new();let mut g=t.gate();
 for (id,want) in [("ordinary-history-01",Decision::HistoricalExact),("ordinary-history-02",Decision::HistoricalExact),
    ("ordinary-history-03",Decision::HistoricalConflictOrUnknown),("ordinary-orphan-01",Decision::HistoricalConflictOrUnknown),
    ("ordinary-projection-01",Decision::HistoricalConflictOrUnknown)]{
  let r=req(Protocol::Chatgpt,id);assert_eq!(g.admit(CHAT,&r,11).unwrap(),want);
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
 assert_eq!(g.admit(GEM,&gem,14).unwrap(),Decision::Queued);
 assert!(matches!(g.claim(GEM,&gem,&d,"worker-02",15,10).unwrap(),Claim::Granted(_)));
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
 let profile="a".repeat(64);let grant=ApprovalBinding::reviewed(&scope(),CHAT,&run,"grant-run-001",Some(&profile),20,100).unwrap();
 let d=grant.digest().unwrap();assert_eq!(g.approve_local(&grant,&d,&run,20).unwrap(),Decision::Approved);
 assert_eq!(g.admit(CHAT,&run,21).unwrap(),Decision::Queued);
 let Claim::Granted(l)=g.claim(CHAT,&run,&d,"worker-03",22,10).unwrap()else{panic!("claim")};assert_eq!(l.profile_digest.as_deref(),Some(profile.as_str()));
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
 let (r,d)=approve(&mut g,Protocol::Gemini,"rustfixture-finish-01","grant-finish-01");
 assert_eq!(g.admit(GEM,&r,28).unwrap(),Decision::Queued);
 let Claim::Granted(l)=g.claim(GEM,&r,&d,"worker-02",29,10).unwrap()else{panic!("claim")};
 let receipt=hash(b"verified-synthetic-receipt");
 assert!(g.finish(&l,30,Completion::Completed,Some(&receipt)).unwrap());
 assert!(!g.finish(&l,31,Completion::Completed,Some(&receipt)).unwrap());
 assert_eq!(g.terminal_digest(GEM,&r).unwrap(),Some(TerminalDigest{state:"COMPLETED".into(),receipt_digest:receipt.clone()}));
 assert_eq!(g.admit(GEM,&r,32).unwrap(),Decision::Consumed);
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
 for n in [0,4645,9290]{let id=format!("ordinary-large-{n:05}");assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,&id),11).unwrap(),Decision::HistoricalExact);assert_eq!(g.admit(GEM,&req(Protocol::Gemini,&id),11).unwrap(),Decision::HistoricalConflictOrUnknown);}
 assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,"ordinary-large-09291"),12).unwrap(),Decision::MissingApproval);
}
#[test]fn trusted_clock_high_water_survives_restart_denial_and_never_resets_expiry(){
 let t=Temp::new();let mut g=t.gate();
 let r=req(Protocol::Chatgpt,"ordinary-clock-grant");
 let b=ApprovalBinding::reviewed(&scope(),CHAT,&r,"grant-clock-one",None,10,20).unwrap();
 let d=b.digest().unwrap();assert_eq!(g.approve_local(&b,&d,&r,10).unwrap(),Decision::Approved);
 // Even a read of an unapproved selector at a later trusted time persists.
 assert_eq!(g.admit(CHAT,&req(Protocol::Chatgpt,"ordinary-missing-one"),25).unwrap(),Decision::MissingApproval);
 assert_eq!(g.trusted_clock_floor().unwrap(),25);drop(g);
 let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(g.trusted_clock_floor().unwrap(),25);
 assert_eq!(g.admit(CHAT,&r,15),Err(Error::ClockRollback));
 assert_eq!(g.claim(CHAT,&r,&d,"worker-clock-01",19,10),Err(Error::ClockRollback));
 assert_eq!(g.admit(CHAT,&r,25).unwrap(),Decision::Expired);
 assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("EXPIRED_HOLD"));
 assert_eq!(g.admit(CHAT,&r,26).unwrap(),Decision::Held);
}
#[test]fn stale_lease_and_wrong_local_profile_cannot_verify_or_complete(){
 let t=Temp::new();let mut g=t.gate();
 let r=parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-clock-run","action":"run","script":"printf synthetic","cwd":"trial","timeout_seconds":3}).to_string()).unwrap();
 let profile="b".repeat(64);let binding=ApprovalBinding::reviewed(&scope(),CHAT,&r,"grant-clock-run",Some(&profile),10,100).unwrap();
 let d=binding.digest().unwrap();assert_eq!(g.approve_local(&binding,&d,&r,10).unwrap(),Decision::Approved);
 assert_eq!(g.admit(CHAT,&r,11).unwrap(),Decision::Queued);
 let Claim::Granted(lease)=g.claim(CHAT,&r,&d,"worker-clock-02",12,10).unwrap()else{panic!("claim")};
 assert_eq!(lease.grant_id,"grant-clock-run");
 assert!(!g.verify_execution_lease(&lease,CHAT,&r,"wrong-grant",&d,Some(&profile),13).unwrap());
 assert!(!g.verify_execution_lease(&lease,CHAT,&r,"grant-clock-run",&d,None,13).unwrap());
 assert!(!g.verify_execution_lease(&lease,CHAT,&r,"grant-clock-run",&"0".repeat(64),Some(&profile),13).unwrap());
 assert!(g.verify_execution_lease(&lease,CHAT,&r,"grant-clock-run",&d,Some(&profile),13).unwrap());
 g.observe_trusted_clock(22).unwrap();drop(g);
 let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(g.renew(&lease,15,10),Err(Error::ClockRollback));
 assert_eq!(g.verify_execution_lease(&lease,CHAT,&r,"grant-clock-run",&d,Some(&profile),19),Err(Error::ClockRollback));
 assert_eq!(g.finish(&lease,20,Completion::Completed,Some(&hash(b"synthetic"))),Err(Error::ClockRollback));
 assert_eq!(g.recover_expired(22).unwrap(),1);
 assert!(!g.verify_execution_lease(&lease,CHAT,&r,"grant-clock-run",&d,Some(&profile),23).unwrap());
 assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
}
#[test]fn v1_migration_preserves_committed_clock_floor_and_original_expiry(){
 let t=Temp::new();let mut g=t.gate();let (r,d)=approve(&mut g,Protocol::Chatgpt,"ordinary-migrate-clock","grant-migrate-clock");
 assert_eq!(g.admit(CHAT,&r,111).unwrap(),Decision::Expired);drop(g);
 // Synthetic historical v1 image: all original rows/events preserved; remove
 // v2-only table and set old version exactly as the prior prototype schema.
 let c=rusqlite::Connection::open(t.root().join("global.sqlite")).unwrap();
 c.execute_batch("DROP TABLE clock_state; DROP TABLE dispatch_permits; PRAGMA user_version=1;").unwrap();drop(c);
 let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(g.trusted_clock_floor().unwrap(),111);
 assert_eq!(g.admit(CHAT,&r,100),Err(Error::ClockRollback));
 assert_eq!(g.claim(CHAT,&r,&d,"worker-migr-01",112,10).unwrap(),Claim::Denied(Decision::Held));
 assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("EXPIRED_HOLD"));
}
#[test]fn independently_verified_dispatch_receipt_reconciles_only_unknown_hold(){
 use eclipse_bridge_rust_experiment::{action_dispatch::Dispatcher,approved_runner::unix_now,legacy_docs_transport::{LegacyTestGate,NATIVE_TEST_MARKER},docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END}};
 let t=Temp::new();let mut gate=t.gate();let r=req(Protocol::Chatgpt,"ordinary-receipt-recovery");
 let local_scope=LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-denied-live-chat-001","synthetic-denied-live-gem-001",CHAT,Protocol::Chatgpt).unwrap();
 let dir=t.path.join("rust-stage-legacy-dispatch-recovery");
 let mut d=Dispatcher::create_legacy_test(&dir,&local_scope).unwrap();
 std::fs::write(d.read_workspace_path().join("sample.txt"),"synthetic exact receipt\n").unwrap();
 let now=unix_now().unwrap();let binding=ApprovalBinding::reviewed(&scope(),CHAT,&r,"grant-recovery-01",None,now,now+90).unwrap();let digest=binding.digest().unwrap();
 d.approve_legacy_local(&binding,&r).unwrap();
 assert_eq!(gate.approve_local(&binding,&digest,&r,now).unwrap(),Decision::Approved);
 assert_eq!(gate.admit(CHAT,&r,now).unwrap(),Decision::Queued);
 let Claim::Granted(lease)=gate.claim(CHAT,&r,&digest,"worker-recovery",now,30).unwrap()else{panic!("lease")};
 let (a,b)=Protocol::Chatgpt.markers();let text=format!("{MANAGED_START}\nProvider: chatgpt\nTest fixture\n{MANAGED_END}\n{NATIVE_TEST_MARKER}\n{CHAT_START}\n{{}}\n{CHAT_END}\n{a}\n{}\n{b}\n",r.payload);
 let snap=Snapshot{id:CHAT.into(),title:local_scope.route().expected_title().into(),revision:"fixture-recovery-rev".into(),runs:vec![TextRun{start:1,end:text.encode_utf16().count()+1,text}]};
 let observed=local_scope.observe_reviewed_snapshot(&snap,&r).unwrap();
 let receipt=d.dispatch_legacy_fixture_snapshot(&observed,&mut gate,&lease).unwrap();assert_eq!(receipt.status,"completed");
 assert_eq!(receipt.result["content"],"1: synthetic exact receipt");
 let expected=hash(&serde_json::to_vec(&receipt).unwrap());
 // Simulate crash after the separate dispatcher terminal commit, before the
 // gate commits terminal state; no actual process or Doc access involved.
 drop(gate);drop(d);
 let mut gate=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert_eq!(gate.recover_expired(now+31).unwrap(),1);
 assert_eq!(gate.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
 assert!(!gate.finish(&lease,now+32,Completion::Completed,Some(&expected)).unwrap());
 let wrong=Dispatcher::create_legacy_test(&t.path.join("rust-stage-legacy-dispatch-wrongstore"),&local_scope).unwrap();
 assert_eq!(gate.reconcile_dispatch_receipt(CHAT,&r,&digest,&wrong,&expected,now+32),Err(Error::ReceiptMismatch));
 drop(wrong);
 let d=Dispatcher::open_legacy_test(&dir,&local_scope).unwrap();
 assert_eq!(gate.reconcile_dispatch_receipt(CHAT,&r,&digest,&d,&"0".repeat(64),now+32),Err(Error::ReceiptMismatch));
 assert_eq!(gate.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
 assert!(gate.reconcile_dispatch_receipt(CHAT,&r,&digest,&d,&expected,now+32).unwrap());
 assert_eq!(gate.terminal_digest(CHAT,&r).unwrap(),Some(TerminalDigest{state:"COMPLETED".into(),receipt_digest:expected.clone()}));
 assert!(!gate.reconcile_dispatch_receipt(CHAT,&r,&digest,&d,&expected,now+33).unwrap());
 assert_eq!(gate.claim(CHAT,&r,&digest,"worker-second",now+33,30).unwrap(),Claim::Denied(Decision::Consumed));
}
#[test]fn copied_lease_competing_dispatch_roots_get_only_one_durable_start_permit(){
 let t=Temp::new();let mut g=t.gate();
 let (r,d)=approve(&mut g,Protocol::Chatgpt,"ordinary-permit-race","grant-permit-race");
 assert_eq!(g.admit(CHAT,&r,11).unwrap(),Decision::Queued);
 let Claim::Granted(lease)=g.claim(CHAT,&r,&d,"worker-permit-01",12,30).unwrap()else{panic!("lease")};drop(g);
 let barrier=Arc::new(Barrier::new(2));let mut workers=vec![];
 for root_digest in ["a".repeat(64),"b".repeat(64)]{
   let path=t.root();let history=t.history.clone();let b=barrier.clone();let r=r.clone();let d=d.clone();let l=lease.clone();
   workers.push(std::thread::spawn(move||{let mut g=Gate::reopen(&path,scope(),history).unwrap();b.wait();
      (root_digest.clone(),g.consume_dispatch_permit(&l,CHAT,&r,"grant-permit-race",&d,None,&root_digest,13).unwrap())}));
 }
 let first=workers.remove(0).join().unwrap();let second=workers.remove(0).join().unwrap();
 assert_ne!(first.1,second.1);
 let winner=if first.1{first.0}else{second.0};
 let mut g=Gate::reopen(&t.root(),scope(),t.history.clone()).unwrap();
 assert!(!g.consume_dispatch_permit(&lease,CHAT,&r,"grant-permit-race",&d,None,&winner,14).unwrap());
 assert!(!g.consume_dispatch_permit(&lease,CHAT,&r,"grant-permit-race",&d,None,&"c".repeat(64),14).unwrap());
 assert!(!g.finish(&lease,15,Completion::Completed,Some(&hash(b"unverified ordinary digest"))).unwrap());
 assert_eq!(g.recover_expired(42).unwrap(),1);
 assert!(!g.consume_dispatch_permit(&lease,CHAT,&r,"grant-permit-race",&d,None,&winner,43).unwrap());
 assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
}
#[test]fn ordinary_terminal_completion_requires_exact_bound_dispatcher_receipt(){
 use eclipse_bridge_rust_experiment::{action_dispatch::Dispatcher,approved_runner::unix_now,legacy_docs_transport::{LegacyTestGate,NATIVE_TEST_MARKER},docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END}};
 let t=Temp::new();let mut gate=t.gate();let r=req(Protocol::Chatgpt,"ordinary-native-finish");
 let local_scope=LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-denied-live-chat-001","synthetic-denied-live-gem-001",CHAT,Protocol::Chatgpt).unwrap();
 let mut d=Dispatcher::create_legacy_test(&t.path.join("rust-stage-legacy-dispatch-complete"),&local_scope).unwrap();
 std::fs::write(d.read_workspace_path().join("sample.txt"),"synthetic terminal receipt\n").unwrap();
 let now=unix_now().unwrap();let binding=ApprovalBinding::reviewed(&scope(),CHAT,&r,"grant-complete-001",None,now,now+90).unwrap();let digest=binding.digest().unwrap();
 d.approve_legacy_local(&binding,&r).unwrap();gate.approve_local(&binding,&digest,&r,now).unwrap();gate.admit(CHAT,&r,now).unwrap();
 let Claim::Granted(lease)=gate.claim(CHAT,&r,&digest,"worker-complete",now,60).unwrap()else{panic!("lease")};
 let (a,b)=Protocol::Chatgpt.markers();let text=format!("{MANAGED_START}\nProvider: chatgpt\nTest fixture\n{MANAGED_END}\n{NATIVE_TEST_MARKER}\n{CHAT_START}\n{{}}\n{CHAT_END}\n{a}\n{}\n{b}\n",r.payload);
 let snap=Snapshot{id:CHAT.into(),title:local_scope.route().expected_title().into(),revision:"fixture-complete-rev".into(),runs:vec![TextRun{start:1,end:text.encode_utf16().count()+1,text}]};
 let observed=local_scope.observe_reviewed_snapshot(&snap,&r).unwrap();
 let receipt=d.dispatch_legacy_fixture_snapshot(&observed,&mut gate,&lease).unwrap();let expected=hash(&serde_json::to_vec(&receipt).unwrap());
 let now=unix_now().unwrap();
 assert!(!gate.finish(&lease,now,Completion::Completed,Some(&expected)).unwrap());
 assert_eq!(gate.finish_dispatch_receipt(&lease,CHAT,&r,&d,&"0".repeat(64),now),Err(Error::ReceiptMismatch));
 assert_eq!(gate.state(&r.id).unwrap().as_deref(),Some("RUNNING"));
 assert!(gate.finish_dispatch_receipt(&lease,CHAT,&r,&d,&expected,now).unwrap());
 assert!(!gate.finish_dispatch_receipt(&lease,CHAT,&r,&d,&expected,now).unwrap());
 assert_eq!(gate.terminal_digest(CHAT,&r).unwrap(),Some(TerminalDigest{state:"COMPLETED".into(),receipt_digest:expected}));
}
