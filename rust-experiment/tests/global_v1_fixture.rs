#![cfg(target_os="linux")]
//! Isolated full-chain synthetic fixture; no real Docs network or credentials.
use eclipse_bridge_rust_experiment::{actual_history,action_dispatch::Dispatcher,approved_runner::unix_now,global_admission::{Scope,HistoryBinding,ApprovalBinding,Gate,Decision,Claim,Completion},docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END},legacy_docs_compat::{self as legacy,Route,LocalTerminal,Support},protocol::{Protocol,extended::parse_extended_request}};
use serde_json::json;
use sha2::{Digest,Sha256};
use std::{fs,path::PathBuf,os::unix::fs::{DirBuilderExt,PermissionsExt},time::{SystemTime,UNIX_EPOCH}};
const CHAT:&str="synthetic-native-v1-chatgpt-001";
const GEM:&str="synthetic-native-v1-gemini-002";
const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn snapshot(route:&Route,body:String,rev:&str)->Snapshot{Snapshot{id:route.id().into(),title:route.expected_title().into(),revision:rev.into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}}
#[test]fn v1_observation_global_history_admission_exact_dispatch_and_mock_receipt_no_replay(){
    let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-global-v1-fixtures-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));
    fs::DirBuilder::new().mode(0o700).create(&t.0).unwrap();
    let source_dir=t.0.join("source");fs::DirBuilder::new().mode(0o700).create(&source_dir).unwrap();
    let source=source_dir.join("queue.sqlite");let c=rusqlite::Connection::open(&source).unwrap();fs::set_permissions(&source,fs::Permissions::from_mode(0o600)).unwrap();c.execute_batch(SCHEMA).unwrap();
    let old=parse_extended_request(Protocol::Chatgpt,&json!({"id":"ordinary-prior-01","action":"read_file","path":"demo.txt"}).to_string()).unwrap();
    c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at,doc_synced) VALUES (?1,'chatgpt','synthetic-old-doc',?2,'read_file','synthetic','COMPLETED',0.0,1)",rusqlite::params![old.id,old.fingerprint]).unwrap();drop(c);
    let history_root=t.0.join("rust-stage-history-rehearsal-fixture");let h=actual_history::rehearse(&source,&history_root,None).unwrap();assert_eq!(h.identity_rows,1);
    let index=history_root.join("history-rehearsal.sqlite");let history=HistoryBinding::new(&index,&hash(&fs::read(&index).unwrap())).unwrap();
    let scope=Scope::new("synthetic-v1-epoch",CHAT,GEM).unwrap();let gate_root=t.0.join("rust-global-admission-fixture");let mut gate=Gate::create(&gate_root,scope.clone(),history.clone()).unwrap();
    let route=Route::new(Some(CHAT),Some(GEM),CHAT,Protocol::Chatgpt).unwrap();
    let r=parse_extended_request(Protocol::Chatgpt,&json!({"id":"rustfixture-v1-read-01","action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap();
    let (a,b)=Protocol::Chatgpt.markers();let text=format!("{MANAGED_START}\nProvider: chatgpt\nPreserve reference 😀\n{MANAGED_END}\n{CHAT_START}\n{{}}\n{CHAT_END}\nDocumentation retained\n{a}\n{}\n{b}\n{a}\n{}\n{b}\n",r.payload,old.payload);
    let doc=snapshot(&route,text.clone(),"synthetic-rev1");let observed=legacy::inspect(&route,&doc).unwrap();
    assert_eq!(observed.requests.len(),2);assert!(observed.requests.iter().any(|i|i.id==r.id&&i.python_fingerprint.as_deref()==Some(r.fingerprint.as_str())&&i.support==Support::InertCompatible));
    let now=unix_now().unwrap();assert_eq!(gate.admit(CHAT,&old,now).unwrap(),Decision::HistoricalExact);assert_eq!(gate.admit(CHAT,&r,now).unwrap(),Decision::MissingApproval);
    // Provision both local grants independently, never from the Doc.
    let mut d=Dispatcher::create(&t.0.join("rust-stage-dispatch-fixture"),CHAT).unwrap();fs::write(d.read_workspace_path().join("demo.txt"),"synthetic exact local read\n").unwrap();
    let grant=ApprovalBinding::reviewed(&scope,CHAT,&r,"local-v1-grant",None,now,now+90).unwrap();let gd=grant.digest().unwrap();assert_eq!(gate.approve_local(&grant,&gd,&r,now).unwrap(),Decision::Approved);
    d.approve_local("local-v1-grant",&r,now+90).unwrap();assert_eq!(gate.admit(CHAT,&r,now).unwrap(),Decision::Queued);
    let other=parse_extended_request(Protocol::Gemini,&r.payload.to_string()).unwrap();assert_eq!(gate.admit(GEM,&other,now).unwrap(),Decision::Conflict);
    let Claim::Granted(lease)=gate.claim(CHAT,&r,&gd,"worker-v1-demo",now,60).unwrap() else {panic!("exact lease absent")};
    let receipt=d.dispatch(CHAT,&r).unwrap();assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["content"],"1: synthetic exact local read");
    assert_eq!(d.receipt(&r.id).unwrap(),Some(receipt.clone()));let receipt_digest=hash(&serde_json::to_vec(&receipt).unwrap());
    assert!(gate.finish(&lease,unix_now().unwrap(),Completion::Completed,Some(&receipt_digest)).unwrap());
    assert_eq!(gate.terminal_digest(CHAT,&r).unwrap().unwrap().receipt_digest,receipt_digest);
    let terminal=LocalTerminal::from_local(&route,&r.id,&r.fingerprint,json!({"action":receipt.action,"status":receipt.status,"result":receipt.result})).unwrap();
    let plan=legacy::plan_latest(&route,&doc,&terminal,None).unwrap().unwrap();let edited=plan.mock_compare_apply(&route,&doc,"synthetic-rev2").unwrap();plan.verify_readback(&route,&edited).unwrap();
    let edited_text=edited.runs.iter().map(|r|r.text.as_str()).collect::<String>();assert!(edited_text.contains("Documentation retained"));assert!(edited_text.contains(&old.payload.to_string()));
    let inspected=legacy::inspect(&route,&edited).unwrap();assert_eq!(inspected.latest_receipt_id.as_deref(),Some(r.id.as_str()));assert_eq!(inspected.requests.len(),2);
    drop(gate);let mut gate=Gate::reopen(&gate_root,scope,history).unwrap();assert_eq!(gate.admit(CHAT,&r,unix_now().unwrap()).unwrap(),Decision::Consumed);assert!(matches!(gate.claim(CHAT,&r,&gd,"worker-v1-demo",unix_now().unwrap(),60).unwrap(),Claim::Denied(_)));assert!(d.dispatch(CHAT,&r).is_err());
}
