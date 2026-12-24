//! Explicit, fixed benign ordinary-ID test on two NEW private legacy-layout
//! Docs. This is not a production watcher or general authorization receiver.
#[cfg(target_os="linux")]
fn run()->Result<(),&'static str>{
 use eclipse_bridge_rust_experiment::{actual_history,action_dispatch::Dispatcher,approved_runner::unix_now,auth::{AuthProvider,GoogleRefresh},global_admission::{Scope,HistoryBinding,Gate,ApprovalBinding,Decision},legacy_docs_transport::{LegacyTestGate,IntentJournal,NativeLegacySession},legacy_runtime_stage,protocol::{Protocol,extended::parse_extended_request}};
 use sha2::{Digest,Sha256};use serde_json::{json,Value};
 use std::{env,fs::{self,OpenOptions},io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt,MetadataExt,PermissionsExt},path::Path};
 const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
 fn own_dir(p:&Path)->bool{fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==unsafe{libc::geteuid()}&&m.permissions().mode()&0o777==0o700)&&p.canonicalize().is_ok_and(|q|q==p)}
 fn make_dir(p:&Path)->Result<(),&'static str>{fs::DirBuilder::new().mode(0o700).create(p).map_err(|_|"new private workspace required")?;if !own_dir(p){return Err("private workspace denied")}Ok(())}
 fn write_new(p:&Path,b:&[u8])->Result<(),&'static str>{let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"new fixture file required")?;f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"private fixture write failed")}
 fn fixed(p:Protocol)->Value{match p{Protocol::Chatgpt=>json!({"id":"ordinary-native-stage11-chat-read","action":"read_file","path":"demo.txt","start_line":1,"line_count":1}),Protocol::Gemini=>json!({"id":"ordinary-native-stage11-gem-run","action":"run","cwd":"trial","script":"printf 'stage11-native-gemini-fixture'","timeout_seconds":5,"device_requirement":"background"})}}
 fn previous(p:Protocol)->Option<Value>{if p==Protocol::Gemini{Some(json!({"id":"legacy-smoke-empty","status":"completed","action":"fixture","result":{}}))}else{None}}
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["fixtures"]{for p in [Protocol::Chatgpt,Protocol::Gemini]{println!("{}",fixed(p));}return Ok(())}
 if a.len()!=5||!matches!(a[0].as_str(),"prepare"|"execute"|"recover")||a[4]!="LOCAL_FIXED_PRIVATE_TRIAL_ONLY"{return Err("usage: legacy_runtime_trial fixtures | prepare|execute|recover ROOT TEST_CHAT_DOC TEST_GEM_DOC LOCAL_FIXED_PRIVATE_TRIAL_ONLY")}
 let root=Path::new(&a[1]);if !root.is_absolute()||!root.file_name().and_then(|v|v.to_str()).is_some_and(|s|s.starts_with("rust-stage11-native-trial-"))||!root.parent().is_some_and(|p|p.canonicalize().is_ok_and(|q|q==p)){return Err("private fresh trial root denied")}
 let c=&a[2];let g=&a[3];let live_c=env::var("ECLIPSE_DOC_ID").map_err(|_|"existing live ChatGPT deny ID required")?;let live_g=env::var("ECLIPSE_GEMINI_DOC_ID").map_err(|_|"existing live Gemini deny ID required")?;
 let auth=env::var("ECLIPSE_RUST_TEST_AUTH_ROOT").map_err(|_|"existing dedicated staging auth root required")?;
 let auth=Path::new(&auth);if !auth.is_absolute()||auth.starts_with(root)||root.starts_with(auth){return Err("separate staging auth required")}
 let scope=Scope::new("ordinary-native-stage11-fixed-trial",c,g).map_err(|_|"isolated routes denied")?;
 for p in [Protocol::Chatgpt,Protocol::Gemini]{let target=if p==Protocol::Chatgpt{c}else{g};LegacyTestGate::new(Some(c),Some(g),&live_c,&live_g,target,p).map_err(|_|"production route denied")?;}
 let source=root.join("synthetic-source");let hroot=root.join("rust-stage-history-rehearsal-fixture");let hpath=hroot.join("history-rehearsal.sqlite");let groot=root.join("rust-global-admission-fixture");
 let issued=if a[0]=="prepare"{
    make_dir(root)?;make_dir(&source)?;let db=source.join("queue.sqlite");write_new(&db,b"")?;let db=rusqlite::Connection::open(db).map_err(|_|"synthetic source failed")?;db.execute_batch(SCHEMA).map_err(|_|"synthetic schema failed")?;drop(db);
    let x=actual_history::rehearse(&source.join("queue.sqlite"),&hroot,None).map_err(|_|"synthetic history rehearsal failed")?;if !x.all_identities_hold||x.runnable{return Err("synthetic history refused")}
    let t=unix_now().map_err(|_|"clock unavailable")?;write_new(&root.join("issued"),t.to_string().as_bytes())?;t
 }else{if !own_dir(root){return Err("trial root not private")};let p=root.join("issued");let m=fs::symlink_metadata(&p).map_err(|_|"trial metadata missing")?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.nlink()!=1||m.permissions().mode()&0o777!=0o600||m.len()>20{return Err("unsafe trial metadata")};fs::read_to_string(p).map_err(|_|"trial metadata missing")?.parse::<u64>().map_err(|_|"invalid trial time")?};
 let bytes=fs::read(&hpath).map_err(|_|"synthetic history missing")?;let h=HistoryBinding::new(&hpath,&format!("{:x}",Sha256::digest(bytes))).map_err(|_|"synthetic history invalid")?;
 let mut gate=if a[0]=="prepare"{Gate::create(&groot,scope.clone(),h).map_err(|_|"global fixture creation failed")?}else{Gate::reopen(&groot,scope.clone(),h).map_err(|_|"global fixture reopen failed")?};
 for p in [Protocol::Chatgpt,Protocol::Gemini]{
    let (target,tag)=if p==Protocol::Chatgpt{(c,"chatgpt")}else{(g,"gemini")};let route=LegacyTestGate::new(Some(c),Some(g),&live_c,&live_g,target,p).map_err(|_|"route denied")?;
    let r=parse_extended_request(p,&fixed(p).to_string()).map_err(|_|"fixed fixture invalid")?;let b=ApprovalBinding::reviewed(&scope,target,&r,&format!("local-stage11-{tag}"),None,issued,issued+600).map_err(|_|"fixed binding invalid")?;let hd=b.digest().map_err(|_|"fixed approval digest invalid")?;
    let droot=root.join(format!("rust-stage-legacy-dispatch-{tag}"));let jroot=root.join(format!("rust-stage-legacy-journal-{tag}"));
    if a[0]=="prepare"{
      let mut d=Dispatcher::create_legacy_test(&droot,&route).map_err(|_|"new dispatcher denied")?;
      if p==Protocol::Chatgpt{write_new(&d.read_workspace_path().join("demo.txt"),b"stage11-native-chatgpt-fixture\n")?}else{make_dir(&d.script_workspace_path().join("trial"))?}
      let t=unix_now().map_err(|_|"clock unavailable")?;if gate.approve_local(&b,&hd,&r,t).map_err(|_|"global fixed approval denied")?!=Decision::Approved{return Err("fixed ID not fresh")};d.approve_legacy_local(&b,&r).map_err(|_|"local fixed approval denied")?;
      make_dir(&jroot)?;IntentJournal::create(&jroot).map_err(|_|"private journal denied")?;println!("{tag}: fixed local fixture prepared; no network");
    }else{
      let mut d=Dispatcher::open_legacy_test(&droot,&route).map_err(|_|"dispatcher reopen denied")?;let j=IntentJournal::reopen(&jroot).map_err(|_|"journal reopen denied")?;
      let mut auth=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"staged auth unavailable")?;
      let token=auth.access_token().map_err(|_|"staged auth failed")?.to_owned();let mut session=NativeLegacySession::open(route,j,token).map_err(|_|"private native test denied")?;
      let prev=previous(p);
      let result=if a[0]=="execute"{legacy_runtime_stage::run_native_once(&mut session,&mut gate,&mut d,&b,&r,prev.as_ref())}else{legacy_runtime_stage::recover_native_delivery(&mut session,&mut gate,&d,&b,&r,prev.as_ref())}.map_err(|_|"fixed trial held; never rerun uncertain execution")?;
      let receipt=d.verified_terminal_receipt(target,&r,&b.grant_id,None,&hd).map_err(|_|"terminal fixture proof unavailable")?;
      let expected=if p==Protocol::Chatgpt{receipt.result.get("content").and_then(Value::as_str)==Some("1: stage11-native-chatgpt-fixture")}else{receipt.result.get("stdout").and_then(Value::as_str)==Some("stage11-native-gemini-fixture")&&receipt.result.get("exit_code").and_then(Value::as_i64)==Some(0)};
      if !expected||receipt.status!="completed"{return Err("actual fixture output mismatch")}
      println!("{tag}: executed={} verified_receipt=true delivery={:?}",result.executed,result.delivery);
    }
 }
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),&'static str>{Err("Linux only")}
fn main(){if let Err(e)=run(){eprintln!("legacy stage trial stopped: {e}");std::process::exit(1)}}
