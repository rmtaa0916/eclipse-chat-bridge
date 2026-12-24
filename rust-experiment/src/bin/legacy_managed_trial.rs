//! Explicit fixed four-request managed private test only. No production Docs,
//! arbitrary remote approvals, device actions or service replacement.
#[cfg(target_os="linux")]
fn run()->Result<(),&'static str>{
 use eclipse_bridge_rust_experiment::{android_notifications::{NativeConfig,TOAST_PATH,NOTIFICATION_PATH,HelperResult},terminal_dashboard::{self,Dashboard},actual_history,action_dispatch::Dispatcher,approved_runner::unix_now,global_admission::{ApprovalBinding,Gate,HistoryBinding,Scope},legacy_docs_transport::{IntentJournal,LegacyTestGate},legacy_rolling::RollingJournal,managed_native_stage::{Config,ManagedNative},managed_runtime::Limits,protocol::{Protocol,extended::parse_extended_request},review_registry::Registry};
 use sha2::{Digest,Sha256};use serde_json::{json,Value};
 use std::{env,fs::{self,OpenOptions},io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt,MetadataExt,PermissionsExt},path::Path,time::Duration,sync::atomic::{AtomicBool,Ordering}};
 const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
 fn own_dir(p:&Path)->bool{fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==unsafe{libc::geteuid()}&&m.permissions().mode()&0o777==0o700)&&p.canonicalize().is_ok_and(|q|q==p)}
 fn mkdir(p:&Path)->Result<(),&'static str>{fs::DirBuilder::new().mode(0o700).create(p).map_err(|_|"new private directory required")?;if !own_dir(p){return Err("private directory denied")}Ok(())}
 fn write(p:&Path,b:&[u8])->Result<(),&'static str>{let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"new private fixture required")?;f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"fixture write failed")}
 fn fixtures(p:Protocol)->[Value;2]{match p{Protocol::Chatgpt=>[json!({"id":"ordinary-managed-chat-read","action":"read_file","path":"demo.txt","start_line":1,"line_count":1}),json!({"id":"ordinary-managed-chat-list","action":"list_files","path":"/root/projects"})],Protocol::Gemini=>[json!({"id":"ordinary-managed-gem-run","action":"run","cwd":"trial","script":"printf 'stage12-native-managed-gemini'","timeout_seconds":5,"device_requirement":"background"}),json!({"id":"ordinary-managed-gem-read","action":"read_file","path":"demo.txt","start_line":1,"line_count":1})]}}
 let a:Vec<_>=env::args().skip(1).collect();if a.as_slice()==["fixtures"]{for p in [Protocol::Chatgpt,Protocol::Gemini]{for r in fixtures(p){println!("{}",r);}}return Ok(())}
 if a.len()!=5||!matches!(a[0].as_str(),"prepare"|"run"|"status")||a[4]!="LOCAL_FIXED_PRIVATE_MANAGED_TRIAL_ONLY"{return Err("usage: legacy_managed_trial fixtures | prepare|run|status ROOT TEST_CHAT_DOC TEST_GEM_DOC LOCAL_FIXED_PRIVATE_MANAGED_TRIAL_ONLY")}
 let root=Path::new(&a[1]);if !root.is_absolute()||!root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("rust-stage12-managed-trial-"))||!root.parent().is_some_and(|x|x.canonicalize().is_ok_and(|q|q==x)){return Err("isolated trial root denied")}
 let c=&a[2];let g=&a[3];let live_c=env::var("ECLIPSE_DOC_ID").map_err(|_|"existing live ChatGPT deny ID required")?;let live_g=env::var("ECLIPSE_GEMINI_DOC_ID").map_err(|_|"existing live Gemini deny ID required")?;
 let auth=env::var("ECLIPSE_RUST_TEST_AUTH_ROOT").map_err(|_|"dedicated staged auth root required")?;let auth=Path::new(&auth);if !auth.is_absolute()||auth.starts_with(root)||root.starts_with(auth){return Err("separate staged auth required")}
 let scope=Scope::new("ordinary-managed-stage12-fixed",c,g).map_err(|_|"scope denied")?;
 let route=|p|LegacyTestGate::new(Some(c),Some(g),&live_c,&live_g,if p==Protocol::Chatgpt{c}else{g},p).map_err(|_|"live route denied");let chat=route(Protocol::Chatgpt)?;let gem=route(Protocol::Gemini)?;
 let source=root.join("synthetic-source");let hroot=root.join("rust-stage-history-rehearsal-managed");let hpath=hroot.join("history-rehearsal.sqlite");let groot=root.join("rust-global-admission-managed");let rroot=root.join("rust-stage-review-registry-managed");
 let droot=|p|root.join(format!("rust-stage-review-dispatch-{}",if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"}));let jroot=|p|root.join(format!("rust-stage-legacy-intent-{}",if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"}));let rollroot=|p|root.join(format!("rust-stage-legacy-rolling-{}",if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"}));
 if a[0]=="prepare"{mkdir(root)?;mkdir(&source)?;let db=source.join("queue.sqlite");write(&db,b"")?;let db=rusqlite::Connection::open(db).map_err(|_|"synthetic db failed")?;db.execute_batch(SCHEMA).map_err(|_|"synthetic schema failed")?;drop(db);let out=actual_history::rehearse(&source.join("queue.sqlite"),&hroot,None).map_err(|_|"synthetic history failed")?;if out.runnable||!out.all_identities_hold{return Err("history refused")}}else if !own_dir(root){return Err("trial root not private")}
 let h=HistoryBinding::new(&hpath,&format!("{:x}",Sha256::digest(fs::read(&hpath).map_err(|_|"history missing")?))).map_err(|_|"history invalid")?;
 if a[0]=="prepare"{let mut gate=Gate::create(&groot,scope.clone(),h).map_err(|_|"global gate creation failed")?;let mut reg=Registry::create(&rroot,&scope,&chat,&gem).map_err(|_|"review registry denied")?;
  for (p,route) in [(Protocol::Chatgpt,&chat),(Protocol::Gemini,&gem)]{let mut d=Dispatcher::create_reviewed_test(&droot(p),route).map_err(|_|"new dispatcher denied")?;write(&d.read_workspace_path().join("demo.txt"),b"stage12-native-managed-read\n")?;mkdir(&d.script_workspace_path().join("trial"))?;mkdir(&jroot(p))?;IntentJournal::create(&jroot(p)).map_err(|_|"intent journal denied")?;mkdir(&rollroot(p))?;RollingJournal::create(&rollroot(p)).map_err(|_|"rolling journal denied")?;
   for payload in fixtures(p){let r=parse_extended_request(p,&payload.to_string()).map_err(|_|"invalid fixed request")?;let t=unix_now().map_err(|_|"clock unavailable")?;let b=ApprovalBinding::reviewed(&scope,route.id(),&r,&format!("local-{}",r.id),None,t,t+600).map_err(|_|"review binding denied")?;reg.register_local(&b,&r).map_err(|_|"fixed local review denied")?;reg.provision_local(p,route.id(),&r.id,&mut d,&mut gate).map_err(|_|"dual exact provision denied")?;}
  }println!("four exact locally reviewed fixtures provisioned; no network");return Ok(())
 }
 if a[0]=="run"{let config=Config{scope:scope.clone(),history:h.clone(),canonical_gate_root:groot.clone(),review_root:rroot.clone(),live_chat_deny:live_c,live_gem_deny:live_g,chat_dispatch_root:droot(Protocol::Chatgpt),gem_dispatch_root:droot(Protocol::Gemini),chat_intent_root:jroot(Protocol::Chatgpt),gem_intent_root:jroot(Protocol::Gemini),chat_rolling_root:rollroot(Protocol::Chatgpt),gem_rolling_root:rollroot(Protocol::Gemini),staging_auth_root:auth.to_owned(),limits:Limits::default()};
  let mut m=ManagedNative::open(config).map_err(|_|"managed private runtime refused")?;let mut count=0;let stop=m.stop_handle();
  if env::var("ECLIPSE_RUST_ANDROID_NOTICES").as_deref()==Ok("1"){
    match NativeConfig::reviewed(Some(Path::new(TOAST_PATH)),Some(Path::new(NOTIFICATION_PATH))).and_then(|cfg|m.enable_notifications(cfg)){Ok(())=>println!("Android notifications enabled."),Err(_)=>println!("Notifications unavailable; work continues.")}
  }
  let initial=m.dashboard_snapshot().map_err(|_|"local status unavailable")?;print!("{}",terminal_dashboard::render_stdout(&initial));let mut last:Option<Dashboard>=Some(initial);
  // Ctrl-C and SIGTERM request cooperative drain: no new wave is started;
  // scoped jobs already admitted are joined before the runtime returns.
  static SIGNAL_STOP:AtomicBool=AtomicBool::new(false);
  extern "C" fn signal_stop(_:libc::c_int){SIGNAL_STOP.store(true,Ordering::Release);}
  unsafe{libc::signal(libc::SIGINT,signal_stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,signal_stop as *const () as libc::sighandler_t);}
  let done=AtomicBool::new(false);let monitor=stop.clone();
  let result=std::thread::scope(|s|{let watch=s.spawn(||{while !done.load(Ordering::Acquire){if SIGNAL_STOP.load(Ordering::Acquire){monitor.request();break}std::thread::sleep(Duration::from_millis(100));}});
    let result=m.run_bounded(8,Duration::from_secs(5),|wave,dashboard|{count+=1;if last.as_ref()!=Some(dashboard){print!("{}",terminal_dashboard::render_stdout(dashboard));last=Some(*dashboard);}if wave.jobs.is_empty(){stop.request();}});done.store(true,Ordering::Release);watch.join().map_err(|_|"stop monitor failed")?;Ok::<_,&'static str>(result)
  })?;
  let notice=m.finish_notifications();if !notice.is_empty(){let accepted=notice.iter().filter(|o|o.toast==HelperResult::Accepted||o.notification==HelperResult::Accepted).count();println!("Android accepted {accepted} of {} notification events; display depends on Android.",notice.len());}
  result.map_err(|_|"managed trial stopped; recover exact receipts, never rerun uncertain jobs")?;
 }
 let gate=Gate::reopen(&groot,scope.clone(),h).map_err(|_|"global gate unavailable")?;let reg=Registry::open(&rroot,&scope,&chat,&gem).map_err(|_|"registry unavailable")?;drop(reg);let mut done=0;
 for (p,route) in [(Protocol::Chatgpt,&chat),(Protocol::Gemini,&gem)]{let rolling=RollingJournal::reopen(&rollroot(p)).map_err(|_|"rolling journal unavailable")?;for payload in fixtures(p){let r=parse_extended_request(p,&payload.to_string()).map_err(|_|"invalid fixture")?;if let Some(t)=gate.terminal_digest(route.id(),&r).map_err(|_|"terminal state unavailable")?{if t.state=="COMPLETED"&&rolling.is_confirmed(route.id(),&r.id,&t.receipt_digest).map_err(|_|"receipt mismatch")?{done+=1}}}}
 println!("MANAGED_PRIVATE_CONFIRMED={done}/4");if a[0]=="run"&&done!=4{return Err("private trial not complete; no execution retry")};Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),&'static str>{Err("Linux only")}
fn main(){if let Err(e)=run(){eprintln!("managed stage trial stopped: {e}");std::process::exit(1)}}
