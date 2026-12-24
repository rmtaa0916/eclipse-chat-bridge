//! Bounded local owner-authorized real Docs fixture. No production launcher,
//! live state, external project data, or standing-policy modifications.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{actual_history,auth::{AuthProvider,GoogleRefresh},global_admission::{HistoryBinding,Scope},production_controller::{self,WorkerPaths,Cycle},production_review::{LocalReviewRoutes,RootPolicy,ApprovalQueue,confirm_local_tty},protocol::Protocol,runtime_profile::{ProfileRunner,RuntimeProfile,ReviewedPath,ReviewedTool,unix_now},installed_recipes::OwnerRecipe};
 use std::{env,path::Path,fs::{self,DirBuilder,OpenOptions},os::unix::fs::{DirBuilderExt,OpenOptionsExt},io::{Write,IsTerminal},process::{Command,Stdio},time::{Instant,Duration}};
 use rusqlite::Connection;
 use serde_json::json;
 use sha2::{Digest,Sha256};
 fn file(p:&Path,value:&[u8])->Result<(),String>{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).map_err(|e|format!("Create fixture file: {:?}",e.kind()))?;f.write_all(value).and_then(|_|f.sync_all()).map_err(|_|"Fixture write failed".into())}
 fn json_file(p:&Path,v:&serde_json::Value)->Result<(),String>{file(p,&serde_json::to_vec_pretty(v).map_err(|_|"Fixture JSON invalid")?)}
 fn dir(p:&Path)->Result<(),String>{DirBuilder::new().mode(0o700).create(p).map_err(|e|format!("Create fixture directory: {:?}",e.kind()))}
 fn digest(p:&Path)->Result<String,String>{Ok(format!("{:x}",Sha256::digest(fs::read(p).map_err(|_|"Fixture history hash refused")?)))}
 fn clipboard(s:&str){let helper=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");if helper.is_file(){if let Ok(mut child)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut input)=child.stdin.take(){let _=input.write_all(s.as_bytes());}let deadline=Instant::now()+Duration::from_secs(2);loop{match child.try_wait(){Ok(Some(_))=>break,Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(40)),_=>{let _=child.kill();let _=child.wait();break}}}}}}
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("registered_fixture_trial BASE FIXTURE_CHAT FIXTURE_GEM ORIGINAL_CHAT ORIGINAL_GEM CLEAN_CHAT CLEAN_GEM AUTH_ROOT REQUEST_ID");return Ok(())}
 if a.len()!=9||!std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){return Err("Exact local TTY fixture setup required: --help".into())}
 let base=Path::new(&a[0]);let parent=base.parent().ok_or("No fixture parent")?;
 if !base.is_absolute()||parent.canonicalize().map_err(|_|"Fixture parent unavailable")?!=parent||!base.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("eclipse-registered-fixture-"))||base.exists(){return Err("New visible fixture directory required".into())}
 let ids=[&a[1],&a[2],&a[3],&a[4],&a[5],&a[6]];
 if ids.iter().enumerate().any(|(i,id)|ids[..i].contains(id)){return Err("Fixture and four denied live routes must be distinct".into())}
 let routes=LocalReviewRoutes::new(&a[1],&a[2]).map_err(|_|"Invalid fixture routes")?;
 let original=LocalReviewRoutes::new(&a[3],&a[4]).map_err(|_|"Invalid original routes")?;
 let clean=LocalReviewRoutes::new(&a[5],&a[6]).map_err(|_|"Invalid clean routes")?;
 if !eclipse_bridge_rust_experiment::protocol::valid_id(&a[8]){return Err("Invalid exact request ID".into())}
 dir(base)?;
 let profile_root=base.join("rust-runtime-registered-chatgpt");
 let review=|p:&Path|->Result<ReviewedPath,String>{Ok(ReviewedPath{path:p.into(),canonical:p.canonicalize().map_err(|_|"Installed tool path unavailable")?})};
 let git=Path::new("/usr/bin/git");
 // Capability check before any Docs access. Full profile checks are not
 // weakened for PRoot; no direct ELF/memfd task is used.
 let profile=RuntimeProfile::review_local("registered-installed-git-fixture",&[review(Path::new("/usr/bin"))?],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)?}]).map_err(|e|format!("Installed Git profile refused: {e:?}; no Docs mutation"))?;
 let runner=ProfileRunner::create(&profile_root,routes.doc_for(Protocol::Chatgpt),profile).map_err(|e|format!("Profile creation refused: {e:?}; no Docs mutation"))?;
 let profile_digest=runner.profile_digest().to_owned();
 let policy_path=base.join("roots.json");
 json_file(&policy_path,&json!({"schema_version":1,"roots":[{"alias":"registered-fixture","path":runner.workspace(),"virtual_root":"/root/projects/registered-fixture","profile_digests":[profile_digest]}]}))?;
 let policy=RootPolicy::load_private(&policy_path).map_err(|e|format!("Fixture root refused: {e:?}"))?;
 let recipe_path=base.join("recipe.json");
 json_file(&recipe_path,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":profile_digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}))?;
 let recipe=OwnerRecipe::load_private(&recipe_path).map_err(|e|format!("Owner recipe refused: {e:?}"))?;
 let request_id=&a[8];
 let req=json!({"id":request_id,"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe.digest(),"device_requirement":"background"});
 drop(runner);
 // Build independent synthetic historical index; never load or modify a
 // production queue or use existing sensitive request history.
 let old=base.join("synthetic-history");dir(&old)?;let db=old.join("queue.sqlite");file(&db,b"")?;
 let c=Connection::open(&db).map_err(|_|"Synthetic history open failed")?;
 c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").map_err(|_|"Synthetic history schema failed")?;drop(c);
 let hroot=base.join("rust-stage-history-rehearsal-registered-fixture");
 actual_history::rehearse(&db,&hroot,None).map_err(|_|"Synthetic history rehearsal failed")?;
 let hpath=hroot.join("history-rehearsal.sqlite");
 let history=HistoryBinding::new(&hpath,&digest(&hpath)?).map_err(|_|"Fixture history binding refused")?;
 let scope=Scope::new("registered-actual-docs-fixture",routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Fixture scope refused")?;
 let state=base.join("rust-background-worker-registered-fixture-trial");
 let paths=WorkerPaths::initialize(&state,&routes,&scope,&history,&policy).map_err(|e|format!("Fixture state refused: {e:?}"))?;
 let n=unix_now().map_err(|_|"Clock unavailable")?;
 let manifest=base.join("owner-request.json");
 json_file(&manifest,&json!({"schema_version":1,"provider":"chatgpt","doc_id":routes.doc_for(Protocol::Chatgpt),"grant_id":format!("grant-{request_id}"),"root_alias":"registered-fixture","profile_digest":profile_digest,"issued_at":n,"expires_at":n+240,"request_json":req.to_string()}))?;
 let report=format!("REGISTERED_FIXTURE_SELECTOR\n{}\n",req);
 file(&base.join("selector.txt"),report.as_bytes())?;println!("{report}");clipboard(&report);
 let (candidate,confirmation)={let q=ApprovalQueue::open(&paths.review,&routes,&policy).map_err(|_|"Fixture queue unavailable")?;let candidate=q.review_file(&manifest).map_err(|e|format!("Fixture review refused: {e:?}"))?;drop(q);let confirmation=confirm_local_tty(&candidate).map_err(|_|"Owner did not approve exact harmless Git request")?;(candidate,confirmation)};
 let mut q=ApprovalQueue::open(&paths.review,&routes,&policy).map_err(|_|"Fixture approval queue unavailable")?;
 q.approve_local(&candidate,confirmation).map_err(|_|"Exact approval expired or changed")?;drop(q);
 let mut auth=AuthProvider::open(Path::new(&a[7]),GoogleRefresh::default()).map_err(|_|"Existing local OAuth unavailable")?;
 println!("Waiting for the exact request in the private test Doc; live route denied.");
 let start=Instant::now();
 let mut delivered=None;
 while start.elapsed()<Duration::from_secs(150)&&unix_now().map_err(|_|"Clock unavailable")?<n+220{
  match production_controller::cycle_registered_fixture(&paths,&routes,&scope,&history,&policy,&original,&clean,&mut auth,Protocol::Chatgpt,request_id,&profile_root,&recipe_path){
   Ok(Cycle::Delivered)=>{delivered=Some("delivered");break},
   Ok(Cycle::Recovered)=>{delivered=Some("recovered");break},
   Ok(Cycle::Deferred)=>std::thread::sleep(Duration::from_secs(4)),
   Ok(c)=>return Err(format!("Fixture stopped: {c:?}; no automatic replay")),
   Err(e)=>return Err(format!("Fixture stopped safely: {e:?}")),
  }
 }
 let Some(done)=delivered else{return Err("No matching verified terminal receipt within fixture deadline; live unchanged".into())};
 let replay=production_controller::cycle_registered_fixture(&paths,&routes,&scope,&history,&policy,&original,&clean,&mut auth,Protocol::Chatgpt,request_id,&profile_root,&recipe_path).map_err(|e|format!("Receipt-only duplicate check refused: {e:?}"))?;
 if replay!=Cycle::Idle{return Err(format!("Unexpected duplicate check: {replay:?}; no live change"))}
 let report=format!("REGISTERED_DOCS_FIXTURE: PASS\nrequest_id={request_id}\nrecipe_digest={}\nverified_receipt={done}\nduplicate_cycle=idle\nproduction_unchanged=true\n",recipe.digest());
 file(&base.join("result.txt"),report.as_bytes())?;print!("{report}");clipboard(&report);Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux fixture only; native Android policy and runtime remain distinct.".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
