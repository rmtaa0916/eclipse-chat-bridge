//! Local initialization, marker-checked rehearsal and production launch.
//! Actual production requires verified drained legacy processes, persistent
//! launch fence, exact history, held service locks and local TTY authorization.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},global_admission::{HistoryBinding,Scope},
 production_controller::{self,WorkerPaths,NativeMode,Cycle,Error},production_review::{LocalReviewRoutes,RootPolicy,StandingAuthorization},production_docs_read::ProductionReadSession,runtime_profile::ProfileRunner,worker_poll::{WorkerPoll,DirectPriority,timing_log::{TimingLog,DocsIntakeDiagnostic}},
 production_drain::DrainGuard,production_interlock::{self,Interlock},approved_runner::unix_now,protocol::Protocol,
 android_notifications::{NativeConfig,activate_execution_notifications,TOAST_PATH,NOTIFICATION_PATH},visual_dashboard::{LiveView,ViewRole,Notice}};
 use std::{env,path::Path,io::{self,Write,IsTerminal,BufRead,Read},sync::atomic::{AtomicBool,Ordering},time::Duration};
 use sha2::{Digest,Sha256};
 let mut a:Vec<_>=env::args().skip(1).collect();
 let capability_inputs=if a.len()>=3&&a[a.len()-3]=="--capability-policy"{let n=a.len()-3;let args=(a[n+1].clone(),a[n+2].clone());a.truncate(n);Some(args)}else{None};
 let native_fs=if a.len()>=4&&a[a.len()-4]=="--native-fs"{
  if !matches!(a.first().map(String::as_str),Some("resume"|"resume-generation"|"review-generation")){return Err("Native filesystem explicitly requires existing non-generation resume and independently reviewed native policy".into())}
  let n=a.len()-4;
  let issuer=eclipse_bridge_rust_experiment::production_native_fs::NativeFsIssuer::load(Path::new(&a[n+1]),&a[n+2],Path::new(&a[n+3])).map_err(|e|format!("Owner native filesystem policy refused: {e:?}"))?;
  a.truncate(n);Some(issuer)
 }else{None};
 use eclipse_bridge_rust_experiment::managed_transport::{self,ManagedSupervisor,TransportState};
 if a.first().is_some_and(|v|matches!(v.as_str(),"managed-transport"|"managed-transport-generation")){return managed_transport::child(&a)}
 if a.first().is_some_and(|v|matches!(v.as_str(),"transport-autostart-enable"|"transport-autostart-disable"|"transport-autostart-status")){if a.len()!=4{return Err("transport-autostart-enable|disable|status INGRESS_ROOT ROUTES ROOT_POLICY".into())}return managed_transport::owner_command(&a[0],Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]))}
 let generation_mode=matches!(a.first().map(String::as_str),Some("resume-generation"|"status-watch-generation"|"review-generation"));
 let resume_mode=matches!(a.first().map(String::as_str),Some("resume"|"resume-generation"));
 let watch_mode=matches!(a.first().map(String::as_str),Some("status-watch"|"status-watch-generation"));
 if a.as_slice()==["--help"]{println!("init ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\ninit-after-review ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH\nfixture ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT OLD_ROUTES CLEAN_ROUTES [PROFILE_ROOT]\nserve ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT DRAIN_MANIFEST MANIFEST_SHA [PROFILE_ROOT_PARENT]\nresume ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT DRAIN_MANIFEST MANIFEST_SHA PROFILE_ROOT_PARENT [STANDING_POLICY [HTTPS_INGRESS_ROOT]]\nstatus-watch ROOT ROUTES ROOT_POLICY HISTORY_DB HISTORY_SHA EPOCH [STANDING_POLICY]\nResume requires a previously confirmed receipt and the intact legacy fence; standing policy is optional.\ntransport-autostart-enable|transport-autostart-disable|transport-autostart-status INGRESS_ROOT ROUTES ROOT_POLICY\nresume-generation|status-watch-generation ROOT ROUTES CANDIDATE_POLICY HISTORY_DB HISTORY_SHA EPOCH AUTH_ROOT DRAIN_MANIFEST DRAIN_MANIFEST_SHA PROFILE_PARENT - ACTIVE_INGRESS_ROOT GENERATION_MANIFEST GENERATION_MANIFEST_SHA OLD_POLICY OLD_REGISTRY CANDIDATE_REGISTRY OLD_INGRESS_ROOT\nreview-generation uses the same 19 arguments followed by one exact request file; owner-local registered-only review. For signed capability Docs enrollment use docs-enroll-chatgpt or docs-enroll-gemini instead, with the exact active --native-fs and --capability-policy arguments.");return Ok(())}
 let valid=match a.first().map(String::as_str){
  Some("init"|"init-after-review")=>a.len()==7,
  Some("status-watch")=>a.len()==7||a.len()==8,
  Some("fixture"|"serve")=>a.len()==10||a.len()==11,
  Some("resume")=>matches!(a.len(),11|12|13),
  Some("resume-generation"|"status-watch-generation")=>a.len()==19,
  Some("review-generation")=>a.len()==20,
  _=>false
 };
 if !valid{return Err("Use --help. Explicit private local paths are required.".into())}

 let root=Path::new(&a[1]);let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Private routes refused")?;
 let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Working root policy refused")?;
 let capability_policy=if let Some((file,sha))=&capability_inputs{if native_fs.is_none()||!matches!(a[0].as_str(),"resume-generation"|"review-generation"){return Err("Capability policy requires existing signed generation and explicit native owner policy".into())}Some(eclipse_bridge_rust_experiment::owner_capabilities::CapabilityPolicy::load(Path::new(file),sha,&routes,&policy).map_err(|e|format!("Owner capability policy refused: {e:?}"))?)}else{None};
 let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|_|"Historical index unavailable")?;
 let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
 if a[0]=="init"{WorkerPaths::initialize(root,&routes,&scope,&history,&policy).map_err(|e|format!("Local initialization refused: {e:?}"))?;println!("Local worker state initialized. No jobs executed.");return Ok(())}
 if a[0]=="init-after-review"{WorkerPaths::initialize_after_review(root,&routes,&scope,&history,&policy).map_err(|e|format!("Post-drain initialization refused: {e:?}"))?;println!("Final history and reviewed worker state initialized. No jobs executed.");return Ok(())}
 let paths=WorkerPaths::under(root).map_err(|_|"Worker state unavailable")?;
 let generation=if generation_mode{Some((if resume_mode||watch_mode{production_controller::generation_from_launch_args_for_worker(&paths,&routes,&scope,&history,&policy,&a[..19])}else{production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&policy,&a[..19])}).map_err(|e|format!("Owner-pinned generation refused: {e:?}"))?)}else{None};
 if native_fs.is_some()&&generation.as_ref().is_some_and(|g|!g.is_chained()&&capability_policy.as_ref().is_none_or(|c|!g.capability_generation_authorized(c.digest()))){return Err("Native scope requires exact signed owner-committed generation".into())}
 // Explicit owner-local review for the selected generation. The guarded
 // queue is released while the owner reviews and reopened with the same
 // manifest/retired IDs before persisting one exact registered approval.
 if a[0]=="review-generation"{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required.".into())}
  let selected=generation.as_ref().ok_or("Generation unavailable")?;
  if matches!(a[19].as_str(),"docs-enroll-chatgpt"|"docs-enroll-gemini"){
   let p=if a[19]=="docs-enroll-chatgpt"{Protocol::Chatgpt}else{Protocol::Gemini};
   let c=capability_policy.as_ref().ok_or("Exact active capability policy required")?;
   let i=native_fs.as_ref().ok_or("Exact native issuer required")?;
   let ingress=eclipse_bridge_rust_experiment::https_ingress::Ingress::open(Path::new(&a[12]),&routes,&policy).map_err(|_|"Active signed scope unavailable")?;
   let mut auth=AuthProvider::open(Path::new(&a[7]),GoogleRefresh::default()).map_err(|_|"OAuth unavailable")?;
   let token=auth.access_token().map_err(|_|"OAuth unavailable")?.to_owned();
   let mut reader=ProductionReadSession::open_local(&routes,p,token).map_err(|_|"Owner request Docs route unavailable")?;
   production_controller::owner_review_docs_enrollment(selected,&routes,&policy,&ingress,c,i,&mut reader).map_err(|e|format!("Docs enrollment not installed: {e:?}"))?;
   return Ok(())
  }
  let queue=selected.open_active_review().map_err(|e|format!("Review queue refused: {e:?}"))?;
  let candidate=queue.review_file(Path::new(&a[19])).map_err(|e|format!("Request refused: {e:?}"))?;drop(queue);
  let approval=eclipse_bridge_rust_experiment::production_review::confirm_local_tty(&candidate).map_err(|e|format!("Review cancelled: {e:?}"))?;
  selected.open_active_review().map_err(|e|format!("Review queue refused: {e:?}"))?.approve_local(&candidate,approval).map_err(|e|format!("Exact approval refused: {e:?}"))?;
  println!("One exact registered request approved locally. No action executed.");return Ok(())
 }
 if watch_mode{
  use std::{fs::OpenOptions,os::unix::{fs::OpenOptionsExt,io::AsRawFd}};
  static VIEW_STOP:AtomicBool=AtomicBool::new(false);
  extern "C" fn stop_view(_:libc::c_int){VIEW_STOP.store(true,Ordering::Release)}
  unsafe{libc::signal(libc::SIGINT,stop_view as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop_view as *const () as libc::sighandler_t);}
  let standing=if generation_mode{Some(false)}else{a.get(7).map(|p|StandingAuthorization::load(Path::new(p),&routes,&policy).is_ok())};
  let ui=LiveView::start(ViewRole::Viewer,standing);
  let mut last=None;
  while !VIEW_STOP.load(Ordering::Acquire){
   let lock=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/root/.local/state/eclipse-chat-bridge/legacy-launch.lock").map_err(|_|"Legacy fence unavailable")?;
   let rc=unsafe{libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)};
   if rc==0{drop(ui);println!("Execution worker is stopped. Run BRIDGE to resume.");return Ok(())}
   if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::WouldBlock{return Err("Cannot verify worker lock.".into())}
   drop(lock);
   match if let Some(selected)=generation.as_ref(){production_controller::dashboard_snapshot_generation(&paths,&routes,&scope,&history,selected)}else{production_controller::dashboard_snapshot(&paths,&routes,&scope,&history,&policy)}{
    Ok(current) if last.as_ref()!=Some(&current)=>{if ui.active(){ui.snapshot(current)}else{print!("{}",eclipse_bridge_rust_experiment::terminal_dashboard::render_production_stdout(&current));io::stdout().flush().ok();}last=Some(current);}
    _=>{}
   }
   for _ in 0..12{if VIEW_STOP.load(Ordering::Acquire){break}std::thread::sleep(Duration::from_millis(250));}
  }
  return Ok(())
 }
 let mut auth=AuthProvider::open(Path::new(&a[7]),GoogleRefresh::default()).map_err(|_|"OAuth unavailable")?;
 if a[0]=="fixture"{
  let old=LocalReviewRoutes::load_private(Path::new(&a[8])).map_err(|_|"Original route deny list unavailable")?;
  let clean=LocalReviewRoutes::load_private(Path::new(&a[9])).map_err(|_|"Clean production route deny list unavailable")?;
  let mode=NativeMode::PrivateFixture{original:&old,clean_release:&clean};
  let mut delivered=0;
  for _ in 0..4{
   let c=production_controller::cycle(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,|proof|{
    match proof.profile_digest(){None=>Ok(None),Some(d)=>{let p=a.get(10).ok_or(Error::Profile)?;ProfileRunner::open(Path::new(p),proof.doc_id(),d).and_then(|v|v.reviewed_profile()).map(Some).map_err(|_|Error::Profile)}}
   }).map_err(|e|format!("Private fixture held: {e:?}"))?;
   match c{Cycle::Delivered|Cycle::Recovered=>{delivered+=1;println!("Verified result delivered.");},Cycle::Idle=>break,Cycle::Deferred=>{println!("Waiting for exact reviewed request.");break;},_=>return Err(format!("Private fixture held: {c:?}"))}
  }
  println!("Private fixture cycle returned. Verified deliveries: {delivered}.");return Ok(())
 }
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Production launch requires the owner's local terminal review.".into())}
 let drain=if resume_mode{
   let witness=if let Some(selected)=generation.as_ref(){selected.resume_witness(&paths,&scope,&history)}else{production_controller::resume_witness(&paths,&routes,&scope,&history,&policy)}.map_err(|e|format!("Previously verified installation refused: {e:?}"))?;
   DrainGuard::acquire_resume(Path::new(&a[8]),&a[9],&witness,routes.route_digest()).map_err(|e|e.code())?
 }else{DrainGuard::acquire_production(Path::new(&a[8]),&a[9]).map_err(|e|e.code())?};
 if !drain.matches_history(&history){return Err("Historical snapshot does not match the drained legacy service.".into())}
 let n=unix_now().map_err(|_|"Clock unavailable")?;
 let binding=drain.review_binding(n,n+300).map_err(|e|e.code())?;
 let digest=binding.digest().map_err(|_|"Drain binding unavailable")?;
 let route_digest=routes.route_digest().to_owned();
 let consent=format!("{:x}",Sha256::digest(format!("production-activate-v1\n{digest}\n{route_digest}\n{}",policy.digest()).as_bytes()));
 let standing_config=if generation_mode{None}else{match a.get(11){Some(path)=>match StandingAuthorization::load(Path::new(path),&routes,&policy){Ok(v)=>Some(v),Err(_)=>{println!("Standing authorization expired or unavailable. Manual review remains available.");None}},None=>None}};
 if resume_mode&&(standing_config.is_some()||generation.is_some()){
  // A local TTY invocation of the registered resume command is the owner action.
  // A previously confirmed native receipt and exact intact fence are mandatory.
  if generation_mode{println!("Resuming the owner-reviewed registered generation.");}else{println!("Resuming the previously verified Bridge with its existing standing authorization.");}
 }else{
 println!("Rust background Bridge ready for local review.\nLegacy service drained and restart fenced.\nRoute digest: {route_digest}\nHistory: {}\nType ACTIVATE {consent} to start the native worker. Enter cancels.",history.sha256);
 print!("> ");io::stdout().flush().map_err(|_|"Terminal unavailable")?;
 let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Terminal unavailable")?;
 if line.trim_end_matches(['\r','\n'])!=format!("ACTIVATE {consent}"){return Err("Cancelled; persistent legacy hold retained. No worker started.".into())}
 }
 let interlock:Interlock=production_interlock::Interlock::acquire_production(&binding,&digest,||drain.observe().map(|x|x.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|e|format!("Production lock refused: {e:?}"))?;
 let mode=NativeMode::Production{guard:&interlock,reviewed_route_digest:&route_digest};
 static STOP:AtomicBool=AtomicBool::new(false);
 extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release)}
 unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t);libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t);}
 let notifier=NativeConfig::reviewed(Some(Path::new(TOAST_PATH)),Some(Path::new(NOTIFICATION_PATH))).and_then(activate_execution_notifications).ok();
 println!("Eclipse Bridge • Rust\nRunning • background jobs only\nWaiting for locally approved requests.");
 let mut delivered=0u64;let mut prior=None;let mut dashboard=None;let mut failures=0u8;
 let mut preflight_busy_failures=0u8;
 let mut standing=standing_config;
 let mut seen:[Option<String>;2]=[None,None];let mut next_provider=0usize;
 let origin=std::time::Instant::now();let mut cadence=WorkerPoll::new();
 let mut timing_log=TimingLog::open(root).ok();
 let mut last_timing:Option<std::time::Instant>=None;let mut prior_admission=None;let mut direct_priority=DirectPriority::default();
 if timing_log.is_none(){eprintln!("Optional private timing journal unavailable.");}
 let ui=LiveView::start(ViewRole::Worker,Some(standing.is_some()));
 if standing.is_some()&&!ui.active(){println!("Standing authorization enabled in this worker. No second policy session needed.");}

 let mut registry_seen:Option<String>=None;
 // Same fixed local route and provider; retain each HTTP connection pool.
 let mut readers:[Option<ProductionReadSession>;2]=[None,None];
 let profile_parent=a.get(10).map(|p|Path::new(p));
 // Direct transport is opt-in only by an explicit owner-local launch argument.
 // Existing launcher arguments and Docs-only behavior remain unchanged.
 let ingress=match a.get(12){Some(root)=>Some(eclipse_bridge_rust_experiment::https_ingress::Ingress::open(Path::new(root),&routes,&policy).map_err(|_|"Direct ingress root refused")?),None=>None};
 if ingress.is_some(){println!("Owner-enrolled HTTPS ingress enabled; same registered worker and queue.");}
 // The exact production interlock is already acquired. A second BRIDGE status view returns above and cannot launch a transport.
 let mut transport=if a.get(12).is_some()&&resume_mode{Some(ManagedSupervisor::new())}else{None};let mut transport_state=if transport.is_some(){TransportState::Starting}else{TransportState::Off};
 ui.transport(Some(transport_state));if !ui.active(){println!("{}",transport_state.label());}
 let mut receipt_only=false;

 let mut maintenance_ctx=None;let mut maintenance_reported=None;
 let mut maintenance_tick=||->(bool,bool){
  use eclipse_bridge_rust_experiment::core_artifact_install::maintenance;
  if !generation_mode||!resume_mode||!maintenance::policy_present(&a[..19]){return (false,false)}
  let (Some(g),Some(h))=(generation.as_ref(),ingress.as_ref())else{return (false,false)};
  if maintenance_ctx.is_none(){match maintenance::context(&a[..19]){
   Ok(v)=>maintenance_ctx=Some(v),Err(_)=>return (false,false)
  }}
  let Some(ctx)=maintenance_ctx.as_mut()else{return (false,false)};
  let active=match ctx.poll(){Ok(Some(r))=>r,_=>{
   // A previously authenticated freeze may survive an invalid/changed
   // staging file; keep new intake closed until it expires or is revoked.
   return (maintenance::blocks_submissions(&a[..19],std::process::id()).unwrap_or(false),false)
  }};
  if ctx.freeze(&active,h).is_err(){return (maintenance::blocks_submissions(&a[..19],std::process::id()).unwrap_or(false),false)}
  if maintenance_reported.as_deref()!=Some(active.id()){
   println!("Authenticated core maintenance freeze. Existing work and receipt recovery continue; new intake paused.");
   maintenance_reported=Some(active.id().to_owned());
  }
  // Never claim lock release or V3 idle. This is an exact drained snapshot
  // under the current core's held interlock; installer rechecks all locks.
  if let Ok(inventory)=g.direct_core_install_inventory(&paths,&scope,&history,h){
   if interlock.assert_production_intact().is_ok()&&drain.assert_fence_intact().is_ok()&&ctx.ready(&active,&inventory,h).is_ok(){
    println!("CORE_MAINTENANCE_DRAIN_READY {}. Core exiting normally; external supervisor must verify actual lock release and native V3 idle.",active.id());
    return (true,true)
   }
  }
  (true,false)
 };
 let registry_path=if generation_mode{Some(Path::new(&a[17]).to_path_buf())}else{profile_parent.map(|p|p.join("registered-recipes.json"))};
 while !STOP.load(Ordering::Acquire){
  if let Some(n)=&notifier{let missed=n.take_missed();if missed>0{log::warn!("Bridge notifications unavailable for {missed} execution events");}}
  let ingress_stamp=ingress.as_ref().and_then(|v|v.wake_stamp().ok());
  let maintenance_stamp=eclipse_bridge_rust_experiment::core_artifact_install::maintenance::wake_stamp(&a);
  let(maintenance_freeze,maintenance_ready)=maintenance_tick();if maintenance_ready{break}
  drain.assert_fence_intact().map_err(|e|e.code())?;
  interlock.assert_production_intact().map_err(|_|"Production interlock lost")?;
  // No new child while maintenance is frozen. Existing managed transport
  // remains available for authenticated status and ACK until core drain.
  if let(Some(v),Some(root))=(transport.as_mut(),a.get(12)){
   let state=v.tick(Path::new(root),&routes,&policy,&a,!maintenance_freeze);
   if state!=transport_state{transport_state=state;ui.transport(Some(state));if !ui.active(){println!("{}",state.label());}}
  }
  let registry=registry_path.as_ref().and_then(|p|eclipse_bridge_rust_experiment::installed_recipes::RegisteredRegistry::load(p,&routes,&policy).ok());
  let live_digest=registry.as_ref().map(|v|v.digest().to_owned());
  if live_digest!=registry_seen{seen=[None,None];registry_seen=live_digest;}
  let hint=ingress.as_ref().and_then(|v|v.pending_hint().ok().flatten());
  let prefer_direct=direct_priority.prefer(hint);
  let newly_direct=||DirectPriority::newly_arrived(hint,ingress.as_ref().and_then(|v|v.pending_hint().ok().flatten()));
  let mut intake_duration=None;let mut metadata_reads=0u8;let mut body_reads=0u8;let mut intake_granted=false;let mut intake_failed=false;
  let mut docs_intake=Vec::with_capacity(2);
  // Native cycle performs the existing recovery, exact approval and permit
  // gates. A newly accepted proposal should not wait behind two remote
  // Docs provider requests whose combined bounded timeouts may exceed 60s.
  if preflight_busy_failures==0&&failures==0&&!receipt_only&&!maintenance_freeze&&!prefer_direct&&(standing.is_some()||registry.is_some()||ingress.is_some())&&cadence.due(origin.elapsed()){
   cadence.started(origin.elapsed());let intake_started=std::time::Instant::now();
   {
    if standing.is_some()&&a.get(11).and_then(|p|StandingAuthorization::load(Path::new(p),&routes,&policy).ok()).is_none(){
      standing=None;ui.standing(Some(false));println!("Old standing authorization expired or revoked. Manual review remains available.");
    }
    let attempt=(||->Result<(),String>{
     // One grant immediately before dispatch. Waiting behind a slow profiled
     // command must not consume the next provider's authorization lifetime.
     { let Some(mut q)=production_controller::open_review_for_worker(&paths,&routes,&policy,generation.as_ref()).map_err(|e|format!("Review generation refused: {e:?}"))? else{return Ok(())};
       if !q.list_approved().map_err(|e|format!("Standing queue inventory: {e:?}"))?.is_empty(){return Ok(())} }
     for offset in 0..2{
      if newly_direct(){break}
      let i=(next_provider+offset)%2;let p=[Protocol::Chatgpt,Protocol::Gemini][i];
      if readers[i].is_none(){
       let token=auth.access_token().map_err(|_|"Standing authorization connection unavailable")?.to_owned();
       readers[i]=Some(ProductionReadSession::open_local(&routes,p,token).map_err(|_|"Standing route unavailable")?);
      }
      if newly_direct(){break}
      let reader=readers[i].as_mut().ok_or("Standing route unavailable")?;
      reader.refresh_from(&mut auth).map_err(|_|"Standing authorization connection unavailable")?;
      if newly_direct(){break}
      metadata_reads+=1;let revision=reader.metadata_revision().map_err(|_|"Standing revision unavailable")?;
      if seen[i].as_ref()==Some(&revision){continue}
      if newly_direct(){break}
      body_reads+=1;let inventories=reader.candidate_inventories().map_err(|_|"Docs request inventory read refused")?;
      docs_intake.push(DocsIntakeDiagnostic{
       provider:if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"},
       candidates:inventories.diagnostics(),registry_available:registry.is_some(),
       legacy_standing_available:standing.is_some(),..Default::default()
      });
      let diag=docs_intake.last_mut().ok_or("Docs diagnostic unavailable")?;
      // Exact observed fallback may publish an already verified direct receipt;
      // it does not issue a new grant or alter the global execution ledger.
      if let Some(selected)=generation.as_ref(){production_controller::note_docs_candidates_generation(&paths,&routes,&scope,&history,selected,inventories.receipt_candidates())}else{production_controller::note_docs_candidates(&paths,&routes,inventories.receipt_candidates())}.map_err(|_|"Docs fallback inventory unavailable")?;
      // Explicit signed Docs enrollment is independent of HTTPS/V3
      // client identity. Never feed unsigned text to the standing inventory.
      if let (Some(g),Some(h),Some(c),Some(issuer),Some(parent))=(generation.as_ref(),ingress.as_ref(),capability_policy.as_ref(),native_fs.as_ref(),profile_parent){
       match production_controller::admit_owner_enrolled_docs(g,&paths,&routes,&policy,h,c,issuer,reader,parent){
        Ok(true)=>{intake_granted=true;if ui.active(){ui.notice(Notice::Authorized)}else{println!("Authorized one owner-enrolled Docs request.");}next_provider=(i+1)%2;seen[i]=None;break},
        Ok(false)=>{},Err(e)=>{eprintln!("Explicit Docs capability intake refused: {e:?}");}
       }
      }
      let pending=inventories.into_standing_candidates();
      let Some(mut queue)=production_controller::open_review_for_worker(&paths,&routes,&policy,generation.as_ref()).map_err(|e|format!("Review generation refused: {e:?}"))? else{continue};
      let mut granted=false;for request in pending{
       let allowed=if matches!(request.action,eclipse_bridge_rust_experiment::protocol::extended::ExtendedAction::RunRegistered{..}){
        diag.registered_attempted+=1;
        let decision=match registry.as_ref(){Some(r)=>match queue.approve_registered_standing(r,&request){
         Ok(v)=>v,Err(e)=>{diag.registered_errors+=1;eprintln!("Registered standing review refused: {e:?}");false}
        },None=>false};
        if decision{diag.registered_granted+=1;}else{diag.registered_not_granted+=1;}
        decision
       }else{match standing.as_ref(){Some(authz)=>queue.approve_standing(authz,&request).map_err(|e|format!("Standing review refused: {e:?}"))?,None=>false}};
       if allowed{granted=true;break}
      }
      if granted{intake_granted=true;if ui.active(){ui.notice(Notice::Authorized)}else{println!("Automatically authorized the next enrolled request.");}next_provider=(i+1)%2;seen[i]=None;break}
      seen[i]=Some(revision);
     }
     Ok(())
    })();
    intake_duration=Some(intake_started.elapsed());intake_failed=attempt.is_err();
    cadence.finished(origin.elapsed(),!intake_failed);
    // An unavailable provider must not permanently prevent inspection of the other.
    if intake_failed{next_provider=(next_provider+1)%2;readers=[None,None];}
    if let Err(e)=attempt {if ui.active(){ui.notice(Notice::Attention)}else{eprintln!("{e}");} if e=="Standing policy expired or revoked"{standing=None;ui.standing(Some(false));if !ui.active(){println!("Standing authorization disabled. Manual review remains available.");}}}
   }
  }
  let cycle_started=std::time::Instant::now();
  let load_profile=|proof:&eclipse_bridge_rust_experiment::production_review::BackgroundProof|{
   match proof.profile_digest(){None=>Ok(None),Some(d)=>{let parent=a.get(10).ok_or(Error::Profile)?;
    let p=Path::new(parent).join(if proof.request().protocol==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
    ProfileRunner::open(&p,proof.doc_id(),d).and_then(|v|v.reviewed_profile()).map(Some).map_err(|_|Error::Profile)}}
  };
  let (cycle_result,mut cycle_timing)=if receipt_only{
   production_controller::cycle_receipt_recovery_timed(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,registry.as_ref(),profile_parent,ingress.as_ref(),generation.as_ref(),native_fs.as_ref(),capability_policy.as_ref())
  }else if let Some(c)=capability_policy.as_ref(){
   let (Some(registry),Some(ingress),Some(generation),Some(issuer))=(registry.as_ref(),ingress.as_ref(),generation.as_ref(),native_fs.as_ref())else{return Err("Exact signed capability generation/registry/native issuer missing".into())};
   production_controller::cycle_with_native_capabilities_timed(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,registry,profile_parent,ingress,generation,issuer,c,load_profile)
  }else if let Some(issuer)=native_fs.as_ref(){
   production_controller::cycle_with_native_fs_timed(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,registry.as_ref(),profile_parent,ingress.as_ref(),standing.as_ref(),generation.as_ref(),issuer,load_profile)
  }else if let Some(selected)=generation.as_ref(){
   production_controller::cycle_with_generation_timed(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,registry.as_ref(),profile_parent,ingress.as_ref(),selected,load_profile)
  }else{production_controller::cycle_with_https_timed(&paths,&routes,&scope,&history,&policy,&mode,&mut auth,registry.as_ref(),profile_parent,ingress.as_ref(),standing.as_ref(),load_profile)};
  if matches!(cycle_result,Err(Error::HistoryBusy)){cycle_timing.direct_admission=Some("history_sqlite_busy");}
  let confirmed=matches!(cycle_result,Ok(Cycle::Delivered|Cycle::Recovered|Cycle::DirectReady));
  if confirmed{cadence.delivered(origin.elapsed());}
  let current_admission=(cycle_timing.direct_admission,cycle_timing.expired_approvals,cycle_timing.direct_live_proposals,cycle_timing.direct_refused_proposals,cycle_timing.registered_scope_available);
  let changed=prior_admission.as_ref()!=Some(&current_admission);prior_admission=Some(current_admission);
  // Bounded heartbeat distinguishes a truly idle live worker from an
  // apparently live process that has not completed a native cycle.
  let heartbeat=last_timing.is_none_or(|v|v.elapsed()>=Duration::from_secs(60));
  let repeated_recovery_hold=receipt_only&&matches!(cycle_result,Ok(Cycle::UncertainHold)|Err(Error::Hold));
  let profile_attention=cycle_timing.direct_admission==Some("profile_attention")&&matches!(cycle_result,Ok(Cycle::Deferred));
  let repeated_remote_retry=failures!=0&&matches!(cycle_result,Err(Error::Remote));
  if heartbeat||changed||intake_granted||intake_failed||!docs_intake.is_empty()||(!repeated_recovery_hold&&!profile_attention&&!repeated_remote_retry&&!matches!(cycle_result,Ok(Cycle::Idle))){
   let outcome=match cycle_result{Ok(Cycle::Idle)=>"idle",Ok(Cycle::Deferred)=>"deferred",Ok(Cycle::HistoricalHold)=>"historical_hold",Ok(Cycle::UncertainHold)=>"uncertain_hold",Ok(Cycle::Delivered)=>"delivered",Ok(Cycle::Recovered)=>"recovered",Ok(Cycle::DirectReady)=>"direct_ready",Err(Error::HistoryBusy|Error::StorageBusy)=>"deferred",Err(Error::Remote)=>"remote_retry",Err(_)=>"error"};
   if let Some(log)=&mut timing_log{
    if let Ok(now)=unix_now(){if log.record_with_docs(now,outcome,intake_duration,metadata_reads,body_reads,&cycle_timing,&docs_intake).is_err(){timing_log=None;}else{last_timing=Some(std::time::Instant::now());}}
   }
  }
  match cycle_result{
   Ok(c)=>{
    failures=0;preflight_busy_failures=0;
    match c{Cycle::Delivered|Cycle::Recovered=>{delivered+=1;if ui.active(){ui.notice(Notice::Confirmed)}else{println!("Verified result delivered. Completed: {delivered}.");}},
     Cycle::DirectReady=>{if ui.active(){ui.notice(Notice::Confirmed)}else{println!("Verified direct result ready.");}},
     Cycle::UncertainHold=>{if !receipt_only{println!("Receipt recovery required. Status stays online; no new work will be admitted until reviewed recovery and restart.");}receipt_only=true;ui.notice(Notice::Attention);},
     Cycle::Deferred if profile_attention=>{if ui.active(){ui.notice(Notice::Attention)}else if changed||prior!=Some(c){println!("Execution profile needs owner review. Affected requests are held; status and receipt recovery remain available.");}},
     _ if prior!=Some(c)=>{if ui.active(){ui.notice(Notice::Waiting)}else{println!("Waiting for approved requests.");}},_=>()}
    prior=Some(c);
   }
   Err(Error::HistoryBusy|Error::StorageBusy)=>{
    // SQLite BUSY/LOCKED only, before any execution dispatch. No new Docs
    // intake until a complete cycle succeeds. Retry the exact checks rather
    // than weakening authority, changing history or replaying a request.
    preflight_busy_failures=preflight_busy_failures.saturating_add(1);failures=0;
    ui.notice(Notice::Attention);
   },
   Err(Error::Hold)=>{preflight_busy_failures=0;if !receipt_only{println!("Receipt recovery required. Status stays online; no new work will be admitted until reviewed recovery and restart.");}receipt_only=true;failures=0;ui.notice(Notice::Attention);},
   Err(Error::Remote)=>{preflight_busy_failures=0;ui.notice(Notice::Attention);failures=failures.saturating_add(1);if failures==1&&!ui.active(){println!("Connection needs attention. Retrying with backoff; existing receipt and execution guards remain active.");}},
    Err(e)=>{
     // A non-recoverable integrity error must stop execution, not silently
     // close the dashboard or continue accepting work under a false READY label.
     // Drop managed transport and retain the interlock until an explicit stop.
     eprintln!("Bridge execution held safely: {e:?}. Legacy hold retained. Restart after reviewed recovery.");
     drop(transport.take());ui.transport(Some(TransportState::Unavailable));ui.notice(Notice::Attention);
     while !STOP.load(Ordering::Acquire){if maintenance_tick().1{break}std::thread::sleep(Duration::from_millis(250));}
     break
    },
  }
  if failures==0&&preflight_busy_failures==0 {
    if let Ok(current)=if let Some(selected)=generation.as_ref(){production_controller::dashboard_snapshot_generation(&paths,&routes,&scope,&history,selected)}else{production_controller::dashboard_snapshot(&paths,&routes,&scope,&history,&policy)}{
      if dashboard.as_ref()!=Some(&current){if ui.active(){ui.snapshot(current)}else{print!("{}",eclipse_bridge_rust_experiment::terminal_dashboard::render_production_stdout(&current));}dashboard=Some(current);}
    }
  }
  let wait=cadence.sleep(origin.elapsed(),standing.is_some()||registry.is_some()||ingress.is_some(),confirmed,failures,cycle_started.elapsed());
  let wait=if preflight_busy_failures!=0{Duration::from_secs((2u64<<preflight_busy_failures.saturating_sub(1).min(4)).min(30))}else if receipt_only{wait.min(Duration::from_secs(5))}else{wait};
  let deadline=std::time::Instant::now()+wait;
  while !STOP.load(Ordering::Acquire){if eclipse_bridge_rust_experiment::core_artifact_install::maintenance::wake_stamp(&a)!=maintenance_stamp{break}if preflight_busy_failures==0&&failures==0&&ingress.as_ref().and_then(|v|v.wake_stamp().ok())!=ingress_stamp{break}if let Some(v)=transport.as_mut(){let state=v.poll();if state!=transport_state{transport_state=state;ui.transport(Some(state));if !ui.active(){println!("{}",state.label());}}if !maintenance_freeze&&v.retry_due(){break}}let remaining=deadline.saturating_duration_since(std::time::Instant::now());if remaining.is_zero(){break}std::thread::sleep(remaining.min(Duration::from_millis(250)));}

 }
 drop(transport);
 drop(ui);
 if let Some(n)=notifier{let missed=n.take_missed();if missed>0{eprintln!("Bridge notifications unavailable for {missed} execution events.");}if let Ok(n)=std::sync::Arc::try_unwrap(n){let _=n.shutdown();}}
 println!("Rust worker stopped. Persistent legacy hold remains; use reviewed rollback preparation before starting Python again. Verified deliveries: {delivered}.");
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only.".into())}
pub(crate) fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
