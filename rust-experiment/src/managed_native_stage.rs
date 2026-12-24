//! Private test managed native Bridge composition. Local review registry and
//! two separately scoped native sessions only; no production service switch.
#![cfg(target_os="linux")]
use crate::{android_notifications::{Event,NativeConfig,Notifier,Outcome as NotificationOutcome},action_dispatch::Dispatcher,auth::{AuthProvider,GoogleRefresh},global_admission::{Gate,HistoryBinding,Scope},legacy_docs_transport::{IntentJournal,LegacyTestGate,NativeLegacySession},legacy_rolling::RollingJournal,legacy_runtime_stage::{self,CycleResult,Delivery,Error as CycleError},managed_runtime::{Limits,ManagedScope,Operation,Stop,WaveReport},protocol::Protocol,review_registry::{Registry,ReviewedEntry},terminal_dashboard as ui};
use std::{collections::BTreeMap,path::{Path,PathBuf},sync::Mutex,time::{Duration,Instant}};
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Registry,Gate,Transport,Storage,Runtime,Stopped}
pub type Result<T>=std::result::Result<T,Error>;
/// Explicit independently provisioned private test routes and local state.
/// Both historical production IDs are denied by the transport scope.
pub struct Config{pub scope:Scope,pub history:HistoryBinding,pub canonical_gate_root:PathBuf,pub review_root:PathBuf,pub live_chat_deny:String,pub live_gem_deny:String,pub chat_dispatch_root:PathBuf,pub gem_dispatch_root:PathBuf,pub chat_intent_root:PathBuf,pub gem_intent_root:PathBuf,pub chat_rolling_root:PathBuf,pub gem_rolling_root:PathBuf,pub staging_auth_root:PathBuf,pub limits:Limits}
impl Config{
 fn route(&self,p:Protocol)->Result<LegacyTestGate>{let target=if p==Protocol::Chatgpt{&self.scope.chatgpt_doc}else{&self.scope.gemini_doc};LegacyTestGate::new(Some(&self.scope.chatgpt_doc),Some(&self.scope.gemini_doc),&self.live_chat_deny,&self.live_gem_deny,target,p).map_err(|_|Error::Scope)}
 fn path(&self,p:Protocol,kind:u8)->&Path{match(p,kind){(Protocol::Chatgpt,0)=>&self.chat_dispatch_root,(Protocol::Gemini,0)=>&self.gem_dispatch_root,(Protocol::Chatgpt,1)=>&self.chat_intent_root,(Protocol::Gemini,1)=>&self.gem_intent_root,(Protocol::Chatgpt,_)=>&self.chat_rolling_root,(Protocol::Gemini,_)=>&self.gem_rolling_root}}
 fn validate_paths(&self)->Result<()>{let paths=[&self.canonical_gate_root,&self.review_root,&self.chat_dispatch_root,&self.gem_dispatch_root,&self.chat_intent_root,&self.gem_intent_root,&self.chat_rolling_root,&self.gem_rolling_root,&self.staging_auth_root];for p in &paths{if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=**p{return Err(Error::Scope)}}for(i,a)in paths.iter().enumerate(){for b in &paths[i+1..]{if a.starts_with(b)||b.starts_with(a){return Err(Error::Scope)}}}Ok(())}
}
struct ProviderSession{session:NativeLegacySession,rolling:RollingJournal,last_observation_failure:BTreeMap<String,(String,Instant)>}
pub struct ManagedNative{config:Config,scheduler:ManagedScope,auth:AuthProvider<GoogleRefresh>,chat:Mutex<ProviderSession>,gem:Mutex<ProviderSession>,notifier:Option<Notifier>}
impl ManagedNative{
 /// Reopens only existing independent locally provisioned private test state.
 /// Claims no request and creates no approval or automatic runtime entrypoint.
 pub fn open(config:Config)->Result<Self>{config.validate_paths()?;let c=config.route(Protocol::Chatgpt)?;let g=config.route(Protocol::Gemini)?;
  let registry=Registry::open(&config.review_root,&config.scope,&c,&g).map_err(|_|Error::Registry)?;drop(registry);
  let scheduler=ManagedScope::open(&config.canonical_gate_root,config.scope.clone(),config.history.clone(),config.limits).map_err(|_|Error::Runtime)?;
  let mut a=AuthProvider::open(&config.staging_auth_root,GoogleRefresh::default()).map_err(|_|Error::Transport)?;
  let token=a.access_token().map_err(|_|Error::Transport)?.to_owned();
  let make=|p:Protocol,route:LegacyTestGate|->Result<ProviderSession>{let j=IntentJournal::reopen(config.path(p,1)).map_err(|_|Error::Storage)?;let rolling=RollingJournal::reopen(config.path(p,2)).map_err(|_|Error::Storage)?;let session=NativeLegacySession::open(route,j,token.clone()).map_err(|_|Error::Transport)?;Ok(ProviderSession{session,rolling,last_observation_failure:BTreeMap::new()})};
  let chat=Mutex::new(make(Protocol::Chatgpt,c)?);let gem=Mutex::new(make(Protocol::Gemini,g)?);Ok(Self{config,scheduler,auth:a,chat,gem,notifier:None})
 }
 pub fn stop_handle(&self)->Stop{self.scheduler.stop_handle()}
 /// Optional Android-native status notices, never part of action success.
 pub fn enable_notifications(&mut self,config:NativeConfig)->std::io::Result<()>{
   self.notifier=Some(Notifier::native(config)?);Ok(())
 }
 pub fn notification_outcome(&self)->Option<NotificationOutcome>{self.notifier.as_ref().and_then(Notifier::try_outcome)}
 pub fn finish_notifications(&mut self)->Vec<NotificationOutcome>{self.notifier.take().map_or_else(Vec::new,Notifier::shutdown)}

 /// Poll local registry, skip exact already-confirmed terminal receipts, and
 /// schedule at most one scoped worker per provider. Each provider's Docs and
 /// receipt journal stay serialized; only one cached staged AuthProvider.
 pub fn cycle(&mut self)->Result<WaveReport>{
  if self.stop_handle().requested(){return Err(Error::Stopped)}
  let c=self.config.route(Protocol::Chatgpt)?;let g=self.config.route(Protocol::Gemini)?;
  let mut reg=Registry::open(&self.config.review_root,&self.config.scope,&c,&g).map_err(|_|Error::Registry)?;
  let all=reg.provisioned_entries().map_err(|_|Error::Registry)?;drop(reg);
  let gate=Gate::reopen(&self.config.canonical_gate_root,self.config.scope.clone(),self.config.history.clone()).map_err(|_|Error::Gate)?;
  let mut entries=Vec::new();
  for entry in all{let r=entry.request();let b=entry.binding();let state=if r.protocol==Protocol::Chatgpt{&self.chat}else{&self.gem};
   if let Some(t)=gate.terminal_digest(&b.doc_id,r).map_err(|_|Error::Gate)?{
    if state.lock().map_err(|_|Error::Storage)?.rolling.is_confirmed(&b.doc_id,&r.id,&t.receipt_digest).map_err(|_|Error::Storage)?{continue}
   }entries.push(entry);
  }drop(gate);
  // Auth refresh is sequential and cached; worker threads never rotate the
  // same staging credential file concurrently.
  if !entries.is_empty(){for s in [&self.chat,&self.gem]{s.lock().map_err(|_|Error::Storage)?.session.refresh_from(&mut self.auth).map_err(|_|Error::Transport)?;}}
  let config=&self.config;let chat=&self.chat;let gem=&self.gem;let notifier=self.notifier.as_ref();
  self.scheduler.run_wave(&entries,|entry,gate,op|{
   let state=if entry.request().protocol==Protocol::Chatgpt{chat}else{gem};let mut guard=state.lock().map_err(|_|CycleError::DeliveryHold)?;
   let result=run_entry(config,&mut guard,entry,gate,op,notifier);
   if let Some(n)=notifier{
     match &result{
       Ok(cycle) if cycle.executed => {let state=gate.terminal_digest(&entry.binding().doc_id,entry.request()).ok().flatten();let event=if state.is_some_and(|x|x.state=="COMPLETED"){Event::Completed}else{Event::Failed};let _=n.submit(event);},
       Err(CycleError::DispatchHold|CycleError::ReceiptHold|CycleError::DeliveryHold)=>{let _=n.submit(Event::Failed);},_=>{}
     }
   }result
  }).map_err(|_|Error::Runtime)
 }
 /// Plain aggregate-only status from exact local durable state; never read
 /// remote request contents, expose request IDs or claim unverified delivery.
 pub fn dashboard_snapshot(&self)->Result<ui::Dashboard>{
  let c=self.config.route(Protocol::Chatgpt)?;let g=self.config.route(Protocol::Gemini)?;
  let mut reg=Registry::open(&self.config.review_root,&self.config.scope,&c,&g).map_err(|_|Error::Registry)?;let entries=reg.provisioned_entries().map_err(|_|Error::Registry)?;drop(reg);
  let gate=Gate::reopen(&self.config.canonical_gate_root,self.config.scope.clone(),self.config.history.clone()).map_err(|_|Error::Gate)?;
  let t=crate::approved_runner::unix_now().map_err(|_|Error::Gate)?;let mut lanes=[ui::Lane::empty(),ui::Lane::empty()];
  for entry in entries{let r=entry.request();let b=entry.binding();let i=usize::from(r.protocol==Protocol::Gemini);let lane=&mut lanes[i];let state=gate.state(&r.id).map_err(|_|Error::Gate)?;
   match state.as_deref(){
    Some("APPROVED"|"QUEUED") if t>=b.issued_at&&t<b.expires_at=>{lane.waiting+=1;lane.last_event=ui::LastEvent::WaitingForRequest},
    Some("RUNNING")=>{lane.working+=1;lane.last_event=ui::LastEvent::Started},
    Some("COMPLETED")=>{let digest=gate.terminal_digest(&b.doc_id,r).map_err(|_|Error::Gate)?.ok_or(Error::Gate)?;let state=if i==0{&self.chat}else{&self.gem};if state.lock().map_err(|_|Error::Storage)?.rolling.is_confirmed(&b.doc_id,&r.id,&digest.receipt_digest).map_err(|_|Error::Storage)?{lane.completed+=1;lane.last_event=ui::LastEvent::ReceiptConfirmed}else{lane.waiting+=1;lane.last_event=ui::LastEvent::Completed}},
    _=>{lane.needs_attention+=1;lane.last_event=ui::LastEvent::NeedsAttention},
   }
  }
  let attention=lanes.iter().any(|l|l.needs_attention>0);let working=lanes.iter().any(|l|l.working>0);let waiting=lanes.iter().any(|l|l.waiting>0);let done=lanes.iter().any(|l|l.completed>0);
  let (status,next_action)=if attention{(ui::Status::NeedsAttention,ui::NextAction::ReviewNeedsAttention)}else if working{(ui::Status::Working,ui::NextAction::None)}else if waiting{(ui::Status::Waiting,ui::NextAction::WaitForRequests)}else if done{(ui::Status::Completed,ui::NextAction::CheckResults)}else{(ui::Status::Running,ui::NextAction::WaitForRequests)};
  Ok(ui::Dashboard{status,chatgpt:lanes[0],gemini:lanes[1],next_action})
 }
 /// Bounded operator-started loop. No auto restart. Stop is cooperative and
 /// all scoped worker threads drain before returning. Caller logs results.
 pub fn run_bounded(&mut self,cycles:usize,interval:Duration,mut report:impl FnMut(&WaveReport,&ui::Dashboard))->Result<usize>{
  if !(1..=120).contains(&cycles)||interval<Duration::from_secs(5)||interval>Duration::from_secs(120){return Err(Error::Scope)}
  let stop=self.stop_handle();let mut finished=0;
  for i in 0..cycles{if stop.requested(){break}let wave=self.cycle()?;let dashboard=self.dashboard_snapshot()?;report(&wave,&dashboard);finished+=1;if i+1==cycles{break}let deadline=std::time::Instant::now()+interval;while !stop.requested()&&std::time::Instant::now()<deadline{std::thread::sleep(Duration::from_millis(250).min(deadline.saturating_duration_since(std::time::Instant::now())))}}
  Ok(finished)
 }
}
fn run_entry(config:&Config,ps:&mut ProviderSession,e:&ReviewedEntry,g:&mut Gate,op:Operation,notifier:Option<&Notifier>)->std::result::Result<CycleResult,CycleError>{
 let r=e.request();let b=e.binding();let route=config.route(r.protocol).map_err(|_|CycleError::Scope)?;
 let mut d=Dispatcher::open_reviewed_test(config.path(r.protocol,0),&route).map_err(|_|CycleError::Approval)?;
 if d.dispatch_root_digest().map_err(|_|CycleError::Approval)?!=e.dispatcher_root_digest(){return Err(CycleError::Approval)}
 if op==Operation::Execute&&ps.rolling.has_pending(&b.doc_id,r.protocol).map_err(|_|CycleError::DeliveryHold)?{
   // Resolve earlier durable receipt delivery before starting new mutable work.
   let _=ps.rolling.deliver_next(&mut ps.session).map_err(|_|CycleError::DeliveryHold)?;
   if ps.rolling.has_pending(&b.doc_id,r.protocol).map_err(|_|CycleError::DeliveryHold)?{return Err(CycleError::Deferred)}
 }
 let (rd,executed)=match op{
  Operation::Execute=>{
   // A missing/changed selector should not repeatedly fetch the full Doc.
   // Recheck the lightweight revision, and retry unchanged observations only
   // after a short bounded cooldown (transient read failure can recover).
   let revision=ps.session.metadata_revision().map_err(|_|CycleError::Observation)?;
   if let Some(rev)=revision.as_deref(){if ps.last_observation_failure.get(&r.id).is_some_and(|(prior,at)|prior==rev&&at.elapsed()<Duration::from_secs(30)){return Err(CycleError::Deferred)}}
   match legacy_runtime_stage::execute_native_unpublished_with_ready(&mut ps.session,g,&mut d,b,r,||{if let Some(n)=notifier{let _=n.submit(Event::Received);}}){
    Ok(rd)=>{ps.last_observation_failure.remove(&r.id);(rd,true)},
    Err(e)=>{if e==CycleError::Observation{if let Some(rev)=revision{ps.last_observation_failure.insert(r.id.clone(),(rev,Instant::now()));}}return Err(e)}
   }
  },
  Operation::RecoverDelivery=>{let(_,rd)=legacy_runtime_stage::recover_local_terminal(g,&d,b,r)?;(rd,false)}
 };
 ps.rolling.record_verified(g,&d,b,r).map_err(|_|CycleError::ReceiptHold)?;
 if ps.rolling.is_confirmed(&b.doc_id,&r.id,&rd).map_err(|_|CycleError::DeliveryHold)?{return Ok(CycleResult{receipt_digest:rd,delivery:Delivery::AlreadyVerified,executed})}
 let _=ps.rolling.deliver_next(&mut ps.session).map_err(|_|CycleError::DeliveryHold)?;
 if !ps.rolling.is_confirmed(&b.doc_id,&r.id,&rd).map_err(|_|CycleError::DeliveryHold)?{return Err(CycleError::DeliveryHold)}
 Ok(CycleResult{receipt_digest:rd,delivery:Delivery::Applied,executed})
}
