//! Bounded background worker composition. No implicit startup or remote approval.
//! Production execution requires genuine held service locks. Private rehearsal
//! requires both original and clean-release route pairs be explicitly denied.
#![cfg(target_os="linux")]
use crate::{approved_runner::unix_now,auth::{AuthProvider,RefreshTransport},
 global_admission::{Claim,Decision,HistoryBinding,ProductionGate,Scope},
 production_dispatch::{ProductionDispatcher,PreparedAction,VerifiedProductionReceipt},
 production_docs_read::{ProductionReadSession,ProductionReviewedObservation},
 production_interlock::Interlock,
 production_receipts::{PrivateReceiptTestSession,ProductionReceiptJournal,ProductionReceiptSession},
 production_review::{ApprovalQueue,BackgroundProof,LocalReviewRoutes,RootPolicy,StandingAuthorization},
 protocol::Protocol,runtime_profile::RuntimeProfile,action_dispatch::DispatchReceipt};
use sha2::{Digest,Sha256};
use std::{fs,os::unix::fs::{DirBuilderExt,MetadataExt},path::{Path,PathBuf}};
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Storage,Approval,History,HistoryBusy,StorageBusy,Profile,Remote,Lease,Receipt,Hold}
/// Preserve typed transient lock contention only. All integrity failures
/// (including clock rollback) remain fatal History.
pub(crate) fn history_cycle_error(e:crate::global_admission::Error)->Error{
 if e==crate::global_admission::Error::StatusBusy{Error::HistoryBusy}else{Error::History}
}
type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Cycle{Idle,Deferred,HistoricalHold,UncertainHold,Delivered,Recovered,DirectReady}
#[derive(Debug,Default,serde::Serialize)]
pub struct CycleTiming{
 pub prepare_ms:Option<u64>,pub observe_ms:Option<u64>,pub dispatch_ms:Option<u64>,
 pub tool_ms:Option<u64>,pub publish_ms:Option<u64>,pub total_ms:u64,
 pub direct_admission:Option<&'static str>,pub expired_approvals:Option<usize>,pub direct_live_proposals:Option<usize>,pub direct_refused_proposals:Option<usize>,pub registered_scope_available:Option<bool>,pub direct_auth_busy:Option<usize>,pub direct_auth_scope:Option<usize>,pub direct_auth_expired:Option<usize>,pub direct_auth_signature:Option<usize>,pub direct_auth_other:Option<usize>,pub direct_standing_not_granted:Option<usize>,pub direct_expired_after_scan:Option<usize>
}
fn elapsed_ms(t:std::time::Instant)->u64{t.elapsed().as_millis().min(u64::MAX as u128) as u64}
pub struct WorkerPaths{pub review:PathBuf,pub gate:PathBuf,pub dispatcher:PathBuf,pub receipts:PathBuf}
impl WorkerPaths{
 pub fn under(root:&Path)->Result<Self>{let m=fs::symlink_metadata(root).map_err(|_|Error::Scope)?;
  if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-background-worker-"))||root.canonicalize().map_err(|_|Error::Scope)?!=root||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err(Error::Scope)}
  Ok(Self{review:root.join("rust-prod-review-main"),gate:root.join("rust-global-admission-production-main"),dispatcher:root.join("rust-prod-dispatch-main"),receipts:root.join("rust-prod-receipts-main")})
 }
 pub fn initialize(root:&Path,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy)->Result<Self>{
  if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-background-worker-")){return Err(Error::Scope)}
  fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Scope)?;let p=Self::under(root)?;
  ApprovalQueue::create(&p.review,routes,policy).map_err(|_|Error::Storage)?;
  Self::initialize_after_review(root,routes,scope,history,policy)
 }
 /// Owner review can occur before the old service is stopped. Gate and receipt
 /// stores bind only the exact final post-drain history; no job is executed.
 pub fn initialize_after_review(root:&Path,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy)->Result<Self>{
  let p=Self::under(root)?;
  if [&p.gate,&p.dispatcher,&p.receipts].iter().any(|v|std::fs::symlink_metadata(v).is_ok()){return Err(Error::Scope)}
  let q=ApprovalQueue::open(&p.review,routes,policy).map_err(|_|Error::Approval)?;drop(q);
  ProductionGate::create(&p.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
  ProductionDispatcher::create(&p.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
  fs::DirBuilder::new().mode(0o700).create(&p.receipts).map_err(|_|Error::Storage)?;
  ProductionReceiptJournal::create(&p.receipts,routes).map_err(|_|Error::Storage)?;
  Ok(p)
 }
}
pub enum NativeMode<'a>{
 PrivateFixture{original:&'a LocalReviewRoutes,clean_release:&'a LocalReviewRoutes},
 Production{guard:&'a Interlock,reviewed_route_digest:&'a str},
}
enum Session<'a>{
 Fixture(PrivateReceiptTestSession),
 Production{reader:ProductionReadSession,writer:ProductionReceiptSession<'a>,guard:&'a Interlock,reviewed_route_digest:&'a str}
}
impl<'a> Session<'a>{
 fn open<T:RefreshTransport>(routes:&LocalReviewRoutes,p:Protocol,mode:&NativeMode<'a>,auth:&mut AuthProvider<T>)->Result<Self>{
  let token=auth.access_token().map_err(|_|Error::Remote)?.to_owned();
  match mode{
   NativeMode::PrivateFixture{original,clean_release}=>Ok(Self::Fixture(PrivateReceiptTestSession::open(routes,original,clean_release,p,token).map_err(|_|Error::Scope)?)),
   NativeMode::Production{guard,reviewed_route_digest}=>{
    guard.assert_production_intact().map_err(|_|Error::Scope)?;
    if routes.route_digest()!=*reviewed_route_digest{return Err(Error::Scope)}
    Ok(Self::Production{reader:ProductionReadSession::open_local(routes,p,token.clone()).map_err(|_|Error::Remote)?,
     writer:ProductionReceiptSession::open(routes,p,reviewed_route_digest,guard,token).map_err(|_|Error::Scope)?,guard,reviewed_route_digest})
   }
  }
 }
 fn observe(&mut self,proof:&BackgroundProof)->Result<ProductionReviewedObservation>{match self{
  Self::Fixture(s)=>s.observe_fixture(proof).map_err(|_|Error::Remote),
  Self::Production{reader,guard,..}=>{guard.assert_production_intact().map_err(|_|Error::Scope)?;reader.observe_reviewed(proof).map_err(|_|Error::Remote)}
 }}
 fn dispatch(&mut self,dispatcher:&mut ProductionDispatcher,queue:&mut ApprovalQueue,proof:&BackgroundProof,
 gate:&mut ProductionGate,lease:&crate::global_admission::ExecutionLease,observation:&ProductionReviewedObservation,pre:PreparedAction)->crate::production_dispatch::Result<DispatchReceipt>{
  match self{
   Self::Fixture(_)=>dispatcher.dispatch_private_test(queue,proof,gate,lease,observation,pre),
   Self::Production{guard,reviewed_route_digest,..}=>dispatcher.dispatch_production(guard,reviewed_route_digest,queue,proof,gate,lease,observation,pre)
  }
 }
 fn deliver(&mut self,j:&mut ProductionReceiptJournal,proof:&VerifiedProductionReceipt)->Result<()>{
  j.record_verified(proof).map_err(|_|Error::Receipt)?;
  for _ in 0..3{
   if j.is_confirmed(proof.document_id(),&proof.request().id,proof.receipt_digest()).map_err(|_|Error::Receipt)?{return Ok(())}
   match self{Self::Fixture(s)=>j.deliver_private_test(s),Self::Production{writer,..}=>j.deliver_production(writer)}.map_err(|_|Error::Receipt)?;
  }
  if j.is_confirmed(proof.document_id(),&proof.request().id,proof.receipt_digest()).map_err(|_|Error::Receipt)?{Ok(())}else{Err(Error::Receipt)}
 }
}
fn now()->Result<u64>{unix_now().map_err(|_|Error::Approval)}
fn rd(receipt:&DispatchReceipt)->Result<String>{Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(receipt).map_err(|_|Error::Receipt)?)))}
/// Only temporary lock contention is retryable. Integrity failures remain fatal.
pub fn open_review_for_worker(paths:&WorkerPaths,routes:&LocalReviewRoutes,policy:&RootPolicy,generation:Option<&GenerationReviewSelection>)->Result<Option<ApprovalQueue>>{
 if let Some(selected)=generation{
  if selected.base_review_root()!=paths.review||selected.routes.route_digest()!=routes.route_digest()||selected.new_policy.digest()!=policy.digest(){return Err(Error::Scope)}
  return selected.try_open_active_review()
 }
 open_cycle_queue(paths,routes,policy)
}
/// Owner-authenticated Docs enrollment uses the exact already activated
/// generation, capability policy and native issuer. No separate execution gate.
fn verify_docs_enrollment_generation(g:&GenerationReviewSelection,routes:&LocalReviewRoutes,roots:&RootPolicy,ingress:&crate::https_ingress::Ingress,c:&crate::owner_capabilities::CapabilityPolicy,i:&crate::production_native_fs::NativeFsIssuer)->Result<()>{
 if g.routes.route_digest()!=routes.route_digest()||g.new_policy.digest()!=roots.digest()||!g.capability_generation_authorized(c.digest())||ingress.capability_policy_digest().map_err(|_|Error::Scope)?.as_deref()!=Some(c.digest())||c.verify_native_transport(i,routes,roots).is_err(){return Err(Error::Scope)}Ok(())
}
pub fn owner_review_docs_enrollment(g:&GenerationReviewSelection,routes:&LocalReviewRoutes,roots:&RootPolicy,ingress:&crate::https_ingress::Ingress,c:&crate::owner_capabilities::CapabilityPolicy,i:&crate::production_native_fs::NativeFsIssuer,reader:&mut ProductionReadSession)->Result<()>{
 verify_docs_enrollment_generation(g,routes,roots,ingress,c,i).map_err(|e|{eprintln!("DOCS_ENROLLMENT_REFUSED stage=GENERATION_BINDING reason={e:?}");e})?;
 reader.review_docs_enrollment(ingress,c).map_err(|_|Error::Approval)
}
pub fn admit_owner_enrolled_docs(g:&GenerationReviewSelection,paths:&WorkerPaths,routes:&LocalReviewRoutes,roots:&RootPolicy,ingress:&crate::https_ingress::Ingress,c:&crate::owner_capabilities::CapabilityPolicy,i:&crate::production_native_fs::NativeFsIssuer,reader:&mut ProductionReadSession,profile_parent:&Path)->Result<bool>{
 verify_docs_enrollment_generation(g,routes,roots,ingress,c,i)?;
 if ingress.read_docs_enrollment(reader.provider()).map_err(|_|Error::Scope)?.is_none(){return Ok(false)}
 let Some(mut q)=open_review_for_worker(paths,routes,roots,Some(g))?else{return Ok(false)};
 q.install_generation_capabilities(c);
 reader.admit_enrolled_capability(ingress,routes,roots,c,&mut q,profile_parent).map_err(|_|Error::Approval)
}
fn open_cycle_queue(paths:&WorkerPaths,routes:&LocalReviewRoutes,policy:&RootPolicy)->Result<Option<ApprovalQueue>>{
 match ApprovalQueue::open(&paths.review,routes,policy){
  Ok(q)=>Ok(Some(q)),Err(crate::production_review::Error::Busy)=>Ok(None),
  Err(e)=>{eprintln!("Review queue refused: {e:?}");Err(Error::Approval)}
 }
}
/// Opaque proof of an already activated native installation, based on an
/// independently confirmed prior terminal receipt; no initial launch bypass.
pub struct ResumeWitness{history_sha:String,route_digest:String}
impl ResumeWitness{pub(crate) fn matches(&self,history:&str,route:&str)->bool{self.history_sha==history&&self.route_digest==route}}
pub fn resume_witness(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy)->Result<ResumeWitness>{
 let mut q=ApprovalQueue::open(&paths.review,routes,policy).map_err(|e|{eprintln!("Resume review queue: {e:?}");Error::Approval})?;
 let g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 for proof in q.list_reserved().map_err(|e|{eprintln!("Reserved approval inventory: {e:?}");Error::Approval})? {
  if let Ok(verified)=d.verified_publication(&proof,&mut q,&g){
   if j.is_confirmed(verified.document_id(),&proof.request().id,verified.receipt_digest()).map_err(|_|Error::Receipt)?{
    return Ok(ResumeWitness{history_sha:history.sha256.clone(),route_digest:routes.route_digest().into()})
   }
  }
 }
 Err(Error::Hold)
}
/// Execute at most one locally approved job, or recover one exact receipt.
/// Reopen per cycle to allow the owner to review another job separately.
pub fn cycle<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,load_profile:F)->Result<Cycle>
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>> {
 cycle_inner(paths,routes,scope,history,policy,mode,auth,None,None,None,None,None,None,None,false,load_profile,&mut CycleTiming::default())
}
/// Optional owner-enrolled registry for genuine live operation only. Ordinary
/// V1 work and reserved receipt recovery continue when no registry exists.
pub fn cycle_with_registry<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,load_profile:F)->Result<Cycle>
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>> {
 if !matches!(mode,NativeMode::Production{..}){return Err(Error::Scope)}
 cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,None,None,None,None,None,false,load_profile,&mut CycleTiming::default())
}
/// Same production entry point and safety gate, with payload-free local timing.
pub fn cycle_with_registry_timed<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,load_profile:F)->(Result<Cycle>,CycleTiming)
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>> {
 let started=std::time::Instant::now();let mut timing=CycleTiming::default();
 let result=if matches!(mode,NativeMode::Production{..}){
  cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,None,None,None,None,None,false,load_profile,&mut timing)
 }else{Err(Error::Scope)};
 timing.total_ms=elapsed_ms(started);(result,timing)
}
/// Same worker, gate and dispatcher; optional direct signed proposal observation.
pub fn cycle_with_https_timed<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,https:Option<&crate::https_ingress::Ingress>,standing:Option<&StandingAuthorization>,load_profile:F)->(Result<Cycle>,CycleTiming)
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>> {
 let started=std::time::Instant::now();let mut timing=CycleTiming::default();
 let result=if matches!(mode,NativeMode::Production{..}){
  cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,https,standing,None,None,None,false,load_profile,&mut timing)
 }else{Err(Error::Scope)};
 timing.total_ms=elapsed_ms(started);(result,timing)
}
/// Generation-aware production cycle. The shared global gate, dispatcher
/// and receipt journal are never replaced; only the guarded active review
/// queue is permitted to admit. No broad standing authorization is transferred.
pub fn cycle_with_generation_timed<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,https:Option<&crate::https_ingress::Ingress>,generation:&GenerationReviewSelection,load_profile:F)->(Result<Cycle>,CycleTiming)
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>>{
 let started=std::time::Instant::now();let mut timing=CycleTiming::default();
 let result=if matches!(mode,NativeMode::Production{..})&&registry.is_some_and(|r|r.digest()==generation.candidate_registry.digest()){
  cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,https,None,Some(generation),None,None,false,load_profile,&mut timing)
 }else{Err(Error::Scope)};
 timing.total_ms=elapsed_ms(started);(result,timing)
}
/// Called only after the ordinary worker's authenticated Docs candidate read.
/// An exact late fallback requests delivery of the existing receipt, never
/// resets approval or dispatch state.
pub fn note_docs_candidates(paths:&WorkerPaths,routes:&LocalReviewRoutes,requests:&[crate::protocol::extended::ExtendedRequest])->Result<()>{
 // Caller supplies the separate authenticated receipt inventory, never the
 // standing authorization inventory. All five live actions may publish the
 // matching prior direct receipt; this function cannot authorize execution.
 if requests.is_empty(){return Ok(())}
 let mut j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 for r in requests{
  if let Err(e)=j.mark_docs_candidate(r){if e!=crate::production_receipts::Error::Proof{return Err(Error::Receipt)}}
 }Ok(())
}
/// Status-only view of the SAME durable gate/dispatcher/approval proof. This
/// API never claims, reconciles, approves, executes, or writes Docs.
/// Generation-aware late Docs receipt hint: retired non-terminal IDs stay
/// fenced, including expired unadmitted proposals and abandoned holds.
pub fn note_docs_candidates_generation(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,generation:&GenerationReviewSelection,requests:&[crate::protocol::extended::ExtendedRequest])->Result<()>{
 if requests.is_empty(){return Ok(())}
 let gate=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let retired=generation.retired_identities()?;
 let prior=if generation.chain.is_none(){Some(crate::production_review::ApprovalReadSnapshot::open(&generation.manifest.prior_review_root,routes,&generation.old_policy).map_err(|_|Error::Approval)?)}else{None};
 let mut candidates=vec![];
 for r in requests{
  if retired.request_ids.contains(&r.id){
   let proof=if let Some(chain)=&generation.chain{chain.historical_proof(routes,r)?}else{prior.as_ref().ok_or(Error::Scope)?.lookup_any(r.protocol,routes.doc_for(r.protocol),&r.id).map_err(|_|Error::Approval)?};
   let Some(proof)=proof else{continue};
   if proof.request()!=r||gate.terminal_digest(proof.doc_id(),r).map_err(|_|Error::Receipt)?.is_none(){continue}
  }
  candidates.push(r.clone())
 }
 note_docs_candidates(paths,routes,&candidates)
}
pub fn https_status(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 ingress:&crate::https_ingress::Ingress,validated:&crate::https_ingress::ValidatedRequest)->Result<serde_json::Value>{
 let r=validated.request();let doc=routes.doc_for(r.protocol);
 // Only authenticated, immutable status snapshots. The worker is the sole
 // owner of execution locks. Observe the durable gate first, then approval:
 // a concurrent transition may yield an older in-progress status, never a
 // new permit or an unverified terminal receipt.
 let busy=||serde_json::json!({"status":"busy","id":r.id,"fingerprint":r.fingerprint});
 let g=match crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes){
  Ok(v)=>v,Err(crate::global_admission::Error::StatusBusy)=>return Ok(busy()),Err(_)=>return Err(Error::History)
 };
 let state=g.state_for(doc,r).map_err(|_|Error::History)?;
 let q=match crate::production_review::ApprovalReadSnapshot::open(&paths.review,routes,policy){
  Ok(v)=>v,Err(crate::production_review::Error::Busy)=>return Ok(busy()),Err(_)=>return Err(Error::Approval)
 };
 let proof=match q.lookup_any(r.protocol,doc,&r.id){
  Ok(v)=>v,Err(crate::production_review::Error::Busy)=>return Ok(busy()),Err(_)=>return Err(Error::Approval)
 };
 if proof.as_ref().is_some_and(|p|!validated.matches_proof(p)){return Err(Error::Scope)}
 if g.terminal_digest(doc,r).map_err(|_|Error::Receipt)?.is_some(){
  let p=proof.as_ref().ok_or(Error::Receipt)?;
  let d=match crate::production_dispatch::ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope){
   Ok(v)=>v,Err(crate::production_dispatch::Error::Busy)=>return Ok(busy()),Err(_)=>return Err(Error::Storage)
  };
  let verified=match d.verified_publication(p,&q,&g){
   Ok(v)=>v,Err(crate::production_dispatch::Error::Busy)=>return Ok(busy()),Err(_)=>return Err(Error::Receipt)
  };
  let rec=verified.receipt();
  if rec.request_id!=r.id||rec.fingerprint!=r.fingerprint||r.payload["action"].as_str()!=Some(rec.action.as_str()){return Err(Error::Receipt)}
  if validated.is_parity(){
   // Sensitive exact receipt is projected only into the authenticated v2
   // encryption response. No action result is put on v1 or an unsigned route.
   if serde_json::to_vec(rec).map_err(|_|Error::Receipt)?.len()>1024*1024{return Err(Error::Receipt)}
   return Ok(serde_json::json!({"status":rec.status,"id":r.id,"fingerprint":r.fingerprint,"receipt_digest":verified.receipt_digest(),"receipt":rec}))
  }
  if rec.action!="run_registered"{return Err(Error::Receipt)}
  // Only harmless Git version is enrolled. Never expose raw dispatcher
  // result (which may include local paths or other private metadata).
  let stdout=if rec.status=="completed"{
   let v=rec.result["stdout"].as_str().ok_or(Error::Receipt)?;
   if rec.result["exit_code"].as_i64()!=Some(0)||v.len()>128||!v.starts_with("git version ")||v.trim().lines().count()!=1{return Err(Error::Receipt)}v
  }else{""};
  return Ok(serde_json::json!({"status":rec.status,"id":r.id,"fingerprint":r.fingerprint,"recipe_id":"registered-git-version","receipt_digest":verified.receipt_digest(),"exit_code":rec.result["exit_code"].as_i64(),"stdout":stdout,"elapsed_ms":rec.elapsed_ms}))
 }
 use crate::https_ingress::ProposalPresence;
 let presence=match ingress.proposal_presence(r){Ok(v)=>v,Err(crate::https_ingress::Error::Busy)=>return Ok(busy()),Err(_)=>return Err(Error::Scope)};
 let status=match(state.as_deref(),proof.is_some()){
  (Some("RUNNING"),true)=>"running",(Some("UNCERTAIN_HOLD"|"NOT_EXECUTED_HOLD"),true)=>"hold",
  (Some("APPROVED"|"QUEUED"),true)=>"queued",(None,true)=>"approved",
  (None,false) if presence==ProposalPresence::Live=>"accepted",(None,false) if presence==ProposalPresence::Absent=>"unknown",
  _=>"review_required"
 };
 if state.as_deref()==Some("ABANDONED_HOLD"){
  if let Some(p)=proof.as_ref(){if g.reviewed_abandoned_snapshot(p).map_err(|_|Error::History)?{return Ok(serde_json::json!({"status":"review_required","reason":"owner_reviewed_abandoned_no_replay","id":r.id,"fingerprint":r.fingerprint}))}}
  return Ok(serde_json::json!({"status":"review_required","id":r.id,"fingerprint":r.fingerprint}))
 }
 if state.is_none()&&proof.is_none()&&presence==ProposalPresence::Expired{
  let absent=g.unadmitted_snapshot(doc,r).map_err(|_|Error::History)?;
  // Compatible signed review state; reason does not claim a terminal
  // receipt or authorize any replay/replacement. This is a snapshot only.
  return Ok(serde_json::json!({"status":"review_required","reason":if absent{"expired_unadmitted"}else{"expired_admission_evidence_requires_review"},"id":r.id,"fingerprint":r.fingerprint}))
 }
 Ok(serde_json::json!({"status":status,"id":r.id,"fingerprint":r.fingerprint}))
}
/// A held record does not confer authority. Independently prove every
/// unresolved record is the exact expired Git-version request that never
/// reached tool start. An unknown hold, missing proof, changed registry,
/// pending publication, or running lease prevents all new execution.
fn restricted_hold_mode(g:&ProductionGate,d:&ProductionDispatcher,q:&mut ApprovalQueue,j:&ProductionReceiptJournal,
 routes:&LocalReviewRoutes,policy:&RootPolicy,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,mode:&NativeMode<'_>)->Result<bool>{
 let ids=g.unresolved_execution_ids().map_err(history_cycle_error)?;
 if ids.is_empty(){return Ok(false)}
 let (Some(registry),Some(parent),NativeMode::Production{guard,..})=(registry,profile_parent,mode)else{return Err(Error::Hold)};
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 verified_restricted_hold_inventory(g,d,q,j,routes,policy,registry,parent,&ids)
}
/// Called only after the worker's production interlock is validated.
/// Also exercised by isolated synthetic database tests.
pub(crate) fn verified_restricted_hold_inventory(g:&ProductionGate,d:&ProductionDispatcher,q:&mut ApprovalQueue,j:&ProductionReceiptJournal,
 routes:&LocalReviewRoutes,policy:&RootPolicy,registry:&crate::installed_recipes::RegisteredRegistry,parent:&Path,ids:&[String])->Result<bool>{
 if ids.is_empty()||g.unresolved_execution_ids().map_err(history_cycle_error)?!=ids{return Err(Error::Hold)}
 for id in ids{
  let proof=q.lookup_reserved(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),id).map_err(|_|Error::Hold)?;
  q.verify_reserved(&proof).map_err(|_|Error::Hold)?;
  j.verify_absent_for_reconciliation(id).map_err(|_|Error::Hold)?;
  if !j.direct_only(&proof).map_err(|_|Error::Hold)?{return Err(Error::Hold)}
  registry.https_git_scope(proof.request(),routes,policy).map_err(|_|Error::Hold)?;
  let runner=crate::runtime_profile::ProfileRunner::open(&parent.join("rust-runtime-chatgpt"),proof.doc_id(),proof.profile_digest().ok_or(Error::Hold)?).map_err(|_|Error::Hold)?;
  let witness=d.abandoned_registered_unused_witness(&proof,policy,registry,&runner).map_err(|_|Error::Hold)?;
  if !g.abandoned_registered_eligible(&proof,d,&witness,now()?).map_err(|_|Error::Hold)?{return Err(Error::Hold)}
 }
 Ok(true)
}
pub(crate) fn held_mode_candidate_allowed(proof:&BackgroundProof,routes:&LocalReviewRoutes,policy:&RootPolicy,registry:Option<&crate::installed_recipes::RegisteredRegistry>)->bool{
 registry.is_some_and(|r|r.https_git_scope(proof.request(),routes,policy).is_ok()&&r.recipe_for_proof(proof,routes,policy).is_ok())
}
/// Explicit opt-in native filesystem cycle for an already owner-enrolled
/// local issuer. Only Docs approvals are used here; registered-only HTTPS/V3
/// authority is not silently expanded. Existing ordinary cycle unchanged.
pub fn cycle_with_native_fs_timed<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,https:Option<&crate::https_ingress::Ingress>,standing:Option<&StandingAuthorization>,generation:Option<&GenerationReviewSelection>,issuer:&crate::production_native_fs::NativeFsIssuer,load_profile:F)->(Result<Cycle>,CycleTiming)
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>>{
 let started=std::time::Instant::now();let mut timing=CycleTiming::default();
 // Generation-specific native authority is not enrolled by the current
 // registered-only scope transaction; keep it closed until separate review.
 if !matches!(mode,NativeMode::Production{..})||generation.is_some_and(|g|!g.is_chained()||registry.is_none_or(|r|r.digest()!=g.candidate_registry.digest())){return (Err(Error::Scope),timing)}
 let result=cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,https,standing,generation,Some(issuer),None,false,load_profile,&mut timing);
 timing.total_ms=elapsed_ms(started);(result,timing)
}
/// Existing worker cycle with independently owner-committed dynamic native
/// capability scope. No command list: matching class requests get exact local
/// proofs; existing registered and Docs work is unchanged.
pub fn cycle_with_native_capabilities_timed<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:&crate::installed_recipes::RegisteredRegistry,profile_parent:Option<&Path>,https:&crate::https_ingress::Ingress,generation:&GenerationReviewSelection,issuer:&crate::production_native_fs::NativeFsIssuer,capabilities:&crate::owner_capabilities::CapabilityPolicy,load_profile:F)->(Result<Cycle>,CycleTiming)
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>>{
 let started=std::time::Instant::now();let mut timing=CycleTiming::default();
 if !matches!(mode,NativeMode::Production{..})||!generation.capability_generation_authorized(capabilities.digest())||generation.candidate_registry.digest()!=registry.digest()||https.capability_policy_digest().ok().flatten().as_deref()!=Some(capabilities.digest())||capabilities.verify_native_transport(issuer,routes,policy).is_err(){return (Err(Error::Scope),timing)}
 let result=cycle_inner(paths,routes,scope,history,policy,mode,auth,Some(registry),profile_parent,Some(https),None,Some(generation),Some(issuer),Some(capabilities),false,load_profile,&mut timing);
 timing.total_ms=elapsed_ms(started);(result,timing)
}
/// Sticky status-only mode after an unresolved execution hold. Keep the
/// existing managed transport and dashboard available, while only the exact
/// already-reserved receipt reconciliation paths may run. No new approval,
/// ingress admission, permit or dispatch is reachable from this entrypoint.
pub fn cycle_receipt_recovery_timed<T:RefreshTransport>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,https:Option<&crate::https_ingress::Ingress>,generation:Option<&GenerationReviewSelection>,issuer:Option<&crate::production_native_fs::NativeFsIssuer>,capabilities:Option<&crate::owner_capabilities::CapabilityPolicy>)->(Result<Cycle>,CycleTiming){
 let start=std::time::Instant::now();let mut timing=CycleTiming::default();
 if !matches!(mode,NativeMode::Production{..}){return (Err(Error::Scope),timing)}
 if let Some(c)=capabilities{
  let (Some(g),Some(r),Some(h),Some(i))=(generation,registry,https,issuer)else{return (Err(Error::Scope),timing)};
  if !g.capability_generation_authorized(c.digest())||g.candidate_registry.digest()!=r.digest()||h.capability_policy_digest().ok().flatten().as_deref()!=Some(c.digest())||c.verify_native_transport(i,routes,policy).is_err(){return (Err(Error::Scope),timing)}
 }else if issuer.is_some()&&generation.is_some_and(|g|!g.is_chained()||registry.is_none_or(|r|r.digest()!=g.candidate_registry.digest())){return (Err(Error::Scope),timing)}
 let result=cycle_inner(paths,routes,scope,history,policy,mode,auth,registry,profile_parent,https,None,generation,issuer,capabilities,true,|_|Ok(None),&mut timing);
 timing.total_ms=elapsed_ms(start);(result,timing)
}
/// A typed transient ingress refusal never creates a new approval or permit.
 /// Stop this cycle before admission/dispatch; other errors preserve fail-closed
 /// behavior and identify their exact stage without logging payloads.
fn capability_admission_deferred(result:std::result::Result<bool,crate::https_ingress::Error>,stage:&'static str,timing:&mut CycleTiming)->Result<bool>{
 use crate::https_ingress::Error as I;
 match result{
  Ok(_)=>Ok(false),
  Err(I::Busy)=>{timing.direct_admission=Some("capability_admission_busy");Ok(true)},
  Err(I::Expired)=>{timing.direct_admission=Some("capability_admission_expired");Ok(true)},
  Err(e)=>{timing.direct_admission=Some(stage);eprintln!("Approval stage {stage}: {e:?}");Err(Error::Approval)}
 }
}
fn cycle_inner<T,F>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 mode:&NativeMode<'_>,auth:&mut AuthProvider<T>,registry:Option<&crate::installed_recipes::RegisteredRegistry>,profile_parent:Option<&Path>,https:Option<&crate::https_ingress::Ingress>,standing:Option<&StandingAuthorization>,generation:Option<&GenerationReviewSelection>,native_fs:Option<&crate::production_native_fs::NativeFsIssuer>,capabilities:Option<&crate::owner_capabilities::CapabilityPolicy>,receipt_only:bool,mut load_profile:F,timing:&mut CycleTiming)->Result<Cycle>
where T:RefreshTransport,F:FnMut(&BackgroundProof)->Result<Option<RuntimeProfile>> {
 let prepare_started=std::time::Instant::now();
 if https.is_some(){timing.registered_scope_available=Some(registry.is_some());}
 let Some(mut q)=open_review_for_worker(paths,routes,policy,generation).map_err(|e|{eprintln!("Approval stage open_worker_review: {e:?}");e})? else{if https.is_some(){timing.direct_admission=Some("review_queue_busy");}return Ok(Cycle::Deferred)};
 if let Some(capabilities)=capabilities{q.install_generation_capabilities(capabilities);}
 let mut g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(history_cycle_error)?;
 let mut d=match ProductionDispatcher::open(&paths.dispatcher,routes,scope){
  Ok(v)=>v,
  Err(crate::production_dispatch::Error::Busy)=>{timing.direct_admission=Some("dispatcher_storage_busy");return Err(Error::StorageBusy)},
  Err(e)=>{timing.direct_admission=Some("dispatcher_open_refused");eprintln!("Storage stage dispatcher_open: {e:?}");return Err(Error::Storage)}
 };
 let mut j=match ProductionReceiptJournal::reopen(&paths.receipts,routes){
  Ok(v)=>v,
  Err(crate::production_receipts::Error::Busy)=>{timing.direct_admission=Some("receipt_storage_busy");return Err(Error::StorageBusy)},
  Err(e)=>{timing.direct_admission=Some("receipt_open_refused");eprintln!("Storage stage receipt_open: {e:?}");return Err(Error::Storage)}
 };
 if let NativeMode::Production{guard,..}=mode{guard.assert_production_intact().map_err(|_|Error::Scope)?}
 g.recover_expired(now()?).map_err(|_|Error::Lease)?;
 // Retired generation is publication-only. No prior request is admitted,
 // claimed, or reconciled as a new execution through this branch.
 if let Some(selected)=generation{
  if let Some(chain)=&selected.chain{
   if let Some(verified)=chain.historical_delivery(paths,routes,scope,history,&j)?.into_iter().next(){let mut session=Session::open(routes,verified.request().protocol,mode,auth)?;session.deliver(&mut j,&verified)?;return Ok(Cycle::Recovered)}
  }else{
  let mut old=selected.open_retained_for_recovery().map_err(|e|{eprintln!("Approval stage retained_review_open: {e:?}");e})?;
  for proof in old.list_reserved().map_err(|e|{eprintln!("Approval stage retained_reserved_inventory: {e:?}");Error::Approval})?{
   let r=proof.request();
   if g.reviewed_abandoned_registered(&proof,&d).map_err(|_|Error::Receipt)?{
    old.verify_reserved(&proof).map_err(|e|{eprintln!("Approval stage retained_reserved_verify: {e:?}");Error::Approval})?;
    j.verify_absent_for_reconciliation(&r.id).map_err(|_|Error::Receipt)?;continue
   }
   let verified=d.verified_publication(&proof,&mut old,&g).map_err(|_|Error::Receipt)?;
   if j.is_confirmed(verified.document_id(),&r.id,verified.receipt_digest()).map_err(|_|Error::Receipt)?{
   if let Some(issuer)=native_fs{let _=d.acknowledge_native_confirmed(&verified,&j,issuer);}
   continue
  }if j.direct_only(&proof).map_err(|_|Error::Receipt)?{
   if let (Some(issuer),Some(ingress))=(native_fs,https){if let Ok(Some(ack))=ingress.verified_direct_delivery(&verified){let _=d.acknowledge_native_delivery(&verified,&j,issuer,Some(&ack));}}
   continue
  }
   let mut session=Session::open(routes,r.protocol,mode,auth)?;timing.direct_admission=Some("retained_receipt_recovery");timing.prepare_ms=Some(elapsed_ms(prepare_started));
   let t=std::time::Instant::now();session.deliver(&mut j,&verified)?;timing.publish_ms=Some(elapsed_ms(t));return Ok(Cycle::Recovered)
  }
  }
 }
 // Delivery/recovery takes priority. Never execute a reserved job again.
 for proof in q.list_reserved().map_err(|e|{eprintln!("Reserved approval inventory: {e:?}");Error::Approval})? {
  let r=proof.request();let b=proof.global_binding(scope).map_err(|e|{eprintln!("Approval stage global_binding: {e:?}");Error::Approval})?;
  if g.terminal_digest(proof.doc_id(),r).map_err(|_|Error::Receipt)?.is_none(){
   if g.state(&r.id).map_err(history_cycle_error)?.as_deref()!=Some("UNCERTAIN_HOLD"){continue}
   if let NativeMode::Production{guard,..}=mode{let _=d.recover_native_fs_terminal(guard,&mut q,&proof,&g);}
   let rec=match d.verified_terminal_receipt(proof.doc_id(),r,proof.grant_id(),proof.profile_digest(),&b.digest().map_err(|e|{eprintln!("Approval stage global_binding_digest: {e:?}");Error::Approval})?){Ok(v)=>v,Err(_)=>continue};
   if !g.reconcile_production_receipt(&proof,&mut q,&d,&rd(&rec)?,now()?).map_err(|_|Error::Receipt)?{continue}
  }
  let verified=d.verified_publication(&proof,&mut q,&g).map_err(|_|Error::Receipt)?;
  if j.is_confirmed(verified.document_id(),&r.id,verified.receipt_digest()).map_err(|_|Error::Receipt)?||j.direct_only(&proof).map_err(|_|Error::Receipt)?{continue}
  if https.is_some(){timing.direct_admission=Some("receipt_recovery_first");}
  let mut session=Session::open(routes,r.protocol,mode,auth)?;timing.prepare_ms=Some(elapsed_ms(prepare_started));let t=std::time::Instant::now();let published=session.deliver(&mut j,&verified);timing.publish_ms=Some(elapsed_ms(t));published?;if let Some(issuer)=native_fs{let _=d.acknowledge_native_confirmed(&verified,&j,issuer);}return Ok(Cycle::Recovered)
 }
 if receipt_only{timing.direct_admission=Some("receipt_recovery_only");return Ok(Cycle::UncertainHold)}
 let restricted_hold=restricted_hold_mode(&g,&d,&mut q,&j,routes,policy,registry,profile_parent,mode)?;
 if restricted_hold{timing.direct_admission=Some("verified_readonly_hold");}
 if let (Some(ingress),NativeMode::Production{..})=(https,mode){
  // Only one owner-enrolled standing grant, and only when Docs has not
  // already placed an approved grant in this same queue.
  if let (Some(c),Some(registry))=(capabilities,registry){
   if capability_admission_deferred(ingress.admit_native_capability(registry,c,&mut q),"native_capability_admission",timing)?{return Ok(Cycle::Deferred)}
   if let Some(parent)=profile_parent{if capability_admission_deferred(ingress.admit_reviewed_tool(registry,c,&mut q,parent),"reviewed_tool_admission",timing)?{return Ok(Cycle::Deferred)}}
  }
  match ingress.admit_any_detailed(registry,standing,&mut q){
   Ok(report)=>{timing.direct_admission=Some(report.outcome);timing.expired_approvals=Some(report.expired_approvals);timing.direct_live_proposals=Some(report.live_proposals);timing.direct_refused_proposals=Some(report.refused_proposals);timing.direct_auth_busy=Some(report.auth_busy);timing.direct_auth_scope=Some(report.auth_scope);timing.direct_auth_expired=Some(report.auth_expired);timing.direct_auth_signature=Some(report.auth_signature);timing.direct_auth_other=Some(report.auth_other);timing.direct_standing_not_granted=Some(report.standing_not_granted);timing.direct_expired_after_scan=Some(report.expired_after_scan);},
   Err(crate::https_ingress::Error::Busy)=>{timing.direct_admission=Some("review_inventory_unavailable");},
   Err(_)=>{timing.direct_admission=Some("direct_admission_refused");}
  }
 }
 let mut profile_attention=false;
 for proof in q.list_approved().map_err(|e|{eprintln!("Available approval inventory: {e:?}");Error::Approval})? {
  if restricted_hold&&!held_mode_candidate_allowed(&proof,routes,policy,registry){continue}
  let r=proof.request();if g.quarantine_history(proof.doc_id(),r,now()?).map_err(history_cycle_error)?.is_some(){continue}
  if g.state(&r.id).map_err(history_cycle_error)?.as_deref().is_some_and(|s|s!="APPROVED"&&s!="QUEUED"){continue}
  // Recognize the exact blocked tool profile before preparing or admitting
  // the request. No permit, new grant, or synthetic receipt is created.
  if matches!(mode,NativeMode::Production{..}) {
   if let (Some(parent),Some(capabilities))=(profile_parent,capabilities){
    if matches!(r.action,crate::protocol::extended::ExtendedAction::RunCapability{..}){
     if let Ok(a)=capabilities.authorize_tool_extended(r,routes,policy){
      let plan=a.tool_plan().ok_or(Error::Approval)?;
      let path=parent.join(if r.protocol==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
      if crate::runtime_profile::ProfileRunner::open_for_worker(&path,proof.doc_id(),&plan.profile_digest).map_err(|_|Error::Profile)?.is_none(){profile_attention=true;continue}
     }
    }
   }
   if let (Some(parent),Some(digest))=(profile_parent,proof.profile_digest()){
    if !matches!(r.action,crate::protocol::extended::ExtendedAction::RunRegistered{..}){
     let path=parent.join(if r.protocol==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
     if crate::runtime_profile::ProfileRunner::open_for_worker(&path,proof.doc_id(),digest).map_err(|_|Error::Profile)?.is_none(){profile_attention=true;continue}
    }
   }
  }
  let (profile,registered)=if matches!(r.action,crate::protocol::extended::ExtendedAction::RunRegistered{..}){
   let (Some(registry),Some(parent),NativeMode::Production{guard,reviewed_route_digest})=(registry,profile_parent,mode)else{continue};
   let recipe=match registry.recipe_for_proof(&proof,routes,policy){Ok(v)=>v,Err(_)=>continue};
   if j.pending_count(r.protocol).map_err(|_|Error::Receipt)?>0{return Ok(Cycle::Deferred)}
   let path=parent.join(if r.protocol==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
   let Some(runner)=crate::runtime_profile::ProfileRunner::open_for_worker(&path,proof.doc_id(),proof.profile_digest().ok_or(Error::Profile)?).map_err(|_|Error::Profile)? else {profile_attention=true;continue};
   let selected=recipe.selector(&proof.request().id).map_err(|e|{eprintln!("Approval stage registered_selector: {e:?}");Error::Approval})?;
   let prepared=if recipe.native_selector(&selected).map_err(|e|{eprintln!("Approval stage registered_native_selector: {e:?}");Error::Approval})?.is_some(){
    let issuer=native_fs.ok_or(Error::Scope)?;
    d.prepare_registered_native_fs(guard,reviewed_route_digest,&mut q,&proof,scope,policy,registry,runner,issuer)
   }else{d.prepare_registered_production(guard,reviewed_route_digest,&mut q,&proof,scope,policy,registry,runner)}.map_err(|e|{eprintln!("Registered preparation: {e:?}");Error::Approval})?;
   (None,Some(prepared))
  }else{
   let profile=load_profile(&proof)?;
   d.prepare_local(&mut q,&proof,scope,profile.as_ref()).map_err(|e|{eprintln!("Dispatcher preparation: {e:?}");Error::Approval})?;
   (profile,None)
  };
  if !matches!(g.approve_background(&proof,&mut q,&d,now()?).map_err(|e|{eprintln!("Global approval: {e:?}");Error::Approval})?,Decision::Approved|Decision::Duplicate){continue}
  if !matches!(g.admit_background(&proof,now()?).map_err(|e|{eprintln!("Global admission: {e:?}");Error::Approval})?,Decision::Queued|Decision::Duplicate){continue}
  // Never begin a new execution when prior delivery for this lane is pending.
  if j.pending_count(r.protocol).map_err(|_|Error::Receipt)?>0{return Ok(Cycle::Deferred)}
  let pre=match registered{Some(p)=>p,None=>{
   if matches!(proof.request().action,crate::protocol::extended::ExtendedAction::RunCapability{..}){let Some(c)=capabilities else{return Err(Error::Scope)};if let Ok(a)=c.authorize_tool_extended(proof.request(),routes,policy){if !crate::reviewed_tool_execution::supports(&a){return Err(Error::Scope)}let parent=profile_parent.ok_or(Error::Profile)?;let plan=a.tool_plan().ok_or_else(||{eprintln!("Approval stage capability_tool_plan: missing");Error::Approval})?;let path=parent.join(if r.protocol==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});let Some(runner)=crate::runtime_profile::ProfileRunner::open_for_worker(&path,proof.doc_id(),&plan.profile_digest).map_err(|_|Error::Profile)? else {profile_attention=true;continue};d.preflight_reviewed_tool(&mut q,&proof,policy,c,runner).map_err(|e|{eprintln!("Approval stage reviewed_tool_preflight: {e:?}");Error::Approval})?}else{let issuer=native_fs.ok_or(Error::Scope)?;d.preflight_native_capability(&mut q,&proof,policy,c,issuer).map_err(|e|{eprintln!("Approval stage native_capability_preflight: {e:?}");Error::Approval})?}}
   else if let Some(issuer)=native_fs.filter(|i|i.matches_operation(&proof)){d.preflight_native_fs(&mut q,&proof,issuer).map_err(|e|{eprintln!("Approval stage native_fs_preflight: {e:?}");Error::Approval})?}
   else{d.preflight(&mut q,&proof,profile.as_ref()).map_err(|e|{eprintln!("Dispatcher preflight: {e:?}");Error::Approval})?}
  }};
  timing.prepare_ms=Some(elapsed_ms(prepare_started));let observed_at=std::time::Instant::now();
  // Native filesystem pilot is Docs-only; registered HTTPS/V3 remains
  // unchanged. A new transport action scope needs independent enrollment.
  let direct=match(https,registry,mode){
   _ if native_fs.is_some_and(|i|i.matches_operation(&proof))=>None,
   (Some(ingress),_,NativeMode::Production{..})=>match ingress.observe_any(registry,&proof){Ok(v)=>v,Err(_)=>None},
   _=>None
  };
  let mut session=None;
  let observation=if let Some(v)=direct{
   let o=ProductionReviewedObservation::from_https(v);
   j.mark_https_origin(&proof,&o).map_err(|_|Error::Receipt)?;o
  }else{
   let mut docs=Session::open(routes,r.protocol,mode,auth)?;
   let o=match docs.observe(&proof){Ok(v)=>v,Err(Error::Remote)=>return Ok(Cycle::Deferred),Err(e)=>return Err(e)};
   j.mark_docs_candidate(r).map_err(|_|Error::Receipt)?;session=Some(docs);o
  };
  timing.observe_ms=Some(elapsed_ms(observed_at));
  let dispatch_started=std::time::Instant::now();
  let Claim::Granted(lease)=g.claim_background(&proof,"native-background-worker",now()?,120).map_err(|_|Error::Lease)? else{continue};
  let dispatched=match &mut session{
   Some(s)=>s.dispatch(&mut d,&mut q,&proof,&mut g,&lease,&observation,pre),
   None=>match mode{
    NativeMode::Production{guard,reviewed_route_digest}=>d.dispatch_production(guard,reviewed_route_digest,&mut q,&proof,&mut g,&lease,&observation,pre),
    _=>return Err(Error::Scope)
   }
  };
  let rec=match dispatched{Ok(v)=>v,Err(e)=>{
   eprintln!("Dispatch refused: {e:?}; checking exact durable one-use permit.");
   if matches!(e,crate::production_dispatch::Error::PreparedExpired|crate::production_dispatch::Error::ObservationExpired|crate::production_dispatch::Error::Expired)&&g.finish_prepermit_refused(&lease,&proof,&d,now()?).map_err(|_|Error::Receipt)?{
    eprintln!("Dispatch pre-permit refusal verified; job not executed or replayed. Other requests may continue.");return Ok(Cycle::Deferred)
   }
   if !g.finish_uncertain(&lease,now()?).map_err(|_|Error::Receipt)?{return Ok(Cycle::UncertainHold)}
   // Preserve the held record; no retry, no new action in this cycle.
   // Only a complete exact proof allows this process to continue polling.
   if matches!(restricted_hold_mode(&g,&d,&mut q,&j,routes,policy,registry,profile_parent,mode),Ok(true)){
    timing.direct_admission=Some("verified_readonly_hold");return Ok(Cycle::Deferred)
   }
   return Ok(Cycle::UncertainHold)
  }};
  timing.tool_ms=Some(rec.elapsed_ms);
  if !g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd(&rec)?,now()?).map_err(|_|Error::Receipt)?{return Ok(Cycle::UncertainHold)}
  let verified=d.verified_publication(&proof,&mut q,&g).map_err(|_|Error::Receipt)?;
  timing.dispatch_ms=Some(elapsed_ms(dispatch_started));
  if j.direct_only(&proof).map_err(|_|Error::Receipt)?{return Ok(Cycle::DirectReady)}
  let mut session=match session{Some(v)=>v,None=>Session::open(routes,r.protocol,mode,auth)?};
  let t=std::time::Instant::now();let published=session.deliver(&mut j,&verified);timing.publish_ms=Some(elapsed_ms(t));published?;if let Some(issuer)=native_fs{let _=d.acknowledge_native_confirmed(&verified,&j,issuer);}return Ok(Cycle::Delivered)
 }
 if profile_attention{timing.direct_admission=Some("profile_attention");return Ok(Cycle::Deferred)}
 Ok(Cycle::Idle)
}

/// Actual isolated Docs transport for a specific owner-reviewed registered
/// selector; no production dispatch or remote enrollment.
pub fn cycle_registered_fixture<T:RefreshTransport>(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,
 original:&LocalReviewRoutes,clean_release:&LocalReviewRoutes,auth:&mut AuthProvider<T>,provider:Protocol,request_id:&str,
 profile_root:&Path,recipe_path:&Path)->Result<Cycle>{
 if !crate::protocol::valid_id(request_id){return Err(Error::Scope)}
 let mode=NativeMode::PrivateFixture{original,clean_release};
 let mut session=Session::open(routes,provider,&mode,auth)?;
 let Some(mut q)=open_cycle_queue(paths,routes,policy)? else{return Ok(Cycle::Deferred)};
 let mut g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let mut d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let mut j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 g.recover_expired(now()?).map_err(|_|Error::Lease)?;
 for proof in q.list_reserved().map_err(|_|Error::Approval)?{
  let r=proof.request();if r.protocol!=provider||r.id!=request_id{continue}
  if !matches!(r.action,crate::protocol::extended::ExtendedAction::RunRegistered{..}){return Err(Error::Scope)}
  if g.terminal_digest(proof.doc_id(),r).map_err(|_|Error::Receipt)?.is_none(){
   if g.state(&r.id).map_err(|_|Error::History)?.as_deref()!=Some("UNCERTAIN_HOLD"){return Ok(Cycle::UncertainHold)}
   let b=proof.global_binding(scope).map_err(|_|Error::Approval)?;
   let rec=match d.verified_terminal_receipt(proof.doc_id(),r,proof.grant_id(),proof.profile_digest(),&b.digest().map_err(|_|Error::Approval)?){Ok(v)=>v,Err(_)=>return Ok(Cycle::UncertainHold)};
   if !g.reconcile_production_receipt(&proof,&mut q,&d,&rd(&rec)?,now()?).map_err(|_|Error::Receipt)?{return Ok(Cycle::UncertainHold)}
  }
  let verified=d.verified_publication(&proof,&mut q,&g).map_err(|_|Error::Receipt)?;
  if j.is_confirmed(verified.document_id(),&r.id,verified.receipt_digest()).map_err(|_|Error::Receipt)?{return Ok(Cycle::Idle)}
  session.deliver(&mut j,&verified)?;return Ok(Cycle::Recovered)
 }
 for proof in q.list_approved().map_err(|_|Error::Approval)?{
  let r=proof.request();if r.protocol!=provider||r.id!=request_id{continue}
  if !matches!(r.action,crate::protocol::extended::ExtendedAction::RunRegistered{..}){return Err(Error::Scope)}
  if g.quarantine_history(proof.doc_id(),r,now()?).map_err(|_|Error::History)?.is_some(){return Ok(Cycle::HistoricalHold)}
  if g.state(&r.id).map_err(|_|Error::History)?.as_deref().is_some_and(|s|s!="APPROVED"&&s!="QUEUED"){return Ok(Cycle::UncertainHold)}
  if j.pending_count(provider).map_err(|_|Error::Receipt)?>0{return Ok(Cycle::Deferred)}
  let runner=crate::runtime_profile::ProfileRunner::open(profile_root,proof.doc_id(),proof.profile_digest().ok_or(Error::Profile)?).map_err(|_|Error::Profile)?;
  let recipe=crate::installed_recipes::OwnerRecipe::load_private(recipe_path).map_err(|_|Error::Profile)?;
  let prepared=d.prepare_registered_fixture(&mut q,&proof,scope,policy,recipe,runner).map_err(|e|{eprintln!("Registered fixture preparation: {e:?}");Error::Approval})?;
  if !matches!(g.approve_background(&proof,&mut q,&d,now()?).map_err(|_|Error::Approval)?,Decision::Approved|Decision::Duplicate){return Ok(Cycle::UncertainHold)}
  if !matches!(g.admit_background(&proof,now()?).map_err(|_|Error::Approval)?,Decision::Queued|Decision::Duplicate){return Ok(Cycle::UncertainHold)}
  let observation=match session.observe(&proof){Ok(o)=>o,Err(Error::Remote)=>return Ok(Cycle::Deferred),Err(e)=>return Err(e)};
  let Claim::Granted(lease)=g.claim_background(&proof,"registered-fixture-worker",now()?,120).map_err(|_|Error::Lease)? else{return Ok(Cycle::UncertainHold)};
  let rec=match session.dispatch(&mut d,&mut q,&proof,&mut g,&lease,&observation,prepared){Ok(v)=>v,Err(_)=>{let _=g.finish_uncertain(&lease,now()?);return Ok(Cycle::UncertainHold)}};
  if !g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd(&rec)?,now()?).map_err(|_|Error::Receipt)?{return Ok(Cycle::UncertainHold)}
  let verified=d.verified_publication(&proof,&mut q,&g).map_err(|_|Error::Receipt)?;
  session.deliver(&mut j,&verified)?;return Ok(Cycle::Delivered)
 }
 Ok(Cycle::Idle)
}

/// Explicit owner-approved reconciliation for the single measured incident.
pub const REGISTERED_PREPERMIT_INCIDENT:&str="auto-registered-solo-20261225-0900-gemini-1";
pub fn reconcile_registered_prepermit_incident(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,guard:&Interlock,profile_parent:&Path)->Result<()>{
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 let mut q=ApprovalQueue::open(&paths.review,routes,policy).map_err(|_|Error::Approval)?;
 let mut g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 let proof=q.lookup_expired_for_reconciliation(Protocol::Gemini,routes.doc_for(Protocol::Gemini),REGISTERED_PREPERMIT_INCIDENT).map_err(|_|Error::Approval)?;
 let registry=crate::installed_recipes::RegisteredRegistry::load(&profile_parent.join("registered-recipes.json"),routes,policy).map_err(|_|Error::Profile)?;
 let runner=crate::runtime_profile::ProfileRunner::open(&profile_parent.join("rust-runtime-gemini"),proof.doc_id(),proof.profile_digest().ok_or(Error::Profile)?).map_err(|_|Error::Profile)?;
 d.verify_registered_unused(&proof,policy,&registry,&runner).map_err(|_|Error::Receipt)?;
 j.verify_absent_for_reconciliation(REGISTERED_PREPERMIT_INCIDENT).map_err(|_|Error::Receipt)?;
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 if !g.mark_reviewed_prior_prepermit(&proof,&d,now()?).map_err(|_|Error::Receipt)?{return Err(Error::Hold)}
 Ok(())
}

/// Explicit owner-local review of one exact expired registered Git incident
/// after a consumed permit but independently verified unused runtime grant.
/// No replay, no terminal receipt, no permission extension. Existing
/// reviewed tombstone is idempotent only for the same exact proof.
pub fn review_abandoned_registered(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,guard:&Interlock,profile_parent:&Path,id:&str,fingerprint:&str,confirmation:Option<&str>)->Result<(String,bool)>{
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 if !crate::protocol::valid_id(id)||!id.starts_with("auto-")||fingerprint.len()!=64||!fingerprint.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v)){return Err(Error::Scope)}
 let mut q=ApprovalQueue::open(&paths.review,routes,policy).map_err(|_|Error::Approval)?;
 let mut g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 let proof=q.lookup_reserved(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),id).map_err(|_|Error::Approval)?;
 if proof.request().fingerprint!=fingerprint||now()?<proof.expires_at(){return Err(Error::Scope)}
 q.verify_reserved(&proof).map_err(|_|Error::Approval)?;
 j.verify_absent_for_reconciliation(id).map_err(|_|Error::Receipt)?;
 if !j.direct_only(&proof).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}
 let root=d.dispatch_root_digest().map_err(|_|Error::Receipt)?;
 let digest=format!("{:x}",Sha256::digest(format!("ECLIPSE_REVIEWED_POSTPERMIT_ABANDON_V1\n{id}\n{fingerprint}\n{}\n{root}\n{}\n{}\n{}",proof.proof_digest(),proof.expires_at(),routes.route_digest(),history.sha256).as_bytes()));
 if g.reviewed_abandoned_registered(&proof,&d).map_err(|_|Error::Receipt)?{return Ok((digest,true))}
 let registry=crate::installed_recipes::RegisteredRegistry::load(&profile_parent.join("registered-recipes.json"),routes,policy).map_err(|_|Error::Profile)?;
 registry.https_git_scope(proof.request(),routes,policy).map_err(|_|Error::Approval)?;
 let runner=crate::runtime_profile::ProfileRunner::open(&profile_parent.join("rust-runtime-chatgpt"),proof.doc_id(),proof.profile_digest().ok_or(Error::Profile)?).map_err(|_|Error::Profile)?;
 let witness=d.abandoned_registered_unused_witness(&proof,policy,&registry,&runner).map_err(|_|Error::Receipt)?;
 if !g.abandoned_registered_eligible(&proof,&d,&witness,now()?).map_err(|_|Error::Receipt)?{return Err(Error::Hold)}
 if let Some(owner)=confirmation{
  if owner!=digest{return Err(Error::Approval)}
  guard.assert_production_intact().map_err(|_|Error::Scope)?;
  j.verify_absent_for_reconciliation(id).map_err(|_|Error::Receipt)?;
  if !g.mark_reviewed_abandoned_registered(&proof,&mut q,&d,&witness,now()?).map_err(|_|Error::Receipt)?{return Err(Error::Hold)}
  return Ok((digest,true))
 }
 Ok((digest,false))
}

/// A completed direct-only receipt is not a missing Docs delivery. The
/// terminal digest and exact durable receipt have already been verified.
/// Actual Docs fallback still requires an independently confirmed publication.
pub(crate) fn release_receipt_satisfied(j:&ProductionReceiptJournal,proof:&BackgroundProof,verified:&VerifiedProductionReceipt)->Result<bool>{
 if verified.request()!=proof.request()||verified.document_id()!=proof.doc_id(){return Err(Error::Receipt)}
 Ok(j.is_confirmed(verified.document_id(),&proof.request().id,verified.receipt_digest()).map_err(|_|Error::Receipt)?||j.direct_only(proof).map_err(|_|Error::Receipt)?)
}
/// Redacted read-only generation handoff draft. It is not an owner approval
/// or a release witness: actual migration must retain original policy/queue,
/// verify delivery and strict drain under interlock, and explicitly enroll
/// a fresh transport generation. Existing global gate/dispatcher/receipts
/// remain unchanged and no new queue/state is created here.
#[derive(Clone,serde::Serialize,serde::Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeGenerationPreview{
 pub schema_version:u32,pub prior_policy_digest:String,pub candidate_policy_digest:String,
 pub prior_registry_digest:String,pub candidate_registry_digest:String,pub new_root_digest:String,
 pub prior_queue_identity_digest:String,pub prior_queue_inventory_digest:String,
 pub expired_approvals:usize,pub reserved_approvals:usize,pub verified_terminal:usize,pub verified_abandoned:usize,
 pub route_digest:String,pub epoch:String,pub history_digest:String,pub owner_review_and_drain_required:bool
}
pub fn preview_coldwatch_scope_generation(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 old_policy:&RootPolicy,new_policy:&RootPolicy,prior:&crate::installed_recipes::RegisteredRegistry,candidate:&crate::installed_recipes::RegisteredRegistry)->Result<(ScopeGenerationPreview,String)>{
 let (added,_)=prior.generation_delta(candidate,routes,old_policy,new_policy).map_err(|_|Error::Approval)?;
 let q=crate::production_review::ApprovalReadSnapshot::open(&paths.review,routes,old_policy).map_err(|_|Error::Approval)?;
 let (retained,proofs)=q.retained_generation().map_err(|_|Error::Hold)?;
 let gate=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let dispatch=crate::production_dispatch::ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let mut terminals=0usize;let mut abandoned=0usize;
 for proof in proofs{
  let r=proof.request();
  if gate.state_for(proof.doc_id(),r).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){
   dispatch.verified_abandoned(&proof,&q,&gate).map_err(|_|Error::Receipt)?;abandoned+=1;
  }else{
   dispatch.verified_publication(&proof,&q,&gate).map_err(|_|Error::Receipt)?;terminals+=1;
  }
 }
 // Detect any change to the retained queue during the read-only snapshot.
 if q.retained_generation().map_err(|_|Error::Hold)?.0!=retained{return Err(Error::Hold)}
 let plan=ScopeGenerationPreview{schema_version:1,prior_policy_digest:old_policy.digest().into(),candidate_policy_digest:new_policy.digest().into(),prior_registry_digest:prior.digest().into(),candidate_registry_digest:candidate.digest().into(),new_root_digest:added,prior_queue_identity_digest:retained.identity_digest,prior_queue_inventory_digest:retained.inventory_digest,expired_approvals:retained.expired_approvals,reserved_approvals:retained.reserved_approvals,verified_terminal:terminals,verified_abandoned:abandoned,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_digest:history.sha256.clone(),owner_review_and_drain_required:true};
 let digest=format!("{:x}",Sha256::digest(serde_json::to_vec(&plan).map_err(|_|Error::Scope)?));Ok((plan,digest))
}
/// Owner-private generation manifest. All paths and hashes are pinned by an
/// explicit owner-reviewed launcher parameter, not fetched from remote input.
/// There is no automatic generation discovery and this type cannot claim jobs.
#[derive(Clone,serde::Serialize,serde::Deserialize,Debug,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeGenerationManifest{
 pub schema_version:u32,pub preview:ScopeGenerationPreview,pub preview_digest:String,
 pub prior_review_root:PathBuf,pub active_review_root:PathBuf,pub active_queue_identity_digest:String,
 pub prior_inbox_inventory_digest:String,pub retired_id_count:usize
}
fn generation_manifest_digest(m:&ScopeGenerationManifest)->Result<String>{
 Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(m).map_err(|_|Error::Scope)?)))
}
fn verify_generation_queue_path(prior:&Path,active:&Path)->Result<()>{
 if prior==active||prior.parent()!=active.parent()||!active.is_absolute()||
 !active.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-prod-review-generation-"))||
 active.canonicalize().map_err(|_|Error::Scope)?!=active{return Err(Error::Scope)}
 Ok(())
}
/// Initial local handoff preflight only. Caller must hold the exact existing
/// service interlock. Candidate queue was created separately under the
/// candidate policy and must be empty. A manifest preview is not activation;
/// later owner review must pin its complete byte digest in the launcher.
pub fn prepare_coldwatch_generation_manifest(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 old_policy:&RootPolicy,new_policy:&RootPolicy,prior:&crate::installed_recipes::RegisteredRegistry,candidate:&crate::installed_recipes::RegisteredRegistry,
 prior_ingress:&crate::https_ingress::Ingress,active_review_root:&Path,guard:&Interlock)->Result<(ScopeGenerationManifest,String)>{
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 verify_drained_release(paths,routes,scope,history,old_policy,false)?;
 verify_generation_queue_path(&paths.review,active_review_root)?;
 let (preview,preview_digest)=preview_coldwatch_scope_generation(paths,routes,scope,history,old_policy,new_policy,prior,candidate)?;
 let prior_queue=crate::production_review::ApprovalReadSnapshot::open(&paths.review,routes,old_policy).map_err(|_|Error::Approval)?;
 let (retained,mut ids)=prior_queue.retained_identity_set().map_err(|_|Error::Hold)?;
 if retained.identity_digest!=preview.prior_queue_identity_digest||retained.inventory_digest!=preview.prior_queue_inventory_digest{return Err(Error::Hold)}
 let (inbox_digest,inbox_ids)=prior_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;
 ids.request_ids.extend(inbox_ids);
 let active=crate::production_review::ApprovalReadSnapshot::open(active_review_root,routes,new_policy).map_err(|_|Error::Approval)?;
 if active.generation_approval_count().map_err(|_|Error::Approval)?!=0{return Err(Error::Hold)}
 let m=ScopeGenerationManifest{schema_version:1,preview,preview_digest,prior_review_root:paths.review.clone(),active_review_root:active_review_root.into(),active_queue_identity_digest:active.generation_identity_digest().map_err(|_|Error::Approval)?,prior_inbox_inventory_digest:inbox_digest,retired_id_count:ids.request_ids.len()};
 let digest=generation_manifest_digest(&m)?;guard.assert_production_intact().map_err(|_|Error::Scope)?;Ok((m,digest))
}
/// Stage a native selector successor after an existing signed generation.
/// Keeps all inherited archives and exact current active queue identity.
/// Caller must hold the genuine service interlock and independent transport
/// idle/native V3 cutover guards. No file write, signature or authority here.
pub fn prepare_native_chain_successor(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 selected:&GenerationReviewSelection,current_args:&[String],current_policy:&RootPolicy,current_registry:&crate::installed_recipes::RegisteredRegistry,
 candidate_registry:&crate::installed_recipes::RegisteredRegistry,current_ingress:&crate::https_ingress::Ingress,next_ingress_root:&Path,next_review_root:&Path,next_manifest_path:&Path,guard:&Interlock)->Result<(ScopeGenerationManifest,String,crate::generation_chain::ArchiveChainManifest,String)>{
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 if current_args.len()!=19||selected.base_review_root()!=paths.review||selected.new_policy.digest()!=current_policy.digest()||selected.candidate_registry.digest()!=current_registry.digest()||selected.routes.route_digest()!=routes.route_digest(){return Err(Error::Scope)}
 let actual_current=crate::https_ingress::Ingress::open(Path::new(&current_args[12]),routes,current_policy).map_err(|_|Error::Scope)?;
 if actual_current.registered_only_public_setup().map_err(|_|Error::Scope)?!=current_ingress.registered_only_public_setup().map_err(|_|Error::Scope)?||actual_current.retained_generation_inventory().map_err(|_|Error::Receipt)?!=current_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?||generation_manifest_digest(&selected.manifest)?!=current_args[14]||next_ingress_root.parent()!=Path::new(&current_args[12]).parent()||next_ingress_root==Path::new(&current_args[12])||!next_ingress_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-"))||next_manifest_path.file_name().and_then(|n|n.to_str())!=Some("generation-manifest.json"){return Err(Error::Scope)}
 let ids=current_registry.verify_additive_native_selectors(candidate_registry,routes,current_policy).map_err(|_|Error::Approval)?;
 if ids.len()!=3{return Err(Error::Scope)}
 verify_generation_drained_release(paths,routes,scope,history,selected)?;
 let old_review=&selected.manifest.active_review_root;
 verify_generation_queue_path(old_review,next_review_root)?;
 let q=crate::production_review::ApprovalReadSnapshot::open(old_review,routes,current_policy).map_err(|_|Error::Approval)?;
 let(retention,mut local_ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;
 let(inbox,inbox_ids)=current_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;local_ids.request_ids.extend(inbox_ids);
 let inherited=selected.retired_identities()?;
 if local_ids.request_ids.iter().any(|id|inherited.request_ids.contains(id))||local_ids.grant_ids.iter().any(|id|inherited.grant_ids.contains(id)){return Err(Error::Hold)}
 let gate=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let dispatch=crate::production_dispatch::ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let mut terminals=0;let mut abandoned=0;
 for p in q.retained_generation().map_err(|_|Error::Hold)?.1{
  if gate.state_for(p.doc_id(),p.request()).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){dispatch.verified_abandoned(&p,&q,&gate).map_err(|_|Error::Receipt)?;abandoned+=1}
  else{dispatch.verified_publication(&p,&q,&gate).map_err(|_|Error::Receipt)?;terminals+=1}
 }
 let next=crate::production_review::ApprovalReadSnapshot::open(next_review_root,routes,current_policy).map_err(|_|Error::Approval)?;
 if next.generation_approval_count().map_err(|_|Error::Approval)?!=0{return Err(Error::Hold)}
 let preview=ScopeGenerationPreview{schema_version:1,prior_policy_digest:current_policy.digest().into(),candidate_policy_digest:current_policy.digest().into(),prior_registry_digest:current_registry.digest().into(),candidate_registry_digest:candidate_registry.digest().into(),new_root_digest:format!("{:x}",Sha256::digest(format!("native-selector-no-new-root-v1\n{}\n{}",current_policy.digest(),candidate_registry.digest()).as_bytes())),prior_queue_identity_digest:retention.identity_digest,prior_queue_inventory_digest:retention.inventory_digest,expired_approvals:retention.expired_approvals,reserved_approvals:retention.reserved_approvals,verified_terminal:terminals,verified_abandoned:abandoned,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_digest:history.sha256.clone(),owner_review_and_drain_required:true};
 let m=ScopeGenerationManifest{schema_version:1,preview_digest:format!("{:x}",Sha256::digest(serde_json::to_vec(&preview).map_err(|_|Error::Scope)?)),preview,prior_review_root:old_review.clone(),active_review_root:next_review_root.into(),active_queue_identity_digest:next.generation_identity_digest().map_err(|_|Error::Approval)?,prior_inbox_inventory_digest:inbox,retired_id_count:local_ids.request_ids.len()};
 let digest=generation_manifest_digest(&m)?;
 let mut links=if let Some(chain)=&selected.chain{chain.archive_links()}else{vec![crate::generation_chain::ArchiveLink{manifest_path:PathBuf::from(&current_args[13]),manifest_sha256:current_args[14].clone(),prior_policy_path:PathBuf::from(&current_args[15]),prior_ingress_root:PathBuf::from(&current_args[18]),active_ingress_root:PathBuf::from(&current_args[12])}]};
 if links.len()>=4||links.last().is_none_or(|l|l.active_ingress_root!=Path::new(&current_args[12])){return Err(Error::Scope)}
 links.push(crate::generation_chain::ArchiveLink{manifest_path:next_manifest_path.into(),manifest_sha256:digest.clone(),prior_policy_path:PathBuf::from(&current_args[3]),prior_ingress_root:PathBuf::from(&current_args[12]),active_ingress_root:next_ingress_root.into()});
 let chain=crate::generation_chain::ArchiveChainManifest{schema_version:1,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_sha256:history.sha256.clone(),links};
 let chain_sha=format!("{:x}",Sha256::digest(serde_json::to_vec(&chain).map_err(|_|Error::Scope)?));guard.assert_production_intact().map_err(|_|Error::Scope)?;Ok((m,digest,chain,chain_sha))
}
pub fn prepare_capability_chain_successor(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 selected:&GenerationReviewSelection,current_args:&[String],current_policy:&RootPolicy,current_registry:&crate::installed_recipes::RegisteredRegistry,
 candidate_registry:&crate::installed_recipes::RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,current_ingress:&crate::https_ingress::Ingress,next_ingress_root:&Path,next_review_root:&Path,next_manifest_path:&Path,guard:&Interlock)->Result<(ScopeGenerationManifest,String,crate::generation_chain::ArchiveChainManifest,String)>{
 prepare_capability_chain_successor_inner(paths,routes,scope,history,selected,current_args,current_policy,current_registry,candidate_registry,capabilities,issuer,current_ingress,next_ingress_root,next_review_root,next_manifest_path,guard,None)
}
/// Same-rights renewal is explicit and separately bound to exact old/new
/// authority artifacts. Existing queue/receipt history is archived, not moved.
pub fn prepare_same_rights_renewal_successor(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 selected:&GenerationReviewSelection,current_args:&[String],current_policy:&RootPolicy,current_registry:&crate::installed_recipes::RegisteredRegistry,
 candidate_registry:&crate::installed_recipes::RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,
 old_issuer:&crate::production_native_fs::NativeFsIssuer,new_issuer:&crate::production_native_fs::NativeFsIssuer,expiry:u64,current_ingress:&crate::https_ingress::Ingress,next_ingress_root:&Path,next_review_root:&Path,next_manifest_path:&Path,guard:&Interlock)->Result<(ScopeGenerationManifest,String,crate::generation_chain::ArchiveChainManifest,String)>{
 if !selected.capability_generation_authorized(old_cap.digest())||current_ingress.capability_policy_digest().map_err(|_|Error::Scope)?.as_deref()!=Some(old_cap.digest()){return Err(Error::Scope)}
 current_registry.verify_same_rights_renewal(candidate_registry,routes,current_policy,expiry).map_err(|_|Error::Approval)?;
 old_issuer.verify_same_rights_renewal(new_issuer,expiry).map_err(|_|Error::Approval)?;
 old_cap.verify_same_rights_renewal(new_cap,old_issuer.policy_digest(),new_issuer.policy_digest(),routes,current_policy,expiry).map_err(|_|Error::Approval)?;
 old_cap.verify_native_transport(old_issuer,routes,current_policy).map_err(|_|Error::Approval)?;
 let binding=format!("{:x}",Sha256::digest(serde_json::to_vec(&("same-rights-renewal-v1",current_policy.digest(),current_registry.digest(),candidate_registry.digest(),old_cap.digest(),new_cap.digest(),old_issuer.policy_digest(),new_issuer.policy_digest(),expiry)).map_err(|_|Error::Scope)?));
 prepare_capability_chain_successor_inner(paths,routes,scope,history,selected,current_args,current_policy,current_registry,candidate_registry,new_cap,new_issuer,current_ingress,next_ingress_root,next_review_root,next_manifest_path,guard,Some(&binding))
}
/// Explicit additive trusted-script generation; no registry/native authority
/// extension, all prior proofs retained under the original capability digest.
pub fn prepare_script_scope_expansion_successor(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 selected:&GenerationReviewSelection,current_args:&[String],current_policy:&RootPolicy,current_registry:&crate::installed_recipes::RegisteredRegistry,
 candidate_registry:&crate::installed_recipes::RegisteredRegistry,old_cap:&crate::owner_capabilities::CapabilityPolicy,new_cap:&crate::owner_capabilities::CapabilityPolicy,
 issuer:&crate::production_native_fs::NativeFsIssuer,profiles:&Path,current_ingress:&crate::https_ingress::Ingress,next_ingress_root:&Path,next_review_root:&Path,next_manifest_path:&Path,guard:&Interlock)->Result<(ScopeGenerationManifest,String,crate::generation_chain::ArchiveChainManifest,String)>{
 if current_registry.digest()!=candidate_registry.digest()||!selected.capability_generation_authorized(old_cap.digest())||current_ingress.capability_policy_digest().map_err(|_|Error::Scope)?.as_deref()!=Some(old_cap.digest())||current_args.get(10).map(|p|Path::new(p))!=Some(profiles){return Err(Error::Scope)}
 old_cap.verify_script_scope_expansion(new_cap,routes,current_policy,profiles).map_err(|_|Error::Approval)?;
 old_cap.verify_native_transport(issuer,routes,current_policy).map_err(|_|Error::Approval)?;new_cap.verify_native_transport(issuer,routes,current_policy).map_err(|_|Error::Approval)?;
 let binding=format!("{:x}",Sha256::digest(serde_json::to_vec(&("script-scope-expansion-v1",current_policy.digest(),current_registry.digest(),old_cap.digest(),new_cap.digest(),issuer.policy_digest(),profiles)).map_err(|_|Error::Scope)?));
 prepare_capability_chain_successor_inner(paths,routes,scope,history,selected,current_args,current_policy,current_registry,candidate_registry,new_cap,issuer,current_ingress,next_ingress_root,next_review_root,next_manifest_path,guard,Some(&binding))
}
fn prepare_capability_chain_successor_inner(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 selected:&GenerationReviewSelection,current_args:&[String],current_policy:&RootPolicy,current_registry:&crate::installed_recipes::RegisteredRegistry,
 candidate_registry:&crate::installed_recipes::RegisteredRegistry,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer,current_ingress:&crate::https_ingress::Ingress,next_ingress_root:&Path,next_review_root:&Path,next_manifest_path:&Path,guard:&Interlock,renewal_binding:Option<&str>)->Result<(ScopeGenerationManifest,String,crate::generation_chain::ArchiveChainManifest,String)>{
 guard.assert_production_intact().map_err(|_|Error::Scope)?;
 if current_args.len()!=19||selected.base_review_root()!=paths.review||selected.new_policy.digest()!=current_policy.digest()||selected.candidate_registry.digest()!=current_registry.digest()||selected.routes.route_digest()!=routes.route_digest(){return Err(Error::Scope)}
 let actual_current=crate::https_ingress::Ingress::open(Path::new(&current_args[12]),routes,current_policy).map_err(|_|Error::Scope)?;
 if actual_current.registered_only_public_setup().map_err(|_|Error::Scope)?!=current_ingress.registered_only_public_setup().map_err(|_|Error::Scope)?||actual_current.retained_generation_inventory().map_err(|_|Error::Receipt)?!=current_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?||generation_manifest_digest(&selected.manifest)?!=current_args[14]||next_ingress_root.parent()!=Path::new(&current_args[12]).parent()||next_ingress_root==Path::new(&current_args[12])||!next_ingress_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-https-ingress-generation-"))||next_manifest_path.file_name().and_then(|n|n.to_str())!=Some("generation-manifest.json"){return Err(Error::Scope)}
 if renewal_binding.is_none()&&current_registry.digest()!=candidate_registry.digest(){return Err(Error::Scope)}
 capabilities.verify_native_transport(issuer,routes,current_policy).map_err(|_|Error::Approval)?;
 verify_generation_drained_release(paths,routes,scope,history,selected)?;
 let old_review=&selected.manifest.active_review_root;
 verify_generation_queue_path(old_review,next_review_root)?;
 let q=crate::production_review::ApprovalReadSnapshot::open(old_review,routes,current_policy).map_err(|_|Error::Approval)?;
 let(retention,mut local_ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;
 let(inbox,inbox_ids)=current_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;local_ids.request_ids.extend(inbox_ids);
 let inherited=selected.retired_identities()?;
 if local_ids.request_ids.iter().any(|id|inherited.request_ids.contains(id))||local_ids.grant_ids.iter().any(|id|inherited.grant_ids.contains(id)){return Err(Error::Hold)}
 let gate=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let dispatch=crate::production_dispatch::ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let mut terminals=0;let mut abandoned=0;
 for p in q.retained_generation().map_err(|_|Error::Hold)?.1{
  if gate.state_for(p.doc_id(),p.request()).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){dispatch.verified_abandoned(&p,&q,&gate).map_err(|_|Error::Receipt)?;abandoned+=1}
  else{dispatch.verified_publication(&p,&q,&gate).map_err(|_|Error::Receipt)?;terminals+=1}
 }
 let next=crate::production_review::ApprovalReadSnapshot::open(next_review_root,routes,current_policy).map_err(|_|Error::Approval)?;
 if next.generation_approval_count().map_err(|_|Error::Approval)?!=0{return Err(Error::Hold)}
 let preview=ScopeGenerationPreview{schema_version:1,prior_policy_digest:current_policy.digest().into(),candidate_policy_digest:current_policy.digest().into(),prior_registry_digest:current_registry.digest().into(),candidate_registry_digest:candidate_registry.digest().into(),new_root_digest:renewal_binding.map(str::to_owned).unwrap_or_else(||format!("{:x}",Sha256::digest(format!("capability-policy-no-new-root-v1\n{}\n{}",current_policy.digest(),capabilities.digest()).as_bytes()))),prior_queue_identity_digest:retention.identity_digest,prior_queue_inventory_digest:retention.inventory_digest,expired_approvals:retention.expired_approvals,reserved_approvals:retention.reserved_approvals,verified_terminal:terminals,verified_abandoned:abandoned,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_digest:history.sha256.clone(),owner_review_and_drain_required:true};
 let m=ScopeGenerationManifest{schema_version:1,preview_digest:format!("{:x}",Sha256::digest(serde_json::to_vec(&preview).map_err(|_|Error::Scope)?)),preview,prior_review_root:old_review.clone(),active_review_root:next_review_root.into(),active_queue_identity_digest:next.generation_identity_digest().map_err(|_|Error::Approval)?,prior_inbox_inventory_digest:inbox,retired_id_count:local_ids.request_ids.len()};
 let digest=generation_manifest_digest(&m)?;
 let mut links=if let Some(chain)=&selected.chain{chain.archive_links()}else{vec![crate::generation_chain::ArchiveLink{manifest_path:PathBuf::from(&current_args[13]),manifest_sha256:current_args[14].clone(),prior_policy_path:PathBuf::from(&current_args[15]),prior_ingress_root:PathBuf::from(&current_args[18]),active_ingress_root:PathBuf::from(&current_args[12])}]};
 if links.len()>=4||links.last().is_none_or(|l|l.active_ingress_root!=Path::new(&current_args[12])){return Err(Error::Scope)}
 links.push(crate::generation_chain::ArchiveLink{manifest_path:next_manifest_path.into(),manifest_sha256:digest.clone(),prior_policy_path:PathBuf::from(&current_args[3]),prior_ingress_root:PathBuf::from(&current_args[12]),active_ingress_root:next_ingress_root.into()});
 let chain=crate::generation_chain::ArchiveChainManifest{schema_version:1,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_sha256:history.sha256.clone(),links};
 let chain_sha=format!("{:x}",Sha256::digest(serde_json::to_vec(&chain).map_err(|_|Error::Scope)?));guard.assert_production_intact().map_err(|_|Error::Scope)?;Ok((m,digest,chain,chain_sha))
}
/// Explicit owner-pinned generation selector; existing live worker uses
/// its existing queue until a separately reviewed launcher integrates
/// this selector. No alternate worker, process, transport or task spawned.
pub struct GenerationReviewSelection{manifest:ScopeGenerationManifest,routes:LocalReviewRoutes,old_policy:RootPolicy,new_policy:RootPolicy,candidate_registry:crate::installed_recipes::RegisteredRegistry,prior_ingress:crate::https_ingress::Ingress,chain:Option<crate::generation_chain::RetainedGenerationChain>,activated_capability_digest:Option<String>}
/// Read a pinned owner-private installed release file. Owner-only 0700
/// is intentional: PRoot fake-root permission translation can transiently
/// chmod 0500 paths. Require consistent complete real descriptor and path
/// metadata, digest every byte, reject link/mode/path replacement. This
/// proves the installed artifact named by the owner launcher, not a
/// kernel process-image claim under PRoot.
fn pinned_release_file(path:&Path,cap:u64,keep:bool)->Result<(String,Vec<u8>)>{
 use std::{io::Read,os::unix::fs::OpenOptionsExt};
 fn stamp(m:&fs::Metadata)->(u64,u64,u64,u64,u32,u32,i64,i64,i64,i64){
  (m.dev(),m.ino(),m.len(),m.nlink(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
 }
 fn acceptable(m:&fs::Metadata,cap:u64)->bool{
  m.is_file()&&m.uid()==unsafe{libc::geteuid()}&&m.nlink()==1&&m.mode()&0o7777==0o700&&m.len()>0&&m.len()<=cap
 }
 if !path.is_absolute()||path.canonicalize().map_err(|_|Error::Scope)?!=path{return Err(Error::Scope)}
 let before=fs::symlink_metadata(path).map_err(|_|Error::Scope)?;if !acceptable(&before,cap){return Err(Error::Scope)}
 let mut file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::Scope)?;
 let pinned=file.metadata().map_err(|_|Error::Scope)?;if !acceptable(&pinned,cap)||stamp(&before)!=stamp(&pinned){return Err(Error::Scope)}
 let mut bytes=Vec::new();let mut hash=Sha256::new();let mut buf=[0u8;32*1024];let mut total=0u64;
 loop{let n=file.read(&mut buf).map_err(|_|Error::Storage)?;if n==0{break}total=total.checked_add(n as u64).ok_or(Error::Storage)?;if total>cap||total>pinned.len(){return Err(Error::Scope)}
  hash.update(&buf[..n]);if keep{bytes.extend_from_slice(&buf[..n]);}
 }
 let after_fd=file.metadata().map_err(|_|Error::Scope)?;let after_path=fs::symlink_metadata(path).map_err(|_|Error::Scope)?;
 if total!=pinned.len()||stamp(&after_fd)!=stamp(&pinned)||stamp(&after_path)!=stamp(&pinned)||path.canonicalize().map_err(|_|Error::Scope)?!=path{return Err(Error::Scope)}
 Ok((format!("{:x}",hash.finalize()),bytes))
}
fn launcher_binary(launcher:&[u8])->Result<PathBuf>{
 let script=std::str::from_utf8(launcher).map_err(|_|Error::Scope)?;
 let mut names=script.lines().filter_map(|line|line.strip_prefix("B="));
 let value=names.next().ok_or(Error::Scope)?;
 if names.next().is_some()||value.is_empty()||value.bytes().any(|b|!(b.is_ascii_alphanumeric()||matches!(b,b'/'|b'.'|b'_'|b'-'))){return Err(Error::Scope)}
 let binary=PathBuf::from(value);
 if !binary.is_absolute()||binary.file_name().and_then(|n|n.to_str())!=Some("production_bridge_visual"){return Err(Error::Scope)}
 Ok(binary)
}
/// Reconstruct only the exact existing B assignment; no argument, scope,
/// profile parent, manifest or transport path can change.
pub fn artifact_repair_launcher(original:&[u8],new_binary:&Path)->Result<Vec<u8>>{
 let old=launcher_binary(original)?;
 if old==new_binary||!new_binary.is_absolute()||new_binary.to_str().is_none_or(|s|s.bytes().any(|b|!(b.is_ascii_alphanumeric()||matches!(b,b'/'|b'.'|b'_'|b'-'))))||new_binary.file_name().and_then(|n|n.to_str())!=Some("production_bridge_visual"){return Err(Error::Scope)}
 let text=std::str::from_utf8(original).map_err(|_|Error::Scope)?;
 let needle=format!("B={}\n",old.display());if text.matches(&needle).count()!=1{return Err(Error::Scope)}
 let next=text.replacen(&needle,&format!("B={}\n",new_binary.display()),1).into_bytes();
 if launcher_binary(&next)?!=new_binary{return Err(Error::Scope)}Ok(next)
}
fn exact_private_json(path:&Path)->Result<(serde_json::Value,String)>{
 let bytes=if path.file_name().and_then(|n|n.to_str())==Some("activation-review.unapproved.json"){crate::runtime_profile::read_owner_activation_review(path)}else{crate::runtime_profile::read_owner_recipe(path)}.map_err(|_|Error::Scope)?;
 let value:serde_json::Value=serde_json::from_slice(&bytes).map_err(|_|Error::Scope)?;
 if serde_json::to_vec(&value).map_err(|_|Error::Scope)?!=bytes{return Err(Error::Scope)}
 Ok((value,format!("{:x}",Sha256::digest(&bytes))))
}
fn activation_fields_match(body:&serde_json::Value,manifest_sha:&str,prior_setup:&serde_json::Value,new_setup:&serde_json::Value,
 ingress_setup_sha:&str,launcher_sha:&str,binary_sha:&str)->bool{
 body["generation_manifest_sha256"].as_str()==Some(manifest_sha)&&body["ingress_setup_sha256"].as_str()==Some(ingress_setup_sha)&&
 body["launcher_sha256"].as_str()==Some(launcher_sha)&&body["candidate_binary_sha256"].as_str()==Some(binary_sha)&&
 prior_setup["transport_scope_digest"].as_str().is_some()&&new_setup["transport_scope_digest"].as_str().is_some()&&
 body["prior_scope_digest"]==prior_setup["transport_scope_digest"]&&body["new_scope_digest"]==new_setup["transport_scope_digest"]&&
 prior_setup["server_public_key"].as_str().is_some()&&body["server_public_key"]==prior_setup["server_public_key"]&&body["server_public_key"]==new_setup["server_public_key"]
}
/// Atomic two-service generation activation marker is written last after
/// owner review of exact scope/launcher. Startup only accepts the committed
/// artifact and same manifest, never an uncommitted rebind preview. Historical
/// approval deadline is checked by the signature verifier; live transport
/// and action expiry are independently checked by ordinary generation load.
fn verify_generation_activation_startup(args:&[String],prior:&crate::https_ingress::Ingress)->Result<()>{
 let stage=Path::new(&args[13]).parent().ok_or(Error::Scope)?;
 let (commit,_)=exact_private_json(&stage.join("activation-commit.json"))?;
 let (approval,approval_sha)=exact_private_json(&stage.join("activation-review.approved.json"))?;
 let manifest_bytes=crate::runtime_profile::read_owner_recipe(Path::new(&args[13])).map_err(|_|Error::Scope)?;
 let manifest_sha=format!("{:x}",Sha256::digest(&manifest_bytes));if manifest_sha!=args[14]{return Err(Error::Scope)}
 let prior_setup=prior.registered_only_public_setup().map_err(|_|Error::Scope)?;
 let pin=prior_setup["server_public_key"].as_str().ok_or(Error::Scope)?;
 crate::https_ingress::verify_generation_activation_commit(&commit,&approval,pin).map_err(|_|Error::Scope)?;
 let body=&commit["body"];if body["approval_sha256"].as_str()!=Some(approval_sha.as_str()){return Err(Error::Scope)}
 let(new_setup,ingress_setup_sha)=exact_private_json(&Path::new(&args[12]).join("generation-public-setup.json"))?;
 crate::https_ingress::verify_generation_rebind(&prior_setup,&new_setup,&manifest_sha).map_err(|_|Error::Scope)?;
 let launch_path=Path::new(&args[2]).parent().ok_or(Error::Scope)?.join("bridge-launch.sh");
 let(launcher_sha,launcher)=pinned_release_file(&launch_path,64*1024,true)?;
 let binary=launcher_binary(&launcher)?;let(binary_sha,_)=pinned_release_file(&binary,128*1024*1024,false)?;
 // A distinct direct artifact successor changes only the exact launcher B
 // assignment. Ordinary generation scope/history/registry validation below
 // remains mandatory and no prior signed repair record is overwritten.
 match fs::symlink_metadata(stage.join("direct-core-install.json")){
  Ok(_)=>return crate::core_artifact_install::verify_committed_marker(args).map_err(|e|{eprintln!("Direct core artifact successor: {e}");Error::Scope}),
  Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),
  Err(_)=>return Err(Error::Scope)
 }
 let repair_path=stage.join("generation-artifact-recovery.json");let second_path=stage.join("generation-artifact-recovery-2.json");
 match fs::symlink_metadata(&repair_path){
  Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{if !matches!(fs::symlink_metadata(&second_path),Err(e)if e.kind()==std::io::ErrorKind::NotFound)||!activation_fields_match(body,&manifest_sha,&prior_setup,&new_setup,&ingress_setup_sha,&launcher_sha,&binary_sha){return Err(Error::Scope)}},
  Err(_)=>return Err(Error::Scope),
  Ok(_)=>{
   let(repair,_)=exact_private_json(&repair_path)?;
   crate::https_ingress::verify_generation_artifact_repair(&repair,&commit,&approval,pin).map_err(|_|Error::Scope)?;
   let proof=&repair["body"];
   // Original immutable signed launcher and executable remain available
   // and all original scope, manifest, and ingress hashes still match.
   let(original_sha,original)=pinned_release_file(&stage.join("bridge-launch.generation-final.sh"),64*1024,true)?;
   let old_binary=launcher_binary(&original)?;let(old_binary_sha,_)=pinned_release_file(&old_binary,128*1024*1024,false)?;
   if !activation_fields_match(body,&manifest_sha,&prior_setup,&new_setup,&ingress_setup_sha,&original_sha,&old_binary_sha){return Err(Error::Scope)}
   let review=crate::runtime_profile::read_owner_activation_review(&stage.join("activation-review.unapproved.json")).map_err(|_|Error::Scope)?;
   if proof["review_bytes"].as_u64()!=Some(review.len()as u64)||proof["original_review_sha256"]!=format!("{:x}",Sha256::digest(&review)){return Err(Error::Scope)}
   match fs::symlink_metadata(&second_path){
    Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{if proof["new_launcher_sha256"]!=launcher_sha||proof["new_binary_sha256"]!=binary_sha||artifact_repair_launcher(&original,&binary)?!=launcher{return Err(Error::Scope)}},
    Err(_)=>return Err(Error::Scope),
    Ok(_)=>{
     let(second,_)=exact_private_json(&second_path)?;
     crate::https_ingress::verify_generation_artifact_repair_v2(&second,&repair,&commit,&approval,pin).map_err(|_|Error::Scope)?;
     let next=&second["body"];
     let(first_launcher_sha,first_launcher)=pinned_release_file(&stage.join("bridge-launch.artifact-recovery-1.sh"),64*1024,true)?;
     let first_binary=launcher_binary(&first_launcher)?;let(first_binary_sha,_)=pinned_release_file(&first_binary,128*1024*1024,false)?;
     if proof["new_launcher_sha256"]!=first_launcher_sha||proof["new_binary_sha256"]!=first_binary_sha||artifact_repair_launcher(&original,&first_binary)?!=first_launcher||next["new_launcher_sha256"]!=launcher_sha||next["new_binary_sha256"]!=binary_sha||artifact_repair_launcher(&first_launcher,&binary)?!=launcher{return Err(Error::Scope)}
    }
   }
  }
 }
 Ok(())
}
/// Reusable explicit generation launch argument loader for the single worker,
/// transport child and owner-local review tools. The manifest path and hash
/// are accepted only from the owner-reviewed local launcher.
pub fn generation_from_launch_args(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,current_policy:&RootPolicy,args:&[String])->Result<GenerationReviewSelection>{
 generation_from_launch_args_inner(paths,routes,scope,history,current_policy,args,false)
}
/// A worker/status transport can remain available when an exact execution
/// profile is held for owner re-review. Review and release checkers stay strict.
pub fn generation_from_launch_args_for_worker(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,current_policy:&RootPolicy,args:&[String])->Result<GenerationReviewSelection>{
 if !matches!(args.first().map(String::as_str),Some("resume-generation"|"status-watch-generation")){return Err(Error::Scope)}
 generation_from_launch_args_inner(paths,routes,scope,history,current_policy,args,true)
}
fn generation_from_launch_args_inner(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,current_policy:&RootPolicy,args:&[String],allow_profile_hold:bool)->Result<GenerationReviewSelection>{
 if args.len()!=19||!matches!(args.first().map(String::as_str),Some("resume-generation"|"status-watch-generation"|"review-generation"))||args[11]!="-"{return Err(Error::Scope)}
 let old=RootPolicy::load_private(Path::new(&args[15])).map_err(|_|Error::Scope)?;
 let candidate=crate::installed_recipes::RegisteredRegistry::load(Path::new(&args[17]),routes,current_policy).map_err(|_|Error::Approval)?;
 let prior_ingress=crate::https_ingress::Ingress::open(Path::new(&args[18]),routes,&old).map_err(|_|Error::Scope)?;
 verify_generation_activation_startup(args,&prior_ingress)?;
 let stage=Path::new(&args[13]).parent().ok_or(Error::Scope)?;
 let (approval,_)=exact_private_json(&stage.join("activation-review.approved.json"))?;
 let review_path=stage.join("activation-review.unapproved.json");
 let review=if review_path.exists(){let (review,review_sha)=exact_private_json(&review_path)?;if approval["body"]["review_sha256"].as_str()!=Some(review_sha.as_str()){return Err(Error::Scope)}review}else{serde_json::Value::Null};
 if let Some(expected)=review.get("profile_refresh_receipt_sha256").and_then(serde_json::Value::as_str){
  let (receipt,digest)=exact_private_json(&stage.join("profile-refresh-review.json"))?;
  let parent=stage.join("rust-production-profiles-generation");
  if digest!=expected||receipt!=review["profile_refresh_review"]||review["active_profile_parent"].as_str()!=Some(args[10].as_str())||Path::new(&args[10])!=parent||receipt["review"]["candidate_parent"].as_str()!=Some(args[10].as_str())||receipt["review"]["old_grants_reused"]!=false{return Err(Error::Scope)}
  let rows=receipt["review"]["profiles"].as_array().ok_or(Error::Scope)?;
  if rows.len()!=2{return Err(Error::Scope)}
  for(name,p)in [("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)]{
   let row=rows.iter().find(|r|r["provider"]==name).ok_or(Error::Scope)?;
   let d=row["review"]["candidate_profile_digest"].as_str().ok_or(Error::Scope)?;
   let path=parent.join(format!("rust-runtime-{name}"));
   let runner=if allow_profile_hold{crate::runtime_profile::ProfileRunner::open_for_worker(&path,routes.doc_for(p),d).map_err(|_|Error::Scope)?}else{Some(crate::runtime_profile::ProfileRunner::open(&path,routes.doc_for(p),d).map_err(|_|Error::Scope)?)};
   if let Some(runner)=runner{
    runner.verify_reviewed_tool_hash("git").map_err(|_|Error::Scope)?;
    if name=="chatgpt"{runner.verify_reviewed_tool_hash("node").map_err(|_|Error::Scope)?;}
   }
  }
 }
 let active=crate::https_ingress::Ingress::open(Path::new(&args[12]),routes,current_policy).map_err(|_|Error::Scope)?;
 let mut selected=if let Some(chain_sha)=review.get("archive_chain_sha256").and_then(serde_json::Value::as_str){
  let chain_path=stage.join("archive-chain.json");
  let raw=crate::runtime_profile::read_owner_recipe(Path::new(&args[13])).map_err(|_|Error::Scope)?;
  if format!("{:x}",Sha256::digest(&raw))!=args[14]{return Err(Error::Scope)}
  let manifest:ScopeGenerationManifest=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
  let chain=crate::generation_chain::RetainedGenerationChain::load(&chain_path,chain_sha,paths,routes,scope,history,current_policy,Path::new(&args[12]),&manifest.active_review_root)?;
  if !chain.ends_at(Path::new(&args[13]),&args[14])||manifest.preview.prior_policy_digest!=old.digest()||manifest.preview.candidate_registry_digest!=candidate.digest(){return Err(Error::Scope)}
  let selected=GenerationReviewSelection{manifest,routes:routes.clone(),old_policy:old.clone(),new_policy:current_policy.clone(),candidate_registry:candidate.clone(),prior_ingress:prior_ingress.clone(),chain:Some(chain),activated_capability_digest:None};
  selected.retired_identities()?;selected
 }else{
  let prior=crate::installed_recipes::RegisteredRegistry::load(Path::new(&args[16]),routes,&old).map_err(|_|Error::Approval)?;
  GenerationReviewSelection::load(Path::new(&args[13]),&args[14],paths,routes,scope,history,&old,current_policy,&prior,&candidate,&prior_ingress)?
 };
 active.verify_active_generation(&prior_ingress,&args[14],&candidate).map_err(|_|Error::Scope)?;
 if let Some(digest)=active.capability_policy_digest().map_err(|_|Error::Scope)?{
  if review["capability_policy_sha256"].as_str()!=Some(digest.as_str())||review["capability_scope_preview"]["transport_scope_digest"]!=approval["body"]["new_scope_digest"]||review["capability_scope_preview"]["scope"]["registered_only"]["capability_scope"]["policy_digest"].as_str()!=Some(digest.as_str()){return Err(Error::Scope)}
  selected.activated_capability_digest=Some(digest);
 }
 Ok(selected)
}
/// Owner-local repair preflight. No worker, transport listener, admission,
/// command or duplicate execution is started. Requires no new work has
/// been observed in the committed generation and old history stays exact.
pub fn verify_generation_artifact_repair_preflight(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,current_policy:&RootPolicy,args:&[String])->Result<()>{
 if args.len()!=19||args[0]!="review-generation"{return Err(Error::Scope)}
 let stage=Path::new(&args[13]).parent().ok_or(Error::Scope)?;
 if !matches!(fs::symlink_metadata(stage.join("generation-artifact-recovery.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound){return Err(Error::Scope)}
 let review=crate::runtime_profile::read_owner_activation_review(&stage.join("activation-review.unapproved.json")).map_err(|_|Error::Scope)?;
 if !(24001..=64*1024).contains(&review.len()){return Err(Error::Scope)}
 let selected=generation_from_launch_args(paths,routes,scope,history,current_policy,args)?;
 let signed_review:serde_json::Value=serde_json::from_slice(&review).map_err(|_|Error::Scope)?;
 if let Some(digest)=signed_review["capability_policy_sha256"].as_str(){
  let input=&signed_review["generation_review"]["native_generation_input"];
  let read=|k:&str|input[k].as_str().ok_or(Error::Scope);
  if read("capability_policy_sha256")?!=digest||!selected.capability_generation_authorized(digest){return Err(Error::Scope)}
  let issuer=crate::production_native_fs::NativeFsIssuer::load(Path::new(read("native_policy_path")?),read("native_policy_sha256")?,Path::new(read("native_issuer_key_path")?)).map_err(|_|Error::Scope)?;
  let capability=crate::owner_capabilities::CapabilityPolicy::load(Path::new(read("capability_policy_path")?),digest,routes,current_policy).map_err(|_|Error::Scope)?;
  capability.verify_native_transport(&issuer,routes,current_policy).map_err(|_|Error::Scope)?;
 }
 if selected.is_chained(){return Err(Error::Scope)}
 let reader=crate::production_review::ApprovalReadSnapshot::open(&selected.manifest.active_review_root,routes,current_policy).map_err(|_|Error::Approval)?;
 if reader.generation_approval_count().map_err(|_|Error::Approval)?!=0{return Err(Error::Hold)}
 let active=crate::https_ingress::Ingress::open(Path::new(&args[12]),routes,current_policy).map_err(|_|Error::Scope)?;
 if !active.retained_generation_inventory().map_err(|_|Error::Receipt)?.1.is_empty(){return Err(Error::Hold)}
 verify_generation_drained_release(paths,routes,scope,history,&selected)
}
pub fn verify_generation_artifact_repair_v2_preflight(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,current_policy:&RootPolicy,args:&[String])->Result<()>{
 if args.len()!=19||args[0]!="review-generation"{return Err(Error::Scope)}
 let stage=Path::new(&args[13]).parent().ok_or(Error::Scope)?;
 if !fs::symlink_metadata(stage.join("generation-artifact-recovery.json")).map_err(|_|Error::Scope)?.is_file()||!matches!(fs::symlink_metadata(stage.join("generation-artifact-recovery-2.json")),Err(e)if e.kind()==std::io::ErrorKind::NotFound){return Err(Error::Scope)}
 let review=crate::runtime_profile::read_owner_activation_review(&stage.join("activation-review.unapproved.json")).map_err(|_|Error::Scope)?;
 if !(24001..=64*1024).contains(&review.len()){return Err(Error::Scope)}
 let selected=generation_from_launch_args(paths,routes,scope,history,current_policy,args)?;
 let signed_review:serde_json::Value=serde_json::from_slice(&review).map_err(|_|Error::Scope)?;
 if let Some(digest)=signed_review["capability_policy_sha256"].as_str(){
  let input=&signed_review["generation_review"]["native_generation_input"];
  let read=|k:&str|input[k].as_str().ok_or(Error::Scope);
  if read("capability_policy_sha256")?!=digest||!selected.capability_generation_authorized(digest){return Err(Error::Scope)}
  let issuer=crate::production_native_fs::NativeFsIssuer::load(Path::new(read("native_policy_path")?),read("native_policy_sha256")?,Path::new(read("native_issuer_key_path")?)).map_err(|_|Error::Scope)?;
  let capability=crate::owner_capabilities::CapabilityPolicy::load(Path::new(read("capability_policy_path")?),digest,routes,current_policy).map_err(|_|Error::Scope)?;
  capability.verify_native_transport(&issuer,routes,current_policy).map_err(|_|Error::Scope)?;
 }
 if selected.is_chained(){return Err(Error::Scope)}
 // Existing completed or explicitly reconciled work remains intact. Never
 // require a formerly active generation to be empty or clear an unresolved hold.
 verify_generation_drained_release(paths,routes,scope,history,&selected)
}
impl GenerationReviewSelection{
 fn base_review_root(&self)->&Path{self.chain.as_ref().map(|c|c.base_queue()).unwrap_or(&self.manifest.prior_review_root)}
 pub fn is_chained(&self)->bool{self.chain.is_some()}
 pub fn capability_generation_authorized(&self,digest:&str)->bool{self.activated_capability_digest.as_deref()==Some(digest)}
 /// The caller supplies the exact trusted local manifest byte SHA-256;
 /// a remote manifest string or unauthenticated scope cannot select a queue.
 pub fn load(manifest_path:&Path,expected_sha:&str,paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
  old_policy:&RootPolicy,new_policy:&RootPolicy,prior:&crate::installed_recipes::RegisteredRegistry,candidate:&crate::installed_recipes::RegisteredRegistry,
  prior_ingress:&crate::https_ingress::Ingress)->Result<Self>{
  let bytes=crate::runtime_profile::read_owner_recipe(manifest_path).map_err(|_|Error::Scope)?;
  if format!("{:x}",Sha256::digest(&bytes))!=expected_sha{return Err(Error::Scope)}
  let m:ScopeGenerationManifest=serde_json::from_slice(&bytes).map_err(|_|Error::Scope)?;
  if m.schema_version!=1||serde_json::to_vec(&m).map_err(|_|Error::Scope)?!=bytes||generation_manifest_digest(&m)?!=expected_sha||m.prior_review_root!=paths.review{return Err(Error::Scope)}
  verify_generation_queue_path(&m.prior_review_root,&m.active_review_root)?;
  let (preview,digest)=preview_coldwatch_scope_generation(paths,routes,scope,history,old_policy,new_policy,prior,candidate)?;
  if m.preview!=preview||m.preview_digest!=digest{return Err(Error::Hold)}
  let result=Self{manifest:m,routes:routes.clone(),old_policy:old_policy.clone(),new_policy:new_policy.clone(),candidate_registry:candidate.clone(),prior_ingress:prior_ingress.clone(),chain:None,activated_capability_digest:None};
  // Validate actual prior IDs and active queue identity on every load;
  // do not return an unguarded active queue path to dispatch code.
  let _=result.retired_identities()?;
  let active=crate::production_review::ApprovalReadSnapshot::open(&result.manifest.active_review_root,routes,new_policy).map_err(|_|Error::Approval)?;
  if active.generation_identity_digest().map_err(|_|Error::Approval)?!=result.manifest.active_queue_identity_digest{return Err(Error::Scope)}
  Ok(result)
 }
 fn retired_identities(&self)->Result<crate::production_review::RetiredIdentities>{
  if let Some(chain)=&self.chain{return chain.checked_retired_identities(&self.routes)}
  let q=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.prior_review_root,&self.routes,&self.old_policy).map_err(|_|Error::Approval)?;
  let (retained,mut ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;
  if retained.identity_digest!=self.manifest.preview.prior_queue_identity_digest||retained.inventory_digest!=self.manifest.preview.prior_queue_inventory_digest{return Err(Error::Hold)}
  let(inbox,old_ids)=self.prior_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;
  if inbox!=self.manifest.prior_inbox_inventory_digest{return Err(Error::Hold)}
  ids.request_ids.extend(old_ids);if ids.request_ids.len()!=self.manifest.retired_id_count{return Err(Error::Hold)}Ok(ids)
 }
 /// The only queue returned by this selector is the exact new queue with
 /// every old review/inbox ID (including expired/unadmitted) fenced.
 pub fn open_active_review(&self)->Result<ApprovalQueue>{self.try_open_active_review()?.ok_or(Error::Hold)}
 fn try_open_active_review(&self)->Result<Option<ApprovalQueue>>{
  let ids=self.retired_identities()?;
  let q=match ApprovalQueue::open_generation(&self.manifest.active_review_root,&self.routes,&self.new_policy,ids,&self.candidate_registry){
   Ok(v)=>v,Err(crate::production_review::Error::Busy)=>return Ok(None),Err(_)=>return Err(Error::Approval)
  };
  let read=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.active_review_root,&self.routes,&self.new_policy).map_err(|_|Error::Approval)?;
  if read.generation_identity_digest().map_err(|_|Error::Approval)?!=self.manifest.active_queue_identity_digest{return Err(Error::Scope)}
  Ok(Some(q))
 }
 /// Only controller receipt recovery/drain can open the retired queue.
 /// It cannot admit or execute any prior request.
 fn open_retained_for_recovery(&self)->Result<ApprovalQueue>{
  if self.chain.is_some(){return Err(Error::Scope)}
  let _=self.retired_identities()?;
  ApprovalQueue::open(&self.manifest.prior_review_root,&self.routes,&self.old_policy).map_err(|_|Error::Approval)
 }

 /// Read-only service projection: select the active policy-bound review
 /// snapshot without granting an execution queue or dispatch permit.
 pub(crate) fn active_status_paths(&self,base:&WorkerPaths)->Result<WorkerPaths>{
  if base.review!=self.base_review_root(){return Err(Error::Scope)}
  self.retired_identities()?;
  let active=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.active_review_root,&self.routes,&self.new_policy).map_err(|_|Error::Approval)?;
  if active.generation_identity_digest().map_err(|_|Error::Approval)?!=self.manifest.active_queue_identity_digest{return Err(Error::Scope)}
  Ok(WorkerPaths{review:self.manifest.active_review_root.clone(),gate:base.gate.clone(),dispatcher:base.dispatcher.clone(),receipts:base.receipts.clone()})
 }
 pub(crate) fn is_retired_id(&self,id:&str)->Result<bool>{Ok(self.retired_identities()?.request_ids.contains(id))}
 pub fn resume_witness(&self,paths:&WorkerPaths,scope:&Scope,history:&HistoryBinding)->Result<ResumeWitness>{
  if self.base_review_root()!=paths.review{return Err(Error::Scope)}
  self.retired_identities()?;resume_witness(paths,&self.routes,scope,history,self.chain.as_ref().map(|c|c.base_policy()).unwrap_or(&self.old_policy))
 }
 /// Exact drained global inventory for owner-local artifact installation.
 pub fn direct_core_install_inventory(&self,paths:&WorkerPaths,scope:&Scope,history:&HistoryBinding,active:&crate::https_ingress::Ingress)->Result<String>{
  verify_generation_drained_release(paths,&self.routes,scope,history,self)?;
  if active.pending_hint().map_err(|_|Error::Receipt)?.is_some(){return Err(Error::Hold)}
  let retired=self.retired_identities()?;
  let q=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.active_review_root,&self.routes,&self.new_policy).map_err(|_|Error::Approval)?;
  let(retention,ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;
  let(inbox_digest,inbox_ids)=active.retained_generation_inventory().map_err(|_|Error::Receipt)?;
  let gate=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),&self.routes).map_err(|_|Error::History)?;
  let mut archive=std::collections::BTreeMap::new();
  let archived=if let Some(chain)=&self.chain{chain.retained_proofs(&self.routes)?}else{
   crate::production_review::ApprovalReadSnapshot::open(&self.manifest.prior_review_root,&self.routes,&self.old_policy).map_err(|_|Error::Approval)?.retained_generation().map_err(|_|Error::Hold)?.1
  };
  for p in archived.into_iter().chain(q.retained_generation().map_err(|_|Error::Hold)?.1){if archive.insert(p.request().id.clone(),p).is_some(){return Err(Error::Hold)}}
  let mut states=std::collections::BTreeMap::new();
  for id in gate.generation_receipt_ids().map_err(|_|Error::History)?{
   let state=gate.state(&id).map_err(|_|Error::History)?.ok_or(Error::History)?;
   if !matches!(state.as_str(),"COMPLETED"|"FAILED"|"ABANDONED_HOLD"){return Err(Error::Hold)}
   let proof=archive.remove(&id).ok_or(Error::Hold)?;
   let terminal=gate.terminal_digest(proof.doc_id(),proof.request()).map_err(|_|Error::Receipt)?;
   let receipt=if state=="ABANDONED_HOLD"{if terminal.is_some(){return Err(Error::Hold)}None}else{Some(terminal.ok_or(Error::Receipt)?.receipt_digest)};
   states.insert(id,serde_json::json!({"state":state,"proof_digest":proof.proof_digest(),"receipt_digest":receipt}));
  }
  if !archive.is_empty(){return Err(Error::Hold)}
  let snapshot=serde_json::json!({"schema_version":1,"manifest_sha256":generation_manifest_digest(&self.manifest)?,
   "history_sha256":history.sha256,"route_digest":self.routes.route_digest(),"root_policy_digest":self.new_policy.digest(),
   "active_review":retention,"active_requests":ids.request_ids,"active_grants":ids.grant_ids,
   "retired_requests":retired.request_ids,"retired_grants":retired.grant_ids,"active_inbox_sha256":inbox_digest,
   "active_inbox_ids":inbox_ids,"terminal_or_abandoned_states":states});
  Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(&snapshot).map_err(|_|Error::Receipt)?)))
 }
 /// Transport must first authenticate current signed status through its
 /// active generation. Retired lookup can only project independently
 /// verified exact old proof and terminal receipt under the original signer.
 /// A retained ID without proof is review-required, never unknown/fallback.
 pub(crate) fn retained_status(&self,paths:&WorkerPaths,scope:&Scope,history:&HistoryBinding,active:&crate::https_ingress::Ingress,validated:&crate::https_ingress::ValidatedRequest)->Result<Option<serde_json::Value>>{
  if let Some(chain)=&self.chain{return chain.retained_status(paths,&self.routes,scope,history,active,validated)}
  let r=validated.request();if !self.is_retired_id(&r.id)?{return Ok(None)}
  let review=||serde_json::json!({"status":"review_required","id":r.id,"fingerprint":r.fingerprint});
  let q=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.prior_review_root,&self.routes,&self.old_policy).map_err(|_|Error::Approval)?;
  let Some(proof)=q.lookup_any(r.protocol,self.routes.doc_for(r.protocol),&r.id).map_err(|_|Error::Approval)? else{return Ok(Some(review()))};
  if proof.request()!=r{return Err(Error::Scope)}
  self.prior_ingress.authenticate_retained_status(active,validated,&proof).map_err(|_|Error::Scope)?;
  let gate=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),&self.routes).map_err(|_|Error::History)?;
  let dispatch=crate::production_dispatch::ProductionDispatcherStatusReader::open(&paths.dispatcher,&self.routes,scope).map_err(|_|Error::Storage)?;
  if gate.state_for(proof.doc_id(),r).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){
   dispatch.verified_abandoned(&proof,&q,&gate).map_err(|_|Error::Receipt)?;
   return Ok(Some(serde_json::json!({"status":"review_required","reason":"owner_reviewed_abandoned_no_replay","id":r.id,"fingerprint":r.fingerprint})))
  }
  if gate.terminal_digest(proof.doc_id(),r).map_err(|_|Error::Receipt)?.is_none(){return Ok(Some(review()))}
  let verified=dispatch.verified_publication(&proof,&q,&gate).map_err(|_|Error::Receipt)?;let rec=verified.receipt();
  if rec.request_id!=r.id||rec.fingerprint!=r.fingerprint||r.payload["action"].as_str()!=Some(rec.action.as_str())||serde_json::to_vec(rec).map_err(|_|Error::Receipt)?.len()>1024*1024{return Err(Error::Receipt)}
  Ok(Some(serde_json::json!({"status":rec.status,"id":r.id,"fingerprint":r.fingerprint,"receipt_digest":verified.receipt_digest(),"receipt":rec})))
 }
 /// Historical proof lookup remains read-only under the original policy.
 /// No active approval queue or permit can be obtained for an old proof.
 pub(crate) fn retained_proof(&self,p:Protocol,doc:&str,id:&str)->Result<Option<BackgroundProof>>{
  let ids=self.retired_identities()?;
  if !ids.request_ids.contains(id){return Ok(None)}
  let q=crate::production_review::ApprovalReadSnapshot::open(&self.manifest.prior_review_root,&self.routes,&self.old_policy).map_err(|_|Error::Approval)?;
  q.lookup_any(p,doc,id).map_err(|_|Error::Approval)
 }
}

/// Local release check, with the independent legacy launch lock held by the
/// operator's updater. Read-only inspection and no queued execution.
fn verify_release_queues(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,mut queues:Vec<ApprovalQueue>,rollback_to_old:bool)->Result<()>{
 let g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
 let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 if !g.release_drained(now()?).map_err(|_|Error::Lease)?||!d.release_drained().map_err(|_|Error::Storage)?{return Err(Error::Hold)}
 if rollback_to_old&&(g.registered_records_present().map_err(|_|Error::History)?||d.registered_records_present().map_err(|_|Error::Storage)?){return Err(Error::Hold)}
 let aggregate=queues.len()>1;let mut witnessed=false;let mut reviewed_abandoned=0usize;let mut seen=std::collections::BTreeSet::new();
 for q in &mut queues{
  if !q.list_approved().map_err(|_|Error::Approval)?.is_empty(){return Err(Error::Hold)}
  if rollback_to_old&&q.registered_records_present().map_err(|_|Error::Approval)?{return Err(Error::Hold)}
  for proof in q.list_reserved().map_err(|_|Error::Approval)?{
   if !seen.insert(proof.request().id.clone()){return Err(Error::Hold)}
   if g.reviewed_abandoned_registered(&proof,&d).map_err(|_|Error::Receipt)?{
    q.verify_reserved(&proof).map_err(|_|Error::Approval)?;j.verify_absent_for_reconciliation(&proof.request().id).map_err(|_|Error::Receipt)?;
    if !j.direct_only(&proof).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}
    reviewed_abandoned+=1;continue
   }
   let verified=d.verified_publication(&proof,q,&g).map_err(|_|Error::Receipt)?;
   if !release_receipt_satisfied(&j,&proof,&verified)?{return Err(Error::Hold)}
   witnessed=true;
  }
 }
 if reviewed_abandoned!=g.reviewed_abandoned_count().map_err(|_|Error::History)?{return Err(Error::Hold)}
 if aggregate&&seen!=g.generation_receipt_ids().map_err(|_|Error::History)?{return Err(Error::Hold)}
 if !witnessed||j.pending_count(Protocol::Chatgpt).map_err(|_|Error::Receipt)?>0||j.pending_count(Protocol::Gemini).map_err(|_|Error::Receipt)?>0{return Err(Error::Hold)}
 Ok(())
}
pub fn verify_drained_release(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy,rollback_to_old:bool)->Result<()>{
 let q=ApprovalQueue::open(&paths.review,routes,policy).map_err(|_|Error::Approval)?;
 verify_release_queues(paths,routes,scope,history,vec![q],rollback_to_old)
}
/// Aggregate strict drain over both immutable prior and current active
/// generation. No release based on only the new queue or missing old proof.
pub fn verify_generation_drained_release(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,generation:&GenerationReviewSelection)->Result<()>{
 if generation.base_review_root()!=paths.review||generation.routes.route_digest()!=routes.route_digest(){return Err(Error::Scope)}
 let mut active=generation.open_active_review()?;
 if let Some(chain)=&generation.chain{
  let g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
  let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
  let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
  if !g.release_drained(now()?).map_err(|_|Error::Lease)?||!d.release_drained().map_err(|_|Error::Storage)?||!active.list_approved().map_err(|_|Error::Approval)?.is_empty()||!chain.historical_delivery(paths,routes,scope,history,&j)?.is_empty(){return Err(Error::Hold)}
  let (complete,mut abandoned)=chain.archived_counts();let mut witnessed=complete>0;
  let mut seen=chain.retained_proofs(routes)?.into_iter().map(|p|p.request().id.clone()).collect::<std::collections::BTreeSet<_>>();
  for p in active.list_reserved().map_err(|_|Error::Approval)?{
   if !seen.insert(p.request().id.clone()){return Err(Error::Hold)}
   if g.reviewed_abandoned_registered(&p,&d).map_err(|_|Error::Receipt)?{active.verify_reserved(&p).map_err(|_|Error::Approval)?;j.verify_absent_for_reconciliation(&p.request().id).map_err(|_|Error::Receipt)?;if !j.direct_only(&p).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}abandoned+=1;continue}
   let v=d.verified_publication(&p,&mut active,&g).map_err(|_|Error::Receipt)?;if !release_receipt_satisfied(&j,&p,&v)?{return Err(Error::Hold)}witnessed=true;
  }
  if !witnessed||seen!=g.generation_receipt_ids().map_err(|_|Error::History)?||abandoned!=g.reviewed_abandoned_count().map_err(|_|Error::History)?||j.pending_count(Protocol::Chatgpt).map_err(|_|Error::Receipt)?>0||j.pending_count(Protocol::Gemini).map_err(|_|Error::Receipt)?>0{return Err(Error::Hold)}return Ok(())
 }
 let prior=generation.open_retained_for_recovery()?;verify_release_queues(paths,routes,scope,history,vec![prior,active],false)
}
/// Redacted dashboard snapshot from exact durable owner-review/gate/receipt data.
pub fn dashboard_snapshot(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,policy:&RootPolicy)->Result<crate::terminal_dashboard::Dashboard>{
 let q=ApprovalQueue::open(&paths.review,routes,policy).map_err(|_|Error::Approval)?;
 dashboard_for_queue(paths,routes,scope,history,q)
}
fn dashboard_for_queue(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,mut q:ApprovalQueue)->Result<crate::terminal_dashboard::Dashboard>{
 use crate::terminal_dashboard as ui;
 let g=ProductionGate::reopen(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
 let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
 let mut lanes=[ui::Lane::empty(),ui::Lane::empty()];
 for proof in q.list_approved().map_err(|e|{eprintln!("Available approval inventory: {e:?}");Error::Approval})? {
  let lane=&mut lanes[usize::from(proof.request().protocol==Protocol::Gemini)];
  match g.state(&proof.request().id).map_err(|_|Error::History)?.as_deref(){
   None|Some("APPROVED"|"QUEUED")=>{lane.waiting+=1;lane.last_event=ui::LastEvent::WaitingForRequest},
   Some("RUNNING")=>{lane.working+=1;lane.last_event=ui::LastEvent::Started},
   _=>{lane.needs_attention+=1;lane.last_event=ui::LastEvent::NeedsAttention}
  }
 }
 for proof in q.list_reserved().map_err(|e|{eprintln!("Reserved approval inventory: {e:?}");Error::Approval})? {
  let r=proof.request();let lane=&mut lanes[usize::from(r.protocol==Protocol::Gemini)];
  if g.state(&r.id).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){
   let d=ProductionDispatcher::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Storage)?;
   if !g.reviewed_abandoned_registered(&proof,&d).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}
   j.verify_absent_for_reconciliation(&r.id).map_err(|_|Error::Receipt)?;
   if !j.direct_only(&proof).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}
   lane.abandoned+=1;continue
  }
  if let Some(t)=g.terminal_digest(proof.doc_id(),r).map_err(|_|Error::Receipt)?{
   if j.direct_only(&proof).map_err(|_|Error::Receipt)?{
     if t.state=="COMPLETED"{lane.completed+=1;lane.last_event=ui::LastEvent::Completed}else{lane.needs_attention+=1;lane.last_event=ui::LastEvent::NeedsAttention}
   }else if j.is_confirmed(proof.doc_id(),&r.id,&t.receipt_digest).map_err(|_|Error::Receipt)?{
     if t.state=="COMPLETED"{lane.completed+=1;lane.last_event=ui::LastEvent::ReceiptConfirmed}else{lane.needs_attention+=1;lane.last_event=ui::LastEvent::NeedsAttention}
   }else{lane.waiting+=1;lane.last_event=ui::LastEvent::Completed}
  }else if g.state(&r.id).map_err(|_|Error::History)?.as_deref()==Some("RUNNING"){
   lane.working+=1;lane.last_event=ui::LastEvent::Started
  }else{lane.needs_attention+=1;lane.last_event=ui::LastEvent::NeedsAttention}
 }
 let(s,n)=if lanes.iter().any(|x|x.needs_attention>0){(ui::Status::NeedsAttention,ui::NextAction::ReviewNeedsAttention)}else if lanes.iter().any(|x|x.working>0){(ui::Status::Working,ui::NextAction::None)}else if lanes.iter().any(|x|x.waiting>0){(ui::Status::Waiting,ui::NextAction::WaitForRequests)}else if lanes.iter().any(|x|x.completed>0){(ui::Status::Completed,ui::NextAction::CheckResults)}else{(ui::Status::Running,ui::NextAction::WaitForRequests)};
 Ok(ui::Dashboard{status:s,chatgpt:lanes[0],gemini:lanes[1],next_action:n})
}

pub fn dashboard_snapshot_generation(paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,generation:&GenerationReviewSelection)->Result<crate::terminal_dashboard::Dashboard>{
 use crate::terminal_dashboard as ui;
 let prior=if let Some(chain)=&generation.chain{
  let g=crate::global_admission::ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;let j=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Storage)?;
  let mut lanes=[ui::Lane::empty(),ui::Lane::empty()];for p in chain.retained_proofs(routes)?{let r=p.request();let lane=&mut lanes[usize::from(r.protocol==Protocol::Gemini)];
   if g.state_for(p.doc_id(),r).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){lane.abandoned+=1;continue}
   let t=g.terminal_digest(p.doc_id(),r).map_err(|_|Error::Receipt)?.ok_or(Error::Receipt)?;
   if j.direct_only(&p).map_err(|_|Error::Receipt)?||j.is_confirmed(p.doc_id(),&r.id,&t.receipt_digest).map_err(|_|Error::Receipt)?{if t.state=="COMPLETED"{lane.completed+=1}else{lane.needs_attention+=1}}else{lane.waiting+=1}
  }
  ui::Dashboard{status:ui::Status::Running,chatgpt:lanes[0],gemini:lanes[1],next_action:ui::NextAction::WaitForRequests}
 }else{dashboard_for_queue(paths,routes,scope,history,generation.open_retained_for_recovery()?)?};
 let active=dashboard_for_queue(paths,routes,scope,history,generation.open_active_review()?)?;
 fn merge(a:ui::Lane,b:ui::Lane)->ui::Lane{
  let mut lane=ui::Lane{waiting:a.waiting.saturating_add(b.waiting),working:a.working.saturating_add(b.working),completed:a.completed.saturating_add(b.completed),needs_attention:a.needs_attention.saturating_add(b.needs_attention),abandoned:a.abandoned.saturating_add(b.abandoned),last_event:ui::LastEvent::NoActivity};
  lane.last_event=if lane.needs_attention>0{ui::LastEvent::NeedsAttention}else if lane.working>0{ui::LastEvent::Started}else if lane.waiting>0{ui::LastEvent::WaitingForRequest}else if lane.completed>0{ui::LastEvent::ReceiptConfirmed}else{ui::LastEvent::NoActivity};lane
 }
 let chatgpt=merge(prior.chatgpt,active.chatgpt);let gemini=merge(prior.gemini,active.gemini);
 let(status,next_action)=if [chatgpt,gemini].iter().any(|x|x.needs_attention>0){(ui::Status::NeedsAttention,ui::NextAction::ReviewNeedsAttention)}else if [chatgpt,gemini].iter().any(|x|x.working>0){(ui::Status::Working,ui::NextAction::None)}else if [chatgpt,gemini].iter().any(|x|x.waiting>0){(ui::Status::Waiting,ui::NextAction::WaitForRequests)}else if [chatgpt,gemini].iter().any(|x|x.completed>0){(ui::Status::Completed,ui::NextAction::CheckResults)}else{(ui::Status::Running,ui::NextAction::WaitForRequests)};
 Ok(ui::Dashboard{status,chatgpt,gemini,next_action})
}
#[cfg(test)]
mod cycle_lock_tests{
 use super::*;use std::{io::Write,os::unix::fs::{OpenOptionsExt,PermissionsExt}};
 #[test]fn activation_review_exact_64k_bound_and_repair_launcher_only(){
  use std::os::unix::fs::PermissionsExt;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("generation-review-bound-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let p=root.join("activation-review.unapproved.json");let recipe=root.join("ordinary-owner-recipe.json");
  let review=serde_json::json!({"review":"x".repeat(45300)});let raw=serde_json::to_vec(&review).unwrap();
  for f in [&p,&recipe]{fs::write(f,&raw).unwrap();fs::set_permissions(f,fs::Permissions::from_mode(0o600)).unwrap();}
  assert!(raw.len()>24000&&raw.len()<64*1024);assert!(crate::runtime_profile::read_owner_recipe(&p).is_err());
  assert_eq!(exact_private_json(&p).unwrap(),(review,format!("{:x}",Sha256::digest(&raw))));
  assert!(exact_private_json(&recipe).is_err());assert!(crate::runtime_profile::read_owner_activation_review(&recipe).is_err());
  fs::write(&p,serde_json::to_vec(&serde_json::json!({"review":"x".repeat(65536)})).unwrap()).unwrap();assert!(exact_private_json(&p).is_err());
  fs::write(&p,b"{ \"review\": 1 }").unwrap();assert!(exact_private_json(&p).is_err());
  let old=b"#!/bin/bash\nB=/old/production_bridge_visual\nexec \"$B\" resume-generation exact-scope\n";
  assert_eq!(artifact_repair_launcher(old,Path::new("/new/production_bridge_visual")).unwrap(),b"#!/bin/bash\nB=/new/production_bridge_visual\nexec \"$B\" resume-generation exact-scope\n");
  assert!(artifact_repair_launcher(old,Path::new("/new/production_bridge_visual;bad")).is_err());
 }
 #[test]fn generation_activation_startup_pinned_artifacts_and_body_fields(){
  use std::os::unix::fs::PermissionsExt;
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-background-worker-activation-gate-test-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let binary=root.join("production_bridge_visual");fs::write(&binary,b"synthetic executable bytes").unwrap();fs::set_permissions(&binary,fs::Permissions::from_mode(0o700)).unwrap();
  let launch=root.join("bridge-launch.sh");fs::write(&launch,format!("#!/bin/bash\nB={}\n",binary.display())).unwrap();fs::set_permissions(&launch,fs::Permissions::from_mode(0o700)).unwrap();
  let(lh,bytes)=pinned_release_file(&launch,65536,true).unwrap();assert_eq!(launcher_binary(&bytes).unwrap(),binary);
  let(bh,out)=pinned_release_file(&binary,1024,false).unwrap();assert!(out.is_empty());assert_eq!(bh,format!("{:x}",Sha256::digest(b"synthetic executable bytes")));
  assert!(launcher_binary(b"B=/tmp/production_bridge_visual\nB=/tmp/production_bridge_visual\n").is_err());
  assert!(launcher_binary(b"B=/tmp/production_bridge_visual;false\n").is_err());
  let link=root.join("binary-link");std::os::unix::fs::symlink(&binary,&link).unwrap();assert!(pinned_release_file(&link,1024,false).is_err());
  fs::set_permissions(&binary,fs::Permissions::from_mode(0o750)).unwrap();assert!(pinned_release_file(&binary,1024,false).is_err());fs::set_permissions(&binary,fs::Permissions::from_mode(0o700)).unwrap();
  let old=serde_json::json!({"server_public_key":"1".repeat(64),"transport_scope_digest":"2".repeat(64)});
  let new=serde_json::json!({"server_public_key":"1".repeat(64),"transport_scope_digest":"3".repeat(64)});
  let manifest="4".repeat(64);let ingress="5".repeat(64);
  let body=serde_json::json!({"generation_manifest_sha256":manifest,"ingress_setup_sha256":ingress,"launcher_sha256":lh,"candidate_binary_sha256":bh,"prior_scope_digest":old["transport_scope_digest"],"new_scope_digest":new["transport_scope_digest"],"server_public_key":old["server_public_key"]});
  assert!(activation_fields_match(&body,&manifest,&old,&new,&ingress,&lh,&bh));
  for field in ["generation_manifest_sha256","ingress_setup_sha256","launcher_sha256","candidate_binary_sha256","prior_scope_digest","new_scope_digest","server_public_key"]{
   let mut changed=body.clone();changed[field]=serde_json::json!("f".repeat(64));assert!(!activation_fields_match(&changed,&manifest,&old,&new,&ingress,&lh,&bh));
  }
 }
 #[test]fn generation_manifest_binds_candidate_queue_and_prior_inbox(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-background-worker-generation-test-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(root.clone());
  let old=root.join("rust-prod-review-main");let new=root.join("rust-prod-review-generation-one");
  for p in [&old,&new]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  assert!(verify_generation_queue_path(&old,&new).is_ok());assert!(verify_generation_queue_path(&old,&old).is_err());
  let link=root.join("rust-prod-review-generation-link");std::os::unix::fs::symlink(&new,&link).unwrap();assert!(verify_generation_queue_path(&old,&link).is_err());
  let preview=ScopeGenerationPreview{schema_version:1,prior_policy_digest:"1".repeat(64),candidate_policy_digest:"2".repeat(64),prior_registry_digest:"3".repeat(64),candidate_registry_digest:"4".repeat(64),new_root_digest:"5".repeat(64),prior_queue_identity_digest:"6".repeat(64),prior_queue_inventory_digest:"7".repeat(64),expired_approvals:1,reserved_approvals:1,verified_terminal:1,verified_abandoned:0,route_digest:"8".repeat(64),epoch:"synthetic-generation".into(),history_digest:"9".repeat(64),owner_review_and_drain_required:true};
  let mut manifest=ScopeGenerationManifest{schema_version:1,preview,preview_digest:"a".repeat(64),prior_review_root:old,active_review_root:new,active_queue_identity_digest:"b".repeat(64),prior_inbox_inventory_digest:"c".repeat(64),retired_id_count:3};
  let digest=generation_manifest_digest(&manifest).unwrap();manifest.prior_inbox_inventory_digest="d".repeat(64);assert_ne!(digest,generation_manifest_digest(&manifest).unwrap());
  let digest=generation_manifest_digest(&manifest).unwrap();manifest.active_queue_identity_digest="e".repeat(64);assert_ne!(digest,generation_manifest_digest(&manifest).unwrap());
 }
 #[test]fn temporarily_held_review_queue_is_deferred_not_fatal(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-background-worker-lock-test-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
  struct Cleanup(PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
  let _cleanup=Cleanup(root.clone());let project=root.join("project");fs::DirBuilder::new().mode(0o700).create(&project).unwrap();
  let rp=root.join("roots.json");let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&rp).unwrap();
  f.write_all(&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[]}]})).unwrap()).unwrap();drop(f);
  fs::set_permissions(&rp,fs::Permissions::from_mode(0o600)).unwrap();
  let policy=RootPolicy::load_private(&rp).unwrap();let routes=LocalReviewRoutes::new("synthetic-resume-chat-route","synthetic-resume-gem-route").unwrap();let paths=WorkerPaths::under(&root).unwrap();
  let q=ApprovalQueue::create(&paths.review,&routes,&policy).unwrap();assert!(open_cycle_queue(&paths,&routes,&policy).unwrap().is_none());
  drop(q);assert!(open_cycle_queue(&paths,&routes,&policy).unwrap().is_some());
 }
}

#[cfg(test)]mod typed_capability_admission_tests{
 use super::*;use crate::https_ingress::Error as I;
 #[test]fn busy_and_expired_admission_defer_without_permit_and_faults_stop(){
  let mut t=CycleTiming::default();
  assert_eq!(capability_admission_deferred(Err(I::Busy),"native_capability_admission",&mut t),Ok(true));assert_eq!(t.direct_admission,Some("capability_admission_busy"));
  assert_eq!(capability_admission_deferred(Err(I::Expired),"reviewed_tool_admission",&mut t),Ok(true));assert_eq!(t.direct_admission,Some("capability_admission_expired"));
  for e in [I::Storage,I::Scope,I::Authentication,I::Conflict,I::Malformed,I::Capacity]{assert_eq!(capability_admission_deferred(Err(e),"native_capability_admission",&mut t),Err(Error::Approval));assert_eq!(t.direct_admission,Some("native_capability_admission"))}
  assert_eq!(capability_admission_deferred(Ok(false),"native_capability_admission",&mut t),Ok(false));
 }
}
