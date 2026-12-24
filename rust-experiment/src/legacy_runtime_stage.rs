//! Bounded, isolated native V1 test orchestration. Requires two independent
//! local grants. No production entrypoint, auto-approval, or remote code intake.
#![cfg(target_os="linux")]
use crate::{action_dispatch::{Dispatcher,DispatchReceipt},approved_runner::unix_now,global_admission::{ApprovalBinding,Gate,Decision,Claim,Completion,ExecutionLease},legacy_docs_compat::{ReviewedObservation,ReceiptLocation},legacy_docs_transport::{NativeLegacySession,Outcome},protocol::extended::{ExtendedRequest,ExtendedAction},resource_metrics};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::time::Duration;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Error{Scope,Approval,Observation,Deferred,Gate,DispatchHold,ReceiptHold,DeliveryHold}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]pub enum Delivery{Applied,AlreadyVerified,Reconciled}
#[derive(Debug,Clone,Eq,PartialEq)]pub struct CycleResult{pub receipt_digest:String,pub delivery:Delivery,pub executed:bool}
fn now()->Result<u64>{unix_now().map_err(|_|Error::Gate)}
fn digest(r:&DispatchReceipt)->Result<String>{Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(r).map_err(|_|Error::ReceiptHold)?)))}
fn check_binding(b:&ApprovalBinding,r:&ExtendedRequest)->Result<String>{
    if b.request_id!=r.id||b.fingerprint!=r.fingerprint||b.action!=r.payload.get("action").and_then(Value::as_str).unwrap_or(""){
        return Err(Error::Approval)
    }
    // Keep enough lease headroom for the bounded fixture; longer requests
    // must wait for a managed heartbeat/worker implementation.
    if matches!(&r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})||matches!(r.action,ExtendedAction::Run{timeout_seconds,..} if timeout_seconds>60){return Err(Error::Scope)}
    b.digest().map_err(|_|Error::Approval)
}
fn resource_gate(r:&ExtendedRequest)->Result<()> {
    let s=resource_metrics::measure_linux(256*1024).map_err(|_|Error::Deferred)?.fresh(Duration::from_secs(2)).map_err(|_|Error::Deferred)?;
    let min=if matches!(r.action,ExtendedAction::Run{..}){256*1024}else{64*1024};
    if s.available_kib<min||s.cpu_load_per_cpu_milli>800{return Err(Error::Deferred)}Ok(())
}
fn verify_local(d:&Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,h:&str)->Result<()> {
    d.verify_approved_binding(&b.doc_id,r,&b.grant_id,b.profile_digest.as_deref(),h).map_err(|_|Error::Approval)
}
fn claim(g:&mut Gate,b:&ApprovalBinding,r:&ExtendedRequest,h:&str)->Result<ExecutionLease>{
    if !matches!(g.admit(&b.doc_id,r,now()?).map_err(|_|Error::Gate)?,Decision::Queued|Decision::Duplicate){return Err(Error::Gate)}
    match g.claim(&b.doc_id,r,h,"legacy-native-stage-worker",now()?,120).map_err(|_|Error::Gate)?{Claim::Granted(l)=>Ok(l),_=>Err(Error::Gate)}
}
fn hold(g:&mut Gate,l:&ExecutionLease){if let Ok(t)=now(){let _=g.finish(l,t,Completion::Uncertain,None);}}
fn terminal(g:&mut Gate,d:&Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,h:&str,l:&ExecutionLease,receipt:DispatchReceipt)->Result<(DispatchReceipt,String)> {
    let durable=d.verified_terminal_receipt(&b.doc_id,r,&b.grant_id,b.profile_digest.as_deref(),h).map_err(|_|Error::ReceiptHold)?;
    if receipt!=durable{return Err(Error::ReceiptHold)}
    let rd=digest(&durable)?;
    if !g.finish_dispatch_receipt(l,&b.doc_id,r,d,&rd,now()?).map_err(|_|Error::ReceiptHold)?{return Err(Error::ReceiptHold)}
    Ok((durable,rd))
}
/// Exact locally reviewed and pre-approved selector only. Bounded single cycle,
/// no generic polling, no new grants, no retry of execution. On any uncertain
/// outcome preserve the local hold and require independently verified recovery.
pub fn run_native_once(session:&mut NativeLegacySession,g:&mut Gate,d:&mut Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,previous_display:Option<&Value>)->Result<CycleResult>{
    let (proof,receipt,rd)=execute_native_terminal(session,g,d,b,r,||{})?;
    publish_terminal(session,&proof,&receipt,previous_display,&rd,true)
}
/// Same guarded native execution but intentionally separate from document
/// delivery. Managed rolling journals must read the independently persisted
/// receipt and corresponding terminal gate digest; never replay the action.
pub fn execute_native_unpublished(session:&mut NativeLegacySession,g:&mut Gate,d:&mut Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest)->Result<String>{
    execute_native_terminal(session,g,d,b,r,||{}).map(|(_,_,digest)|digest)
}
/// Nonblocking local event hook after an exact fresh request is accepted and
/// resource/lease checks pass. Notification failure must not affect dispatch.
pub fn execute_native_unpublished_with_ready(session:&mut NativeLegacySession,g:&mut Gate,d:&mut Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,on_ready:impl FnOnce())->Result<String>{
    execute_native_terminal(session,g,d,b,r,on_ready).map(|(_,_,digest)|digest)
}
fn execute_native_terminal(session:&mut NativeLegacySession,g:&mut Gate,d:&mut Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,on_ready:impl FnOnce())->Result<(ReviewedObservation,DispatchReceipt,String)>{
    if session.document_id()!=b.doc_id||session.provider()!=r.protocol{return Err(Error::Scope)}
    let h=check_binding(b,r)?;verify_local(d,b,r,&h)?;resource_gate(r)?;
    let proof=session.observe_reviewed(r).map_err(|_|Error::Observation)?;
    if proof.document_id()!=b.doc_id||proof.reviewed_request()!=r{return Err(Error::Observation)}
    let l=claim(g,b,r,&h)?;
    // Re-read after globally claiming; if revision or selector changed, no run.
    if session.revalidate_observation(&proof).is_err(){hold(g,&l);return Err(Error::Observation)}
    if resource_gate(r).is_err(){hold(g,&l);return Err(Error::Deferred)}
    on_ready();
    let receipt=match d.dispatch_legacy_test(&proof,g,&l){Ok(v)=>v,Err(_)=>{hold(g,&l);return Err(Error::DispatchHold)}};
    let (receipt,rd)=match terminal(g,d,b,r,&h,&l,receipt){Ok(v)=>v,Err(e)=>{hold(g,&l);return Err(e)}};
    Ok((proof,receipt,rd))
}
fn publish_terminal(session:&mut NativeLegacySession,proof:&ReviewedObservation,receipt:&DispatchReceipt,previous_display:Option<&Value>,rd:&str,executed:bool)->Result<CycleResult>{
    let _=proof.bind_terminal(receipt).map_err(|_|Error::ReceiptHold)?;
    let outcome=session.latest_reviewed(proof.reviewed_request(),receipt,previous_display).map_err(|_|Error::DeliveryHold)?;
    let confirmed=session.verify_terminal_receipt(proof.reviewed_request(),receipt).map_err(|_|Error::DeliveryHold)?;
    if confirmed.location()==ReceiptLocation::Missing{return Err(Error::DeliveryHold)}
    let delivery=match outcome{Outcome::Applied=>Delivery::Applied,Outcome::Unchanged=>Delivery::AlreadyVerified,Outcome::Reconciled=>Delivery::Reconciled};
    Ok(CycleResult{receipt_digest:rd.into(),delivery,executed})
}
/// Recover delivery without re-executing. Caller supplies independently stored
/// exact previous display evidence if replacement is necessary. Unknown journal
/// effects are reconciled first; unresolved effects stay held.
pub fn recover_native_delivery(session:&mut NativeLegacySession,g:&mut Gate,d:&Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest,previous_display:Option<&Value>)->Result<CycleResult>{
    if session.document_id()!=b.doc_id||session.provider()!=r.protocol{return Err(Error::Scope)}
    let (receipt,rd)=recover_local_terminal(g,d,b,r)?;
    let _=session.reconcile().map_err(|_|Error::DeliveryHold)?;
    let confirmed=session.verify_terminal_receipt(r,&receipt).map_err(|_|Error::DeliveryHold)?;
    if confirmed.location()!=ReceiptLocation::Missing{return Ok(CycleResult{receipt_digest:rd,delivery:Delivery::AlreadyVerified,executed:false})}
    let outcome=session.latest_reviewed(r,&receipt,previous_display).map_err(|_|Error::DeliveryHold)?;
    let confirmed=session.verify_terminal_receipt(r,&receipt).map_err(|_|Error::DeliveryHold)?;
    if confirmed.location()==ReceiptLocation::Missing{return Err(Error::DeliveryHold)}
    Ok(CycleResult{receipt_digest:rd,delivery:match outcome{Outcome::Applied=>Delivery::Applied,Outcome::Unchanged=>Delivery::AlreadyVerified,Outcome::Reconciled=>Delivery::Reconciled},executed:false})
}

/// Receipt-only recovery. This can never perform execution or contact Docs.
/// Used to reconcile a verified durable local terminal after an interrupted
/// gate commit before handing it to the rolling per-provider delivery queue.
pub fn recover_local_terminal(g:&mut Gate,d:&Dispatcher,b:&ApprovalBinding,r:&ExtendedRequest)->Result<(DispatchReceipt,String)>{
    let h=check_binding(b,r)?;
    g.recover_expired(now()?).map_err(|_|Error::Gate)?;
    let receipt=d.verified_terminal_receipt(&b.doc_id,r,&b.grant_id,b.profile_digest.as_deref(),&h).map_err(|_|Error::ReceiptHold)?;
    let rd=digest(&receipt)?;
    if g.terminal_digest(&b.doc_id,r).map_err(|_|Error::Gate)?.is_none(){
        if !g.reconcile_dispatch_receipt(&b.doc_id,r,&h,d,&rd,now()?).map_err(|_|Error::ReceiptHold)?{return Err(Error::ReceiptHold)}
    }
    if g.terminal_digest(&b.doc_id,r).map_err(|_|Error::Gate)?.map(|q|q.receipt_digest)!=Some(rd.clone()){return Err(Error::ReceiptHold)}
    Ok((receipt,rd))
}

#[cfg(test)]mod tests{
 use super::*;
 use crate::{actual_history,docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END,GEM_START,GEM_END},global_admission::{Scope,HistoryBinding},legacy_docs_compat as legacy,legacy_docs_transport::{LegacyTestGate,NATIVE_TEST_MARKER},protocol::{Protocol,extended::parse_extended_request}};
 use serde_json::json;
 use std::{fs,path::{Path,PathBuf},os::unix::fs::{DirBuilderExt,PermissionsExt},time::{SystemTime,UNIX_EPOCH}};
 const CHAT:&str="synthetic-stage11-chatgpt-001";const GEM:&str="synthetic-stage11-gemini-002";
 const SCHEMA:&str="CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);";
 struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn prepare()->(Temp,Scope,HistoryBinding,Gate){
   let t=Temp(std::env::temp_dir().canonicalize().unwrap().join(format!("rust-stage11-runtime-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())));
   fs::DirBuilder::new().mode(0o700).create(&t.0).unwrap();let s=t.0.join("source");fs::DirBuilder::new().mode(0o700).create(&s).unwrap();let source=s.join("queue.sqlite");let c=rusqlite::Connection::open(&source).unwrap();fs::set_permissions(&source,fs::Permissions::from_mode(0o600)).unwrap();c.execute_batch(SCHEMA).unwrap();drop(c);
   let hroot=t.0.join("rust-stage-history-rehearsal-stage11");actual_history::rehearse(&source,&hroot,None).unwrap();let p=hroot.join("history-rehearsal.sqlite");let history=HistoryBinding::new(&p,&format!("{:x}",Sha256::digest(fs::read(&p).unwrap()))).unwrap();let scope=Scope::new("stage11-synthetic-epoch",CHAT,GEM).unwrap();let g=Gate::create(&t.0.join("rust-global-admission-fixture"),scope.clone(),history.clone()).unwrap();(t,scope,history,g)
 }
 fn doc(g:&LegacyTestGate,r:&ExtendedRequest)->(Snapshot,Option<Value>){
   let (a,b)=r.protocol.markers();let (label,latest,prev)=if r.protocol==Protocol::Chatgpt{("chatgpt",format!("{CHAT_START}\n{{}}\n{CHAT_END}\n"),None)}else{let p=json!({"id":"ordinary-prior-gemini-01","status":"completed","action":"fixture","result":{}});("gemini",format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{p}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{GEM_END}\n"),Some(p))};
   let body=format!("{MANAGED_START}\nProvider: {label}\nSynthetic test only\n{MANAGED_END}\n{NATIVE_TEST_MARKER}\n{latest}Preserve history 😀\n{a}\n{}\n{b}\n",r.payload);
   (Snapshot{id:g.id().into(),title:g.route().expected_title().into(),revision:"mock-1".into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]},prev)
 }
 fn setup(t:&Path,scope:&Scope,gate:&mut Gate,p:Protocol)->(LegacyTestGate,Dispatcher,ExtendedRequest,ApprovalBinding,String){
   let target=if p==Protocol::Chatgpt{CHAT}else{GEM};let tag=if p==Protocol::Chatgpt{"chat"}else{"gem"};let route=LegacyTestGate::new(Some(CHAT),Some(GEM),"synthetic-existing-chat-prod","synthetic-existing-gem-prod",target,p).unwrap();
   let r=parse_extended_request(p,&json!({"id":format!("ordinary-stage11-{tag}"),"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}).to_string()).unwrap();
   let mut d=Dispatcher::create_legacy_test(&t.join(format!("rust-stage-legacy-dispatch-{tag}")),&route).unwrap();fs::write(d.read_workspace_path().join("demo.txt"),"stage11 verified local read\n").unwrap();
   let now=now().unwrap();let b=ApprovalBinding::reviewed(scope,target,&r,&format!("locally-reviewed-{tag}"),None,now,now+180).unwrap();let h=check_binding(&b,&r).unwrap();
   assert_eq!(gate.approve_local(&b,&h,&r,now).unwrap(),Decision::Approved);d.approve_legacy_local(&b,&r).unwrap();(route,d,r,b,h)
 }
 #[test]fn ordinary_id_both_provider_full_chain_mock_and_no_replay(){
   let (t,s,_index,mut g)=prepare();for p in [Protocol::Chatgpt,Protocol::Gemini]{
    let (route,mut d,r,b,h)=setup(&t.0,&s,&mut g,p);let (doc,prev)=doc(&route,&r);let obs=route.observe_reviewed_snapshot(&doc,&r).unwrap();verify_local(&d,&b,&r,&h).unwrap();let l=claim(&mut g,&b,&r,&h).unwrap();route.revalidate_reviewed_snapshot(&doc,&obs).unwrap();
    // The native public path explicitly rejects an offline proof.
    assert!(d.dispatch_legacy_test(&obs,&mut g,&l).is_err());
    let receipt=d.dispatch_legacy_fixture_snapshot(&obs,&mut g,&l).unwrap();assert_eq!(receipt.result["content"],"1: stage11 verified local read");let (receipt,rd)=terminal(&mut g,&d,&b,&r,&h,&l,receipt).unwrap();
    let local=obs.bind_terminal(&receipt).unwrap();let plan=legacy::plan_latest(route.route(),&doc,&local,prev.as_ref()).unwrap().unwrap();let edited=plan.mock_compare_apply(route.route(),&doc,"mock-2").unwrap();plan.verify_readback(route.route(),&edited).unwrap();
    assert_eq!(route.verify_terminal_snapshot(&edited,&r,&receipt).unwrap().location(),ReceiptLocation::LatestVerified);assert_eq!(g.terminal_digest(route.id(),&r).unwrap().unwrap().receipt_digest,rd);assert!(route.observe_reviewed_snapshot(&edited,&r).is_err());assert!(d.dispatch_legacy_fixture_snapshot(&obs,&mut g,&l).is_err());
   }
 }
 #[test]fn changed_revision_never_dispatches_and_hold_cannot_requeue(){
    let(t,s,_index,mut g)=prepare();let(route,mut d,r,b,h)=setup(&t.0,&s,&mut g,Protocol::Chatgpt);let(doc,_)=doc(&route,&r);let obs=route.observe_reviewed_snapshot(&doc,&r).unwrap();verify_local(&d,&b,&r,&h).unwrap();let l=claim(&mut g,&b,&r,&h).unwrap();let mut changed=doc.clone();changed.revision="concurrent-rev".into();assert!(route.revalidate_reviewed_snapshot(&changed,&obs).is_err());hold(&mut g,&l);assert!(d.dispatch_legacy_fixture_snapshot(&obs,&mut g,&l).is_err());assert_eq!(g.state(&r.id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));assert!(!g.terminal_digest(route.id(),&r).unwrap().is_some());
 }
}
