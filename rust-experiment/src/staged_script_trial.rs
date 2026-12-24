//! Opt-in synthetic local script approval. The literal script is commissioned
//! locally, never inferred from a Google Doc. No production project access.
use crate::{device_policy::{DeviceGate,DeviceAdapter,AdapterError,Observation,AuthEvidence,Job,Requirement,Outcome,Restore},approved_runner::{ApprovedRunner, LocalApproval, ExecutionRequest,unix_now,Receipt},protocol::{Protocol,extended::{self,ExtendedAction}}};
use serde_json::json;
use crate::scheduler::{Scheduler,TaskInput,Admission,Capability,Lane,ResourceSample,Completion};
use std::{fs,os::unix::fs::{DirBuilderExt,PermissionsExt,MetadataExt},path::Path};
const OBJECTIVE:&str="rust-script-trial";
const CAP:&str="local-approved-synthetic-script";
fn capability()->Capability<'static>{
    Capability{name:CAP,lane:Lane::Lightweight,authorized:true,available:true,idempotent:false,side_effects:true,requires_approval:false,estimated_mem_kib:128*1024}
}
fn now()->Result<i64,&'static str>{i64::try_from(unix_now().map_err(|_|"clock invalid")?).map_err(|_|"clock overflow")}
fn scheduler_path(root:&Path)->std::path::PathBuf{root.join("script-trial-scheduler.sqlite")}


pub const REQUEST_ID:&str="rustfixture-run-script01";
pub const GRANT_ID:&str="rust-grant-script01";
pub const CWD:&str="trial";
pub const SCRIPT:&str=r#"printf '%s\n' 'native rust approved script verified'"#;
pub const TIMEOUT:u64=5;

pub fn local_request()->String {
    json!({"id":REQUEST_ID,"action":"run","script":SCRIPT,"cwd":CWD,"timeout_seconds":TIMEOUT}).to_string()
}

/// Trusted setup must be invoked explicitly on a fresh private root.
pub fn prepare(root:&Path,doc:&str)->Result<(), &'static str>{
    if !root.is_absolute()||!root.file_name().and_then(|x|x.to_str()).is_some_and(|s|s.starts_with("rust-stage-")){
        return Err("fresh private staging root required")
    }
    let mut runner=ApprovedRunner::create(root,doc).map_err(|_|"approved runner setup refused")?;
    let mut b=fs::DirBuilder::new(); b.mode(0o700);
    b.create(root.join("workspace").join(CWD)).map_err(|_|"synthetic working directory setup failed")?;
    let req=extended::parse_extended_request(Protocol::Chatgpt,&local_request()).map_err(|_|"invalid built-in request")?;
    let approval=LocalApproval::from_local_request(GRANT_ID,&req,unix_now().map_err(|_|"clock invalid")?+600).map_err(|_|"local approval request invalid")?;
    runner.approve_local(approval).map_err(|_|"local exact script approval failed")?;
    let db=scheduler_path(root);
    let mut scheduler=Scheduler::create(&db,2).map_err(|_|"staging scheduler setup failed")?;
    fs::set_permissions(&db,fs::Permissions::from_mode(0o600)).map_err(|_|"staging scheduler permissions failed")?;
    let payload=req.payload.to_string();
    let outcome=scheduler.enqueue(TaskInput{objective:OBJECTIVE,id:REQUEST_ID,fingerprint:&req.fingerprint,payload:&payload,
        lane:Lane::Lightweight,capability:CAP,dependencies:&[],resources:&["isolated-script-workspace"],
        priority:0,retry_allowed:false,max_attempts:1,now:now()?}).map_err(|_|"staging admission failed")?;
    if outcome!=Admission::Inserted{return Err("unexpected staging admission")}
    Ok(())
}

/// This test route is deliberately restricted to the single owner-approved
/// harmless literal. The native runner independently binds all local grant
/// fields and loads trusted stored script bytes, not document instructions.
pub fn execute_selected(root:&Path,doc:&str,request:&extended::ExtendedRequest)->Result<Receipt,&'static str>{
    let baseline=extended::parse_extended_request(Protocol::Chatgpt,&local_request()).map_err(|_|"invalid local fixture")?;
    if request!=&baseline {return Err("request differs from the locally approved fixture")}
    let ExtendedAction::Run{..}=&request.action else{return Err("not a staged run")};
    let mut runner=ApprovedRunner::open(root,doc).map_err(|_|"private approved runner state invalid")?;
    let db=scheduler_path(root);
    let metadata=fs::symlink_metadata(&db).map_err(|_|"private scheduler state missing")?;
    if !metadata.is_file()||metadata.nlink()!=1||metadata.uid()!=unsafe{libc::geteuid()}||metadata.permissions().mode()&0o777!=0o600 {
        return Err("private scheduler state unsafe")
    }
    let mut scheduler=Scheduler::reopen(&db).map_err(|_|"private scheduler state invalid")?;
    // These resource numbers are synthetic for this staging demonstration;
    // production resource governor must consume measured trusted metrics.
    let registry=[capability()];
    let dispatch=scheduler.claim("local-script-trial",now()?,30,ResourceSample{available_kib:2_000_000,cpu_load_per_cpu_milli:0},&registry)
        .map_err(|_|"staging scheduler claim failed")?;
    let lease=dispatch.lease.ok_or("staged scheduler task not eligible or already processed")?;
    if lease.id!=request.id||lease.payload!=request.payload.to_string()||lease.capability!=CAP {
        let _=scheduler.complete(&lease,now()?,Completion::Uncertain,"unexpected isolated lease",&registry);
        return Err("unexpected staging scheduler lease")
    }
    if !scheduler.checkpoint(&lease,now()?,"approved_dispatch",&request.fingerprint).map_err(|_|"staging checkpoint failed")? {
        return Err("staging lease lost before dispatch")
    }
    let select=ExecutionRequest::from_request(GRANT_ID,request).map_err(|_|"invalid staged selection")?;
    // Real background route is deliberately attached to a refusing adapter.
    // A query/wake/auth/sleep would fail this trial; no ADB is linked here.
    struct NoDevice(usize);
    impl DeviceAdapter for NoDevice {
        fn observe(&mut self)->Result<Observation,AdapterError>{self.0+=1;Err(AdapterError::Denied)}
        fn wake(&mut self)->Result<(),AdapterError>{self.0+=1;Err(AdapterError::Denied)}
        fn authenticate(&mut self,_:&str)->Result<AuthEvidence,AdapterError>{self.0+=1;Err(AdapterError::Denied)}
        fn sleep(&mut self)->Result<(),AdapterError>{self.0+=1;Err(AdapterError::Denied)}
    }
    let gate=DeviceGate::open(root).map_err(|_|"private device gate unavailable")?;
    let mut backend=NoDevice(0);
    let outcome=gate.dispatch(Job{request_id:&request.id,fingerprint:&request.fingerprint,requirement:Requirement::Background},&mut backend,||runner.execute(doc,&select))
        .map_err(|_|"background lifecycle gate denied")?;
    if backend.0!=0{return Err("unexpected device adapter access")}
    match outcome {
        Outcome::Executed{value:Ok(receipt),restore:Restore::NotNeeded}=>{
            let correct=receipt.exit_code==Some(0)&&receipt.stdout.trim_end()=="native rust approved script verified";
            let terminal=if correct{Completion::Verified}else{Completion::Failed};
            let evidence=serde_json::to_string(&receipt).map_err(|_|"terminal receipt serialization failed")?;
            if !scheduler.complete(&lease,now()?,terminal,&evidence,&registry).map_err(|_|"staging scheduler terminal write failed")? {
                return Err("staging scheduler lease lost; terminal script receipt retained")
            }
            Ok(receipt)
        },
        _=>{
            let _=scheduler.complete(&lease,now()?,Completion::Uncertain,"dispatch denied or uncertain; never replay",&registry);
            Err("approved runner denied, consumed, interrupted or unavailable")
        }
    }
}
