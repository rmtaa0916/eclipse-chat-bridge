//! Typed authenticated Docs receipt integration for three exact pre-approved
//! synthetic requests. The existing fixture worker lock excludes concurrent
//! staging writers. Does not auto-approve, run production requests, or replay.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{action_dispatch::Dispatcher,auth::{AuthProvider,GoogleRefresh},
        approved_runner::unix_now,docs_http::{GoogleDocsTransport,STAGING_MARKER},docs_sync::Transport,
        protocol::{Protocol,extended::parse_extended_document},receipt_sync::{self,Scope,Ledger,Heartbeat,State},
        staging_worker::{StageConfig,StagingWorker},unified_trial as trial};
    use std::{env,path::Path,time::Instant};
    let a:Vec<_>=env::args().skip(1).collect();
    if a.len()!=4{return Err("usage: staging_unified_once TEST_DOC ABS_UNIFIED_ROOT ABS_AUTH_DIR ABS_EXISTING_FIXTURE_STATE")}
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing staging doc allowlist")?;
    let id=&a[0];let root=Path::new(&a[1]);let auth=Path::new(&a[2]);let fixture=Path::new(&a[3]);
    if expected!=*id||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-stage-unified-")){return Err("staging scope refused")}
    for p in [root,auth,fixture] {
        if !p.is_absolute()||p.canonicalize().map_err(|_|"staging root missing")?!=p{return Err("canonical separate staging dirs required")}
    }
    for (x,y) in [(root,auth),(root,fixture),(auth,fixture)]{if x.starts_with(y)||y.starts_with(x){return Err("separate roots required")}}
    let _lock=StagingWorker::reopen(fixture,StageConfig::new(&expected,id).map_err(|_|"staging fixture scope refused")?).map_err(|_|"exclusive staging lock unavailable")?;
    let mut dispatcher=Dispatcher::open(root,id).map_err(|_|"unified dispatcher unavailable")?;
    let mut ledger=Ledger::reopen(&trial::ledger_path(root)).map_err(|_|"receipt ledger unavailable")?;
    let scope=Scope::new(&expected,id,Protocol::Chatgpt).map_err(|_|"receipt scope denied")?;
    let mut p=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"staging OAuth unavailable")?;
    let tok=p.access_token().map_err(|_|"access token unavailable")?.to_owned();
    let mut transport=GoogleDocsTransport::new_receipt_mode(&expected,id,tok,Protocol::Chatgpt).map_err(|_|"typed receipt transport unavailable")?;
    let start=Instant::now();
    let doc=transport.fetch(id).map_err(|_|"staging Doc read failed")?;
    if doc.id!=*id{return Err("staging doc identity mismatch")}
    let body:String=doc.runs.iter().map(|r|r.text.as_str()).collect();
    if body.lines().filter(|s|*s==STAGING_MARKER).count()!=1{return Err("staging marker missing or duplicated")}
    let parsed=parse_extended_document(&body).map_err(|_|"invalid staged request document")?;
    let local=trial::requests()?;
    let mut selected=Vec::new();
    // Prevalidate ALL exact local approved selectors before executing any.
    for expected_request in &local {
        let actual=parsed.iter().find(|r|r.id==expected_request.id).ok_or("approved request absent")?;
        if actual!=expected_request{return Err("request differs from explicit local approval")}
        selected.push(actual);
    }
    let(mut executed,mut reused,mut confirmed)=(0u64,0u64,0u64);
    for req in selected {
        let rec=match dispatcher.receipt(&req.id).map_err(|_|"request state uncertain or unapproved")? {
            Some(r)=>{reused+=1;r},
            None=>{let r=dispatcher.dispatch(id,req).map_err(|_|"authorized dispatch refused or uncertain")?;executed+=1;r}
        };
        if rec.request_id!=req.id||rec.fingerprint!=req.fingerprint||!trial::verify_receipt(&rec){return Err("unexpected synthetic terminal result")}
        let full=serde_json::to_value(&rec).map_err(|_|"receipt serialization failed")?;
        ledger.record(&scope,&req.id,&req.fingerprint,&full).map_err(|_|"durable receipt record conflict")?;
        receipt_sync::deliver(&mut ledger,&mut transport,&scope,&req.id).map_err(|_|"receipt publication incomplete; never replay execution")?;
        confirmed+=1;
    }
    // Explicit local trial archive of the first confirmed synthetic receipt.
    receipt_sync::archive_confirmed(&mut ledger,&mut transport,&scope,trial::READ_ID,true).map_err(|_|"confirmed synthetic archive incomplete")?;
    if ledger.state(&scope,trial::READ_ID).map_err(|_|"receipt status unavailable")?!=State::Archived{return Err("archive not verified")}
    receipt_sync::sync_status(&ledger,&mut transport,&scope,Heartbeat{cycle:if executed>0{1}else{2},elapsed_ms:start.elapsed().as_millis() as u64,
        observed_at:unix_now().map_err(|_|"clock invalid")?,queued:0,running:0,completed:3,failed:0}).map_err(|_|"status reply write not verified")?;
    println!("UNIFIED executed={executed} reused={reused} receipts_confirmed={confirmed} archived=1 elapsed_ms={}",start.elapsed().as_millis());
    Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("unified staging stopped: {e}");std::process::exit(1)}}
