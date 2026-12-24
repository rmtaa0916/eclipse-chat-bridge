//! Opt-in, bounded native staging bridge for already locally reviewed requests.
//! No automatic approval, live document, device adapter, or production daemon.
//! A locally approved shell script is NOT OS-sandboxed by its cwd; review exact
//! contents and use this staging client only with explicitly trusted scripts.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{action_dispatch::{Dispatcher,Error as DispatchError},
        auth::{AuthProvider,GoogleRefresh},approved_runner::unix_now,
        docs_http::{GoogleDocsTransport,STAGING_MARKER},docs_sync::Transport,
        protocol::{Protocol,extended::{parse_extended_document,DeviceRequirement,ExtendedAction}},
        receipt_sync::{self,Scope,Ledger,Heartbeat},staging_worker::{StageConfig,StagingWorker}};
    use std::{env,path::Path,thread,time::{Duration,Instant}};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=6{return Err("usage: staging_dispatch_loop TEST_DOC ABS_DISPATCH_ROOT ABS_AUTH_DIR ABS_EXISTING_FIXTURE_STATE MAX_CYCLES POLL_SECONDS")}
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing independent staging allowlist")?;
    let id=&args[0];let root=Path::new(&args[1]);let auth=Path::new(&args[2]);let fixture=Path::new(&args[3]);
    if expected!=*id||!root.file_name().and_then(|v|v.to_str()).is_some_and(|s|s.starts_with("rust-stage-")){return Err("scope refused")}
    for p in [root,auth,fixture]{if !p.is_absolute()||p.canonicalize().map_err(|_|"staging root missing")?!=p{return Err("canonical private paths required")}}
    for (a,b) in [(root,auth),(root,fixture),(auth,fixture)]{if a.starts_with(b)||b.starts_with(a){return Err("staging roots must be separate")}}
    let cycles:usize=args[4].parse().map_err(|_|"invalid cycle cap")?;
    let seconds:u64=args[5].parse().map_err(|_|"invalid interval")?;
    if !(1..=60).contains(&cycles)||!(2..=60).contains(&seconds){return Err("bounded policy required")}
    let cfg=StageConfig::new(&expected,id).map_err(|_|"staging config denied")?;
    let _lock=StagingWorker::reopen(fixture,cfg).map_err(|_|"existing staging worker active or incompatible")?;
    let mut provider=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"native staged OAuth unavailable")?;
    let token=provider.access_token().map_err(|_|"staged access unavailable")?.to_owned();
    let scope=Scope::new(&expected,id,Protocol::Chatgpt).map_err(|_|"receipt scope denied")?;
    let mut transport=GoogleDocsTransport::new_receipt_mode(&expected,id,token,Protocol::Chatgpt).map_err(|_|"typed receipt transport denied")?;
    let p=root.join("unified-receipts.sqlite");
    // Owner-private, explicitly provisioned ledger; never copy a live DB.
    // Verify the newly created, owner-private dispatcher root before a
    // first ledger initialization. Never open a legacy or arbitrary DB.
    let validated=Dispatcher::open(root,id).map_err(|_|"staging dispatcher identity invalid")?;
    let mut ledger=match std::fs::symlink_metadata(&p){
        Ok(_)=>Ledger::reopen(&p),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ledger::create(&p),
        Err(_)=>return Err("private receipt ledger metadata unavailable"),
    }.map_err(|_|"private receipt ledger unavailable")?;
    drop(validated);
    let start=Instant::now();
    for cycle in 1..=cycles{
        if start.elapsed()>Duration::from_secs(900){break}
        let tok=provider.access_token().map_err(|_|"staged access refresh failed")?.to_owned();
        transport.replace_access_token(tok).map_err(|_|"token replacement failed")?;
        let doc=transport.fetch(id).map_err(|_|"staging fetch failed; safely stopped")?;
        if doc.id!=*id{return Err("staging identity mismatch")}
        let body:String=doc.runs.iter().map(|r|r.text.as_str()).collect();
        if body.lines().filter(|l|*l==STAGING_MARKER).count()!=1{return Err("staging marker missing or duplicated")}
        let parsed=parse_extended_document(&body).map_err(|_|"invalid staging request document")?;
        if parsed.len()>32{return Err("request window exceeds staging cap")}
        let mut d=Dispatcher::open(root,id).map_err(|_|"local dispatcher busy or invalid")?;
        let (mut executed,mut seen,mut waiting,mut failed)=(0u64,0u64,0u64,0u64);
        for req in &parsed{
            if req.protocol!=Protocol::Chatgpt||req.device_requirement!=DeviceRequirement::Background||!req.id.starts_with("rustfixture-"){continue}
            let rec=match d.receipt(&req.id){
                Ok(Some(r))=>r,
                Ok(None)=>{if executed>=4{waiting+=1;continue}
                    match d.dispatch(id,req){
                        Ok(r)=>{executed+=1;r},
                        Err(DispatchError::MissingApproval|DispatchError::Expired)=>{waiting+=1;continue},
                        Err(_)=>return Err("exact approval or execution state uncertain; no replay"),
                    }
                },
                Err(DispatchError::MissingApproval)=>{waiting+=1;continue},
                Err(_)=>return Err("durable request state uncertain; no replay"),
            };
            if rec.fingerprint!=req.fingerprint||rec.request_id!=req.id{return Err("request changed after completion")}
            if rec.status!="completed"{failed+=1}
            // Index only completed context snapshots or safe script receipts;
            // no script is re-executed during result indexing.
            if rec.status=="completed"&&matches!(req.action,ExtendedAction::ContextSnapshot{..}|ExtendedAction::Run{..}) {
                let _=d.index_completed(&req.id); // unavailable raw index remains unavailable
            }
            ledger.record(&scope,&req.id,&req.fingerprint,&serde_json::to_value(&rec).map_err(|_|"receipt encode failed")?)
                .map_err(|_|"durable receipt collision")?;
            receipt_sync::deliver(&mut ledger,&mut transport,&scope,&req.id).map_err(|_|"receipt not confirmed; stop, never replay execution")?;
            seen+=1;
        }
        drop(d); // allow owner to use local review CLI between bounded cycles
        receipt_sync::sync_status(&ledger,&mut transport,&scope,Heartbeat{cycle:cycle as u64,elapsed_ms:start.elapsed().as_millis() as u64,
            observed_at:unix_now().map_err(|_|"clock invalid")?,queued:0,running:0,completed:seen.saturating_sub(failed),failed})
            .map_err(|_|"status reply not confirmed; stopped")?;
        println!("staging_dispatch cycle={cycle} executed={executed} receipts={seen} waiting_approval={waiting} failed={failed}");
        if cycle<cycles {thread::sleep(Duration::from_secs(seconds))}
    }
    println!("staging dispatch loop stopped at cycle/deadline boundary.");
    Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("staging dispatch stopped: {e}");std::process::exit(1)}}
