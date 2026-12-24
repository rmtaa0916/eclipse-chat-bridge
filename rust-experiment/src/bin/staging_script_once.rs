//! One approved harmless script trial, actual native execution and verified
//! receipt in the isolated test document; never a production command receiver.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},docs_http::{GoogleDocsTransport,STAGING_MARKER},docs_sync::{self,Transport,CHAT_START,CHAT_END},protocol::extended,staged_script_trial,staging_worker::{StageConfig,StagingWorker}};
    use serde_json::json;
    use std::{env,path::Path};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=4{return Err("usage: staging_script_once TEST_DOC ABS_APPROVED_ROOT ABS_AUTH_DIR ABS_EXISTING_FIXTURE_STATE")}
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing staging allowlist")?;
    let id=&args[0];let root=Path::new(&args[1]);let auth=Path::new(&args[2]);let fixture=Path::new(&args[3]);
    if expected!=*id {return Err("staging identity mismatch")}
    for p in [root,auth,fixture] {
        if !p.is_absolute()||p.canonicalize().map_err(|_|"staging paths unavailable")?!=p{return Err("staging paths must be canonical")}
    }
    for (a,b) in [(root,auth),(root,fixture),(auth,fixture)]{
        if a.starts_with(b)||b.starts_with(a){return Err("separate staging roots required")}
    }
    let config=StageConfig::new(&expected,id).map_err(|_|"staging scope denied")?;
    let _lock=StagingWorker::reopen(fixture,config).map_err(|_|"existing staging worker busy or incompatible")?;
    let mut provider=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"staging auth invalid")?;
    let token=provider.access_token().map_err(|_|"staging token unavailable")?.to_owned();
    let mut transport=GoogleDocsTransport::new(&expected,id,token).map_err(|_|"staging transport rejected")?;
    let snapshot=transport.fetch(id).map_err(|_|"staging document read failed")?;
    if snapshot.id!=*id{return Err("staging document mismatch")}
    let body:String=snapshot.runs.iter().map(|r|r.text.as_str()).collect();
    for marker in [STAGING_MARKER,CHAT_START,CHAT_END] {
        if body.lines().filter(|l|*l==marker).count()!=1{return Err("staging marker mismatch")}
    }
    let requests=extended::parse_extended_document(&body).map_err(|_|"invalid staged request batch")?;
    let req=requests.iter().find(|r|r.id==staged_script_trial::REQUEST_ID).ok_or("approved request missing")?;
    let receipt=staged_script_trial::execute_selected(root,id,req)?;
    // Native execution receipt already atomically stored under the local
    // grant. Do not replay execution on a failed Docs update.
    let correct=receipt.exit_code==Some(0)&&receipt.stdout.trim_end()=="native rust approved script verified";
    let value=json!({"action":"run","status":if correct{"completed"}else{"failed"},"attempt":1,
        "result":{"exit_code":receipt.exit_code,"reason":format!("{:?}",receipt.reason),
        "output":if correct{"native rust approved script verified"}else{"Synthetic script did not return expected output."},
        "elapsed_ms":receipt.elapsed_ms,"truncated":receipt.output_truncated}});
    docs_sync::sync_chatgpt(&mut transport,id,staged_script_trial::REQUEST_ID,&value)
        .map_err(|_|"receipt sync uncertain; local terminal receipt retained; never replay execution")?;
    if !correct{return Err("synthetic script failure recorded in Docs")}
    println!("Locally approved script executed, terminal receipt stored and Docs readback verified.");
    Ok(())
}
#[cfg(not(target_os="linux"))] fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("staging script stopped: {e}");std::process::exit(1)}}
