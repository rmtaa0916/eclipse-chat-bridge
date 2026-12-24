//! Three harmless, locally approved synthetic actions. No external document
//! can provision these grants. This is an opt-in staging acceptance route.
use crate::{action_dispatch::{Dispatcher,DispatchReceipt},approved_runner::unix_now,protocol::{Protocol,extended::{self,ExtendedRequest}},receipt_sync::Ledger};
use serde_json::json;
use std::{fs,io::Write,os::unix::fs::{DirBuilderExt,OpenOptionsExt},path::Path};
pub const READ_ID:&str="rustfixture-unified-read01";
pub const CONTEXT_ID:&str="rustfixture-unified-context01";
pub const SCRIPT_ID:&str="rustfixture-unified-script01";
pub fn requests()->Result<Vec<ExtendedRequest>, &'static str>{
    let rows=[
        json!({"id":READ_ID,"action":"read_file","path":"fixture.txt","start_line":2,"line_count":1}),
        json!({"id":CONTEXT_ID,"action":"context_search","root":"/root/projects","query":"unified rust evidence","max_chars":2000,"max_results":3}),
        json!({"id":SCRIPT_ID,"action":"run","script":r#"printf '%s\n' 'unified rust script verified'"#,"cwd":"trial","timeout_seconds":5})
    ];
    rows.iter().map(|r|extended::parse_extended_request(Protocol::Chatgpt,&r.to_string()).map_err(|_|"fixed approved request invalid")).collect()
}
pub fn ledger_path(root:&Path)->std::path::PathBuf{root.join("unified-receipts.sqlite")}
pub fn prepare(root:&Path,doc:&str)->Result<(), &'static str>{
    if !root.is_absolute()||!root.file_name().and_then(|x|x.to_str()).is_some_and(|s|s.starts_with("rust-stage-unified-")){
        return Err("dedicated fresh unified stage root required")
    }
    let mut dispatcher=Dispatcher::create(root,doc).map_err(|_|"unified staging state setup refused")?;
    let f=dispatcher.read_workspace_path().join("fixture.txt");
    let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(f).map_err(|_|"synthetic read file setup failed")?;
    file.write_all(b"first synthetic line\nunified rust evidence\nthird line\n").and_then(|_|file.sync_all()).map_err(|_|"synthetic file write failed")?;
    fs::DirBuilder::new().mode(0o700).create(dispatcher.script_workspace_path().join("trial")).map_err(|_|"separate script workdir setup failed")?;
    for (i,r) in requests()?.iter().enumerate(){
        dispatcher.approve_local(&format!("unified-grant-{:02}",i+1),r,unix_now().map_err(|_|"clock invalid")?+600)
            .map_err(|_|"exact local staging grant failed")?;
    }
    Ledger::create(&ledger_path(root)).map_err(|_|"unified receipt ledger setup failed")?;
    fs::File::open(root).and_then(|f|f.sync_all()).map_err(|_|"unified root sync failed")?;
    Ok(())
}
pub fn verify_receipt(r:&DispatchReceipt)->bool{
    if r.status!="completed"{return false}
    match r.request_id.as_str(){
        READ_ID=>r.result["content"]=="2: unified rust evidence",
        CONTEXT_ID=>r.result["report"]["results"].as_array().is_some_and(|a|a.iter().any(|x|x["content"]=="unified rust evidence"&&x["line"]==2)),
        SCRIPT_ID=>r.result["exit_code"]==0&&r.result["stdout"].as_str().is_some_and(|s|s.trim_end()=="unified rust script verified"),
        _=>false,
    }
}
