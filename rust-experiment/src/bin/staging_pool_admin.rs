//! Explicit local preparation of the isolated concurrent staging pool.
//! No Docs requests, script execution, approval or credential access.
#[cfg(target_os="linux")]
fn run() -> Result<(), &'static str> {
    use eclipse_bridge_rust_experiment::{
        approved_dispatch_pool::{ApprovedDispatchPool,Config},
        pool_docs_stage::DocumentScope,protocol::Protocol,
    };
    use std::{env,io::{self,IsTerminal,Write},path::Path};
    let a:Vec<_>=env::args().skip(1).collect();
    if !matches!((a.first().map(String::as_str),a.len()),(Some("init"),4)|(Some("prepare-job"),5)|(Some("cancel-queued"),5)){
        return Err("usage: staging_pool_admin init POOL_DOC NEW_POOL_ROOT WORKERS | prepare-job POOL_DOC POOL_ROOT WORKERS REQUEST_ID | cancel-queued POOL_DOC POOL_ROOT WORKERS REQUEST_ID")
    }
    let target=&a[1];
    let expected=env::var("ECLIPSE_RUST_POOL_DOC_ID").map_err(|_|"missing independent pool document allowlist")?;
    let serial=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing independent serial document allowlist")?;
    DocumentScope::new(&expected,target,&serial,Protocol::Chatgpt).map_err(|_|"scope refused")?;
    let root=Path::new(&a[2]);
    let workers:usize=a[3].parse().map_err(|_|"invalid worker count")?;
    let config=Config::new(target,workers,workers,120).map_err(|_|"invalid bounded config")?;
    if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!io::stderr().is_terminal(){
        return Err("interactive local terminal required")
    }
    let confirmation=if a[0]=="init"{"CREATE RUST POOL"}else{
        if !a[4].starts_with("rustfixture-pool-")||!eclipse_bridge_rust_experiment::protocol::valid_id(&a[4]){
            return Err("invalid pool fixture request ID")
        }
        if a[0]=="cancel-queued" {"CANCEL RUST JOB"}else{"PREPARE RUST JOB"}
    };
    println!("Local staging management only. No task will be approved or executed.\nType {confirmation} exactly.");
    io::stdout().flush().map_err(|_|"terminal output unavailable")?;
    let mut input=String::new();
    io::stdin().read_line(&mut input).map_err(|_|"terminal input failed")?;
    if input.trim()!=confirmation{return Err("not approved")}
    if a[0]=="init"{
        ApprovedDispatchPool::create(root,config,workers as i64).map_err(|_|"new private pool creation refused")?;
        println!("Pool created. No approvals, requests or credentials accessed.");
    }else{
        let pool=ApprovedDispatchPool::reopen(root,config).map_err(|_|"private pool unavailable")?;
        if a[0]=="cancel-queued"{
            let now=i64::try_from(eclipse_bridge_rust_experiment::approved_runner::unix_now().map_err(|_|"clock unavailable")?).map_err(|_|"clock unavailable")?;
            if !pool.cancel_queued(&a[4],now).map_err(|_|"queued cancellation refused")?{return Err("only an existing queued job may be cancelled")}
            println!("Queued request cancelled. No script or file action executed.");
        }else{
            let _job=pool.prepare_dispatcher(&a[4]).map_err(|_|"new private request root refused")?;
            println!("Request workspace prepared. Use local staging_review to review and approve the exact request separately.");
        }
    }
    Ok(())
}
#[cfg(not(target_os="linux"))]
fn run()->Result<(), &'static str>{Err("Linux staging only")}
fn main(){if let Err(e)=run(){eprintln!("pool administration stopped: {e}");std::process::exit(1)}}
