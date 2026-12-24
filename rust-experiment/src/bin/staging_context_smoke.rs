//! Local synthetic context search on the already prepared staging read root.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{context_actions,read_actions::ReadWorkspace,protocol::{Protocol,extended::parse_extended_request}};
    use std::{env,path::Path};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=1{return Err("usage: staging_context_smoke ABS_EXISTING_SYNTHETIC_READ_ROOT")}
    let root=Path::new(&args[0]);
    if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-stage-read-")){
        return Err("explicit synthetic read root required")
    }
    let work=ReadWorkspace::open(root).map_err(|_|"synthetic read root unavailable")?;
    let req=parse_extended_request(Protocol::Chatgpt,r#"{"id":"rustfixture-context01","action":"context_search","root":"/root/projects","query":"native rust read verified","max_chars":2000,"max_results":3}"#).map_err(|_|"synthetic context request invalid")?;
    let report=context_actions::execute(&work,&req).map_err(|_|"native context search failed")?;
    let ok=report.report["results"].as_array().is_some_and(|a|a.iter().any(|r|
        r["path"].as_str().is_some_and(|p|p.ends_with("fixture.txt"))&&
        r["line"]==2&&r["content"]=="native rust read verified"));
    if !ok{return Err("known synthetic line absent from context search")}
    println!("CONTEXT_EXACT_MATCH=true REPORT_SHA256={} BYTES={}",report.sha256,report.serialized.len());
    Ok(())
}
#[cfg(not(target_os="linux"))] fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("staging context stopped: {e}");std::process::exit(1)}}
