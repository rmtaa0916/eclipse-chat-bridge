//! Local-only setup of one synthetic file and one exact grant; no document
//! input is used to create the grant. Not a production grant issuer.
#[cfg(target_os = "linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{protocol::{parse_request,Protocol},read_actions::ReadWorkspace};
    use serde_json::json;
    use std::{env,fs,io::Write,os::unix::fs::OpenOptionsExt,path::Path,time::{SystemTime,UNIX_EPOCH}};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=2{return Err("usage: staging_read_prepare ABS_NEW_RUST_STAGE_ROOT TEST_DOC")}
    let root=Path::new(&args[0]);let id=&args[1];
    if !root.is_absolute()|| !root.file_name().and_then(|x|x.to_str()).is_some_and(|s|s.starts_with("rust-stage-"))
        ||env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing independent staging ID")?!=*id {
        return Err("invalid staging configuration")
    }
    let request=parse_request(Protocol::Chatgpt,r#"{"id":"rustfixture-read-file01","action":"read_file","path":"fixture.txt","start_line":2,"line_count":1}"#).map_err(|_|"invalid built-in test request")?;
    let _workspace=ReadWorkspace::create(root).map_err(|_|"safe private workspace creation failed (kernel/platform prerequisite)")?;
    let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("workspace/fixture.txt")).map_err(|_|"fixture creation failed")?;
    f.write_all(b"staging-only file\nnative rust read verified\nthird line\n").and_then(|_|f.sync_all()).map_err(|_|"fixture persistence failed")?;
    let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock invalid")?.as_secs();
    let g=json!({"schema_version":1,"grants":[{"grant_id":"rust-grant-read-file01","doc_id":id,
        "workspace":root.join("workspace"),"request_id":request.id,"fingerprint":request.fingerprint,
        "operation":"read_file","issued_at":now,"expires_at":now+600}]});
    let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("policy-grants.json")).map_err(|_|"grant creation failed")?;
    f.write_all(g.to_string().as_bytes()).and_then(|_|f.sync_all()).map_err(|_|"grant persistence failed")?;
    fs::File::open(root).and_then(|f|f.sync_all()).map_err(|_|"staging directory sync failed")?;
    println!("synthetic workspace and exact local grant prepared; expires in 600 seconds.");
    Ok(())
}
#[cfg(not(target_os="linux"))] fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("staging read setup stopped: {e}");std::process::exit(1)}}
