//! Bounded, explicitly locally authorized read-only staging trial. Never
//! interprets a document as authority or dispatches scripts. No daemon.
#[cfg(target_os = "linux")]
fn run() -> Result<(), &'static str> {
    use eclipse_bridge_rust_experiment::{
        auth::{AuthProvider, GoogleRefresh},
        docs_http::{GoogleDocsTransport, STAGING_MARKER},
        docs_sync::{self, Transport, CHAT_START, CHAT_END},
        policy::{Policy, Operation},
        protocol::{self, Action, Protocol},
        read_actions::ReadWorkspace,
        staging_worker::{StageConfig, StagingWorker},
    };
    use serde_json::json;
    use std::{env, fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len()!=6 {
        return Err("usage: staging_read_once TEST_DOC REQUEST_ID ABS_READ_ROOT ABS_POLICY_DIR ABS_AUTH_DIR ABS_EXISTING_FIXTURE_STATE");
    }
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_| "missing independent staging document allowlist")?;
    let id=&args[0];
    let rid=&args[1];
    let root=Path::new(&args[2]);
    let policy_root=Path::new(&args[3]);
    let auth_dir=Path::new(&args[4]);
    let fixture_state=Path::new(&args[5]);
    if expected!=*id || !rid.starts_with("rustfixture-read-") || !protocol::valid_id(rid) {
        return Err("staging identity or selected request rejected");
    }
    for p in [root,policy_root,auth_dir,fixture_state] {
        if !p.is_absolute() || p.canonicalize().map_err(|_|"staging paths must exist")?!=p {
            return Err("canonical staging directories required");
        }
    }
    if policy_root!=root || root.starts_with(auth_dir) || auth_dir.starts_with(root) || fixture_state.starts_with(root) || root.starts_with(fixture_state) || fixture_state.starts_with(auth_dir) || auth_dir.starts_with(fixture_state) {
        return Err("policy must bind the private read root; auth must be separate");
    }
    // Hold the existing staging worker lock to exclude its bounded supervisor
    // and normal one-shot worker; do not execute or claim fixture jobs here.
    let staging_config=StageConfig::new(&expected,id).map_err(|_|"staging config invalid")?;
    let _fixture_lock=StagingWorker::reopen(fixture_state,staging_config).map_err(|_|"existing staging worker busy or incompatible")?;
    let workspace=ReadWorkspace::open(root).map_err(|_|"private read workspace invalid")?;
    let policy=Policy::open(policy_root,id,&root.join("workspace")).map_err(|_|"local grant store invalid")?;
    let mut auth=AuthProvider::open(auth_dir,GoogleRefresh::default()).map_err(|_|"staging credentials invalid")?;
    let token=auth.access_token().map_err(|_|"staging token unavailable")?.to_owned();
    let mut transport=GoogleDocsTransport::new(&expected,id,token).map_err(|_|"staging transport invalid")?;
    let snapshot=transport.fetch(id).map_err(|_|"staging document read failed")?;
    if snapshot.id!=*id {return Err("staging identity mismatch")}
    let body:String=snapshot.runs.iter().map(|r|r.text.as_str()).collect();
    for marker in [STAGING_MARKER,CHAT_START,CHAT_END] {
        if body.lines().filter(|l|*l==marker).count()!=1 {return Err("staging document marker mismatch")}
    }
    let all=protocol::parse_document(&body).map_err(|_|"invalid staged request batch")?;
    let request=all.iter().find(|r|r.id==*rid && r.protocol==Protocol::Chatgpt).ok_or("selected request absent")?;
    let (_operation,name)=match &request.action {
        Action::ReadFile{..}=>(Operation::ReadFile,"read_file"),
        Action::ListFiles{..}=>(Operation::ListFiles,"list_files"),
        Action::ReadResult{..}=>(Operation::ReadResult,"read_result"),
        Action::FindResult{..}=>(Operation::FindResult,"find_result"),
        #[allow(unreachable_patterns)] _=>return Err("unsupported staging read action"),
    };
    let receipt_path=policy_root.join(format!("read-receipt-{rid}.json"));
    if receipt_path.exists() { return Err("receipt already exists; reconcile locally, do not replay"); }
    // The grant is on the local device, outside Docs, and consumed durably
    // before opening any request-selected file.
    policy.authorize_request(id,&root.join("workspace"),request)
        .map_err(|_|"local grant absent, expired, mismatched or already consumed")?;
    let result=workspace.execute(request).map_err(|_|"read action failed after grant; no automatic replay")?;
    let receipt=json!({"status":"completed","action":name,"attempt":1,"result":result});
    let data=serde_json::to_vec(&receipt).map_err(|_|"receipt serialization failed")?;
    if data.len()>24_000 {return Err("bounded read receipt exceeded limit")}
    // Persist full local receipt before a network write. An ambiguous write is
    // reported as such, not automatically retried or re-executed.
    let mut file=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&receipt_path)
        .map_err(|_|"local receipt creation failed; no replay")?;
    file.write_all(&data).and_then(|_|file.sync_all()).map_err(|_|"local receipt persistence failed")?;
    fs::File::open(policy_root).and_then(|p|p.sync_all()).map_err(|_|"local receipt directory sync failed")?;
    docs_sync::sync_chatgpt(&mut transport,id,rid,&receipt)
        .map_err(|_|"receipt write uncertain; verify local receipt and Docs before retrying")?;
    println!("authorized staging read: completed, local receipt persisted, Docs sync confirmed");
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn run() -> Result<(), &'static str> {Err("staging read trial requires Linux")}
fn main(){if let Err(e)=run(){eprintln!("staging read stopped: {e}");std::process::exit(1)}}
