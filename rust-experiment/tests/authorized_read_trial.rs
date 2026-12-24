#![cfg(target_os = "linux")]
use eclipse_bridge_rust_experiment::{policy::Policy,protocol::{parse_request,Protocol},read_actions::ReadWorkspace};
use std::{path::PathBuf,process::Command,time::{SystemTime,UNIX_EPOCH}};

#[test]
fn actual_local_fixture_grant_is_scope_bound_single_use(){
    let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root=std::env::temp_dir().join(format!("rust-stage-read-test-{}-{n}",std::process::id()));
    const DOC:&str="synthetic-read-document-001";
    let setup=Command::new(env!("CARGO_BIN_EXE_staging_read_prepare"))
        .env("ECLIPSE_RUST_TEST_DOC_ID",DOC).arg(&root).arg(DOC).output().unwrap();
    assert!(setup.status.success(),"local fixture setup failed: {}",String::from_utf8_lossy(&setup.stderr));
    let p=Policy::open(&root,DOC,&root.join("workspace")).unwrap();
    let w=ReadWorkspace::open(&root).unwrap();
    let req=parse_request(Protocol::Chatgpt,r#"{"id":"rustfixture-read-file01","action":"read_file","path":"fixture.txt","start_line":2,"line_count":1}"#).unwrap();
    let bad=parse_request(Protocol::Chatgpt,r#"{"id":"rustfixture-read-file01","action":"read_file","path":"fixture.txt","start_line":1,"line_count":1}"#).unwrap();
    assert!(p.authorize_request(DOC,&root.join("workspace"),&bad).is_err());
    assert!(p.authorize_request("another-synthetic-document",&root.join("workspace"),&req).is_err());
    p.authorize_request(DOC,&root.join("workspace"),&req).unwrap();
    let result=w.execute(&req).unwrap();
    assert_eq!(result["content"],"2: native rust read verified");
    assert!(p.authorize_request(DOC,&root.join("workspace"),&req).is_err(),"duplicated grant executed");
    drop(w);drop(p);
    std::fs::remove_dir_all(PathBuf::from(root)).unwrap();
}
