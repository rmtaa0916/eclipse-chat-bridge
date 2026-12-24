#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{protocol::{Protocol,extended::parse_extended_request},staged_script_trial as t};
use std::time::{SystemTime,UNIX_EPOCH};
#[test]
fn locally_approved_script_cannot_be_changed_or_replayed() {
    let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root=std::env::temp_dir().join(format!("rust-stage-script-trial-{}-{n}",std::process::id()));
    const DOC:&str="synthetic-approval-test-doc";
    t::prepare(&root,DOC).unwrap();
    let forged=t::local_request().replace("native rust approved script verified","different unapproved text");
    let forged=parse_extended_request(Protocol::Chatgpt,&forged).unwrap();
    assert!(t::execute_selected(&root,DOC,&forged).is_err());
    let req=parse_extended_request(Protocol::Chatgpt,&t::local_request()).unwrap();
    assert!(t::execute_selected(&root,"another-test-document",&req).is_err());
    let receipt=t::execute_selected(&root,DOC,&req).unwrap();
    assert_eq!(receipt.exit_code,Some(0));
    assert_eq!(receipt.stdout.trim_end(),"native rust approved script verified");
    assert!(t::execute_selected(&root,DOC,&req).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn foreground_or_authenticated_script_rejected_before_local_approval(){
    use eclipse_bridge_rust_experiment::approved_runner::{LocalApproval,unix_now};
    for requirement in ["awake","authenticated"]{
        let mut p:serde_json::Value=serde_json::from_str(&t::local_request()).unwrap();
        p["device_requirement"]=serde_json::json!(requirement);
        let req=parse_extended_request(Protocol::Chatgpt,&p.to_string()).unwrap();
        assert!(LocalApproval::from_local_request("grant-foreground01",&req,unix_now().unwrap()+300).is_err());
    }
}
