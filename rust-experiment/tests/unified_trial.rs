#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{action_dispatch::Dispatcher,unified_trial as t};
use std::time::{SystemTime,UNIX_EPOCH};
#[test]
fn exact_local_grants_for_three_native_actions_and_replay(){
    let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root=std::env::temp_dir().join(format!("rust-stage-unified-test-{}-{n}",std::process::id()));
    const DOC:&str="synthetic-unified-test-doc-001";
    t::prepare(&root,DOC).unwrap();
    let mut d=Dispatcher::open(&root,DOC).unwrap();
    for req in t::requests().unwrap(){
        let receipt=d.dispatch(DOC,&req).unwrap();
        assert!(t::verify_receipt(&receipt),"unexpected fixture {}",req.id);
        assert!(d.dispatch(DOC,&req).is_err());
        assert_eq!(d.receipt(&req.id).unwrap(),Some(receipt));
    }
    drop(d);std::fs::remove_dir_all(root).unwrap();
}
