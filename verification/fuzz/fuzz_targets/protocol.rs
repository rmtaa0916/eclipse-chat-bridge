#![no_main]
use libfuzzer_sys::fuzz_target;
use eclipse_bridge_rust_experiment::protocol::{self,Protocol,extended::{parse_extended_document,parse_extended_request}};
fuzz_target!(|input: &[u8]| {
    if input.len()>4096 { return; }
    let Ok(s)=std::str::from_utf8(input) else { return; };
    for p in [Protocol::Chatgpt,Protocol::Gemini] {
        if let Ok(r)=parse_extended_request(p,s) {
            assert_eq!(r.protocol,p);
            assert!(protocol::valid_id(&r.id));
            assert_eq!(r.fingerprint.len(),64);
            assert_eq!(parse_extended_request(p,&r.payload.to_string()).unwrap(),r);
        }
    }
    if let Ok(records)=parse_extended_document(s) {
        let mut ids=std::collections::HashSet::new();
        for r in records { assert!(ids.insert(r.id)); }
    }
});
