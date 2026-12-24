//! Property tests exercise the actual strict and extended request parsers.
//! Syntax validation alone does not authorize or dispatch an action.
use eclipse_bridge_rust_experiment::protocol::{parse_request, valid_id, Error, Protocol};
use eclipse_bridge_rust_experiment::protocol::extended::{parse_extended_request, DeviceRequirement, ExtendedAction};
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|s|s.parse::<u32>().ok()).unwrap_or(64).clamp(1,1024),
        max_shrink_iters: 256,
        ..ProptestConfig::default()
    })]

    #[test]
    fn valid_identity_and_order_independent_fingerprint(
        id in "[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}",
        stem in "[a-zA-Z0-9]{1,20}",
        count in 1u64..=200,
    ) {
        prop_assert!(valid_id(&id));
        let path = format!("test/{stem}.txt");
        let a = format!(r#"{{"id":"{id}","action":"read_file","path":"{path}","line_count":{count}}}"#);
        let b = format!(r#"{{"line_count":{count},"path":"{path}","action":"read_file","id":"{id}"}}"#);
        let a = parse_request(Protocol::Chatgpt, &a).unwrap();
        let b = parse_request(Protocol::Chatgpt, &b).unwrap();
        prop_assert_eq!(a, b);
    }

    #[test]
    fn hostile_path_components_are_rejected(
        stem in "[a-zA-Z0-9]{1,16}",
        component in prop::sample::select(vec!["..", ".", ".ssh", ".env.local", "secret-note", "token.json", "private.key", "credentials.json"]),
    ) {
        let payload = json!({"id":"verify-01","action":"read_file","path":format!("{stem}/{component}/file.txt")});
        prop_assert_eq!(parse_request(Protocol::Chatgpt, &payload.to_string()), Err(Error::UnsafePath));
    }

    #[test]
    fn extended_run_timeout_and_device_scope(
        timeout in 0u64..=200,
        device in prop::sample::select(vec!["background", "awake", "authenticated", "unknown"]),
    ) {
        let payload = json!({"id":"verify-02","action":"run","cwd":"test/synthetic","script":"printf test","timeout_seconds":timeout,"device_requirement":device});
        let result = parse_extended_request(Protocol::Chatgpt, &payload.to_string());
        if (1..=120).contains(&timeout) && device != "unknown" {
            let request = result.unwrap();
            let scope = match device {
                "background" => DeviceRequirement::Background,
                "awake" => DeviceRequirement::Awake,
                "authenticated" => DeviceRequirement::Authenticated,
                _ => unreachable!(),
            };
            prop_assert_eq!(request.device_requirement, scope);
            prop_assert!(matches!(request.action, ExtendedAction::Run { timeout_seconds, .. } if timeout_seconds == timeout), "run timeout mismatch");
        } else {
            prop_assert_eq!(result, Err(Error::InvalidField));
        }
    }

    #[test]
    fn duplicate_identity_or_unknown_field_is_never_admitted(
        id in "[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}",
        n in any::<u32>(),
    ) {
        let duplicate = format!(r#"{{"id":"{id}","id":"{id}","action":"list_files"}}"#);
        prop_assert_eq!(parse_extended_request(Protocol::Chatgpt, &duplicate), Err(Error::InvalidJson));
        let unexpected = format!(r#"{{"id":"{id}","action":"list_files","unexpected_{n}":true}}"#);
        prop_assert_eq!(parse_extended_request(Protocol::Chatgpt, &unexpected), Err(Error::UnexpectedField));
    }
}
