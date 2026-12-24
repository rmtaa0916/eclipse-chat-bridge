//! Explicit one-notice local test. No documents, credentials or job dispatch.
#[cfg(target_os="linux")]
fn main() {
    use eclipse_bridge_rust_experiment::android_notifications::{Event, HelperResult, NativeConfig, Notifier, Submit, NOTIFICATION_PATH, TOAST_PATH};
    use std::path::Path;
    let args: Vec<_> = std::env::args_os().skip(1).take(2).collect();
    if args.len() != 1 || args[0] != "LOCAL_FIXED_NOTICE_TEST_ONLY" {
        eprintln!("Fixed local notice test requires explicit opt-in.");
        std::process::exit(2);
    }
    let Ok(config) = NativeConfig::reviewed(Some(Path::new(TOAST_PATH)), Some(Path::new(NOTIFICATION_PATH))) else {
        eprintln!("Notice helpers unavailable.");
        std::process::exit(1);
    };
    let Ok(notifier) = Notifier::native(config) else {
        eprintln!("Notice worker unavailable.");
        std::process::exit(1);
    };
    if notifier.submit(Event::Completed) != Submit::Queued {
        eprintln!("Notice not queued.");
        std::process::exit(1);
    }
    let outcomes = notifier.shutdown();
    if outcomes.len() != 1 {
        eprintln!("Notice outcome unavailable.");
        std::process::exit(1);
    }
    let o = &outcomes[0];
    println!("Toast helper: {:?}", o.toast);
    println!("Notification helper: {:?}", o.notification);
    println!("Helper acceptance does not verify visible display.");
    if o.toast != HelperResult::Accepted || o.notification != HelperResult::Accepted {
        std::process::exit(1);
    }
}
#[cfg(not(target_os="linux"))]
fn main() { eprintln!("Local notice test is unavailable on this platform."); std::process::exit(2); }
