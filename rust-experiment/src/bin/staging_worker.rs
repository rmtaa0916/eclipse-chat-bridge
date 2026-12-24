//! Exactly one bounded staging cycle; no daemon/service installation.
//! Access token is provided only through a private noninteractive stdin stream,
//! or refreshed by the separately provisioned Rust OAuth provider.

#[cfg(target_os = "linux")]
fn run() -> Result<(), &'static str> {
    use eclipse_bridge_rust_experiment::{
        auth::{AuthProvider, GoogleRefresh},
        docs_http::GoogleDocsTransport,
        staging_worker::{Error, StageConfig, StagingWorker},
    };
    use std::{
        env,
        io::{self, IsTerminal, Read},
        path::Path,
    };

    fn stage_error(error: Error) -> &'static str {
        match error {
            Error::Config => "staging configuration denied",
            Error::UnsafeState => "unsafe or incompatible staging state",
            Error::Busy => "another staging worker owns this state",
            Error::Protocol(_) => "invalid or unsupported staged request document",
            Error::UnsupportedFixture => "unsupported fixture or staging capacity exceeded",
            Error::FingerprintConflict => "request ID reused with a different fingerprint",
            Error::Queue(_) => "staging database error; no automatic replay",
            Error::Io(_) => "staging filesystem or fixture runner error",
            Error::Docs(_) => "staging document sync failed; receipt reconciliation may be required",
            Error::AmbiguousReceipt => "uncertain receipt: exact readback absent; no automatic resend or further execution",
            Error::LostLease => "staging lease lost; no automatic replay",
        }
    }

    let args: Vec<String> = env::args().skip(1).collect();
    // Positional values are only mode, state path, target ID and worker count.
    // OAuth secrets never appear in invocation arguments or error output.
    if args.len() < 5 || !matches!(args[0].as_str(), "init" | "resume") {
        return Err("usage: staging_worker init|resume ABS_STATE TARGET_DOC WORKERS --stdin-token | --auth-dir ABS_AUTH_DIR");
    }
    let expected = env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_| "missing configured staging document allowlist")?;
    let target = &args[2];
    let workers: usize = args[3].parse().map_err(|_| "worker count must be 1–4")?;
    let config = StageConfig::new(&expected, target)
        .and_then(|c| c.with_workers(workers))
        .map_err(stage_error)?;
    let state = Path::new(&args[1]);
    if !state.is_absolute() { return Err("state directory must be absolute"); }
    // Validate token input mode before touching state. Actual token acquisition
    // is deferred until the worker obtains its exclusive staging lock.
    let input_mode = match (args[4].as_str(), args.len()) {
        ("--stdin-token", 5) => {
            if io::stdin().is_terminal() { return Err("use a private noninteractive stdin stream; do not type a token in the terminal"); }
            None
        }
        ("--auth-dir", 6) => {
            let dir=Path::new(&args[5]);
            if !dir.is_absolute() || dir.starts_with(state) || state.starts_with(dir) {
                return Err("auth and fixture state require separate absolute directories");
            }
            Some(dir)
        }
        _ => return Err("choose exactly one token input source"),
    };
    let mut worker = if args[0] == "init" {
        StagingWorker::create(state,config)
    } else { StagingWorker::reopen(state,config) }.map_err(stage_error)?;
    let token = if let Some(auth_dir) = input_mode {
        let mut provider = AuthProvider::open(auth_dir, GoogleRefresh::default())
            .map_err(|_| "separate staging OAuth storage invalid or missing")?;
        provider.access_token().map_err(|_| "staging OAuth token unavailable or consent required")?.to_owned()
    } else {
        let mut token=String::new();
        io::stdin().take(8194).read_to_string(&mut token).map_err(|_| "could not read private token input")?;
        if token.len() > 8193 { return Err("token input exceeds byte limit"); }
        if token.ends_with('\n') { token.pop(); }
        if token.is_empty() || token.len() > 8192 || !token.bytes().all(|b|(33..127).contains(&b)) {
            return Err("invalid token input");
        }
        token
    };
    let mut transport=GoogleDocsTransport::new(&expected,target,token)
        .map_err(|_| "staging transport configuration rejected")?;
    let report=worker.cycle(&mut transport).map_err(stage_error)?;
    println!("staging fixture cycle: admitted={} duplicates={} interrupted={} executed={} receipts_confirmed={} peak_active={}",
        report.admitted, report.duplicates, report.interrupted, report.executed, report.receipts_confirmed, report.peak_active_fixtures);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run() -> Result<(), &'static str> { Err("staging worker requires Linux") }

fn main() {
    if let Err(message)=run() {
        eprintln!("staging worker stopped: {message}");
        std::process::exit(1);
    }
}
