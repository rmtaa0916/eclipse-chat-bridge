//! Interactive consent must be run locally by the owner. No credentials logged.
#[cfg(target_os = "linux")]
fn run() -> Result<(), &'static str> {
    use eclipse_bridge_rust_experiment::auth_bootstrap::ConsentSession;
    use std::{io::{self, IsTerminal, Write}, path::Path, time::Duration};
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err("run in your own local terminal, not a logged remote bridge command");
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 1 { return Err("usage: stage_consent ABS_PRIVATE_RUST_STAGE_AUTH_DIR"); }
    let dir = Path::new(&args[0]);
    let flow = ConsentSession::begin(dir).map_err(|_| "staging credentials not prepared or consent already exists")?;
    println!("Open the following URL in the browser on this same device. Do not share or record it.\n{}", flow.consent_url());
    io::stdout().flush().map_err(|_| "could not display private consent link")?;
    flow.complete(Duration::from_secs(300)).map_err(|_| "consent not completed; no credentials printed")?;
    println!("Staging consent saved locally.");
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn run() -> Result<(), &'static str> { Err("staging consent requires Linux") }
fn main() {
    if let Err(e) = run() { eprintln!("{e}"); std::process::exit(1); }
}
