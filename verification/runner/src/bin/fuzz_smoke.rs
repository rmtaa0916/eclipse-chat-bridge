//! Bounded cargo-fuzz smoke run. The source corpus is never modified.
//! Run from the isolated checkout root after installing cargo-fuzz and the
//! pinned nightly. No live Bridge data or authentication is used.
mod support;
use sha2::{Digest, Sha256};
use std::{env, fs, io::{self, Read}, path::Path, process::{Command, ExitCode, Stdio}};
use support::{err, monitor, require, Temp};
const NIGHTLY: &str = "+nightly-2026-12-20";
fn hash(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
fn run() -> io::Result<u8> {
    support::install_cancellation();
    let root = support::root()?;
    let seconds = match env::var("FUZZ_SECONDS").unwrap_or_else(|_| "60".into()).as_str() {
        "60" => "60",
        "120" => "120",
        _ => return Err(err("invalid bounded fuzz duration (60 or 120 seconds)")),
    };
    let work = Temp::new("eclipse-fuzz")?;
    let corpus = work.path().join("corpus");
    let crash = work.path().join("crash");
    fs::create_dir(&corpus)?;
    fs::create_dir(&crash)?;
    let mut count = 0usize;
    for entry in fs::read_dir(root.join("verification/fuzz/corpus/protocol"))? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("seed-") || !entry.file_type()?.is_file() { continue; }
        if entry.metadata()?.len() > 4096 || count >= 32 { return Err(err("seed corpus exceeds bounded input policy")); }
        fs::copy(entry.path(), corpus.join(name))?;
        count += 1;
    }
    if count == 0 { return Err(err("no approved source seeds")); }
    let lock_path = root.join("verification/fuzz/Cargo.lock");
    let lock = hash(&lock_path)?;
    let meta = require(Command::new("cargo").current_dir(&root)
        .args([NIGHTLY, "metadata", "--locked", "--manifest-path", "verification/fuzz/Cargo.toml", "--format-version", "1"])
        .stdout(Stdio::null()), 90, "locked fuzz metadata");
    if hash(&lock_path)? != lock { return Err(err("fuzz lock changed during metadata")); }
    meta?;
    let fuzz_result = monitor(Command::new("cargo").current_dir(&root)
        .env("CARGO_NET_OFFLINE", "true")
        .args([NIGHTLY, "fuzz", "run", "--fuzz-dir", "verification/fuzz", "protocol"])
        .arg(&corpus).arg("--")
        .arg(format!("-max_total_time={seconds}"))
        .args(["-max_len=4096", "-rss_limit_mb=1024", "-timeout=3", "-jobs=1", "-workers=1", "-print_final_stats=1"])
        .arg(format!("-artifact_prefix={}/", crash.display())), 420);
    // Check locked dependencies after all attempts, including failures.
    if hash(&lock_path)? != lock { return Err(err("fuzz lock changed during execution")); }
    let failed = fuzz_result.as_ref().map(|s| !s.success()).unwrap_or(true);
    if failed {
        let output = root.join("verification/fuzz/artifacts/protocol");
        fs::create_dir_all(&output)?;
        if output.symlink_metadata()?.file_type().is_symlink() { return Err(err("refusing symlink artifact directory")); }
        // Keep at most four small counterexamples; never copy a symlink.
        let mut copied = 0;
        for entry in fs::read_dir(&crash)? {
            let entry = entry?;
            if copied == 4 { break; }
            if !entry.file_type()?.is_file() || entry.metadata()?.len() > 8192 { continue; }
            let dest = output.join(entry.file_name());
            if dest.exists() || dest.symlink_metadata().is_ok() { continue; }
            fs::copy(entry.path(), dest)?;
            copied += 1;
        }
    }
    let status = fuzz_result?;
    Ok(if status.success() { 0 } else { 1 })
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => { eprintln!("fuzz smoke: {e}"); ExitCode::from(2) }
    }
}
