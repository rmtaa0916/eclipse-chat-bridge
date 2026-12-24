//! Compare equivalent baseline and candidate build/warm runs on one isolated
//! checkout and one shared Cargo target. No production data or deployment.
mod support;
use serde_json::{json, Value};
use std::{collections::HashSet, env, fs, io::{self, Write}, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf}, process::{Command, ExitCode, Stdio}};
use support::{cleanup_command, err, require, Temp};
const BASE: &str = "db74b26e92c8ab7692275b8309784e47e0e24aae";
const MAX_ROW: u64 = 1024 * 1024;
fn absolute(path: PathBuf, root: &Path) -> PathBuf { if path.is_absolute() {path} else {root.join(path)} }
// Apparent on-disk bytes, as opposed to allocated blocks; count hardlinks once
// and never follow symlinks, so both baseline and candidate use the same rule.
fn target_bytes(path: &Path) -> io::Result<u64> {
    if !path.exists() { return Ok(0); }
    let mut n = 0u64;
    let mut stack = vec![path.to_owned()];
    let mut linked = HashSet::new();
    while let Some(p) = stack.pop() {
        let m = fs::symlink_metadata(&p)?;
        if !m.is_dir() && m.nlink() > 1 && !linked.insert((m.dev(), m.ino())) { continue; }
        n = n.checked_add(m.len()).ok_or_else(|| err("target size overflow"))?;
        if m.is_dir() {
            for e in fs::read_dir(p)? { stack.push(e?.path()); }
        }
    }
    Ok(n)
}
fn counts(log: &str) -> (u64,u64) {
    fn number_before(part: &str, word: &str) -> Option<u64> {
        let mut words = part.split_whitespace().rev();
        if words.next()? != word { return None; }
        words.next()?.parse().ok()
    }
    let mut totals = (0u64,0u64);
    for line in log.lines() {
        if let Some(rest) = line.strip_prefix("test result: ") {
            let mut parts = rest.split(';');
            if let (Some(p),Some(f)) = (parts.next(),parts.next()) {
                if let (Some(p),Some(f)) = (number_before(p, "passed"),number_before(f,"failed")) {
                    totals.0 += p;
                    totals.1 += f;
                }
            }
        }
    }
    totals
}
fn run_one(verify: &Path, label: &str, cwd: &Path, report: &Path, temp: &Path,
    target: &Path, compile_only: bool) -> io::Result<Value> {
    let mut argv = vec!["cargo","test","--locked","--manifest-path","rust-experiment/Cargo.toml"];
    if compile_only { argv.push("--no-run"); }
    let check = json!({
        "id":label,"argv":argv,"kind":"regression-tests","component":"bridge",
        "invariant":"controlled baseline measurement","timeout_s":600,
        "memory_mb":4096,"required":true
    });
    let row_path = temp.join(format!("{label}.json"));
    let output = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&row_path)?;
    require(Command::new(verify).arg("_execute").arg(check.to_string()).arg(cwd).arg(report)
        .current_dir(cwd).env("CARGO_TARGET_DIR",target).stdout(Stdio::from(output)),650,label)?;
    if fs::metadata(&row_path)?.len() > MAX_ROW { return Err(err("verification metric exceeds row bound")); }
    let mut row: Value = serde_json::from_slice(&fs::read(&row_path)?).map_err(|e| err(e.to_string()))?;
    let log_name = row.get("log").and_then(Value::as_str).ok_or_else(|| err("missing verification log"))?;
    let expected = format!("{label}.log");
    if log_name != expected { return Err(err("unexpected verification log path")); }
    let log_path = report.join(log_name);
    if fs::metadata(&log_path)?.len() > MAX_ROW { return Err(err("verification log exceeds row bound")); }
    let (passed,failed) = counts(&fs::read_to_string(log_path)?);
    let counts_complete = !compile_only && !row.get("truncated").and_then(Value::as_bool).unwrap_or(true);
    row["test_count"] = json!(passed);
    row["failure_count"] = json!(failed);
    row["test_count_complete"] = json!(counts_complete);
    row["phase"] = json!(if compile_only {"compile-only"} else {"warm-tests"});
    row["target_bytes"] = json!(target_bytes(target)?);
    println!("TRIAL_METRIC {row}");
    if row.get("status").and_then(Value::as_str) != Some("passed") {
        return Err(err(format!("{label} failed; see bounded log")));
    }
    if !compile_only && counts_complete && passed == 0 { return Err(err("warm test command matched zero tests")); }
    Ok(row)
}
fn run() -> io::Result<()> {
    support::install_cancellation();
    let root = support::root()?;
    let mut temp = Temp::new("eclipse-baseline")?;
    let base = temp.path().join("checkout");
    let report = absolute(env::var_os("VERIFICATION_MEASURE_DIR").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".verification-runs/trial-baseline")), &root);
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&report)?;
    let report = report.canonicalize()?;
    let target = absolute(env::var_os("CARGO_TARGET_DIR").map(PathBuf::from)
        .ok_or_else(|| err("set CARGO_TARGET_DIR to the shared isolated build cache"))?, &root);
    let verify = env::current_exe()?.with_file_name("verify");
    if !verify.is_file() { return Err(err("build the sibling verify binary before measuring")); }
    let added = require(Command::new("git").current_dir(&root).args(["worktree","add","--detach"]).arg(&base).arg(BASE),30,"baseline checkout");
    if added.is_err() && !base.exists() { return added; }
    let measured = added.and_then(|_| {
        let mut rows = Vec::with_capacity(4);
        // Warm tests immediately follow their own build; do not compare a cold
        // candidate build+tests against already compiled baseline tests.
        for (label, cwd, compile_only) in [
            ("baseline-build", base.as_path(), true),
            ("baseline-warm-tests", base.as_path(), false),
            ("candidate-build", root.as_path(), true),
            ("candidate-warm-tests", root.as_path(), false),
        ] {
            rows.push(run_one(&verify,label,cwd,&report,temp.path(),&target,compile_only)?);
        }
        let mut output = serde_json::to_vec_pretty(&rows).map_err(|e| err(e.to_string()))?;
        output.push(b'\n');
        let scratch = report.join(format!(".comparison-{}.tmp",std::process::id()));
        let write = (|| {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&scratch)?;
            f.write_all(&output)?;
            f.sync_all()?;
            fs::rename(&scratch,report.join("comparison.json"))
        })();
        if write.is_err() { let _ = fs::remove_file(&scratch); }
        write
    });
    // Clean only this generated worktree, even when the checks fail or are
    // cancelled; do not prune unrelated worktrees.
    match cleanup_command(Command::new("git").current_dir(&root).args(["worktree","remove","--force"]).arg(&base),30) {
        Ok(status) if status.success() => measured,
        result => {
            temp.retain(); // leave the exact path if Git bookkeeping needs repair
            Err(err(format!("baseline cleanup failed: {result:?}; retained {}",base.display())))
        }
    }
}
fn main() -> ExitCode {
    match run() { Ok(()) => ExitCode::SUCCESS, Err(e) => { eprintln!("trial measurement: {e}"); ExitCode::from(2) } }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_read_harness_summaries_only() {
        assert_eq!(counts("noise\ntest result: ok. 3 passed; 0 failed; 0 ignored\ntest result: FAILED. 10 passed; 2 failed; 0 ignored\n"),(13,2));
        assert_eq!(counts("no summary"),(0,0));
    }
}
