//! Private support for verification-only native helper binaries.
use std::{env, fs, io, os::unix::fs::DirBuilderExt, os::unix::process::CommandExt,
    path::{Path, PathBuf}, process::{Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

static NEXT: AtomicU64 = AtomicU64::new(0);
static CANCELLED: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) { CANCELLED.store(true, Ordering::Relaxed); }
pub fn install_cancellation() {
    // SAFETY: handlers set only a lock-free AtomicBool and return.
    unsafe {
        libc::signal(libc::SIGTERM, stop as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as libc::sighandler_t);
    }
}
pub fn err(msg: impl Into<String>) -> io::Error { io::Error::other(msg.into()) }
pub struct Temp(PathBuf, bool);
impl Temp {
    pub fn new(prefix: &str) -> io::Result<Self> {
        let ticks = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| err("clock invalid"))?.as_nanos();
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = env::temp_dir().canonicalize()?.join(format!("{prefix}-{}-{ticks}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(Self(p, false))
    }
    pub fn path(&self) -> &Path { &self.0 }
    pub fn retain(&mut self) { self.1 = true; }
}
impl Drop for Temp {
    fn drop(&mut self) { if !self.1 { let _ = fs::remove_dir_all(&self.0); } }
}
pub fn root() -> io::Result<PathBuf> {
    // The caller intentionally chooses an isolated checkout as current directory.
    let p = env::current_dir()?.canonicalize()?;
    if !p.join("rust-experiment/Cargo.toml").is_file() || !p.join("verification/policy.json").is_file() {
        return Err(err("run from the Eclipse checkout root"));
    }
    Ok(p)
}
pub fn monitor(command: &mut Command, seconds: u64) -> io::Result<ExitStatus> {
    monitor_inner(command, seconds, true)
}
// Cleanup is allowed after cancellation, but is still strictly time bounded.
pub fn cleanup_command(command: &mut Command, seconds: u64) -> io::Result<ExitStatus> {
    monitor_inner(command, seconds, false)
}
fn monitor_inner(command: &mut Command, seconds: u64, honor_cancel: bool) -> io::Result<ExitStatus> {
    if honor_cancel && CANCELLED.load(Ordering::Relaxed) { return Err(err("verification cancelled")); }
    // Own only the subprocess tree created by this helper. Do not signal any
    // existing Bridge process. Inherit the parent resource limits.
    command.stdin(Stdio::null()).process_group(0);
    let mut child = command.spawn()?;
    let group = -(child.id() as libc::pid_t);
    let start = Instant::now();
    loop {
        if (honor_cancel && CANCELLED.load(Ordering::Relaxed)) || start.elapsed() >= Duration::from_secs(seconds) {
            // SAFETY: group belongs to this child, established by process_group.
            unsafe { libc::kill(group, libc::SIGTERM); }
            thread::sleep(Duration::from_millis(100));
            unsafe { libc::kill(group, libc::SIGKILL); }
            let _ = child.wait();
            return Err(err(if CANCELLED.load(Ordering::Relaxed) { "verification cancelled" } else { "verification timed out" }));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // Descendant processes in our group may survive a returned
                // driver; terminate only the dedicated group.
                unsafe { libc::kill(group, libc::SIGKILL); }
                return Ok(status);
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                unsafe { libc::kill(group, libc::SIGKILL); }
                let _ = child.wait();
                return Err(e);
            }
        }
    }
}
pub fn require(command: &mut Command, seconds: u64, label: &str) -> io::Result<()> {
    let status = monitor(command, seconds)?;
    if status.success() { Ok(()) } else { Err(err(format!("{label} failed: {status}"))) }
}
