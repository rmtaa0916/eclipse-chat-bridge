//! Linux-only, offline fixture runner. Not an authorization boundary for arbitrary
//! commands: the only accepted programs below are compile-time synthetic fixtures.
//!
//! Python reference: watch.py at 7307246 uses a shell, inherited environment,
//! 1..=120 second timeout, combined raw output file (0600), a polled 1 MB limit,
//! and a 24 KB returned prefix. It SIGKILLs its process group and reaps the child.
//! checked_path canonicalizes under /root/projects and excludes credential names;
//! the watcher asks for explicit approval in confirm mode. This experiment does
//! not interpret any request, invoke device APIs, or replace those safeguards.

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_RETAINED: usize = 24_000;
const MAX_GENERATED: usize = 1_000_000;
const MAX_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug)]
pub enum Fixture {
    Success,
    Nonzero,
    OutputFlood,
    Timeout,
    Environment,
    Cwd,
}

impl Fixture {
    fn script(self) -> &'static str {
        match self {
            Self::Success => "printf fixture-ok",
            Self::Nonzero => "printf fixture-error >&2; exit 3",
            Self::OutputFlood => "while :; do printf '0123456789012345678901234567890123456789'; done",
            Self::Timeout => "/bin/sleep 60",
            Self::Environment => "printf '%s|%s|%s|%s' \"${HOME-unset}\" \"${GOOGLE_APPLICATION_CREDENTIALS-unset}\" \"${ECLIPSE_BRIDGE_PRIVATE_CONFIG-unset}\" \"${PATH-unset}\"",
            Self::Cwd => "pwd -P",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RunLimits {
    pub timeout: Duration,
    pub retained_bytes: usize,
    pub generated_bytes: usize,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            retained_bytes: MAX_RETAINED,
            generated_bytes: MAX_GENERATED,
        }
    }
}

impl RunLimits {
    fn validate(self) -> io::Result<()> {
        if self.timeout.is_zero()
            || self.timeout > MAX_TIMEOUT
            || self.retained_bytes == 0
            || self.retained_bytes > MAX_RETAINED
            || self.generated_bytes == 0
            || self.generated_bytes > MAX_GENERATED
            || self.retained_bytes > self.generated_bytes
        {
            return Err(invalid("fixture limits are outside the permitted bounds"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Completed,
    Timeout,
    OutputLimit,
}

#[derive(Debug)]
pub struct RunResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: StopReason,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    /// Bytes actually drained. A pipe buffer may make this exceed the hard
    /// stopping threshold; no raw output file is written.
    pub generated_bytes: usize,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn forbidden(part: &std::ffi::OsStr) -> bool {
    let part = part.to_string_lossy();
    matches!(
        part.as_ref(),
        "token.json" | "credentials.json" | ".env" | ".npmrc" | ".pypirc"
            | "id_rsa" | "id_ed25519" | ".ssh" | ".config"
    ) || part.starts_with(".env.")
}

// Refuse symlinks anywhere in the absolute path, not just the final directory.
fn checked_absolute_dir(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(invalid("test root must be absolute"));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Normal(part) if !forbidden(part) => current.push(part),
            _ => return Err(invalid("unsafe path component")),
        }
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(invalid("fixture directories must not be symlinks"));
        }
    }
    Ok(())
}

/// Capability for a fresh, private test directory. Deliberately cannot be
/// constructed from an existing production project or existing state directory.
/// This is not a hostile multi-user filesystem sandbox; caller must control
/// the parent directory and prevent concurrent rename/mount attacks.
pub struct FixtureRoot {
    root: PathBuf,
}

impl FixtureRoot {
    pub fn create(path: &Path) -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            return Err(io::Error::new(io::ErrorKind::Unsupported, "Linux fixture runner only"));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::DirBuilderExt;
            let parent = path.parent().ok_or_else(|| invalid("test root missing parent"))?;
            checked_absolute_dir(parent)?;
            let name = path.file_name().ok_or_else(|| invalid("test root missing name"))?;
            if forbidden(name) || !matches!(path.components().next_back(), Some(Component::Normal(_))) {
                return Err(invalid("invalid fixture root"));
            }
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).create(path)?;
            checked_absolute_dir(path)?;
            Ok(Self { root: path.to_path_buf() })
        }
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    fn checked_cwd(&self, relative: &Path) -> io::Result<PathBuf> {
        checked_absolute_dir(&self.root)?;
        let mut cwd = self.root.clone();
        for part in relative.components() {
            match part {
                Component::CurDir => continue,
                Component::Normal(component) if !forbidden(component) => cwd.push(component),
                _ => return Err(invalid("working directory escapes fixture root")),
            }
            let metadata = fs::symlink_metadata(&cwd)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(invalid("working directory is not a safe directory"));
            }
        }
        if !cwd.canonicalize()?.starts_with(self.root.canonicalize()?) {
            return Err(invalid("working directory escapes fixture root"));
        }
        Ok(cwd)
    }

    pub fn run_fixture(
        &self,
        relative_cwd: &Path,
        fixture: Fixture,
        limits: RunLimits,
    ) -> io::Result<RunResult> {
        limits.validate()?;
        let cwd = self.checked_cwd(relative_cwd)?;
        #[cfg(target_os = "linux")]
        {
            run_linux_fixture(&cwd, fixture, limits)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cwd, fixture);
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux fixture runner only"))
        }
    }
}

#[cfg(target_os = "linux")]
fn drain<R: Read>(mut stream: R, count: Arc<AtomicUsize>, keep: usize, hard: usize) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // Claim disjoint positions in a single combined byte budget, independent
        // of which concurrently drained pipe reported first.
        let offset = count.fetch_add(n, Ordering::Relaxed);
        let retained = keep.saturating_sub(offset).min(n);
        output.extend_from_slice(&buf[..retained]);
        if offset.saturating_add(n) > hard {
            break; // Drop the pipe; no unbounded draining before the watchdog.
        }
    }
    Ok(output)
}

#[cfg(target_os = "linux")]
fn kill_group(pid: u32) -> io::Result<()> {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let pid = i32::try_from(pid).map_err(|_| invalid("PID too large"))?;
    // New process group guaranteed by CommandExt::process_group(0). Negative PID
    // addresses only this group. SIGKILL = 9 and ESRCH = 3 on Linux.
    let rc = unsafe { kill(-pid, 9) };
    if rc == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(3) {
        return Ok(());
    }
    Err(e)
}

#[cfg(target_os = "linux")]
fn run_linux_fixture(cwd: &Path, fixture: Fixture, limits: RunLimits) -> io::Result<RunResult> {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(fixture.script())
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn()?;
    let started = Instant::now();
    let count = Arc::new(AtomicUsize::new(0));
    let stdout = child.stdout.take().expect("stdout configured as pipe");
    let stderr = child.stderr.take().expect("stderr configured as pipe");
    let out_count = Arc::clone(&count);
    let err_count = Arc::clone(&count);
    let keep = limits.retained_bytes;
    let hard = limits.generated_bytes;
    let (status, mut reason, stdout, stderr) = thread::scope(|scope| -> io::Result<_> {
        let out_thread = scope.spawn(move || drain(stdout, out_count, keep, hard));
        let err_thread = scope.spawn(move || drain(stderr, err_count, keep, hard));

        let watched = loop {
            // Evaluate stop conditions before try_wait() reaps the PID. We
            // deliberately do not signal a previously reaped/reused PID.
            let stop = if count.load(Ordering::Relaxed) > limits.generated_bytes {
                Some(StopReason::OutputLimit)
            } else if started.elapsed() >= limits.timeout {
                Some(StopReason::Timeout)
            } else {
                None
            };
            if let Some(reason) = stop {
                let killed = kill_group(child.id());
                if killed.is_err() {
                    let _ = child.kill();
                }
                let status = child.wait();
                break killed.and(status).map(|status| (status, reason));
            }
            match child.try_wait() {
                Ok(Some(status)) => break Ok((status, StopReason::Completed)),
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(error) => {
                    let _ = kill_group(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(error);
                }
            }
        };
        // Success and failure fixtures have no detached children. Timeout's
        // sleep remains in the same process group; SIGKILL closes its pipes.
        let stdout = out_thread.join().map_err(|_| io::Error::other("stdout reader panicked"))??;
        let stderr = err_thread.join().map_err(|_| io::Error::other("stderr reader panicked"))??;
        let (status, reason) = watched?;
        Ok((status, reason, stdout, stderr))
    })?;

    let generated_bytes = count.load(Ordering::Relaxed);
    if generated_bytes > limits.generated_bytes {
        reason = StopReason::OutputLimit;
    }
    Ok(RunResult {
        exit_code: status.code(),
        signal: status.signal(),
        reason,
        stdout,
        stderr,
        truncated: generated_bytes > limits.retained_bytes,
        generated_bytes,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::AtomicUsize;

    static SERIAL: AtomicUsize = AtomicUsize::new(0);

    struct TestRoot(FixtureRoot);
    impl TestRoot {
        fn new() -> Self {
            let id = SERIAL.fetch_add(1, Ordering::Relaxed);
            let identity = format!("rust-bridge-fixture-{}-{}", std::process::id(), id);
            let parent = std::env::temp_dir().canonicalize().unwrap();
            Self(FixtureRoot::create(&parent.join(identity)).unwrap())
        }
    }
    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.path());
        }
    }
    fn run(root: &TestRoot, fixture: Fixture, limits: RunLimits) -> RunResult {
        root.0.run_fixture(Path::new("."), fixture, limits).unwrap()
    }

    #[test]
    fn nonzero_reports_output_and_exit() {
        let root = TestRoot::new();
        let result = run(&root, Fixture::Nonzero, RunLimits::default());
        assert_eq!(result.exit_code, Some(3));
        assert_eq!(result.stderr, b"fixture-error");
        assert_eq!(result.reason, StopReason::Completed);
        assert!(!result.truncated);
    }

    #[test]
    fn timeout_reaps_process_group() {
        let root = TestRoot::new();
        let start = Instant::now();
        let result = run(&root, Fixture::Timeout, RunLimits {
            timeout: Duration::from_millis(75), ..Default::default()
        });
        assert_eq!(result.reason, StopReason::Timeout);
        assert_eq!(result.signal, Some(9));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn output_is_bounded_and_stops_flood() {
        let root = TestRoot::new();
        let result = run(&root, Fixture::OutputFlood, RunLimits {
            timeout: Duration::from_secs(2), retained_bytes: 31, generated_bytes: 1024,
        });
        assert_eq!(result.reason, StopReason::OutputLimit);
        assert_eq!(result.stdout.len() + result.stderr.len(), 31);
        assert!(result.truncated);
        assert!(result.generated_bytes <= 1024 + 8192);
    }

    #[test]
    fn cwd_root_can_host_private_subdirectory_but_rejects_escape() {
        let root = TestRoot::new();
        let sub = root.0.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let result = root.0.run_fixture(Path::new("sub"), Fixture::Cwd, RunLimits::default()).unwrap();
        assert_eq!(String::from_utf8(result.stdout).unwrap().trim(), sub.to_string_lossy());
        assert_eq!(fs::metadata(root.0.path()).unwrap().permissions().mode() & 0o777, 0o700);
        for reject in [Path::new("../"), Path::new("/tmp"), Path::new("sub/..")] {
            assert!(root.0.run_fixture(reject, Fixture::Success, RunLimits::default()).is_err());
        }
        fs::create_dir(root.0.path().join(".env")).unwrap();
        assert!(root.0.run_fixture(Path::new(".env"), Fixture::Success, RunLimits::default()).is_err());
        symlink(&sub, root.0.path().join("link")).unwrap();
        assert!(root.0.run_fixture(Path::new("link"), Fixture::Success, RunLimits::default()).is_err());
        assert!(FixtureRoot::create(root.0.path()).is_err());
    }

    #[test]
    fn child_environment_has_no_inherited_credentials() {
        // Re-execute only this specific test with known synthetic secrets in
        // its environment. This avoids modifying the global test process env.
        if std::env::var_os("RUST_BRIDGE_ENV_TEST_CHILD").is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &format!("{}::child_environment_has_no_inherited_credentials", module_path!().split_once("::").unwrap().1)])
                .env("RUST_BRIDGE_ENV_TEST_CHILD", "1")
                .env("HOME", "synthetic-test-home")
                .env("GOOGLE_APPLICATION_CREDENTIALS", "synthetic-credentials")
                .env("ECLIPSE_BRIDGE_PRIVATE_CONFIG", "synthetic-config")
                .env("PATH", "synthetic-path")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let root = TestRoot::new();
        let result = run(&root, Fixture::Environment, RunLimits::default());
        assert_eq!(result.stdout, b"unset|unset|unset|");
    }

    #[test]
    fn invalid_limits_rejected() {
        let root = TestRoot::new();
        assert!(root.0.run_fixture(Path::new("."), Fixture::Success, RunLimits {
            timeout: Duration::from_secs(121), ..Default::default()
        }).is_err());
    }
}
