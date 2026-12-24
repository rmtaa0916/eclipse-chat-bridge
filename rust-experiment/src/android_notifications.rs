//! Best-effort, nonblocking Android-native status notifications. No request data.
use std::{
    fs, io, path::{Path, PathBuf}, process::{Command, Stdio},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    sync::{atomic::{AtomicBool, Ordering}, mpsc::{self, Receiver, SyncSender, TrySendError}, Arc, Mutex},
    thread, time::{Duration, Instant},
};

pub const TOAST_PATH: &str = "/data/data/com.termux/files/usr/bin/termux-toast";
pub const NOTIFICATION_PATH: &str = "/data/data/com.termux/files/usr/bin/termux-notification";
const THROTTLE: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(3);
const QUEUE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Received, Completed, Failed }
impl Event {
    fn index(self) -> usize {
        match self { Self::Received => 0, Self::Completed => 1, Self::Failed => 2 }
    }
    fn message(self) -> &'static str {
        match self { Self::Received => "Bridge: Request received", Self::Completed => "Bridge: Task completed", Self::Failed => "Bridge: Task needs attention" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submit { Queued, Throttled, Busy, Unavailable }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperResult { NotConfigured, Accepted, Unavailable, Failed, TimedOut }
/// Accepted means only that the helper returned exit status zero. Android
/// can suppress notifications, especially background toasts. Never implies
/// user-visible display, receipt synchronization, or task success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub event: Event,
    pub toast: HelperResult,
    pub notification: HelperResult,
}

#[derive(Debug, Clone)]
pub struct NativeConfig {
    toast: Option<PathBuf>,
    notification: Option<PathBuf>,
}
impl NativeConfig {
    /// No caller-selected commands, PATH lookup, shell, arguments, or payload.
    /// Supplying a helper path is explicit operator opt-in; no helper is installed.
    pub fn reviewed(toast: Option<&Path>, notification: Option<&Path>) -> io::Result<Self> {
        fn select(path: Option<&Path>, expected: &str) -> io::Result<Option<PathBuf>> {
            match path {
                None => Ok(None),
                Some(p) if p.as_os_str() == Path::new(expected).as_os_str() => Ok(Some(p.to_owned())),
                Some(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "unreviewed notification helper")),
            }
        }
        let toast = select(toast, TOAST_PATH)?;
        let notification = select(notification, NOTIFICATION_PATH)?;
        if toast.is_none() && notification.is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no reviewed notification helper"));
        }
        Ok(Self { toast, notification })
    }
}

trait Backend: Send + 'static {
    fn show(&mut self, event: Event) -> Outcome;
}

struct NativeBackend(NativeConfig);
impl Backend for NativeBackend {
    fn show(&mut self, event: Event) -> Outcome {
        let toast_args = ["-s", "-g", "top", event.message()];
        let notification_args = ["--id", "eclipse-rust-bridge-status", "-t", "Bridge", "-c", event.message(), "--priority", "default"];
        // A zero exit from toast does not prove it displayed in background.
        // If a reviewed system notification helper is also configured, post
        // one replaceable status notification as fallback, even on toast exit 0.
        // No request-specific IDs, sticky notifications, alarm or wake options.
        let toast = invoke(self.0.toast.as_deref(), &toast_args);
        let notification = invoke(self.0.notification.as_deref(), &notification_args);
        Outcome { event, toast, notification }
    }
}

// Android app_process needs the OS bootstrap classpaths and system roots.
// Read only these named variables, never enumerate or copy the parent environment.
const ANDROID_ENV: [&str; 8] = [
    "EXTERNAL_STORAGE", "DEX2OATBOOTCLASSPATH", "ANDROID_DATA",
    "ANDROID_I18N_ROOT", "ANDROID_ROOT", "BOOTCLASSPATH",
    "ANDROID_TZDATA_ROOT", "ANDROID_ART_ROOT",
];

fn clean_absolute_path(value: &str) -> bool {
    value.len() <= 1024 && value.starts_with('/') && !value.contains("..")
        && value[1..].split('/').all(|component| !component.is_empty()
            && component != "."
            && component.bytes().all(|c| c.is_ascii_alphanumeric()
                || matches!(c, b'.' | b'_' | b'-' | b'+' | b'@')))
}

fn system_jar(value: &str) -> bool {
    clean_absolute_path(value) && value.ends_with(".jar")
        && ["/system/", "/system_ext/", "/product/", "/apex/"]
            .iter().any(|prefix| value.starts_with(prefix))
}

fn android_env_value_allowed(key: &str, value: &str) -> bool {
    match key {
        "BOOTCLASSPATH" | "DEX2OATBOOTCLASSPATH" => {
            !value.is_empty() && value.len() <= 32768
                && value.split(':').count() <= 256 && value.split(':').all(system_jar)
        }
        "EXTERNAL_STORAGE" => {
            value == "/sdcard" || value.strip_prefix("/storage/emulated/")
                .is_some_and(|id| !id.is_empty() && id.len() <= 10 && id.bytes().all(|c| c.is_ascii_digit()))
        }
        "ANDROID_DATA" => value == "/data",
        "ANDROID_ROOT" => value == "/system",
        "ANDROID_I18N_ROOT" => matches!(value, "/apex/com.android.i18n" | "/system"),
        "ANDROID_TZDATA_ROOT" => matches!(value, "/apex/com.android.tzdata" | "/system"),
        "ANDROID_ART_ROOT" => matches!(value, "/apex/com.android.art" | "/system"),
        _ => false,
    }
}

fn apply_android_runtime_env(cmd: &mut Command) {
    for key in ANDROID_ENV {
        if let Ok(value) = std::env::var(key) {
            if android_env_value_allowed(key, &value) { cmd.env(key, value); }
        }
    }
}

fn invoke(path: Option<&Path>, args: &[&str]) -> HelperResult {
    invoke_with_timeout(path, args, TIMEOUT)
}

fn invoke_with_timeout(path: Option<&Path>, args: &[&str], timeout: Duration) -> HelperResult {
    let Some(path) = path else { return HelperResult::NotConfigured; };
    let Ok(meta) = fs::metadata(path) else { return HelperResult::Unavailable; };
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return HelperResult::Unavailable;
    }
    let mut cmd = Command::new(path);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/data/data/com.termux/files/usr/bin:/system/bin")
        .env("PREFIX", "/data/data/com.termux/files/usr")
        .env("HOME", "/data/data/com.termux/files/home")
        .env("TMPDIR", "/data/data/com.termux/files/usr/tmp")
        .process_group(0);
    apply_android_runtime_env(&mut cmd);
    let Ok(mut child) = cmd.spawn() else { return HelperResult::Unavailable; };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return if status.success() { HelperResult::Accepted } else { HelperResult::Failed },
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(25)),
            other => {
                // Only the new isolated group created by this adapter, not Bridge.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL); }
                let _ = child.kill();
                let _ = child.wait();
                return if matches!(other, Ok(None)) { HelperResult::TimedOut } else { HelperResult::Failed };
            }
        }
    }
}

pub struct Notifier {
    tx: Option<SyncSender<Event>>,
    worker: Option<thread::JoinHandle<()>>,
    outcomes: Mutex<Receiver<Outcome>>,
    last: Mutex<[Option<Instant>; 3]>,
    stop: Arc<AtomicBool>,
}
impl Notifier {
    pub fn native(config: NativeConfig) -> io::Result<Self> { Self::start(NativeBackend(config)) }
    fn start(mut backend: impl Backend) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (result_tx, result_rx) = mpsc::sync_channel(QUEUE * 2);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new().name("bridge-native-notify".into()).spawn(move || {
            while let Ok(event) = rx.recv() {
                if worker_stop.load(Ordering::Acquire) { break; }
                let outcome = backend.show(event);
                let _ = result_tx.try_send(outcome);
            }
        })?;
        Ok(Self { tx: Some(tx), worker: Some(worker), outcomes: Mutex::new(result_rx), last: Mutex::new([None; 3]), stop })
    }
    /// Never wait for a helper or channel capacity. Notifications are optional:
    /// a dropped/throttled event must not alter job or receipt state.
    pub fn submit(&self, event: Event) -> Submit {
        if self.stop.load(Ordering::Acquire) { return Submit::Unavailable; }
        let Ok(mut last) = self.last.try_lock() else { return Submit::Busy; };
        let now = Instant::now();
        let entry = &mut last[event.index()];
        if entry.is_some_and(|x| now.saturating_duration_since(x) < THROTTLE) { return Submit::Throttled; }
        let Some(tx) = &self.tx else { return Submit::Unavailable; };
        match tx.try_send(event) {
            Ok(()) => { *entry = Some(now); Submit::Queued }
            Err(TrySendError::Full(_)) => Submit::Busy,
            Err(TrySendError::Disconnected(_)) => Submit::Unavailable,
        }
    }
    /// Drain previously queued notifications before process exit. With the
    /// native backend, at most four events (one active, three queued), each
    /// bounded to two three-second helpers. Never wait for outcomes capacity.
    pub fn shutdown(mut self) -> Vec<Outcome> {
        self.tx.take();
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
        let mut out = Vec::new();
        while let Some(value) = self.try_outcome() { out.push(value); }
        out
    }
    pub fn try_outcome(&self) -> Option<Outcome> {
        self.outcomes.try_lock().ok()?.try_recv().ok()
    }
}
impl Drop for Notifier {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.tx.take();
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(Arc<Mutex<Vec<Event>>>);
    impl Backend for Fake {
        fn show(&mut self, event: Event) -> Outcome {
            self.0.lock().unwrap().push(event);
            Outcome { event, toast: HelperResult::Failed, notification: HelperResult::Accepted }
        }
    }
    fn outcomes(n: &Notifier, count: usize) -> Vec<Outcome> {
        let start = Instant::now();
        let mut values = Vec::new();
        while values.len() < count && start.elapsed() < Duration::from_secs(2) {
            if let Some(v) = n.try_outcome() { values.push(v); }
            else { thread::sleep(Duration::from_millis(2)); }
        }
        values
    }
    #[test]
    fn android_bootstrap_environment_allows_only_bounded_system_values() {
        let valid = [
            ("EXTERNAL_STORAGE", "/sdcard"), ("EXTERNAL_STORAGE", "/storage/emulated/0"),
            ("ANDROID_DATA", "/data"), ("ANDROID_ROOT", "/system"),
            ("ANDROID_I18N_ROOT", "/apex/com.android.i18n"),
            ("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata"),
            ("ANDROID_ART_ROOT", "/apex/com.android.art"),
            ("BOOTCLASSPATH", "/apex/com.android.art/javalib/core-oj.jar:/system/framework/framework.jar:/product/framework/vendor.jar"),
            ("DEX2OATBOOTCLASSPATH", "/system_ext/framework/example.jar:/apex/com.android.art@123/javalib/core-libart.jar"),
        ];
        for (key, value) in valid { assert!(android_env_value_allowed(key,value), "{key}"); }
        for (key,value) in [
            ("LD_PRELOAD", "/system/lib64/libexample.so"), ("TOKEN", "/system"), ("PATH", "/system"),
            ("ANDROID_DATA", "/data/data/com.termux"), ("ANDROID_ROOT", "/system/"),
            ("ANDROID_I18N_ROOT", "/apex/unknown"), ("ANDROID_ART_ROOT", "/data/local/tmp"),
            ("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata/../evil"),
            ("EXTERNAL_STORAGE", "/storage/emulated/0/secret"), ("EXTERNAL_STORAGE", "/storage/emulated/"),
            ("BOOTCLASSPATH", "/system/framework/../evil.jar"), ("BOOTCLASSPATH", "/system//framework.jar"),
            ("BOOTCLASSPATH", "/system/./framework.jar"), ("BOOTCLASSPATH", "/system/framework.jar:"),
            ("BOOTCLASSPATH", "/system/framework.jar:/data/private.jar"),
            ("BOOTCLASSPATH", "/system/framework.jar:/system/unsafe\n.jar"),
            ("BOOTCLASSPATH", "/system/framework.jar:/system/unsafe space.jar"),
            ("BOOTCLASSPATH", "system/framework.jar"), ("BOOTCLASSPATH", "/system/x.zip"),
            ("BOOTCLASSPATH", "/system-not-real/x.jar"), ("BOOTCLASSPATH", ""),
            ("DEX2OATBOOTCLASSPATH", "/system/framework.jar::/system/x.jar"),
        ] { assert!(!android_env_value_allowed(key,value), "{key}: {value:?}"); }
        assert!(!android_env_value_allowed("BOOTCLASSPATH", &vec!["/system/x.jar"; 257].join(":")));
        assert!(!android_env_value_allowed("BOOTCLASSPATH", &format!("/system/{}.jar","x".repeat(1024))));
        assert!(!android_env_value_allowed("BOOTCLASSPATH", &vec![format!("/system/{}.jar","x".repeat(1000)); 40].join(":")));
        assert_eq!(ANDROID_ENV.len(), 8);
    }

    #[test]
    fn only_reviewed_exact_paths() {
        assert!(NativeConfig::reviewed(Some(Path::new("termux-toast")), None).is_err());
        assert!(NativeConfig::reviewed(Some(Path::new("/tmp/termux-toast")), None).is_err());
        assert!(NativeConfig::reviewed(None, None).is_err());
        assert!(NativeConfig::reviewed(Some(Path::new(TOAST_PATH)), Some(Path::new(NOTIFICATION_PATH))).is_ok());
        assert!(NativeConfig::reviewed(Some(Path::new(NOTIFICATION_PATH)), None).is_err());
    }
    #[test]
    fn status_events_coalesce_and_stay_generic() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let n = Notifier::start(Fake(events.clone())).unwrap();
        assert_eq!(n.submit(Event::Received), Submit::Queued);
        for _ in 0..500 { assert_eq!(n.submit(Event::Received), Submit::Throttled); }
        assert_eq!(n.submit(Event::Completed), Submit::Queued);
        assert_eq!(n.submit(Event::Failed), Submit::Queued);
        let out = outcomes(&n, 3);
        assert_eq!(out.len(), 3);
        assert_eq!(*events.lock().unwrap(), vec![Event::Received, Event::Completed, Event::Failed]);
        assert!(out.iter().all(|o| o.toast == HelperResult::Failed && o.notification == HelperResult::Accepted));
        assert_eq!(Event::Received.message(), "Bridge: Request received");
        assert_eq!(Event::Completed.message(), "Bridge: Task completed");
        assert_eq!(Event::Failed.message(), "Bridge: Task needs attention");
    }
    #[test]
    fn helper_stall_does_not_block_submit() {
        struct Stalled(Arc<AtomicBool>);
        impl Backend for Stalled {
            fn show(&mut self, event: Event) -> Outcome {
                while !self.0.load(Ordering::Acquire) { thread::sleep(Duration::from_millis(5)); }
                Outcome { event, toast: HelperResult::TimedOut, notification: HelperResult::Unavailable }
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let n = Notifier::start(Stalled(release.clone())).unwrap();
        let start = Instant::now();
        assert_eq!(n.submit(Event::Received), Submit::Queued);
        assert_eq!(n.submit(Event::Completed), Submit::Queued);
        assert_eq!(n.submit(Event::Failed), Submit::Queued);
        assert!(start.elapsed() < Duration::from_millis(100));
        assert!(n.try_outcome().is_none());
        release.store(true, Ordering::Release);
        assert_eq!(outcomes(&n, 3).len(), 3);
    }
    #[test]
    fn shutdown_drains_completion_and_joins() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let n = Notifier::start(Fake(events.clone())).unwrap();
        assert_eq!(n.submit(Event::Received), Submit::Queued);
        assert_eq!(n.submit(Event::Completed), Submit::Queued);
        let out = n.shutdown();
        assert_eq!(*events.lock().unwrap(), vec![Event::Received, Event::Completed]);
        assert_eq!(out.len(), 2);
    }
    #[test]
    fn drop_cancels_queued_work_and_joins_current() {
        struct Blocking(Arc<AtomicBool>, Arc<AtomicBool>, Arc<Mutex<Vec<Event>>>);
        impl Backend for Blocking {
            fn show(&mut self, event: Event) -> Outcome {
                self.2.lock().unwrap().push(event);
                self.0.store(true, Ordering::Release);
                while !self.1.load(Ordering::Acquire) { thread::sleep(Duration::from_millis(1)); }
                Outcome { event, toast: HelperResult::Accepted, notification: HelperResult::Unavailable }
            }
        }
        let started = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::new()));
        let n = Notifier::start(Blocking(started.clone(), release.clone(), events.clone())).unwrap();
        assert_eq!(n.submit(Event::Received), Submit::Queued);
        let start = Instant::now();
        while !started.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(1) { thread::sleep(Duration::from_millis(1)); }
        assert!(started.load(Ordering::Acquire));
        assert_eq!(n.submit(Event::Completed), Submit::Queued);
        let t = thread::spawn(move || drop(n));
        thread::sleep(Duration::from_millis(20));
        release.store(true, Ordering::Release);
        t.join().unwrap();
        assert_eq!(*events.lock().unwrap(), vec![Event::Received]);
    }
    #[test]
    fn synthetic_native_process_timeout_reaped() {
        if !Path::new("/bin/sleep").exists() { return; }
        let start = Instant::now();
        assert_eq!(invoke_with_timeout(Some(Path::new("/bin/sleep")), &["30"], Duration::from_millis(40)), HelperResult::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn absent_helper_is_not_claimed_delivered() {
        assert_eq!(invoke(None, &[]), HelperResult::NotConfigured);
        assert_eq!(invoke(Some(Path::new("/definitely-absent-bridge-helper")), &[]), HelperResult::Unavailable);
    }
}
