//! Best-effort, nonblocking Android-native status notifications. No request data.
use std::{
    collections::VecDeque, fs, io, path::{Path, PathBuf}, process::{Command, Stdio},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    sync::{atomic::{AtomicBool, AtomicU64, Ordering}, mpsc::{self, Receiver, SyncSender, TrySendError}, Arc, Mutex, OnceLock, Weak},
    thread, time::{Duration, Instant},
};

pub const TOAST_PATH: &str = "/data/data/com.termux/files/usr/bin/termux-toast";
pub const NOTIFICATION_PATH: &str = "/data/data/com.termux/files/usr/bin/termux-notification";
const THROTTLE: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(3);
const QUEUE: usize = 16;
const EXACT_HISTORY:usize=512;
const CHANNEL_PATH:&str="/data/data/com.termux/files/usr/bin/termux-notification-channel";
const EXEC_CHANNEL:&str="eclipse-bridge-execution";
const EXEC_CHANNEL_NAME:&str="BridgeExecution";
const EXEC_NOTIFICATION_SLOTS:usize=8;
#[derive(Clone,Copy)]struct QueuedEvent{event:Event,key:Option<[u8;32]>}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Received, Completed, Failed, ExecutionStarted, ExecutionCompleted, ExecutionFailed }
impl Event {
    fn index(self) -> usize {
        match self { Self::Received => 0, Self::Completed => 1, Self::Failed => 2, Self::ExecutionStarted=>3,Self::ExecutionCompleted=>4,Self::ExecutionFailed=>5 }
    }
    fn message(self) -> &'static str {
        match self { Self::Received => "Bridge: Request received", Self::Completed => "Bridge: Task completed", Self::Failed => "Bridge: Task needs attention", Self::ExecutionStarted=>"Bridge: Running command", Self::ExecutionCompleted=>"Bridge: Command finished", Self::ExecutionFailed=>"Bridge: Command needs attention" }
    }
    fn lifecycle(self)->bool{matches!(self,Self::ExecutionStarted|Self::ExecutionCompleted|Self::ExecutionFailed)}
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
    fn show(&mut self, event: Event,key:Option<[u8;32]>) -> Outcome;
}

struct NativeBackend { config:NativeConfig, channel:Option<bool>,slots:ExecutionNotificationSlots }
#[derive(Default)]
struct ExecutionNotificationSlots{entries:VecDeque<([u8;32],usize,bool)>}
impl ExecutionNotificationSlots{
 fn slot(&mut self,key:[u8;32],event:Event)->Option<usize>{
  let terminal=event!=Event::ExecutionStarted;
  if let Some(i)=self.entries.iter().position(|(k,_,_)|*k==key){
   let (_,slot,done)=self.entries.remove(i)?;
   self.entries.push_back((key,slot,done||terminal));return Some(slot)
  }
  let first=key[0]as usize%EXEC_NOTIFICATION_SLOTS;
  let slot=(0..EXEC_NOTIFICATION_SLOTS).map(|i|(first+i)%EXEC_NOTIFICATION_SLOTS)
    .find(|v|!self.entries.iter().any(|(_,s,_)|s==v))
    .or_else(||{let i=self.entries.iter().position(|(_,_,done)|*done)?;self.entries.remove(i).map(|(_,s,_)|s)})?;
  self.entries.push_back((key,slot,terminal));Some(slot)
 }
}
fn execution_notification_id(slot:usize)->String{format!("eclipse-rust-bridge-execution-{slot}")}
fn execution_notification_args<'a>(event:Event,id:&'a str,channel:bool)->Vec<&'a str>{
 let mut a=vec!["--id",id,"-t","Bridge","-c",event.message(),"--priority","high"];
 if channel{a.extend(["--channel",EXEC_CHANNEL]);}a
}
impl Backend for NativeBackend {
    fn show(&mut self, event: Event,key:Option<[u8;32]>) -> Outcome {
        let toast_args = ["-s", "-g", "top", event.message()];
        if event.lifecycle(){
            // Separate owner-adjustable execution channel; no wake-lock,
            // pinned/ongoing, vibration, audio or notification actions.
            // Existing Android settings retain full control over visibility.
            if self.channel.is_none(){
                self.channel=Some(self.config.notification.is_some()&&
                    invoke(Some(Path::new(CHANNEL_PATH)),&[EXEC_CHANNEL,EXEC_CHANNEL_NAME])==HelperResult::Accepted);
            }
            let channel=self.channel==Some(true);
            // Hash-derived bounded local slots, collision-resolved while active.
            // The same job's start and finish update only its own slot. Eight
            // replaceable IDs stay bounded even across process restarts.
            let mut notification=HelperResult::Unavailable;
            if let Some(slot)=key.and_then(|k|self.slots.slot(k,event)){
                let id=execution_notification_id(slot);
                notification=invoke(self.config.notification.as_deref(),&execution_notification_args(event,&id,channel));
                if channel&&notification!=HelperResult::Accepted{
                    self.channel=Some(false);
                    notification=invoke(self.config.notification.as_deref(),&execution_notification_args(event,&id,false));
                }
            }
            // Background Android notification is attempted first, because a
            // successful toast helper is not proof of visible display.
            let toast=invoke(self.config.toast.as_deref(),&toast_args);
            return Outcome{event,toast,notification}
        }
        let notification_args = ["--id", "eclipse-rust-bridge-status", "-t", "Bridge", "-c", event.message(), "--priority", "default"];
        // A zero exit from toast does not prove it displayed in background.
        // If a reviewed system notification helper is also configured, post
        // one replaceable status notification as fallback, even on toast exit 0.
        // No request-specific IDs, sticky notifications, alarm or wake options.
        let toast = invoke(self.config.toast.as_deref(), &toast_args);
        let notification = invoke(self.config.notification.as_deref(), &notification_args);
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
    tx: Option<SyncSender<QueuedEvent>>,
    worker: Option<thread::JoinHandle<()>>,
    outcomes: Mutex<Receiver<Outcome>>,
    last: Mutex<[Option<Instant>; 6]>,
    exact:Mutex<VecDeque<([u8;32],u8)>>,
    missed:Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}
impl Notifier {
    pub fn native(config: NativeConfig) -> io::Result<Self> { Self::start(NativeBackend{config,channel:None,slots:ExecutionNotificationSlots::default()}) }
    fn start(mut backend: impl Backend) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (result_tx, result_rx) = mpsc::sync_channel(QUEUE * 2);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let missed=Arc::new(AtomicU64::new(0));let worker_missed=Arc::clone(&missed);
        let worker = thread::Builder::new().name("bridge-native-notify".into()).spawn(move || {
            while let Ok(QueuedEvent{event,key}) = rx.recv() {
                if worker_stop.load(Ordering::Acquire) { break; }
                let outcome = backend.show(event,key);
                if event.lifecycle()&&outcome.toast!=HelperResult::Accepted&&outcome.notification!=HelperResult::Accepted{worker_missed.fetch_add(1,Ordering::Relaxed);}
                let _ = result_tx.try_send(outcome);
            }
        })?;
        Ok(Self { tx: Some(tx), worker: Some(worker), outcomes: Mutex::new(result_rx), last: Mutex::new([None; 6]),exact:Mutex::new(VecDeque::new()),missed,stop })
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
        match tx.try_send(QueuedEvent{event,key:None}) {
            Ok(()) => { *entry = Some(now); Submit::Queued }
            Err(TrySendError::Full(_)) => Submit::Busy,
            Err(TrySendError::Disconnected(_)) => Submit::Unavailable,
        }
    }
    /// Exact execution identity is used only for in-memory deduplication.
    /// Never block a command when the optional channel/Android helper is busy.
    fn submit_exact(&self,key:[u8;32],event:Event)->Submit{
        let result=(||{
            if !event.lifecycle()||self.stop.load(Ordering::Acquire){return Submit::Unavailable}
            let Ok(mut entries)=self.exact.try_lock()else{return Submit::Busy};
            let bit=if event==Event::ExecutionStarted{1}else{2};
            if let Some(i)=entries.iter().position(|(k,_)|*k==key){
                let state=entries[i].1;if state&bit!=0||(state&2!=0&&bit==1){return Submit::Throttled}
            }else if entries.len()>=EXACT_HISTORY {
                if let Some(i)=entries.iter().position(|(_,state)|*state&2!=0){entries.remove(i);}else{return Submit::Busy}
            }
            let Some(tx)=&self.tx else{return Submit::Unavailable};
            match tx.try_send(QueuedEvent{event,key:Some(key)}){
                Ok(())=>{if let Some(i)=entries.iter().position(|(k,_)|*k==key){entries[i].1|=bit;}else{entries.push_back((key,bit));}Submit::Queued}
                Err(TrySendError::Full(_))=>Submit::Busy,Err(TrySendError::Disconnected(_))=>Submit::Unavailable
            }
        })();
        if matches!(result,Submit::Busy|Submit::Unavailable){self.missed.fetch_add(1,Ordering::Relaxed);}result
    }
    /// Aggregate misses only; helper exit success is not display evidence.
    pub fn take_missed(&self)->u64{self.missed.swap(0,Ordering::Relaxed)}
    /// Drain previously queued notifications before process exit. With the
    /// native backend, at most one active plus sixteen queued. Each helper
    /// call is bounded; never wait for outcomes capacity.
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

// One existing native notification worker is shared by the production
// engine. Viewers, fixtures and receipt-only operations do not register it.
static EXECUTION_NOTIFIER:OnceLock<Weak<Notifier>>=OnceLock::new();
pub fn activate_execution_notifications(config:NativeConfig)->io::Result<Arc<Notifier>>{
    let notifier=Arc::new(Notifier::native(config)?);
    EXECUTION_NOTIFIER.set(Arc::downgrade(&notifier)).map_err(|_|io::Error::new(io::ErrorKind::AlreadyExists,"notification worker already active"))?;Ok(notifier)
}
pub(crate) struct ExecutionLifecycle { key:[u8;32], notifier:Arc<Notifier> }
impl ExecutionLifecycle{
    /// Call *only after successful child spawn*. Stored exact grant/fingerprint
    /// are hashed in memory, not sent to native helpers or retained in logs.
    pub(crate) fn started(grant:&str,fingerprint:&str)->Option<Self>{
        let active=EXECUTION_NOTIFIER.get()?.upgrade()?;
        Some(Self::started_with(active,grant,fingerprint))
    }
    fn started_with(active:Arc<Notifier>,grant:&str,fingerprint:&str)->Self{
        use sha2::{Digest,Sha256};
        let mut h=Sha256::new();h.update(b"eclipse-execution-lifecycle-v1\0");h.update(grant.as_bytes());h.update([0u8]);h.update(fingerprint.as_bytes());
        let key=h.finalize().into();let _=active.submit_exact(key,Event::ExecutionStarted);
        Self{key,notifier:active}
    }
    /// Called only after supervision's terminal cleanup result. No finish
    /// event on receipt replay, status checks, queued work or failed spawn.
    pub(crate) fn finished(self,success:bool){
        let _=self.notifier.submit_exact(self.key,if success{Event::ExecutionCompleted}else{Event::ExecutionFailed});
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(Arc<Mutex<Vec<Event>>>);
    impl Backend for Fake {
        fn show(&mut self, event: Event,_key:Option<[u8;32]>) -> Outcome {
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
            fn show(&mut self, event: Event,_key:Option<[u8;32]>) -> Outcome {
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
            fn show(&mut self, event: Event,_key:Option<[u8;32]>) -> Outcome {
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
    fn exact_lifecycle_deduplicates_but_never_throttles_distinct_jobs(){
        let events=Arc::new(Mutex::new(Vec::new()));let n=Notifier::start(Fake(events.clone())).unwrap();
        for i in 0..4u8{assert_eq!(n.submit_exact([i;32],Event::ExecutionStarted),Submit::Queued);}
        assert_eq!(n.submit_exact([0;32],Event::ExecutionStarted),Submit::Throttled);
        for i in 0..4u8{assert_eq!(n.submit_exact([i;32],if i==3{Event::ExecutionFailed}else{Event::ExecutionCompleted}),Submit::Queued);}
        assert_eq!(n.submit_exact([3;32],Event::ExecutionCompleted),Submit::Throttled);
        assert_eq!(outcomes(&n,8).len(),8);assert_eq!(n.take_missed(),0);
        assert_eq!(events.lock().unwrap().iter().filter(|x|**x==Event::ExecutionStarted).count(),4);
    }
    #[test]
    fn lifecycle_context_emits_one_pair_for_exact_identity(){
        let events=Arc::new(Mutex::new(Vec::new()));let n=Arc::new(Notifier::start(Fake(events.clone())).unwrap());
        ExecutionLifecycle::started_with(n.clone(),"grant-a","fingerprint-a").finished(true);
        ExecutionLifecycle::started_with(n.clone(),"grant-a","fingerprint-a").finished(false);
        ExecutionLifecycle::started_with(n.clone(),"grant-b","fingerprint-b").finished(false);
        assert_eq!(outcomes(&n,4).len(),4);
        assert_eq!(*events.lock().unwrap(),vec![Event::ExecutionStarted,Event::ExecutionCompleted,Event::ExecutionStarted,Event::ExecutionFailed]);
    }
    #[test]
    fn exact_lifecycle_queue_saturation_reports_misses_without_blocking(){
        struct Stalled(Arc<AtomicBool>);
        impl Backend for Stalled{
            fn show(&mut self,event:Event,_key:Option<[u8;32]>)->Outcome{while !self.0.load(Ordering::Acquire){thread::sleep(Duration::from_millis(1));}Outcome{event,toast:HelperResult::Accepted,notification:HelperResult::Accepted}}
        }
        let release=Arc::new(AtomicBool::new(false));let n=Notifier::start(Stalled(release.clone())).unwrap();
        let t=Instant::now();let mut missed=0;
        for i in 0..64u8{if n.submit_exact([i;32],Event::ExecutionStarted)==Submit::Busy{missed+=1;}}
        assert!(t.elapsed()<Duration::from_millis(100));assert!(missed>0);assert_eq!(n.take_missed(),missed);
        release.store(true,Ordering::Release);
    }
    #[test]
    fn lifecycle_native_arguments_separate_status_and_no_persistent_or_sensitive_data(){
        let id=execution_notification_id(0);
        let a=execution_notification_args(Event::ExecutionStarted,&id,true);
        let b=execution_notification_args(Event::ExecutionCompleted,&id,true);
        assert!(a.contains(&EXEC_CHANNEL)&&b.contains(&EXEC_CHANNEL));assert_eq!(a[1],b[1]);assert_ne!(a[5],b[5]);
        assert!(!a.contains(&"--ongoing")&&!a.contains(&"--sound")&&!a.contains(&"--action"));
        assert!(!execution_notification_args(Event::ExecutionFailed,&id,false).contains(&"--channel"));
    }
    #[test]
    fn notification_slots_are_distinct_for_overlapping_jobs_and_bounded(){
        let mut slots=ExecutionNotificationSlots::default();let mut ids=Vec::new();
        for i in 0..EXEC_NOTIFICATION_SLOTS{let mut key=[0u8;32];key[1]=i as u8;ids.push(slots.slot(key,Event::ExecutionStarted).unwrap());}
        assert_eq!(ids.iter().collect::<std::collections::BTreeSet<_>>().len(),EXEC_NOTIFICATION_SLOTS);
        assert!(slots.slot([255;32],Event::ExecutionStarted).is_none());
        let mut key=[0u8;32];key[1]=3;
        assert_eq!(slots.slot(key,Event::ExecutionCompleted),Some(ids[3]));
        assert_eq!(slots.slot([255;32],Event::ExecutionStarted),Some(ids[3]));
        assert_eq!(slots.entries.len(),EXEC_NOTIFICATION_SLOTS);
    }
    #[test]
    fn absent_helper_is_not_claimed_delivered() {
        assert_eq!(invoke(None, &[]), HelperResult::NotConfigured);
        assert_eq!(invoke(Some(Path::new("/definitely-absent-bridge-helper")), &[]), HelperResult::Unavailable);
    }
}
