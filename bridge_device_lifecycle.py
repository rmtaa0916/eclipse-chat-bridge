"""Opt-in device readiness and cooperative lease for BRIDGE tasks.

No lock-screen input or credential access. Background tasks never touch ADB.
The lock is a shared contract; ECLIPSE must adopt it before automatic
sleep restoration can be enabled in production.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import tempfile
import stat
import os
from pathlib import Path
import re
import subprocess
import time


class DeviceNotReady(RuntimeError):
    pass

class AuthenticationPending(DeviceNotReady):
    def __init__(self, reason, user_id=None, *, diagnostic_code=None):
        super().__init__(reason)
        self.user_id = user_id
        self.diagnostic_code = diagnostic_code



@dataclass(frozen=True)
class DeviceState:
    awake: bool
    authenticated: bool | None = None
    activity: str | None = None


class AndroidReadiness:
    """Bounded ADB queries and screen wake. Authentication is observational."""
    def _call(self, *args):
        try:
            r = subprocess.run(["adb", *args], capture_output=True, text=True,
                               timeout=5, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise DeviceNotReady("Android device unavailable") from exc
        return r.stdout

    def state(self):
        power = self._call("shell", "dumpsys", "power")
        m = re.search(r"(?m)^\s*mWakefulness=(Awake|Asleep|Dozing|Dreaming)\b", power)
        if not m:
            raise DeviceNotReady("Unknown Android wake state")
        return DeviceState(awake=m.group(1) == "Awake")

    def authentication_status(self):
        try:
            from bridge_screen_auth import authenticated_state
            return authenticated_state(self)
        except (DeviceNotReady, RuntimeError):
            return None

    def current_user(self):
        from bridge_screen_auth import current_user
        return current_user(self)

    def screen_unlocked(self, user=None):
        from bridge_screen_auth import screen_unlocked
        return screen_unlocked(self, user)

    def authenticate(self):
        if not screen_auth_enabled():
            raise DeviceNotReady("Local screen authentication is not enabled")
        from bridge_screen_auth import authenticate
        return authenticate(self)

    def sleep_observation(self):
        return parse_sleep_observation(self._call("shell", "dumpsys", "power"))

    def sleep_display(self):
        self._call("shell", "input", "keyevent", "KEYCODE_SLEEP")

    def wake(self):
        self._call("shell", "input", "keyevent", "KEYCODE_WAKEUP")


@dataclass(frozen=True)
class SleepObservation:
    wakefulness: str
    wake: int
    slept: int
    activity: int
    quiet_activity: int
    safe_to_sleep: bool


def parse_sleep_observation(report):
    def one(key, value):
        matches = re.findall(r"(?m)^[ \t]*" + key + "=" + value + r"(?: \([^\n]*\))?[ \t]*$", report)
        if len(matches) != 1:
            raise DeviceNotReady("Ambiguous power observation")
        return matches[0]
    wakefulness = one("mWakefulness", r"(Awake|Asleep|Dozing|Dreaming)")
    wake, slept, activity, quiet = (int(one(key,r"(\d+)")) for key in
        ("mLastWakeTime","mLastSleepTime","lastUserActivityTime","lastUserActivityTimeNoChangeLights"))
    stay = one("mStayOn",r"(true|false)")
    locks = re.findall(r"(?m)^[ \t]*mWakeLockSummary=(0x[0-9a-fA-F]+)[ \t]*$",report)
    if not locks:
        raise DeviceNotReady("Missing wake-lock observation")
    return SleepObservation(wakefulness,wake,slept,activity,quiet,
                            stay=="false" and all(int(v,16)&~1==0 for v in locks))


def wake_owned(before, after):
    return (before is not None and after is not None and
        before.wakefulness=="Asleep" and after.wakefulness=="Awake" and
        after.wake>before.wake and after.slept==before.slept and
        after.activity<=after.wake and after.quiet_activity<=after.wake and
        after.safe_to_sleep)


def guarded_restore(backend, before, after, pause=time.sleep, expected_current=None):
    """Best effort only; preserve display when ownership or activity is unclear."""
    try:
        current=backend.sleep_observation()
        expected = after if expected_current is None else expected_current
        if (not wake_owned(before,after) or current != expected or
                expected.wake != after.wake or expected.slept != after.slept or
                expected.activity < after.activity or expected.quiet_activity < after.quiet_activity or
                not expected.safe_to_sleep):
            return "SKIPPED_ACTIVITY_OR_STATE"
        backend.sleep_display()
        for _ in range(3):
            if backend.sleep_observation().wakefulness=="Asleep":
                return "RESTORED"
            pause(0.5)
        return "UNVERIFIED"
    except (DeviceNotReady,OSError,ValueError):
        return "UNVERIFIED"


def parse_current_user_lock(report, current):
    """Accept one current-user lock observation, including AOSP numeric format."""
    if not re.fullmatch(r"[0-9]+", current):
        return None
    # AOSP TrustManagerService uses a quoted user header with flags and
    # a current marker; it encodes lock state as 0/1 on the header line.
    headers = list(re.finditer(r'(?m)^[ \t]*User "[^"\n]*" \(id=(\d+), flags=(?:0x[0-9a-fA-F]+|[0-9]+)\)([^\n]*)$', report))
    matches = [i for i, item in enumerate(headers) if item.group(1) == current]
    if len(matches) != 1:
        return None
    i = matches[0]
    suffix = headers[i].group(2)
    if suffix.startswith(" (current):"):
        tail = suffix.split(":",1)[1]
        values = re.findall(r"(?:^|,)[ \t]*deviceLocked=(0|1|true|false)(?=[ \t]*(?:,|$))", tail)
        if len(values) != 1 or len(re.findall(r"\bdeviceLocked[ \t]*=",tail)) != 1:
            return None
    elif suffix == ":":
        end = headers[i+1].start() if i+1 < len(headers) else len(report)
        section = report[headers[i].end():end]
        values = re.findall(r"(?m)^[ \t]*deviceLocked=(true|false)[ \t]*$", section)
        if len(values) != 1 or len(re.findall(r"\bdeviceLocked[ \t]*=",section)) != 1:
            return None
    else:
        return None
    return values[0] in ("0","false")


def record_lifecycle(path, event):
    """Best-effort, minimal status only; no request bodies or device output."""
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=".lifecycle-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(dict(event, sampled_at=time.time()), stream)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def read_lifecycle_status(path, *, now=None):
    """Read bounded telemetry without touching the device or acquiring a lease."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return {}
            raw = stream.read(2049)
        if len(raw) > 2048:
            return {}
        item = json.loads(raw)
        if not isinstance(item, dict):
            return {}
        age = (time.time() if now is None else now) - float(item["sampled_at"])
        if not 0 <= age <= 60:
            return {"stage": "STALE"}
        allowed = {"WAITING_LEASE", "CHECKING", "WAKING", "AUTHENTICATING", "WAITING_AUTHENTICATION", "EXECUTING", "RELEASED", "BLOCKED", "ERROR"}
        stage = item.get("stage")
        if stage not in allowed:
            return {}
        return {"stage": stage, "awake": item.get("awake") if type(item.get("awake")) is bool else None,
                "authenticated": item.get("authenticated") if type(item.get("authenticated")) is bool else None,
                "lease": item.get("lease") is True,
                "restoration": item.get("restoration") if item.get("restoration") in ("DISABLED","NOT_NEEDED","SKIPPED_UNVERIFIED","PENDING","RESTORED","SKIPPED_ACTIVITY_OR_STATE","UNVERIFIED") else None}
    except (OSError, ValueError, TypeError, KeyError, UnicodeError):
        return {}


@contextmanager
def device_lease(path):
    """Nonblocking exclusive lease; never steal another owner's lease."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DeviceNotReady("Device lease busy") from exc
        yield
    finally:
        os.close(fd)


def requirement(request):
    value = request.get("device_requirement", "background")
    if not isinstance(value, str) or value not in ("background", "awake", "authenticated"):
        raise DeviceNotReady("Invalid device_requirement")
    if value != "background" and request.get("action") != "run":
        raise DeviceNotReady("Device requirements are only supported for run actions")
    return value


def device_aware_enabled(path=None, environ=None):
    """Explicit local opt-in, persistent across watcher restarts."""
    environ = os.environ if environ is None else environ
    value = environ.get("ECLIPSE_BRIDGE_DEVICE_AWARE")
    if value is not None:
        return value == "1"
    path = Path(path) if path is not None else Path.home() / ".config/eclipse-bridge/device-aware"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                return False
            return stream.read(32) == b"enabled\n"
    except OSError:
        return False


def sleep_restore_enabled(path=None, environ=None):
    environ = os.environ if environ is None else environ
    env = {}
    if "ECLIPSE_BRIDGE_SLEEP_RESTORE" in environ:
        env["ECLIPSE_BRIDGE_DEVICE_AWARE"] = environ["ECLIPSE_BRIDGE_SLEEP_RESTORE"]
    path = Path(path) if path is not None else Path.home()/".config/eclipse-bridge/sleep-restore"
    return device_aware_enabled(path,env)


def screen_auth_enabled(path=None, environ=None):
    environ = os.environ if environ is None else environ
    env = {}
    if 'ECLIPSE_BRIDGE_SCREEN_AUTH' in environ:
        env['ECLIPSE_BRIDGE_DEVICE_AWARE'] = environ['ECLIPSE_BRIDGE_SCREEN_AUTH']
    path = Path(path) if path is not None else Path.home()/'.config/eclipse-bridge/screen-auth'
    return device_aware_enabled(path, env)


def execute_with_device(request, execute, *, backend=None, lease_path=None,
                        enabled=None, sleep=time.sleep, restore=None, observer=None,
                        authentication_attempted=False):
    """Execute once after readiness. Never attempt credential entry.

    A caller-provided restoration policy may restore an initially sleeping
    device only after checking ownership and user activity. Production
    BRIDGE deliberately supplies no policy until both engines share leases.
    """
    need = requirement(request)
    if need == "background":
        return execute()
    if enabled is None:
        enabled = device_aware_enabled()
    if not enabled:
        raise DeviceNotReady("Device-aware dispatch is not locally enabled")
    if lease_path is None:
        lease_path = Path.home() / ".local/state/eclipse-device-lifecycle/device.lock"
    production_backend = backend is None
    backend = backend if backend is not None else AndroidReadiness()
    auto_restore = production_backend and restore is None and sleep_restore_enabled()
    restoration = "DISABLED" if not auto_restore else "NOT_NEEDED"
    before_power = after_power = None
    restoration_baseline = None
    state = None
    held = False
    def emit(stage):
        if observer is not None:
            try:
                observer({"stage": stage, "awake": state.awake if state else None,
                          "authenticated": state.authenticated if state else None, "lease": held,
                          "restoration": restoration})
            except Exception:
                pass  # Telemetry must never change execution semantics.
    diagnostic_code = "LEASE_UNAVAILABLE"
    emit("WAITING_LEASE")
    try:
        with device_lease(lease_path):
            held = True
            emit("CHECKING")
            diagnostic_code = "READINESS_UNAVAILABLE"
            initial = backend.state()
            state = initial
            woke = False
            try:
                if not state.awake:
                    if auto_restore:
                        restoration = "SKIPPED_UNVERIFIED"
                        try:
                            before_power = backend.sleep_observation()
                        except DeviceNotReady:
                            pass
                    emit("WAKING")
                    diagnostic_code = "WAKE_FAILED"
                    backend.wake()
                    diagnostic_code = "READINESS_UNAVAILABLE"
                    woke = True
                    for _ in range(5):
                        state = backend.state()
                        if state.awake:
                            break
                        sleep(0.5)
                if not state.awake:
                    diagnostic_code = "WAKE_TIMEOUT"
                    raise DeviceNotReady("Screen did not wake")
                if auto_restore and woke:
                    try:
                        after_power = backend.sleep_observation()
                        if wake_owned(before_power, after_power):
                            restoration = "PENDING"
                    except DeviceNotReady:
                        pass
                diagnostic_code = "AUTH_VERIFICATION_FAILED"
                if need == "authenticated" and state.authenticated is None:
                    probe = getattr(backend, "authentication_status", None)
                    if callable(probe):
                        ready = probe()
                        state = DeviceState(state.awake, ready if type(ready) is bool else None)
                if need == "authenticated":
                    confirm = getattr(backend, "screen_unlocked", None)
                    auth = getattr(backend, "authenticate", None)
                    user = None
                    if callable(confirm):
                        try:
                            user = backend.current_user()
                            ready = confirm(user) is True
                        except Exception:
                            ready = False
                        if not ready:
                            if user is None or authentication_attempted or not callable(auth):
                                emit("WAITING_AUTHENTICATION")
                                raise AuthenticationPending("Authentication required; task preserved", user, diagnostic_code="AUTH_REQUIRED")
                            emit("AUTHENTICATING")
                            try:
                                auth_result = auth()
                                ready = backend.state().awake and confirm(user) is True
                                if ready and auto_restore and restoration == "PENDING" and isinstance(auth_result, dict) and auth_result.get("pin_submitted") is True:
                                    receipt = auth_result.get("automation_activity")
                                    candidate = backend.sleep_observation()
                                    expected = {"user": user, "mLastWakeTime": candidate.wake,
                                        "mLastSleepTime": candidate.slept,
                                        "lastUserActivityTime": candidate.activity,
                                        "lastUserActivityTimeNoChangeLights": candidate.quiet_activity}
                                    if receipt == expected and candidate.wake == after_power.wake and candidate.slept == after_power.slept and candidate.safe_to_sleep:
                                        restoration_baseline = candidate
                            except Exception:
                                ready = False
                            if not ready:
                                emit("WAITING_AUTHENTICATION")
                                raise AuthenticationPending("Authentication failed or timed out; task preserved", user, diagnostic_code="AUTH_FAILED")
                        if not backend.state().awake or confirm(user) is not True:
                            raise AuthenticationPending("Authentication changed; task preserved", user, diagnostic_code="AUTH_VERIFICATION_FAILED")
                        state = DeviceState(True, True)
                    elif state.authenticated is not True:
                        raise AuthenticationPending("Authentication readiness is not confirmed", diagnostic_code="AUTH_VERIFICATION_FAILED")
                diagnostic_code = "EXECUTION_READINESS_FAILED"
                emit("EXECUTING")
                return execute()
            finally:
                if woke and restore is not None:
                    restore(initial, backend)
                elif woke and auto_restore and restoration == "PENDING":
                    restoration = guarded_restore(backend, before_power, after_power, pause=sleep, expected_current=restoration_baseline)
                    if restoration == "RESTORED":
                        state = DeviceState(False, None)
    except AuthenticationPending:
        held = False
        emit("WAITING_AUTHENTICATION")
        raise
    except DeviceNotReady:
        held = False
        if need == "authenticated":
            emit("WAITING_AUTHENTICATION")
            raise AuthenticationPending("Device readiness unavailable; task preserved", diagnostic_code=diagnostic_code) from None
        emit("BLOCKED")
        raise
    except Exception:
        held = False
        emit("ERROR")
        raise
    finally:
        if held:
            held = False
            emit("RELEASED")
