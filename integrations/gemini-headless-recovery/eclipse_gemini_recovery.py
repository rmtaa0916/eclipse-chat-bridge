"""Persistent, inference-free admission for dedicated headless Chromium starts.

One private ledger and OS lock per port are shared by on-demand callers and the
managed BRIDGE watcher. No process is killed and no task is replayed here.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import math
import os
import stat
from pathlib import Path
import time
import uuid

INTERVAL = 30
FAILURES = 3
BACKOFF = (60, 120, 240)
STABLE_SECONDS = 60
PORTS = (9333, 9334, 9335)


class RecoveryDeferred(RuntimeError):
    pass


def state_root():
    return Path(os.environ.get("ECLIPSE_GEMINI_RECOVERY_STATE", str(
        Path.home() / ".local/state/eclipse-gemini-recovery")))


def atomic_json(path, value):
    data = json.dumps(value, sort_keys=True, allow_nan=False).encode()
    tmp = path.with_name(path.name + "." + str(os.getpid()) + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if tmp.exists():
            tmp.unlink()


def private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 8192:
            raise RecoveryDeferred("PRIVATE_STATE_REQUIRED")
        return json.loads(f.read(8193))


class RecoveryGate:
    def __init__(self, root=None, port=9333, clock=time.time):
        if type(port) is not int or port not in PORTS:
            raise RecoveryDeferred("DEDICATED_HEADLESS_PORT_REQUIRED")
        self.root = Path(root) if root is not None else state_root()
        self.port, self.clock = port, clock
        self.path = self.root / ("port-" + str(port) + ".json")
        self.stop = self.root / ("stop-" + str(port))

    @contextmanager
    def locked(self):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = self.root.lstat()
        if self.root.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RecoveryDeferred("PRIVATE_STATE_DIRECTORY_REQUIRED")
        fd = os.open(self.root / ("port-" + str(self.port) + ".lock"),
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RecoveryDeferred("STARTUP_ALREADY_OWNED") from None
            yield
        finally:
            os.close(fd)

    def enabled(self):
        try:
            policy = private_json(self.root / "policy.json")
        except (OSError, ValueError, TypeError):
            return False
        return (isinstance(policy, dict) and policy.get("schema") == 1
                and policy.get("enabled") is True and bool(policy.get("authorization"))
                and not self.stop.exists() and not self.stop.is_symlink()
                and not Path("/data/data/com.termux/files/usr/var/service/eclipse-bridge/down").exists())

    def load(self):
        if not self.path.exists() and not self.path.is_symlink():
            return {"schema": 1, "port": self.port, "outage": "", "attempts": 0,
                    "failures": 0, "last_check": 0, "next_at": 0,
                    "healthy_since": 0, "attempting": False, "outcome": "idle"}
        try:
            state = private_json(self.path)
            if (not isinstance(state, dict) or state.get("schema") != 1
                    or state.get("port") != self.port
                    or type(state.get("attempts")) is not int or not 0 <= state["attempts"] <= 3
                    or type(state.get("failures")) is not int or not 0 <= state["failures"] <= FAILURES
                    or type(state.get("attempting")) is not bool
                    or not isinstance(state.get("outage"), str)):
                raise ValueError("invalid counters")
            for key in ("last_check", "next_at", "healthy_since"):
                if type(state.get(key)) not in (int, float) or not math.isfinite(state[key]) or state[key] < 0:
                    raise ValueError("invalid time")
            return state
        except (OSError, ValueError, TypeError, KeyError):
            raise RecoveryDeferred("RECOVERY_STATE_REQUIRES_RECONCILIATION") from None

    def step(self, probe, recover):
        with self.locked():
            state = self.load()
            if not self.enabled():
                return {**state, "status": "INTENTIONALLY_DISABLED"}
            now = self.clock()
            if now < state["last_check"]:
                return {**state, "status": "CLOCK_REVERSED"}
            if state["last_check"] and now - state["last_check"] < INTERVAL:
                return {**state, "status": "THROTTLED"}
            if probe():
                changed = state["failures"] != 0 or state["attempting"]
                state["failures"], state["attempting"] = 0, False
                if state["outage"]:
                    if not state["healthy_since"]:
                        state["healthy_since"] = now
                    elif now - state["healthy_since"] >= STABLE_SECONDS:
                        state.update(outage="", attempts=0, next_at=0, healthy_since=0)
                    state.update(last_check=now, outcome="healthy")
                    atomic_json(self.path, state)
                elif changed:
                    atomic_json(self.path, state)
                return {**state, "status": "HEALTHY"}
            # Persist the budget before any side effect. A crash spends the attempt.
            state.update(last_check=now, healthy_since=0, attempting=False)
            if not state["outage"]:
                state["outage"] = uuid.uuid4().hex
            state["failures"] = min(FAILURES, state["failures"] + 1)
            if state["failures"] < FAILURES:
                atomic_json(self.path, state)
                return {**state, "status": "CONFIRMING_OUTAGE"}
            if not state["next_at"]:
                state["next_at"] = now + BACKOFF[0]
            if state["attempts"] >= len(BACKOFF):
                # No periodic disk writes after exhaustion.
                return {**state, "status": "EXHAUSTED"}
            if now < state["next_at"]:
                atomic_json(self.path, state)
                return {**state, "status": "BACKOFF"}
            if not self.enabled():
                return {**state, "status": "INTENTIONALLY_DISABLED"}
            state["attempts"] += 1
            state.update(attempting=True, outcome="starting",
                         next_at=now + BACKOFF[min(state["attempts"], 2)])
            atomic_json(self.path, state)
            try:
                recover()
                ready = probe()
                error = "NOT_READY" if not ready else ""
            except Exception as exc:
                ready, error = False, type(exc).__name__
            state.update(attempting=False, outcome="recovered" if ready else "failed",
                         error=error, healthy_since=self.clock() if ready else 0,
                         failures=0 if ready else state["failures"])
            if ready:
                state["recovered_at"] = self.clock()
            atomic_json(self.path, state)
            return {**state, "status": "RECOVERED" if ready else (
                "EXHAUSTED" if state["attempts"] == 3 else "RECOVERY_FAILED")}

    def operator_retry(self, event):
        """Only a fresh, authenticated operator decision may reopen an outage."""
        with self.locked():
            state = self.load()
            if state.get("operator_event") == event:
                return False
            state.update(attempts=0, failures=0, next_at=0, healthy_since=0,
                         last_check=0, outage="", attempting=False, operator_event=event)
            atomic_json(self.path, state)
            self.stop.unlink(missing_ok=True)
            return True


def guard_step(guard, *, host="127.0.0.1", port=9333, wait_seconds=20):
    if host not in ("127.0.0.1", "localhost"):
        raise RecoveryDeferred("LOCAL_HEADLESS_HOST_REQUIRED")
    gate = RecoveryGate(port=port)
    return gate.step(lambda: guard._headless_ready(host, port),
                     lambda: guard._recover_headless_endpoint(host, port, wait_seconds))
