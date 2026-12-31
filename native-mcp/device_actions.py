"""Owner-scoped native readiness actions. No credential input or bypass."""
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bridge_device_lifecycle import (AndroidReadiness, DeviceNotReady,
    SleepObservation, device_lease, guarded_restore, wake_owned)

DEFAULT_ROOT = Path.home() / ".local/state/eclipse-device-lifecycle/operations"
DEFAULT_LEASE = Path.home() / ".local/state/eclipse-device-lifecycle/device.lock"
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{7,95}\Z")
TOOLS = {"device_status", "device_wake", "device_prepare", "device_restore"}


def response(state, error=False, **details):
    return {"state": state, "isError": error, **details}


def _file(root, identity):
    if not isinstance(identity, str) or not SAFE_ID.fullmatch(identity) or identity in {".", ".."}:
        raise ValueError("INVALID_OPERATION_ID")
    return root / (identity + ".json")


def _read(root, identity):
    p = _file(root, identity)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ValueError("UNTRUSTED_STATE")
        return json.load(f)


def _save(root, identity, value):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    p = _file(root, identity)
    temporary = root / (identity + "." + str(os.getpid()) + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f, sort_keys=True, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, p)
        d = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        temporary.unlink(missing_ok=True)


def _digest(name, arguments):
    return hashlib.sha256(json.dumps({"name": name, "arguments": arguments},
                                    sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _observation(backend):
    try:
        return dataclasses.asdict(backend.sleep_observation())
    except (DeviceNotReady, OSError, ValueError):
        return None


def _unlocked(backend):
    try:
        user = backend.current_user()
        if user is None:
            return None
        return backend.screen_unlocked(user)
    except (DeviceNotReady, OSError, ValueError, RuntimeError):
        return None


def execute(request, *, backend=None, root=None, lease=None, sleep=time.sleep):
    if not isinstance(request, dict) or set(request) != {"name", "arguments"}:
        return response("INVALID_ARGUMENTS", True)
    name, args = request["name"], request["arguments"]
    if name not in TOOLS or not isinstance(args, dict):
        return response("INVALID_TOOL", True)
    backend = backend if backend is not None else AndroidReadiness()
    root = Path(root) if root is not None else DEFAULT_ROOT
    lease = Path(lease) if lease is not None else DEFAULT_LEASE

    if name == "device_status":
        if args:
            return response("INVALID_ARGUMENTS", True)
        try:
            state = backend.state()
            unlocked = _unlocked(backend) if state.awake else None
            return response("OBSERVED", awake=state.awake, unlocked=unlocked,
                            authenticated=state.authenticated)
        except (DeviceNotReady, OSError, ValueError):
            return response("OBSERVATION_UNAVAILABLE", True)

    if set(args) - {"operation_id", "requirement"} or "operation_id" not in args:
        return response("INVALID_ARGUMENTS", True)
    identity = args["operation_id"]
    try:
        _file(root, identity)
    except ValueError:
        return response("INVALID_OPERATION_ID", True)
    if name == "device_wake" and set(args) != {"operation_id"}:
        return response("INVALID_ARGUMENTS", True)
    if name == "device_restore" and set(args) != {"operation_id"}:
        return response("INVALID_ARGUMENTS", True)
    if name == "device_prepare" and (
        set(args) != {"operation_id", "requirement"} or
        args["requirement"] not in {"awake", "authenticated"}):
        return response("INVALID_ARGUMENTS", True)

    try:
        with device_lease(lease):
            if name == "device_restore":
                return _restore(root, identity, backend, sleep)

            digest = _digest(name, args)
            existing = _read(root, identity)
            if existing is not None:
                if existing.get("fingerprint") != digest:
                    return response("OPERATION_CONFLICT", True)
                if existing["state"] == "WAITING_AUTHENTICATION":
                    return _resume(root, identity, existing, backend)
                if existing["state"] == "STARTED":
                    return response("OPERATION_UNCERTAIN_NO_REPLAY", True)
                return response(existing["state"],
                                existing["state"] not in {"READY", "WAITING_AUTHENTICATION"},
                                woke=bool(existing.get("woke")), duplicate=True)

            record = {"fingerprint": digest, "state": "STARTED", "woke": False,
                      "before": None, "after": None}
            _save(root, identity, record)
            try:
                initial = backend.state()
                if not isinstance(initial.awake, bool):
                    raise DeviceNotReady("ambiguous wakefulness")
                if not initial.awake:
                    record["before"] = _observation(backend)
                    backend.wake()
                    record["woke"] = True
                    # Persist wake ownership immediately, before polling.
                    _save(root, identity, record)
                    for _ in range(5):
                        if backend.state().awake is True:
                            break
                        sleep(0.5)
                if backend.state().awake is not True:
                    record["state"] = "WAKE_TIMEOUT"
                else:
                    record["after"] = _observation(backend) if record["woke"] else None
                    record["state"] = "READY"
                    if name == "device_prepare" and args["requirement"] == "authenticated":
                        if _unlocked(backend) is not True:
                            record["state"] = "WAITING_AUTHENTICATION"
                _save(root, identity, record)
                return response(record["state"],
                                record["state"] not in {"READY", "WAITING_AUTHENTICATION"},
                                woke=record["woke"])
            except (DeviceNotReady, OSError, ValueError):
                record["state"] = "READINESS_UNAVAILABLE"
                _save(root, identity, record)
                return response("READINESS_UNAVAILABLE", True)
    except (DeviceNotReady, OSError, ValueError):
        return response("LEASE_OR_STATE_UNAVAILABLE", True)


def _resume(root, identity, record, backend):
    try:
        if backend.state().awake is True and _unlocked(backend) is True:
            record["state"] = "READY"
            _save(root, identity, record)
            return response("READY", woke=record["woke"], resumed=True)
    except (DeviceNotReady, OSError, ValueError):
        pass
    return response("OWNER_UNLOCK_REQUIRED", True)


def _restore(root, identity, backend, sleep):
    original = _read(root, identity)
    if original is None:
        return response("OPERATION_NOT_FOUND", True)
    # Separate internal namespace: caller operation IDs may begin with "restore-".
    restoration_root = root / "restoration-receipts"
    prior = _read(restoration_root, identity)
    if prior is not None:
        return response(prior["state"], prior.get("error", False), duplicate=True)
    record = {"state": "STARTED", "error": True}
    _save(restoration_root, identity, record)
    result = "SKIPPED_UNVERIFIED"
    try:
        if original.get("woke") and original.get("before") and original.get("after"):
            before = SleepObservation(**original["before"])
            after = SleepObservation(**original["after"])
            if wake_owned(before, after):
                result = guarded_restore(backend, before, after, pause=sleep)
        elif original.get("state") == "READY" and not original.get("woke"):
            result = "NOT_REQUIRED"
    except (TypeError, ValueError, DeviceNotReady, OSError):
        result = "UNVERIFIED"
    record = {"state": result, "error": result not in {"RESTORED", "NOT_REQUIRED"}}
    _save(restoration_root, identity, record)
    return response(result, record["error"])


def main():
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            result = response("REQUEST_TOO_LARGE", True)
        else:
            result = execute(json.loads(raw))
    except (ValueError, TypeError, json.JSONDecodeError):
        result = response("INVALID_ARGUMENTS", True)
    except Exception:
        result = response("INTERNAL_ERROR", True)
    print(json.dumps({"content": [{"type": "text",
           "text": json.dumps({k: v for k, v in result.items() if k != "isError"},
                              sort_keys=True)}], "isError": result["isError"]},
           separators=(",", ":")))


if __name__ == "__main__":
    main()
