"""Additive local legacy start fence. Does not open queue or start a service."""
import fcntl
import os
import stat
from pathlib import Path

_FENCE = Path("/root/.local/state/eclipse-chat-bridge/legacy-launch.lock")
_HOLD = _FENCE.parent / "legacy-restart.hold"
_HELD = None


def hold_legacy_launch():
    """Called as first executable statement in watch.main and supervisor.main."""
    global _HELD
    if _HELD is not None:
        return
    fd = None
    try:
        parent = _FENCE.parent
        m = parent.lstat()
        if parent.resolve(strict=True) != parent or not stat.S_ISDIR(m.st_mode) or m.st_uid != os.getuid() or stat.S_IMODE(m.st_mode) != 0o700:
            raise RuntimeError("unsafe launch fence")
        # A persistent hold survives a Rust crash. Absence is required for
        # Python to start; malformed or inaccessible is also a refusal.
        try:
            _HOLD.lstat()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("legacy restart held")
        before = _FENCE.lstat()
        fd = os.open(_FENCE, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid() or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600 or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise RuntimeError("unsafe launch fence")
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        current = _FENCE.lstat()
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise RuntimeError("replaced launch fence")
        try:
            _HOLD.lstat()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("legacy restart held")
        _HELD = fd
        fd = None
    except Exception:
        raise SystemExit("LEGACY_START_FENCED") from None
    finally:
        if fd is not None:
            os.close(fd)
