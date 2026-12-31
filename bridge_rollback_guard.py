"""Fail-closed hold-only fallback admission for a sealed Rust rollback ledger.

The opt-in marker lives alongside the existing Python queue. This module is
not a service launcher. Install/verify the marker under the drained, exclusive
cutover lock before relying on it. With no marker, existing behavior stays
unchanged. Removing a marker after activation is not an authorized rollback.
"""
from __future__ import annotations
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

MARKER = "rollback-guard.json"
LEDGER = "rollback-tombstones.sqlite"
APP = 0x52424855
MAX_BYTES = 128 * 1024 * 1024
MAX_ROWS = 100_000

class RollbackGuardError(RuntimeError):
    """Do not start or admit work when rollback evidence cannot be verified."""

def _fail():
    raise RollbackGuardError("Rollback hold ledger cannot be verified")

def _stamp(m):
    return (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns, m.st_ctime_ns)

def _private_dir(path):
    try:
        m = path.lstat()
        if path.resolve(strict=True) != path or not stat.S_ISDIR(m.st_mode) or m.st_uid != os.geteuid() or stat.S_IMODE(m.st_mode) != 0o700:
            _fail()
    except OSError:
        _fail()

def _meta(path, limit, mode=0o600):
    try:
        m = path.lstat()
        if not stat.S_ISREG(m.st_mode) or m.st_uid != os.geteuid() or m.st_nlink != 1 or stat.S_IMODE(m.st_mode) != mode or m.st_size > limit:
            _fail()
        return m
    except OSError:
        _fail()

def _read(path, limit, digest=False, mode=0o600):
    before = _meta(path, limit, mode)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            if _stamp(os.fstat(f.fileno())) != _stamp(before):
                _fail()
            if digest:
                h = hashlib.sha256()
                count = 0
                for b in iter(lambda: f.read(65536), b""):
                    count += len(b)
                    if count > limit:
                        _fail()
                    h.update(b)
                out = h.hexdigest()
                if count != before.st_size:
                    _fail()
            else:
                out = f.read(limit + 1)
                if len(out) != before.st_size:
                    _fail()
            if _stamp(os.fstat(f.fileno())) != _stamp(before):
                _fail()
        if _stamp(_meta(path, limit, mode)) != _stamp(before):
            _fail()
        return out, _stamp(before)
    except OSError:
        _fail()

def _sidecars(path):
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            Path(str(path) + suffix).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            _fail()
        _fail()

def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

class RollbackGuard:
    def __init__(self, marker: Path):
        self.marker = marker
        _private_dir(marker.parent)
        data, self.marker_stamp = _read(marker, 4096)
        try:
            def pairs(items):
                d = {}
                for k, v in items:
                    if k in d:
                        _fail()
                    d[k] = v
                return d
            conf = json.loads(data, object_pairs_hook=pairs)
            if type(conf) is not dict or set(conf) != {"version", "ledger", "sha256"} or type(conf["version"]) is not int or conf["version"] != 1 or not _digest(conf["sha256"]):
                _fail()
            path = Path(conf["ledger"])
            if not path.is_absolute() or path.name != LEDGER or path.resolve(strict=True) != path:
                _fail()
            _private_dir(path.parent)
            _sidecars(path)
            actual, self.ledger_stamp = _read(path, MAX_BYTES, digest=True)
            if actual != conf["sha256"]:
                _fail()
            self.path = path
            self._check()
            with closing(self._connect()) as c:
                if c.execute("PRAGMA application_id").fetchone()[0] != APP or c.execute("PRAGMA user_version").fetchone()[0] != 1 or c.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                    _fail()
                columns = [r[1] for r in c.execute("PRAGMA table_info(identity)")]
                if columns != ["id","provider","fingerprint","ambiguous","state"]:
                    _fail()
                count, held = c.execute("SELECT count(*),sum(CASE WHEN state='HOLD' THEN 1 ELSE 0 END) FROM identity").fetchone()
                if count > MAX_ROWS or count != (held or 0):
                    _fail()
                binding = c.execute("SELECT old_sha,native_sha,kind FROM binding").fetchall()
                if len(binding) != 1 or not _digest(binding[0][0]) or not _digest(binding[0][1]) or binding[0][2] != "ROLLBACK_TOMBSTONES_ONLY":
                    _fail()
            self._check()
        except (ValueError, TypeError, OSError, sqlite3.Error, KeyError):
            _fail()

    def _check(self):
        _private_dir(self.marker.parent)
        _private_dir(self.path.parent)
        _sidecars(self.path)
        if _stamp(_meta(self.marker, 4096)) != self.marker_stamp or _stamp(_meta(self.path, MAX_BYTES)) != self.ledger_stamp:
            _fail()

    def _connect(self):
        c = sqlite3.connect(self.path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=1)
        c.execute("PRAGMA query_only=ON")
        c.execute("PRAGMA trusted_schema=OFF")
        return c

    def holds(self, request_id):
        """Any known ID is a tombstone, regardless of provider or fingerprint."""
        if not isinstance(request_id, str) or not 1 <= len(request_id) <= 256:
            _fail()
        self._check()
        try:
            with closing(self._connect()) as c:
                held = c.execute("SELECT 1 FROM identity WHERE id=?", (request_id,)).fetchone() is not None
        except sqlite3.Error:
            _fail()
        self._check()
        return held

    @classmethod
    def from_queue_parent(cls, parent):
        marker = parent / MARKER
        try:
            marker.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            _fail()
        return cls(marker)
