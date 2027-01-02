"""Bounded best-effort start notices; never enqueue or execute a Bridge request."""
from __future__ import annotations

from collections import OrderedDict
import os
import signal
import subprocess
import threading

class StartNoticePool:
    """Run at most four owned notification children without waiting in intake.

    GNU timeout bounds each notification even while the existing FIFO worker is
    busy. No background service, queue schema, or new execution path is added.
    Cancel by request ID before its final notice; polling and delivery remain
    independent of optional Android notifications.
    """
    MAX_CHILDREN = 4
    CANCEL_HISTORY = 1024

    def __init__(self, spawn=subprocess.Popen, kill_group=os.killpg):
        self._spawn = spawn
        self._kill_group = kill_group
        self._children = []
        self._cancelled = OrderedDict()
        self._lock = threading.Lock()
        self._closed = False

    def _reap_locked(self):
        self._children = [(ident, child) for ident, child in self._children
                          if child.poll() is None]

    def reap(self):
        with self._lock:
            self._reap_locked()

    def submit(self, ident, argv):
        """True means spawned, not delivered. Saturation fails open for intake."""
        with self._lock:
            self._reap_locked()
            if self._closed or ident in self._cancelled or len(self._children) >= self.MAX_CHILDREN:
                return False
            try:
                child = self._spawn(
                    ["/usr/bin/timeout", "-k", "0.5s", "7.5s", *argv],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True,
                )
            except OSError:
                return False
            self._children.append((ident, child))
            return True

    def _stop_locked(self, ident=None):
        for key, child in self._children:
            if (ident is None or key == ident) and child.poll() is None:
                try:
                    # The group was created by this pool and child is unreaped;
                    # never signal another process or a system-wide name.
                    self._kill_group(child.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    child.wait(timeout=0.1)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        self._reap_locked()

    def cancel(self, ident):
        """Prevent a late Processing notice after authoritative terminal status."""
        with self._lock:
            self._cancelled[ident] = None
            self._cancelled.move_to_end(ident)
            while len(self._cancelled) > self.CANCEL_HISTORY:
                self._cancelled.popitem(last=False)
            self._stop_locked(ident)

    def close(self):
        with self._lock:
            self._closed = True
            self._stop_locked()
