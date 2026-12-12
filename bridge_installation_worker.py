"""Bounded scheduler for an explicitly local, trusted installation backend.

This module does not register itself with the watcher, load backend code from
requests, grant permission, enable the V1 write lane, or reconcile interrupted
writes. A reviewed local integration must supply the authenticated backend.
"""
from contextlib import closing
from threading import Lock

from bridge_installation_intake import InstallationIntake, InstallationBackend


class InstallationWorker:
    def __init__(self, intake: InstallationIntake,
                 backend: InstallationBackend | None = None,
                 *, approval_poll_seconds: int = 10):
        if type(approval_poll_seconds) is not int or not 1 <= approval_poll_seconds <= 60:
            raise ValueError("INSTALLATION_POLL_INTERVAL_INVALID")
        if backend is not None and not all(callable(getattr(backend, name, None)) for name in (
                "resolve_plan", "verified_grant", "request_owner_decision",
                "execute_step", "verify_step", "resource_keys")):
            raise TypeError("INSTALLATION_BACKEND_INTERFACE_INVALID")
        self._intake = intake
        self._backend = backend
        self._approval_poll_seconds = approval_poll_seconds
        self._lock = Lock()

    def tick(self):
        """Advance at most one eligible package by at most one step."""
        if self._backend is None:
            return {"status": "WAITING_TRUSTED_BACKEND", "dispatched": False}
        if not self._lock.acquire(blocking=False):
            return {"status": "INSTALLATION_WORKER_BUSY", "dispatched": False}
        try:
            with closing(self._intake._connect()) as conn:
                row = conn.execute(
                    """SELECT plan_id FROM installation_packages
                    WHERE status IN ('WAITING_TRUSTED_BACKEND', 'READY')
                       OR (status IN ('WAITING_APPROVAL','WAITING_RESOURCE','WAITING_DEPENDENCY','WAITING_CAPACITY') AND updated_at <= ?)
                    ORDER BY updated_at, plan_id LIMIT 1""",
                    (self._intake.clock() - self._approval_poll_seconds,),
                ).fetchone()
            if row is None:
                return {"status": "INSTALLATION_WORKER_IDLE", "dispatched": False}
            # The intake atomically claims the step and rechecks its grant.
            # RUNNING and RECONCILIATION_REQUIRED are deliberately excluded:
            # uncertainty needs separate trusted recovery, not automatic replay.
            return self._intake.advance(row["plan_id"], self._backend)
        finally:
            self._lock.release()
