"""Unified ordinary-request ingress for scoped installation packages.

This module never creates a grant, accepts executable commands, or opens an
operational target. A locally installed trusted backend must resolve an immutable
owner plan, use the existing authenticated decision mechanism, and enforce the
same grant inside each bounded adapter. No backend is loaded from request data.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Protocol
from uuid import uuid4

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{7,95}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_OPERATIONS = frozenset({
    "git_fetch", "patch_text", "write_text", "clasp_push", "clasp_run",
    "render_deploy", "verify", "restore",
})
_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}\Z")
_MAX_RESOURCES = 64
# Fixed reviewed runtime limit, not a request-controlled setting.
_GLOBAL_RUNNING_LIMIT = 2
_MAX_STEPS = 16
_MAX_TTL = 3600
_TERMINAL = frozenset({"VERIFIED", "RECONCILIATION_REQUIRED", "PLAN_REJECTED"})


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def plan_digest(plan):
    return hashlib.sha256(_canonical(plan).encode("utf-8")).hexdigest()


def _validate_plan(plan, plan_id, digest, checkpoint):
    required = {"version", "plan_id", "checkpoint", "candidate_commit",
                "baseline_sha256", "expires_at", "steps"}
    if (not isinstance(plan, dict) or not required <= set(plan)
            or not set(plan) <= required | {"depends_on"}):
        raise ValueError("INSTALLATION_PLAN_SCHEMA_INVALID")
    if (type(plan["version"]) is not int or plan["version"] != 2
            or plan["plan_id"] != plan_id or plan["checkpoint"] != checkpoint
            or not _match(_SHA, plan["candidate_commit"])
            or not _match(_HASH, plan["baseline_sha256"])
            or type(plan["expires_at"]) is not int):
        raise ValueError("INSTALLATION_PLAN_IDENTITY_INVALID")
    deps = plan.get("depends_on", {})
    if (not isinstance(deps, dict) or len(deps) > 16
            or any(not _match(_ID, k) or k == plan_id or not _match(_HASH, v)
                   for k, v in deps.items())):
        raise ValueError("INSTALLATION_DEPENDENCY_INVALID")
    steps = plan["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= _MAX_STEPS:
        raise ValueError("INSTALLATION_STEP_COUNT_INVALID")
    seen = set()
    for step in steps:
        if not isinstance(step, dict) or set(step) != {
            "step_id", "operation", "target_ref", "artifact_sha256",
            "expected_before_sha256", "timeout_seconds",
        }:
            raise ValueError("INSTALLATION_STEP_SCHEMA_INVALID")
        if (not _match(_ID, step["step_id"]) or step["step_id"] in seen
                or not isinstance(step["operation"], str) or step["operation"] not in _OPERATIONS
                or not _match(_ID, step["target_ref"])
                or not _match(_HASH, step["artifact_sha256"])
                or not _match(_HASH, step["expected_before_sha256"])
                or type(step["timeout_seconds"]) is not int
                or not 1 <= step["timeout_seconds"] <= 120):
            raise ValueError("INSTALLATION_STEP_INVALID")
        seen.add(step["step_id"])
    if not 1 <= sum(s["timeout_seconds"] for s in steps) <= _MAX_TTL:
        raise ValueError("INSTALLATION_BUDGET_INVALID")
    if steps[-1]["operation"] not in {"verify", "restore"}:
        raise ValueError("INSTALLATION_FINAL_VERIFICATION_REQUIRED")
    if plan_digest(plan) != digest:
        raise ValueError("INSTALLATION_PLAN_DIGEST_MISMATCH")
    # Deep-copy to prevent the backend changing an already validated plan object.
    return json.loads(_canonical(plan))


@dataclass(frozen=True)
class GrantEvidence:
    """Evidence supplied by a trusted local authorization backend, never ingress."""
    grant_id: str
    plan_id: str
    plan_sha256: str
    checkpoint: str
    issued_at: int
    expires_at: int


class InstallationBackend(Protocol):
    """Local integration contract. Implementations remain subject to V1 guards.

    resolve_plan reads the owner-controlled manifest, including target bindings.
    verified_grant uses the existing authenticated decision and grant verifier;
    it returns None on denial, revocation, expiry, missing or ambiguous evidence.
    request_owner_decision is idempotent by immutable plan digest and never grants.
    execute_step must enforce the grant and target preconditions itself immediately
    before side effects, call guard, and persist a durable attempt-bound receipt.
    verify_step independently reads back that receipt and target state. It returns
    True only for exact plan/step/attempt, successful verification, and any
    required restoration. The broker does not trust a subprocess exit code.
    The backend owns target adapters, deadlines, and recovery authorization.
    resource_keys resolves all package targets to canonical resource identities,
    including aliases and shared dependencies. Never derive these from untrusted
    request data. All workers must use the same database and resource namespace.
    """
    def resolve_plan(self, plan_id: str) -> dict | None: ...
    def verified_grant(self, plan: dict, digest: str) -> GrantEvidence | None: ...
    def request_owner_decision(self, plan: dict, digest: str) -> None: ...
    def resource_keys(self, plan: dict) -> tuple[str, ...]: ...
    def execute_step(self, plan: dict, step: dict, grant: GrantEvidence,
                     attempt_id: str, guard) -> str: ...
    def verify_step(self, plan: dict, step: dict, attempt_id: str,
                    receipt_ref: str) -> bool: ...


class InstallationIntake:
    """Durable request broker; the ordinary lane can only submit or read status."""
    def __init__(self, db_path: Path, *, clock=time.time):
        self.db_path = Path(db_path)
        self.clock = clock
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as c, c:
            c.execute("""CREATE TABLE IF NOT EXISTS installation_packages (
                plan_id TEXT PRIMARY KEY, digest TEXT NOT NULL, checkpoint TEXT NOT NULL,
                status TEXT NOT NULL, step_index INTEGER NOT NULL DEFAULT 0,
                grant_id TEXT, attempt_id TEXT, receipt_ref TEXT, updated_at REAL NOT NULL
            )""")
            c.execute("""CREATE TABLE IF NOT EXISTS installation_step_receipts (
                plan_id TEXT NOT NULL, step_index INTEGER NOT NULL,
                attempt_id TEXT NOT NULL UNIQUE, receipt_ref TEXT NOT NULL,
                PRIMARY KEY(plan_id, step_index)
            )""")
            c.execute("""CREATE TABLE IF NOT EXISTS installation_resource_holds (
                resource_key TEXT PRIMARY KEY, plan_id TEXT NOT NULL,
                digest TEXT NOT NULL, acquired_at REAL NOT NULL
            )""")

    def _connect(self):
        c = sqlite3.connect(self.db_path, timeout=5)
        c.row_factory = sqlite3.Row
        return c

    def _row(self, c, pid):
        return c.execute("SELECT * FROM installation_packages WHERE plan_id=?", (pid,)).fetchone()

    @staticmethod
    def _public(row):
        if row is None:
            return {"status": "INSTALLATION_NOT_FOUND"}
        return {"status": row["status"], "plan_id": row["plan_id"],
                "plan_sha256": row["digest"], "checkpoint": row["checkpoint"],
                "verified_steps": row["step_index"],
                "submission_authorizes_write": False}

    def handle(self, request):
        if not isinstance(request, dict):
            raise ValueError("INSTALLATION_REQUEST_INVALID")
        required = {"id", "action", "plan_id", "plan_sha256", "checkpoint"}
        if not required <= set(request) or not set(request) <= required | {"device_requirement"}:
            raise ValueError("INSTALLATION_REQUEST_FIELDS_INVALID")
        if (not _match(_ID, request["id"]) or not _match(_ID, request["plan_id"])
                or not _match(_HASH, request["plan_sha256"])
                or not _match(_HASH, request["checkpoint"])
                or request.get("device_requirement", "background") != "background"
                or request["action"] not in ("installation_submit", "installation_status")):
            raise ValueError("INSTALLATION_REQUEST_INVALID")
        pid, digest, checkpoint = (request[k] for k in ("plan_id", "plan_sha256", "checkpoint"))
        with closing(self._connect()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = self._row(c, pid)
            if row is not None and (row["digest"] != digest or row["checkpoint"] != checkpoint):
                return {"status": "INSTALLATION_PLAN_CONFLICT", "submission_authorizes_write": False}
            if request["action"] == "installation_submit" and row is None:
                c.execute("""INSERT INTO installation_packages
                    (plan_id,digest,checkpoint,status,updated_at)
                    VALUES(?,?,?,'WAITING_TRUSTED_BACKEND',?)""",
                    (pid, digest, checkpoint, self.clock()))
                row = self._row(c, pid)
            return self._public(row)

    def _state(self, pid, prior, status, *, attempt=None, observed=None):
        with closing(self._connect()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = self._row(c, pid)
            if row is None or row["status"] != prior or (attempt is not None and row["attempt_id"] != attempt):
                return self._public(row)
            if observed is not None and any(row[key] != observed[key]
                                            for key in ("step_index", "attempt_id", "grant_id")):
                return self._public(row)
            c.execute("UPDATE installation_packages SET status=?,updated_at=? WHERE plan_id=?",
                      (status, self.clock(), pid))
            return self._public(self._row(c, pid))

    def _grant(self, backend, plan, digest):
        # The only source of authorization is the locally bound trusted backend.
        g = backend.verified_grant(json.loads(_canonical(plan)), digest)
        now = self.clock()
        if not isinstance(g, GrantEvidence):
            return None
        if (not _match(_ID, g.grant_id) or g.plan_id != plan["plan_id"]
                or g.plan_sha256 != digest or g.checkpoint != plan["checkpoint"]
                or type(g.issued_at) is not int or type(g.expires_at) is not int
                or not g.issued_at <= now < g.expires_at <= plan["expires_at"]
                or g.expires_at - g.issued_at > _MAX_TTL):
            return None
        return g

    def _resources(self, backend, plan):
        keys = backend.resource_keys(json.loads(_canonical(plan)))
        if (not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= _MAX_RESOURCES
                or not all(_match(_RESOURCE, k) for k in keys)
                or len(set(keys)) != len(keys)):
            raise ValueError("INSTALLATION_RESOURCE_BINDING_INVALID")
        return tuple(sorted(keys))

    def _held(self, c, pid, digest):
        rows = c.execute("""SELECT resource_key,digest FROM installation_resource_holds
                            WHERE plan_id=? ORDER BY resource_key""", (pid,)).fetchall()
        if any(r["digest"] != digest for r in rows):
            raise ValueError("INSTALLATION_RESOURCE_DIGEST_MISMATCH")
        return tuple(r["resource_key"] for r in rows)

    def _dependencies_verified(self, c, plan):
        for pid, digest in plan.get("depends_on", {}).items():
            row = self._row(c, pid)
            if row is None or row["digest"] != digest or row["status"] != "VERIFIED":
                return False
        return True

    def advance(self, pid, backend: InstallationBackend | None = None):
        """One step per trusted worker tick. No automatic retry of uncertain writes.

        Never called by an ordinary document request. A missing trusted backend
        leaves submissions waiting. Existing authorization checks must also run
        inside the actual adapter; this method is not a replacement for them.
        """
        if not _match(_ID, pid):
            raise ValueError("INSTALLATION_PLAN_ID_INVALID")
        with closing(self._connect()) as c:
            row = self._row(c, pid)
        if row is None or row["status"] in _TERMINAL or row["status"] == "RUNNING":
            return self._public(row)
        if backend is None:
            return self._public(row)
        prior = row["status"]
        if prior not in ("WAITING_TRUSTED_BACKEND", "WAITING_APPROVAL", "WAITING_RESOURCE", "WAITING_DEPENDENCY", "WAITING_CAPACITY", "READY"):
            return self._public(row)
        digest, checkpoint, index = row["digest"], row["checkpoint"], row["step_index"]
        try:
            plan = _validate_plan(backend.resolve_plan(pid), pid, digest, checkpoint)
            if self.clock() >= plan["expires_at"] or plan["expires_at"] - self.clock() > _MAX_TTL:
                raise ValueError("INSTALLATION_PLAN_EXPIRED_OR_UNBOUNDED")
            if not 0 <= index < len(plan["steps"]):
                raise ValueError("INSTALLATION_STEP_STATE_INVALID")
            grant = self._grant(backend, plan, digest)
            resources = self._resources(backend, plan)
        except Exception:
            return self._state(pid, prior, "RECONCILIATION_REQUIRED" if index else "PLAN_REJECTED", observed=row)
        if grant is None:
            if index or row["grant_id"]:
                return self._state(pid, prior, "RECONCILIATION_REQUIRED", observed=row)
            try:
                backend.request_owner_decision(json.loads(_canonical(plan)), digest)
            except Exception:
                # The existing authenticated transport owns ambiguous-delivery reconciliation.
                return self._state(pid, prior, "RECONCILIATION_REQUIRED", observed=row)
            return self._state(pid, prior, "WAITING_APPROVAL", observed=row)
        if row["grant_id"] is not None and row["grant_id"] != grant.grant_id:
            return self._state(pid, prior, "RECONCILIATION_REQUIRED", observed=row)
        step = plan["steps"][index]
        attempt = uuid4().hex
        # Atomic claim. Another worker cannot dispatch the same step.
        with closing(self._connect()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            current = self._row(c, pid)
            if (current["status"] != prior or current["step_index"] != index
                    or current["grant_id"] != row["grant_id"] or current["attempt_id"] != row["attempt_id"]):
                return self._public(current)
            if not self._dependencies_verified(c, plan):
                status = "RECONCILIATION_REQUIRED" if index or current["grant_id"] else "WAITING_DEPENDENCY"
                c.execute("UPDATE installation_packages SET status=?,updated_at=? WHERE plan_id=?",
                          (status, self.clock(), pid))
                return self._public(self._row(c, pid))
            # All package resources are held together, across step boundaries.
            # Legacy interrupted packages without holds block new claims.
            legacy = c.execute("""SELECT 1 FROM installation_packages p
                WHERE p.plan_id<>? AND p.status IN ('RUNNING','READY','RECONCILIATION_REQUIRED')
                  AND p.grant_id IS NOT NULL AND NOT EXISTS
                    (SELECT 1 FROM installation_resource_holds h WHERE h.plan_id=p.plan_id)
                LIMIT 1""", (pid,)).fetchone()
            held = self._held(c, pid, digest)
            if (index or current["grant_id"] is not None or held) and held != resources:
                c.execute("""UPDATE installation_packages SET status='RECONCILIATION_REQUIRED',
                             updated_at=? WHERE plan_id=?""", (self.clock(), pid))
                return self._public(self._row(c, pid))
            placeholders = ",".join("?" for _ in resources)
            conflict = c.execute(
                "SELECT 1 FROM installation_resource_holds WHERE plan_id<>? "
                "AND resource_key IN (" + placeholders + ") LIMIT 1",
                (pid, *resources)).fetchone()
            if conflict or legacy:
                c.execute("""UPDATE installation_packages SET status='WAITING_RESOURCE',
                             updated_at=? WHERE plan_id=?""", (self.clock(), pid))
                return self._public(self._row(c, pid))
            # A RUNNING row is the durable execution slot. Counting and claiming
            # happen under the same write transaction across all workers using
            # this database. Interrupted RUNNING rows keep their slot until
            # the existing trusted recovery procedure confirms the worker stopped.
            running = c.execute("SELECT COUNT(*) FROM installation_packages WHERE status='RUNNING'").fetchone()[0]
            if running >= _GLOBAL_RUNNING_LIMIT:
                c.execute("""UPDATE installation_packages SET status='WAITING_CAPACITY',
                             updated_at=? WHERE plan_id=?""", (self.clock(), pid))
                return self._public(self._row(c, pid))
            if not held:
                c.executemany("""INSERT INTO installation_resource_holds
                    (resource_key,plan_id,digest,acquired_at) VALUES(?,?,?,?)""",
                    [(k, pid, digest, self.clock()) for k in resources])
            c.execute("""UPDATE installation_packages SET status='RUNNING',
                grant_id=?,attempt_id=?,updated_at=? WHERE plan_id=?""",
                (grant.grant_id, attempt, self.clock(), pid))

        def guard():
            # Re-resolve the local manifest and check authenticated grant, exact
            # immutable plan, expiry and attempt ownership before side effects.
            try:
                fresh = _validate_plan(backend.resolve_plan(pid), pid, digest, checkpoint)
                current_grant = self._grant(backend, fresh, digest)
                fresh_resources = self._resources(backend, fresh)
                with closing(self._connect()) as c:
                    active = self._row(c, pid)
                    held = self._held(c, pid, digest)
                    deps_verified = self._dependencies_verified(c, fresh)
                return (deps_verified and current_grant == grant and fresh_resources == resources == held
                        and active is not None
                        and active["status"] == "RUNNING" and active["attempt_id"] == attempt
                        and active["step_index"] == index and self.clock() < plan["expires_at"])
            except Exception:
                return False

        try:
            if not guard():
                raise PermissionError("INSTALLATION_SCOPE_CHANGED")
            receipt = backend.execute_step(json.loads(_canonical(plan)), dict(step),
                                           grant, attempt, guard)
            if not _match(_ID, receipt) or not guard():
                raise PermissionError("INSTALLATION_RECEIPT_OR_SCOPE_UNVERIFIED")
            if backend.verify_step(json.loads(_canonical(plan)), dict(step), attempt, receipt) is not True:
                raise ValueError("INSTALLATION_READBACK_FAILED")
            if not guard():
                raise PermissionError("INSTALLATION_SCOPE_CHANGED")
        except Exception:
            return self._state(pid, "RUNNING", "RECONCILIATION_REQUIRED", attempt=attempt)

        with closing(self._connect()) as c, c:
            c.execute("BEGIN IMMEDIATE")
            active = self._row(c, pid)
            if active["status"] != "RUNNING" or active["attempt_id"] != attempt:
                return self._public(active)
            c.execute("""INSERT INTO installation_step_receipts
                (plan_id,step_index,attempt_id,receipt_ref) VALUES(?,?,?,?)""",
                (pid, index, attempt, receipt))
            if self._held(c, pid, digest) != resources or not self._dependencies_verified(c, plan):
                c.execute("""UPDATE installation_packages SET status='RECONCILIATION_REQUIRED',
                             updated_at=? WHERE plan_id=?""", (self.clock(), pid))
                return self._public(self._row(c, pid))
            final = index+1 == len(plan["steps"])
            c.execute("""UPDATE installation_packages SET status=?,step_index=?,
                receipt_ref=?,updated_at=? WHERE plan_id=?""",
                ("VERIFIED" if final else "READY",
                 index+1, receipt, self.clock(), pid))
            if final:
                c.execute("DELETE FROM installation_resource_holds WHERE plan_id=? AND digest=?",
                          (pid, digest))
            return self._public(self._row(c, pid))

    def reconcile_interrupted(self, pid):
        """Trusted recovery entry, only after the old worker is confirmed stopped."""
        return self._state(pid, "RUNNING", "RECONCILIATION_REQUIRED")


def handle_installation_request(request, state_dir):
    """Use the existing ordinary queue and response receipts; no write adapter."""
    return InstallationIntake(Path(state_dir) / "installation_intake.db").handle(request)
