"""Resource-aware multi-lane scheduler with per-lane ceilings and global/project locking (P2, F11)."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import json
import hashlib
import threading
import time
import uuid
from typing import Any, Iterable

from bridge_resource_governor import LANE_MIN_MEM_KIB, ResourceGovernor
from bridge_task_graph import TaskNode

DEFAULT_LANE_CEILINGS: dict[str, int] = {
    "read_only": 3,
    "lightweight": 2,
    "heavy": 1,
    "device": 1,
    "verification": 1,
    "delivery": 1,
}


class MultiLaneScheduler:
    """Selects eligible tasks respecting per-lane concurrency ceilings, governor, and global/project locks."""

    def __init__(
        self,
        *,
        governor: ResourceGovernor | None = None,
        lane_ceilings: dict[str, int] | None = None,
        db_path: Path | None = None,
        registry: Any | None = None,
    ) -> None:
        self.governor = governor or ResourceGovernor()
        self.lane_ceilings = dict(lane_ceilings or DEFAULT_LANE_CEILINGS)
        self.db_path = Path(db_path) if db_path is not None else None
        self.registry = registry
        self._lock = threading.Lock()
        self._active_by_lane: dict[str, int] = {}
        self._project_locks: set[str] = set()
        # Keep the original reservation node alive; a later claim is a different object.
        self._reservations: dict[int, tuple[TaskNode, str]] = {}
        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scheduler_locks (
                    lock_key TEXT PRIMARY KEY,
                    lane TEXT NOT NULL,
                    project_key TEXT NOT NULL DEFAULT '',
                    reserved_kib INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at REAL,
                    owner_token TEXT,
                    updated_at REAL NOT NULL
                )
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(scheduler_locks)").fetchall()}
            if "lease_expires_at" not in cols:
                conn.execute("ALTER TABLE scheduler_locks ADD COLUMN lease_expires_at REAL")
            if "owner_token" not in cols:
                conn.execute("ALTER TABLE scheduler_locks ADD COLUMN owner_token TEXT")

    @staticmethod
    def _lock_key(node: TaskNode) -> str:
        return f"{node.objective_id}:{node.task_id}"

    def reconcile_expired_locks(self, *, now: float | None = None) -> int:
        """Remove expired scheduler locks left behind by crashed processes (H2)."""
        if self.db_path is None:
            return 0
        ts = time.time() if now is None else now
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "DELETE FROM scheduler_locks WHERE lease_expires_at IS NOT NULL AND lease_expires_at < ?",
                (ts,),
            )
            return int(cur.rowcount)

    def _db_stats_conn(self, conn: sqlite3.Connection, lane: str, project_key: str, *, now: float) -> tuple[int, bool, int]:
        conn.execute(
            "DELETE FROM scheduler_locks WHERE lease_expires_at IS NOT NULL AND lease_expires_at < ?",
            (now,),
        )
        active = conn.execute(
            "SELECT COUNT(*) FROM scheduler_locks WHERE lane = ?",
            (lane,),
        ).fetchone()[0]
        proj_locked = False
        if project_key:
            proj_locked = (
                conn.execute(
                    "SELECT 1 FROM scheduler_locks WHERE project_key = ? LIMIT 1",
                    (project_key,),
                ).fetchone()
                is not None
            )
        total_reserved = conn.execute(
            "SELECT COALESCE(SUM(reserved_kib), 0) FROM scheduler_locks"
        ).fetchone()[0]
        return int(active), proj_locked, int(total_reserved)

    def _db_stats(self, lane: str, project_key: str) -> tuple[int, bool, int]:
        with closing(self._connect()) as conn, conn:
            return self._db_stats_conn(conn, lane, project_key, now=time.time())

    def _check_capability(self, node: TaskNode) -> tuple[bool, str]:
        payload = node.payload or {}
        cap = payload.get("capability")
        action = payload.get("action")
        if not cap:
            # Legacy injected synthetic executors have no action; managed actions need a capability.
            if action not in (None, "noop"):
                return False, "missing_capability"
            return True, "ok"
        if self.registry is None:
            return False, "registry_required"
        ok, reason = self.registry.is_available(str(cap))
        if not ok:
            return False, reason
        spec = self.registry.get(str(cap))
        if spec is None or node.lane != spec.lane:
            return False, "capability_lane_mismatch"
        if spec.requires_approval:
            receipt = node.result_receipt or {}
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            if (self.db_path is None or not receipt.get("approved_by_decision")
                or receipt.get("capability") != cap
                or receipt.get("payload_sha256") != digest
                or receipt.get("approved_attempts") != node.attempts):
                return False, f"approval_required:{cap}"
            try:
                with closing(self._connect()) as conn:
                    row = conn.execute(
                        """SELECT * FROM decision_journal WHERE decision_id=? AND objective_id=?
                           AND status='RESOLVED'""",
                        (receipt["approved_by_decision"], node.objective_id),
                    ).fetchone()
                if row is None or node.task_id not in json.loads(row["affected_tasks_json"]):
                    return False, f"approval_required:{cap}"
                choice = next((c for c in json.loads(row["choices_json"])
                               if c.get("id") == row["selected_choice_id"]), None)
                if not choice or choice.get("action") != "approve_task" or choice.get("required_capability") != cap:
                    return False, f"approval_required:{cap}"
            except (sqlite3.Error, ValueError, TypeError, KeyError):
                return False, f"approval_required:{cap}"
        return True, "ok"

    def can_schedule(self, node: TaskNode) -> tuple[bool, str]:
        cap_ok, cap_reason = self._check_capability(node)
        if not cap_ok:
            return False, cap_reason
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        extra_reserved = 0
        with self._lock:
            if self.db_path is not None:
                active, proj_locked, total_reserved = self._db_stats(lane, project_key)
                extra_reserved = max(0, total_reserved - self.governor.reserved_kib())
            else:
                active = self._active_by_lane.get(lane, 0)
                proj_locked = bool(project_key and project_key in self._project_locks)
            ceiling = self.lane_ceilings.get(lane, 1)
            if active >= ceiling:
                return False, f"lane_full:{lane}"
            if proj_locked:
                return False, f"project_locked:{project_key}"
        dec = self.governor.evaluate(lane, extra_reserved_kib=extra_reserved)
        if not dec.allowed:
            return False, dec.reason
        if active >= dec.recommended_slots:
            return False, f"governor_cap:{lane}"
        return True, "ok"

    def acquire(self, node: TaskNode, *, lease_ttl: float = 60.0) -> bool:
        cap_ok, _ = self._check_capability(node)
        if not cap_ok:
            return False
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        lock_key = self._lock_key(node)
        est_kib = LANE_MIN_MEM_KIB.get(lane, 256 * 1024)
        now = time.time()
        expires = now + max(0.05, float(lease_ttl))
        owner_token = uuid.uuid4().hex
        with self._lock:
            if id(node) in self._reservations:
                return False
            if self.db_path is not None:
                # H1 + H2: Atomic BEGIN IMMEDIATE check + reservation insert with lease expiry.
                conn = self._connect()
                conn.isolation_level = None
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    now = time.time()
                    active, proj_locked, total_reserved = self._db_stats_conn(conn, lane, project_key, now=now)
                    extra_reserved = max(0, total_reserved - self.governor.reserved_kib())
                    dec = self.governor.evaluate(lane, extra_reserved_kib=extra_reserved)
                    ceiling = min(self.lane_ceilings.get(lane, 1), dec.recommended_slots)
                    if not dec.allowed or active >= ceiling or proj_locked:
                        conn.execute("ROLLBACK")
                        return False
                    now = time.time()
                    expires = now + max(0.05, float(lease_ttl))
                    cur = conn.execute(
                        """
                        INSERT INTO scheduler_locks (lock_key, lane, project_key, reserved_kib, lease_expires_at, updated_at, owner_token)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(lock_key) DO NOTHING
                        """,
                        (lock_key, lane, project_key, est_kib, expires, now, owner_token),
                    )
                    if cur.rowcount != 1:
                        conn.execute("ROLLBACK")
                        return False
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
                finally:
                    conn.close()
            else:
                active = self._active_by_lane.get(lane, 0)
                proj_locked = bool(project_key and project_key in self._project_locks)
                dec = self.governor.evaluate(lane)
                if not dec.allowed:
                    return False
                ceiling = min(self.lane_ceilings.get(lane, 1), dec.recommended_slots)
                if active >= ceiling or proj_locked:
                    return False
                self._active_by_lane[lane] = active + 1
                if project_key:
                    self._project_locks.add(project_key)
            self._reservations[id(node)] = (node, owner_token)
            self.governor.reserve(owner_token, lane)
            return True

    def renew_lock(self, node: TaskNode, *, lease_ttl: float = 60.0) -> bool:
        """Renew only this exact, still-live scheduler reservation."""
        with self._lock:
            reservation = self._reservations.get(id(node))
            if reservation is None:
                return False
            if self.db_path is None:
                return True
            now = time.time()
            expires = now + max(0.05, float(lease_ttl))
            with closing(self._connect()) as conn, conn:
                cur = conn.execute(
                    """UPDATE scheduler_locks SET lease_expires_at = ?, updated_at = ?
                       WHERE lock_key = ? AND owner_token = ? AND lease_expires_at >= ?""",
                    (expires, now, self._lock_key(node), reservation[1], now),
                )
                return cur.rowcount == 1

    def renew_task_and_lock(self, reservation_node: TaskNode, task: TaskNode, *,
                            lease_ttl: float = 60.0) -> bool:
        """All-or-nothing renewal of the two leases in their shared SQLite database."""
        if self.db_path is None or not task.worker_id or not task.attempt_id:
            return False
        if (reservation_node.objective_id,reservation_node.task_id) != (task.objective_id,task.task_id):
            return False
        with self._lock:
            reservation = self._reservations.get(id(reservation_node))
            if reservation is None:
                return False
            with closing(self._connect()) as conn, conn:
                conn.execute("BEGIN IMMEDIATE")
                now = time.time()
                expires = now + max(0.05,float(lease_ttl))
                lock = conn.execute("""SELECT 1 FROM scheduler_locks WHERE lock_key=?
                    AND owner_token=? AND lease_expires_at>=?""",
                    (self._lock_key(reservation_node),reservation[1],now)).fetchone()
                owned = conn.execute("""SELECT 1 FROM task_nodes WHERE objective_id=? AND task_id=?
                    AND status='RUNNING' AND worker_id=? AND attempt_id=? AND lease_expires_at>=?""",
                    (task.objective_id,task.task_id,task.worker_id,task.attempt_id,now)).fetchone()
                if not lock or not owned:
                    return False
                conn.execute("""UPDATE scheduler_locks SET lease_expires_at=?,updated_at=?
                    WHERE lock_key=? AND owner_token=?""",
                    (expires,now,self._lock_key(reservation_node),reservation[1]))
                conn.execute("""UPDATE task_nodes SET lease_expires_at=?,updated_at=?
                    WHERE objective_id=? AND task_id=? AND worker_id=? AND attempt_id=?""",
                    (expires,now,task.objective_id,task.task_id,task.worker_id,task.attempt_id))
                return True

    def release(self, node: TaskNode) -> None:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        with self._lock:
            reservation = self._reservations.get(id(node))
            if reservation is None:
                return
            token = reservation[1]
            if self.db_path is not None:
                with closing(self._connect()) as conn, conn:
                    conn.execute(
                        "DELETE FROM scheduler_locks WHERE lock_key = ? AND owner_token = ?",
                        (self._lock_key(node), token),
                    )
            else:
                self._active_by_lane[lane] = max(0, self._active_by_lane.get(lane, 0) - 1)
                if project_key:
                    self._project_locks.discard(project_key)
            self._reservations.pop(id(node))
            self.governor.release(token)

    def select_eligible(self, ready_nodes: Iterable[TaskNode], max_total: int = 4, *, lease_ttl: float = 60.0) -> list[TaskNode]:
        selected: list[TaskNode] = []
        for node in ready_nodes:
            if len(selected) >= max_total:
                break
            if self.acquire(node, lease_ttl=lease_ttl):
                selected.append(node)
        return selected
