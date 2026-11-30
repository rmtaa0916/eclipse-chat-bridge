"""Persistent SQLite-backed task graph and DAG dependency resolver for agentic BRIDGE."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from bridge_capability_registry import CapabilityRegistry

VALID_TASK_STATUSES = frozenset({
    "PENDING",
    "READY",
    "APPROVED",
    "RUNNING",
    "WAITING_APPROVAL",
    "FAILED",
    "BLOCKED",
    "SUPERSEDED",
    "VERIFIED",
})


@dataclass(frozen=True)
class TaskNode:
    task_id: str
    objective_id: str
    title: str
    lane: str
    depends_on: tuple[str, ...]
    status: str
    attempts: int
    max_attempts: int
    payload: dict[str, Any]
    result_receipt: dict[str, Any] | None
    updated_at: float
    worker_id: str | None = None
    lease_expires_at: float | None = None
    attempt_id: str | None = None


class TaskGraph:
    """Persistent DAG of milestones/tasks for an objective."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS task_nodes (
                    task_id TEXT NOT NULL,
                    objective_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    lane TEXT NOT NULL,
                    depends_on_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 2,
                    payload_json TEXT NOT NULL,
                    receipt_json TEXT,
                    worker_id TEXT,
                    lease_expires_at REAL,
                    attempt_id TEXT,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (objective_id, task_id)
                )
                """
            )

    def _has_cycle_if_added(self, objective_id: str, task_id: str, deps: list[str]) -> bool:
        if task_id in deps:
            return True
        existing = {n.task_id: set(n.depends_on) for n in self.list_tasks(objective_id)}
        existing[task_id] = set(deps)
        stack = list(deps)
        visited: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur == task_id:
                return True
            if cur in visited:
                continue
            visited.add(cur)
            stack.extend(existing.get(cur, ()))
        return False

    def add_task(
        self,
        objective_id: str,
        task_id: str,
        title: str,
        *,
        lane: str = "lightweight",
        depends_on: list[str] | tuple[str, ...] = (),
        max_attempts: int = 2,
        payload: dict[str, Any] | None = None,
    ) -> None:
        deps = list(dict.fromkeys(str(d) for d in depends_on if str(d)))
        if self._has_cycle_if_added(objective_id, task_id, deps):
            raise ValueError(f"Cycle detected in task graph for {task_id}")
        now = time.time()
        initial_status = "PENDING" if deps else "READY"
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO task_nodes (
                    task_id, objective_id, title, lane, depends_on_json,
                    status, attempts, max_attempts, payload_json, receipt_json,
                    worker_id, lease_expires_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, NULL, NULL, ?)
                ON CONFLICT(objective_id, task_id) DO NOTHING
                """,
                (
                    task_id,
                    objective_id,
                    title,
                    lane,
                    json.dumps(deps),
                    initial_status,
                    max(1, int(max_attempts)),
                    json.dumps(payload or {}),
                    now,
                ),
            )

    def validate_dag(self, objective_id: str) -> list[str]:
        """Return validation errors for missing prerequisites or dependency cycles (F4)."""
        nodes = self.list_tasks(objective_id)
        by_id = {n.task_id: n for n in nodes}
        errors: list[str] = []
        for node in nodes:
            for dep in node.depends_on:
                if dep not in by_id:
                    errors.append(f"missing_dependency:{node.task_id}->{dep}")
            if self._has_cycle_if_added(objective_id, node.task_id, list(node.depends_on)):
                errors.append(f"cycle:{node.task_id}")
        return errors

    def _row_to_node(self, row: sqlite3.Row) -> TaskNode:
        receipt_raw = row["receipt_json"]
        return TaskNode(
            task_id=row["task_id"],
            objective_id=row["objective_id"],
            title=row["title"],
            lane=row["lane"],
            depends_on=tuple(json.loads(row["depends_on_json"])),
            status=row["status"],
            attempts=int(row["attempts"]),
            max_attempts=int(row["max_attempts"]),
            payload=json.loads(row["payload_json"]),
            result_receipt=json.loads(receipt_raw) if receipt_raw else None,
            updated_at=float(row["updated_at"]),
            worker_id=row["worker_id"],
            lease_expires_at=row["lease_expires_at"],
            attempt_id=row["attempt_id"],
        )

    def list_tasks(self, objective_id: str) -> list[TaskNode]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? ORDER BY rowid ASC",
                (objective_id,),
            ).fetchall()
        return [self._row_to_node(r) for r in rows]

    def get_task(self, objective_id: str, task_id: str) -> TaskNode | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND task_id = ?",
                (objective_id, task_id),
            ).fetchone()
        return self._row_to_node(row) if row else None

    def refresh_readiness(self, objective_id: str) -> list[TaskNode]:
        """Conditionally promote PENDING tasks whose dependencies are all VERIFIED to READY (F2)."""
        now = time.time()
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? ORDER BY rowid ASC",
                (objective_id,),
            ).fetchall()
            nodes = [self._row_to_node(r) for r in rows]
            by_id = {n.task_id: n for n in nodes}
            for node in nodes:
                if node.status == "PENDING":
                    if all(
                        (dep in by_id and by_id[dep].status in {"VERIFIED", "SUPERSEDED"})
                        for dep in node.depends_on
                    ):
                        conn.execute(
                            "UPDATE task_nodes SET status = 'READY', updated_at = ? WHERE objective_id = ? AND task_id = ? AND status = 'PENDING'",
                            (now, objective_id, node.task_id),
                        )
                elif node.status == "APPROVED":
                    # B5: Promote APPROVED → READY only when dependencies are met.
                    if all(
                        (dep in by_id and by_id[dep].status in {"VERIFIED", "SUPERSEDED"})
                        for dep in node.depends_on
                    ):
                        conn.execute(
                            "UPDATE task_nodes SET status = 'READY', updated_at = ? WHERE objective_id = ? AND task_id = ? AND status = 'APPROVED'",
                            (now, objective_id, node.task_id),
                        )
        return self.list_tasks(objective_id)

    def reconcile_stale_running(self, objective_id: str, *, now: float | None = None,
                                registry: CapabilityRegistry | None = None) -> list[str]:
        """Reconcile RUNNING tasks whose worker lease has expired without blind replay (F3, F10)."""
        ts = time.time() if now is None else now
        reconciled: list[str] = []
        registry = registry if registry is not None else CapabilityRegistry(load_defaults=True)
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND status = 'RUNNING' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?",
                (objective_id, ts),
            ).fetchall()
            for r in rows:
                payload = json.loads(r["payload_json"])
                cap = payload.get("capability")
                if cap:
                    spec = registry.get(str(cap))
                    is_idempotent = bool(spec and spec.authorized and spec.idempotent
                                         and not spec.side_effects and spec.lane == r["lane"])
                elif payload.get("action") not in (None, "noop"):
                    is_idempotent = False
                else:
                    # Legacy injected synthetic tasks, not production action grants.
                    is_idempotent = r["lane"] == "read_only" or payload.get("idempotent") is True
                if int(r["attempts"]) >= int(r["max_attempts"]):
                    next_status = "FAILED"
                elif is_idempotent:
                    next_status = "READY"
                else:
                    # F10: Non-idempotent expired tasks may have caused external effects; block instead of blind replay.
                    next_status = "BLOCKED"
                updated = conn.execute(
                    """
                    UPDATE task_nodes
                    SET status = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE objective_id = ? AND task_id = ? AND status = 'RUNNING'
                      AND lease_expires_at < ?
                    """,
                    (next_status, ts, objective_id, r["task_id"], ts),
                )
                if updated.rowcount == 1:
                    reconciled.append(r["task_id"])
        return reconciled

    def claim_specific_task(
        self,
        objective_id: str,
        task_id: str,
        *,
        worker_id: str = "worker-0",
        lease_ttl: float = 60.0,
    ) -> TaskNode | None:
        """Atomically claim a specific READY task selected by the scheduler (F7)."""
        self.refresh_readiness(objective_id)
        now = time.time()
        expires = now + max(0.05, float(lease_ttl))
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND task_id = ? AND status = 'READY'",
                (objective_id, task_id),
            ).fetchone()
            if not row:
                return None
            attempt_id = f"{worker_id}:{task_id}:{int(row['attempts']) + 1}:{int(now * 1000)}"
            updated = conn.execute(
                """
                UPDATE task_nodes
                SET status = 'RUNNING', attempts = attempts + 1, worker_id = ?, lease_expires_at = ?, attempt_id = ?, updated_at = ?
                WHERE objective_id = ? AND task_id = ? AND status = 'READY'
                """,
                (worker_id, expires, attempt_id, now, objective_id, task_id),
            )
            if updated.rowcount != 1:
                return None
            refreshed = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND task_id = ?",
                (objective_id, task_id),
            ).fetchone()
            return self._row_to_node(refreshed) if refreshed else None

    def claim_ready_tasks(
        self,
        objective_id: str,
        limit: int = 1,
        *,
        worker_id: str = "worker-0",
        lease_ttl: float = 60.0,
    ) -> list[TaskNode]:
        """Atomically transition up to `limit` READY tasks to RUNNING with worker lease (F2)."""
        self.refresh_readiness(objective_id)
        now = time.time()
        expires = now + max(1.0, float(lease_ttl))
        claimed: list[TaskNode] = []
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND status = 'READY' ORDER BY rowid ASC",
                (objective_id,),
            ).fetchall()
            for row in rows:
                if len(claimed) >= max(1, int(limit)):
                    break
                attempt_id = f"{worker_id}:{row['task_id']}:{int(row['attempts']) + 1}:{int(now * 1000)}"
                updated = conn.execute(
                    """
                    UPDATE task_nodes
                    SET status = 'RUNNING', attempts = attempts + 1, worker_id = ?, lease_expires_at = ?, attempt_id = ?, updated_at = ?
                    WHERE objective_id = ? AND task_id = ? AND status = 'READY'
                    """,
                    (worker_id, expires, attempt_id, now, objective_id, row["task_id"]),
                )
                if updated.rowcount == 1:
                    refreshed = conn.execute(
                        "SELECT * FROM task_nodes WHERE objective_id = ? AND task_id = ?",
                        (objective_id, row["task_id"]),
                    ).fetchone()
                    if refreshed:
                        claimed.append(self._row_to_node(refreshed))
        return claimed

    def verify_ownership(
        self,
        objective_id: str,
        task_id: str,
        *,
        worker_id: str | None,
        attempt_id: str | None,
    ) -> bool:
        """Return True iff worker_id and attempt_id currently own the RUNNING task (F9)."""
        if not worker_id or not attempt_id:
            return False
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT 1 FROM task_nodes
                WHERE objective_id = ? AND task_id = ? AND status = 'RUNNING'
                  AND worker_id = ? AND attempt_id = ? AND lease_expires_at >= ?
                """,
                (objective_id, task_id, worker_id, attempt_id, time.time()),
            ).fetchone()
        return row is not None

    def renew_lease(
        self,
        objective_id: str,
        task_id: str,
        *,
        worker_id: str,
        attempt_id: str,
        lease_ttl: float = 60.0,
    ) -> bool:
        """Extend lease_expires_at only if worker_id and attempt_id still own the RUNNING task (R1)."""
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            now = time.time()
            expires = now + max(0.05, float(lease_ttl))
            cur = conn.execute(
                """
                UPDATE task_nodes
                SET lease_expires_at = ?, updated_at = ?
                WHERE objective_id = ? AND task_id = ? AND status = 'RUNNING'
                  AND worker_id = ? AND attempt_id = ? AND lease_expires_at >= ?
                """,
                (expires, now, objective_id, task_id, worker_id, attempt_id, now),
            )
        return cur.rowcount == 1

    def mark_status(
        self,
        objective_id: str,
        task_id: str,
        status: str,
        *,
        receipt: dict[str, Any] | None = None,
        expected_worker_id: str | None = None,
        expected_attempt_id: str | None = None,
    ) -> bool:
        if status not in VALID_TASK_STATUSES:
            raise ValueError(f"Unsupported task status: {status}")
        now = time.time()
        receipt_json = json.dumps(receipt) if receipt is not None else None
        where = "objective_id = ? AND task_id = ?"
        params: list[Any] = []
        if expected_worker_id is not None:
            where += " AND worker_id = ?"
            params.append(expected_worker_id)
        if expected_attempt_id is not None:
            where += " AND attempt_id = ?"
            params.append(expected_attempt_id)
        with closing(self._connect()) as conn, conn:
            if receipt is not None:
                cur = conn.execute(
                    f"UPDATE task_nodes SET status = ?, receipt_json = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ? WHERE {where}",
                    (status, receipt_json, now, objective_id, task_id, *params),
                )
            else:
                cur = conn.execute(
                    f"UPDATE task_nodes SET status = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ? WHERE {where}",
                    (status, now, objective_id, task_id, *params),
                )
        self.refresh_readiness(objective_id)
        return cur.rowcount == 1
