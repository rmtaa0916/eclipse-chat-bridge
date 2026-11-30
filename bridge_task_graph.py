"""Persistent SQLite-backed task graph and DAG dependency resolver for agentic BRIDGE."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

VALID_TASK_STATUSES = frozenset({
    "PENDING",
    "READY",
    "RUNNING",
    "WAITING_APPROVAL",
    "FAILED",
    "BLOCKED",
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
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (objective_id, task_id)
                )
                """
            )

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
        now = time.time()
        deps = list(dict.fromkeys(str(d) for d in depends_on if str(d)))
        initial_status = "PENDING" if deps else "READY"
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO task_nodes (
                    task_id, objective_id, title, lane, depends_on_json,
                    status, attempts, max_attempts, payload_json, receipt_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)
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
        """Promote PENDING tasks whose dependencies are all VERIFIED to READY."""
        nodes = self.list_tasks(objective_id)
        by_id = {n.task_id: n for n in nodes}
        now = time.time()
        with closing(self._connect()) as conn, conn:
            for node in nodes:
                if node.status != "PENDING":
                    continue
                if all(
                    (dep in by_id and by_id[dep].status == "VERIFIED")
                    for dep in node.depends_on
                ):
                    conn.execute(
                        "UPDATE task_nodes SET status = 'READY', updated_at = ? WHERE objective_id = ? AND task_id = ?",
                        (now, objective_id, node.task_id),
                    )
        return self.list_tasks(objective_id)

    def claim_ready_tasks(self, objective_id: str, limit: int = 1) -> list[TaskNode]:
        """Atomically transition up to `limit` READY tasks to RUNNING."""
        self.refresh_readiness(objective_id)
        now = time.time()
        claimed: list[TaskNode] = []
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM task_nodes WHERE objective_id = ? AND status = 'READY' ORDER BY rowid ASC LIMIT ?",
                (objective_id, max(1, int(limit))),
            ).fetchall()
            for row in rows:
                updated = conn.execute(
                    """
                    UPDATE task_nodes
                    SET status = 'RUNNING', attempts = attempts + 1, updated_at = ?
                    WHERE objective_id = ? AND task_id = ? AND status = 'READY'
                    """,
                    (now, objective_id, row["task_id"]),
                )
                if updated.rowcount == 1:
                    refreshed = conn.execute(
                        "SELECT * FROM task_nodes WHERE objective_id = ? AND task_id = ?",
                        (objective_id, row["task_id"]),
                    ).fetchone()
                    if refreshed:
                        claimed.append(self._row_to_node(refreshed))
        return claimed

    def mark_status(
        self,
        objective_id: str,
        task_id: str,
        status: str,
        *,
        receipt: dict[str, Any] | None = None,
    ) -> None:
        if status not in VALID_TASK_STATUSES:
            raise ValueError(f"Unsupported task status: {status}")
        now = time.time()
        receipt_json = json.dumps(receipt) if receipt is not None else None
        with closing(self._connect()) as conn, conn:
            if receipt is not None:
                conn.execute(
                    "UPDATE task_nodes SET status = ?, receipt_json = ?, updated_at = ? WHERE objective_id = ? AND task_id = ?",
                    (status, receipt_json, now, objective_id, task_id),
                )
            else:
                conn.execute(
                    "UPDATE task_nodes SET status = ?, updated_at = ? WHERE objective_id = ? AND task_id = ?",
                    (status, now, objective_id, task_id),
                )
        self.refresh_readiness(objective_id)
