"""Resource-aware multi-lane scheduler with per-lane ceilings and global/project locking (P2, F11)."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import threading
import time
from typing import Iterable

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
    ) -> None:
        self.governor = governor or ResourceGovernor()
        self.lane_ceilings = dict(lane_ceilings or DEFAULT_LANE_CEILINGS)
        self.db_path = Path(db_path) if db_path is not None else None
        self._lock = threading.Lock()
        self._active_by_lane: dict[str, int] = {}
        self._project_locks: set[str] = set()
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
                    updated_at REAL NOT NULL
                )
                """
            )

    @staticmethod
    def _lock_key(node: TaskNode) -> str:
        return f"{node.objective_id}:{node.task_id}"

    def _db_stats(self, lane: str, project_key: str) -> tuple[int, bool, int]:
        with closing(self._connect()) as conn:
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

    def can_schedule(self, node: TaskNode) -> tuple[bool, str]:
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

    def acquire(self, node: TaskNode) -> bool:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        lock_key = self._lock_key(node)
        est_kib = LANE_MIN_MEM_KIB.get(lane, 256 * 1024)
        with self._lock:
            extra_reserved = 0
            if self.db_path is not None:
                active, proj_locked, total_reserved = self._db_stats(lane, project_key)
                extra_reserved = max(0, total_reserved - self.governor.reserved_kib())
            else:
                active = self._active_by_lane.get(lane, 0)
                proj_locked = bool(project_key and project_key in self._project_locks)

            dec = self.governor.evaluate(lane, extra_reserved_kib=extra_reserved)
            if not dec.allowed:
                return False
            ceiling = min(self.lane_ceilings.get(lane, 1), dec.recommended_slots)
            if active >= ceiling or proj_locked:
                return False

            if self.db_path is not None:
                with closing(self._connect()) as conn, conn:
                    cur = conn.execute(
                        """
                        INSERT INTO scheduler_locks (lock_key, lane, project_key, reserved_kib, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(lock_key) DO NOTHING
                        """,
                        (lock_key, lane, project_key, est_kib, time.time()),
                    )
                    if cur.rowcount != 1:
                        return False
            else:
                self._active_by_lane[lane] = active + 1
                if project_key:
                    self._project_locks.add(project_key)
            self.governor.reserve(lock_key, lane)
            return True

    def release(self, node: TaskNode) -> None:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        lock_key = self._lock_key(node)
        with self._lock:
            if self.db_path is not None:
                with closing(self._connect()) as conn, conn:
                    conn.execute("DELETE FROM scheduler_locks WHERE lock_key = ?", (lock_key,))
            else:
                cur = self._active_by_lane.get(lane, 0)
                self._active_by_lane[lane] = max(0, cur - 1)
                if project_key:
                    self._project_locks.discard(project_key)
            self.governor.release(lock_key)

    def select_eligible(self, ready_nodes: Iterable[TaskNode], max_total: int = 4) -> list[TaskNode]:
        selected: list[TaskNode] = []
        for node in ready_nodes:
            if len(selected) >= max_total:
                break
            if self.acquire(node):
                selected.append(node)
        return selected
