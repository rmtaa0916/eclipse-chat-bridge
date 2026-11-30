"""Resource-aware multi-lane scheduler with per-lane ceilings and project locking (P2)."""
from __future__ import annotations

import threading
from typing import Iterable

from bridge_resource_governor import ResourceGovernor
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
    """Selects eligible tasks respecting per-lane concurrency ceilings, governor, and project locks."""

    def __init__(
        self,
        *,
        governor: ResourceGovernor | None = None,
        lane_ceilings: dict[str, int] | None = None,
    ) -> None:
        self.governor = governor or ResourceGovernor()
        self.lane_ceilings = dict(lane_ceilings or DEFAULT_LANE_CEILINGS)
        self._lock = threading.Lock()
        self._active_by_lane: dict[str, int] = {}
        self._project_locks: set[str] = set()

    def can_schedule(self, node: TaskNode) -> tuple[bool, str]:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        with self._lock:
            active = self._active_by_lane.get(lane, 0)
            ceiling = self.lane_ceilings.get(lane, 1)
            if active >= ceiling:
                return False, f"lane_full:{lane}"
            if project_key and project_key in self._project_locks:
                return False, f"project_locked:{project_key}"
        dec = self.governor.evaluate(lane)
        if not dec.allowed:
            return False, dec.reason
        if active >= dec.recommended_slots:
            return False, f"governor_cap:{lane}"
        return True, "ok"

    def acquire(self, node: TaskNode) -> bool:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        dec = self.governor.evaluate(lane)
        if not dec.allowed:
            return False
        with self._lock:
            active = self._active_by_lane.get(lane, 0)
            ceiling = min(self.lane_ceilings.get(lane, 1), dec.recommended_slots)
            if active >= ceiling:
                return False
            if project_key and project_key in self._project_locks:
                return False
            self._active_by_lane[lane] = active + 1
            if project_key:
                self._project_locks.add(project_key)
            return True

    def release(self, node: TaskNode) -> None:
        lane = node.lane or "lightweight"
        project_key = str((node.payload or {}).get("project_lock") or "")
        with self._lock:
            cur = self._active_by_lane.get(lane, 0)
            self._active_by_lane[lane] = max(0, cur - 1)
            if project_key:
                self._project_locks.discard(project_key)

    def select_eligible(self, ready_nodes: Iterable[TaskNode], max_total: int = 4) -> list[TaskNode]:
        selected: list[TaskNode] = []
        for node in ready_nodes:
            if len(selected) >= max_total:
                break
            if self.acquire(node):
                selected.append(node)
        return selected
