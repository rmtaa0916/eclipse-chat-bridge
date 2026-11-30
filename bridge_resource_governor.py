"""Adaptive resource governor for multi-lane BRIDGE scheduling (P8)."""
from __future__ import annotations

from dataclasses import dataclass
import os
import threading
from typing import Any, Callable

from bridge_memory_resources import can_admit_run

LANE_MIN_MEM_KIB = {
    "read_only": 64 * 1024,
    "lightweight": 256 * 1024,
    "heavy": 512 * 1024,
    "device": 256 * 1024,
    "verification": 128 * 1024,
    "delivery": 64 * 1024,
}


@dataclass(frozen=True)
class GovernorDecision:
    allowed: bool
    reason: str
    recommended_slots: int
    metrics: dict[str, Any]


class ResourceGovernor:
    """Evaluates per-lane admission using memory, aggregate reservations, browser RSS, and CPU load."""

    def __init__(
        self,
        *,
        admit_fn: Callable[..., tuple[bool, str, dict[str, Any]]] | None = None,
        load_fn: Callable[[], tuple[float, float, float]] | None = None,
        max_load_per_cpu: float = 1.5,
    ) -> None:
        self.admit_fn = admit_fn or can_admit_run
        self.load_fn = load_fn or os.getloadavg
        self.max_load_per_cpu = max_load_per_cpu
        self._lock = threading.Lock()
        self._reserved_by_key: dict[str, int] = {}

    def reserved_kib(self) -> int:
        with self._lock:
            return sum(self._reserved_by_key.values())

    def reserve(self, key: str, lane: str) -> int:
        est_kib = LANE_MIN_MEM_KIB.get(lane, 256 * 1024)
        with self._lock:
            self._reserved_by_key[key] = est_kib
            return est_kib

    def release(self, key: str) -> None:
        with self._lock:
            self._reserved_by_key.pop(key, None)

    def evaluate(self, lane: str = "lightweight", *, extra_reserved_kib: int = 0) -> GovernorDecision:
        min_kib = LANE_MIN_MEM_KIB.get(lane, 256 * 1024)
        reserved = self.reserved_kib() + max(0, int(extra_reserved_kib))
        allowed, reason, metrics = self.admit_fn(min_available_kib=min_kib + reserved)
        metrics = {**metrics, "reserved_mem_kib": reserved}
        if not allowed:
            return GovernorDecision(False, reason, 0, metrics)

        try:
            load1, _, _ = self.load_fn()
            cpus = max(1, os.cpu_count() or 1)
            load_ratio = load1 / cpus
        except OSError:
            load_ratio = 0.0

        metrics = {**metrics, "load_ratio": round(load_ratio, 3)}
        if lane in {"heavy", "lightweight"} and load_ratio > self.max_load_per_cpu:
            return GovernorDecision(False, "high_cpu_load", 0, metrics)

        effective_avail_kib = max(0, (metrics.get("mem_available_kib") or 0) - reserved)
        if lane == "read_only":
            slots = 3
        elif lane == "lightweight":
            slots = 2 if effective_avail_kib >= 512 * 1024 else 1
        else:
            slots = 1
        return GovernorDecision(True, "ok", slots, metrics)
