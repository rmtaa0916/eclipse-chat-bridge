"""Adaptive resource governor for multi-lane BRIDGE scheduling (P8)."""
from __future__ import annotations

from dataclasses import dataclass
import os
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
    """Evaluates per-lane admission using memory, browser RSS, and CPU load."""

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

    def evaluate(self, lane: str = "lightweight") -> GovernorDecision:
        min_kib = LANE_MIN_MEM_KIB.get(lane, 256 * 1024)
        allowed, reason, metrics = self.admit_fn(min_available_kib=min_kib)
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

        avail_kib = metrics.get("mem_available_kib") or 0
        if lane == "read_only":
            slots = 3
        elif lane == "lightweight":
            slots = 2 if avail_kib >= 512 * 1024 else 1
        else:
            slots = 1
        return GovernorDecision(True, "ok", slots, metrics)
