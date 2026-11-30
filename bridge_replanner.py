"""Evidence-driven bounded replanner for DAG task failures and missing capabilities (P3, D07, D08, D11)."""
from __future__ import annotations

from contextlib import closing
import json
import time
from typing import Any

from bridge_capability_registry import CapabilityRegistry
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine


class Replanner:
    """Revises task graphs on capability gaps or technical failures within bounded retry limits."""

    def __init__(
        self,
        engine: GoalEngine,
        registry: CapabilityRegistry,
        *,
        bus: EventBus | None = None,
        max_replans_per_task: int = 2,
    ) -> None:
        self.engine = engine
        self.registry = registry
        self.bus = bus
        self.max_replans_per_task = max(1, int(max_replans_per_task))

    def replan_on_failure(
        self,
        objective_id: str,
        failed_task_id: str,
        *,
        reason: str,
        required_capability: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Attempt bounded replanning using verified evidence and authorized alternatives."""
        node = self.engine.graph.get_task(objective_id, failed_task_id)
        if node is None:
            raise KeyError(f"Unknown task: {objective_id}/{failed_task_id}")

        plan_mem = self.engine.store.get_memory(objective_id, "task")
        replan_counts = dict(plan_mem.get("replan_counts") or {})
        count = int(replan_counts.get(failed_task_id, 0))
        if count >= self.max_replans_per_task:
            self.engine.graph.mark_status(objective_id, failed_task_id, "WAITING_APPROVAL")
            if self.bus is not None:
                self.bus.publish(
                    "decision.required",
                    {"task_id": failed_task_id, "reason": "replan_budget_exhausted", "detail": reason},
                    objective_id=objective_id,
                    dedupe_key=f"decision:{objective_id}:{failed_task_id}:exhausted",
                )
            return {"action": "escalated", "reason": "replan_budget_exhausted", "task_id": failed_task_id}

        replan_counts[failed_task_id] = count + 1
        self.engine.store.put_memory(objective_id, "task", "replan_counts", replan_counts)

        if required_capability:
            res = self.registry.resolve_or_alternative(required_capability, allow_approval_escalation=True)
            if res["available"] and res.get("fallback_used"):
                alt_spec = res["spec"]
                alt_task_id = f"{failed_task_id}__alt_{alt_spec.name}"
                if self.engine.graph.get_task(objective_id, alt_task_id) is None:
                    self.engine.graph.add_task(
                        objective_id,
                        alt_task_id,
                        f"{node.title} (fallback: {alt_spec.name})",
                        lane=alt_spec.lane,
                        depends_on=node.depends_on,
                        max_attempts=node.max_attempts,
                        payload={**node.payload, "capability": alt_spec.name, "fallback_for": failed_task_id, "idempotent": alt_spec.idempotent},
                    )
                self._rewire_dependents(objective_id, failed_task_id, alt_task_id)
                self.engine.graph.mark_status(
                    objective_id,
                    failed_task_id,
                    "SUPERSEDED",
                    receipt={"superseded_by": alt_task_id, "reason": reason},
                )
                self.engine.graph.refresh_readiness(objective_id)
                if self.bus is not None:
                    self.bus.publish(
                        "plan.revised",
                        {"failed_task_id": failed_task_id, "replacement_task_id": alt_task_id, "capability": alt_spec.name, "evidence": evidence or {}},
                        objective_id=objective_id,
                        dedupe_key=f"replan:{objective_id}:{failed_task_id}:{alt_task_id}",
                    )
                return {"action": "replaced", "failed_task_id": failed_task_id, "replacement_task_id": alt_task_id}

        # Escalate to human decision while leaving unaffected milestones executable (D11).
        self.engine.graph.mark_status(objective_id, failed_task_id, "WAITING_APPROVAL", receipt={"reason": reason, "evidence": evidence or {}})
        if self.bus is not None:
            self.bus.publish(
                "decision.required",
                {"task_id": failed_task_id, "reason": reason, "capability": required_capability},
                objective_id=objective_id,
                dedupe_key=f"decision:{objective_id}:{failed_task_id}:{count + 1}",
            )
        return {"action": "escalated", "reason": reason, "task_id": failed_task_id}

    def _rewire_dependents(self, objective_id: str, old_dep: str, new_dep: str) -> None:
        now = time.time()
        with closing(self.engine.graph._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT task_id, depends_on_json FROM task_nodes WHERE objective_id = ?",
                (objective_id,),
            ).fetchall()
            for r in rows:
                deps = json.loads(r["depends_on_json"])
                if old_dep in deps:
                    updated = [new_dep if d == old_dep else d for d in deps]
                    conn.execute(
                        "UPDATE task_nodes SET depends_on_json = ?, updated_at = ? WHERE objective_id = ? AND task_id = ?",
                        (json.dumps(updated), now, objective_id, r["task_id"]),
                    )
