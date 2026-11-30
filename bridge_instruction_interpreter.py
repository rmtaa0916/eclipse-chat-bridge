"""Validated interpreter for custom Telegram Modify instructions (D10, F17)."""
from __future__ import annotations

import re
from typing import Any

from bridge_capability_registry import CapabilityRegistry
from bridge_goal_engine import GoalEngine


class InstructionInterpreter:
    """Safely records human constraints and applies validated plan revisions (F17)."""

    def __init__(self, engine: GoalEngine, *, registry: CapabilityRegistry | None = None) -> None:
        self.engine = engine
        self.registry = registry or CapabilityRegistry(load_defaults=True)

    def apply(self, objective_id: str, instruction_text: str) -> dict[str, Any]:
        text = instruction_text.strip()
        if not text:
            raise ValueError("Empty instruction")
        obj = self.engine.get_objective(objective_id)
        if not obj:
            raise KeyError(f"Unknown objective: {objective_id}")

        mem = self.engine.store.get_memory(objective_id, "objective")
        constraints = list(mem.get("constraints") or [])
        constraints.append(text)
        self.engine.store.put_memory(objective_id, "objective", "constraints", constraints)

        applied: list[str] = ["recorded_constraint"]
        rejected: list[str] = []
        lower = text.lower()

        for m in re.finditer(r"\b(?:skip|defer)\s+([a-zA-Z0-9_-]+)", lower):
            tid = m.group(1)
            node = self.engine.graph.get_task(objective_id, tid)
            if node is not None and node.status in {"PENDING", "READY", "WAITING_APPROVAL", "APPROVED"}:
                self.engine.graph.mark_status(objective_id, tid, "BLOCKED", receipt={"deferred_by_user": True})
                applied.append(f"deferred:{tid}")

        for m in re.finditer(r"\b(?:unblock|retry|approve)\s+([a-zA-Z0-9_-]+)", lower):
            tid = m.group(1)
            node = self.engine.graph.get_task(objective_id, tid)
            if node is None:
                continue
            # F17: Validate retry budget and capability availability before readying.
            if node.attempts >= node.max_attempts:
                rejected.append(f"attempts_exhausted:{tid}")
                continue
            cap = (node.payload or {}).get("capability")
            if cap:
                ok, reason = self.registry.is_available(str(cap))
                if not ok:
                    rejected.append(f"capability_unavailable:{tid}:{reason}")
                    continue
            spec = self.registry.get(str(cap)) if cap else None
            if spec and spec.requires_approval:
                rejected.append(f"explicit_approval_choice_required:{tid}")
                continue
            if node.status == "BLOCKED" and node.attempts > 0:
                if not (spec and spec.idempotent and not spec.side_effects and spec.lane == node.lane):
                    rejected.append(f"execution_evidence_required:{tid}")
                    continue
            if node.status in {"BLOCKED", "WAITING_APPROVAL"}:
                self.engine.graph.mark_status(objective_id, tid, "APPROVED")
                applied.append(f"validated_ready:{tid}")

        return {
            "objective_id": objective_id,
            "instruction": text,
            "applied": applied,
            "rejected": rejected,
            "constraints": constraints,
        }
