"""Interpreter for custom Telegram Modify instructions (D10)."""
from __future__ import annotations

import re
from typing import Any

from bridge_goal_engine import GoalEngine


class InstructionInterpreter:
    """Safely applies free-text human constraint revisions to an active objective."""

    def __init__(self, engine: GoalEngine) -> None:
        self.engine = engine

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
        lower = text.lower()

        # Parse structured/natural directives: "skip <task_id>" or "defer <task_id>"
        for m in re.finditer(r"\b(?:skip|defer)\s+([a-zA-Z0-9_-]+)", lower):
            tid = m.group(1)
            if self.engine.graph.get_task(objective_id, tid) is not None:
                self.engine.graph.mark_status(objective_id, tid, "BLOCKED", receipt={"deferred_by_user": True})
                applied.append(f"deferred:{tid}")

        # Parse "unblock <task_id>" or "retry <task_id>"
        for m in re.finditer(r"\b(?:unblock|retry)\s+([a-zA-Z0-9_-]+)", lower):
            tid = m.group(1)
            if self.engine.graph.get_task(objective_id, tid) is not None:
                self.engine.graph.mark_status(objective_id, tid, "READY")
                applied.append(f"readied:{tid}")

        return {"objective_id": objective_id, "instruction": text, "applied": applied, "constraints": constraints}
