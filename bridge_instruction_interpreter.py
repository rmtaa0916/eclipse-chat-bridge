"""Validated interpreter for custom Telegram Modify instructions (D10, F17)."""
from __future__ import annotations

from contextlib import closing
import json
import re
import sqlite3
import time
from typing import Any

from bridge_capability_registry import CapabilityRegistry
from bridge_goal_engine import GoalEngine


class InstructionInterpreter:
    """Record constraints and validated task changes in one transaction."""

    def __init__(self, engine: GoalEngine, *, registry: CapabilityRegistry | None = None) -> None:
        self.engine = engine
        self.registry = registry or CapabilityRegistry(load_defaults=True)

    def apply(self, objective_id: str, instruction_text: str, *,
              conn: sqlite3.Connection | None = None, allowed_task_ids=None) -> dict[str, Any]:
        if conn is None:
            with closing(self.engine._connect()) as owned, owned:
                owned.execute("BEGIN IMMEDIATE")
                result = self.apply(objective_id, instruction_text, conn=owned, allowed_task_ids=allowed_task_ids)
            self.engine.graph.refresh_readiness(objective_id)
            return result

        text = instruction_text.strip()
        if not text or len(text) > 4096:
            raise ValueError("invalid_instruction_length")
        obj = conn.execute("SELECT status FROM objectives WHERE objective_id=?", (objective_id,)).fetchone()
        if obj is None:
            raise KeyError(f"Unknown objective: {objective_id}")
        if obj["status"] != "ACTIVE":
            raise ValueError("objective_not_active")

        existing = conn.execute("""SELECT value_json FROM working_memory
            WHERE objective_id=? AND category='objective' AND mem_key='constraints'""",
            (objective_id,)).fetchone()
        constraints = list(json.loads(existing[0]) if existing else [])
        constraints.append(text)
        now = time.time()
        conn.execute("""INSERT INTO working_memory(objective_id,category,mem_key,value_json,updated_at)
            VALUES(?,'objective','constraints',?,?)
            ON CONFLICT(objective_id,category,mem_key) DO UPDATE SET
            value_json=excluded.value_json, updated_at=excluded.updated_at""",
            (objective_id,json.dumps(constraints),now))

        conn.execute("UPDATE objectives SET version=version+1,updated_at=? WHERE objective_id=?",
                     (now,objective_id))
        applied, rejected = ["recorded_constraint"], []
        # Free-form prose is a proposal, not a command. Only a complete,
        # unambiguous single-task directive can mutate task state.
        directive=re.fullmatch(r"(skip|defer|unblock|retry|approve)\s+([a-zA-Z0-9_-]+)",text,re.IGNORECASE)
        if directive is None:
            # Backward-compatible, explicitly bounded additive constraint.
            # Only deferral may carry this suffix; no additional command,
            # negation, conditional, or approval is interpreted from prose.
            directive=re.fullmatch(r"(skip|defer)\s+([a-zA-Z0-9_-]+)\s+and\s+keep\s+offline\s+checks",text,re.IGNORECASE)
        if directive is None:
            return {"objective_id":objective_id,"instruction":text,"applied":["recorded_constraint"],
                    "rejected":["requires_review"],"constraints":constraints}
        if allowed_task_ids is not None and directive.group(2) not in allowed_task_ids:
            return {"objective_id":objective_id,"instruction":text,"applied":["recorded_constraint"],
                    "rejected":["task_outside_decision_scope"],"constraints":constraints}
        for m in ([directive] if directive.group(1).lower() in {"skip","defer"} else []):
            tid = m.group(2)
            cur = conn.execute("""UPDATE task_nodes SET status='BLOCKED',receipt_json=?,
                worker_id=NULL,lease_expires_at=NULL,updated_at=?
                WHERE objective_id=? AND task_id=? AND status IN ('PENDING','READY','WAITING_APPROVAL','APPROVED')""",
                (json.dumps({"deferred_by_user":True}),now,objective_id,tid))
            if cur.rowcount:
                applied.append(f"deferred:{tid}")

        for m in ([directive] if directive.group(1).lower() in {"unblock","retry","approve"} else []):
            tid = m.group(2)
            row = conn.execute("SELECT * FROM task_nodes WHERE objective_id=? AND task_id=?",
                               (objective_id,tid)).fetchone()
            if row is None or row["status"] not in {"BLOCKED","WAITING_APPROVAL"}:
                continue
            if row["attempts"] >= row["max_attempts"]:
                rejected.append(f"attempts_exhausted:{tid}")
                continue
            payload = json.loads(row["payload_json"])
            cap = payload.get("capability")
            spec = self.registry.get(str(cap)) if cap else None
            if cap and (not spec or not self.registry.is_available(str(cap))[0] or spec.lane != row["lane"]):
                rejected.append(f"capability_unavailable:{tid}")
                continue
            if spec and (spec.requires_approval or spec.side_effects or not spec.idempotent):
                rejected.append(f"explicit_approval_choice_required:{tid}")
                continue
            if (not cap and payload.get("action") not in (None,"noop")) or (row["attempts"] > 0 and not spec):
                rejected.append(f"execution_evidence_required:{tid}")
                continue
            cur = conn.execute("""UPDATE task_nodes SET status='APPROVED',worker_id=NULL,
                lease_expires_at=NULL,updated_at=? WHERE objective_id=? AND task_id=?
                AND status IN ('BLOCKED','WAITING_APPROVAL')""",(now,objective_id,tid))
            if cur.rowcount:
                applied.append(f"validated_ready:{tid}")
        return {"objective_id":objective_id,"instruction":text,"applied":applied,
                "rejected":rejected,"constraints":constraints}
