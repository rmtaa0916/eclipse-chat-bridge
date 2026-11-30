"""Live Telegram decision gateway, originating ChatGPT generator, and runtime tick (F16, F17, Phase 4)."""
from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Callable

from bridge_capability_registry import CapabilityRegistry
from bridge_decision_engine import DecisionEngine
from bridge_decision_journal import DecisionJournal
from bridge_decision_validator import DecisionValidator
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_instruction_interpreter import InstructionInterpreter
from bridge_scheduler import MultiLaneScheduler


class TelegramDecisionGateway:
    """Validates Telegram senders, presented choices, checkpoints, and custom instructions (F17)."""

    def __init__(
        self,
        engine: GoalEngine,
        *,
        registry: CapabilityRegistry | None = None,
        bus: EventBus | None = None,
        ai_generator: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> None:
        self.engine = engine
        self.registry = registry or CapabilityRegistry(load_defaults=True)
        self.bus = bus or EventBus(engine.db_path)
        self.journal = DecisionJournal(engine.db_path)
        self.validator = DecisionValidator(self.registry)
        self.decision_engine = DecisionEngine(self.validator, self.journal, ai_generator=ai_generator)
        self.interpreter = InstructionInterpreter(self.engine, registry=self.registry)

    def present_decision(
        self,
        context: dict[str, Any],
        *,
        send_fn: Callable[[str], Any] | None = None,
    ) -> dict[str, Any]:
        """Generate choices via originating AI session (or send blocker notice if unavailable) and deliver."""
        proposal = self.decision_engine.propose(context)
        if send_fn is not None:
            send_fn(proposal["telegram_text"])
        return proposal

    def handle_telegram_reply(
        self,
        *,
        sender_id: str | int,
        allowed_senders: set[str] | set[int] | list[str],
        decision_id: str,
        reply_text: str,
        current_checkpoint_hash: str,
    ) -> dict[str, Any]:
        """Strictly validate sender, decision, choice membership, checkpoint, and instructions (F17)."""
        allowed = {str(s) for s in allowed_senders}
        if str(sender_id) not in allowed:
            return {"accepted": False, "reason": "unauthorized_sender"}

        dec = self.journal.get(decision_id)
        if dec is None:
            return {"accepted": False, "reason": "unknown_decision"}

        text = reply_text.strip()
        choices = dec["choices"]
        selected_id: str | None = None
        custom_instruction: str | None = None

        if text.lower().startswith("modify instructions:"):
            selected_id = "modify_instructions"
            custom_instruction = text.split(":", 1)[1].strip()
        elif text.isdigit():
            idx = int(text) - 1
            if 0 <= idx < len(choices):
                selected_id = str(choices[idx]["id"])
        else:
            for c in choices:
                if str(c["id"]).lower() == text.lower() or str(c["label"]).lower() == text.lower():
                    selected_id = str(c["id"])
                    break

        if selected_id is None:
            return {"accepted": False, "reason": "invalid_choice_selection"}

        if selected_id == "modify_instructions" and not custom_instruction:
            return {"accepted": False, "reason": "empty_modify_instruction"}

        res = self.journal.resolve(
            decision_id,
            selected_choice_id=selected_id,
            current_checkpoint_hash=current_checkpoint_hash,
            custom_instruction=custom_instruction,
        )
        if not res.get("accepted"):
            return res

        if selected_id == "modify_instructions" and custom_instruction:
            interp = self.interpreter.apply(dec["objective_id"], custom_instruction)
            res["instruction_result"] = interp

        self.bus.publish(
            "decision.resolved",
            {"decision_id": decision_id, "selected_choice_id": selected_id},
            objective_id=dec["objective_id"],
            dedupe_key=f"dec_resolved:{decision_id}",
        )
        return res


def build_agentic_status_snapshot(db_path: Path) -> dict[str, Any]:
    """Read persisted agentic objectives, task counts, and pending decisions for Control Center (P10)."""
    db = Path(db_path)
    if not db.is_file():
        return {"objectives": [], "pending_decisions": 0, "pending_events": 0}
    with closing(sqlite3.connect(str(db), timeout=5.0)) as conn:
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        objectives: list[dict[str, Any]] = []
        if "objectives" in tables:
            for obj in conn.execute("SELECT objective_id, title, status, steps_used, budget_max_steps FROM objectives ORDER BY updated_at DESC LIMIT 5").fetchall():
                counts: dict[str, int] = {}
                if "task_nodes" in tables:
                    for tr in conn.execute("SELECT status, COUNT(*) AS c FROM task_nodes WHERE objective_id = ? GROUP BY status", (obj["objective_id"],)).fetchall():
                        counts[str(tr["status"])] = int(tr["c"])
                objectives.append({
                    "objective_id": obj["objective_id"],
                    "title": obj["title"],
                    "status": obj["status"],
                    "steps_used": int(obj["steps_used"]),
                    "budget_max_steps": int(obj["budget_max_steps"]),
                    "tasks": counts,
                })
        pending_decisions = 0
        if "decision_journal" in tables:
            pending_decisions = int(conn.execute("SELECT COUNT(*) FROM decision_journal WHERE status = 'PENDING'").fetchone()[0])
        pending_events = 0
        if "bridge_events" in tables:
            pending_events = int(conn.execute("SELECT COUNT(*) FROM bridge_events WHERE status != 'ACKED'").fetchone()[0])
    return {
        "objectives": objectives,
        "pending_decisions": pending_decisions,
        "pending_events": pending_events,
    }


def agentic_runtime_tick(state_dir: Path, *, enabled: bool | None = None) -> dict[str, Any]:
    """Feature-flagged managed watcher tick for agentic event dispatch and lock reconciliation."""
    is_enabled = (os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1") if enabled is None else bool(enabled)
    if not is_enabled:
        return {"enabled": False}

    db_path = Path(state_dir) / "bridge_goals.db"
    bus = EventBus(db_path)
    dispatched = bus.dispatch_pending(limit=25)
    cleaned_locks = MultiLaneScheduler(db_path=db_path).reconcile_expired_locks()
    snapshot = build_agentic_status_snapshot(db_path)
    (Path(state_dir) / "agentic_status.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    return {
        "enabled": True,
        "dispatched_events": len(dispatched),
        "cleaned_locks": cleaned_locks,
        "snapshot": snapshot,
    }
