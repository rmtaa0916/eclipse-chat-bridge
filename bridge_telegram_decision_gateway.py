"""Live Telegram decision gateway, originating ChatGPT generator, and runtime tick (F16, F17, Phase 4)."""
from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time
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

    def apply_resolved_decision(self, objective_id: str, decision_id: str, selected_choice_id: str) -> dict[str, Any]:
        """Execute validated side-effects for a resolved Telegram choice (I3)."""
        dec = self.journal.get(decision_id)
        if dec is None:
            return {"applied": False, "reason": "unknown_decision"}
        choice = next((c for c in dec["choices"] if str(c.get("id")) == selected_choice_id), None)
        if choice is None:
            return {"applied": False, "reason": "unknown_choice"}
        action = str(choice.get("action") or "")
        if action == "stop_objective":
            self.engine._set_objective_status(objective_id, "STOPPED")
            return {"applied": True, "action": action}
        if action == "defer_affected":
            for n in self.engine.graph.list_tasks(objective_id):
                if n.status == "WAITING_APPROVAL":
                    self.engine.graph.mark_status(objective_id, n.task_id, "BLOCKED", receipt={"deferred_by_decision": decision_id})
            return {"applied": True, "action": action}
        if action == "request_approval":
            for n in self.engine.graph.list_tasks(objective_id):
                if n.status == "WAITING_APPROVAL":
                    self.engine.graph.mark_status(objective_id, n.task_id, "READY")
            return {"applied": True, "action": action}
        return {"applied": True, "action": action}


def register_default_handlers(
    engine: GoalEngine,
    registry: CapabilityRegistry,
    bus: EventBus,
    gateway: TelegramDecisionGateway,
) -> None:
    """Register coordinator, replanner, and decision-resolution subscribers on EventBus (I1, I3)."""
    from bridge_replanner import Replanner

    replanner = Replanner(engine, registry, bus=bus)

    def _on_task_failed(ev: dict[str, Any]) -> None:
        p = ev.get("payload") or {}
        tid = p.get("task_id")
        if tid and ev.get("objective_id"):
            replanner.replan_on_failure(
                ev["objective_id"],
                str(tid),
                reason=str(p.get("reason") or "task_failed"),
                required_capability=p.get("required_capability"),
                evidence=p.get("evidence"),
            )

    def _on_decision_resolved(ev: dict[str, Any]) -> None:
        p = ev.get("payload") or {}
        if ev.get("objective_id") and p.get("decision_id") and p.get("selected_choice_id"):
            gateway.apply_resolved_decision(
                ev["objective_id"],
                str(p["decision_id"]),
                str(p["selected_choice_id"]),
            )

    def _on_decision_required(ev: dict[str, Any]) -> None:
        p = ev.get("payload") or {}
        if ev.get("objective_id"):
            gateway.present_decision({
                "objective_id": ev["objective_id"],
                "task_id": p.get("task_id"),
                "issue_type": str(p.get("reason") or "blocked_task"),
                "situation": str(p.get("detail") or p.get("reason") or "Intervention required."),
                "missing_capability": p.get("capability"),
            })

    bus.subscribe("task.failed", _on_task_failed)
    bus.subscribe("decision.required", _on_decision_required)
    bus.subscribe("decision.resolved", _on_decision_resolved)


def chatgpt_cdp_decision_generator(
    context_packet: dict[str, Any],
    *,
    conv_uuid: str = "6b0cd1b0-c4e4-83ec-b2bf-ff4f0cad256e",
    cdp_http_url: str = "http://127.0.0.1:9222",
) -> dict[str, Any] | None:
    """Ask the originating ChatGPT session over CDP for contextual JSON choices (I2)."""
    try:
        import requests
        from bridge_chatgpt_continuation import CDPClient
        from bridge_device_lifecycle import execute_with_device

        tabs = requests.get(f"{cdp_http_url}/json/list", timeout=2.0).json()
        tab = next((t for t in tabs if conv_uuid in (t.get("url") or "")), None)
        if not tab:
            return None

        prompt = (
            "BRIDGE contextual decision needed. Reply ONLY with JSON "
            '{"situation":"...","recommendation":"...","risks":"...","recommended_id":"...","choices":[{"id":"...","label":"...","action":"continue_independent|defer_affected|use_alternative|request_approval|stop_objective|inspect_evidence|modify_instructions"}]}.\n'
            f"Context: {json.dumps(context_packet, separators=(',', ':'))}"
        )

        def _ask() -> dict[str, Any] | None:
            cdp = CDPClient(tab["webSocketDebuggerUrl"])
            try:
                before = cdp.get_dom_state()
                if not cdp.submit_prompt(prompt):
                    return None
                deadline = time.time() + 60.0
                while time.time() < deadline:
                    time.sleep(2.0)
                    st = cdp.get_dom_state()
                    if st.assistant_count > before.assistant_count and not st.is_streaming and st.last_assistant_text:
                        txt = st.last_assistant_text
                        start, end = txt.find("{"), txt.rfind("}")
                        if start != -1 and end > start:
                            return json.loads(txt[start : end + 1])
                return None
            finally:
                cdp.close()

        return execute_with_device({"request_id": "bridge-decision-ai", "device_requirement": "background"}, _ask)
    except Exception:
        return None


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


_LAST_TICK_BY_DIR: dict[str, float] = {}
_LAST_SNAPSHOT_BY_DIR: dict[str, str] = {}


def agentic_runtime_tick(
    state_dir: Path,
    *,
    enabled: bool | None = None,
    min_interval_sec: float = 5.0,
    ai_generator: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Feature-flagged, throttled watcher tick with registered EventBus handlers (I1, I3, I6)."""
    is_enabled = (os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1") if enabled is None else bool(enabled)
    if not is_enabled:
        return {"enabled": False}

    key = str(state_dir)
    now = time.monotonic()
    if min_interval_sec > 0 and (now - _LAST_TICK_BY_DIR.get(key, -1e9)) < min_interval_sec:
        return {"enabled": True, "throttled": True}
    _LAST_TICK_BY_DIR[key] = now

    db_path = Path(state_dir) / "bridge_goals.db"
    engine = GoalEngine(db_path)
    registry = CapabilityRegistry(load_defaults=True)
    bus = EventBus(db_path)
    gateway = TelegramDecisionGateway(engine, registry=registry, bus=bus, ai_generator=ai_generator)
    register_default_handlers(engine, registry, bus, gateway)

    dispatched = bus.dispatch_pending(limit=25)
    cleaned_locks = MultiLaneScheduler(db_path=db_path).reconcile_expired_locks()
    snapshot = build_agentic_status_snapshot(db_path)
    serialized = json.dumps(snapshot, indent=2, sort_keys=True)
    if _LAST_SNAPSHOT_BY_DIR.get(key) != serialized:
        _LAST_SNAPSHOT_BY_DIR[key] = serialized
        (Path(state_dir) / "agentic_status.json").write_text(serialized, encoding="utf-8")
    return {
        "enabled": True,
        "throttled": False,
        "dispatched_events": len(dispatched),
        "cleaned_locks": cleaned_locks,
        "snapshot": snapshot,
    }
