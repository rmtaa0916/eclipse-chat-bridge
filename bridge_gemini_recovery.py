"""Health hook inside the managed watcher, using the shared headless guard.

Health observations and retry bookkeeping require no model calls. The existing
worker remains the only task executor and retains its checkpoint/admission gates.
"""
from pathlib import Path
import time

_last_tick = 0.0


def _handoff(root):
    from bridge_telegram_runtime import configuration
    import os
    try:
        config = configuration(os.environ, state_dir=root)
    except (OSError, ValueError, TypeError):
        return None
    if config is None:
        return None
    from correction_journal import Journal
    from escalation_handoff import Handoff
    return Handoff(Journal(Path(root) / "correction_journal.sqlite"), config[2], config[3])


def escalate(root, state, handoff_factory=_handoff):
    if state.get("status") != "EXHAUSTED" or state.get("attempts") != 3:
        return "NOT_EXHAUSTED"
    h = handoff_factory(root)
    if h is None:
        return "TELEGRAM_NOT_CONFIGURED"
    try:
        from correction_policy import Evidence
        from dataclasses import asdict
        import json
        task = "gemini-headless-" + state["outage"]
        event = "headless-exhausted"
        # Publish complete context atomically so the existing Telegram thread cannot
        # claim an incomplete notification between two database transactions.
        reason = ("Gemini headless connection on port 9333 unavailable after three bounded recovery attempts. "
                  "Inspect provider availability; retry explicitly after repair, pause recovery, or reply with "
                  "BRIDGE instruction: followed by custom instructions. Existing task checkpoint and session "
                  "authorization are still required.")
        evidence = json.dumps(asdict(Evidence(False, state["outage"], approval_required=True)), sort_keys=True)
        with h.j.tx():
            if h.j.get(task, event) is None:
                h.j.db.execute("INSERT OR IGNORE INTO task(id,lim,repeat_lim) VALUES(?,0,2)", (task,))
                h.j.db.execute("INSERT INTO decision VALUES(?,?,?,?,?,?,?,NULL)",
                               (task, event, evidence, "ESCALATE", reason, 0, "PENDING"))
        # Existing Telegram outbox owns dispatch, recipient checks and ambiguous-send deduplication.
        return "ESCALATION_PERSISTED"
    finally:
        h.j.close()


def dispositions(root, handoff_factory=_handoff):
    h = handoff_factory(root)
    if h is None:
        return "DISABLED"
    try:
        from eclipse_gemini_recovery import RecoveryGate, atomic_json
        gate = RecoveryGate()
        state = gate.load()
        pending = h.j.db.execute("SELECT task,event FROM escalation_outbox WHERE task LIKE 'gemini-headless-%' "
            "AND event='headless-exhausted' AND state IN ('DECIDED','APPLYING') ORDER BY rowid LIMIT 1").fetchone()
        if not pending:
            return "NO_DECISION"
        task, event = pending["task"], pending["event"]
        row = h.get(task, event)
        row = h.claim_decision(task, event) if row["state"] == "DECIDED" else row
        if row is None:
            return "CLAIMED_ELSEWHERE"
        identity = task + ":" + event
        if task != "gemini-headless-" + state["outage"] and state.get("operator_event") != identity:
            h.finish(task, event, "stale-provider-decision")
            return "STALE_DECISION"
        if row["choice"] == "retry":
            gate.operator_retry(identity)
        elif row["choice"] in ("pause", "terminate", "switch_provider", "custom"):
            # Custom text is evidence for the operator, never a shell command or task approval.
            with gate.locked():
                atomic_json(gate.stop, {"event": identity, "choice": row["choice"]})
        h.finish(task, event, "provider-decision-recorded:" + row["choice"])
        return "DECISION_" + row["choice"].upper()
    finally:
        h.j.close()


def recovery_tick(state_dir, execution_mode="auto", stop_event=None):
    global _last_tick
    now = time.monotonic()
    if stop_event is not None and stop_event.is_set():
        return "STOPPING"
    if now - _last_tick < 30:
        return "THROTTLED"
    _last_tick = now
    if execution_mode != "auto":
        return "CONFIRM_MODE"
    from eclipse_gemini_recovery import guard_step, RecoveryDeferred
    import eclipse_gemini_headless_guard as guard
    try:
        dispositions(state_dir)
        if stop_event is not None and stop_event.is_set():
            return "STOPPING"
        state = guard_step(guard)
        if state["status"] == "EXHAUSTED":
            escalate(state_dir, state)
        return state["status"]
    except RecoveryDeferred as exc:
        return str(exc)
