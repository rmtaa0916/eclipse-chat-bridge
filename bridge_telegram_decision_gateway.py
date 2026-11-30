"""Live Telegram decision gateway, originating ChatGPT generator, and runtime tick (F16, F17, Phase 4)."""
from __future__ import annotations

from contextlib import closing
import json
import hashlib
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable
from urllib.parse import urlsplit
from uuid import UUID

from bridge_capability_registry import CapabilityRegistry
from bridge_decision_engine import DecisionEngine
from bridge_decision_journal import DecisionJournal
from bridge_decision_outbox import DecisionOutbox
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
        self.outbox = DecisionOutbox(engine.db_path)
        self.validator = DecisionValidator(self.registry)
        self.decision_engine = DecisionEngine(self.validator, self.journal, ai_generator=ai_generator)
        self.interpreter = InstructionInterpreter(self.engine, registry=self.registry)

    def present_decision(
        self,
        context: dict[str, Any],
        *,
        send_fn: Callable[[str], Any] | None = None,
        source_event_id: str | None = None,
        scope_guard: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Generate choices via originating AI session (or send blocker notice if unavailable) and deliver."""
        if scope_guard is not None and not scope_guard():
            return {"status": "SCOPE_REVOKED", "decision_id": "", "choices": []}
        enriched = dict(context)
        obj_id = str(enriched["objective_id"])
        if not enriched.get("checkpoint_hash"):
            enriched["checkpoint_hash"] = self.engine.current_checkpoint_hash(obj_id)
        if not enriched.get("origin_conv_uuid"):
            obj_mem = self.engine.store.get_memory(obj_id, "objective")
            if obj_mem.get("origin_conv_uuid"):
                enriched["origin_conv_uuid"] = obj_mem["origin_conv_uuid"]
        proposal = self.decision_engine.propose(
            enriched, source_event_id=source_event_id, queue_delivery=send_fn is not None,
            scope_guard=scope_guard,
        )
        if send_fn is not None and proposal.get("status") in {"PENDING", "WAITING_AI_SESSION"}:
            stage = "waiting" if proposal["status"] == "WAITING_AI_SESSION" else "choices"
            status = self.outbox.deliver(proposal["decision_id"], stage, send_fn,
                checkpoint_current=self._checkpoint_current if source_event_id else None,
                scope_guard=scope_guard)
            proposal["delivery_status"] = status
            proposal["delivery_confirmed"] = status == "SENT"
        return proposal

    def _checkpoint_current(self, objective_id: str, checkpoint_hash: str) -> bool:
        try:
            return self.engine.current_checkpoint_hash(objective_id) == checkpoint_hash
        except KeyError:
            return False

    def resume_waiting_decision(
        self,
        decision_id: str,
        *,
        send_fn: Callable[[str], Any] | None = None,
        scope_guard: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Resume only via an explicitly supplied, authorized originating-session adapter."""
        if scope_guard is not None and not scope_guard():
            return {"status": "SCOPE_REVOKED", "decision_id": decision_id}
        dec = self.journal.get(decision_id)
        if not dec or dec["status"] != "WAITING_AI_SESSION":
            return {"status": "CONFLICT", "decision_id": decision_id}
        if self.engine.current_checkpoint_hash(dec["objective_id"]) != dec["checkpoint_hash"]:
            return {"status": "STALE_REJECTED", "decision_id": decision_id}
        if self.decision_engine.ai_generator is None:
            return {"status": "WAITING_AI_SESSION", "decision_id": decision_id}
        packet = json.loads(dec["situation"])
        rebind_mem = self.engine.store.get_memory(dec["objective_id"], "objective").get("origin_session_rebind")
        if isinstance(rebind_mem, dict):
            # Bind the resumed packet to the rebound session and pass through to propose();
            # pre-rebind AI responses stamped with from_conv_uuid or pre-rebind timestamps are rejected.
            packet = {**packet, "origin_conv_uuid": rebind_mem.get("to_conv_uuid")}
        proposal = self.decision_engine.propose(
            packet, waiting_decision_id=decision_id, queue_delivery=send_fn is not None,
            scope_guard=scope_guard,
        )
        if scope_guard is not None and not scope_guard():
            return {"status": "SCOPE_REVOKED", "decision_id": decision_id}
        if proposal.get("status") == "PENDING" and send_fn is not None:
            status = self.outbox.deliver(decision_id, "choices", send_fn,
                                         checkpoint_current=self._checkpoint_current,
                                         scope_guard=scope_guard)
            proposal["delivery_status"] = status
            proposal["delivery_confirmed"] = status == "SENT"
        return proposal

    def handle_telegram_reply(
        self,
        *,
        sender_id: str | int,
        allowed_senders: set[str] | set[int] | list[str],
        decision_id: str,
        reply_text: str,
        current_checkpoint_hash: str,
        authorize: Callable[[sqlite3.Connection, sqlite3.Row], bool] | None = None,
        strict_modify=False,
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

        if custom_instruction and len(custom_instruction) > 4096:
            return {"accepted": False, "reason": "instruction_too_long"}

        def persist_resolution(conn, row):
            extra = {}
            if selected_id == "modify_instructions" and custom_instruction:
                affected=frozenset(json.loads(row["affected_tasks_json"]))
                # Legacy trusted direct gateway callers may explicitly work at
                # objective scope; managed receipt-bound replies never inherit it.
                scope=affected if affected or authorize is not None else None
                extra["instruction_result"] = self.interpreter.apply(
                    row["objective_id"], custom_instruction, conn=conn,
                    allowed_task_ids=scope)
                if strict_modify:
                    # Narrow staging directive only, no task replacement.
                    # A failed validation raises, rolling back the journal
                    # resolution and all instruction effects together.
                    if (authorize is None or custom_instruction.lower()!="approve gate" or affected!={"gate"}
                            or extra["instruction_result"]["rejected"]
                            or "validated_ready:gate" not in extra["instruction_result"]["applied"]):
                        raise PermissionError("invalid_scoped_modify")
                    node=conn.execute("SELECT payload_json,attempts,status FROM task_nodes WHERE objective_id=? AND task_id='gate'",(row["objective_id"],)).fetchone()
                    if not node or node["status"]!="APPROVED" or node["attempts"]!=0:
                        raise PermissionError("modify_gate_state_changed")
                    payload=json.loads(node["payload_json"])
                    receipt={"approved_by_decision":decision_id,"capability":payload.get("capability"),
                        "payload_sha256":hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest(),
                        "approved_attempts":0,"plan_change":"WAITING_APPROVAL_TO_APPROVED","prior_checkpoint":row["checkpoint_hash"]}
                    conn.execute("UPDATE task_nodes SET receipt_json=? WHERE objective_id=? AND task_id='gate'",
                        (json.dumps(receipt),row["objective_id"]))
                    outcome={"applied":True,"action":"modify_instructions","updated_tasks":["gate"],"plan_change":receipt}
                    conn.execute("INSERT INTO decision_application_receipts VALUES(?,?,?,?,?)",
                        (decision_id,row["objective_id"],selected_id,json.dumps(outcome),time.time()))
            self.bus.publish_in_transaction(
                conn, "decision.resolved",
                {"decision_id": decision_id, "selected_choice_id": selected_id},
                objective_id=row["objective_id"], dedupe_key=f"dec_resolved:{decision_id}")
            return extra

        res = self.journal.resolve(
            decision_id, selected_choice_id=selected_id,
            current_checkpoint_hash=current_checkpoint_hash,
            custom_instruction=custom_instruction,
            live_checkpoint=lambda oid, conn: self.engine.current_checkpoint_hash(oid, conn=conn),
            on_resolved=persist_resolution, authorize=authorize,
        )
        if res.get("accepted") and selected_id == "modify_instructions":
            self.engine.graph.refresh_readiness(dec["objective_id"])
        return res

    def apply_resolved_decision(self, objective_id: str, decision_id: str, selected_choice_id: str, *, scope_guard=None) -> dict[str, Any]:
        """Execute task-scoped, journal-verified side-effects for a resolved Telegram choice (I3, B5)."""
        dec = self.journal.get(decision_id)
        if dec is None:
            return {"applied": False, "reason": "unknown_decision"}
        if dec["objective_id"] != objective_id:
            return {"applied": False, "reason": "objective_mismatch"}
        if dec["status"] != "RESOLVED" or dec["selected_choice_id"] != selected_choice_id:
            return {"applied": False, "reason": "decision_not_resolved_with_choice"}
        # B5: Revalidate checkpoint for actions that promote tasks to executable states.
        #     Safe actions (stop_objective, defer_affected) are exempt from drift checks.
        choice = next((c for c in dec["choices"] if str(c.get("id")) == selected_choice_id), None)
        if choice is None:
            return {"applied": False, "reason": "unknown_choice"}
        action = str(choice.get("action") or "")
        affected = set(dec.get("affected_task_ids") or [])
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked")
        # Guarded staging stop/defer uses a single transaction and a fresh
        # grant check before state mutation. Legacy callers remain unchanged.
        if scope_guard is not None and action in {"stop_objective","defer_affected"}:
            with closing(self.engine._connect()) as conn,conn:
                conn.execute("BEGIN IMMEDIATE")
                if not scope_guard():raise PermissionError("contextual_scope_revoked")
                if action=="stop_objective":
                    cur=conn.execute("UPDATE objectives SET status='STOPPED',updated_at=? WHERE objective_id=? AND status='ACTIVE'",(time.time(),objective_id))
                    return {"applied":cur.rowcount==1,"action":action}
                updated=[]
                for tid in sorted(affected):
                    cur=conn.execute("""UPDATE task_nodes SET status='BLOCKED',receipt_json=?,worker_id=NULL,
                        lease_expires_at=NULL,updated_at=? WHERE objective_id=? AND task_id=? AND status='WAITING_APPROVAL'
                        AND EXISTS(SELECT 1 FROM objectives WHERE objective_id=? AND status='ACTIVE')""",
                        (json.dumps({"deferred_by_decision":decision_id}),time.time(),objective_id,tid,objective_id))
                    if cur.rowcount:updated.append(tid)
                return {"applied":bool(updated),"action":action,"updated_tasks":updated}
        if action == "stop_objective":
            self.engine._set_objective_status(objective_id, "STOPPED", active_only=True)
            return {"applied": True, "action": action}
        if action == "defer_affected":
            if not affected:
                return {"applied": False, "reason": "no_affected_tasks"}
            updated: list[str] = []
            for tid in affected:
                n = self.engine.graph.get_task(objective_id, tid)
                if n is not None and n.status == "WAITING_APPROVAL":
                    self.engine.graph.mark_status(objective_id, tid, "BLOCKED", receipt={"deferred_by_decision": decision_id})
                    updated.append(tid)
            return {"applied": True, "action": action, "updated_tasks": updated}
        if action == "request_approval":
            return {"applied": True, "action": action, "reason": "approval_requested_not_granted"}
        if action == "approve_task":
            # Serialize validation and all promotions with task/objective writers.
            with closing(sqlite3.connect(str(self.engine.db_path), timeout=10.0)) as conn, conn:
                conn.row_factory = sqlite3.Row
                conn.execute("BEGIN IMMEDIATE")
                journal = conn.execute(
                    "SELECT * FROM decision_journal WHERE decision_id=? AND objective_id=?",
                    (decision_id, objective_id),
                ).fetchone()
                if (journal is None or journal["status"] != "RESOLVED"
                        or journal["selected_choice_id"] != selected_choice_id):
                    return {"applied": False, "reason": "decision_not_resolved_with_choice"}
                choice = next((c for c in json.loads(journal["choices_json"])
                               if str(c.get("id")) == selected_choice_id), None)
                if not choice or choice.get("action") != "approve_task":
                    return {"applied": False, "reason": "invalid_approval_choice"}
                prior=conn.execute("""SELECT objective_id,selected_choice_id,outcome
                    FROM decision_application_receipts WHERE decision_id=?""",(decision_id,)).fetchone()
                if prior:
                    if prior[0]!=objective_id or prior[1]!=selected_choice_id:
                        return {"applied":False,"reason":"application_receipt_mismatch"}
                    return {"applied":False,"reason":"already_applied",
                            "application_receipt":json.loads(prior[2])}
                affected = sorted(set(json.loads(journal["affected_tasks_json"])))
                if not affected:
                    return {"applied": False, "reason": "no_affected_tasks"}
                objective = conn.execute(
                    "SELECT status FROM objectives WHERE objective_id=?", (objective_id,)
                ).fetchone()
                if objective is None or objective["status"] != "ACTIVE":
                    return {"applied": False, "reason": "objective_not_active"}
                live_cp = self.engine.current_checkpoint_hash(objective_id, conn=conn)
                recorded_cp = journal["checkpoint_hash"]
                if not recorded_cp or live_cp != recorded_cp:
                    # Retain the user's selected choice for audit but never apply
                    # approval against changed state. Existing stale-context
                    # recovery can now request a new decision.
                    conn.execute("UPDATE decision_journal SET status='STALE_REJECTED' WHERE decision_id=? AND status='RESOLVED'",
                                 (decision_id,))
                    return {"applied": False, "reason": "checkpoint_drifted",
                            "expected": recorded_cp, "current": live_cp}
                promotions = []
                for tid in affected:
                    row = conn.execute(
                        "SELECT * FROM task_nodes WHERE objective_id=? AND task_id=?",
                        (objective_id, tid),
                    ).fetchone()
                    if (row is None or row["status"] != "WAITING_APPROVAL"
                            or row["attempts"] >= row["max_attempts"]):
                        return {"applied": False, "reason": "task_not_approvable", "task_id": tid}
                    payload = json.loads(row["payload_json"])
                    cap = payload.get("capability")
                    if cap:
                        spec = self.registry.get(str(cap))
                        if (not spec or not self.registry.is_available(str(cap))[0]
                                or choice.get("required_capability") != cap
                                or row["lane"] != spec.lane):
                            return {"applied": False, "reason": "capability_not_approved", "task_id": tid}
                    elif payload.get("action") not in (None, "noop"):
                        return {"applied": False, "reason": "missing_capability", "task_id": tid}
                    receipt = {
                        "approved_by_decision": decision_id, "capability": cap,
                        "payload_sha256": hashlib.sha256(
                            json.dumps(payload, sort_keys=True).encode()
                        ).hexdigest(),
                        "approved_attempts": row["attempts"],
                    }
                    promotions.append((tid, receipt))
                # No writes until every affected task has passed all checks.
                if scope_guard is not None and not scope_guard():
                    raise PermissionError("contextual_scope_revoked")
                for tid, receipt in promotions:
                    cur = conn.execute(
                        """UPDATE task_nodes SET status='APPROVED', receipt_json=?,
                           worker_id=NULL, lease_expires_at=NULL, updated_at=?
                           WHERE objective_id=? AND task_id=? AND status='WAITING_APPROVAL'""",
                        (json.dumps(receipt), time.time(), objective_id, tid),
                    )
                    if cur.rowcount != 1:
                        raise RuntimeError("approval_scope_changed")
                outcome={"applied":True,"action":action,"updated_tasks":[tid for tid,_ in promotions]}
                conn.execute("INSERT INTO decision_application_receipts VALUES(?,?,?,?,?)",
                    (decision_id,objective_id,selected_choice_id,json.dumps(outcome),time.time()))
            self.engine.graph.refresh_readiness(objective_id)
            return outcome
        return {"applied": True, "action": action}


def send_telegram_notification(text: str) -> bool | None:
    """True = confirmed; False = known unsent; None = ambiguous, do not replay."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("ECLIPSE_TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID") or os.environ.get("ECLIPSE_TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return False
    try:
        import requests
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text},
            timeout=5.0,
        )
        body = resp.json()
        if resp.ok and isinstance(body, dict) and body.get("ok") is True:
            return True
        if (400 <= resp.status_code < 500 and resp.status_code != 429
                and isinstance(body, dict) and body.get("ok") is False):
            return False
        return None  # Includes throttling, server failures, malformed or ambiguous replies.
    except ImportError:
        return False
    except Exception:
        return None


def register_default_handlers(
    engine: GoalEngine,
    registry: CapabilityRegistry,
    bus: EventBus,
    gateway: TelegramDecisionGateway,
    *,
    send_fn: Callable[[str], Any] | None = None,
    scope_guard=None,
) -> None:
    """Register coordinator, replanner, and decision-resolution subscribers on EventBus (I1, I3, B3)."""
    from bridge_replanner import Replanner

    replanner = Replanner(engine, registry, bus=bus)
    outbound_send = send_fn or send_telegram_notification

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
                str(p["selected_choice_id"]),scope_guard=scope_guard,
            )

    def _on_decision_required(ev: dict[str, Any]) -> None:
        p = ev.get("payload") or {}
        if ev.get("objective_id"):
            tid = p.get("task_id")
            result = gateway.present_decision(
                {
                    "objective_id": ev["objective_id"],
                    "task_id": tid,
                    "affected_task_ids": [str(tid)] if tid else [],
                    "issue_type": str(p.get("reason") or "blocked_task"),
                    "situation": str(p.get("detail") or p.get("reason") or "Intervention required."),
                    "missing_capability": p.get("capability"),
                },
                send_fn=outbound_send,
                source_event_id=ev["event_id"],
                scope_guard=scope_guard,
            )
            if result.get("status") in {"SCOPE_REVOKED", "CONFLICT"}:
                raise PermissionError(f"decision_required_{result['status'].lower()}")
            # B3: Persist delivery failure for downstream retry/alerting.
            if not result.get("delivery_confirmed", True):
                bus.publish(
                    "decision.delivery_failed",
                    {"decision_id": result.get("decision_id"), "reason": "send_fn_returned_false"},
                    objective_id=ev["objective_id"],
                    dedupe_key=f"delivery_fail:{result.get('decision_id')}",
                )

    bus.subscribe("task.failed", _on_task_failed)
    bus.subscribe("decision.required", _on_decision_required)
    bus.subscribe("decision.resolved", _on_decision_resolved)


def _matches_origin_tab(tab: dict[str, Any], conv_uuid: str) -> bool:
    """An exact conversation on the expected HTTPS origin, never a substring."""
    try:
        canonical = str(UUID(conv_uuid))
        if canonical != conv_uuid:
            return False
        parsed = urlsplit(str(tab.get("url") or ""))
        return (tab.get("type") == "page" and parsed.scheme == "https"
                and parsed.netloc == "chatgpt.com"
                and parsed.path in (f"/c/{canonical}", f"/c/{canonical}/"))
    except (ValueError, TypeError, AttributeError):
        return False


def authorize_origin_rebind(
    engine: GoalEngine,
    bus: EventBus,
    *,
    objective_id: str,
    from_conv_uuid: str,
    to_conv_uuid: str,
    checkpoint_hash: str,
    reason: str = "origin_session_unavailable",
    expected_manifest_origin: str | None = None,
    scope_guard: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Explicitly rebind an objective's originating ChatGPT session with checkpoint & audit fencing (AT14)."""
    if scope_guard is None or not scope_guard():
        return {"rebound": False, "reason": "scope_guard_required_or_revoked"}
    try:
        from_canon = str(UUID(str(from_conv_uuid)))
        to_canon = str(UUID(str(to_conv_uuid)))
    except (ValueError, TypeError):
        return {"rebound": False, "reason": "invalid_conv_uuid"}
    if from_canon != from_conv_uuid or to_canon != to_conv_uuid or from_canon == to_canon:
        return {"rebound": False, "reason": "invalid_rebind_pair"}
    if expected_manifest_origin is not None and expected_manifest_origin != from_canon:
        return {"rebound": False, "reason": "manifest_origin_mismatch"}

    with closing(engine._connect()) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        if not scope_guard():
            return {"rebound": False, "reason": "scope_guard_revoked"}
        obj = conn.execute("SELECT status FROM objectives WHERE objective_id = ?", (objective_id,)).fetchone()
        if not obj or obj["status"] != "ACTIVE":
            return {"rebound": False, "reason": "objective_not_active"}
        orig_row = conn.execute(
            "SELECT value_json FROM working_memory WHERE objective_id = ? AND category = 'objective' AND mem_key = 'origin_conv_uuid'",
            (objective_id,),
        ).fetchone()
        if not orig_row or json.loads(orig_row[0]) != from_canon:
            return {"rebound": False, "reason": "origin_uuid_mismatch"}
        live_cp = engine.current_checkpoint_hash(objective_id, conn=conn)
        if not checkpoint_hash or live_cp != checkpoint_hash:
            return {"rebound": False, "reason": "checkpoint_mismatch", "current_checkpoint_hash": live_cp}

        now = time.time()
        record = {
            "objective_id": objective_id,
            "from_conv_uuid": from_canon,
            "to_conv_uuid": to_canon,
            "checkpoint_hash": live_cp,
            "reason": str(reason or "origin_session_unavailable")[:200],
            "authorized_at": now,
        }
        record["rebind_digest"] = hashlib.sha256(
            json.dumps(
                {k: record[k] for k in ("objective_id", "from_conv_uuid", "to_conv_uuid", "checkpoint_hash", "reason")},
                sort_keys=True,
            ).encode()
        ).hexdigest()
        conn.execute(
            """INSERT INTO working_memory (objective_id, category, mem_key, value_json, updated_at)
               VALUES (?, 'objective', 'origin_session_rebind', ?, ?)
               ON CONFLICT(objective_id, category, mem_key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at""",
            (objective_id, json.dumps(record), now),
        )
        bus.publish_in_transaction(
            conn,
            "session.rebound",
            {"from_conv_uuid": from_canon, "to_conv_uuid": to_canon, "checkpoint_hash": live_cp, "rebind_digest": record["rebind_digest"]},
            objective_id=objective_id,
            dedupe_key=f"rebind:{objective_id}:{record['rebind_digest']}",
        )
    return {"rebound": True, **record}


def resolve_authorized_origin_uuid(
    engine: GoalEngine,
    objective_id: str,
    *,
    manifest_origin_uuid: str | None,
    rebind_grant: dict[str, Any] | None = None,
    scope_guard: Callable[[], bool] | None = None,
) -> str | None:
    """Resolve the currently authorized originating ChatGPT session UUID, or None (AT05, AT14)."""
    if scope_guard is not None and not scope_guard():
        return None
    if not manifest_origin_uuid:
        return None
    try:
        if str(UUID(str(manifest_origin_uuid))) != manifest_origin_uuid:
            return None
    except (ValueError, TypeError):
        return None

    with closing(engine._connect()) as conn:
        orig_row = conn.execute(
            "SELECT value_json FROM working_memory WHERE objective_id = ? AND category = 'objective' AND mem_key = 'origin_conv_uuid'",
            (objective_id,),
        ).fetchone()
        if not orig_row or json.loads(orig_row[0]) != manifest_origin_uuid:
            return None
        rebind_row = conn.execute(
            "SELECT value_json FROM working_memory WHERE objective_id = ? AND category = 'objective' AND mem_key = 'origin_session_rebind'",
            (objective_id,),
        ).fetchone()
        if rebind_grant is None:
            # Once an active rebind exists, never silently fall back to the old session.
            return None if rebind_row is not None else manifest_origin_uuid
        if not rebind_row:
            return None
        stored = json.loads(rebind_row[0])
        live_cp = engine.current_checkpoint_hash(objective_id, conn=conn)
        if (
            rebind_grant.get("objective_id") != objective_id
            or rebind_grant.get("from_conv_uuid") != manifest_origin_uuid
            or rebind_grant.get("to_conv_uuid") != stored.get("to_conv_uuid")
            or rebind_grant.get("checkpoint_hash") != live_cp
            or stored.get("checkpoint_hash") != live_cp
            or stored.get("from_conv_uuid") != manifest_origin_uuid
            or (rebind_grant.get("rebind_digest") is not None and rebind_grant.get("rebind_digest") != stored.get("rebind_digest"))
        ):
            return None
        return str(stored["to_conv_uuid"])


def chatgpt_cdp_decision_generator(
    context_packet: dict[str, Any],
    *,
    conv_uuid: str | None = None,
    cdp_http_url: str = "http://127.0.0.1:9222",
    scope_guard: Callable[[], bool] | None = None,
) -> dict[str, Any] | None:
    """Ask the authorized originating ChatGPT session over CDP for contextual JSON choices (I2, B2, AT04)."""
    # Only the explicitly authorized caller may specify the origin binding.
    if scope_guard is not None and not scope_guard():
        return None
    target_uuid = str(conv_uuid or "")
    if not target_uuid or context_packet.get("origin_conv_uuid") != target_uuid:
        return None
    try:
        import requests
        from bridge_chatgpt_continuation import CDPClient
        from bridge_device_lifecycle import execute_with_device

        tabs = requests.get(f"{cdp_http_url}/json/list", timeout=2.0).json()
        matching = [t for t in tabs if _matches_origin_tab(t, target_uuid)]
        if len(matching) != 1:
            return None
        tab = matching[0]
        ws_url = tab.get("webSocketDebuggerUrl")
        if not ws_url:
            return None

        import uuid
        request_nonce = uuid.uuid4().hex[:12]
        prompt = (
            "BRIDGE contextual decision needed. Reply ONLY with JSON "
            f'{{"request_nonce":"{request_nonce}","situation":"...","recommendation":"...","risks":"...","recommended_id":"...","choices":[{{"id":"...","label":"...","action":"continue_independent|defer_affected|use_alternative|request_approval|approve_task|stop_objective|inspect_evidence|modify_instructions"}}]}}.\n'
            f"Context: {json.dumps(context_packet, separators=(',', ':'))}"
        )

        def _ask() -> dict[str, Any] | None:
            # B2 + AT05: Re-verify tab and scope authorization before submitting.
            if scope_guard is not None and not scope_guard():
                return None
            recheck = requests.get(f"{cdp_http_url}/json/list", timeout=2.0).json()
            matching = [t for t in recheck if _matches_origin_tab(t, target_uuid)]
            live = matching[0] if len(matching) == 1 else None
            if not live or live.get("id") != tab.get("id") or live.get("webSocketDebuggerUrl") != ws_url:
                return None  # Session no longer authorized
            cdp = CDPClient(ws_url)
            try:
                before = cdp.get_dom_state()
                if scope_guard is not None and not scope_guard():
                    return None
                if not cdp.submit_prompt(prompt):
                    return None
                deadline = time.time() + 60.0
                while time.time() < deadline:
                    time.sleep(2.0)
                    if scope_guard is not None and not scope_guard():
                        return None
                    st = cdp.get_dom_state()
                    changed = (st.assistant_count > before.assistant_count) or bool(
                        st.last_assistant_text and st.last_assistant_text != before.last_assistant_text
                    )
                    if changed and not st.is_streaming and st.last_assistant_text:
                        txt = st.last_assistant_text
                        candidates = [txt.rsplit("ChatGPT said:", 1)[-1], txt] if "ChatGPT said:" in txt else [txt]
                        decoder = json.JSONDecoder()
                        parsed = None
                        for cand in candidates:
                            idx = cand.find("{")
                            while idx != -1:
                                try:
                                    obj, _ = decoder.raw_decode(cand, idx)
                                    if isinstance(obj, dict) and obj.get("request_nonce") == request_nonce:
                                        parsed = obj
                                        break
                                except json.JSONDecodeError:
                                    pass
                                idx = cand.find("{", idx + 1)
                            if parsed is not None:
                                break
                        if parsed is not None:
                                return {**parsed, "_bridge_origin_uuid": target_uuid}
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
        waiting_ai=0
        exhausted=0
        if "decision_journal" in tables:
            waiting_ai=int(conn.execute("SELECT COUNT(*) FROM decision_journal WHERE status='WAITING_AI_SESSION'").fetchone()[0])
            exhausted=int(conn.execute("SELECT COUNT(*) FROM decision_journal WHERE status='RECOVERY_EXHAUSTED'").fetchone()[0])
        pending_events = 0
        if "bridge_events" in tables:
            pending_events = int(conn.execute("SELECT COUNT(*) FROM bridge_events WHERE status != 'ACKED'").fetchone()[0])
    return {
        "objectives": objectives,
        "pending_decisions": pending_decisions,
        "pending_events": pending_events,
        "waiting_ai_decisions": waiting_ai,
        "recovery_exhausted": exhausted,
    }


_LAST_TICK_BY_DIR: dict[str, float] = {}
_LAST_SNAPSHOT_BY_DIR: dict[str, str] = {}


def agentic_runtime_tick(
    state_dir: Path,
    *,
    enabled: bool | None = None,
    min_interval_sec: float = 5.0,
    ai_generator: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    executor: Callable[[Any], dict[str, Any]] | None = None,
    authorized_roots: dict[str, Path] | None = None,
    allowed_objectives: frozenset[str] | None = None,
    waiting_response_provider: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    send_fn: Callable[[str], Any] | None = None,
    scope_guard=None,
    max_workers=4,
) -> dict[str, Any]:
    """Feature-flagged, throttled watcher tick with objective dispatch & registered handlers (B1-B3, I1, I6)."""
    is_enabled = (os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1") if enabled is None else bool(enabled)
    if not is_enabled:
        return {"enabled": False}

    key = str(state_dir)
    now = time.monotonic()
    if min_interval_sec > 0 and (now - _LAST_TICK_BY_DIR.get(key, -1e9)) < min_interval_sec:
        return {"enabled": True, "throttled": True}
    _LAST_TICK_BY_DIR[key] = now

    from bridge_worker_pool import AgenticWorkerPool, build_scoped_executor

    db_path = Path(state_dir) / "bridge_goals.db"
    engine = GoalEngine(db_path)
    registry = CapabilityRegistry(load_defaults=True)
    bus = EventBus(db_path)
    # An objective's stored conversation UUID is not an authorization grant.
    # The originating-session adapter must be explicitly supplied by a trusted caller.
    effective_ai = ai_generator
    gateway = TelegramDecisionGateway(engine, registry=registry, bus=bus, ai_generator=effective_ai)
    if scope_guard is not None and not scope_guard():
        return {"enabled":True,"blocked":"contextual_scope_revoked"}
    register_default_handlers(engine, registry, bus, gateway, send_fn=send_fn,scope_guard=scope_guard)

    dispatched_cycles: list[dict[str, Any]] = []
    # B1: Use provided executor or fall back to safe default_managed_executor.
    effective_executor = executor if executor is not None else build_scoped_executor(authorized_roots or {})
    pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(db_path=db_path, registry=registry), registry=registry,max_workers=max_workers)
    with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
        active_objs = [
            r[0]
            for r in conn.execute("SELECT objective_id FROM objectives WHERE status = 'ACTIVE'").fetchall()
        ]
    if allowed_objectives is not None:
        active_objs = [oid for oid in active_objs if oid in allowed_objectives]
    # Apply already-journaled decisions before independent work can drift
    # their checkpoints. The event journal still owns recovery and dedupe.
    scope=sorted(active_objs)
    dispatched=[eid for oid in scope for eid in bus.dispatch_pending(
        objective_id=oid,limit=3,isolate_failures=True,only_topics={"decision.resolved"})]
    # A bounded pre-pass may leave applicable decisions pending or leased.
    # Never dispatch new work for those objectives until the backlog is drained.
    with closing(sqlite3.connect(str(db_path),timeout=5.0)) as conn:
        pending_resolution={r[0] for r in conn.execute(
            "SELECT DISTINCT objective_id FROM bridge_events WHERE topic='decision.resolved' AND status!='ACKED'")}
    for obj_id in active_objs:
        if obj_id in pending_resolution or (scope_guard is not None and not scope_guard()):continue
        if engine.get_objective(obj_id)["status"]=="ACTIVE":
            dispatched_cycles.append({"objective_id": obj_id, **pool.run_cycle(obj_id, effective_executor)})

    if allowed_objectives is None:
        dispatched += bus.dispatch_pending(limit=25, isolate_failures=True)
    else:
        dispatched += [eid for oid in sorted(allowed_objectives)
                      for eid in bus.dispatch_pending(objective_id=oid, limit=3, isolate_failures=True)]
    refreshed_contexts=gateway.journal.refresh_stale_context(
        live_checkpoint=lambda oid,c:engine.current_checkpoint_hash(oid,conn=c),
        allowed_objectives=allowed_objectives,
        scope_guard=scope_guard)
    resumed = []
    if waiting_response_provider is not None:
        for waiting in gateway.journal.list_waiting_ai():
            if allowed_objectives is not None and waiting["objective_id"] not in allowed_objectives:
                continue
            if not gateway._checkpoint_current(waiting["objective_id"], waiting["checkpoint_hash"]):
                continue
            response = waiting_response_provider(waiting)
            if response is None:
                continue
            # Provider supplied by the trusted operator. Only one response per tick.
            bound = TelegramDecisionGateway(engine, registry=registry, bus=bus,
                                            ai_generator=lambda _packet: response)
            promoted = bound.resume_waiting_decision(
                waiting["decision_id"], send_fn=send_fn or send_telegram_notification, scope_guard=scope_guard)
            if promoted.get("status") == "PENDING":
                resumed.append(promoted)
            break
    renewed_decisions=gateway.journal.renew_expired(
        live_checkpoint=lambda oid,c:engine.current_checkpoint_hash(oid,conn=c),
        allowed_objectives=allowed_objectives,
        scope_guard=scope_guard)
    delivery_recovery = gateway.outbox.retry_due(
        send_fn or send_telegram_notification, limit=2,
        checkpoint_current=gateway._checkpoint_current, allowed_objectives=allowed_objectives,
        scope_guard=scope_guard,
    )
    cleaned_locks = MultiLaneScheduler(db_path=db_path).reconcile_expired_locks()
    snapshot = build_agentic_status_snapshot(db_path)
    serialized = json.dumps(snapshot, indent=2, sort_keys=True)
    if _LAST_SNAPSHOT_BY_DIR.get(key) != serialized:
        _LAST_SNAPSHOT_BY_DIR[key] = serialized
        (Path(state_dir) / "agentic_status.json").write_text(serialized, encoding="utf-8")
    return {
        "enabled": True,
        "throttled": False,
        "dispatched_cycles": dispatched_cycles,
        "dispatched_events": len(dispatched),
        "delivery_recovery": delivery_recovery,
        "renewed_decisions": renewed_decisions,
        "refreshed_contexts": refreshed_contexts,
        "resumed_decisions": [r.get("decision_id") for r in resumed],
        "cleaned_locks": cleaned_locks,
        "snapshot": snapshot,
    }
