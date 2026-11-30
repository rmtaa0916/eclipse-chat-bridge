"""Originating-AI-session contextual decision engine (F16, D09)."""
from __future__ import annotations

from typing import Any, Callable
import hashlib
import re

from bridge_decision_outbox import DecisionOutbox

from bridge_decision_journal import DecisionJournal
from bridge_decision_validator import DecisionValidator


class DecisionEngine:
    """Requests contextual choices from the originating AI session and validates/persists them."""

    def __init__(
        self,
        validator: DecisionValidator,
        journal: DecisionJournal,
        *,
        ai_generator: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> None:
        self.validator = validator
        self.journal = journal
        self.ai_generator = ai_generator

    @staticmethod
    def build_context_packet(context: dict[str, Any]) -> dict[str, Any]:
        """Build structured context for the originating ChatGPT session (F16)."""
        return {
            "objective_id": str(context["objective_id"]),
            "objective_title": str(context.get("objective_title") or context["objective_id"]),
            "checkpoint_hash": str(context.get("checkpoint_hash") or "init"),
            "origin_conv_uuid": context.get("origin_conv_uuid"),
            "issue_type": str(context.get("issue_type") or "blocked_task"),
            "blocker": str(context.get("situation") or context.get("blocker") or ""),
            "task_id": context.get("task_id"),
            "affected_task_ids": list(context.get("affected_task_ids") or ([context["task_id"]] if context.get("task_id") else [])),
            "missing_capability": context.get("missing_capability"),
            "alternative_capability": context.get("alternative_capability"),
            "independent_ready_count": int(context.get("independent_ready_count") or 0),
            "completed_milestones": list(context.get("completed_milestones") or []),
            "available_capabilities": list(context.get("available_capabilities") or []),
            "constraints": list(context.get("constraints") or []),
            "evidence": context.get("evidence") or {},
        }

    def _existing_proposal(self, decision_id: str) -> dict[str, Any] | None:
        dec = self.journal.get(decision_id)
        if dec is None:
            return None
        stage = "waiting" if dec["status"] == "WAITING_AI_SESSION" else "choices"
        delivery = DecisionOutbox(self.journal.db_path).get(decision_id, stage)
        return {"status": dec["status"], "source": "journal_recovery",
                "decision_id": decision_id, "choices": dec["choices"],
                "telegram_text": delivery["message"] if delivery else ""}

    def propose(self, context: dict[str, Any], *, waiting_decision_id: str | None = None,
                source_event_id: str | None = None, queue_delivery: bool = False,
                scope_guard: Callable[[], bool] | None = None) -> dict[str, Any]:
        """Request choices from the originating AI session, validate, and journal them (F16)."""
        packet = self.build_context_packet(context)
        event_decision_id = ("evt-" + hashlib.sha256(source_event_id.encode()).hexdigest()[:32]
                             if source_event_id else None)
        if event_decision_id and not waiting_decision_id:
            existing = self._existing_proposal(event_decision_id)
            if existing is not None:
                return existing
        raw = self.ai_generator(packet) if self.ai_generator is not None else None
        # Never synthesize a choice menu from invalid or ambiguous AI output.
        if isinstance(raw,dict):
            proposed=raw.get("choices")
            ids=set()
            valid=isinstance(proposed,list) and 1<=len(proposed)<=8
            for c in proposed if valid else []:
                cid=c.get("id") if isinstance(c,dict) else None
                label=c.get("label") if isinstance(c,dict) else None
                if (not isinstance(cid,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}",cid)
                    or cid.casefold() in ids or not isinstance(label,str) or not label.strip()
                    or len(label.encode("utf-16-le",errors="surrogatepass"))>240
                    or any(0xD800<=ord(ch)<=0xDFFF for ch in label)
                    or not self.validator.validate_choice(c)[0]
                    or (cid.casefold()=="modify_instructions" and cid!="modify_instructions")
                    or ((cid=="modify_instructions")!=(c.get("action")=="modify_instructions"))):
                    valid=False;break
                ids.add(cid.casefold())
            if not valid:raw=None
        else:raw=None

        if not raw or not raw.get("choices"):
            notice = self.format_blocker_notice(
                objective_title=packet["objective_title"],
                blocker=packet["blocker"] or f"Issue: {packet['issue_type']}",
                independent_ready_count=packet["independent_ready_count"],
            )
            def waiting_text(did: str) -> str:
                return notice + f"\n\nDecision reference: {did}"
            try:
                waiting_id = waiting_decision_id or self.journal.record_waiting_ai(
                    packet["objective_id"], checkpoint_hash=packet["checkpoint_hash"],
                    context_packet=packet, decision_id=event_decision_id,
                    delivery_factory=waiting_text if queue_delivery else None,
                    scope_guard=scope_guard,
                )
            except PermissionError:
                return {"status": "SCOPE_REVOKED", "decision_id": event_decision_id or "", "choices": []}
            if event_decision_id and queue_delivery and not waiting_decision_id:
                existing = self._existing_proposal(waiting_id)
                if existing is not None and existing["status"] != "WAITING_AI_SESSION":
                    return existing
            return {
                "status": "WAITING_AI_SESSION",
                "source": "ai_unavailable",
                "decision_id": waiting_id,
                "context_packet": packet,
                "choices": [],
                "telegram_text": waiting_text(waiting_id),
            }

        choices = [c for c in raw.get("choices", []) if self.validator.validate_choice(c)[0]]
        if not any(c.get("action") == "modify_instructions" for c in choices):
            choices.append({"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"})

        recommended_id = str(raw.get("recommended_id") or choices[0]["id"])
        situation = str(raw.get("situation") or packet["blocker"] or "Decision required.")
        recommendation = str(raw.get("recommendation") or "")
        risks = str(raw.get("risks") or "")
        if recommended_id not in {str(c["id"]) for c in choices}:
            recommended_id = str(choices[0]["id"])
        message = self.format_telegram_message(
            objective_title=packet["objective_title"], situation=situation,
            recommendation=recommendation, risks=risks, choices=choices,
        )
        def choices_text(did: str) -> str:
            return message + (f"\n\nDecision ID: {did}\nReply DECISION {did}: <number> "
                              f"or DECISION {did}: Modify instructions: <text>")
        response_origin = raw.get("_bridge_origin_uuid") if isinstance(raw, dict) else None
        expected_origin = str(response_origin) if response_origin else None
        if waiting_decision_id:
            decision_id = waiting_decision_id
            if not self.journal.promote_waiting_ai(
                decision_id, objective_id=packet["objective_id"],
                checkpoint_hash=packet["checkpoint_hash"], situation=situation,
                choices=choices, recommended_id=recommended_id,
                affected_task_ids=packet["affected_task_ids"],
                delivery_text=choices_text(decision_id) if queue_delivery else None,
                scope_guard=scope_guard,
                expected_origin_uuid=expected_origin,
            ):
                status = "SCOPE_REVOKED" if (scope_guard is not None and not scope_guard()) else "CONFLICT"
                return {"status": status, "decision_id": decision_id, "choices": []}
        else:
            try:
                decision_id = self.journal.record_pending(
                    packet["objective_id"], checkpoint_hash=packet["checkpoint_hash"],
                    situation=situation, choices=choices, recommended_id=recommended_id,
                    affected_task_ids=packet["affected_task_ids"], decision_id=event_decision_id,
                    delivery_factory=choices_text if queue_delivery else None,
                    scope_guard=scope_guard,
                    expected_origin_uuid=expected_origin,
                )
            except PermissionError as exc:
                status = "CONFLICT" if str(exc) == "origin_binding_mismatch" else "SCOPE_REVOKED"
                return {"status": status, "decision_id": event_decision_id or "", "choices": []}
            if event_decision_id and queue_delivery:
                existing = self._existing_proposal(decision_id)
                if existing is not None and (existing["status"] != "PENDING"
                        or existing["telegram_text"] != choices_text(decision_id)):
                    return existing
        return {
            "status": "PENDING",
            "source": "ai",
            "decision_id": decision_id,
            "context_packet": packet,
            "situation": situation,
            "recommendation": recommendation,
            "risks": risks,
            "recommended_id": recommended_id,
            "choices": choices,
            "telegram_text": choices_text(decision_id),
        }

    @staticmethod
    def _bounded_text(value, units):
        raw=str(value).encode("utf-16-le",errors="replace")
        if len(raw)<=units*2:return raw.decode("utf-16-le")
        return raw[:max(0,units-1)*2].decode("utf-16-le",errors="ignore")+"…"

    @staticmethod
    def format_blocker_notice(*, objective_title: str, blocker: str, independent_ready_count: int) -> str:
        lines = [
            "ECLIPSE BRIDGE",
            "Blocker notice (awaiting originating AI session)",
            f"Objective: {DecisionEngine._bounded_text(objective_title,200)}",
            "",
            DecisionEngine._bounded_text(blocker,2500),
        ]
        if independent_ready_count > 0:
            lines.append(f"Continuing {independent_ready_count} independent milestone(s) while awaiting AI guidance.")
        return "\n".join(lines)

    @staticmethod
    def format_telegram_message(
        *,
        objective_title: str,
        situation: str,
        recommendation: str,
        choices: list[dict[str, Any]],
        risks: str = "",
    ) -> str:
        lines = [
            "ECLIPSE BRIDGE",
            "Contextual decision required",
            f"Objective: {DecisionEngine._bounded_text(objective_title,200)}",
            "",
            DecisionEngine._bounded_text(situation,700),
            f"AI recommendation: {DecisionEngine._bounded_text(recommendation,500)}",
        ]
        if risks:
            lines.append(f"Risks: {DecisionEngine._bounded_text(risks,500)}")
        lines.append("")
        for idx, c in enumerate(choices, 1):
            lines.append(f"{idx}. {c['label']}")
        return "\n".join(lines)
