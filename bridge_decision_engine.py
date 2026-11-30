"""Originating-AI-session contextual decision engine (F16, D09)."""
from __future__ import annotations

from typing import Any, Callable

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

    def propose(self, context: dict[str, Any], *, waiting_decision_id: str | None = None) -> dict[str, Any]:
        """Request choices from the originating AI session, validate, and journal them (F16)."""
        packet = self.build_context_packet(context)
        raw = self.ai_generator(packet) if self.ai_generator is not None else None

        if not raw or not raw.get("choices"):
            # F16 + I2: Persist pending context durably and never present fake AI menus.
            waiting_id = waiting_decision_id or self.journal.record_waiting_ai(
                packet["objective_id"],
                checkpoint_hash=packet["checkpoint_hash"],
                context_packet=packet,
            )
            notice = self.format_blocker_notice(
                objective_title=packet["objective_title"],
                blocker=packet["blocker"] or f"Issue: {packet['issue_type']}",
                independent_ready_count=packet["independent_ready_count"],
            )
            return {
                "status": "WAITING_AI_SESSION",
                "source": "ai_unavailable",
                "decision_id": waiting_id,
                "context_packet": packet,
                "choices": [],
                "telegram_text": notice,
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
        if waiting_decision_id:
            decision_id = waiting_decision_id
            if not self.journal.promote_waiting_ai(
                decision_id, objective_id=packet["objective_id"],
                checkpoint_hash=packet["checkpoint_hash"], situation=situation,
                choices=choices, recommended_id=recommended_id,
                affected_task_ids=packet["affected_task_ids"],
            ):
                return {"status": "CONFLICT", "decision_id": decision_id, "choices": []}
        else:
            decision_id = self.journal.record_pending(
                packet["objective_id"], checkpoint_hash=packet["checkpoint_hash"],
                situation=situation, choices=choices, recommended_id=recommended_id,
                affected_task_ids=packet["affected_task_ids"],
            )
        telegram_text = self.format_telegram_message(
            objective_title=packet["objective_title"],
            situation=situation,
            recommendation=recommendation,
            risks=risks,
            choices=choices,
        )
        telegram_text += f"\n\nDecision ID: {decision_id}\nReply DECISION {decision_id}: <number> or DECISION {decision_id}: Modify instructions: <text>"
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
            "telegram_text": telegram_text,
        }

    @staticmethod
    def format_blocker_notice(*, objective_title: str, blocker: str, independent_ready_count: int) -> str:
        lines = [
            "ECLIPSE BRIDGE",
            "Blocker notice (awaiting originating AI session)",
            f"Objective: {objective_title}",
            "",
            blocker,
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
            f"Objective: {objective_title}",
            "",
            situation,
            f"AI recommendation: {recommendation}",
        ]
        if risks:
            lines.append(f"Risks: {risks}")
        lines.append("")
        for idx, c in enumerate(choices, 1):
            lines.append(f"{idx}. {c['label']}")
        return "\n".join(lines)
