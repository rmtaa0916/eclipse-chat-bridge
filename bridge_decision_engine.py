"""AI-generated contextual Telegram decision engine (D09)."""
from __future__ import annotations

from typing import Any, Callable

from bridge_decision_journal import DecisionJournal
from bridge_decision_validator import DecisionValidator


class DecisionEngine:
    """Generates context-specific decision alternatives with Modify instructions always available."""

    def __init__(
        self,
        validator: DecisionValidator,
        journal: DecisionJournal,
        *,
        ai_generator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.validator = validator
        self.journal = journal
        self.ai_generator = ai_generator

    def propose(self, context: dict[str, Any]) -> dict[str, Any]:
        """Generate, validate, and journal a contextual decision."""
        if self.ai_generator is not None:
            raw = self.ai_generator(context)
        else:
            raw = self._synthesize_contextual(context)

        choices = [c for c in raw.get("choices", []) if self.validator.validate_choice(c)[0]]
        if not any(c.get("action") == "modify_instructions" for c in choices):
            choices.append({"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"})

        recommended_id = str(raw.get("recommended_id") or choices[0]["id"])
        decision_id = self.journal.record_pending(
            str(context["objective_id"]),
            checkpoint_hash=str(context.get("checkpoint_hash") or "init"),
            situation=str(raw.get("situation") or context.get("situation") or "Decision required."),
            choices=choices,
            recommended_id=recommended_id,
        )
        telegram_text = self.format_telegram_message(
            objective_title=str(context.get("objective_title") or context["objective_id"]),
            situation=str(raw.get("situation") or context.get("situation") or ""),
            recommendation=str(raw.get("recommendation") or ""),
            choices=choices,
        )
        return {
            "decision_id": decision_id,
            "situation": raw.get("situation"),
            "recommendation": raw.get("recommendation"),
            "recommended_id": recommended_id,
            "choices": choices,
            "telegram_text": telegram_text,
        }

    def _synthesize_contextual(self, ctx: dict[str, Any]) -> dict[str, Any]:
        issue_type = str(ctx.get("issue_type") or "blocked_task")
        independent_count = int(ctx.get("independent_ready_count") or 0)
        alt_cap = ctx.get("alternative_capability")
        missing_cap = ctx.get("missing_capability")

        choices: list[dict[str, Any]] = []
        if issue_type == "missing_capability":
            situation = f"Required capability '{missing_cap}' is unavailable."
            if independent_count > 0:
                situation += f" {independent_count} independent milestone(s) remain executable."
                choices.append({
                    "id": "continue_defer",
                    "label": "Continue unaffected milestones and defer verification",
                    "action": "continue_independent",
                })
            if alt_cap:
                choices.append({
                    "id": "use_alternative",
                    "label": f"Evaluate available alternative ({alt_cap})",
                    "action": "use_alternative",
                    "required_capability": alt_cap,
                })
            choices.append({
                "id": "request_install",
                "label": f"Request approval to enable {missing_cap}",
                "action": "request_approval",
                "required_capability": missing_cap,
                "requests_approval": True,
            })
            rec_id = choices[0]["id"]
            rec_text = choices[0]["label"]
        elif issue_type == "ambiguous_expiry":
            situation = f"Task '{ctx.get('task_id')}' expired with possible side effects."
            choices.extend([
                {"id": "inspect_first", "label": "Inspect workspace evidence before retrying", "action": "inspect_evidence"},
                {"id": "skip_task", "label": "Defer affected task and continue safe work", "action": "defer_affected"},
            ])
            rec_id = "inspect_first"
            rec_text = "Inspect workspace evidence before authorizing replay."
        else:
            situation = str(ctx.get("situation") or "Execution requires contextual guidance.")
            choices.extend([
                {"id": "continue_safe", "label": "Continue unaffected milestones", "action": "continue_independent"},
                {"id": "stop_obj", "label": "Pause objective for manual review", "action": "stop_objective"},
            ])
            rec_id = choices[0]["id"]
            rec_text = choices[0]["label"]

        choices.append({"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"})
        return {"situation": situation, "recommendation": rec_text, "recommended_id": rec_id, "choices": choices}

    @staticmethod
    def format_telegram_message(
        *,
        objective_title: str,
        situation: str,
        recommendation: str,
        choices: list[dict[str, Any]],
    ) -> str:
        lines = [
            "ECLIPSE BRIDGE",
            "Contextual decision required",
            f"Objective: {objective_title}",
            "",
            situation,
            f"AI recommendation: {recommendation}",
            "",
        ]
        for idx, c in enumerate(choices, 1):
            lines.append(f"{idx}. {c['label']}")
        return "\n".join(lines)
