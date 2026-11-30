"""Permission and feasibility validator for AI-generated decision alternatives."""
from __future__ import annotations

from typing import Any

from bridge_capability_registry import CapabilityRegistry


class DecisionValidator:
    """Validates candidate decision choices against capability availability and policy (F17)."""

    VALID_ACTIONS = frozenset({
        "modify_instructions",
        "continue_independent",
        "defer_affected",
        "stop_objective",
        "inspect_evidence",
        "use_alternative",
        "request_approval",
        "approve_task",
        "custom_replan",
    })

    ALWAYS_ALLOWED_ACTIONS = frozenset({
        "modify_instructions",
        "continue_independent",
        "defer_affected",
        "stop_objective",
        "inspect_evidence",
    })

    def __init__(self, registry: CapabilityRegistry) -> None:
        self.registry = registry

    def validate_choice(self, choice: dict[str, Any]) -> tuple[bool, str]:
        action = str(choice.get("action") or "")
        if not choice.get("id") or not choice.get("label"):
            return False, "missing_id_or_label"
        if action not in self.VALID_ACTIONS:
            return False, f"unknown_action:{action}"
        if action in self.ALWAYS_ALLOWED_ACTIONS:
            return True, "ok"
        req_cap = choice.get("required_capability")
        if req_cap:
            ok, reason = self.registry.is_available(str(req_cap))
            if not ok and (action == "approve_task" or not choice.get("requests_approval")):
                return False, reason
        return True, "ok"
