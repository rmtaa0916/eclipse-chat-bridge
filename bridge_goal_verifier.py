"""Independent verification engine separating execution success from objective acceptance (P6)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    reason: str
    unmet_criteria: tuple[str, ...]
    evidence_summary: dict[str, Any]


class GoalVerifier:
    """Evaluates candidate task outputs and overall objective acceptance criteria."""

    def __init__(self, checks: dict[str, Callable[[dict[str, Any]], bool]] | None = None) -> None:
        self._checks = dict(checks or {})

    def register_check(self, criterion_id: str, fn: Callable[[dict[str, Any]], bool]) -> None:
        self._checks[criterion_id] = fn

    def verify_task_output(
        self,
        task_id: str,
        output: dict[str, Any],
        *,
        required_keys: tuple[str, ...] = ("ok",),
        acceptance_check: Callable[[dict[str, Any]], bool] | None = None,
    ) -> VerificationResult:
        """Verify a single task's output independently of its exit status."""
        unmet: list[str] = []
        for k in required_keys:
            if not output.get(k):
                unmet.append(f"missing_or_false:{k}")
        if acceptance_check is not None:
            try:
                if not acceptance_check(output):
                    unmet.append(f"acceptance_check_failed:{task_id}")
            except Exception as exc:
                unmet.append(f"acceptance_check_error:{type(exc).__name__}")
        passed = not unmet
        return VerificationResult(
            passed=passed,
            reason="verified" if passed else "verification_failed",
            unmet_criteria=tuple(unmet),
            evidence_summary={"task_id": task_id, "keys": sorted(output.keys())},
        )

    def verify_objective(
        self,
        criteria: list[str] | tuple[str, ...],
        evidence: dict[str, Any],
    ) -> VerificationResult:
        """Verify all objective-level acceptance criteria before allowing completion."""
        unmet: list[str] = []
        for cid in criteria:
            fn = self._checks.get(cid)
            if fn is not None:
                try:
                    if not fn(evidence):
                        unmet.append(cid)
                except Exception:
                    unmet.append(cid)
            elif not evidence.get(cid):
                unmet.append(cid)
        passed = not unmet
        return VerificationResult(
            passed=passed,
            reason="objective_verified" if passed else "unmet_acceptance_criteria",
            unmet_criteria=tuple(unmet),
            evidence_summary={"checked": list(criteria), "passed_count": len(criteria) - len(unmet)},
        )
