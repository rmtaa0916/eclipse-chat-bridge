"""Pure correction policy; caller must persist decisions before dispatch."""
from dataclasses import dataclass
from enum import Enum

class Action(str, Enum):
    ACCEPT = "ACCEPT"
    CORRECT = "CORRECT"
    ESCALATE = "ESCALATE"
    DEFER = "DEFER"
    RECONCILE = "RECONCILE"

@dataclass(frozen=True)
class Evidence:
    passed: bool
    fingerprint: str = ""
    attempts: int = 0
    consecutive_same: int = 0
    admission: str = "ALLOW_NEW_WORK"
    uncertain: bool = False
    approval_required: bool = False
    quota_exhausted: bool = False
    verified: bool = True

@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str

def decide(e: Evidence, limit: int = 3, repeat_limit: int = 2) -> Decision:
    if limit < 0 or repeat_limit < 1 or e.attempts < 0 or e.consecutive_same < 0:
        raise ValueError("invalid correction counters or limits")
    if e.uncertain:
        return Decision(Action.RECONCILE, "uncertain_submission")
    if e.approval_required:
        return Decision(Action.ESCALATE, "approval_required")
    if e.verified and e.passed:
        return Decision(Action.ACCEPT, "independent_verification_passed")
    if not e.verified:
        return Decision(Action.ESCALATE, "verification_unavailable")
    if e.quota_exhausted:
        return Decision(Action.ESCALATE, "provider_quota_exhausted")
    if e.attempts >= limit:
        return Decision(Action.ESCALATE, "correction_limit")
    if not e.fingerprint.strip():
        return Decision(Action.ESCALATE, "missing_failure_identity")
    if e.consecutive_same >= repeat_limit:
        return Decision(Action.ESCALATE, "repeated_failure")
    if e.admission != "ALLOW_NEW_WORK":
        return Decision(Action.DEFER, "memory_admission")
    return Decision(Action.CORRECT, "targeted_failure_correction")
