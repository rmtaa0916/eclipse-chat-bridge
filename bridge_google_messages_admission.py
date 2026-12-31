"""Shared headless Messages admission preview. No browser launch or navigation."""
import json
import shutil
from pathlib import Path

MIN_AVAILABLE_KIB = 2 * 1024 * 1024
MIN_FREE_BYTES = 10 * 1024 ** 3
MAX_TREE_RSS_KIB = 768 * 1024


def evaluate(snapshot, admission, free_bytes):
    reasons = []
    avail = (snapshot.get("system") or {}).get("MemAvailable")
    rss = (snapshot.get("totals") or {}).get("rss_kib")
    roots = [p for p in snapshot.get("processes", []) if p.get("role") == "browser"]
    if admission != "ALLOW_NEW_WORK":
        reasons.append("companion_admission_denied_or_unknown")
    if type(avail) is not int or avail < MIN_AVAILABLE_KIB:
        reasons.append("insufficient_or_unknown_available_memory")
    if type(rss) is not int or not 0 < rss <= MAX_TREE_RSS_KIB:
        reasons.append("browser_memory_budget_exceeded_or_unknown")
    if type(free_bytes) is not int or free_bytes < MIN_FREE_BYTES:
        reasons.append("insufficient_or_unknown_disk")
    if len(roots) != 1 or roots[0].get("headless") is not True:
        reasons.append("existing_headless_browser_unverified")
    # A shared browser cannot supply an isolated hard per-tab quota.
    # Never treat a successful preview as permission to access messages.
    return {"preview": "defer" if reasons else "eligible_for_further_review",
            "reasons": reasons, "launch_allowed": False,
            "message_access": "disabled"}


def status():
    try:
        import bridge_memory_resources as resource
        snapshot = resource.snapshot(port=9333)
        admission = resource.recovery_readiness().get("new_task_admission")
        free = shutil.disk_usage(Path(__file__).resolve().parent).free
        return evaluate(snapshot, admission, free)
    except Exception:
        return {"preview": "defer", "reasons": ["telemetry_unavailable"],
                "launch_allowed": False, "message_access": "disabled"}


if __name__ == "__main__":
    print(json.dumps(status(), sort_keys=True))
