"""Compatibility with the locally installed, authoritative ECLIPSE memory advisory."""
def current_admission():
    try:
        from bridge_memory_resources import recovery_readiness
    except ImportError:
        try:
            import eclipse_memory_advisory as advisory
            answer=advisory.advise(advisory.sample())
        except Exception:
            return "UNKNOWN"
    else:
        try:answer=recovery_readiness().get("new_task_admission","UNKNOWN")
        except Exception:return "UNKNOWN"
    return answer if answer in ("ALLOW_NEW_WORK","DEFER_NEW_WORK","UNKNOWN") else "UNKNOWN"
