"""Bounded, memory-gated diagnostic lanes for BRIDGE core."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from bridge_memory_resources import can_admit_run

DIAG_INTERVAL = 60.0
_DIAG_LOCK = threading.Lock()
_NEXT_DIAG_CHECK = 0.0
_DIAG_RUNNING = False


def _probe_http_json(url: str, timeout: float = 1.5) -> dict[str, Any]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return {"ok": resp.status == 200, "status": resp.status}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "error": type(exc).__name__}


def _probe_adb(timeout: float = 1.5) -> dict[str, Any]:
    try:
        res = subprocess.run(
            ["adb", "devices"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        lines = [ln.strip() for ln in res.stdout.splitlines()[1:] if ln.strip()]
        devices = [ln.split()[0] for ln in lines if "\tdevice" in ln]
        return {"ok": bool(devices), "devices": devices}
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"ok": False, "error": type(exc).__name__}


def memory_lane() -> dict[str, Any]:
    """Return memory admission gate status and metrics."""
    allowed, reason, metrics = can_admit_run()
    return {"allowed": allowed, "reason": reason, **metrics}


def connectivity_lane(mem_allowed: bool = True) -> dict[str, Any]:
    """Probe ADB and CDP ports 9222/9333 when memory permits."""
    if not mem_allowed:
        return {"status": "skipped_memory_pressure"}
    return {
        "status": "checked",
        "cdp_9222": _probe_http_json("http://127.0.0.1:9222/json/version"),
        "cdp_9333": _probe_http_json("http://127.0.0.1:9333/json/version"),
        "adb": _probe_adb(),
    }


def queue_lane(queue: Any = None) -> dict[str, Any]:
    """Read queue statistics if a BridgeQueue instance is provided."""
    if queue is None:
        return {"status": "unavailable"}
    try:
        return {"status": "ok", "stats": queue.get_stats()}
    except Exception as exc:
        return {"status": "error", "error": type(exc).__name__}


def continuation_lane(state_dir: Path | None = None) -> dict[str, Any]:
    """Read ChatGPT continuation state without waking the device."""
    if state_dir is None:
        return {"status": "unavailable"}
    cfg_path = Path(state_dir) / "chatgpt_continuation_config.json"
    if not cfg_path.exists():
        return {"status": "unconfigured", "enabled": False}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return {
            "enabled": bool(data.get("enabled", False)),
            "status": data.get("status", "unknown"),
            "tab_id": data.get("tab_id"),
        }
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "error": type(exc).__name__}


def run_diagnostic_lanes(
    state_dir: Path,
    queue: Any = None,
    now: float | None = None,
    force: bool = False,
) -> dict[str, Any] | None:
    """Run all diagnostic lanes on a bounded interval and persist diagnostic_lanes.json."""
    global _NEXT_DIAG_CHECK
    ts = time.time() if now is None else now
    with _DIAG_LOCK:
        if not force and ts < _NEXT_DIAG_CHECK:
            return None
        _NEXT_DIAG_CHECK = ts + DIAG_INTERVAL

    mem = memory_lane()
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_conn = pool.submit(connectivity_lane, mem["allowed"])
        f_queue = pool.submit(queue_lane, queue)
        f_cont = pool.submit(continuation_lane, state_dir)
        payload = {
            "at": ts,
            "memory": mem,
            "connectivity": f_conn.result(),
            "queue": f_queue.result(),
            "continuation": f_cont.result(),
        }
    out_path = Path(state_dir) / "diagnostic_lanes.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)
    return payload


def run_diagnostic_lanes_async(state_dir: Path, queue: Any = None) -> bool:
    """Schedule diagnostic lanes on a daemon thread without blocking the caller loop."""
    global _DIAG_RUNNING, _NEXT_DIAG_CHECK
    ts = time.time()
    with _DIAG_LOCK:
        if _DIAG_RUNNING or ts < _NEXT_DIAG_CHECK:
            return False
        _DIAG_RUNNING = True
        _NEXT_DIAG_CHECK = ts + DIAG_INTERVAL

    def _runner() -> None:
        global _DIAG_RUNNING
        try:
            run_diagnostic_lanes(state_dir, queue=queue, now=ts, force=True)
        finally:
            with _DIAG_LOCK:
                _DIAG_RUNNING = False

    threading.Thread(target=_runner, name="bridge-diag-lanes", daemon=True).start()
    return True
