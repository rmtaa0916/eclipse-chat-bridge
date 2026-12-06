#!/usr/bin/env python3
"""Bounded, read-only health audit for a locally supervised Termux pilot.
No network, SMS, credentials, settings changes, or service activation.
Run with --seconds 0 for a snapshot, or --seconds 90 for sampling.
"""
import argparse
import os
from pathlib import Path
import tempfile
import time

FIELDS = ("pid", "timestamp", "starts", "uptime")

def fields(path):
    try:
        with path.open() as f:
            raw = f.read(1025)
        if len(raw) > 1024:
            return {}
        return {k: int(v) for k, v in
                (part.split("=", 1) for part in raw.split())
                if k in (*FIELDS, "exit", "signal")}
    except (OSError, ValueError):
        return {}

def snapshot(state):
    d = fields(state / "heartbeat")
    if not all(k in d for k in FIELDS) or d["pid"] <= 0:
        return {"health": "missing"}
    age = int(time.time()) - d["timestamp"]
    result = dict(d, age=age, health="fresh" if 0 <= age <= 30 else "stale")
    proc = Path("/proc") / str(d["pid"])
    try:
        cmd = (proc / "cmdline").read_bytes()
        if b"heartbeat.py" not in cmd.split(b"\0")[-2]:
            result["health"] = "pid_mismatch"
        else:
            for line in (proc / "status").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in ("VmRSS", "VmHWM", "Threads"):
                    result[key] = int(value.split()[0])
    except (OSError, IndexError, ValueError):
        result["process"] = "unavailable"
    return result

def audit(state, seconds):
    first = snapshot(state)
    start = last = time.monotonic()
    samples = stale = changes = max_age = 0
    max_gap = 0.0
    previous = None
    while True:
        now = time.monotonic()
        max_gap = max(max_gap, now-last)
        last = now
        d = snapshot(state)
        samples += 1
        stale += d["health"] != "fresh"
        max_age = max(max_age, d.get("age", 0))
        pid = d.get("pid")
        if previous is not None and pid is not None and pid != previous:
            changes += 1
        previous = pid
        if now-start >= seconds:
            break
        time.sleep(min(5, max(0, seconds-(now-start))))
    print("=== PHONE HEALTH AUDIT ===")
    for k, v in d.items():
        print(f"{k.upper()}={v}")
    print(f"SAMPLES={samples} NONFRESH={stale} PID_CHANGES={changes}")
    print(f"ELAPSED_S={time.monotonic()-start:.2f} MAX_SAMPLE_GAP_S={max_gap:.2f} MAX_HEARTBEAT_AGE_S={max_age}")
    if "starts" in first and "starts" in d:
        print(f"STARTS_DELTA={d['starts']-first['starts']}")
    last_exit = fields(state / "last_exit")
    print("LAST_EXIT=" + " ".join(f"{k}={last_exit[k]}" for k in ("timestamp", "exit", "signal") if k in last_exit))
    print("RESULT=" + ("SNAPSHOT_ONLY" if seconds == 0 else
          "NO_OBSERVED_INTERRUPTION" if not stale and not changes and
          max_gap < 10 and first.get("starts") == d.get("starts") else "INVESTIGATE"))
    print("LIMIT=Sampling cannot prove the cause of a termination or uninterrupted operation between samples.")

def selftest():
    with tempfile.TemporaryDirectory() as root:
        p = Path(root)
        assert snapshot(p)["health"] == "missing"
        (p/"heartbeat").write_text("broken")
        assert snapshot(p)["health"] == "missing"
        (p/"heartbeat").write_text("pid=1 timestamp=1 starts=7 uptime=0")
        assert fields(p/"heartbeat")["starts"] == 7
        assert snapshot(p)["health"] != "fresh"
        (p/"last_exit").write_text("timestamp=1 exit=-1 signal=9 secret=ignored")
        assert fields(p/"last_exit")["signal"] == 9
        assert "secret" not in fields(p/"last_exit")
        (p/"heartbeat").write_text("x"*1025)
        assert fields(p/"heartbeat") == {}
    print("SELFTEST_PASS 7 checks")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seconds", type=int, default=90)
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args()
    if not 0 <= a.seconds <= 300:
        p.error("seconds must be 0..300")
    if a.selftest:
        selftest()
    else:
        audit(Path.home()/".bridge-phone/state", a.seconds)

if __name__ == "__main__":
    main()
