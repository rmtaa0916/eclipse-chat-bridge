"""Native SMS proof-of-access, run locally on the phone holding SMS.

No browser, daemon, persistent logs or message exports. Not a BRIDGE
remote action. Only confirms an explicitly created synthetic test SMS.
"""
import argparse
import json
import os
import re
import secrets
import selectors
import shutil
import subprocess
import sys
import time

MAX_BYTES = 65536
TIMEOUT = 8
MARKER = re.compile(r"BRIDGE-TEST-[0-9a-f]{16}\Z")


def verify_latest(payload, marker):
    if not MARKER.fullmatch(marker):
        return "invalid_marker"
    try:
        rows = json.loads(payload)
    except (ValueError, TypeError, RecursionError):
        return "invalid_response"
    if not isinstance(rows, list) or len(rows) > 1:
        return "unexpected_response"
    if not rows:
        return "no_sms"
    row = rows[0]
    if not isinstance(row, dict) or not isinstance(row.get("body"), str):
        return "unexpected_response"
    return "synthetic_sms_verified" if row["body"] == marker else "marker_not_found"


def bounded_read(executable):
    deadline = time.monotonic() + TIMEOUT
    data = bytearray()
    with subprocess.Popen([executable, "-t", "inbox", "-l", "1"],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not sel.select(remaining):
                        raise TimeoutError()
                    chunk = os.read(p.stdout.fileno(), min(4096, MAX_BYTES + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > MAX_BYTES:
                        raise ValueError("output_limit")
            if p.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
                raise OSError("api_error")
            return bytes(data)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=2)


def status():
    return {"native_sms_command": bool(shutil.which("termux-sms-list")),
            "permission": "unverified", "rcs": False, "message_access": "disabled"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "verify-local"))
    args = parser.parse_args()
    if args.action == "status":
        print(json.dumps(status()))
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(json.dumps({"status": "local_interactive_terminal_required"}))
        return
    executable = shutil.which("termux-sms-list")
    if not executable:
        print(json.dumps({"status": "native_sms_command_unavailable"}))
        return
    marker = "BRIDGE-TEST-" + secrets.token_hex(8)
    print("On this phone, receive a new ordinary SMS containing exactly: " + marker)
    print("This test inspects only the latest inbox SMS, locally, and prints a match status.")
    if input("Type VERIFY to permit that one read, or Enter to cancel: ") != "VERIFY":
        print(json.dumps({"status": "cancelled"}))
        return
    try:
        result = verify_latest(bounded_read(executable), marker)
    except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired):
        result = "api_unavailable_or_bounded_read_failed"
    print(json.dumps({"status": result}))


if __name__ == "__main__":
    main()
