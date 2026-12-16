"""Housekeeping V2 inventory: read-only diagnostics, no document mutations.

This intentionally does not broaden deletion eligibility. All removal remains
under the existing revision-protected housekeeping and owner approval gates.
"""
import argparse
import collections
import hashlib
import json
import re
from pathlib import Path

import housekeeping
from bridge_housekeeping_auto import (
    RESPONSE_START, RESPONSE_END, response_pat, RECEIPT,
    normalize_failed_for_housekeeping, prepare,
)

VALID_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}\Z")
INLINE = re.compile(
    r"(?m)^" + re.escape(housekeeping.A) + r"(\{[^\n]*\})"
    + re.escape(housekeeping.B) + r"(?=\r?\n|$)"
)
RECOVERY = re.compile(r"(?m)^" + re.escape(RECEIPT) + r"(\{[^\n]*\})\r?$")

def units(s):
    return len(s.encode("utf-16-le")) // 2

def parse(raw):
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except (ValueError, TypeError):
        return {}

def receipt_for(ident, receipts):
    if not isinstance(ident, str) or not VALID_ID.fullmatch(ident):
        return None, "invalid_id"
    path = receipts / (ident + ".json")
    if path.is_symlink() or not path.is_file():
        return None, "missing_or_unsafe_receipt"
    try:
        obj = json.loads(path.read_text())
        if isinstance(obj, dict):
            return obj, None
    except (ValueError, OSError):
        pass
    return None, "invalid_receipt"

def request_reason(obj, state, receipts, recent):
    ident = obj.get("id")
    if not isinstance(ident, str) or not VALID_ID.fullmatch(ident):
        return "invalid_id"
    if ident in recent:
        return "retained_recent"
    record = state.get(ident)
    if not isinstance(record, dict):
        return "missing_local_state"
    if record.get("status") not in ("completed", "error"):
        return "nonterminal_or_unreconciled_state"
    fingerprint = hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()
    if record.get("sha256") != fingerprint:
        return "fingerprint_mismatch"
    saved, issue = receipt_for(ident, receipts)
    if issue:
        return issue
    if saved.get("status") != record["status"]:
        return "receipt_status_mismatch"
    return "eligible_under_existing_request_checks"

def inventory(doc, state, receipts, keep=5, max_blocks=30):
    receipts = Path(receipts)
    if keep != 5 or not 1 <= max_blocks <= 30:
        raise ValueError("Use the installed retention and batch limits")
    text, runs = housekeeping.flatten(doc)
    standard = [(m, parse(m.group(1))) for m in housekeeping.pattern.finditer(text)]
    valid = [q["id"] for _, q in standard
             if isinstance(q.get("id"), str) and VALID_ID.fullmatch(q["id"])]
    recent = set(valid[-keep:])
    counts = collections.Counter()
    totals = collections.Counter()
    reasons = collections.Counter()
    for m, q in standard:
        counts["standard_request"] += 1
        totals["standard_request"] += units(m.group(0))
        reasons[request_reason(q, state, receipts, recent)] += 1
    for name, pattern in (
        ("legacy_inline_request", INLINE),
        ("historical_response", response_pat),
        ("recovery_receipt", RECOVERY),
    ):
        for m in pattern.finditer(text):
            counts[name] += 1
            totals[name] += units(m.group(0))
    recovery_reasons = collections.Counter()
    for m in RECOVERY.finditer(text):
        obj = parse(m.group(1))
        ident = obj.get("request_id")
        saved, issue = receipt_for(ident, receipts)
        if issue:
            recovery_reasons[issue] += 1
        elif obj.get("result") == saved:
            recovery_reasons["matching_local_receipt_review_only"] += 1
        else:
            recovery_reasons["receipt_differs_review_only"] += 1
    # Existing planner remains the sole source of actionable eligibility.
    # Only expose aggregate counts; never emit payloads, paths or deletion ranges.
    _, existing = prepare(doc, state, receipts, keep=keep, max_blocks=max_blocks)
    return {
        "status": "INVENTORY_ONLY",
        "document_utf16_units": units(text),
        "block_counts": dict(counts),
        "block_utf16_units": dict(totals),
        "standard_request_reasons": dict(reasons),
        "recovery_receipt_evidence": dict(recovery_reasons),
        "existing_housekeeping_preview": existing,
        "legacy_blocks": "review_only; no deletion eligibility inferred",
        "protected": "managed instructions, active panels, unmatched and recent requests",
        "mutations": 0,
    }

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--snapshot", type=Path, required=True,
                   help="Existing locally saved Google Docs JSON snapshot")
    p.add_argument("--state", type=Path, required=True,
                   help="Existing local requests.json")
    args = p.parse_args()
    payload = json.loads(args.snapshot.read_text())
    doc = payload.get("document", payload)
    state = normalize_failed_for_housekeeping(
        json.loads(args.state.read_text()),
        args.state.parent / "bridge_queue.db",
        args.state.parent / "results",
    )
    print(json.dumps(inventory(doc, state, args.state.parent / "results"), indent=2))

if __name__ == "__main__":
    main()
