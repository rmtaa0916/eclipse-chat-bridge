"""Conservative recovery-journal retention, for existing housekeeping only.

No network calls or writes here. A journal entry is eligible only if the exact
receipt, durable queue result and local receipt all agree and doc_synced is 1.
"""
from collections import Counter
from contextlib import closing
import json
import re
import sqlite3
from pathlib import Path
import housekeeping
from bridge_receipt_recovery import PREFIX, envelope, matches
from bridge_status_panel import REQUEST_START, REQUEST_END, RESPONSE_START, RESPONSE_END
from latest_response_slot import START, END

def plan_journal(doc, db, receipts, keep=5, limit=30):
    text, runs = housekeeping.flatten(doc)
    db, receipts = Path(db), Path(receipts)
    if not db.is_file() or db.is_symlink() or limit <= 0:
        return [], {"eligible": 0, "protected": 0, "units": 0}
    doc_id = doc.get("documentId")
    if not isinstance(doc_id, str) or not doc_id:
        return [], {"eligible": 0, "protected": 0, "units": 0}
    # Refuse ambiguous protocol boundaries. Do not examine nested payloads.
    pairs = {
        housekeeping.A: housekeeping.B,
        "<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>": "<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>",
        START: END,
        REQUEST_START: REQUEST_END,
        RESPONSE_START: RESPONSE_END,
        "[BRIDGE MANAGED INSTRUCTIONS START V1]": "[BRIDGE MANAGED INSTRUCTIONS END V1]",
        "<<<ECLIPSE_GEMINI_REQUEST_V1>>>": "<<<END_ECLIPSE_GEMINI_REQUEST_V1>>>",
        "<<<ECLIPSE_GEMINI_RESPONSE_V1>>>": "<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>",
        "<<<ECLIPSE_DIAGNOSTIC_SECTION_V1>>>": "<<<END_ECLIPSE_DIAGNOSTIC_SECTION_V1>>>",
    }
    lines = text.splitlines(keepends=True)
    stack, found, pos = [], [], 0
    for line in lines:
        clean = line.rstrip("\r\n")
        if clean in pairs:
            stack.append(pairs[clean])
        elif clean in pairs.values():
            if not stack or stack.pop() != clean:
                return [], {"eligible": 0, "protected": 0, "units": 0, "reason": "ambiguous_markers"}
        elif not stack and clean.startswith(PREFIX):
            try:
                obj = json.loads(clean[len(PREFIX):])
                if not isinstance(obj, dict):
                    raise ValueError("invalid receipt")
                ident = obj.get("request_id")
                if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", ident):
                    raise ValueError("invalid ID")
            except ValueError:
                return [], {"eligible": 0, "protected": 0, "units": 0, "reason": "malformed_receipt"}
            end = pos + len(line)
            if end == len(text):
                end = pos + len(clean) # preserve final document newline
            found.append((pos, end, obj, ident))
        pos += len(line)
    if stack:
        return [], {"eligible": 0, "protected": 0, "units": 0, "reason": "unclosed_markers"}
    # Protect all request IDs named by the current query panel. No need to
    # edit or evict any queries to reclaim journal space.
    q = re.search(r"(?m)^"+re.escape(REQUEST_START)+r"\r?\n([\s\S]*?)\r?\n"+re.escape(REQUEST_END)+r"\r?$", text)
    protected = set()
    if q:
        try:
            queries = json.loads(q.group(1))
            if not isinstance(queries, list):
                raise ValueError("invalid queries")
            protected = {x.get("request_id") for x in queries if isinstance(x, dict)}
        except (ValueError, TypeError):
            return [], {"eligible": 0, "protected": len(found), "units": 0, "reason": "invalid_query_panel"}
    freq = Counter(x[3] for x in found)
    selected = []
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro", uri=True, timeout=2)) as conn:
        for a,b,obj,ident in (found[:-keep] if keep else found):
            if ident in protected or freq[ident] != 1 or obj.get("doc_id") != doc_id:
                continue
            row = conn.execute("SELECT id,status,result,completed_at,doc_id,doc_synced FROM queue WHERE id=?", (ident,)).fetchone()
            if not row or row[5] != 1 or row[4] != doc_id:
                continue
            try:
                expected = envelope((*row[:5], 0), reference_oversize=True)
                result = json.loads(row[2])
                f = receipts / (ident + ".json")
                if f.is_symlink() or not f.is_file():
                    continue
                saved = json.loads(f.read_text())
                if not (saved == result or (isinstance(saved, dict) and saved.get("id") == ident and saved.get("result") == result)):
                    continue
                if not matches(expected, obj):
                    continue
            except (ValueError, TypeError, OSError):
                continue
            lo, hi = housekeeping.pos_at(runs,a), housekeeping.pos_at(runs,b)
            if lo >= hi:
                raise ValueError("invalid journal range")
            selected.append((lo, hi))
            if len(selected) >= limit:
                break
    return selected, {"eligible": len(selected), "protected": len(found)-len(selected),
                      "units": sum(b-a for a,b in selected)}
