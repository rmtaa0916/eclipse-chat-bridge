"""Source-only terminal mirror verifier for the existing durable Bridge queue.

No Google API writes, scheduler, execution, schema migration or authorization
are performed here. Caller must obtain a fresh document read through the
existing owner-scoped GoogleDocsClient and supply the configured doc allowlist.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import sqlite3

import latest_response_slot as chat
import gemini_protocol as gemini

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_LOCAL = 2_000_000

@dataclass(frozen=True)
class PendingMirror:
    request_id: str
    protocol: str
    doc_id: str
    fingerprint: str
    status: str
    result_json: str
    completed_at: float
    delivery_channel: str | None

def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False)

def _slot_text(document, start, end):
    text, rows = chat._runs(document)
    starts = list(re.finditer(r"(?m)^" + re.escape(start) + r"\r?$", text))
    ends = list(re.finditer(r"(?m)^" + re.escape(end) + r"\r?$", text))
    if len(starts) != 1 or len(ends) != 1:
        raise ValueError("missing or duplicate mirror markers")
    lo, hi = starts[0].end(), ends[0].start()
    if lo >= hi:
        raise ValueError("misordered mirror markers")
    covered = [row for row in rows if row[1] > lo and row[0] < hi]
    if not covered or any(a[3] != b[2] for a, b in zip(covered, covered[1:])):
        raise ValueError("mirror crosses nontext elements")
    if not isinstance(document.get("revisionId"), str) or not document["revisionId"]:
        raise ValueError("missing readback revision")
    return text[lo:hi].replace("\r\n", "\n").strip()

def readback_matches(document, protocol, request_id, result):
    """Exact preview-format verification, not a claim of full unbounded output."""
    if not isinstance(request_id, str) or not _ID.fullmatch(request_id):
        return False
    try:
        if protocol == "chatgpt":
            actual = _slot_text(document, chat.START, chat.END)
            expected = json.dumps({"id": request_id,
                                   "result": chat._bound_slot_result(result)},
                                  ensure_ascii=False, indent=2)
        elif protocol == "gemini":
            actual = _slot_text(document, gemini.DIAGNOSTIC_SECTION_START,
                                gemini.DIAGNOSTIC_SECTION_END)
            expected = gemini.LATEST_DIAGNOSTIC_HEADING + "\n" + gemini.format_gemini_response(request_id, result)
        else:
            return False
        return actual == expected.replace("\r\n", "\n").strip()
    except (KeyError, TypeError, ValueError, AttributeError):
        return False

def _db_path(db):
    p = Path(db)
    if p.is_symlink() or not p.is_file():
        raise ValueError("queue path must be existing regular file")
    return p.resolve(strict=True)

def _local_result_matches(results_dir, snap, result):
    p = Path(results_dir) / (snap.request_id + ".json")
    if p.is_symlink() or not p.is_file() or p.stat().st_size > _MAX_LOCAL:
        return False
    saved = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(saved, dict) and saved.get("id") == snap.request_id and isinstance(saved.get("result"), dict):
        if _canonical(saved["result"]) == _canonical(result):
            return True
    return _canonical(saved) == _canonical(result)

def load_pending(db, results_dir, request_id, allowed_docs):
    """One exact terminal unsynced row; no broad scan or queue mutation."""
    if not isinstance(request_id, str) or not _ID.fullmatch(request_id):
        return None
    try:
        with closing(sqlite3.connect(_db_path(db).as_uri()+"?mode=ro", uri=True, timeout=2)) as c:
            row = c.execute(
                "SELECT id,protocol,doc_id,sha256,status,result,completed_at,delivery_channel,doc_synced "
                "FROM queue WHERE id=?", (request_id,)).fetchone()
        if not row or row[-1] != 0:
            return None
        snap = PendingMirror(*row[:-1])
        if (snap.protocol not in ("chatgpt", "gemini")
                or not isinstance(snap.doc_id, str) or not snap.doc_id
                or snap.doc_id not in allowed_docs.get(snap.protocol, ())
                or not isinstance(snap.fingerprint, str) or not _HEX64.fullmatch(snap.fingerprint)
                or snap.status not in ("COMPLETED", "FAILED")
                or type(snap.completed_at) not in (int, float)
                or not math.isfinite(snap.completed_at) or snap.completed_at <= 0
                or not isinstance(snap.result_json, str) or len(snap.result_json.encode()) > _MAX_LOCAL):
            return None
        result = json.loads(snap.result_json)
        if not isinstance(result, dict) or _canonical(result) != snap.result_json:
            return None
        if snap.status == "COMPLETED" and result.get("status") != "completed":
            return None
        if snap.status == "FAILED" and result.get("status") not in ("error", "failed"):
            return None
        return snap if _local_result_matches(results_dir, snap, result) else None
    except (sqlite3.Error, OSError, TypeError, ValueError, AttributeError):
        return None

def mark_verified(db, results_dir, snapshot, allowed_docs, observed_doc_id, document):
    """CAS only delivery metadata after exact authorized readback and local evidence.

    Caller must supply the ID used for the fresh authenticated GET. If returned
    document metadata also includes an ID, it must agree. A failed verification
    never submits a command, retries a write or modifies terminal timestamps.
    """
    if not isinstance(snapshot, PendingMirror) or observed_doc_id != snapshot.doc_id:
        return False
    try:
        if not isinstance(document, dict) or ("documentId" in document and document["documentId"] != observed_doc_id):
            return False
        if load_pending(db, results_dir, snapshot.request_id, allowed_docs) != snapshot:
            return False
        result = json.loads(snapshot.result_json)
        if not readback_matches(document, snapshot.protocol, snapshot.request_id, result):
            return False
        with closing(sqlite3.connect(_db_path(db), timeout=2)) as c, c:
            cur = c.execute(
                "UPDATE queue SET doc_synced=1,delivery_channel='google_doc' "
                "WHERE id=? AND protocol=? AND doc_id=? AND sha256=? AND status=? "
                "AND result=? AND completed_at=? AND delivery_channel IS ? AND doc_synced=0",
                (snapshot.request_id, snapshot.protocol, snapshot.doc_id, snapshot.fingerprint,
                 snapshot.status, snapshot.result_json, snapshot.completed_at, snapshot.delivery_channel))
            return cur.rowcount == 1
    except (sqlite3.Error, OSError, TypeError, ValueError, AttributeError):
        return False
