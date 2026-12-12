"""Non-executing candidate review boundary. Never creates an approval or grant."""
import hashlib
import json
import re
from pathlib import PurePosixPath

MAX_INPUT = 16384
MAX_FILES = 16
_SHA = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_PATH = re.compile(r"[A-Za-z0-9_./-]{1,240}")
_BLOCKED_PARTS = re.compile(r"(?:^|[-_.])(?:credentials?|secrets?|tokens?|passwords?|keys?|auth|oauth|manifest|approval|decision|private)(?:$|[-_.])", re.I)

def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("DUPLICATE_KEY")
        result[key] = value
    return result

def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None

def _relative_path(value):
    if not _matches(_PATH, value) or value.startswith("/") or "//" in value:
        return False
    parts = value.split("/")
    if any(p in ("", ".", "..") or p.startswith(".") or _BLOCKED_PARTS.search(p) for p in parts):
        return False
    return str(PurePosixPath(value)) == value

def review_plan(raw):
    """Return a review-only fingerprint of metadata, not an admissible engine request."""
    if not isinstance(raw, str) or len(raw) > MAX_INPUT:
        raise ValueError("REVIEW_INPUT_LIMIT")
    try:
        p = json.loads(raw, object_pairs_hook=_pairs)
    except (ValueError, RecursionError):
        raise ValueError("REVIEW_JSON_INVALID") from None
    if not isinstance(p, dict) or set(p) != {"repository","candidate_commit","baseline_commit","checkpoint","files","test_scope"}:
        raise ValueError("REVIEW_SCHEMA_INVALID")
    if not _matches(_REPO,p["repository"]) or not all(_matches(_SHA,p[k]) for k in ("candidate_commit","baseline_commit")) or p["candidate_commit"] == p["baseline_commit"] or not _matches(_ID,p["checkpoint"]):
        raise ValueError("REVIEW_IDENTITY_INVALID")
    files=p["files"]
    if not isinstance(files,list) or not 1<=len(files)<=MAX_FILES:
        raise ValueError("REVIEW_FILES_INVALID")
    seen=set()
    for f in files:
        if not isinstance(f,dict) or set(f)!={"path","operation","before_sha256","after_sha256"}:
            raise ValueError("REVIEW_FILE_SCHEMA_INVALID")
        path=f["path"]
        if not _relative_path(path) or path in seen:
            raise ValueError("REVIEW_PATH_INVALID")
        seen.add(path)
        if f["operation"] not in ("patch_text","write_text") or not _matches(_DIGEST,f["after_sha256"]):
            raise ValueError("REVIEW_OPERATION_INVALID")
        before=f["before_sha256"]
        if before is not None and not _matches(_DIGEST,before):
            raise ValueError("REVIEW_BASELINE_DIGEST_INVALID")
        if f["operation"]=="patch_text" and before is None:
            raise ValueError("REVIEW_BASELINE_DIGEST_REQUIRED")
        if before==f["after_sha256"]:
            raise ValueError("REVIEW_NO_CHANGE")
    t=p["test_scope"]
    if not isinstance(t,dict) or set(t)!={"test_id","timeout_seconds","restore_required"} or not _matches(_ID,t["test_id"]) or type(t["timeout_seconds"]) is not int or not 1<=t["timeout_seconds"]<=120 or type(t["restore_required"]) is not bool:
        raise ValueError("REVIEW_TEST_SCOPE_INVALID")
    # This digest binds only the proposed metadata. The actual engine must independently
    # verify real files, manifest, allowlists, checkpoint, canonical plan and fresh owner decision.
    canonical=json.dumps(p,sort_keys=True,separators=(",",":"),ensure_ascii=True)
    return {"status":"REVIEW_ONLY_NOT_ADMITTED","review_sha256":hashlib.sha256(canonical.encode()).hexdigest(),
            "repository":p["repository"],"candidate_commit":p["candidate_commit"],
            "baseline_commit":p["baseline_commit"],"checkpoint":p["checkpoint"],
            "file_count":len(files),"test_scope":t,
            "manifest_verified":False,"approval_verified":False,"write_authorized":False,
            "execution_available":False,
            "next":"CANDIDATE_INSTALLATION_INTERFACE_UNAVAILABLE: approved dispatcher and source reconciliation required"}
