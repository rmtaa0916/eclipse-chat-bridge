"""Read-only comparison of installation preflight evidence.

Inputs must come from independently reviewed target readers. This module is
not a grant, a live adapter, a credential reader, or an execution interface.
No command execution, provider requests or target mutation is performed.
"""
import hashlib
import json
import re
from bridge_installation_evidence import MAX_STAGE_COMPONENT, MAX_STAGE_PARTS

_SHA = re.compile(r"[0-9a-f]{40}")
_HASH = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}")
_COMPONENT = re.compile(rf"[A-Za-z0-9_][A-Za-z0-9_.-]{{0,{MAX_STAGE_COMPONENT - 1}}}")
_SCHEMAS = {
    "github": {"repository", "commit", "tree"},
    "clasp": {"project_id", "files"},
    "render": {"service_id", "commit", "configuration_sha256"},
    "dependency": {"environment_id", "manager", "package", "version",
                   "artifact_sha256"},
}


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _stage_path(path):
    if not isinstance(path, str):
        return False
    parts = path.split('/')
    return len(parts) <= MAX_STAGE_PARTS and all(_COMPONENT.fullmatch(part) for part in parts)


def _files(value):
    return (isinstance(value, dict) and 1 <= len(value) <= 256 and
            all(_stage_path(path) and _matches(_HASH, digest)
                for path, digest in value.items()))


def _valid(kind, value):
    if not isinstance(value, dict) or set(value) != _SCHEMAS[kind]:
        return False
    if kind == "github":
        return (_matches(_ID, value["repository"])
                and all(_matches(_SHA, value[k]) for k in ("commit", "tree")))
    if kind == "clasp":
        return _matches(_ID, value["project_id"]) and _files(value["files"])
    if kind == "render":
        return (_matches(_ID, value["service_id"])
                and _matches(_SHA, value["commit"])
                and _matches(_HASH, value["configuration_sha256"]))
    return (value["manager"] in ("pip", "npm")
            and all(_matches(_ID, value[k]) for k in
                    ("environment_id", "package", "version"))
            and _matches(_HASH, value["artifact_sha256"]))


def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def compare_preflight(kind, expected, observed):
    """Exact target and state comparison; missing/extra data fails closed."""
    if not isinstance(kind, str) or kind not in _SCHEMAS:
        raise ValueError("PREFLIGHT_KIND_INVALID")
    if not _valid(kind, expected) or not _valid(kind, observed):
        raise ValueError("PREFLIGHT_EVIDENCE_INVALID")
    mismatches = sorted(k for k in _SCHEMAS[kind] if expected[k] != observed[k])
    return {
        "kind": kind,
        "status": "EVIDENCE_MATCH" if not mismatches else "EVIDENCE_MISMATCH",
        "mismatched_fields": mismatches,
        "expected_sha256": _digest(expected),
        "observed_sha256": _digest(observed),
        "write_authorized": False,
        "execution_verified": False,
    }


def retry_disposition(*, read_only, http_status=None, retry_after_seconds=None,
                      attempt=1):
    """Conservative retry advice, never performs a retry or sleeps.

    Failed/ambiguous mutating calls must be reconciled even on transient
    HTTP errors; an HTTP response does not prove absence of side effects.
    """
    if type(read_only) is not bool or type(attempt) is not int or attempt < 1:
        raise ValueError("RETRY_INPUT_INVALID")
    if http_status is not None and (type(http_status) is not int
                                     or not 100 <= http_status <= 599):
        raise ValueError("RETRY_STATUS_INVALID")
    if retry_after_seconds is not None and (type(retry_after_seconds) is not int
                                           or retry_after_seconds < 0):
        raise ValueError("RETRY_DELAY_INVALID")
    if not read_only:
        return {"action": "RECONCILE", "delay_seconds": None}
    if attempt >= 3 or http_status not in (None, 423, 429, 500, 502, 503, 504):
        return {"action": "STOP", "delay_seconds": None}
    delay = max(2 ** attempt, retry_after_seconds or 0)
    if delay > 60:
        return {"action": "DEFER", "delay_seconds": None}
    return {"action": "RETRY_READ", "delay_seconds": delay}
