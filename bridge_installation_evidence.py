"""Local, read-only evidence from a trusted isolated Apps Script staging tree.

Never pass a path or project ID directly from ordinary request data. The caller
must bind the staging root and independently confirm the project identity.
This collector does not read CLASP profiles, credentials or live project state.
"""
import hashlib
import os
from pathlib import Path
import re
import stat

MAX_STAGE_COMPONENT = 120
_NAME = re.compile(rf"[A-Za-z0-9_][A-Za-z0-9_.-]{{0,{MAX_STAGE_COMPONENT - 1}}}")
_SENSITIVE = re.compile(r"(?:^|[_.-])(?:credentials?|tokens?|secrets?|passwords?|private|oauth|auth|keys?)(?:[_.-]|$)", re.I)
_MAX_FILE = 2 * 1024 * 1024
_MAX_TOTAL = 16 * 1024 * 1024
_MAX_FILES = 256
_MAX_DEPTH = 8
MAX_STAGE_PARTS = _MAX_DEPTH + 1


def _safe_name(name):
    return _NAME.fullmatch(name) is not None and not _SENSITIVE.search(name)


def _stamp(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _hash_file(name, dirfd, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > limit):
            raise ValueError("STAGE_FILE_INVALID")
        digest = hashlib.sha256()
        remaining = limit
        while True:
            block = os.read(fd, min(65536, remaining + 1))
            if not block:
                break
            remaining -= len(block)
            if remaining < 0:
                raise ValueError("STAGE_FILE_BUDGET_EXCEEDED")
            digest.update(block)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        if _stamp(before) != _stamp(after) or _stamp(after) != _stamp(current):
            raise ValueError("STAGE_FILE_CHANGED")
        return digest.hexdigest(), limit - remaining
    finally:
        os.close(fd)


def _raise_walk_error(error):
    raise error


def _scan(root, *, partial_review=False):
    files = {}
    excluded = {}
    total = 0
    # Directory descriptors confine each open to the inspected directory.
    # fwalk does not follow symlink directories.
    for directory, dirs, names, dirfd in os.fwalk(root, follow_symlinks=False, onerror=_raise_walk_error):
        rel = Path(directory).relative_to(root)
        if len(rel.parts) > _MAX_DEPTH:
            raise ValueError("STAGE_DEPTH_EXCEEDED")
        for name in dirs:
            info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if not _safe_name(name) or not stat.S_ISDIR(info.st_mode):
                raise ValueError("STAGE_DIRECTORY_INVALID")
        for name in sorted(names):
            # CLASP metadata is intentionally never opened or fingerprinted.
            if rel == Path(".") and name == ".clasp.json":
                continue
            if (partial_review and _NAME.fullmatch(name) is not None
                    and _SENSITIVE.search(name)
                    and name.endswith((".gs", ".js", ".html"))):
                # Metadata-only coverage accounting: never open protected files.
                info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("STAGE_FILE_INVALID")
                if len(files) + len(excluded) >= _MAX_FILES:
                    raise ValueError("STAGE_COUNT_EXCEEDED")
                excluded[(rel / name).as_posix()] = _stamp(info)
                continue
            if not _safe_name(name) or not (name.endswith((".gs", ".js", ".html"))
                                            or name == "appsscript.json"):
                raise ValueError("STAGE_UNEXPECTED_FILE")
            if len(files) + len(excluded) >= _MAX_FILES:
                raise ValueError("STAGE_COUNT_EXCEEDED")
            digest, size = _hash_file(name, dirfd, min(_MAX_FILE, _MAX_TOTAL - total))
            total += size
            files[(rel / name).as_posix()] = digest
    if "appsscript.json" not in files:
        raise ValueError("STAGE_MANIFEST_MISSING")
    return (files, excluded) if partial_review else files


def _stage_root(root):
    root = Path(root)
    if (not root.is_absolute() or ".." in root.parts or root.is_symlink()
            or root.resolve(strict=True) != root or not root.is_dir()):
        raise ValueError("STAGE_ROOT_INVALID")
    return root


def collect_clasp_stage(root, *, confirmed_project_id):
    """Return staged source evidence, not remote evidence or authorization."""
    root = _stage_root(root)
    if (not isinstance(confirmed_project_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,199}", confirmed_project_id)):
        raise ValueError("STAGE_PROJECT_ID_INVALID")
    first = _scan(root)
    if first != _scan(root):
        raise ValueError("STAGE_CHANGED_DURING_COLLECTION")
    return {"project_id": confirmed_project_id, "files": first}


def review_permitted_stage_sources(root):
    """Partial diagnostic only; never valid as full CLASP preflight evidence.

    Protected-name source content is never opened, hashed or returned. Metadata
    is used only for detecting intra-scan drift, not cross-stage equality.
    """
    root = _stage_root(root)
    first = _scan(root, partial_review=True)
    if first != _scan(root, partial_review=True):
        raise ValueError("STAGE_CHANGED_DURING_COLLECTION")
    files, excluded = first
    return {"status": "PARTIAL_SOURCE_REVIEW",
            "permitted_file_hashes": files,
            "excluded_protected_source_count": len(excluded),
            "complete_source_verified": False,
            "remote_project_verified": False,
            "write_authorized": False}
