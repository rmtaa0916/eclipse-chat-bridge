"""Locally authorized, immutable read-only objective intake for the managed watcher.

The local operator supplies an owner-only manifest by explicit configuration.
Incoming document requests and stored task payloads do not grant scope.
This initial production candidate supports file hash verification only.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from uuid import UUID

from bridge_goal_engine import GoalEngine
from bridge_worker_pool import build_scoped_executor

MAX_MANIFEST = 64 * 1024
_LAST_CHECK: dict[str, float] = {}
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_HASH = re.compile(r"[0-9a-f]{64}")


def _read_manifest(path: Path):
    if not path.is_absolute() or ".." in path.parts:
        raise PermissionError("manifest_path_must_be_absolute")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_mode & 0o077 or before.st_size > MAX_MANIFEST):
            raise PermissionError("manifest_requires_owner_only_regular_file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(MAX_MANIFEST + 1)
        after = os.fstat(fd)
        if (len(raw) > MAX_MANIFEST or
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("manifest_changed_or_too_large")
        return json.loads(raw)
    finally:
        os.close(fd)


def _validate(data):
    if not isinstance(data, dict) or set(data) != {"schema_version", "objectives"} or data["schema_version"] != 1:
        raise ValueError("invalid_manifest_schema")
    objectives = data["objectives"]
    if not isinstance(objectives, list) or not 1 <= len(objectives) <= 8:
        raise ValueError("invalid_objective_count")
    plans = {}
    for obj in objectives:
        if not isinstance(obj, dict) or set(obj) not in ({"id", "title", "root", "tasks"}, {"id", "title", "root", "tasks", "origin_conv_uuid"}):
            raise ValueError("invalid_objective")
        oid, title, root, tasks = obj["id"], obj["title"], obj["root"], obj["tasks"]
        if not isinstance(oid, str) or not _ID.fullmatch(oid) or oid in plans:
            raise ValueError("invalid_objective_id")
        if not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise ValueError("invalid_objective_title")
        if not isinstance(root, str):
            raise ValueError("invalid_root")
        root = Path(root)
        if not root.is_absolute() or ".." in root.parts or root == Path(root.anchor):
            raise ValueError("invalid_root")
        if not isinstance(tasks, list) or not 1 <= len(tasks) <= 32:
            raise ValueError("invalid_task_count")
        spec = {}
        for task in tasks:
            if not isinstance(task, dict) or set(task) != {"id", "path", "sha256"}:
                raise ValueError("invalid_task")
            tid, relative, digest = task["id"], task["path"], task["sha256"]
            if not isinstance(tid, str) or not _ID.fullmatch(tid) or tid in spec:
                raise ValueError("invalid_task_id")
            if not isinstance(relative, str) or not relative or len(relative) > 512:
                raise ValueError("invalid_relative_path")
            p = Path(relative)
            if p.is_absolute() or not p.parts or ".." in p.parts or "\x00" in relative:
                raise ValueError("invalid_relative_path")
            if not isinstance(digest, str) or not _HASH.fullmatch(digest):
                raise ValueError("invalid_expected_hash")
            spec[tid] = {"action": "verify_file", "capability": "read_file",
                         "path": relative, "expected_hash": digest}
        plan = {"title": title, "root": str(root), "tasks": spec}
        if "origin_conv_uuid" in obj:
            origin = obj["origin_conv_uuid"]
            if not isinstance(origin, str) or str(UUID(origin)) != origin:
                raise ValueError("invalid_origin_conversation")
            plan["origin_conv_uuid"] = origin
        plan["digest"] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
        plans[oid] = plan
    return plans


def matches_existing_plan(conn, oid, plan):
    """Read current immutable objective/task scope inside the caller's transaction."""
    criteria = [f"receipt:{tid}" for tid in sorted(plan["tasks"])]
    obj = conn.execute("SELECT * FROM objectives WHERE objective_id=?", (oid,)).fetchone()
    stored = conn.execute("""SELECT value_json FROM working_memory
        WHERE objective_id=? AND category='objective' AND mem_key='managed_manifest_digest'""",
        (oid,)).fetchone()
    if (obj is None or stored is None or json.loads(stored[0]) != plan["digest"]
            or obj["title"] != plan["title"] or json.loads(obj["criteria_json"]) != criteria
            or obj["budget_max_steps"] != len(criteria)*2):
        return False
    # Stored session identity must agree with the locally authorized plan.
    origin=conn.execute("""SELECT value_json FROM working_memory WHERE objective_id=?
        AND category='objective' AND mem_key='origin_conv_uuid'""",(oid,)).fetchone()
    if (json.loads(origin[0]) if origin else None)!=plan.get("origin_conv_uuid"):
        return False
    rows = conn.execute("SELECT * FROM task_nodes WHERE objective_id=?", (oid,)).fetchall()
    return len(rows) == len(plan["tasks"]) and all(
        row["task_id"] in plan["tasks"] and row["lane"] == "read_only"
        and row["title"] == row["task_id"] and row["max_attempts"] == 2
        and json.loads(row["depends_on_json"]) == []
        and json.loads(row["payload_json"]) == plan["tasks"][row["task_id"]]
        for row in rows)


def _admit(engine: GoalEngine, plans):
    """Atomically create each objective with its full immutable approved task set."""
    accepted = {}
    with closing(engine._connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        for oid, plan in plans.items():
            criteria = [f"receipt:{tid}" for tid in sorted(plan["tasks"])]
            obj = conn.execute("SELECT * FROM objectives WHERE objective_id=?", (oid,)).fetchone()
            now = time.time()
            if obj is None:
                conn.execute("""INSERT INTO objectives
                    (objective_id,title,criteria_json,status,budget_max_steps,steps_used,version,updated_at)
                    VALUES(?,?,?,'ACTIVE',?,0,1,?)""",
                    (oid, plan["title"], json.dumps(criteria), len(criteria)*2, now))
                for tid, payload in plan["tasks"].items():
                    conn.execute("""INSERT INTO task_nodes
                        (task_id,objective_id,title,lane,depends_on_json,status,attempts,max_attempts,payload_json,updated_at)
                        VALUES(?,?,?,'read_only','[]','READY',0,2,?,?)""",
                        (tid, oid, tid, json.dumps(payload), now))
                memory = [("title", plan["title"]), ("acceptance_criteria", criteria),
                          ("managed_manifest_digest", plan["digest"])]
                if "origin_conv_uuid" in plan:
                    memory.append(("origin_conv_uuid",plan["origin_conv_uuid"]))
                for key, value in memory:
                    conn.execute("""INSERT INTO working_memory
                        (objective_id,category,mem_key,value_json,updated_at)
                        VALUES(?,'objective',?,?,?)""", (oid, key, json.dumps(value), now))
            if not matches_existing_plan(conn, oid, plan):
                continue
            accepted[oid] = plan
    return accepted


def managed_runtime_tick(state_dir: Path, *, enabled=None, manifest_path=None,
                         min_interval_sec=5.0, send_fn=None, response_path=None, scope_guard=None):
    """Watcher entry point; fail closed when local operator configuration is absent."""
    active = os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1" if enabled is None else bool(enabled)
    if not active:
        return {"enabled": False}
    key = str(Path(state_dir).absolute())
    now = time.monotonic()
    if min_interval_sec > 0 and now - _LAST_CHECK.get(key, -1e9) < min_interval_sec:
        return {"enabled": True, "throttled": True}
    _LAST_CHECK[key] = now
    source = manifest_path or os.environ.get("ECLIPSE_AGENTIC_MANIFEST")
    if not source:
        return {"enabled": True, "blocked": "local_manifest_required"}
    if scope_guard is not None and not scope_guard():
        return {"enabled":True,"blocked":"contextual_scope_revoked"}
    plans = _validate(_read_manifest(Path(source)))
    engine = GoalEngine(Path(state_dir)/"bridge_goals.db")
    accepted = _admit(engine, plans)
    executor = build_scoped_executor({oid: Path(p["root"]) for oid, p in accepted.items()})

    def fresh_plan(oid):
        try:
            fresh=_validate(_read_manifest(Path(source)))
            plan=accepted.get(oid)
            return plan if plan is not None and fresh.get(oid)==plan and (scope_guard is None or scope_guard()) else None
        except (OSError,ValueError,TypeError):
            return None

    def dispatch(node):
        plan = fresh_plan(node.objective_id)
        objective=engine.get_objective(node.objective_id)
        if (plan is None or not objective or objective["status"]!="ACTIVE"
                or node.lane != "read_only" or node.depends_on
                or node.payload != plan["tasks"].get(node.task_id)):
            raise PermissionError("managed_task_not_in_approved_manifest")
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked")
        result=executor(node)
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked_during_read")
        return result

    # A local owner explicitly supplies a response from the authorized session.
    # No automatic browser access and no inference of session authority from DB memory.
    response_source = response_path or os.environ.get("ECLIPSE_AGENTIC_ORIGIN_RESPONSE")
    def response_provider(waiting):
        if not response_source:
            return None
        plan = fresh_plan(waiting["objective_id"])
        if not plan or not plan.get("origin_conv_uuid"):
            return None
        try:
            envelope = _read_manifest(Path(response_source))
        except (OSError,ValueError,TypeError):
            return None
        if not isinstance(envelope, dict) or set(envelope) != {
                "schema_version","objective_id","decision_id","checkpoint_hash","origin_conv_uuid","response"}:
            return None
        if (envelope["schema_version"] != 1
                or envelope["objective_id"] != waiting["objective_id"]
                or envelope["decision_id"] != waiting["decision_id"]
                or envelope["checkpoint_hash"] != waiting["checkpoint_hash"]
                or envelope["origin_conv_uuid"] != plan["origin_conv_uuid"]
                or waiting["context_packet"].get("origin_conv_uuid") != plan["origin_conv_uuid"]):
            return None
        raw = envelope["response"]
        if (not isinstance(raw, dict) or not isinstance(raw.get("choices"), list)
                or not 1 <= len(raw["choices"]) <= 8
                or not all(isinstance(c, dict) for c in raw["choices"])):
            return None
        return raw

    from bridge_telegram_decision_gateway import agentic_runtime_tick
    if send_fn is None:
        from bridge_agentic_telegram_transport import make_sender
        send_fn = make_sender(state_dir)
    result = agentic_runtime_tick(state_dir, enabled=True, min_interval_sec=0,
        executor=dispatch, allowed_objectives=frozenset(accepted), send_fn=send_fn,
        waiting_response_provider=response_provider,scope_guard=scope_guard)
    result["manifest_accepted"] = sorted(accepted)
    result["manifest_rejected"] = sorted(set(plans) - set(accepted))
    return result
