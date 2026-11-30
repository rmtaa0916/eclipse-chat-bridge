"""Locally authorized, immutable read-only objective intake for the managed watcher.

The local operator supplies an owner-only manifest by explicit configuration.
Incoming document requests and stored task payloads do not grant scope.
This initial production candidate supports file hash verification only.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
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


MAX_STAGING_GRANT_TTL_SEC = 7200.0


def installed_candidate_sha(repo_dir: Path | None = None) -> str | None:
    """Return the 40-hex installed git HEAD revision, or None if unavailable (E5-F01)."""
    target = Path(repo_dir) if repo_dir is not None else Path(__file__).resolve().parent
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(target),
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        ).strip()
        return out if re.fullmatch(r"[0-9a-f]{40}", out) else None
    except Exception:
        return None


def verify_staging_grant(
    state_dir: Path,
    *,
    grant_path: Path | str | None = None,
    expected_objective_id: str | None = None,
    expected_manifest_digest: str | None = None,
    expected_candidate_sha: str | None = None,
    expected_grant_digest: str | None = None,
) -> dict[str, Any] | None:
    """Validate an owner-only, expiring, objective-specific staging grant (E5-F01, F04, F07)."""
    raw_path = grant_path or os.environ.get("ECLIPSE_AGENTIC_STAGING_GRANT") or (Path(state_dir) / "agentic_staging_grant.json")
    try:
        grant = _read_manifest(Path(raw_path))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(grant, dict) or grant.get("schema_version") != 1:
        return None
    if grant.get("revoked") is not False:
        return None
    def _finite_ts(val: Any) -> bool:
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return False
        try:
            return math.isfinite(val)
        except OverflowError:
            return False

    iat = grant.get("issued_at")
    exp = grant.get("expires_at")
    now_ts = time.time()
    if (
        not _finite_ts(iat)
        or not _finite_ts(exp)
        or iat > now_ts + 5.0
        or exp <= now_ts or exp <= iat or (exp - iat) > MAX_STAGING_GRANT_TTL_SEC
    ):
        return None
    oid = grant.get("objective_id")
    digest = grant.get("manifest_digest")
    sha = grant.get("candidate_sha")
    if not isinstance(oid, str) or not _ID.fullmatch(oid):
        return None
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        return None
    # E5-F01: Require full 40-hex candidate SHA bound to the installed revision.
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None
    target_sha = expected_candidate_sha if expected_candidate_sha is not None else installed_candidate_sha()
    if not target_sha or sha != target_sha:
        return None
    if expected_objective_id is not None and oid != expected_objective_id:
        return None
    if expected_manifest_digest is not None and digest != expected_manifest_digest:
        return None
    grant_digest = hashlib.sha256(json.dumps(grant, sort_keys=True).encode()).hexdigest()
    if expected_grant_digest is not None and grant_digest != expected_grant_digest:
        return None
    return {**grant, "grant_digest": grant_digest}


def _validate(data, *, allow_dependencies=False):
    # V1 remains unchanged, including its digest. V2 is a separately opted-in
    # isolated read-only DAG profile; the ordinary runtime does not accept it.
    if (not isinstance(data, dict) or set(data) != {"schema_version", "objectives"}
            or type(data["schema_version"]) is not int
            or data["schema_version"] not in ({1,2} if allow_dependencies else {1})):
        raise ValueError("invalid_manifest_schema")
    dag=data["schema_version"]==2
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
        dependencies = {}
        initial_statuses = {}
        for task in tasks:
            allowed_keys = {"id", "path", "sha256", "depends_on"} if dag else {"id", "path", "sha256"}
            if not isinstance(task, dict) or not allowed_keys <= set(task) or not set(task) <= (allowed_keys | ({"initial_status"} if dag else set())):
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
            if dag:
                deps=task["depends_on"]
                if (not isinstance(deps,list) or len(deps)>31 or any(not isinstance(d,str) or not _ID.fullmatch(d) for d in deps)
                        or len(set(deps))!=len(deps) or tid in deps):
                    raise ValueError("invalid_dependencies")
                dependencies[tid]=sorted(deps)
                if "initial_status" in task:
                    if task["initial_status"] != "WAITING_APPROVAL" or deps:
                        raise ValueError("invalid_initial_status")
                    initial_statuses[tid] = "WAITING_APPROVAL"
        plan = {"title": title, "root": str(root), "tasks": spec}
        if dag:
            if any(d not in spec for deps in dependencies.values() for d in deps):
                raise ValueError("unknown_dependency")
            remaining=set(spec);complete=set()
            while remaining:
                ready={t for t in remaining if set(dependencies[t])<=complete}
                if not ready:raise ValueError("dependency_cycle")
                complete.update(ready);remaining.difference_update(ready)
            plan["dependencies"]=dependencies
            if initial_statuses:
                plan["initial_statuses"] = initial_statuses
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
        and json.loads(row["depends_on_json"]) == plan.get("dependencies",{}).get(row["task_id"],[])
        and json.loads(row["payload_json"]) == plan["tasks"][row["task_id"]]
        for row in rows)


def _admit(engine: GoalEngine, plans, *, scope_guard=None):
    """Atomically create each objective with its full immutable approved task set."""
    from bridge_event_bus import EventBus
    bus = EventBus(engine.db_path)
    accepted = {}
    with closing(engine._connect()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked")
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
                    init_status = plan.get("initial_statuses", {}).get(tid) or (
                        "PENDING" if plan.get("dependencies", {}).get(tid) else "READY"
                    )
                    conn.execute("""INSERT INTO task_nodes
                        (task_id,objective_id,title,lane,depends_on_json,status,attempts,max_attempts,payload_json,updated_at)
                        VALUES(?,?,?,'read_only',?,?,0,2,?,?)""",
                        (tid, oid, tid, json.dumps(plan.get("dependencies",{}).get(tid,[])),
                         init_status, json.dumps(payload), now))
                    if init_status == "WAITING_APPROVAL":
                        # E5-F11: Publish deduplicated decision.required transactionally on admission.
                        bus.publish_in_transaction(
                            conn,
                            "decision.required",
                            {"task_id": tid, "reason": "initial_gate", "detail": f"Initial approval required for {tid}"},
                            objective_id=oid,
                            dedupe_key=f"admit_gate:{oid}:{tid}",
                        )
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
                         min_interval_sec=5.0, send_fn=None, response_path=None, scope_guard=None,
                         allow_dependencies=False, allow_origin_cdp=False, rebind_path=None,
                         cdp_generator=None, staging_grant_path=None):
    """Watcher entry point; fail closed when local operator configuration is absent."""
    grant = verify_staging_grant(state_dir, grant_path=staging_grant_path)
    active = (
        (os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1" or grant is not None)
        if enabled is None else bool(enabled)
    )
    if not active:
        return {"enabled": False}
    key = str(Path(state_dir).absolute())
    now = time.monotonic()
    if min_interval_sec > 0 and now - _LAST_CHECK.get(key, -1e9) < min_interval_sec:
        return {"enabled": True, "throttled": True}
    _LAST_CHECK[key] = now
    source = manifest_path or os.environ.get("ECLIPSE_AGENTIC_MANIFEST") or (grant.get("manifest_path") if grant else None)
    if not source:
        return {"enabled": True, "blocked": "local_manifest_required"}
    if grant is not None:
        caller_guard = scope_guard
        grant_guard = lambda: verify_staging_grant(
            state_dir,
            grant_path=staging_grant_path,
            expected_objective_id=grant["objective_id"],
            expected_manifest_digest=grant["manifest_digest"],
            expected_candidate_sha=grant["candidate_sha"],
            expected_grant_digest=grant["grant_digest"],
        ) is not None
        scope_guard = (lambda: grant_guard() and caller_guard()) if caller_guard is not None else grant_guard
    if scope_guard is not None and not scope_guard():
        return {"enabled":True,"blocked":"contextual_scope_revoked"}
    if allow_dependencies and scope_guard is None:
        return {"enabled":True,"blocked":"explicit_dag_scope_required"}
    if allow_origin_cdp and scope_guard is None:
        return {"enabled": True, "blocked": "explicit_origin_cdp_scope_required"}
    plans = _validate(_read_manifest(Path(source)),allow_dependencies=allow_dependencies)
    if grant is not None and os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") != "1":
        # Scoped staging grant authorizes ONLY the exact granted objective_id + manifest_digest.
        oid = grant["objective_id"]
        if oid not in plans or plans[oid]["digest"] != grant["manifest_digest"]:
            return {"enabled": True, "blocked": "staging_grant_manifest_mismatch"}
        plans = {oid: plans[oid]}
    engine = GoalEngine(Path(state_dir)/"bridge_goals.db")
    try:
        accepted = _admit(engine, plans, scope_guard=scope_guard)
    except PermissionError:
        return {"enabled": True, "blocked": "contextual_scope_revoked"}
    executor = build_scoped_executor({oid: Path(p["root"]) for oid, p in accepted.items()})

    def fresh_plan(oid):
        try:
            fresh=_validate(_read_manifest(Path(source)),allow_dependencies=allow_dependencies)
            plan=accepted.get(oid)
            return plan if plan is not None and fresh.get(oid)==plan and (scope_guard is None or scope_guard()) else None
        except (OSError,ValueError,TypeError):
            return None

    def dispatch(node):
        plan = fresh_plan(node.objective_id)
        objective=engine.get_objective(node.objective_id)
        if (plan is None or not objective or objective["status"]!="ACTIVE"
                or node.lane != "read_only"
                or list(node.depends_on) != plan.get("dependencies",{}).get(node.task_id,[])
                or node.payload != plan["tasks"].get(node.task_id)):
            raise PermissionError("managed_task_not_in_approved_manifest")
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked")
        # Require durable, attempt-bound verified prerequisite receipts, not
        # mere graph status (including SUPERSEDED). V2 forbids replacements.
        if "dependencies" in plan:
            with closing(engine._connect()) as conn:
                if not matches_existing_plan(conn,node.objective_id,plan):
                    raise PermissionError("dag_plan_changed")
                for dep in plan["dependencies"][node.task_id]:
                    row=conn.execute("""SELECT t.status,t.attempt_id,t.receipt_json,c.attempt_id AS cp_attempt,
                        c.phase,c.receipt_delivered,c.payload_json
                        FROM task_nodes t JOIN checkpoints c ON t.objective_id=c.objective_id AND t.task_id=c.task_id
                        WHERE t.objective_id=? AND t.task_id=?""",(node.objective_id,dep)).fetchone()
                    if (row is None or row["status"]!="VERIFIED" or not row["attempt_id"]
                        or row["attempt_id"]!=row["cp_attempt"] or row["phase"]!="VERIFIED_PENDING_RECEIPT"
                        or not row["receipt_delivered"]):
                        raise PermissionError("prerequisite_receipt_unverified")
                    receipt=json.loads(row["receipt_json"] or "{}")
                    saved=json.loads(row["payload_json"] or "{}")
                    if (receipt.get("ok") is not True or saved.get("ok") is not True
                        or receipt.get("output")!=saved.get("output")
                        or receipt.get("output",{}).get("hash")!=plan["tasks"][dep]["expected_hash"]):
                        raise PermissionError("prerequisite_receipt_mismatch")
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked")
        if "dependencies" in plan:
            import threading
            started=time.monotonic_ns()
        result=executor(node)
        if scope_guard is not None and not scope_guard():
            raise PermissionError("contextual_scope_revoked_during_read")
        if "dependencies" in plan:
            result={**result,"execution_interval":{"start_ns":started,"end_ns":time.monotonic_ns(),
                "pid":os.getpid(),"thread":threading.get_native_id(),"attempt_id":node.attempt_id}}
        return result

    from bridge_telegram_decision_gateway import (
        agentic_runtime_tick,
        chatgpt_cdp_decision_generator,
        resolve_authorized_origin_uuid,
    )

    rebind_source = rebind_path or os.environ.get("ECLIPSE_AGENTIC_ORIGIN_REBIND")

    def _load_rebind_grant(oid):
        if not rebind_source:
            return None
        try:
            grant = _read_manifest(Path(rebind_source))
        except (OSError, ValueError, TypeError):
            return None
        if not isinstance(grant, dict) or grant.get("schema_version") != 1 or grant.get("objective_id") != oid:
            return None
        return grant

    def auto_origin_generator(packet):
        if not allow_origin_cdp or scope_guard is None or not scope_guard():
            return None
        oid = str(packet.get("objective_id") or "")
        plan = fresh_plan(oid)
        if not plan or not plan.get("origin_conv_uuid"):
            return None
        if engine.current_checkpoint_hash(oid) != packet.get("checkpoint_hash"):
            return None
        auth_uuid = resolve_authorized_origin_uuid(
            engine,
            oid,
            manifest_origin_uuid=plan["origin_conv_uuid"],
            rebind_grant=_load_rebind_grant(oid),
            scope_guard=scope_guard,
        )
        if not auth_uuid:
            return None
        bound_packet = {**packet, "origin_conv_uuid": auth_uuid}
        gen = cdp_generator or chatgpt_cdp_decision_generator
        out = gen(bound_packet, conv_uuid=auth_uuid, scope_guard=scope_guard)
        if not scope_guard() or not isinstance(out, dict):
            return None
        if out.get("_bridge_origin_uuid") not in (None, auth_uuid):
            return None
        return {**out, "_bridge_origin_uuid": auth_uuid}

    # A local owner explicitly supplies a response from the authorized session,
    # or enables opt-in automatic originating-session CDP transport with scope_guard.
    response_source = response_path or os.environ.get("ECLIPSE_AGENTIC_ORIGIN_RESPONSE")
    def response_provider(waiting):
        if not response_source:
            return auto_origin_generator(waiting["context_packet"]) if allow_origin_cdp else None
        plan = fresh_plan(waiting["objective_id"])
        if not plan or not plan.get("origin_conv_uuid"):
            return None
        auth_uuid = resolve_authorized_origin_uuid(
            engine,
            waiting["objective_id"],
            manifest_origin_uuid=plan["origin_conv_uuid"],
            rebind_grant=_load_rebind_grant(waiting["objective_id"]),
            scope_guard=scope_guard,
        )
        if not auth_uuid:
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
                or envelope["origin_conv_uuid"] != auth_uuid):
            return None
        raw = envelope["response"]
        if (not isinstance(raw, dict) or not isinstance(raw.get("choices"), list)
                or not 1 <= len(raw["choices"]) <= 8
                or not all(isinstance(c, dict) for c in raw["choices"])):
            return None
        return {**raw, "_bridge_origin_uuid": auth_uuid}

    if send_fn is None:
        from bridge_agentic_telegram_transport import make_sender
        send_fn = make_sender(state_dir, scope_guard=scope_guard)
    result = agentic_runtime_tick(state_dir, enabled=True, min_interval_sec=0,
        ai_generator=auto_origin_generator if allow_origin_cdp else None,
        executor=dispatch, allowed_objectives=frozenset(accepted), send_fn=send_fn,
        waiting_response_provider=response_provider,scope_guard=scope_guard,
        max_workers=2 if allow_dependencies else 4)
    result["manifest_accepted"] = sorted(accepted)
    result["manifest_rejected"] = sorted(set(plans) - set(accepted))
    return result
