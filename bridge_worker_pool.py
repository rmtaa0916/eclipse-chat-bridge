"""Concurrent worker pool with lease ownership, renewal, and evidence-aware recovery (P2, R1-R4)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from typing import Any, Callable

from bridge_capability_registry import CapabilityRegistry
from bridge_goal_engine import GoalEngine
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode


def default_managed_executor(node: TaskNode, *, authorized_root=None) -> dict[str, Any]:
    """Fail-closed managed adapter. A trusted caller must provide file scope.

    Payloads cannot grant themselves permission or supply arbitrary commands.
    Real commands belong in the existing explicitly authorized execution path.
    """
    payload = node.payload or {}
    action = payload.get("action")
    if action == "noop" and set(payload) == {"action"}:
        return {"ok": True, "synthetic": True}
    if action != "verify_file" or authorized_root is None or payload.get("capability") != "read_file":
        raise PermissionError("managed_action_not_authorized")
    import hashlib
    import os
    import stat
    from pathlib import Path

    root = Path(authorized_root)
    relative = Path(str(payload.get("path") or ""))
    if (not root.is_absolute() or not relative.parts or relative.is_absolute()
            or ".." in relative.parts):
        raise PermissionError("file_scope_violation")
    expected = payload.get("expected_hash")
    if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("expected_sha256_required")
    if not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")):
        raise PermissionError("secure_file_open_unsupported")

    # Walk from the filesystem root via pinned directory descriptors. Reject all
    # symlinks and special files rather than trusting a resolved pathname.
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root.anchor, dir_flags)
    try:
        for part in (*root.parts[1:], *relative.parts[:-1]):
            if part in ("..", "."):
                raise PermissionError("file_scope_violation")
            child = os.open(part, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        file_fd = os.open(relative.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(file_fd)
            maximum = 16 * 1024 * 1024
            if not stat.S_ISREG(info.st_mode):
                raise PermissionError("file_scope_violation")
            if info.st_size > maximum:
                raise ValueError("verification_file_too_large")
            digest = hashlib.sha256()
            remaining = maximum + 1
            while remaining:
                chunk = os.read(file_fd, min(65536, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
            if remaining == 0:
                raise ValueError("verification_file_too_large")
            final = os.fstat(file_fd)
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (final.st_size, final.st_mtime_ns, final.st_ctime_ns):
                raise ValueError("verification_file_changed")
            h = digest.hexdigest()
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)
    return {"ok": h == expected, "hash": h}


def build_scoped_executor(authorized_roots):
    """Bind immutable objective-specific scopes supplied by a trusted caller.

    Task payloads and objective memory cannot authorize a filesystem root.
    No shell, write, push or browser action is admitted by this adapter.
    """
    from pathlib import Path
    roots = {str(oid): Path(root) for oid, root in authorized_roots.items()}
    if any(not oid or not root.is_absolute() or ".." in root.parts or root == Path(root.anchor)
           for oid, root in roots.items()):
        raise ValueError("invalid_trusted_scope")

    def execute(node):
        return default_managed_executor(node, authorized_root=roots.get(node.objective_id))
    return execute


class AgenticWorkerPool:
    """Executes eligible tasks concurrently across lanes with ownership-checked state transitions."""

    def __init__(
        self,
        engine: GoalEngine,
        *,
        scheduler: MultiLaneScheduler | None = None,
        registry: CapabilityRegistry | None = None,
        max_workers: int = 4,
        lease_ttl: float = 30.0,
        lease_renew_interval: float | None = None,
    ) -> None:
        self.engine = engine
        self.registry = registry or CapabilityRegistry(load_defaults=True)
        self.scheduler = scheduler or MultiLaneScheduler(db_path=self.engine.db_path, registry=self.registry)
        self.max_workers = max(1, int(max_workers))
        self.lease_ttl = lease_ttl
        self.lease_renew_interval = (
            float(lease_renew_interval)
            if lease_renew_interval is not None
            else max(0.02, float(lease_ttl) / 3.0)
        )

    def _safe_retry(self, node: TaskNode) -> bool:
        cap = (node.payload or {}).get("capability")
        if cap:
            spec = self.registry.get(str(cap))
            return bool(spec and spec.authorized and spec.idempotent and not spec.side_effects and spec.lane == node.lane)
        if (node.payload or {}).get("action") not in (None, "noop"):
            return False
        # Compatibility for explicitly injected synthetic executors.
        return node.lane == "read_only" or (node.payload or {}).get("idempotent") is True

    def reconcile_expired_leases(self, objective_id: str) -> dict[str, list[str]]:
        """Evidence-aware reconciliation of expired RUNNING leases (R2)."""
        recovered_receipts = self.engine.recover_pending_receipts(objective_id)
        reconciled = self.engine.graph.reconcile_stale_running(objective_id, registry=self.registry)
        return {"recovered_receipts": recovered_receipts, "reconciled_running": reconciled}

    def run_cycle(
        self,
        objective_id: str,
        executor: Callable[[TaskNode], dict[str, Any]],
        *,
        task_checks: dict[str, Callable[[dict[str, Any]], bool]] | None = None,
    ) -> dict[str, Any]:
        """Run one concurrent cycle of eligible tasks across lanes."""
        rec = self.reconcile_expired_leases(objective_id)
        obj = self.engine.get_objective(objective_id)
        if not obj:
            raise KeyError(f"Unknown objective: {objective_id}")
        if obj["status"] in {"VERIFIED", "STOPPED", "FAILED"}:
            return {"status": obj["status"], "executed": [], **rec}

        self.engine.graph.refresh_readiness(objective_id)
        ready = [n for n in self.engine.graph.list_tasks(objective_id) if n.status == "READY"]
        selected = self.scheduler.select_eligible(ready, max_total=self.max_workers, lease_ttl=self.lease_ttl)
        if not selected:
            # F12: Evaluate completion if recovered receipts finished remaining milestones.
            final_ver = self.engine._evaluate_completion(objective_id) if rec["recovered_receipts"] else None
            obj = self.engine.get_objective(objective_id) or obj
            running = [n for n in self.engine.graph.list_tasks(objective_id) if n.status == "RUNNING"]
            status = "IDLE_OR_ACTIVE" if (running and obj["status"] == "ACTIVE") else obj["status"]
            return {"status": status, "executed": [], "verification": final_ver, **rec}

        slots = self.engine._reserve_budget_slots(objective_id, len(selected))
        if slots == 0:
            for n in selected:
                self.scheduler.release(n)
            running = [n for n in self.engine.graph.list_tasks(objective_id) if n.status == "RUNNING"]
            # R3: Do not mark objective FAILED if active RUNNING workers hold the remaining budget.
            if not running:
                self.engine._set_objective_status(objective_id, "FAILED", active_only=True)
                persisted=self.engine.get_objective(objective_id)["status"]
                result={"status":persisted,"executed":[],**rec}
                if persisted=="FAILED":result["reason"]="budget_exceeded"
                return result
            return {"status": "ACTIVE_BUDGET_RESERVED", "executed": [], **rec}

        for n in selected[slots:]:
            self.scheduler.release(n)
        to_run = selected[:slots]

        # F7: Atomically claim the exact tasks selected by the scheduler.
        claimed: list[TaskNode] = []
        reservations: dict[str, TaskNode] = {}
        unclaimed = 0
        for idx, n in enumerate(to_run):
            wid = f"pool-w{idx}"
            got = self.engine.graph.claim_specific_task(objective_id, n.task_id, worker_id=wid, lease_ttl=self.lease_ttl)
            if got is not None:
                claimed.append(got)
                reservations[got.task_id] = n
            else:
                unclaimed += 1
                self.scheduler.release(n)
        if unclaimed:
            # F12: Release budget slots reserved for tasks that failed to be claimed.
            self.engine._release_budget_slots(objective_id, unclaimed)

        executed: list[str] = []

        def _renew(node):
            reservation = reservations[node.task_id]
            if self.scheduler.db_path is not None:
                if self.scheduler.db_path.resolve() != self.engine.db_path.resolve():
                    return False
                return self.scheduler.renew_task_and_lock(reservation,node,lease_ttl=self.lease_ttl)
            return (self.scheduler.renew_lock(reservation,lease_ttl=self.lease_ttl)
                    and self.engine.graph.renew_lease(objective_id,node.task_id,
                        worker_id=node.worker_id,attempt_id=node.attempt_id,lease_ttl=self.lease_ttl))

        def _lease_heartbeat(node: TaskNode, stop_ev: threading.Event, lost: threading.Event) -> None:
            while not stop_ev.wait(self.lease_renew_interval):
                try:
                    if _renew(node):
                        continue
                except Exception:
                    pass
                lost.set()
                break

        def _run_one(node: TaskNode) -> str:
            stop_ev = threading.Event()
            lost = threading.Event()
            hb = threading.Thread(
                target=_lease_heartbeat,
                args=(node, stop_ev, lost),
                daemon=True,
                name=f"lease-hb-{node.task_id}",
            )
            try:
                if not _renew(node):
                    return node.task_id
                hb.start()
                out = executor(node)
                if lost.is_set() or not _renew(node):
                    return node.task_id
                # H3: Transactional ownership verification + checkpoint persistence (heartbeat stays alive).
                if not self.engine.store.save_checkpoint_if_owner(
                    objective_id,
                    node.task_id,
                    phase="EXECUTED",
                    payload=out,
                    worker_id=node.worker_id,
                    attempt_id=node.attempt_id,
                    receipt_delivered=False,
                ):
                    return node.task_id

                check_fn = (task_checks or {}).get(node.task_id)
                ver = self.engine.verifier.verify_task_output(node.task_id, out, acceptance_check=check_fn)
                if lost.is_set() or not _renew(node):
                    return node.task_id
                if ver.passed:
                    receipt = {"ok": True, "output": out, "evidence": ver.evidence_summary}
                    if not self.engine.store.save_checkpoint_if_owner(
                        objective_id,
                        node.task_id,
                        phase="VERIFIED_PENDING_RECEIPT",
                        payload=receipt,
                        worker_id=node.worker_id,
                        attempt_id=node.attempt_id,
                        receipt_delivered=False,
                    ):
                        if node.attempt_id:
                            self.engine.store.invalidate_checkpoint(objective_id, node.task_id, attempt_id=node.attempt_id)
                        return node.task_id
                    self.engine.store.finalize_verified_checkpoint(
                        objective_id, node.task_id, attempt_id=node.attempt_id,
                        worker_id=node.worker_id,
                    )
                    self.engine.graph.refresh_readiness(objective_id)
                else:
                    if not self.engine.store.save_checkpoint_if_owner(
                        objective_id,
                        node.task_id,
                        phase="VERIFICATION_FAILED",
                        payload=out,
                        worker_id=node.worker_id,
                        attempt_id=node.attempt_id,
                        receipt_delivered=False,
                    ):
                        if node.attempt_id:
                            self.engine.store.invalidate_checkpoint(objective_id, node.task_id, attempt_id=node.attempt_id)
                        return node.task_id
                    is_idempotent = self._safe_retry(node)
                    if node.attempts >= node.max_attempts:
                        next_status = "FAILED"
                    elif is_idempotent:
                        next_status = "READY"
                    else:
                        # B6: Non-idempotent tasks must not auto-retry after failed verification.
                        next_status = "BLOCKED"
                    self.engine.graph.mark_status(
                        objective_id,
                        node.task_id,
                        next_status,
                        expected_worker_id=node.worker_id,
                        expected_attempt_id=node.attempt_id,
                    )
            except Exception as exc:
                if not lost.is_set() and self.engine.graph.verify_ownership(
                    objective_id,
                    node.task_id,
                    worker_id=node.worker_id,
                    attempt_id=node.attempt_id,
                ):
                    self.engine.store.put_memory(objective_id, "failure", node.task_id, {"error": type(exc).__name__})
                    is_idempotent = self._safe_retry(node)
                    if node.attempts >= node.max_attempts:
                        next_status = "FAILED"
                    elif is_idempotent:
                        next_status = "READY"
                    else:
                        # B6: Non-idempotent tasks must not blindly retry after executor exceptions.
                        next_status = "BLOCKED"
                    self.engine.graph.mark_status(
                        objective_id,
                        node.task_id,
                        next_status,
                        expected_worker_id=node.worker_id,
                        expected_attempt_id=node.attempt_id,
                    )
            finally:
                stop_ev.set()
                if hb.ident is not None:
                    hb.join(timeout=1.0)
                self.scheduler.release(reservations[node.task_id])
            return node.task_id

        with ThreadPoolExecutor(max_workers=len(claimed) or 1) as pool:
            futs = [pool.submit(_run_one, n) for n in claimed]
            for fut in as_completed(futs):
                executed.append(fut.result())

        final_ver = self.engine._evaluate_completion(objective_id)
        return {"status": self.engine.get_objective(objective_id)["status"], "executed": executed, "verification": final_ver, **rec}
