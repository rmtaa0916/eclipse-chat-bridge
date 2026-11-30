"""Concurrent worker pool with lease ownership, renewal, and evidence-aware recovery (P2, R1-R4)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from typing import Any, Callable

from bridge_capability_registry import CapabilityRegistry
from bridge_goal_engine import GoalEngine
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode


def default_managed_executor(node: TaskNode) -> dict[str, Any]:
    """Safe default executor for managed agentic objectives (B1).

    Dispatches based on task payload ``action`` field.  Only executes
    recognised, safe actions.  Unknown actions raise ``ValueError`` so that
    B6 logic marks non-idempotent tasks ``BLOCKED`` rather than blindly
    retrying.
    """
    payload = node.payload or {}
    action = str(payload.get("action", ""))

    if action == "verify_file":
        import hashlib
        from pathlib import Path as _P
        path = payload.get("path")
        if not path:
            return {"ok": False, "error": "missing_path"}
        p = _P(path)
        if not p.is_file():
            return {"ok": False, "error": "file_not_found", "path": str(p)}
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        expected = payload.get("expected_hash")
        return {"ok": (not expected or h == expected), "hash": h, "path": str(p)}

    if action == "run_check":
        import subprocess
        cmd = payload.get("command")
        if not cmd or not isinstance(cmd, list):
            return {"ok": False, "error": "missing_command"}
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {"ok": r.returncode == 0, "returncode": r.returncode,
                    "stdout": r.stdout[:500], "stderr": r.stderr[:500]}
        except Exception as e:
            return {"ok": False, "error": type(e).__name__}

    if action == "noop":
        return {"ok": True}

    # Unknown action — raise so B6 marks non-idempotent tasks BLOCKED.
    raise ValueError(f"Unrecognised managed action: {action!r}")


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

    def reconcile_expired_leases(self, objective_id: str) -> dict[str, list[str]]:
        """Evidence-aware reconciliation of expired RUNNING leases (R2)."""
        recovered_receipts = self.engine.recover_pending_receipts(objective_id)
        reconciled = self.engine.graph.reconcile_stale_running(objective_id)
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
        selected = self.scheduler.select_eligible(ready, max_total=self.max_workers)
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
                self.engine._set_objective_status(objective_id, "FAILED")
                return {"status": "FAILED", "reason": "budget_exceeded", "executed": [], **rec}
            return {"status": "ACTIVE_BUDGET_RESERVED", "executed": [], **rec}

        for n in selected[slots:]:
            self.scheduler.release(n)
        to_run = selected[:slots]

        # F7: Atomically claim the exact tasks selected by the scheduler.
        claimed: list[TaskNode] = []
        unclaimed = 0
        for idx, n in enumerate(to_run):
            wid = f"pool-w{idx}"
            got = self.engine.graph.claim_specific_task(objective_id, n.task_id, worker_id=wid, lease_ttl=self.lease_ttl)
            if got is not None:
                claimed.append(got)
            else:
                unclaimed += 1
                self.scheduler.release(n)
        if unclaimed:
            # F12: Release budget slots reserved for tasks that failed to be claimed.
            self.engine._release_budget_slots(objective_id, unclaimed)

        executed: list[str] = []

        def _lease_heartbeat(node: TaskNode, stop_ev: threading.Event) -> None:
            while not stop_ev.wait(self.lease_renew_interval):
                if not node.worker_id or not node.attempt_id:
                    break
                ok = self.engine.graph.renew_lease(
                    objective_id,
                    node.task_id,
                    worker_id=node.worker_id,
                    attempt_id=node.attempt_id,
                    lease_ttl=self.lease_ttl,
                )
                if not ok:
                    break
                # H2: Renew scheduler_locks lease alongside task lease heartbeat.
                self.scheduler.renew_lock(node, lease_ttl=self.lease_ttl)

        def _run_one(node: TaskNode) -> str:
            stop_ev = threading.Event()
            hb = threading.Thread(
                target=_lease_heartbeat,
                args=(node, stop_ev),
                daemon=True,
                name=f"lease-hb-{node.task_id}",
            )
            hb.start()
            try:
                out = executor(node)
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
                    # R1: Ownership-checked status transition
                    updated = self.engine.graph.mark_status(
                        objective_id,
                        node.task_id,
                        "VERIFIED",
                        receipt=receipt,
                        expected_worker_id=node.worker_id,
                        expected_attempt_id=node.attempt_id,
                    )
                    if updated:
                        self.engine.store.mark_receipt_delivered(objective_id, node.task_id)
                        self.engine.store.put_memory(objective_id, "evidence", f"receipt:{node.task_id}", receipt)
                    elif node.attempt_id:
                        self.engine.store.invalidate_checkpoint(objective_id, node.task_id, attempt_id=node.attempt_id)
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
                    is_idempotent = (node.lane == "read_only") or bool((node.payload or {}).get("idempotent"))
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
                if self.engine.graph.verify_ownership(
                    objective_id,
                    node.task_id,
                    worker_id=node.worker_id,
                    attempt_id=node.attempt_id,
                ):
                    self.engine.store.put_memory(objective_id, "failure", node.task_id, {"error": type(exc).__name__})
                    is_idempotent = (node.lane == "read_only") or bool((node.payload or {}).get("idempotent"))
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
                hb.join(timeout=1.0)
                self.scheduler.release(node)
            return node.task_id

        with ThreadPoolExecutor(max_workers=len(claimed) or 1) as pool:
            futs = [pool.submit(_run_one, n) for n in claimed]
            for fut in as_completed(futs):
                executed.append(fut.result())

        final_ver = self.engine._evaluate_completion(objective_id)
        return {"status": self.engine.get_objective(objective_id)["status"], "executed": executed, "verification": final_ver, **rec}
