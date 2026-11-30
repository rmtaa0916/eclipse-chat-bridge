"""Concurrent worker pool with lease ownership, renewal, and evidence-aware recovery (P2, R1-R4)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from bridge_goal_engine import GoalEngine
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode


class AgenticWorkerPool:
    """Executes eligible tasks concurrently across lanes with ownership-checked state transitions."""

    def __init__(
        self,
        engine: GoalEngine,
        *,
        scheduler: MultiLaneScheduler | None = None,
        max_workers: int = 4,
        lease_ttl: float = 30.0,
    ) -> None:
        self.engine = engine
        self.scheduler = scheduler or MultiLaneScheduler()
        self.max_workers = max(1, int(max_workers))
        self.lease_ttl = lease_ttl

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
            running = [n for n in self.engine.graph.list_tasks(objective_id) if n.status == "RUNNING"]
            return {"status": "IDLE_OR_ACTIVE" if running else obj["status"], "executed": [], **rec}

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

        claimed: list[TaskNode] = []
        for idx, n in enumerate(to_run):
            wid = f"pool-w{idx}"
            got = self.engine.graph.claim_ready_tasks(objective_id, limit=1, worker_id=wid, lease_ttl=self.lease_ttl)
            if got:
                claimed.append(got[0])
            else:
                self.scheduler.release(n)

        executed: list[str] = []

        def _run_one(node: TaskNode) -> str:
            try:
                out = executor(node)
                self.engine.store.save_checkpoint(objective_id, node.task_id, phase="EXECUTED", payload=out, receipt_delivered=False)
                check_fn = (task_checks or {}).get(node.task_id)
                ver = self.engine.verifier.verify_task_output(node.task_id, out, acceptance_check=check_fn)
                if ver.passed:
                    receipt = {"ok": True, "output": out, "evidence": ver.evidence_summary}
                    self.engine.store.save_checkpoint(objective_id, node.task_id, phase="VERIFIED_PENDING_RECEIPT", payload=receipt, receipt_delivered=False)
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
                else:
                    self.engine.store.save_checkpoint(objective_id, node.task_id, phase="VERIFICATION_FAILED", payload=out, receipt_delivered=False)
                    next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                    self.engine.graph.mark_status(
                        objective_id,
                        node.task_id,
                        next_status,
                        expected_worker_id=node.worker_id,
                        expected_attempt_id=node.attempt_id,
                    )
            except Exception as exc:
                self.engine.store.put_memory(objective_id, "failure", node.task_id, {"error": type(exc).__name__})
                next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                self.engine.graph.mark_status(
                    objective_id,
                    node.task_id,
                    next_status,
                    expected_worker_id=node.worker_id,
                    expected_attempt_id=node.attempt_id,
                )
            finally:
                self.scheduler.release(node)
            return node.task_id

        with ThreadPoolExecutor(max_workers=len(claimed) or 1) as pool:
            futs = [pool.submit(_run_one, n) for n in claimed]
            for fut in as_completed(futs):
                executed.append(fut.result())

        final_ver = self.engine._evaluate_completion(objective_id)
        return {"status": self.engine.get_objective(objective_id)["status"], "executed": executed, "verification": final_ver, **rec}
