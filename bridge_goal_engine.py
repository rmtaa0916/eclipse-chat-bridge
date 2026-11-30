"""Persistent goal lifecycle engine coordinating TaskGraph, CheckpointStore, and GoalVerifier (P1, P4, P6, P9)."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable

from bridge_checkpoint_store import CheckpointStore
from bridge_goal_verifier import GoalVerifier, VerificationResult
from bridge_memory_resources import can_admit_run
from bridge_task_graph import TaskGraph, TaskNode


class GoalEngine:
    """Durable, memory-gated objective orchestrator."""

    def __init__(
        self,
        db_path: Path,
        *,
        verifier: GoalVerifier | None = None,
        memory_gate: Callable[[], tuple[bool, str, dict[str, Any]]] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.graph = TaskGraph(self.db_path)
        self.store = CheckpointStore(self.db_path)
        self.verifier = verifier or GoalVerifier()
        self.memory_gate = memory_gate or can_admit_run
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS objectives (
                    objective_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    criteria_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    budget_max_steps INTEGER NOT NULL DEFAULT 50,
                    steps_used INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                )
                """
            )

    def create_objective(
        self,
        objective_id: str,
        title: str,
        *,
        acceptance_criteria: list[str] | tuple[str, ...] = (),
        budget_max_steps: int = 50,
    ) -> None:
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO objectives (objective_id, title, criteria_json, status, budget_max_steps, steps_used, updated_at)
                VALUES (?, ?, ?, 'ACTIVE', ?, 0, ?)
                ON CONFLICT(objective_id) DO NOTHING
                """,
                (objective_id, title, json.dumps(list(acceptance_criteria)), int(budget_max_steps), now),
            )
        self.store.put_memory(objective_id, "objective", "title", title)
        self.store.put_memory(objective_id, "objective", "acceptance_criteria", list(acceptance_criteria))

    def get_objective(self, objective_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM objectives WHERE objective_id = ?",
                (objective_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "objective_id": row["objective_id"],
            "title": row["title"],
            "acceptance_criteria": json.loads(row["criteria_json"]),
            "status": row["status"],
            "budget_max_steps": int(row["budget_max_steps"]),
            "steps_used": int(row["steps_used"]),
            "updated_at": float(row["updated_at"]),
        }

    def add_milestone(
        self,
        objective_id: str,
        task_id: str,
        title: str,
        *,
        lane: str = "lightweight",
        depends_on: list[str] | tuple[str, ...] = (),
        max_attempts: int = 2,
        payload: dict[str, Any] | None = None,
    ) -> None:
        self.graph.add_task(
            objective_id,
            task_id,
            title,
            lane=lane,
            depends_on=depends_on,
            max_attempts=max_attempts,
            payload=payload,
        )

    def recover_pending_receipts(self, objective_id: str) -> list[str]:
        """Reconcile completed checkpoints whose receipt was lost before delivery (P9)."""
        recovered: list[str] = []
        for cp in self.store.list_pending_receipts(objective_id):
            task_id = cp["task_id"]
            receipt = {"ok": True, "recovered": True, "artifact_hash": cp["artifact_hash"], **cp["payload"]}
            self.graph.mark_status(objective_id, task_id, "VERIFIED", receipt=receipt)
            self.store.mark_receipt_delivered(objective_id, task_id)
            self.store.put_memory(objective_id, "evidence", f"receipt:{task_id}", receipt)
            recovered.append(task_id)
        return recovered

    def step(
        self,
        objective_id: str,
        executor: Callable[[TaskNode], dict[str, Any]],
        *,
        task_checks: dict[str, Callable[[dict[str, Any]], bool]] | None = None,
        max_parallel: int = 1,
    ) -> dict[str, Any]:
        """Execute one memory-gated step of eligible tasks and verify outputs."""
        recovered = self.recover_pending_receipts(objective_id)
        obj = self.get_objective(objective_id)
        if not obj:
            raise KeyError(f"Unknown objective: {objective_id}")
        if obj["status"] in {"VERIFIED", "STOPPED", "FAILED"}:
            return {"status": obj["status"], "executed": [], "recovered": recovered}

        allowed, reason, _ = self.memory_gate()
        if not allowed:
            return {"status": "DEFERRED_MEMORY", "reason": reason, "executed": [], "recovered": recovered}

        if obj["steps_used"] >= obj["budget_max_steps"]:
            self._set_objective_status(objective_id, "FAILED")
            return {"status": "FAILED", "reason": "budget_exceeded", "executed": [], "recovered": recovered}

        claimed = self.graph.claim_ready_tasks(objective_id, limit=max_parallel)
        executed: list[str] = []
        for node in claimed:
            executed.append(node.task_id)
            self._increment_steps(objective_id)
            try:
                out = executor(node)
            except Exception as exc:
                self.store.put_memory(objective_id, "failure", node.task_id, {"error": type(exc).__name__, "detail": str(exc)})
                next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                self.graph.mark_status(objective_id, node.task_id, next_status)
                continue

            self.store.save_checkpoint(objective_id, node.task_id, phase="COMPLETED", payload=out, receipt_delivered=False)
            check_fn = (task_checks or {}).get(node.task_id)
            ver = self.verifier.verify_task_output(node.task_id, out, acceptance_check=check_fn)
            if ver.passed:
                receipt = {"ok": True, "output": out, "evidence": ver.evidence_summary}
                self.graph.mark_status(objective_id, node.task_id, "VERIFIED", receipt=receipt)
                self.store.mark_receipt_delivered(objective_id, node.task_id)
                self.store.put_memory(objective_id, "evidence", f"receipt:{node.task_id}", receipt)
            else:
                self.store.put_memory(objective_id, "failure", node.task_id, {"unmet": list(ver.unmet_criteria)})
                next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                self.graph.mark_status(objective_id, node.task_id, next_status, receipt={"ok": False, "unmet": list(ver.unmet_criteria)})

        final_ver = self._evaluate_completion(objective_id)
        return {
            "status": self.get_objective(objective_id)["status"],
            "executed": executed,
            "recovered": recovered,
            "verification": final_ver,
        }

    def _increment_steps(self, objective_id: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE objectives SET steps_used = steps_used + 1, updated_at = ? WHERE objective_id = ?",
                (time.time(), objective_id),
            )

    def _set_objective_status(self, objective_id: str, status: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE objectives SET status = ?, updated_at = ? WHERE objective_id = ?",
                (status, time.time(), objective_id),
            )

    def _evaluate_completion(self, objective_id: str) -> VerificationResult | None:
        nodes = self.graph.list_tasks(objective_id)
        if not nodes:
            return None
        if any(n.status == "FAILED" for n in nodes):
            self._set_objective_status(objective_id, "FAILED")
            return None
        if not all(n.status == "VERIFIED" for n in nodes):
            return None
        obj = self.get_objective(objective_id)
        evidence = self.store.get_memory(objective_id, "evidence")
        ver = self.verifier.verify_objective(obj["acceptance_criteria"], evidence)
        self._set_objective_status(objective_id, "VERIFIED" if ver.passed else "VERIFICATION_FAILED")
        return ver
