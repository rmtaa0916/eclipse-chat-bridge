"""Persistent goal lifecycle engine coordinating TaskGraph, CheckpointStore, and GoalVerifier (P1, P4, P6, P9)."""
from __future__ import annotations

from contextlib import closing
import hashlib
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
        worker_id: str = "worker-0",
        lease_ttl: float = 60.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.graph = TaskGraph(self.db_path)
        self.store = CheckpointStore(self.db_path)
        self.verifier = verifier or GoalVerifier()
        self.memory_gate = memory_gate or can_admit_run
        self.worker_id = worker_id
        self.lease_ttl = lease_ttl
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
                    version INTEGER NOT NULL DEFAULT 1,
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
    ) -> bool:
        """Create an immutable-scope objective; returns False if it already exists (F6)."""
        now = time.time()
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                """
                INSERT INTO objectives (
                    objective_id, title, criteria_json, status, budget_max_steps, steps_used, version, updated_at
                ) VALUES (?, ?, ?, 'ACTIVE', ?, 0, 1, ?)
                ON CONFLICT(objective_id) DO NOTHING
                """,
                (objective_id, title, json.dumps(list(acceptance_criteria)), max(1, int(budget_max_steps)), now),
            )
            inserted = cur.rowcount == 1
        if inserted:
            self.store.put_memory(objective_id, "objective", "title", title)
            self.store.put_memory(objective_id, "objective", "acceptance_criteria", list(acceptance_criteria))
        return inserted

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
            "version": int(row["version"]),
            "updated_at": float(row["updated_at"]),
        }

    def current_checkpoint_hash(self, objective_id: str, *, conn: sqlite3.Connection | None = None) -> str:
        """Hash one consistent persisted snapshot, including the approved task contents."""
        if conn is None:
            with closing(self._connect()) as owned, owned:
                owned.execute("BEGIN")
                return self.current_checkpoint_hash(objective_id, conn=owned)
        obj = conn.execute(
            "SELECT * FROM objectives WHERE objective_id = ?", (objective_id,)
        ).fetchone()
        if obj is None:
            raise KeyError(f"Unknown objective: {objective_id}")
        rows = conn.execute(
            "SELECT * FROM task_nodes WHERE objective_id = ? ORDER BY rowid ASC",
            (objective_id,),
        ).fetchall()
        tasks = [
            {
                "task_id": t["task_id"], "title": t["title"], "lane": t["lane"],
                "status": t["status"], "attempts": t["attempts"],
                "max_attempts": t["max_attempts"], "attempt_id": t["attempt_id"],
                "dependencies": json.loads(t["depends_on_json"]),
                "payload": json.loads(t["payload_json"]),
                "receipt": json.loads(t["receipt_json"]) if t["receipt_json"] else None,
            }
            for t in rows
        ]
        payload = {
            "objective_id": objective_id, "title": obj["title"], "status": obj["status"],
            "version": obj["version"], "criteria": json.loads(obj["criteria_json"]),
            "budget_max_steps": obj["budget_max_steps"], "steps_used": obj["steps_used"],
            "tasks": tasks,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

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
        """Reconcile only VERIFIED_PENDING_RECEIPT checkpoints whose receipt was lost and attempt matches (F1, P9, H3)."""
        recovered: list[str] = []
        for cp in self.store.list_pending_receipts(objective_id):
            task_id = cp["task_id"]
            cp_full = self.store.get_checkpoint(objective_id, task_id)
            attempt = (cp_full or {}).get("attempt_id")
            if self.store.finalize_verified_checkpoint(
                objective_id, task_id, attempt_id=attempt, recovered=True,
            ):
                recovered.append(task_id)
        if recovered:
            self.graph.refresh_readiness(objective_id)
        return recovered

    def _reserve_budget_slots(self, objective_id: str, requested: int) -> int:
        """Atomically reserve up to `requested` budget slots without exceeding budget_max_steps (F5)."""
        reserved = 0
        now = time.time()
        with closing(self._connect()) as conn, conn:
            for _ in range(max(0, int(requested))):
                cur = conn.execute(
                    """
                    UPDATE objectives
                    SET steps_used = steps_used + 1, updated_at = ?
                    WHERE objective_id = ? AND steps_used < budget_max_steps
                    """,
                    (now, objective_id),
                )
                if cur.rowcount != 1:
                    break
                reserved += 1
        return reserved

    def _release_budget_slots(self, objective_id: str, unused: int) -> None:
        if unused <= 0:
            return
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                UPDATE objectives
                SET steps_used = MAX(0, steps_used - ?), updated_at = ?
                WHERE objective_id = ?
                """,
                (int(unused), time.time(), objective_id),
            )

    def step(
        self,
        objective_id: str,
        executor: Callable[[TaskNode], dict[str, Any]],
        *,
        task_checks: dict[str, Callable[[dict[str, Any]], bool]] | None = None,
        max_parallel: int = 1,
    ) -> dict[str, Any]:
        """Execute one memory-gated, budget-reserved step of eligible tasks."""
        recovered = self.recover_pending_receipts(objective_id)
        reconciled_running = self.graph.reconcile_stale_running(objective_id)
        obj = self.get_objective(objective_id)
        if not obj:
            raise KeyError(f"Unknown objective: {objective_id}")
        if obj["status"] in {"VERIFIED", "STOPPED", "FAILED"}:
            return {"status": obj["status"], "executed": [], "recovered": recovered, "reconciled": reconciled_running}

        dag_errors = self.graph.validate_dag(objective_id)
        if dag_errors:
            self._set_objective_status(objective_id, "FAILED")
            return {"status": "FAILED", "reason": "invalid_dag", "errors": dag_errors, "executed": [], "recovered": recovered}

        allowed, reason, _ = self.memory_gate()
        if not allowed:
            return {"status": "DEFERRED_MEMORY", "reason": reason, "executed": [], "recovered": recovered}

        slots = self._reserve_budget_slots(objective_id, max_parallel)
        if slots == 0:
            self._set_objective_status(objective_id, "FAILED")
            return {"status": "FAILED", "reason": "budget_exceeded", "executed": [], "recovered": recovered}

        claimed = self.graph.claim_ready_tasks(
            objective_id,
            limit=slots,
            worker_id=self.worker_id,
            lease_ttl=self.lease_ttl,
        )
        self._release_budget_slots(objective_id, slots - len(claimed))

        executed: list[str] = []
        for node in claimed:
            executed.append(node.task_id)
            try:
                out = executor(node)
            except Exception as exc:
                self.store.put_memory(objective_id, "failure", node.task_id, {"error": type(exc).__name__, "detail": str(exc)})
                next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                self.graph.mark_status(objective_id, node.task_id, next_status)
                continue

            if not self.store.save_checkpoint_if_owner(
                objective_id, node.task_id, phase="EXECUTED", payload=out,
                worker_id=node.worker_id, attempt_id=node.attempt_id,
            ):
                continue
            check_fn = (task_checks or {}).get(node.task_id)
            ver = self.verifier.verify_task_output(node.task_id, out, acceptance_check=check_fn)
            if ver.passed:
                receipt = {"ok": True, "output": out, "evidence": ver.evidence_summary}
                if self.store.save_checkpoint_if_owner(
                    objective_id, node.task_id, phase="VERIFIED_PENDING_RECEIPT", payload=receipt,
                    worker_id=node.worker_id, attempt_id=node.attempt_id,
                ):
                    self.store.finalize_verified_checkpoint(
                        objective_id, node.task_id, attempt_id=node.attempt_id, worker_id=node.worker_id,
                    )
                    self.graph.refresh_readiness(objective_id)
            else:
                if not self.store.save_checkpoint_if_owner(
                    objective_id, node.task_id, phase="VERIFICATION_FAILED", payload=out,
                    worker_id=node.worker_id, attempt_id=node.attempt_id,
                ):
                    continue
                self.store.put_memory(objective_id, "failure", node.task_id, {"unmet": list(ver.unmet_criteria)})
                next_status = "FAILED" if node.attempts >= node.max_attempts else "READY"
                self.graph.mark_status(objective_id, node.task_id, next_status, receipt={"ok": False, "unmet": list(ver.unmet_criteria)})

        final_ver = self._evaluate_completion(objective_id)
        return {
            "status": self.get_objective(objective_id)["status"],
            "executed": executed,
            "recovered": recovered,
            "reconciled": reconciled_running,
            "verification": final_ver,
        }

    def _set_objective_status(self, objective_id: str, status: str, *, active_only: bool = False) -> None:
        with closing(self._connect()) as conn, conn:
            where=" AND status='ACTIVE'" if active_only else ""
            conn.execute(
                "UPDATE objectives SET status = ?, updated_at = ? WHERE objective_id = ?"+where,
                (status, time.time(), objective_id),
            )

    def _evaluate_completion(self, objective_id: str) -> VerificationResult | None:
        current=self.get_objective(objective_id)
        if not current or current["status"]!="ACTIVE":
            return None
        nodes = self.graph.list_tasks(objective_id)
        if not nodes:
            return None
        if any(n.status == "FAILED" for n in nodes):
            self._set_objective_status(objective_id, "FAILED", active_only=True)
            return None
        if not all(n.status in {"VERIFIED", "SUPERSEDED"} for n in nodes):
            return None
        if not any(n.status == "VERIFIED" for n in nodes):
            return None
        obj = self.get_objective(objective_id)
        evidence = self.store.get_memory(objective_id, "evidence")
        ver = self.verifier.verify_objective(obj["acceptance_criteria"], evidence)
        self._set_objective_status(objective_id, "VERIFIED" if ver.passed else "VERIFICATION_FAILED", active_only=True)
        return ver
