"""Live demonstration and unit tests for Agentic BRIDGE Phase 1 (P1, P4, P6, P9)."""
from __future__ import annotations
from contextlib import closing

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from bridge_goal_engine import GoalEngine
from bridge_goal_verifier import GoalVerifier
from bridge_task_graph import TaskNode


class AgenticPhase1Tests(unittest.TestCase):
    def test_p1_synthetic_project_dag_and_acceptance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "synthetic_proj"
            proj.mkdir()
            (proj / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
            (proj / "test_calc.py").write_text(
                "import unittest\nfrom calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self): self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )

            verifier = GoalVerifier({"tests_passed": lambda ev: ev.get("receipt:run_tests", {}).get("output", {}).get("returncode") == 0})
            engine = GoalEngine(root / "goals.db", verifier=verifier, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-p1", "Repair synthetic calc", acceptance_criteria=["tests_passed"])
            engine.add_milestone("obj-p1", "inspect_a", "Inspect calc.py")
            engine.add_milestone("obj-p1", "inspect_b", "Inspect test_calc.py")
            engine.add_milestone("obj-p1", "fix_bug", "Fix add()", depends_on=["inspect_a", "inspect_b"])
            engine.add_milestone("obj-p1", "run_tests", "Run unittest", depends_on=["fix_bug"])

            exec_order: list[str] = []

            def executor(node: TaskNode) -> dict:
                exec_order.append(node.task_id)
                if node.task_id in {"inspect_a", "inspect_b"}:
                    return {"ok": True, "lines": len((proj / ("calc.py" if node.task_id == "inspect_a" else "test_calc.py")).read_text())}
                if node.task_id == "fix_bug":
                    (proj / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                    return {"ok": True, "fixed": True}
                if node.task_id == "run_tests":
                    res = subprocess.run([sys.executable, "-m", "unittest", "test_calc.py"], cwd=proj, capture_output=True, text=True)
                    return {"ok": res.returncode == 0, "returncode": res.returncode}
                return {"ok": False}

            r1 = engine.step("obj-p1", executor, max_parallel=2)
            self.assertEqual(set(r1["executed"]), {"inspect_a", "inspect_b"})
            r2 = engine.step("obj-p1", executor, max_parallel=2)
            self.assertEqual(r2["executed"], ["fix_bug"])
            r3 = engine.step("obj-p1", executor, max_parallel=2)
            self.assertEqual(r3["executed"], ["run_tests"])
            self.assertEqual(r3["status"], "VERIFIED")
            self.assertEqual(exec_order[-2:], ["fix_bug", "run_tests"])

    def test_p4_restart_recovery_without_duplicate_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            verifier = GoalVerifier({"done": lambda ev: "receipt:m2" in ev})
            e1 = GoalEngine(db, verifier=verifier, memory_gate=lambda: (True, "ok", {}))
            e1.create_objective("obj-p4", "Restart test", acceptance_criteria=["done"])
            e1.add_milestone("obj-p4", "m1", "Step 1")
            e1.add_milestone("obj-p4", "m2", "Step 2", depends_on=["m1"])

            calls: list[str] = []
            e1.step("obj-p4", lambda n: (calls.append(n.task_id), {"ok": True})[1])
            self.assertEqual(calls, ["m1"])

            # Simulate restart with fresh GoalEngine instance
            e2 = GoalEngine(db, verifier=verifier, memory_gate=lambda: (True, "ok", {}))
            res = e2.step("obj-p4", lambda n: (calls.append(n.task_id), {"ok": True})[1])
            self.assertEqual(calls, ["m1", "m2"])
            self.assertEqual(res["status"], "VERIFIED")

    def test_p6_independent_verifier_rejects_hidden_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            verifier = GoalVerifier({"hidden_gate": lambda ev: ev.get("receipt:m1", {}).get("output", {}).get("hidden") is True})
            engine = GoalEngine(db, verifier=verifier, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-p6", "Hidden acceptance", acceptance_criteria=["hidden_gate"])
            engine.add_milestone("obj-p6", "m1", "Candidate passes basic check")

            res = engine.step("obj-p6", lambda _n: {"ok": True, "hidden": False})
            self.assertEqual(res["status"], "VERIFICATION_FAILED")
            self.assertEqual(res["verification"].unmet_criteria, ("hidden_gate",))

    def test_p9_recovers_lost_receipt_without_reexecuting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            verifier = GoalVerifier({"done": lambda ev: "receipt:m1" in ev})
            engine = GoalEngine(db, verifier=verifier, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-p9", "Crash before receipt", acceptance_criteria=["done"])
            engine.add_milestone("obj-p9", "m1", "Work")

            # Simulate verified checkpoint whose receipt was not yet delivered
            claimed = engine.graph.claim_ready_tasks("obj-p9", limit=1)[0]
            self.assertTrue(engine.store.save_checkpoint_if_owner(
                "obj-p9", "m1", phase="VERIFIED_PENDING_RECEIPT", payload={"ok": True, "artifact": "done"},
                worker_id=claimed.worker_id, attempt_id=claimed.attempt_id,
            ))

            calls: list[str] = []
            res = engine.step("obj-p9", lambda n: (calls.append(n.task_id), {"ok": True})[1])
            self.assertEqual(calls, [])
            self.assertEqual(res["recovered"], ["m1"])
            self.assertEqual(res["status"], "VERIFIED")

    def test_f1_failed_verification_never_recovered_as_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            e1 = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            e1.create_objective("obj-f1", "Fail ver")
            e1.add_milestone("obj-f1", "m1", "Task 1", max_attempts=1)
            e1.add_milestone("obj-f1", "m2", "Dependent Task 2", depends_on=["m1"])

            e1.step(
                "obj-f1",
                lambda _n: {"ok": True, "quality": False},
                task_checks={"m1": lambda out: out.get("quality") is True},
            )

            e2 = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            res = e2.step("obj-f1", lambda _n: {"ok": True})
            self.assertEqual(res["recovered"], [])
            self.assertEqual(e2.graph.get_task("obj-f1", "m1").status, "FAILED")
            self.assertEqual(e2.graph.get_task("obj-f1", "m2").status, "PENDING")

    def test_f2_concurrent_workers_claim_disjoint_tasks(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-f2", "Concurrent claims")
            for i in range(4):
                engine.add_milestone("obj-f2", f"t{i}", f"Task {i}")

            def claim(wid: str) -> list[str]:
                return [n.task_id for n in engine.graph.claim_ready_tasks("obj-f2", limit=2, worker_id=wid)]

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(claim, "w1")
                f2 = pool.submit(claim, "w2")
                c1, c2 = f1.result(), f2.result()

            self.assertEqual(len(c1) + len(c2), 4)
            self.assertEqual(len(set(c1) | set(c2)), 4)

    def test_f3_stale_running_lease_reconciled_on_restart(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            e1 = GoalEngine(db, memory_gate=lambda: (True, "ok", {}), lease_ttl=1.0)
            e1.create_objective("obj-f3", "Stale running")
            e1.add_milestone("obj-f3", "m1", "Interrupted task", max_attempts=2, payload={"idempotent": True})
            claimed = e1.graph.claim_ready_tasks("obj-f3", limit=1, worker_id="dead-w", lease_ttl=1.0)
            self.assertEqual(len(claimed), 1)
            # Force lease expiration in the past
            with closing(e1.graph._connect()) as conn, conn:
                conn.execute("UPDATE task_nodes SET lease_expires_at = ? WHERE task_id = 'm1'", (time.time() - 5.0,))

            e2 = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            res = e2.step("obj-f3", lambda _n: {"ok": True})
            self.assertEqual(res["reconciled"], ["m1"])
            self.assertEqual(res["executed"], ["m1"])
            self.assertEqual(res["status"], "VERIFIED")

    def test_f4_dag_rejects_cycles_and_detects_missing_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-f4", "DAG check")
            engine.add_milestone("obj-f4", "a", "Task A", depends_on=["missing_x"])
            with self.assertRaises(ValueError):
                engine.add_milestone("obj-f4", "self_loop", "Self", depends_on=["self_loop"])
            res = engine.step("obj-f4", lambda _n: {"ok": True})
            self.assertEqual(res["status"], "FAILED")
            self.assertEqual(res["reason"], "invalid_dag")

    def test_f5_atomic_budget_reservation_caps_parallel_batch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-f5", "Budget cap", budget_max_steps=1)
            for i in range(3):
                engine.add_milestone("obj-f5", f"t{i}", f"Task {i}")
            res = engine.step("obj-f5", lambda _n: {"ok": True}, max_parallel=3)
            self.assertEqual(len(res["executed"]), 1)
            self.assertEqual(engine.get_objective("obj-f5")["steps_used"], 1)

    def test_f6_existing_objective_authorization_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            self.assertTrue(engine.create_objective("obj-f6", "Original", acceptance_criteria=["c1"]))
            self.assertFalse(engine.create_objective("obj-f6", "Tampered", acceptance_criteria=["c2"]))
            self.assertEqual(engine.store.get_memory("obj-f6", "objective")["title"], "Original")

    def test_memory_gate_defers_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (False, "low_system_memory", {"mem_available_kib": 64}))
            engine.create_objective("obj-mem", "Deferred test")
            engine.add_milestone("obj-mem", "m1", "Work")
            res = engine.step("obj-mem", lambda _n: {"ok": True})
            self.assertEqual(res["status"], "DEFERRED_MEMORY")
            self.assertEqual(res["executed"], [])


if __name__ == "__main__":
    unittest.main()
