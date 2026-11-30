"""Live demonstration and unit tests for Agentic BRIDGE Phase 2 (P2, P8, R1-R4)."""
from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import time
import unittest

from bridge_goal_engine import GoalEngine
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode
from bridge_worker_pool import AgenticWorkerPool


class AgenticPhase2Tests(unittest.TestCase):
    def test_concurrent_execution_overlaps_across_lanes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 1024 * 1024}), load_fn=lambda: (0.2, 0.2, 0.2))
            sched = MultiLaneScheduler(governor=gov)
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-conc", "Concurrent lanes")
            engine.add_milestone("obj-conc", "heavy_1", "Heavy test", lane="heavy")
            engine.add_milestone("obj-conc", "read_1", "Read-only inspect", lane="read_only")

            timings: dict[str, tuple[float, float]] = {}
            lock = threading.Lock()

            def executor(node: TaskNode) -> dict:
                t0 = time.monotonic()
                time.sleep(0.08)
                t1 = time.monotonic()
                with lock:
                    timings[node.task_id] = (t0, t1)
                return {"ok": True}

            pool = AgenticWorkerPool(engine, scheduler=sched, max_workers=3)
            res = pool.run_cycle("obj-conc", executor)
            self.assertEqual(res["status"], "VERIFIED")
            self.assertEqual(set(res["executed"]), {"heavy_1", "read_1"})
            h0, h1 = timings["heavy_1"]
            r0, r1 = timings["read_1"]
            self.assertTrue(h0 < r1 and r0 < h1, f"Expected overlap, got heavy={(h0, h1)} read={(r0, r1)}")

    def test_stale_worker_cannot_overwrite_current_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-own", "Ownership")
            engine.add_milestone("obj-own", "t1", "Task 1")
            claimed = engine.graph.claim_ready_tasks("obj-own", limit=1, worker_id="w-new", lease_ttl=30.0)
            node = claimed[0]
            self.assertTrue(engine.graph.renew_lease("obj-own", "t1", worker_id="w-new", attempt_id=node.attempt_id))
            self.assertFalse(engine.graph.renew_lease("obj-own", "t1", worker_id="w-old", attempt_id="stale-attempt"))
            self.assertFalse(
                engine.graph.mark_status(
                    "obj-own",
                    "t1",
                    "FAILED",
                    expected_worker_id="w-old",
                    expected_attempt_id="stale-attempt",
                )
            )
            self.assertEqual(engine.graph.get_task("obj-own", "t1").status, "RUNNING")

    def test_conflicting_project_writes_are_serialized(self) -> None:
        gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 1024 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
        sched = MultiLaneScheduler(governor=gov)
        n1 = TaskNode("w1", "o", "Write 1", "lightweight", (), "READY", 0, 2, {"project_lock": "repo-a"}, None, 0.0)
        n2 = TaskNode("w2", "o", "Write 2", "lightweight", (), "READY", 0, 2, {"project_lock": "repo-a"}, None, 0.0)
        selected = sched.select_eligible([n1, n2], max_total=2)
        self.assertEqual([n.task_id for n in selected], ["w1"])
        sched.release(n1)
        selected2 = sched.select_eligible([n2], max_total=2)
        self.assertEqual([n.task_id for n in selected2], ["w2"])

    def test_resource_pressure_defers_heavy_and_recovers(self) -> None:
        avail = {"kib": 128 * 1024}

        def fake_admit(min_available_kib: int = 256 * 1024, **_k):
            if avail["kib"] < min_available_kib:
                return False, "low_system_memory", {"mem_available_kib": avail["kib"]}
            return True, "ok", {"mem_available_kib": avail["kib"]}

        gov = ResourceGovernor(admit_fn=fake_admit, load_fn=lambda: (0.2, 0.2, 0.2))
        self.assertTrue(gov.evaluate("read_only").allowed)
        self.assertFalse(gov.evaluate("heavy").allowed)
        avail["kib"] = 1024 * 1024
        self.assertTrue(gov.evaluate("heavy").allowed)

    def test_d01_exact_selected_tasks_execute_across_mixed_lanes(self) -> None:
        """D01 / F7: Heavy-A, Heavy-B, Read-C in FIFO -> pool executes Heavy-A and Read-C only."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            sched = MultiLaneScheduler(governor=gov, db_path=db)
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d01", "Mixed lanes")
            engine.add_milestone("obj-d01", "heavy_a", "Heavy A", lane="heavy")
            engine.add_milestone("obj-d01", "heavy_b", "Heavy B", lane="heavy")
            engine.add_milestone("obj-d01", "read_c", "Read C", lane="read_only")

            pool = AgenticWorkerPool(engine, scheduler=sched, max_workers=3)
            res1 = pool.run_cycle("obj-d01", lambda _n: {"ok": True})
            self.assertEqual(set(res1["executed"]), {"heavy_a", "read_c"})
            self.assertNotIn("heavy_b", res1["executed"])

            res2 = pool.run_cycle("obj-d01", lambda _n: {"ok": True})
            self.assertEqual(res2["executed"], ["heavy_b"])
            self.assertEqual(res2["status"], "VERIFIED")

    def test_d02_automatic_lease_renewal_prevents_reclaim(self) -> None:
        """D02 / F8: Task lasting >2x lease_ttl keeps ownership while another pool reconciles."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d02", "Long task")
            engine.add_milestone("obj-d02", "long_t", "Long running", lane="lightweight")

            runs = {"count": 0}
            reconciled_during: list[list[str]] = []

            def executor(_node: TaskNode) -> dict:
                runs["count"] += 1
                for _ in range(5):
                    time.sleep(0.06)
                    reconciled_during.append(engine.graph.reconcile_stale_running("obj-d02"))
                return {"ok": True}

            pool = AgenticWorkerPool(
                engine,
                scheduler=MultiLaneScheduler(governor=gov, db_path=db),
                lease_ttl=0.12,
                lease_renew_interval=0.03,
            )
            res = pool.run_cycle("obj-d02", executor)
            self.assertEqual(res["status"], "VERIFIED")
            self.assertEqual(runs["count"], 1)
            self.assertTrue(all(len(r) == 0 for r in reconciled_during))

    def test_d03_interrupted_non_idempotent_task_blocks_without_blind_replay(self) -> None:
        """D03 / F10: Expired non-idempotent task transitions to BLOCKED; read_only returns to READY."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d03", "No blind replay")
            engine.add_milestone("obj-d03", "mut_t", "Mutating write", lane="lightweight")
            engine.add_milestone("obj-d03", "ro_t", "Read inspect", lane="read_only")

            engine.graph.claim_specific_task("obj-d03", "mut_t", worker_id="w1", lease_ttl=0.05)
            engine.graph.claim_specific_task("obj-d03", "ro_t", worker_id="w2", lease_ttl=0.05)
            reconciled = engine.graph.reconcile_stale_running("obj-d03", now=time.time() + 1.0)
            self.assertEqual(set(reconciled), {"mut_t", "ro_t"})
            self.assertEqual(engine.graph.get_task("obj-d03", "mut_t").status, "BLOCKED")
            self.assertEqual(engine.graph.get_task("obj-d03", "ro_t").status, "READY")

    def test_d04_stale_worker_cannot_write_poisoning_checkpoint(self) -> None:
        """D04 / F9: Stale worker whose lease was lost does not leave recoverable checkpoint."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d04", "Stale checkpoint guard")
            engine.add_milestone("obj-d04", "t1", "Task 1", lane="lightweight")

            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db))

            def stale_executor(node: TaskNode) -> dict:
                # Simulate another controller revoking/blocking ownership mid-flight.
                engine.graph.mark_status("obj-d04", node.task_id, "BLOCKED")
                return {"ok": True}

            res = pool.run_cycle("obj-d04", stale_executor)
            self.assertEqual(engine.graph.get_task("obj-d04", "t1").status, "BLOCKED")
            self.assertIsNone(engine.store.get_checkpoint("obj-d04", "t1"))
            self.assertEqual(engine.recover_pending_receipts("obj-d04"), [])
            self.assertNotEqual(res["status"], "VERIFIED")

    def test_d05_global_scheduler_and_aggregate_memory_reservation(self) -> None:
        """D05 / F11: Separate scheduler instances share DB locks and aggregate memory budget."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            # Total available RAM = 700 MiB: enough for one heavy (512 MiB), not heavy + lightweight (512 + 256 = 768 MiB).
            admit = lambda min_available_kib=0, **_k: (
                (700 * 1024 >= min_available_kib),
                "ok" if 700 * 1024 >= min_available_kib else "low_system_memory",
                {"mem_available_kib": 700 * 1024},
            )
            s1 = MultiLaneScheduler(governor=ResourceGovernor(admit_fn=admit, load_fn=lambda: (0.1, 0.1, 0.1)), db_path=db)
            s2 = MultiLaneScheduler(governor=ResourceGovernor(admit_fn=admit, load_fn=lambda: (0.1, 0.1, 0.1)), db_path=db)

            n_heavy = TaskNode("h1", "o1", "Heavy", "heavy", (), "READY", 0, 2, {}, None, 0.0)
            n_heavy_2 = TaskNode("h2", "o2", "Heavy 2", "heavy", (), "READY", 0, 2, {}, None, 0.0)
            n_light = TaskNode("l1", "o2", "Light", "lightweight", (), "READY", 0, 2, {}, None, 0.0)

            self.assertTrue(s1.acquire(n_heavy))
            self.assertFalse(s2.acquire(n_heavy_2))  # Global heavy ceiling=1 across schedulers
            self.assertFalse(s2.acquire(n_light))    # 512 + 256 > 700 MiB aggregate
            s1.release(n_heavy)
            self.assertTrue(s2.acquire(n_light))
            s2.release(n_light)

    def test_d06_and_f12_project_lock_end_to_end_and_receipt_completion(self) -> None:
        """D06 / F7 / F12: Project lock serializes through worker pool; recovered receipt finishes objective."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d06", "Project lock E2E")
            engine.add_milestone("obj-d06", "w1", "Write 1", lane="lightweight", payload={"project_lock": "repo-x"})
            engine.add_milestone("obj-d06", "w2", "Write 2", lane="lightweight", payload={"project_lock": "repo-x"})

            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db), max_workers=2)
            r1 = pool.run_cycle("obj-d06", lambda _n: {"ok": True})
            self.assertEqual(r1["executed"], ["w1"])

            # Simulate crash after w2 was verified pending receipt, then run_cycle with no READY tasks.
            claimed = engine.graph.claim_specific_task("obj-d06", "w2", worker_id="crash-worker")
            self.assertIsNotNone(claimed)
            self.assertTrue(engine.store.save_checkpoint_if_owner(
                "obj-d06", "w2", phase="VERIFIED_PENDING_RECEIPT", payload={"ok": True},
                worker_id=claimed.worker_id, attempt_id=claimed.attempt_id,
            ))
            r2 = pool.run_cycle("obj-d06", lambda _n: {"ok": True})
            self.assertEqual(r2["recovered_receipts"], ["w2"])
            self.assertEqual(r2["status"], "VERIFIED")


if __name__ == "__main__":
    unittest.main()
