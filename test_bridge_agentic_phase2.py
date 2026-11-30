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


if __name__ == "__main__":
    unittest.main()
