"""Integrated live & unit tests for Agentic BRIDGE Phase 3 (P3, P5, P7, H1-H3, D07-D17)."""
from __future__ import annotations
from contextlib import closing

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import time
import unittest

from bridge_capability_registry import CapabilityRegistry, CapabilitySpec
from bridge_decision_engine import DecisionEngine
from bridge_decision_journal import DecisionJournal
from bridge_decision_validator import DecisionValidator
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_instruction_interpreter import InstructionInterpreter
from bridge_replanner import Replanner
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode
from bridge_worker_pool import AgenticWorkerPool


class AgenticPhase3Tests(unittest.TestCase):
    def test_d07_missing_capability_selects_alternative_or_escalates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            reg = CapabilityRegistry(load_defaults=True)
            reg.register(CapabilitySpec("pytest_runner", lane="verification", alternatives=("unittest_runner",), probe=lambda: False))
            reg.register(CapabilitySpec("gpu_profiler", lane="heavy", alternatives=(), probe=lambda: False))

            bus = EventBus(db)
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d07", "Capability fallback")
            engine.add_milestone("obj-d07", "t_test", "Run pytest", lane="verification")
            engine.add_milestone("obj-d07", "t_ship", "Ship", depends_on=["t_test"])
            engine.add_milestone("obj-d07", "t_gpu", "GPU profile", lane="heavy")

            replanner = Replanner(engine, reg, bus=bus)
            res_alt = replanner.replan_on_failure("obj-d07", "t_test", reason="missing_tool", required_capability="pytest_runner")
            self.assertEqual(res_alt["action"], "replaced")
            alt_id = res_alt["replacement_task_id"]
            self.assertIn(alt_id, engine.graph.get_task("obj-d07", "t_ship").depends_on)

            res_esc = replanner.replan_on_failure("obj-d07", "t_gpu", reason="missing_tool", required_capability="gpu_profiler")
            self.assertEqual(res_esc["action"], "escalated")
            self.assertEqual(engine.graph.get_task("obj-d07", "t_gpu").status, "WAITING_APPROVAL")

    def test_d08_bounded_replanning_escalates_when_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            reg = CapabilityRegistry(load_defaults=True)
            bus = EventBus(db)
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d08", "Bounded replan")
            engine.add_milestone("obj-d08", "t1", "Flaky task")

            replanner = Replanner(engine, reg, bus=bus, max_replans_per_task=1)
            r1 = replanner.replan_on_failure("obj-d08", "t1", reason="timeout")
            r2 = replanner.replan_on_failure("obj-d08", "t1", reason="timeout")
            self.assertEqual(r1["action"], "escalated")
            self.assertEqual(r2["reason"], "replan_budget_exhausted")

    def test_d09_dynamic_telegram_choices_differ_by_situation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            reg = CapabilityRegistry(load_defaults=True)

            def fake_chatgpt(pkt: dict) -> dict:
                if pkt["issue_type"] == "missing_capability":
                    return {
                        "situation": f"Missing {pkt['missing_capability']}",
                        "recommendation": "Use unittest_runner",
                        "recommended_id": "use_alt",
                        "choices": [
                            {"id": "use_alt", "label": "Switch to unittest_runner", "action": "use_alternative", "required_capability": "unittest_runner"},
                            {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                        ],
                    }
                return {
                    "situation": f"Expired {pkt['task_id']}",
                    "recommendation": "Inspect workspace evidence",
                    "recommended_id": "inspect_first",
                    "choices": [
                        {"id": "inspect_first", "label": "Inspect workspace evidence", "action": "inspect_evidence"},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                }

            dec_engine = DecisionEngine(DecisionValidator(reg), DecisionJournal(db), ai_generator=fake_chatgpt)

            d_cap = dec_engine.propose({
                "objective_id": "obj-d09",
                "objective_title": "Validate scheduler",
                "issue_type": "missing_capability",
                "missing_capability": "pytest_runner",
                "alternative_capability": "unittest_runner",
                "independent_ready_count": 3,
                "checkpoint_hash": "cp-1",
            })
            d_exp = dec_engine.propose({
                "objective_id": "obj-d09",
                "objective_title": "Validate scheduler",
                "issue_type": "ambiguous_expiry",
                "task_id": "git_push_1",
                "checkpoint_hash": "cp-2",
            })
            labels_cap = {c["label"] for c in d_cap["choices"]}
            labels_exp = {c["label"] for c in d_exp["choices"]}
            self.assertNotEqual(labels_cap, labels_exp)
            self.assertIn("Modify instructions", labels_cap)
            self.assertIn("Modify instructions", labels_exp)
            self.assertIn("AI recommendation:", d_cap["telegram_text"])

    def test_d10_modify_instructions_updates_constraints_and_tasks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d10", "Custom instructions")
            engine.add_milestone("obj-d10", "slow_step", "Slow step")
            res = InstructionInterpreter(engine).apply("obj-d10", "defer slow_step and keep offline checks")
            self.assertIn("deferred:slow_step", res["applied"])
            self.assertEqual(engine.graph.get_task("obj-d10", "slow_step").status, "BLOCKED")
            mem = engine.store.get_memory("obj-d10", "objective")
            self.assertEqual(mem["constraints"], ["defer slow_step and keep offline checks"])

    def test_d11_and_d12_pending_approval_allows_independent_work_then_completes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-d11", "Independent progress", acceptance_criteria=["receipt:t_free", "receipt:t_gate"])
            engine.add_milestone("obj-d11", "t_gate", "Needs approval")
            engine.add_milestone("obj-d11", "t_free", "Independent task", lane="read_only")
            engine.graph.mark_status("obj-d11", "t_gate", "WAITING_APPROVAL")

            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db), max_workers=2)
            r1 = pool.run_cycle("obj-d11", lambda _n: {"ok": True})
            self.assertEqual(r1["executed"], ["t_free"])
            self.assertEqual(engine.graph.get_task("obj-d11", "t_free").status, "VERIFIED")

            # Human approves t_gate -> D12 full objective verification
            InstructionInterpreter(engine).apply("obj-d11", "unblock t_gate")
            r2 = pool.run_cycle("obj-d11", lambda _n: {"ok": True})
            self.assertEqual(r2["executed"], ["t_gate"])
            self.assertEqual(r2["status"], "VERIFIED")

    def test_d13_simultaneous_scheduler_acquisition_enforces_global_limit(self) -> None:
        """D13 / H1: Racing threads across two scheduler instances never exceed global heavy=1."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            admit = lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024})
            s1 = MultiLaneScheduler(governor=ResourceGovernor(admit_fn=admit, load_fn=lambda: (0.1, 0.1, 0.1)), db_path=db)
            s2 = MultiLaneScheduler(governor=ResourceGovernor(admit_fn=admit, load_fn=lambda: (0.1, 0.1, 0.1)), db_path=db)
            nodes = [
                (s1, TaskNode("h1", "o1", "H1", "heavy", (), "READY", 0, 2, {}, None, 0.0)),
                (s2, TaskNode("h2", "o2", "H2", "heavy", (), "READY", 0, 2, {}, None, 0.0)),
                (s1, TaskNode("h3", "o3", "H3", "heavy", (), "READY", 0, 2, {}, None, 0.0)),
                (s2, TaskNode("h4", "o4", "H4", "heavy", (), "READY", 0, 2, {}, None, 0.0)),
            ]
            with ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(lambda pair: pair[0].acquire(pair[1]), nodes))
            self.assertEqual(sum(1 for ok in results if ok), 1)

    def test_d14_and_h2_h3_expired_scheduler_lock_and_transactional_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            admit = lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024})
            s1 = MultiLaneScheduler(governor=ResourceGovernor(admit_fn=admit, load_fn=lambda: (0.1, 0.1, 0.1)), db_path=db)
            n1 = TaskNode("h1", "o1", "H1", "heavy", (), "READY", 0, 2, {}, None, 0.0)
            n2 = TaskNode("h2", "o2", "H2", "heavy", (), "READY", 0, 2, {}, None, 0.0)
            self.assertTrue(s1.acquire(n1, lease_ttl=1.0))
            with closing(s1._connect()) as conn, conn:
                conn.execute("UPDATE scheduler_locks SET lease_expires_at = ?", (time.time() - 5.0,))
            self.assertTrue(s1.acquire(n2))  # H2 expired lock cleaned up automatically

            # H3 transactional ownership check on checkpoint save
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-h3", "H3 check")
            engine.add_milestone("o-h3", "t1", "T1")
            claimed = engine.graph.claim_specific_task("o-h3", "t1", worker_id="w1", lease_ttl=30.0)
            self.assertFalse(
                engine.store.save_checkpoint_if_owner(
                    "o-h3",
                    "t1",
                    phase="EXECUTED",
                    payload={"ok": True},
                    worker_id="w-wrong",
                    attempt_id=claimed.attempt_id,
                )
            )
            self.assertTrue(
                engine.store.save_checkpoint_if_owner(
                    "o-h3",
                    "t1",
                    phase="EXECUTED",
                    payload={"ok": True},
                    worker_id="w1",
                    attempt_id=claimed.attempt_id,
                )
            )

    def test_d15_duplicate_event_delivery_deduplicates_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            b1 = EventBus(db)
            id1 = b1.publish("task.failed", {"task_id": "t1"}, objective_id="o1", dedupe_key="fail:o1:t1:1")
            id2 = b1.publish("task.failed", {"task_id": "t1"}, objective_id="o1", dedupe_key="fail:o1:t1:1")
            self.assertIsNotNone(id1)
            self.assertIsNone(id2)

            seen: list[str] = []
            b1.subscribe("task.failed", lambda ev: seen.append(ev["event_id"]))
            self.assertEqual(len(b1.dispatch_pending()), 1)

            # Restarted bus must not replay ACKED event
            b2 = EventBus(db)
            b2.subscribe("task.failed", lambda ev: seen.append(ev["event_id"]))
            self.assertEqual(b2.dispatch_pending(), [])
            self.assertEqual(len(seen), 1)

    def test_d16_and_d17_stale_decision_rejected_and_pending_survives_restart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            j1 = DecisionJournal(db)
            dec_id = j1.record_pending(
                "obj-d16",
                checkpoint_hash="hash-v1",
                situation="Need input",
                choices=[{"id": "c1", "label": "Proceed"}],
                recommended_id="c1",
            )
            j2 = DecisionJournal(db)
            self.assertEqual(len(j2.list_pending("obj-d16")), 1)
            stale = j2.resolve(dec_id, selected_choice_id="c1", current_checkpoint_hash="hash-v2")
            self.assertFalse(stale["accepted"])
            self.assertEqual(stale["status"], "STALE_REJECTED")


if __name__ == "__main__":
    unittest.main()
