"""Batch D acceptance tests: AT15 persistence race, AT18 memory pressure, AT19 browser preservation, AT22 bounded loops."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from bridge_decision_outbox import DecisionOutbox
from bridge_device_lifecycle import execute_with_device
from bridge_goal_engine import GoalEngine
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler
from bridge_telegram_decision_gateway import (
    TelegramDecisionGateway,
    _matches_origin_tab,
)
from bridge_worker_pool import AgenticWorkerPool

ORIG_UUID = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"


class Phase5ResourceLimitsTests(unittest.TestCase):
    def test_at15_transactional_persistence_race_creates_no_pending_or_outbox(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            engine.create_objective("o-race", "Persistence race")
            engine.add_milestone("o-race", "t1", "Task 1", lane="read_only")
            engine.graph.mark_status("o-race", "t1", "WAITING_APPROVAL")

            # Seed WAITING_AI_SESSION decision first
            gw_init = TelegramDecisionGateway(engine, ai_generator=None)
            waiting = gw_init.present_decision(
                {"objective_id": "o-race", "task_id": "t1", "situation": "Need AI"},
            )
            did = waiting["decision_id"]

            # Adversarial generator: scope_guard is True at entry, revoked right before promote_waiting_ai
            active = [True]

            def racing_ai(_packet):
                active[0] = False
                return {
                    "situation": "Should not persist",
                    "recommendation": "Stop",
                    "recommended_id": "stop",
                    "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                }

            gw = TelegramDecisionGateway(engine, ai_generator=racing_ai)
            res = gw.resume_waiting_decision(
                did,
                send_fn=lambda _t: True,
                scope_guard=lambda: active[0],
            )
            self.assertEqual(res["status"], "SCOPE_REVOKED")
            # Neither PENDING decision nor deliverable choices outbox entry may exist
            self.assertEqual(gw.journal.get(did)["status"], "WAITING_AI_SESSION")
            self.assertIsNone(DecisionOutbox(db).get(did, "choices"))

            # Same guarantee for record_pending path in present_decision
            active[0] = True
            res2 = gw.present_decision(
                {"objective_id": "o-race", "task_id": "t1", "situation": "Direct race"},
                send_fn=lambda _t: True,
                source_event_id="evt-race-1",
                scope_guard=lambda: active[0],
            )
            self.assertEqual(res2["status"], "SCOPE_REVOKED")
            self.assertEqual(gw.journal.list_pending("o-race"), [])

    def test_at18_simulated_memory_pressure_deferral_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-mem", "Memory pressure test")
            engine.add_milestone("o-mem", "t_ro", "Read only", lane="read_only", payload={"action": "noop"})
            engine.add_milestone("o-mem", "t_heavy", "Heavy", lane="heavy", payload={"action": "noop"})

            mem_kib = [128 * 1024]  # Simulated constrained tablet RAM (128 MiB)

            def sim_admit(*, min_available_kib=0, **_k):
                ok = mem_kib[0] >= min_available_kib
                return (ok, "ok" if ok else "low_memory", {"mem_available_kib": mem_kib[0]})

            gov = ResourceGovernor(admit_fn=sim_admit, load_fn=lambda: (0.2, 0.2, 0.2))
            sched = MultiLaneScheduler(governor=gov, db_path=db)
            pool = AgenticWorkerPool(engine, scheduler=sched)

            # Under pressure: read_only executes, heavy is safely deferred (stays READY)
            r1 = pool.run_cycle("o-mem", lambda _n: {"ok": True})
            self.assertEqual(r1["executed"], ["t_ro"])
            self.assertEqual(engine.graph.get_task("o-mem", "t_heavy").status, "READY")

            # After memory recovers: heavy executes and objective verifies
            mem_kib[0] = 2048 * 1024
            r2 = pool.run_cycle("o-mem", lambda _n: {"ok": True})
            self.assertEqual(r2["executed"], ["t_heavy"])
            self.assertEqual(engine.get_objective("o-mem")["status"], "VERIFIED")

    def test_at19_foreground_browser_preservation(self) -> None:
        # Background device lifecycle requests must never invoke wake/authenticate
        from unittest.mock import MagicMock
        backend = MagicMock()
        out = execute_with_device(
            {"request_id": "at19-bg", "device_requirement": "background"},
            lambda: "bg-ok",
            backend=backend,
        )
        self.assertEqual(out, "bg-ok")
        backend.wake.assert_not_called()
        backend.authenticate.assert_not_called()

        # Origin tab matcher rejects non-HTTPS, non-chatgpt.com, or non-page targets
        self.assertTrue(
            _matches_origin_tab(
                {"type": "page", "url": f"https://chatgpt.com/c/{ORIG_UUID}"},
                ORIG_UUID,
            )
        )
        self.assertFalse(
            _matches_origin_tab(
                {"type": "page", "url": f"http://chatgpt.com/c/{ORIG_UUID}"},
                ORIG_UUID,
            )
        )
        self.assertFalse(
            _matches_origin_tab(
                {"type": "page", "url": f"https://evil.example/c/{ORIG_UUID}"},
                ORIG_UUID,
            )
        )
        self.assertFalse(
            _matches_origin_tab(
                {"type": "background_page", "url": f"https://chatgpt.com/c/{ORIG_UUID}"},
                ORIG_UUID,
            )
        )

    def test_at22_bounded_retries_and_budget_limits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-bound", "Bounded execution", budget_max_steps=1)
            engine.add_milestone("o-bound", "t1", "Task 1", lane="read_only", max_attempts=2)
            engine.add_milestone("o-bound", "t2", "Task 2", lane="read_only", max_attempts=2)

            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db), max_workers=1)

            # Step 1 consumes the entire 1-step budget
            r1 = pool.run_cycle("o-bound", lambda _n: {"ok": True})
            self.assertEqual(r1["executed"], ["t1"])
            # Step 2 exceeds budget_max_steps=1 -> objective fails closed instead of looping
            r2 = pool.run_cycle("o-bound", lambda _n: {"ok": True})
            self.assertEqual(r2["status"], "FAILED")
            self.assertEqual(r2["reason"], "budget_exceeded")


if __name__ == "__main__":
    unittest.main()
