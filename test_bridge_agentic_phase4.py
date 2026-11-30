"""Integrated tests for Agentic BRIDGE Phase 4 (F13-F17, H2/H3, Telegram gateway, runtime tick)."""
from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from bridge_capability_registry import CapabilityRegistry, CapabilitySpec
from bridge_decision_validator import DecisionValidator
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_replanner import Replanner
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode
from bridge_telegram_decision_gateway import (
    TelegramDecisionGateway,
    agentic_runtime_tick,
    build_agentic_status_snapshot,
)


class AgenticPhase4Tests(unittest.TestCase):
    def test_f13_event_bus_recovers_leased_event_on_handler_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            bus = EventBus(db)
            ev_id = bus.publish("task.failed", {"task_id": "t1"}, objective_id="o1", dedupe_key="f13:1")
            self.assertIsNotNone(ev_id)

            attempts = {"n": 0}

            def flaky_handler(_ev: dict) -> None:
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise RuntimeError("transient handler crash")

            bus.subscribe("task.failed", flaky_handler)
            with self.assertRaises(RuntimeError):
                bus.dispatch_pending(lease_ttl=0.05)
            # Event must remain LEASED (not ACKED) after handler failure.
            self.assertEqual(bus.list_events(objective_id="o1")[0]["status"], "LEASED")

            time.sleep(0.08)
            recovered = bus.dispatch_pending(lease_ttl=5.0)
            self.assertEqual(recovered, [ev_id])
            self.assertEqual(bus.list_events(objective_id="o1")[0]["status"], "ACKED")

    def test_f14_superseded_task_allows_objective_completion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            reg = CapabilityRegistry(load_defaults=True)
            reg.register(CapabilitySpec("pytest_runner", lane="verification", alternatives=("unittest_runner",), probe=lambda: False))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-f14", "Superseded completion", acceptance_criteria=[])
            engine.add_milestone("obj-f14", "t_old", "Run pytest", lane="verification")
            engine.add_milestone("obj-f14", "t_next", "Final check", depends_on=["t_old"])

            res = Replanner(engine, reg).replan_on_failure("obj-f14", "t_old", reason="missing_pytest", required_capability="pytest_runner")
            self.assertEqual(res["action"], "replaced")
            self.assertEqual(engine.graph.get_task("obj-f14", "t_old").status, "SUPERSEDED")

            # Execute replacement + dependent task -> objective reaches VERIFIED despite t_old being SUPERSEDED.
            r1 = engine.step("obj-f14", lambda _n: {"ok": True})
            self.assertEqual(r1["executed"], [res["replacement_task_id"]])
            r2 = engine.step("obj-f14", lambda _n: {"ok": True})
            self.assertEqual(r2["executed"], ["t_next"])
            self.assertEqual(r2["status"], "VERIFIED")

    def test_f15_capability_registry_enforced_at_scheduler(self) -> None:
        reg = CapabilityRegistry(load_defaults=True)
        reg.register(CapabilitySpec("missing_tool", lane="heavy", probe=lambda: False))
        reg.register(CapabilitySpec("danger_tool", lane="heavy", requires_approval=True, probe=lambda: True))
        sched = MultiLaneScheduler(registry=reg)

        n_missing = TaskNode("t1", "o", "T1", "heavy", (), "READY", 0, 2, {"capability": "missing_tool"}, None, 0.0)
        n_approval = TaskNode("t2", "o", "T2", "heavy", (), "READY", 0, 2, {"capability": "danger_tool"}, None, 0.0)
        self.assertFalse(sched.can_schedule(n_missing)[0])
        self.assertEqual(sched.can_schedule(n_approval), (False, "approval_required:danger_tool"))

    def test_f16_and_f17_originating_ai_session_and_telegram_gateway_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            reg = CapabilityRegistry(load_defaults=True)
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-f16", "Gateway test")
            engine.add_milestone("obj-f16", "m1", "Task 1")

            # 1. When ChatGPT session is unavailable, never present fake AI menus.
            gw_offline = TelegramDecisionGateway(engine, registry=reg, ai_generator=None)
            sent: list[str] = []
            offline_res = gw_offline.present_decision({"objective_id": "obj-f16", "situation": "Tool missing"}, send_fn=sent.append)
            self.assertEqual(offline_res["status"], "WAITING_AI_SESSION")
            self.assertEqual(offline_res["choices"], [])
            self.assertIn("Blocker notice", sent[0])

            # 2. Validator rejects unknown actions (F17).
            self.assertFalse(DecisionValidator(reg).validate_choice({"id": "x", "label": "X", "action": "arbitrary_exec"})[0])

            # 3. Originating ChatGPT session generates choices, gateway validates sender/choice/checkpoint.
            def fake_chatgpt(pkt: dict) -> dict:
                return {
                    "situation": pkt["blocker"],
                    "recommendation": "Continue independent work",
                    "recommended_id": "cont",
                    "choices": [
                        {"id": "cont", "label": "Continue safe work", "action": "continue_independent"},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                }

            gw = TelegramDecisionGateway(engine, registry=reg, ai_generator=fake_chatgpt)
            cp = engine.current_checkpoint_hash("obj-f16")
            prop = gw.present_decision({"objective_id": "obj-f16", "checkpoint_hash": cp, "situation": "Need choice"})
            dec_id = prop["decision_id"]

            unauth = gw.handle_telegram_reply(sender_id="999", allowed_senders={"123"}, decision_id=dec_id, reply_text="1", current_checkpoint_hash=cp)
            self.assertEqual(unauth["reason"], "unauthorized_sender")

            bad_choice = gw.handle_telegram_reply(sender_id="123", allowed_senders={"123"}, decision_id=dec_id, reply_text="99", current_checkpoint_hash=cp)
            self.assertEqual(bad_choice["reason"], "invalid_choice_selection")

            ok_mod = gw.handle_telegram_reply(
                sender_id="123",
                allowed_senders={"123"},
                decision_id=dec_id,
                reply_text="Modify instructions: defer m1",
                current_checkpoint_hash=cp,
            )
            self.assertTrue(ok_mod["accepted"])
            self.assertEqual(engine.graph.get_task("obj-f16", "m1").status, "BLOCKED")

    def test_runtime_tick_and_status_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            self.assertEqual(agentic_runtime_tick(state_dir, enabled=False), {"enabled": False})
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("obj-rt", "Runtime snapshot")
            engine.add_milestone("obj-rt", "t1", "T1")
            res = agentic_runtime_tick(state_dir, enabled=True)
            self.assertTrue(res["enabled"])
            self.assertTrue((state_dir / "agentic_status.json").is_file())
            snap = build_agentic_status_snapshot(db)
            self.assertEqual(len(snap["objectives"]), 1)


if __name__ == "__main__":
    unittest.main()
