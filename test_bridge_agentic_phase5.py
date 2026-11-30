"""Phase 5 acceptance tests: I1-I6, real process kill recovery, AGENTIC DEMO 001 & benchmark."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from bridge_agentic_benchmark import run_agentic_demo_001, run_fifo_vs_multilane_benchmark
from bridge_capability_registry import CapabilityRegistry
from bridge_decision_journal import DecisionJournal
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler
from bridge_telegram_decision_gateway import (
    TelegramDecisionGateway,
    agentic_runtime_tick,
    register_default_handlers,
)
from bridge_worker_pool import AgenticWorkerPool


class AgenticPhase5Tests(unittest.TestCase):
    def test_i1_unconsumed_events_stay_pending_and_registered_handlers_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            bus = EventBus(db)
            bus.publish("unhandled.topic", {"x": 1}, objective_id="o1", dedupe_key="u:1")
            self.assertEqual(bus.dispatch_pending(), [])
            self.assertEqual(bus.list_events(objective_id="o1")[0]["status"], "PENDING")

            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o1", "Handler test")
            engine.add_milestone("o1", "t1", "Task 1")
            reg = CapabilityRegistry(load_defaults=True)
            gw = TelegramDecisionGateway(engine, registry=reg, bus=bus)
            register_default_handlers(engine, reg, bus, gw)
            bus.publish("task.failed", {"task_id": "t1", "reason": "boom"}, objective_id="o1", dedupe_key="f:1")
            dispatched = bus.dispatch_pending()
            self.assertEqual(len(dispatched), 1)
            self.assertEqual(engine.graph.get_task("o1", "t1").status, "WAITING_APPROVAL")

    def test_i2_waiting_ai_session_persisted_durably(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-i2", "AI wait")
            gw = TelegramDecisionGateway(engine, ai_generator=None)
            res = gw.present_decision({"objective_id": "o-i2", "situation": "Need ChatGPT"})
            self.assertEqual(res["status"], "WAITING_AI_SESSION")
            waiting = DecisionJournal(db).list_waiting_ai("o-i2")
            self.assertEqual(len(waiting), 1)
            self.assertEqual(waiting[0]["decision_id"], res["decision_id"])

    def test_i3_resolved_choice_triggers_action_and_i6_throttles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-i3", "Resolved action")
            engine.add_milestone("o-i3", "t1", "Task 1")
            engine.graph.mark_status("o-i3", "t1", "WAITING_APPROVAL")

            bus = EventBus(db)
            reg = CapabilityRegistry(load_defaults=True)
            gw = TelegramDecisionGateway(
                engine,
                registry=reg,
                bus=bus,
                ai_generator=lambda _p: {
                    "situation": "Blocked",
                    "recommendation": "Defer",
                    "recommended_id": "defer",
                    "choices": [
                        {"id": "defer", "label": "Defer affected", "action": "defer_affected"},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                },
            )
            register_default_handlers(engine, reg, bus, gw)
            cp = engine.current_checkpoint_hash("o-i3")
            prop = gw.present_decision({"objective_id": "o-i3", "checkpoint_hash": cp, "task_id": "t1", "situation": "Blocked"})
            res = gw.handle_telegram_reply(
                sender_id="1",
                allowed_senders={"1"},
                decision_id=prop["decision_id"],
                reply_text="1",
                current_checkpoint_hash=cp,
            )
            self.assertTrue(res["accepted"])
            bus.dispatch_pending(objective_id="o-i3")
            self.assertEqual(engine.graph.get_task("o-i3", "t1").status, "BLOCKED")

            # I6 throttling
            t1 = agentic_runtime_tick(state_dir, enabled=True, min_interval_sec=5.0)
            t2 = agentic_runtime_tick(state_dir, enabled=True, min_interval_sec=5.0)
            self.assertFalse(t1["throttled"])
            self.assertTrue(t2["throttled"])

    def test_b1_to_b6_runtime_dispatch_scoped_approval_live_cp_and_non_idempotent_exc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-b", "B1-B6 check")
            engine.add_milestone("o-b", "t_ready", "Ready task", lane="read_only")
            engine.add_milestone("o-b", "t_wait_1", "Scoped wait", lane="lightweight")
            engine.add_milestone("o-b", "t_wait_2", "Unrelated wait", lane="lightweight")
            engine.graph.mark_status("o-b", "t_wait_1", "WAITING_APPROVAL")
            engine.graph.mark_status("o-b", "t_wait_2", "WAITING_APPROVAL")

            # B1 + B3: agentic_runtime_tick dispatches t_ready and sends outbound notification on decision.required.
            sent: list[str] = []
            bus = EventBus(db)
            bus.publish("decision.required", {"task_id": "t_wait_1", "reason": "request_approval", "detail": "Approve t_wait_1"}, objective_id="o-b", dedupe_key="b3:1")
            res = agentic_runtime_tick(
                state_dir,
                enabled=True,
                min_interval_sec=0.0,
                ai_generator=lambda p: {
                    "situation": p["blocker"],
                    "recommendation": "Approve t_wait_1",
                    "recommended_id": "approve_1",
                    "choices": [
                        {"id": "approve_1", "label": "Approve t_wait_1", "action": "approve_task", "requests_approval": True},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                },
                executor=lambda _n: {"ok": True},
                send_fn=sent.append,
            )
            self.assertEqual(res["dispatched_cycles"][0]["executed"], ["t_ready"])
            self.assertEqual(len(sent), 1)

            # B4 + B5: live checkpoint hash validation + scoped approval only transitions t_wait_1, NOT t_wait_2.
            gw = TelegramDecisionGateway(engine)
            dec_id = gw.journal.list_pending("o-b")[0]["decision_id"]
            live_cp = engine.current_checkpoint_hash("o-b")
            # Mutate unrelated task -> stale checkpoint must be rejected (B4)
            engine.graph.mark_status("o-b", "t_wait_2", "BLOCKED")
            stale_res = gw.handle_telegram_reply(
                sender_id="1",
                allowed_senders={"1"},
                decision_id=dec_id,
                reply_text="1",
                current_checkpoint_hash=engine.current_checkpoint_hash("o-b"),
            )
            self.assertEqual(stale_res["status"], "STALE_REJECTED")

            # New decision scoped strictly to t_wait_1 -> request_approval only readies t_wait_1.
            engine.graph.mark_status("o-b", "t_wait_2", "WAITING_APPROVAL")
            prop2 = gw.present_decision({
                "objective_id": "o-b",
                "task_id": "t_wait_1",
                "affected_task_ids": ["t_wait_1"],
                "situation": "Scoped",
            }) if False else None
            dec2 = gw.journal.record_pending(
                "o-b",
                checkpoint_hash=engine.current_checkpoint_hash("o-b"),
                situation="Scoped",
                choices=[{"id": "app1", "label": "Approve", "action": "approve_task"}],
                recommended_id="app1",
                affected_task_ids=["t_wait_1"],
            )
            ok_res = gw.handle_telegram_reply(
                sender_id="1",
                allowed_senders={"1"},
                decision_id=dec2,
                reply_text="1",
                current_checkpoint_hash=engine.current_checkpoint_hash("o-b"),
            )
            self.assertTrue(ok_res["accepted"])
            gw.apply_resolved_decision("o-b", dec2, "app1")
            # B5: approve_task transitions WAITING_APPROVAL → APPROVED → READY (via refresh_readiness).
            self.assertEqual(engine.graph.get_task("o-b", "t_wait_1").status, "READY")
            self.assertEqual(engine.graph.get_task("o-b", "t_wait_2").status, "WAITING_APPROVAL")

            # B6: non-idempotent executor exception transitions to BLOCKED (no blind retry)
            engine.graph.mark_status("o-b", "t_wait_1", "VERIFIED")
            engine.add_milestone("o-b", "t_mut_err", "Mutating crash", lane="lightweight", max_attempts=3)
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db, registry=CapabilityRegistry(load_defaults=True)))
            pool.run_cycle("o-b", lambda n: (_ for _ in ()).throw(RuntimeError("boom")) if n.task_id == "t_mut_err" else {"ok": True})
            self.assertEqual(engine.graph.get_task("o-b", "t_mut_err").status, "BLOCKED")

    def test_real_subprocess_sigkill_recovery(self) -> None:
        """D14 live: Kill a real child worker holding task + scheduler lock, then reconcile."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-kill", "Subprocess crash")
            engine.add_milestone("o-kill", "t_mut", "Mutating work", lane="heavy")

            child_code = (
                f"import sys, time; sys.path.insert(0, {str(Path(__file__).resolve().parent)!r}); "
                "from pathlib import Path; "
                "from bridge_goal_engine import GoalEngine; "
                "from bridge_scheduler import MultiLaneScheduler; "
                "from bridge_resource_governor import ResourceGovernor; "
                f"db = Path({str(db)!r}); "
                "e = GoalEngine(db, memory_gate=lambda: (True, 'ok', {})); "
                "n = e.graph.claim_specific_task('o-kill', 't_mut', worker_id='sub-1', lease_ttl=0.1); "
                "gov = ResourceGovernor(admit_fn=lambda **_k: (True, 'ok', {'mem_available_kib': 2048*1024}), load_fn=lambda: (0.1,0.1,0.1)); "
                "s = MultiLaneScheduler(governor=gov, db_path=db); "
                "s.acquire(n, lease_ttl=0.1); "
                "print('CLAIMED', flush=True); "
                "time.sleep(10)"
            )
            proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, text=True)
            line = proc.stdout.readline().strip()
            self.assertEqual(line, "CLAIMED")
            proc.kill()
            proc.wait(timeout=5)
            proc.stdout.close()

            time.sleep(0.15)
            sched = MultiLaneScheduler(db_path=db)
            self.assertGreaterEqual(sched.reconcile_expired_locks(), 1)
            pool = AgenticWorkerPool(engine, scheduler=sched)
            rec = pool.reconcile_expired_leases("o-kill")
            self.assertEqual(rec["reconciled_running"], ["t_mut"])
            # Non-idempotent crashed task must be BLOCKED (no blind replay).
            self.assertEqual(engine.graph.get_task("o-kill", "t_mut").status, "BLOCKED")

    def test_agentic_demo_001_and_benchmark(self) -> None:
        demo = run_agentic_demo_001()
        self.assertEqual(demo["status"], "VERIFIED")
        self.assertIn("test_1", demo["superseded"])
        bench = run_fifo_vs_multilane_benchmark()
        self.assertEqual(bench["fifo_status"], "VERIFIED")
        self.assertEqual(bench["multilane_status"], "VERIFIED")
        self.assertEqual(bench["fifo_peak_concurrency"], 1)
        self.assertGreaterEqual(bench["multilane_peak_concurrency"], 2)
        self.assertGreater(bench["speedup_ratio"], 1.2)


if __name__ == "__main__":
    unittest.main()
