"""AGENTIC DEMO 001 end-to-end runner and FIFO vs multi-lane benchmark (P10, Phase 5)."""
from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import time
from typing import Any

from bridge_capability_registry import CapabilityRegistry, CapabilitySpec
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_replanner import Replanner
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler
from bridge_task_graph import TaskNode
from bridge_telegram_decision_gateway import TelegramDecisionGateway, register_default_handlers
from bridge_worker_pool import AgenticWorkerPool


def run_agentic_demo_001(work_dir: Path | None = None) -> dict[str, Any]:
    """Run AGENTIC DEMO 001 end-to-end: multi-lane, replan, Telegram decision, verification."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory() as td:
        root = Path(work_dir) if work_dir is not None else Path(td)
        db = root / "demo001_goals.db"
        reg = CapabilityRegistry(load_defaults=True)
        reg.register(CapabilitySpec("pytest_runner", lane="verification", alternatives=("unittest_runner",), probe=lambda: False))

        gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
        sched = MultiLaneScheduler(governor=gov, db_path=db, registry=reg)
        engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
        bus = EventBus(db)

        def _ai_gen(pkt: dict[str, Any]) -> dict[str, Any]:
            return {
                "situation": pkt["blocker"],
                "recommendation": "Continue independent milestones and defer blocked step",
                "recommended_id": "continue_safe",
                "choices": [
                    {"id": "continue_safe", "label": "Continue unaffected milestones", "action": "continue_independent"},
                    {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                ],
            }

        gw = TelegramDecisionGateway(engine, registry=reg, bus=bus, ai_generator=_ai_gen)
        register_default_handlers(engine, reg, bus, gw)

        obj_id = "demo-001"
        engine.create_objective(obj_id, "AGENTIC DEMO 001", acceptance_criteria=["receipt:inspect_1", "receipt:build_1", "receipt:test_1__alt_unittest_runner"])
        engine.add_milestone(obj_id, "inspect_1", "Read-only inspection", lane="read_only")
        engine.add_milestone(obj_id, "build_1", "Heavy build", lane="heavy", payload={"project_lock": "demo-repo"})
        engine.add_milestone(obj_id, "test_1", "Run pytest", lane="verification", depends_on=["build_1"])
        engine.add_milestone(obj_id, "gate_1", "Optional manual audit", lane="lightweight")

        # Simulate capability gap on test_1 -> Replanner creates SUPERSEDED lineage + unittest_runner fallback.
        replan = Replanner(engine, reg, bus=bus).replan_on_failure(
            obj_id,
            "test_1",
            reason="missing_pytest",
            required_capability="pytest_runner",
        )
        # Put gate_1 in WAITING_APPROVAL so cycle 1 runs inspect_1 + build_1 concurrently while approval is pending.
        engine.graph.mark_status(obj_id, "gate_1", "WAITING_APPROVAL")
        original_cp = engine.current_checkpoint_hash(obj_id)
        prop = gw.present_decision({"objective_id": obj_id, "checkpoint_hash": original_cp, "situation": "Optional audit pending"})

        pool = AgenticWorkerPool(engine, scheduler=sched, max_workers=3)

        def _exec(node: TaskNode) -> dict[str, Any]:
            time.sleep(0.03)
            return {"ok": True, "task": node.task_id}

        c1 = pool.run_cycle(obj_id, _exec)
        # Independent progress invalidates the old full-objective checkpoint.
        stale = gw.handle_telegram_reply(sender_id="owner-1",allowed_senders={"owner-1"},
            decision_id=prop["decision_id"],reply_text="Modify instructions: unblock gate_1",
            current_checkpoint_hash=original_cp)
        if stale.get("accepted"):
            raise RuntimeError("stale_demo_decision_accepted")
        fresh_cp = engine.current_checkpoint_hash(obj_id)
        prop = gw.present_decision({"objective_id":obj_id,"checkpoint_hash":fresh_cp,
                                    "situation":"Optional audit pending after independent work"})
        accepted = gw.handle_telegram_reply(
            sender_id="owner-1",
            allowed_senders={"owner-1"},
            decision_id=prop["decision_id"],
            reply_text="Modify instructions: unblock gate_1",
            current_checkpoint_hash=fresh_cp,
        )
        if not accepted.get("accepted"):
            raise RuntimeError("fresh_demo_decision_rejected")
        c2 = pool.run_cycle(obj_id, _exec)
        bus.dispatch_pending(objective_id=obj_id)

        tasks = engine.graph.list_tasks(obj_id)
        return {
            "status": c2["status"],
            "duration_sec": round(time.monotonic() - t0, 4),
            "cycle1_executed": c1["executed"],
            "cycle2_executed": c2["executed"],
            "replacement_task": replan.get("replacement_task_id"),
            "superseded": [t.task_id for t in tasks if t.status == "SUPERSEDED"],
            "verified": [t.task_id for t in tasks if t.status == "VERIFIED"],
        }


def run_fifo_vs_multilane_benchmark() -> dict[str, Any]:
    """Compare single-worker FIFO vs concurrent multi-lane execution on identical tasks."""
    def _run(max_workers: int) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bench.db"
            gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {"mem_available_kib": 2048 * 1024}), load_fn=lambda: (0.1, 0.1, 0.1))
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("bench", "Benchmark")
            engine.add_milestone("bench", "h1", "Heavy", lane="heavy")
            engine.add_milestone("bench", "r1", "Read 1", lane="read_only")
            engine.add_milestone("bench", "r2", "Read 2", lane="read_only")
            engine.add_milestone("bench", "r3", "Read 3", lane="read_only")
            pool = AgenticWorkerPool(engine, scheduler=MultiLaneScheduler(governor=gov, db_path=db), max_workers=max_workers)
            lock = threading.Lock()
            active = 0
            peak = 0
            def execute(_node: TaskNode) -> dict[str, Any]:
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                try:
                    # Model a bounded I/O operation rather than a 50 ms scheduling microbenchmark.
                    time.sleep(0.20)
                    return {"ok": True}
                finally:
                    with lock:
                        active -= 1

            t0 = time.monotonic()
            for _ in range(5):
                res = pool.run_cycle("bench", execute)
                if res["status"] == "VERIFIED":
                    break
            return {"seconds": time.monotonic() - t0, "peak": peak, "status": res["status"]}

    fifo = _run(1)
    multi = _run(4)
    return {
        "fifo_sec": round(fifo["seconds"], 4),
        "multilane_sec": round(multi["seconds"], 4),
        "speedup_ratio": round(fifo["seconds"] / max(0.001, multi["seconds"]), 2),
        "fifo_peak_concurrency": fifo["peak"],
        "multilane_peak_concurrency": multi["peak"],
        "fifo_status": fifo["status"],
        "multilane_status": multi["status"],
        "synthetic_io_delay_sec": 0.20,
    }
