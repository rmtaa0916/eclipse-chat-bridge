"""Batch C integrated security & recovery acceptance tests (AT11-AT16)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from bridge_agentic_telegram_transport import make_reply_router
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit, _validate, managed_runtime_tick
from bridge_scheduler import MultiLaneScheduler
from bridge_telegram_decision_gateway import (
    TelegramDecisionGateway,
    agentic_runtime_tick,
    authorize_origin_rebind,
    resolve_authorized_origin_uuid,
)
from bridge_worker_pool import AgenticWorkerPool

ORIG_UUID = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"
NEW_UUID = "7c1e227f-cfd9-84fd-aa30-e8fd1fbfdd1e"


def _write_owner_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Phase5SecurityRecoveryTests(unittest.TestCase):
    def test_at11_duplicate_reply_and_exactly_once_application(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            engine.create_objective("o-11", "Duplicate reply test")
            engine.add_milestone("o-11", "t1", "Task 1", lane="read_only", payload={"action": "noop", "capability": "read_file"})
            engine.graph.mark_status("o-11", "t1", "WAITING_APPROVAL")

            gw = TelegramDecisionGateway(engine)
            cp = engine.current_checkpoint_hash("o-11")
            did = gw.journal.record_pending(
                "o-11",
                checkpoint_hash=cp,
                situation="Approve t1?",
                choices=[{"id": "app", "label": "Approve", "action": "approve_task", "required_capability": "read_file"}],
                recommended_id="app",
                affected_task_ids=["t1"],
            )
            r1 = gw.handle_telegram_reply(sender_id="1", allowed_senders={"1"}, decision_id=did, reply_text="1", current_checkpoint_hash=cp)
            self.assertTrue(r1["accepted"])
            a1 = gw.apply_resolved_decision("o-11", did, "app")
            self.assertTrue(a1["applied"])

            # Duplicate reply and duplicate application must not re-apply
            r2 = gw.handle_telegram_reply(sender_id="1", allowed_senders={"1"}, decision_id=did, reply_text="1", current_checkpoint_hash=cp)
            self.assertFalse(r2["accepted"])
            self.assertEqual(r2["reason"], "already_resolved")
            a2 = gw.apply_resolved_decision("o-11", did, "app")
            self.assertFalse(a2["applied"])
            self.assertEqual(a2["reason"], "already_applied")

    def test_at12_and_at13_expired_decision_and_stale_checkpoint_regeneration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            engine.create_objective("o-12", "Expiry & drift")
            engine.store.put_memory("o-12", "objective", "origin_conv_uuid", ORIG_UUID)
            engine.add_milestone("o-12", "t1", "Task 1", lane="read_only", payload={"action": "noop", "capability": "read_file"})
            engine.add_milestone("o-12", "t2", "Task 2", lane="read_only")
            engine.graph.mark_status("o-12", "t1", "WAITING_APPROVAL")

            gw = TelegramDecisionGateway(engine)
            cp1 = engine.current_checkpoint_hash("o-12")
            did_exp = gw.journal.record_pending(
                "o-12",
                checkpoint_hash=cp1,
                situation="Expiring decision",
                choices=[{"id": "app", "label": "Approve", "action": "approve_task", "required_capability": "read_file"}],
                recommended_id="app",
                affected_task_ids=["t1"],
            )
            # Force confirmed SENT outbox entry older than 1800s so renew_expired retires & reissues
            with closing(engine._connect()) as conn, conn:
                conn.execute(
                    """INSERT INTO decision_outbox
                       (decision_id, stage, message, status, next_at, telegram_bot_id, telegram_chat_id, telegram_message_id)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (did_exp, "choices", "Approve t1?", "SENT", time.time() - 1900, 10, 999, 888),
                )

            renewed = gw.journal.renew_expired(
                live_checkpoint=lambda oid, c: engine.current_checkpoint_hash(oid, conn=c),
                allowed_objectives=frozenset({"o-12"}),
            )
            self.assertGreaterEqual(len(renewed), 1)
            self.assertEqual(gw.journal.get(did_exp)["status"], "EXPIRED")

            # AT13: Stale checkpoint rejection marks STALE_REJECTED and regenerates fresh context
            cp2 = engine.current_checkpoint_hash("o-12")
            did_stale = gw.journal.record_pending(
                "o-12",
                checkpoint_hash=cp2,
                situation="Before drift",
                choices=[{"id": "app", "label": "Approve", "action": "approve_task", "required_capability": "read_file"}],
                recommended_id="app",
                affected_task_ids=["t1"],
            )
            res = gw.handle_telegram_reply(sender_id="1", allowed_senders={"1"}, decision_id=did_stale, reply_text="1", current_checkpoint_hash=cp2)
            self.assertTrue(res["accepted"])
            # Mutate unrelated task t2 so checkpoint drifts before apply
            engine.graph.mark_status("o-12", "t2", "VERIFIED")
            applied = gw.apply_resolved_decision("o-12", did_stale, "app")
            self.assertFalse(applied["applied"])
            self.assertEqual(applied["reason"], "checkpoint_drifted")
            self.assertEqual(gw.journal.get(did_stale)["status"], "STALE_REJECTED")

            refreshed = gw.journal.refresh_stale_context(
                live_checkpoint=lambda oid, c: engine.current_checkpoint_hash(oid, conn=c),
                allowed_objectives=frozenset({"o-12"}),
            )
            self.assertGreaterEqual(len(refreshed), 1)
            waiting = gw.journal.list_waiting_ai("o-12")
            self.assertTrue(any(w["checkpoint_hash"] == engine.current_checkpoint_hash("o-12") for w in waiting))

    def test_at14_rebind_replay_and_pre_rebind_envelope_fencing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "a.txt").write_text("alpha", encoding="utf-8")
            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 1,
                    "objectives": [{
                        "id": "obj_14",
                        "title": "Rebind fencing",
                        "root": str(work),
                        "origin_conv_uuid": ORIG_UUID,
                        "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}],
                    }],
                },
            )
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            bus = EventBus(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8"))))
            engine.graph.mark_status("obj_14", "t1", "WAITING_APPROVAL")
            gw = TelegramDecisionGateway(engine, bus=bus, ai_generator=None)
            waiting = gw.present_decision({"objective_id": "obj_14", "task_id": "t1", "situation": "Need AI"})
            live_cp = engine.current_checkpoint_hash("obj_14")

            rebind_res = authorize_origin_rebind(
                engine, bus,
                objective_id="obj_14",
                from_conv_uuid=ORIG_UUID,
                to_conv_uuid=NEW_UUID,
                checkpoint_hash=live_cp,
                expected_manifest_origin=ORIG_UUID,
                scope_guard=lambda: True,
            )
            self.assertTrue(rebind_res["rebound"])

            # Without rebind_grant, cannot silently fall back to ORIG_UUID once rebound
            self.assertIsNone(
                resolve_authorized_origin_uuid(engine, "obj_14", manifest_origin_uuid=ORIG_UUID, rebind_grant=None, scope_guard=lambda: True)
            )
            # Replayed / mismatched digest grant rejected
            self.assertIsNone(
                resolve_authorized_origin_uuid(
                    engine, "obj_14",
                    manifest_origin_uuid=ORIG_UUID,
                    rebind_grant={
                        "objective_id": "obj_14",
                        "from_conv_uuid": ORIG_UUID,
                        "to_conv_uuid": NEW_UUID,
                        "checkpoint_hash": live_cp,
                        "rebind_digest": "0" * 64,
                    },
                    scope_guard=lambda: True,
                )
            )

            # Pre-rebind envelope stamped with ORIG_UUID cannot resume after rebinding to NEW_UUID
            pre_rebind_env = _write_owner_json(
                root / "pre_rebind_env.json",
                {
                    "schema_version": 1,
                    "objective_id": "obj_14",
                    "decision_id": waiting["decision_id"],
                    "checkpoint_hash": live_cp,
                    "origin_conv_uuid": ORIG_UUID,
                    "response": {
                        "situation": "Stale origin",
                        "recommendation": "Stop",
                        "recommended_id": "stop",
                        "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                    },
                },
            )
            rebind_file = _write_owner_json(
                root / "rebind.json",
                {
                    "schema_version": 1,
                    "objective_id": "obj_14",
                    "from_conv_uuid": ORIG_UUID,
                    "to_conv_uuid": NEW_UUID,
                    "checkpoint_hash": live_cp,
                    "rebind_digest": rebind_res["rebind_digest"],
                },
            )
            tick = managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest),
                min_interval_sec=0, response_path=str(pre_rebind_env),
                rebind_path=str(rebind_file), scope_guard=lambda: True, send_fn=lambda _t: True,
            )
            self.assertEqual(tick["resumed_decisions"], [])
            self.assertEqual(gw.journal.get(waiting["decision_id"])["status"], "WAITING_AI_SESSION")

    def test_at15_revocation_at_boundaries_and_uncertain_delivery_lease(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "a.txt").write_text("alpha", encoding="utf-8")
            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 1,
                    "objectives": [{
                        "id": "obj_15",
                        "title": "Revocation & uncertain delivery",
                        "root": str(work),
                        "origin_conv_uuid": ORIG_UUID,
                        "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}],
                    }],
                },
            )
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8"))))
            engine.graph.mark_status("obj_15", "t1", "WAITING_APPROVAL")
            gw = TelegramDecisionGateway(engine, ai_generator=None)
            waiting = gw.present_decision({"objective_id": "obj_15", "task_id": "t1", "situation": "Need AI"})

            # Revoke scope mid-flight during cdp_generator -> must return None & not persist PENDING
            active = [True]
            def revoking_cdp(packet, *, conv_uuid=None, scope_guard=None):
                active[0] = False
                return {
                    "situation": "Should not persist",
                    "recommendation": "Stop",
                    "recommended_id": "stop",
                    "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                }
            managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest),
                min_interval_sec=0, allow_origin_cdp=True,
                scope_guard=lambda: active[0], cdp_generator=revoking_cdp, send_fn=lambda _t: True,
            )
            self.assertEqual(gw.journal.get(waiting["decision_id"])["status"], "WAITING_AI_SESSION")

            # Uncertain Telegram delivery (SENDING with active lease) -> router returns False (preserve cursor)
            cp = engine.current_checkpoint_hash("obj_15")
            did = gw.journal.record_pending(
                "obj_15",
                checkpoint_hash=cp,
                situation="Uncertain delivery",
                choices=[{"id": "app", "label": "Approve", "action": "approve_task", "required_capability": "read_file"}],
                recommended_id="app",
                affected_task_ids=["t1"],
            )
            with closing(engine._connect()) as conn, conn:
                conn.execute(
                    """INSERT INTO decision_outbox
                       (decision_id, stage, message, status, next_at, lease_until, telegram_bot_id, telegram_chat_id, telegram_message_id)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (did, "choices", "Uncertain", "SENDING", time.time(), time.time() + 60.0, 10, 999, None),
                )
            router = make_reply_router(
                state_dir, 10, 999, 999,
                env={"ECLIPSE_AGENTIC_RUNTIME": "1", "ECLIPSE_AGENTIC_MANIFEST": str(manifest)},
                scope_guard=lambda: True,
            )
            res = router({
                "message": {
                    "text": f"DECISION {did}: 1",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                }
            })
            self.assertFalse(res)
            self.assertEqual(gw.journal.get(did)["status"], "PENDING")

    def test_at16_subprocess_sigkill_checkpoint_recovery_no_blind_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db, memory_gate=lambda: (True, "ok", {}))
            engine.create_objective("o-16", "Subprocess SIGKILL recovery")
            engine.add_milestone("o-16", "t_mut", "Non-idempotent task", lane="heavy", max_attempts=3)

            child_code = f"""
import sys, time
sys.path.insert(0, "/root/projects/eclipse-chat-bridge")
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_resource_governor import ResourceGovernor
from bridge_scheduler import MultiLaneScheduler

db = Path({str(db)!r})
eng = GoalEngine(db)
gov = ResourceGovernor(admit_fn=lambda **_k: (True, "ok", {{"mem_available_kib": 2048 * 1024}}), load_fn=lambda: (0.1, 0.1, 0.1))
sched = MultiLaneScheduler(governor=gov, db_path=db)
ready_node = eng.graph.get_task("o-16", "t_mut")
assert sched.select_eligible([ready_node], max_total=1, lease_ttl=0.3)
node = eng.graph.claim_specific_task("o-16", "t_mut", worker_id="sigkill-w1", lease_ttl=0.3)
assert node is not None
print("CLAIMED", flush=True)
time.sleep(30)
"""
            proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, text=True)
            try:
                line = proc.stdout.readline().strip()
                self.assertEqual(line, "CLAIMED")
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            finally:
                if proc.stdout:
                    proc.stdout.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            time.sleep(0.4)
            pool = AgenticWorkerPool(engine)
            rec = pool.reconcile_expired_leases("o-16")
            self.assertIn("t_mut", rec["reconciled_running"])
            # Non-idempotent heavy task must NOT blindly reset to READY
            self.assertEqual(engine.graph.get_task("o-16", "t_mut").status, "BLOCKED")
            self.assertEqual(pool.scheduler.reconcile_expired_locks(), 1)


if __name__ == "__main__":
    unittest.main()
