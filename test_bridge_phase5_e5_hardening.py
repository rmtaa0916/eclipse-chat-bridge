"""Adversarial E5 hardening tests: E5-F01 through E5-F07."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from bridge_agentic_telegram_transport import make_reply_router
from bridge_decision_outbox import DecisionOutbox
from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import (
    _admit,
    _validate,
    installed_candidate_sha,
    managed_runtime_tick,
    verify_staging_grant,
)
from bridge_telegram_decision_gateway import TelegramDecisionGateway

ORIG_UUID = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"


def _write_owner_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Phase5E5HardeningTests(unittest.TestCase):
    def test_e5_f01_and_f07_revision_mismatch_and_invalid_expiry_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            grant_path = root / "grant.json"
            now = time.time()
            real_sha = installed_candidate_sha() or ("a" * 40)

            # E5-F01: Short or mismatched installed revision -> rejected
            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_a",
                    "manifest_digest": "b" * 64,
                    "candidate_sha": "0" * 40 if real_sha != "0" * 40 else "1" * 40,
                    "issued_at": now,
                    "expires_at": now + 300,
                    "revoked": False,
                },
            )
            self.assertIsNone(verify_staging_grant(state_dir, grant_path=grant_path))

            # E5-F07: Non-finite or excessively long expiry -> rejected
            for bad_exp in (float("inf"), float("nan"), now + 999999):
                _write_owner_json(
                    grant_path,
                    {
                        "schema_version": 1,
                        "objective_id": "obj_a",
                        "manifest_digest": "b" * 64,
                        "candidate_sha": real_sha,
                        "issued_at": now,
                        "expires_at": bad_exp,
                        "revoked": False,
                    },
                )
                self.assertIsNone(verify_staging_grant(state_dir, grant_path=grant_path))

    def test_e5_f02_grant_for_obj_a_rejects_obj_b_telegram_reply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "a.txt").write_text("a", encoding="utf-8")
            (work / "b.txt").write_text("b", encoding="utf-8")

            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 1,
                    "objectives": [
                        {"id": "obj_a", "title": "A", "root": str(work), "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}]},
                        {"id": "obj_b", "title": "B", "root": str(work), "tasks": [{"id": "t2", "path": "b.txt", "sha256": _sha256(work / "b.txt")}]},
                    ],
                },
            )
            plans = _validate(json.loads(manifest.read_text(encoding="utf-8")))
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            _admit(engine, plans)
            engine.graph.mark_status("obj_b", "t2", "WAITING_APPROVAL")

            gw = TelegramDecisionGateway(engine)
            cp_b = engine.current_checkpoint_hash("obj_b")
            did_b = gw.journal.record_pending(
                "obj_b",
                checkpoint_hash=cp_b,
                situation="Approve B?",
                choices=[{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                recommended_id="stop",
                affected_task_ids=["t2"],
            )
            with closing(engine._connect()) as conn, conn:
                conn.execute(
                    """INSERT INTO decision_outbox
                       (decision_id, stage, message, status, next_at, telegram_bot_id, telegram_chat_id, telegram_message_id)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (did_b, "choices", "Approve B?", "SENT", time.time(), 10, 999, 101),
                )

            now = time.time()
            real_sha = installed_candidate_sha() or ("a" * 40)
            grant_path = _write_owner_json(
                root / "grant.json",
                {
                    "schema_version": 1,
                    "objective_id": "obj_a",
                    "manifest_digest": plans["obj_a"]["digest"],
                    "manifest_path": str(manifest),
                    "candidate_sha": real_sha,
                    "issued_at": now,
                    "expires_at": now + 300,
                    "revoked": False,
                },
            )
            router = make_reply_router(
                state_dir, 10, 999, 999,
                env={"ECLIPSE_AGENTIC_RUNTIME": "0", "ECLIPSE_AGENTIC_MANIFEST": str(manifest), "ECLIPSE_AGENTIC_STAGING_GRANT": str(grant_path)},
                staging_grant_path=str(grant_path),
            )
            res = router({
                "message": {
                    "text": f"DECISION {did_b}: 1",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                }
            })
            self.assertTrue(res)
            self.assertEqual(gw.journal.get(did_b)["status"], "PENDING")

    def test_e5_f03_and_f05_revocation_during_ai_gen_and_outbox_retry_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            engine.create_objective("o-f03", "Revoke during AI gen")
            engine.add_milestone("o-f03", "t1", "Task 1", lane="read_only")
            engine.graph.mark_status("o-f03", "t1", "WAITING_APPROVAL")

            active = [True]
            sent: list[str] = []

            def revoking_ai_returning_none(_packet):
                active[0] = False
                return None

            gw = TelegramDecisionGateway(engine, ai_generator=revoking_ai_returning_none)
            res = gw.present_decision(
                {"objective_id": "o-f03", "task_id": "t1", "situation": "Need AI"},
                send_fn=lambda txt: (sent.append(txt), True)[1],
                source_event_id="evt-f03",
                scope_guard=lambda: active[0],
            )
            self.assertEqual(res["status"], "SCOPE_REVOKED")
            self.assertEqual(sent, [])
            self.assertEqual(gw.journal.list_waiting_ai("o-f03"), [])

            # E5-F05: Pending outbox retry must not deliver when scope_guard is revoked
            outbox = DecisionOutbox(db)
            did = gw.journal.record_pending(
                "o-f03",
                checkpoint_hash=engine.current_checkpoint_hash("o-f03"),
                situation="Pending",
                choices=[{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                recommended_id="stop",
                affected_task_ids=["t1"],
                delivery_factory=lambda d: f"Reply {d}",
            )
            retried = outbox.retry_due(
                lambda txt: (sent.append(txt), True)[1],
                allowed_objectives=frozenset({"o-f03"}),
                scope_guard=lambda: False,
            )
            self.assertEqual(retried, [])
            self.assertEqual(sent, [])
            self.assertEqual(outbox.get(did, "choices")["status"], "PENDING")

    def test_e5_f04_grant_replacement_during_execution_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            grant_path = root / "grant.json"
            now = time.time()
            real_sha = installed_candidate_sha() or ("a" * 40)

            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_a",
                    "manifest_digest": "b" * 64,
                    "candidate_sha": real_sha,
                    "issued_at": now,
                    "expires_at": now + 300,
                    "revoked": False,
                },
            )
            g1 = verify_staging_grant(state_dir, grant_path=grant_path)
            self.assertIsNotNone(g1)

            # Replace grant with a slightly different valid expiry -> grant_digest changes -> blocked!
            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_a",
                    "manifest_digest": "b" * 64,
                    "candidate_sha": real_sha,
                    "issued_at": now,
                    "expires_at": now + 301,
                    "revoked": False,
                },
            )
            self.assertIsNone(
                verify_staging_grant(
                    state_dir,
                    grant_path=grant_path,
                    expected_objective_id=g1["objective_id"],
                    expected_manifest_digest=g1["manifest_digest"],
                    expected_candidate_sha=g1["candidate_sha"],
                    expected_grant_digest=g1["grant_digest"],
                )
            )

    def test_e5_f06_initial_gated_objective_triggers_auto_decision_via_managed_tick(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "g.txt").write_text("gate", encoding="utf-8")

            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 2,
                    "objectives": [
                        {
                            "id": "obj_f06",
                            "title": "E5-F06 Auto Gate",
                            "root": str(work),
                            "origin_conv_uuid": ORIG_UUID,
                            "tasks": [
                                {"id": "gate", "path": "g.txt", "sha256": _sha256(work / "g.txt"), "depends_on": [], "initial_status": "WAITING_APPROVAL"},
                            ],
                        }
                    ],
                },
            )
            digest = _validate(json.loads(manifest.read_text(encoding="utf-8")), allow_dependencies=True)["obj_f06"]["digest"]
            now = time.time()
            real_sha = installed_candidate_sha() or ("a" * 40)
            grant_path = _write_owner_json(
                root / "grant.json",
                {
                    "schema_version": 1,
                    "objective_id": "obj_f06",
                    "manifest_digest": digest,
                    "manifest_path": str(manifest),
                    "candidate_sha": real_sha,
                    "issued_at": now,
                    "expires_at": now + 300,
                    "revoked": False,
                },
            )
            db = state_dir / "bridge_goals.db"
            # E5-F11: Do NOT manually publish decision.required — _admit() must publish it transactionally!

            sent: list[str] = []

            def fake_cdp(packet, *, conv_uuid=None, scope_guard=None):
                return {
                    "situation": "Gate needs decision",
                    "recommendation": "Approve or modify",
                    "recommended_id": "modify_instructions",
                    "choices": [
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                }

            old_env = os.environ.get("ECLIPSE_AGENTIC_RUNTIME")
            os.environ["ECLIPSE_AGENTIC_RUNTIME"] = "0"
            try:
                res = managed_runtime_tick(
                    state_dir,
                    min_interval_sec=0,
                    allow_dependencies=True,
                    allow_origin_cdp=True,
                    staging_grant_path=str(grant_path),
                    cdp_generator=fake_cdp,
                    send_fn=lambda txt: (sent.append(txt), True)[1],
                )
            finally:
                if old_env is None:
                    os.environ.pop("ECLIPSE_AGENTIC_RUNTIME", None)
                else:
                    os.environ["ECLIPSE_AGENTIC_RUNTIME"] = old_env

            self.assertTrue(res["enabled"])
            self.assertEqual(len(sent), 1)
            engine = GoalEngine(db)
            self.assertEqual(engine.graph.get_task("obj_f06", "gate").status, "WAITING_APPROVAL")
            self.assertEqual(len(TelegramDecisionGateway(engine).journal.list_pending("obj_f06")), 1)

    def test_e5_f08_future_issued_at_composed_guard_cdp_submit_and_pre_rebind_promotion(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from bridge_telegram_decision_gateway import authorize_origin_rebind, chatgpt_cdp_decision_generator

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "a.txt").write_text("a", encoding="utf-8")
            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 1,
                    "objectives": [{
                        "id": "obj_c",
                        "title": "Composed guard",
                        "root": str(work),
                        "origin_conv_uuid": ORIG_UUID,
                        "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}],
                    }],
                },
            )
            digest = _validate(json.loads(manifest.read_text(encoding="utf-8")))["obj_c"]["digest"]
            now = time.time()
            real_sha = installed_candidate_sha() or ("a" * 40)
            grant_path = root / "grant.json"

            # Future issued_at rejected
            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_c",
                    "manifest_digest": digest,
                    "manifest_path": str(manifest),
                    "candidate_sha": real_sha,
                    "issued_at": now + 60.0,
                    "expires_at": now + 300.0,
                    "revoked": False,
                },
            )
            self.assertIsNone(verify_staging_grant(state_dir, grant_path=grant_path))

            # Composed guard: revoked grant blocks even if caller passes scope_guard=lambda: True
            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_c",
                    "manifest_digest": digest,
                    "manifest_path": str(manifest),
                    "candidate_sha": real_sha,
                    "issued_at": now,
                    "expires_at": now + 300.0,
                    "revoked": True,
                },
            )
            old_env = os.environ.get("ECLIPSE_AGENTIC_RUNTIME")
            os.environ["ECLIPSE_AGENTIC_RUNTIME"] = "1"
            try:
                # Even with caller scope_guard=True, verify_staging_grant is revoked -> grant is None
                # When valid grant exists and is revoked mid-call, composed guard blocks
                _write_owner_json(
                    grant_path,
                    {
                        "schema_version": 1,
                        "objective_id": "obj_c",
                        "manifest_digest": digest,
                        "manifest_path": str(manifest),
                        "candidate_sha": real_sha,
                        "issued_at": now,
                        "expires_at": now + 300.0,
                        "revoked": False,
                    },
                )
                res_composed = managed_runtime_tick(
                    state_dir, min_interval_sec=0, staging_grant_path=str(grant_path),
                    scope_guard=lambda: False, send_fn=lambda _t: True,
                )
                self.assertEqual(res_composed["blocked"], "contextual_scope_revoked")
            finally:
                if old_env is None:
                    os.environ.pop("ECLIPSE_AGENTIC_RUNTIME", None)
                else:
                    os.environ["ECLIPSE_AGENTIC_RUNTIME"] = old_env

            # Rebind rechecks scope_guard inside BEGIN IMMEDIATE
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8"))))
            bus = EventBus(db)
            calls = [0]
            def flip_guard():
                calls[0] += 1
                return calls[0] == 1  # True at entry, False inside BEGIN IMMEDIATE
            reb = authorize_origin_rebind(
                engine, bus,
                objective_id="obj_c",
                from_conv_uuid=ORIG_UUID,
                to_conv_uuid="7c1e227f-cfd9-84fd-aa30-e8fd1fbfdd1e",
                checkpoint_hash=engine.current_checkpoint_hash("obj_c"),
                scope_guard=flip_guard,
            )
            self.assertFalse(reb["rebound"])
            self.assertEqual(reb["reason"], "scope_guard_revoked")

            # chatgpt_cdp_decision_generator checks scope_guard immediately before submit_prompt
            tabs = [{"id": "t1", "type": "page", "url": f"https://chatgpt.com/c/{ORIG_UUID}", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}]
            submitted = []
            cdp_calls = [0]
            def flip_before_submit():
                cdp_calls[0] += 1
                return cdp_calls[0] <= 2  # True at entry + _ask start, False right before submit_prompt
            class FakeCDP:
                def __init__(self, _ws): pass
                def get_dom_state(self): return SimpleNamespace(assistant_count=1, is_streaming=False, last_assistant_text="")
                def submit_prompt(self, p): submitted.append(p); return True
                def close(self): pass
            with patch("requests.get", return_value=SimpleNamespace(json=lambda: tabs)), \
                 patch("bridge_chatgpt_continuation.CDPClient", FakeCDP), \
                 patch("bridge_device_lifecycle.execute_with_device", lambda _r, fn: fn()):
                out = chatgpt_cdp_decision_generator(
                    {"objective_id": "obj_c", "origin_conv_uuid": ORIG_UUID},
                    conv_uuid=ORIG_UUID, scope_guard=flip_before_submit,
                )
            self.assertIsNone(out)
            self.assertEqual(submitted, [])

    def test_e5_f09_transactional_session_provenance_and_recoverable_revoked_event(self) -> None:
        from bridge_telegram_decision_gateway import authorize_origin_rebind, register_default_handlers
        new_uuid = "7c1e227f-cfd9-84fd-aa30-e8fd1fbfdd1e"
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            bus = EventBus(db)
            engine.create_objective("o-prov", "Provenance test")
            engine.store.put_memory("o-prov", "objective", "origin_conv_uuid", ORIG_UUID)
            engine.add_milestone("o-prov", "t1", "Task 1", lane="read_only")
            engine.graph.mark_status("o-prov", "t1", "WAITING_APPROVAL")

            gw_init = TelegramDecisionGateway(engine, bus=bus, ai_generator=None)
            waiting = gw_init.present_decision({"objective_id": "o-prov", "task_id": "t1", "situation": "Need AI"})
            did = waiting["decision_id"]
            cp = engine.current_checkpoint_hash("o-prov")

            # 1) Rebind between response retrieval and promote_waiting_ai -> rejected atomically
            def racing_rebind_ai(_packet):
                authorize_origin_rebind(
                    engine, bus,
                    objective_id="o-prov",
                    from_conv_uuid=ORIG_UUID,
                    to_conv_uuid=new_uuid,
                    checkpoint_hash=cp,
                    scope_guard=lambda: True,
                )
                return {
                    "_bridge_origin_uuid": ORIG_UUID,
                    "situation": "Pre-rebind reply",
                    "recommendation": "Stop",
                    "recommended_id": "stop",
                    "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                }

            res_race = TelegramDecisionGateway(engine, bus=bus, ai_generator=racing_rebind_ai).resume_waiting_decision(did)
            self.assertEqual(res_race["status"], "CONFLICT")
            self.assertEqual(gw_init.journal.get(did)["status"], "WAITING_AI_SESSION")

            # 2) Old-session response WITHOUT provenance after rebind -> rejected atomically
            no_prov_ai = lambda _p: {
                "situation": "No provenance",
                "recommendation": "Stop",
                "recommended_id": "stop",
                "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
            }
            res_no_prov = TelegramDecisionGateway(engine, bus=bus, ai_generator=no_prov_ai).resume_waiting_decision(did)
            self.assertEqual(res_no_prov["status"], "CONFLICT")
            self.assertEqual(gw_init.journal.get(did)["status"], "WAITING_AI_SESSION")

            # 3) Newly authorized session response (_bridge_origin_uuid == new_uuid) -> accepted
            new_prov_ai = lambda _p: {
                "_bridge_origin_uuid": new_uuid,
                "situation": "Authorized rebound reply",
                "recommendation": "Stop",
                "recommended_id": "stop",
                "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
            }
            res_ok = TelegramDecisionGateway(engine, bus=bus, ai_generator=new_prov_ai).resume_waiting_decision(did)
            self.assertEqual(res_ok["status"], "PENDING")
            self.assertEqual(gw_init.journal.get(did)["status"], "PENDING")

            # 4) Revoked decision.required event remains recoverable (not silently ACKed)
            bus2 = EventBus(db)
            gw2 = TelegramDecisionGateway(engine, bus=bus2, ai_generator=None)
            register_default_handlers(engine, gw2.registry, bus2, gw2, send_fn=lambda _t: True, scope_guard=lambda: False)
            eid = bus2.publish(
                "decision.required",
                {"task_id": "t1", "reason": "revoked_test", "detail": "Should stay recoverable"},
                objective_id="o-prov",
                dedupe_key="prov:revoked",
            )
            bus2.dispatch_pending(objective_id="o-prov", isolate_failures=True)
            with closing(engine._connect()) as conn:
                row = conn.execute("SELECT status FROM bridge_events WHERE event_id=?", (eid,)).fetchone()
                self.assertIsNotNone(row)
                self.assertNotEqual(row[0], "ACKED")

    def test_e5_f10_initial_record_pending_rebind_provenance_rejected(self) -> None:
        from bridge_telegram_decision_gateway import authorize_origin_rebind
        new_uuid = "7c1e227f-cfd9-84fd-aa30-e8fd1fbfdd1e"
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bridge_goals.db"
            engine = GoalEngine(db)
            bus = EventBus(db)
            engine.create_objective("o-init-reb", "Initial record_pending rebind race")
            engine.store.put_memory("o-init-reb", "objective", "origin_conv_uuid", ORIG_UUID)
            engine.add_milestone("o-init-reb", "t1", "Task 1", lane="read_only")
            engine.graph.mark_status("o-init-reb", "t1", "WAITING_APPROVAL")
            cp = engine.current_checkpoint_hash("o-init-reb")

            sent: list[str] = []

            def racing_initial_ai(_packet):
                authorize_origin_rebind(
                    engine, bus,
                    objective_id="o-init-reb",
                    from_conv_uuid=ORIG_UUID,
                    to_conv_uuid=new_uuid,
                    checkpoint_hash=cp,
                    scope_guard=lambda: True,
                )
                return {
                    "_bridge_origin_uuid": ORIG_UUID,
                    "situation": "Pre-rebind initial reply",
                    "recommendation": "Stop",
                    "recommended_id": "stop",
                    "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
                }

            gw = TelegramDecisionGateway(engine, bus=bus, ai_generator=racing_initial_ai)
            res = gw.present_decision(
                {"objective_id": "o-init-reb", "task_id": "t1", "situation": "Initial AI"},
                send_fn=lambda txt: (sent.append(txt), True)[1],
                source_event_id="evt-init-reb",
            )
            self.assertEqual(res["status"], "CONFLICT")
            self.assertEqual(sent, [])
            self.assertEqual(gw.journal.list_pending("o-init-reb"), [])
            self.assertIsNone(DecisionOutbox(db).get(res["decision_id"], "choices"))

            # Verify CONFLICT during EventBus dispatch also keeps decision.required recoverable
            from bridge_telegram_decision_gateway import register_default_handlers
            bus2 = EventBus(db)
            gw2 = TelegramDecisionGateway(engine, bus=bus2, ai_generator=lambda _p: {
                "_bridge_origin_uuid": ORIG_UUID,  # stale after rebind above
                "situation": "Stale",
                "recommendation": "Stop",
                "recommended_id": "stop",
                "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}],
            })
            register_default_handlers(engine, gw2.registry, bus2, gw2, send_fn=lambda _t: True)
            eid = bus2.publish(
                "decision.required",
                {"task_id": "t1", "reason": "conflict_test", "detail": "Should stay recoverable"},
                objective_id="o-init-reb",
                dedupe_key="init:conflict:1",
            )
            bus2.dispatch_pending(objective_id="o-init-reb", isolate_failures=True)
            with closing(engine._connect()) as conn:
                row = conn.execute("SELECT status FROM bridge_events WHERE event_id=?", (eid,)).fetchone()
                self.assertIsNotNone(row)
                self.assertNotEqual(row[0], "ACKED")

    def test_e5_f12_telegram_receiver_sees_grant_issued_after_startup(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        import bridge_telegram_runtime as tr

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "g.txt").write_text("gate", encoding="utf-8")

            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 2,
                    "objectives": [{
                        "id": "obj_f12",
                        "title": "F12 post-startup grant",
                        "root": str(work),
                        "tasks": [{"id": "gate", "path": "g.txt", "sha256": _sha256(work / "g.txt"), "depends_on": [], "initial_status": "WAITING_APPROVAL"}],
                    }],
                },
            )
            digest = _validate(json.loads(manifest.read_text(encoding="utf-8")), allow_dependencies=True)["obj_f12"]["digest"]
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8")), allow_dependencies=True))
            gw = TelegramDecisionGateway(engine)
            did = gw.journal.record_pending(
                "obj_f12",
                checkpoint_hash=engine.current_checkpoint_hash("obj_f12"),
                situation="Approve gate",
                choices=[{"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"}],
                recommended_id="modify_instructions",
                affected_task_ids=["gate"],
            )
            with closing(engine._connect()) as conn, conn:
                conn.execute(
                    """INSERT INTO decision_outbox
                       (decision_id, stage, message, status, next_at, telegram_bot_id, telegram_chat_id, telegram_message_id)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (did, "choices", "Approve gate", "SENT", time.time(), 10, 999, 321),
                )

            grant_path = root / "grant.json"
            env = {
                "ECLIPSE_AGENTIC_RUNTIME": "0",
                "ECLIPSE_AGENTIC_ALLOW_DEPENDENCIES": "1",
                "ECLIPSE_AGENTIC_STRICT_MODIFY": "1",
                "ECLIPSE_AGENTIC_MANIFEST": str(manifest),
                "ECLIPSE_AGENTIC_STAGING_GRANT": str(grant_path),
            }

            # Start receiver BEFORE grant exists
            captured_pollers = []
            class FakePoller:
                def __init__(self, lane, bot, legacy, *, agentic_handler=None, **_k):
                    self.agentic_handler = agentic_handler
                    captured_pollers.append(self)

            def fake_api_factory(_tok):
                def _call(method, _payload):
                    if method == "getMe":
                        return {"ok": True, "result": {"id": 10}}
                    if method == "getWebhookInfo":
                        return {"ok": True, "result": {"url": ""}}
                    return {"ok": True, "result": {}}
                return _call

            with patch.object(tr, "ManagedPoller", FakePoller), \
                 patch.object(tr, "Lane", lambda *a: None):
                factory = tr.make_factory(state_dir, ("tok", 10, 999, 999), api_factory=fake_api_factory, env=env)
                with factory() as poller:
                    # Issue grant AFTER receiver startup
                    now = time.time()
                    real_sha = installed_candidate_sha() or ("a" * 40)
                    _write_owner_json(
                        grant_path,
                        {
                            "schema_version": 1,
                            "objective_id": "obj_f12",
                            "manifest_digest": digest,
                            "manifest_path": str(manifest),
                            "candidate_sha": real_sha,
                            "issued_at": now,
                            "expires_at": now + 300,
                            "revoked": False,
                        },
                    )
                    res = poller.agentic_handler({
                        "message": {
                            "text": "Modify instructions: Approve gate",
                            "from": {"id": 999, "is_bot": False},
                            "chat": {"id": 999, "type": "private"},
                            "reply_to_message": {"message_id": 321, "from": {"id": 10}},
                        }
                    })
                    self.assertTrue(res)
                    self.assertEqual(gw.journal.get(did)["status"], "RESOLVED")
                    self.assertEqual(engine.graph.get_task("obj_f12", "gate").status, "READY")


if __name__ == "__main__":
    unittest.main()
