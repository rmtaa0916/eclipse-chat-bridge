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
            EventBus(db).publish(
                "decision.required",
                {"task_id": "gate", "reason": "initial_gate", "detail": "Gate awaiting approval"},
                objective_id="obj_f06",
                dedupe_key="f06:gate",
            )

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


if __name__ == "__main__":
    unittest.main()
