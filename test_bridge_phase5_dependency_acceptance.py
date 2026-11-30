"""Batch A regression & acceptance tests for 4014b92 (opt-in DAG, concurrent overlap, strict_modify)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from bridge_agentic_telegram_transport import make_reply_router
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _validate, managed_runtime_tick
from bridge_telegram_decision_gateway import TelegramDecisionGateway


def _write_owner_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Phase5DependencyAcceptanceTests(unittest.TestCase):
    def test_v2_dag_validation_rejects_cycles_unknown_and_opt_out(self) -> None:
        base_obj = {
            "id": "obj_dag",
            "title": "DAG check",
            "root": "/tmp",
            "tasks": [
                {"id": "a", "path": "a.txt", "sha256": "0" * 64, "depends_on": []},
                {"id": "b", "path": "b.txt", "sha256": "1" * 64, "depends_on": ["a"]},
            ],
        }
        v2 = {"schema_version": 2, "objectives": [base_obj]}

        # Ordinary V1 runtime rejects schema_version == 2
        with self.assertRaisesRegex(ValueError, "invalid_manifest_schema"):
            _validate(v2, allow_dependencies=False)

        # Opt-in V2 accepts valid DAG
        plans = _validate(v2, allow_dependencies=True)
        self.assertEqual(plans["obj_dag"]["dependencies"], {"a": [], "b": ["a"]})

        # Unknown dependency rejected
        bad_unknown = {
            "schema_version": 2,
            "objectives": [{
                **base_obj,
                "tasks": [{"id": "a", "path": "a.txt", "sha256": "0" * 64, "depends_on": ["missing"]}],
            }],
        }
        with self.assertRaisesRegex(ValueError, "unknown_dependency"):
            _validate(bad_unknown, allow_dependencies=True)

        # Cycle rejected
        bad_cycle = {
            "schema_version": 2,
            "objectives": [{
                **base_obj,
                "tasks": [
                    {"id": "a", "path": "a.txt", "sha256": "0" * 64, "depends_on": ["b"]},
                    {"id": "b", "path": "b.txt", "sha256": "1" * 64, "depends_on": ["a"]},
                ],
            }],
        }
        with self.assertRaisesRegex(ValueError, "dependency_cycle"):
            _validate(bad_cycle, allow_dependencies=True)

    def test_v2_dag_concurrent_overlap_and_prerequisite_receipt_gating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "f1.txt").write_text("one", encoding="utf-8")
            (work / "f2.txt").write_text("two", encoding="utf-8")
            (work / "f3.txt").write_text("three", encoding="utf-8")

            manifest_path = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 2,
                    "objectives": [
                        {
                            "id": "obj_conc",
                            "title": "Concurrent DAG",
                            "root": str(work),
                            "tasks": [
                                {"id": "p1", "path": "f1.txt", "sha256": _sha256(work / "f1.txt"), "depends_on": []},
                                {"id": "p2", "path": "f2.txt", "sha256": _sha256(work / "f2.txt"), "depends_on": []},
                                {"id": "join", "path": "f3.txt", "sha256": _sha256(work / "f3.txt"), "depends_on": ["p1", "p2"]},
                            ],
                        }
                    ],
                },
            )

            # Requires explicit scope_guard when allow_dependencies=True
            blocked = managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest_path),
                min_interval_sec=0, allow_dependencies=True, scope_guard=None,
            )
            self.assertEqual(blocked["blocked"], "explicit_dag_scope_required")

            # Cycle 1: p1 and p2 execute in parallel; join stays PENDING
            r1 = managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest_path),
                min_interval_sec=0, allow_dependencies=True, scope_guard=lambda: True,
                send_fn=lambda _t: True,
            )
            c1 = r1["dispatched_cycles"][0]
            self.assertEqual(sorted(c1["executed"]), ["p1", "p2"])

            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            self.assertEqual(engine.graph.get_task("obj_conc", "p1").status, "VERIFIED")
            self.assertEqual(engine.graph.get_task("obj_conc", "p2").status, "VERIFIED")
            self.assertEqual(engine.graph.get_task("obj_conc", "join").status, "READY")
            # Both p1 and p2 must carry execution_interval telemetry in their receipts
            p1_rec = engine.graph.get_task("obj_conc", "p1").result_receipt or {}
            p2_rec = engine.graph.get_task("obj_conc", "p2").result_receipt or {}
            self.assertIn("execution_interval", p1_rec["output"])
            self.assertIn("execution_interval", p2_rec["output"])

            # Cycle 2: join promoted to READY and verified after prerequisite receipts
            r2 = managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest_path),
                min_interval_sec=0, allow_dependencies=True, scope_guard=lambda: True,
                send_fn=lambda _t: True,
            )
            c2 = r2["dispatched_cycles"][0]
            self.assertEqual(c2["executed"], ["join"])
            self.assertEqual(engine.graph.get_task("obj_conc", "join").status, "VERIFIED")
            self.assertEqual(engine.get_objective("obj_conc")["status"], "VERIFIED")

    def test_strict_modify_router_and_atomic_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "g.txt").write_text("gate-data", encoding="utf-8")

            manifest_path = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 2,
                    "objectives": [
                        {
                            "id": "obj_mod",
                            "title": "Scoped modify",
                            "root": str(work),
                            "tasks": [
                                {"id": "gate", "path": "g.txt", "sha256": _sha256(work / "g.txt"), "depends_on": []},
                            ],
                        }
                    ],
                },
            )
            db = state_dir / "bridge_goals.db"
            # Admit via _admit so gate starts with attempts=0, then put gate in WAITING_APPROVAL
            from bridge_managed_intake import _admit
            engine = GoalEngine(db)
            _admit(engine, _validate(json.loads(manifest_path.read_text(encoding="utf-8")), allow_dependencies=True))
            engine.graph.mark_status("obj_mod", "gate", "WAITING_APPROVAL")

            gw = TelegramDecisionGateway(engine)
            cp = engine.current_checkpoint_hash("obj_mod")
            did = gw.journal.record_pending(
                "obj_mod",
                checkpoint_hash=cp,
                situation="Gate needs approval",
                choices=[{"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"}],
                recommended_id="modify_instructions",
                affected_task_ids=["gate"],
            )
            with closing(engine._connect()) as conn, conn:
                conn.execute(
                    """INSERT INTO decision_outbox
                       (decision_id, stage, message, status, next_at, telegram_bot_id, telegram_chat_id, telegram_message_id)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (did, "choices", "Gate needs approval", "SENT", time.time(), 10, 999, 555),
                )

            env = {
                "ECLIPSE_AGENTIC_RUNTIME": "1",
                "ECLIPSE_AGENTIC_MANIFEST": str(manifest_path),
            }
            router = make_reply_router(
                state_dir, 10, 999, 999,
                env=env,
                scope_guard=lambda: True,
                allow_dependencies=True,
                strict_modify=True,
            )

            # Disallowed directive is handled-as-rejected (True = advance cursor) and keeps decision PENDING
            bad_update = {
                "message": {
                    "text": "Modify instructions: delete everything",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                    "reply_to_message": {"message_id": 555, "from": {"id": 10}},
                }
            }
            self.assertTrue(router(bad_update))
            self.assertEqual(gw.journal.get(did)["status"], "PENDING")
            self.assertEqual(engine.graph.get_task("obj_mod", "gate").status, "WAITING_APPROVAL")

            # Non-reply "Modify instructions: approve gate" must NOT bypass reply-to-notification guard
            non_reply_update = {
                "message": {
                    "text": "Modify instructions: approve gate",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                }
            }
            self.assertIsNone(router(non_reply_update))
            self.assertEqual(gw.journal.get(did)["status"], "PENDING")
            self.assertEqual(engine.graph.get_task("obj_mod", "gate").status, "WAITING_APPROVAL")

            # Alternate DECISION <id>: Modify instructions syntax without reply_to_message must also be rejected
            alt_unbound_update = {
                "message": {
                    "text": f"DECISION {did}: Modify instructions: approve gate",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                }
            }
            self.assertTrue(router(alt_unbound_update))
            self.assertEqual(gw.journal.get(did)["status"], "PENDING")
            self.assertEqual(engine.graph.get_task("obj_mod", "gate").status, "WAITING_APPROVAL")

            # Valid narrow directive transitions gate and records atomic receipt
            ok_update = {
                "message": {
                    "text": "Modify instructions: approve gate",
                    "from": {"id": 999, "is_bot": False},
                    "chat": {"id": 999, "type": "private"},
                    "reply_to_message": {"message_id": 555, "from": {"id": 10}},
                }
            }
            self.assertTrue(router(ok_update))
            self.assertEqual(gw.journal.get(did)["status"], "RESOLVED")
            gate = engine.graph.get_task("obj_mod", "gate")
            self.assertEqual(gate.status, "READY")
            gate_rec = gate.result_receipt or {}
            self.assertEqual(gate_rec["plan_change"], "WAITING_APPROVAL_TO_APPROVED")
            with closing(sqlite3.connect(str(db))) as conn:
                rec = conn.execute("SELECT selected_choice_id FROM decision_application_receipts WHERE decision_id=?", (did,)).fetchone()
                self.assertIsNotNone(rec)
                self.assertEqual(rec[0], "modify_instructions")

    def test_e5_expiring_staging_grant_and_atomic_waiting_approval_gate(self) -> None:
        from bridge_managed_intake import _validate, installed_candidate_sha, verify_staging_grant
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            work = root / "work"
            work.mkdir()
            (work / "g.txt").write_text("gate", encoding="utf-8")
            (work / "a.txt").write_text("after", encoding="utf-8")

            manifest = _write_owner_json(
                root / "manifest.json",
                {
                    "schema_version": 2,
                    "objectives": [
                        {
                            "id": "obj_e5",
                            "title": "Atomic E5 gate",
                            "root": str(work),
                            "tasks": [
                                {"id": "gate", "path": "g.txt", "sha256": _sha256(work / "g.txt"), "depends_on": [], "initial_status": "WAITING_APPROVAL"},
                                {"id": "after", "path": "a.txt", "sha256": _sha256(work / "a.txt"), "depends_on": ["gate"]},
                            ],
                        }
                    ],
                },
            )
            digest = _validate(json.loads(manifest.read_text(encoding="utf-8")), allow_dependencies=True)["obj_e5"]["digest"]
            grant_path = root / "grant.json"
            head_sha = installed_candidate_sha() or ("a" * 40)
            now = time.time()

            # Expired grant keeps managed_runtime_tick disabled when ECLIPSE_AGENTIC_RUNTIME=0
            _write_owner_json(
                grant_path,
                {
                    "schema_version": 1,
                    "objective_id": "obj_e5",
                    "manifest_digest": digest,
                    "manifest_path": str(manifest),
                    "candidate_sha": head_sha,
                    "issued_at": now - 100,
                    "expires_at": now - 10,
                    "revoked": False,
                },
            )
            self.assertIsNone(verify_staging_grant(state_dir, grant_path=grant_path, expected_candidate_sha=head_sha))
            old_env = os.environ.get("ECLIPSE_AGENTIC_RUNTIME")
            os.environ["ECLIPSE_AGENTIC_RUNTIME"] = "0"
            try:
                res_exp = managed_runtime_tick(
                    state_dir, min_interval_sec=0, allow_dependencies=True, staging_grant_path=str(grant_path),
                )
                self.assertEqual(res_exp, {"enabled": False})

                # Valid grant activates ONLY obj_e5 and admits gate atomically as WAITING_APPROVAL
                _write_owner_json(
                    grant_path,
                    {
                        "schema_version": 1,
                        "objective_id": "obj_e5",
                        "manifest_digest": digest,
                        "manifest_path": str(manifest),
                        "candidate_sha": head_sha,
                        "issued_at": now,
                        "expires_at": now + 300,
                        "revoked": False,
                    },
                )
                res_ok = managed_runtime_tick(
                    state_dir, min_interval_sec=0, allow_dependencies=True,
                    staging_grant_path=str(grant_path), send_fn=lambda _t: True,
                )
                self.assertTrue(res_ok["enabled"])
                self.assertEqual(res_ok["dispatched_cycles"][0]["executed"], [])
                engine = GoalEngine(state_dir / "bridge_goals.db")
                self.assertEqual(engine.graph.get_task("obj_e5", "gate").status, "WAITING_APPROVAL")
                self.assertEqual(engine.graph.get_task("obj_e5", "after").status, "PENDING")
            finally:
                if old_env is None:
                    os.environ.pop("ECLIPSE_AGENTIC_RUNTIME", None)
                else:
                    os.environ["ECLIPSE_AGENTIC_RUNTIME"] = old_env

    def test_e5_cdp_request_nonce_provenance_correlation(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from bridge_telegram_decision_gateway import chatgpt_cdp_decision_generator

        orig = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"
        tabs = [{"id": "t1", "type": "page", "url": f"https://chatgpt.com/c/{orig}", "webSocketDebuggerUrl": "ws://127.0.0.1/1"}]
        submitted: list[str] = []

        class FakeCDP:
            def __init__(self, _ws):
                self.calls = 0

            def get_dom_state(self):
                self.calls += 1
                if self.calls == 1:
                    return SimpleNamespace(assistant_count=1, is_streaming=False, last_assistant_text="old")
                if self.calls == 2:
                    # First reply has wrong nonce -> must be ignored
                    return SimpleNamespace(assistant_count=2, is_streaming=False, last_assistant_text='{"request_nonce":"wrong","choices":[]}')
                # Extract exact nonce from submitted prompt
                marker = '"request_nonce":"'
                idx = submitted[0].find(marker) + len(marker)
                nonce = submitted[0][idx : idx + 12]
                return SimpleNamespace(
                    assistant_count=2,
                    is_streaming=False,
                    last_assistant_text=(
                        f'You said:\nBRIDGE contextual decision needed. Reply ONLY with JSON {{"request_nonce":"{nonce}"}}.\n'
                        f'ChatGPT said:\n{json.dumps({"request_nonce": nonce, "choices": [{"id": "stop", "label": "Stop", "action": "stop_objective"}]})}'
                    ),
                )

            def submit_prompt(self, prompt):
                submitted.append(prompt)
                return True

            def close(self):
                pass

        with patch("requests.get", return_value=SimpleNamespace(json=lambda: tabs)), \
             patch("bridge_chatgpt_continuation.CDPClient", FakeCDP), \
             patch("bridge_device_lifecycle.execute_with_device", lambda _req, fn: fn()), \
             patch("time.sleep"):
            out = chatgpt_cdp_decision_generator({"objective_id": "o1", "origin_conv_uuid": orig}, conv_uuid=orig)
        self.assertIsNotNone(out)
        self.assertEqual(out["choices"][0]["id"], "stop")


if __name__ == "__main__":
    unittest.main()
