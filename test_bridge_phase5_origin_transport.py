"""Batch B acceptance tests: AT04 automatic originating-session transport, AT05 binding, AT14 rebinding."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit, _validate, managed_runtime_tick
from bridge_telegram_decision_gateway import (
    TelegramDecisionGateway,
    authorize_origin_rebind,
    chatgpt_cdp_decision_generator,
    resolve_authorized_origin_uuid,
)

ORIG_UUID = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"
NEW_UUID = "7c1e227f-cfd9-84fd-aa30-e8fd1fbfdd1e"


def _write_owner_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Phase5OriginTransportTests(unittest.TestCase):
    def test_at04_automatic_origin_cdp_transport_and_scope_guard(self) -> None:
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
                    "objectives": [
                        {
                            "id": "obj_o4",
                            "title": "Origin transport",
                            "root": str(work),
                            "origin_conv_uuid": ORIG_UUID,
                            "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}],
                        }
                    ],
                },
            )

            # Fail closed when allow_origin_cdp=True lacks explicit scope_guard
            blocked = managed_runtime_tick(
                state_dir, enabled=True, manifest_path=str(manifest),
                min_interval_sec=0, allow_origin_cdp=True, scope_guard=None,
            )
            self.assertEqual(blocked["blocked"], "explicit_origin_cdp_scope_required")

            # Seed objective + put t1 in WAITING_APPROVAL + decision.required event
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8"))))
            engine.graph.mark_status("obj_o4", "t1", "WAITING_APPROVAL")
            EventBus(db).publish(
                "decision.required",
                {"task_id": "t1", "reason": "approval_needed", "detail": "Verify t1"},
                objective_id="obj_o4",
                dedupe_key="at04:1",
            )

            seen_calls: list[tuple[str, str | None]] = []
            sent: list[str] = []

            def fake_cdp(packet, *, conv_uuid=None, scope_guard=None):
                seen_calls.append((conv_uuid or "", packet.get("origin_conv_uuid")))
                return {
                    "situation": "Need approval for t1",
                    "recommendation": "Approve",
                    "recommended_id": "approve_t1",
                    "choices": [
                        {"id": "approve_t1", "label": "Approve t1", "action": "approve_task"},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                }

            res = managed_runtime_tick(
                state_dir,
                enabled=True,
                manifest_path=str(manifest),
                min_interval_sec=0,
                allow_origin_cdp=True,
                scope_guard=lambda: True,
                cdp_generator=fake_cdp,
                send_fn=lambda txt: (sent.append(txt), True)[1],
            )
            self.assertEqual(seen_calls, [(ORIG_UUID, ORIG_UUID)])
            self.assertEqual(len(sent), 1)
            gw = TelegramDecisionGateway(engine)
            pending = gw.journal.list_pending("obj_o4")
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["situation"], "Need approval for t1")
            self.assertEqual(res["snapshot"]["waiting_ai_decisions"], 0)

    def test_at05_session_binding_rejects_revoked_scope_or_mismatch(self) -> None:
        # chatgpt_cdp_decision_generator rejects revoked scope_guard or mismatched UUID
        self.assertIsNone(
            chatgpt_cdp_decision_generator(
                {"objective_id": "o1", "origin_conv_uuid": ORIG_UUID},
                conv_uuid=ORIG_UUID,
                scope_guard=lambda: False,
            )
        )
        self.assertIsNone(
            chatgpt_cdp_decision_generator(
                {"objective_id": "o1", "origin_conv_uuid": ORIG_UUID},
                conv_uuid=NEW_UUID,
                scope_guard=lambda: True,
            )
        )

    def test_at14_authorized_session_rebind_and_checkpoint_fencing(self) -> None:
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
                    "objectives": [
                        {
                            "id": "obj_r",
                            "title": "Rebind test",
                            "root": str(work),
                            "origin_conv_uuid": ORIG_UUID,
                            "tasks": [{"id": "t1", "path": "a.txt", "sha256": _sha256(work / "a.txt")}],
                        }
                    ],
                },
            )
            db = state_dir / "bridge_goals.db"
            engine = GoalEngine(db)
            bus = EventBus(db)
            _admit(engine, _validate(json.loads(manifest.read_text(encoding="utf-8"))))
            engine.graph.mark_status("obj_r", "t1", "WAITING_APPROVAL")

            # Create WAITING_AI_SESSION decision when original session is unavailable
            gw = TelegramDecisionGateway(engine, bus=bus, ai_generator=None)
            waiting = gw.present_decision(
                {"objective_id": "obj_r", "task_id": "t1", "situation": "Orig unavailable"},
            )
            self.assertEqual(waiting["status"], "WAITING_AI_SESSION")
            live_cp = engine.current_checkpoint_hash("obj_r")

            # Stale checkpoint or revoked scope cannot rebind
            self.assertFalse(
                authorize_origin_rebind(
                    engine, bus,
                    objective_id="obj_r",
                    from_conv_uuid=ORIG_UUID,
                    to_conv_uuid=NEW_UUID,
                    checkpoint_hash="stale-cp",
                    scope_guard=lambda: True,
                )["rebound"]
            )
            self.assertFalse(
                authorize_origin_rebind(
                    engine, bus,
                    objective_id="obj_r",
                    from_conv_uuid=ORIG_UUID,
                    to_conv_uuid=NEW_UUID,
                    checkpoint_hash=live_cp,
                    scope_guard=lambda: False,
                )["rebound"]
            )

            # Valid authorized rebind succeeds & publishes session.rebound
            rebind_res = authorize_origin_rebind(
                engine, bus,
                objective_id="obj_r",
                from_conv_uuid=ORIG_UUID,
                to_conv_uuid=NEW_UUID,
                checkpoint_hash=live_cp,
                expected_manifest_origin=ORIG_UUID,
                scope_guard=lambda: True,
            )
            self.assertTrue(rebind_res["rebound"])

            rebind_file = _write_owner_json(
                root / "rebind.json",
                {
                    "schema_version": 1,
                    "objective_id": "obj_r",
                    "from_conv_uuid": ORIG_UUID,
                    "to_conv_uuid": NEW_UUID,
                    "checkpoint_hash": live_cp,
                },
            )
            self.assertEqual(
                resolve_authorized_origin_uuid(
                    engine, "obj_r",
                    manifest_origin_uuid=ORIG_UUID,
                    rebind_grant=json.loads(rebind_file.read_text(encoding="utf-8")),
                    scope_guard=lambda: True,
                ),
                NEW_UUID,
            )

            # Managed tick resumes WAITING_AI_SESSION using the rebound NEW_UUID
            seen: list[str] = []
            sent: list[str] = []

            def rebound_cdp(packet, *, conv_uuid=None, scope_guard=None):
                seen.append(conv_uuid or "")
                return {
                    "situation": "Recovered via rebound session",
                    "recommendation": "Stop",
                    "recommended_id": "stop",
                    "choices": [
                        {"id": "stop", "label": "Stop objective", "action": "stop_objective"},
                        {"id": "modify_instructions", "label": "Modify instructions", "action": "modify_instructions"},
                    ],
                }

            tick_res = managed_runtime_tick(
                state_dir,
                enabled=True,
                manifest_path=str(manifest),
                min_interval_sec=0,
                allow_origin_cdp=True,
                rebind_path=str(rebind_file),
                scope_guard=lambda: True,
                cdp_generator=rebound_cdp,
                send_fn=lambda txt: (sent.append(txt), True)[1],
            )
            self.assertEqual(seen, [NEW_UUID])
            self.assertEqual(tick_res["resumed_decisions"], [waiting["decision_id"]])
            self.assertEqual(len(sent), 1)
            self.assertEqual(gw.journal.get(waiting["decision_id"])["status"], "PENDING")


if __name__ == "__main__":
    unittest.main()
