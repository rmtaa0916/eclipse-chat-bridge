import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import bridge_managed_intake as bmi
import bridge_telegram_decision_gateway as btdg
from bridge_goal_engine import GoalEngine


class TestPhase6V2Promotion(unittest.TestCase):
    def test_v2_production_without_staging_grant_admits_dag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "sample.txt"
            target.write_text("hello v2\n", encoding="utf-8")
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            manifest = root / "manifest_v2.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "objectives": [
                            {
                                "id": "v2_prod_obj",
                                "title": "V2 Prod Canary",
                                "root": str(root),
                                "tasks": [
                                    {"id": "t1", "path": "sample.txt", "sha256": sha, "depends_on": []},
                                    {"id": "t2", "path": "sample.txt", "sha256": sha, "depends_on": ["t1"]},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manifest.chmod(0o600)
            env = {
                "ECLIPSE_AGENTIC_RUNTIME": "1",
                "ECLIPSE_AGENTIC_MANIFEST": str(manifest),
                "ECLIPSE_AGENTIC_ALLOW_DEPENDENCIES": "1",
                "ECLIPSE_AGENTIC_ALLOW_ORIGIN_CDP": "1",
            }
            with patch.dict(os.environ, env, clear=False):
                res1 = bmi.managed_runtime_tick(
                    root,
                    min_interval_sec=0,
                    scope_guard=lambda: os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1",
                    allow_dependencies=True,
                    allow_origin_cdp=True,
                )
                res2 = bmi.managed_runtime_tick(
                    root,
                    min_interval_sec=0,
                    scope_guard=lambda: os.environ.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1",
                    allow_dependencies=True,
                    allow_origin_cdp=True,
                )
            self.assertTrue(res1["enabled"])
            self.assertEqual(res1["manifest_accepted"], ["v2_prod_obj"])
            self.assertEqual(res2["dispatched_cycles"][0]["status"], "VERIFIED")

    def test_verify_staging_grant_handles_huge_int_overflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            grant = root / "agentic_staging_grant.json"
            grant.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "revoked": False,
                        "issued_at": int("9" * 401),
                        "expires_at": time.time() + 60,
                        "objective_id": "obj_1",
                        "manifest_digest": "a" * 64,
                        "candidate_sha": "b" * 40,
                    }
                ),
                encoding="utf-8",
            )
            grant.chmod(0o600)
            self.assertIsNone(bmi.verify_staging_grant(root))

    def test_admit_rechecks_scope_guard_after_begin_immediate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            engine = GoalEngine(root / "bridge_goals.db")
            plans = {
                "obj_revoked": {
                    "title": "Revoked Mid Admit",
                    "root": str(root),
                    "digest": "a" * 64,
                    "tasks": {"t1": {"action": "verify_file", "capability": "read_file", "path": "x", "expected_hash": "a" * 64}},
                }
            }
            with self.assertRaises(PermissionError):
                bmi._admit(engine, plans, scope_guard=lambda: False)
            self.assertIsNone(engine.get_objective("obj_revoked"))

    def test_cdp_json_extraction_tolerates_chatgpt_said_inside_string(self):
        class FakeCDP:
            def __init__(self, _ws):
                self.calls = 0

            def get_dom_state(self):
                self.calls += 1
                if self.calls == 1:
                    return type("S", (), {"assistant_count": 1, "last_assistant_text": "prev", "is_streaming": False})()
                payload = json.dumps(
                    {
                        "request_nonce": "NONCE1230000",
                        "situation": "Text mentions ChatGPT said: hello inside JSON",
                        "recommendation": "Approve",
                        "risks": "Low",
                        "recommended_id": "c1",
                        "choices": [{"id": "c1", "label": "Approve", "action": "approve_task"}],
                    }
                )
                return type(
                    "S",
                    (),
                    {
                        "assistant_count": 2,
                        "last_assistant_text": f"You said: hi\nChatGPT said: {payload}",
                        "is_streaming": False,
                    },
                )()

            def submit_prompt(self, _prompt):
                return True

            def close(self):
                pass

        uuid_val = "6b0d116e-bec8-83ec-992f-d7ec0eafcc0d"
        fake_tab = [{"id": "2108", "type": "page", "url": f"https://chatgpt.com/c/{uuid_val}", "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/2108"}]
        with patch("uuid.uuid4") as mock_uuid, patch("requests.get") as mock_get, patch("bridge_chatgpt_continuation.CDPClient", FakeCDP), patch("time.sleep"):
            mock_uuid.return_value = type("U", (), {"hex": "NONCE123" + "0" * 24})()
            mock_get.return_value = type("R", (), {"json": lambda self: fake_tab})()
            out = btdg.chatgpt_cdp_decision_generator(
                {"origin_conv_uuid": uuid_val, "objective_id": "obj1", "task_id": "t1", "reason": "gate", "detail": "d"},
                conv_uuid=uuid_val,
            )
        self.assertIsNotNone(out)
        self.assertIn("ChatGPT said: hello", out["situation"])
        self.assertEqual(out["choices"][0]["id"], "c1")


if __name__ == "__main__":
    unittest.main()
