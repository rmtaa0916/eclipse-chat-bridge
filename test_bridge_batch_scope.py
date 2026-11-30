"""Batch verification of explicit managed scope, origin identity and event ownership."""
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import (
    _matches_origin_tab, agentic_runtime_tick, chatgpt_cdp_decision_generator,
)
from bridge_worker_pool import build_scoped_executor


class BatchScopeTests(unittest.TestCase):
    def test_runtime_dispatch_with_trusted_per_objective_scope(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scope = root / "scope"
            scope.mkdir()
            (scope / "fixture").write_bytes(b"fixture")
            engine = GoalEngine(root / "bridge_goals.db")
            for oid in ("authorized", "unbound"):
                engine.create_objective(oid, oid)
                engine.add_milestone(oid, "read", "Verify fixture", lane="read_only",
                    payload={"action": "verify_file", "capability": "read_file",
                             "path": "fixture", "expected_hash": hashlib.sha256(b"fixture").hexdigest(),
                             "authorized_root": str(scope)})
            result = agentic_runtime_tick(root, enabled=True, min_interval_sec=0,
                authorized_roots={"authorized": scope}, send_fn=lambda _: True)
            self.assertTrue(result["enabled"])
            self.assertEqual(engine.graph.get_task("authorized", "read").status, "VERIFIED")
            self.assertNotEqual(engine.graph.get_task("unbound", "read").status, "VERIFIED")

    def test_scope_rejects_symlink_and_special_file(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scope = root / "scope"
            scope.mkdir()
            outside = root / "outside"
            outside.write_bytes(b"secret fixture")
            (scope / "alias").symlink_to(outside)
            os.mkfifo(scope / "pipe")
            eng = GoalEngine(root / "db")
            eng.create_objective("o", "scope")
            for name in ("alias", "pipe"):
                eng.add_milestone("o", name, name, lane="read_only",
                    payload={"action": "verify_file", "capability": "read_file",
                             "path": name, "expected_hash": "0" * 64})
                with self.assertRaises((OSError, PermissionError)):
                    build_scoped_executor({"o": scope})(eng.graph.get_task("o", name))

    def test_origin_matching_is_exact_and_explicit(self):
        uid = "12345678-1234-1234-1234-123456789abc"
        self.assertTrue(_matches_origin_tab({"type": "page", "url": "https://chatgpt.com/c/" + uid}, uid))
        for url in ("https://example.com/c/" + uid, "https://chatgpt.com/c/" + uid + "f",
                    "https://chatgpt.com/?conversation=" + uid, "https://chatgpt.com.evil.test/c/" + uid):
            self.assertFalse(_matches_origin_tab({"type": "page", "url": url}, uid))
        with patch("requests.get") as get:
            self.assertIsNone(chatgpt_cdp_decision_generator({"origin_conv_uuid": uid}))
            self.assertIsNone(chatgpt_cdp_decision_generator({"origin_conv_uuid": "wrong"}, conv_uuid=uid))
            get.assert_not_called()

    def test_expired_event_handler_cannot_ack_replacement(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "db"
            a, b = EventBus(db), EventBus(db)
            eid = a.publish("x", {})
            def second(_):
                raise RuntimeError("replacement handler interrupted")
            b.subscribe("x", second)
            def first(_):
                with sqlite3.connect(db) as conn:
                    conn.execute("UPDATE bridge_events SET lease_expires_at=? WHERE event_id=?", (time.time()-1, eid))
                self.assertEqual(b.dispatch_pending(isolate_failures=True), [])
            a.subscribe("x", first)
            self.assertEqual(a.dispatch_pending(), [])
            self.assertEqual(a.list_events()[0]["status"], "LEASED")

    def test_failed_handler_does_not_starve_independent_event(self):
        with tempfile.TemporaryDirectory() as td:
            bus = EventBus(Path(td)/"db")
            bus.publish("bad", {})
            good = bus.publish("good", {})
            def fail(_):
                raise RuntimeError("fixture")
            bus.subscribe("bad", fail)
            seen = []
            bus.subscribe("good", seen.append)
            self.assertEqual(bus.dispatch_pending(isolate_failures=True), [good])
            self.assertEqual(len(seen), 1)


if __name__ == "__main__":
    unittest.main()
