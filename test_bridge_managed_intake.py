"""Managed intake, fail-closed scope and interrupted-capability regression."""
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from bridge_goal_engine import GoalEngine
from bridge_managed_intake import managed_runtime_tick
from bridge_event_bus import EventBus
from bridge_worker_pool import AgenticWorkerPool


class ManagedIntakeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scope = self.root / "scope"
        self.scope.mkdir()
        (self.scope / "file").write_bytes(b"fixture")
        self.manifest = self.root / "manifest.json"
        self.plan = {"schema_version": 1, "objectives": [
            {"id": "test", "title": "File acceptance", "root": str(self.scope),
             "tasks": [{"id": "hash", "path": "file",
                        "sha256": hashlib.sha256(b"fixture").hexdigest()}]}]}
        self.write_manifest()

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.plan))
        self.manifest.chmod(0o600)

    def tick(self):
        return managed_runtime_tick(self.root, enabled=True, manifest_path=self.manifest,
                                    min_interval_sec=0, send_fn=lambda _: True)

    def test_atomic_intake_verified_and_restart_no_replay(self):
        result = self.tick()
        self.assertEqual(result["manifest_accepted"], ["test"])
        eng = GoalEngine(self.root/"bridge_goals.db")
        self.assertEqual(eng.get_objective("test")["status"], "VERIFIED")
        first = eng.graph.get_task("test", "hash")
        self.assertEqual(first.attempts, 1)
        self.tick()
        self.assertEqual(eng.graph.get_task("test", "hash").attempts, 1)

    def test_no_manifest_no_dispatch_and_insecure_manifest_rejected(self):
        self.assertEqual(managed_runtime_tick(self.root, enabled=False), {"enabled": False})
        self.manifest.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.tick()
        self.assertFalse((self.root/"bridge_goals.db").exists())

    def test_invalid_plan_does_not_partially_intake(self):
        self.plan["objectives"][0]["tasks"].append({"id": "escape", "path": "../outside", "sha256": "0"*64})
        self.write_manifest()
        with self.assertRaises(ValueError):
            self.tick()
        self.assertFalse((self.root/"bridge_goals.db").exists())

    def test_existing_untrusted_objective_cannot_acquire_manifest_scope(self):
        eng = GoalEngine(self.root/"bridge_goals.db")
        eng.create_objective("test","File acceptance")
        eng.add_milestone("test","hash","hash",lane="read_only",payload={"action":"noop"})
        result = self.tick()
        self.assertEqual(result["manifest_rejected"], ["test"])
        self.assertEqual(eng.graph.get_task("test","hash").attempts,0)

    def test_unlisted_objective_and_event_do_not_execute(self):
        eng = GoalEngine(self.root/"bridge_goals.db")
        eng.create_objective("other","Unlisted")
        eng.add_milestone("other","noop","noop",payload={"action":"noop"})
        bus = EventBus(eng.db_path)
        bus.publish("decision.required", {"reason":"fixture"}, objective_id="other")
        self.tick()
        self.assertEqual(eng.graph.get_task("other","noop").attempts,0)
        self.assertEqual(bus.list_events(objective_id="other")[0]["status"],"PENDING")

    def test_mutated_manifest_does_not_reauthorize_existing_objective(self):
        self.tick()
        self.plan["objectives"][0]["tasks"][0]["path"] = "other-file"
        self.write_manifest()
        self.assertEqual(self.tick()["manifest_rejected"],["test"])

    def test_expired_mutating_capability_cannot_self_declare_safe_retry(self):
        eng = GoalEngine(self.root/"other.db")
        eng.create_objective("o","Recovery")
        for tid, cap, lane in (("mut","git_push","delivery"),("read","read_file","read_only")):
            eng.add_milestone("o",tid,tid,lane=lane,payload={"capability":cap,"idempotent":True})
            n = eng.graph.claim_specific_task("o",tid,lease_ttl=0.05)
            self.assertIsNotNone(n)
        with sqlite3.connect(eng.db_path) as conn:
            conn.execute("UPDATE task_nodes SET lease_expires_at=?", (time.time()-1,))
        n = eng.graph.get_task("o","mut")
        self.assertFalse(eng.graph.renew_lease("o","mut",worker_id=n.worker_id,attempt_id=n.attempt_id))
        self.assertFalse(eng.graph.verify_ownership("o","mut",worker_id=n.worker_id,attempt_id=n.attempt_id))
        AgenticWorkerPool(eng).reconcile_expired_leases("o")
        self.assertEqual(eng.graph.get_task("o","mut").status,"BLOCKED")
        self.assertEqual(eng.graph.get_task("o","read").status,"READY")


if __name__ == "__main__":
    unittest.main()
