"""Transactional approval regression tests (Phase 5 A4)."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest

from bridge_capability_registry import CapabilityRegistry, CapabilitySpec
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway


class AtomicApprovalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "approval.db"
        self.engine = GoalEngine(self.db)
        self.engine.create_objective("o", "Approval integrity")
        self.registry = CapabilityRegistry(load_defaults=False)
        self.registry.register(CapabilitySpec("test_read", lane="read_only",
                                              requires_approval=True))
        self.registry.register(CapabilitySpec("other_read", lane="read_only",
                                              requires_approval=True))
        self.gateway = TelegramDecisionGateway(self.engine, registry=self.registry)

    def task(self, tid, cap="test_read"):
        self.engine.add_milestone("o", tid, tid, lane="read_only",
                                  payload={"action": "verify_file", "capability": cap,
                                           "path": "fixture.txt"})
        self.engine.graph.mark_status("o", tid, "WAITING_APPROVAL")

    def decision(self, affected):
        cp = self.engine.current_checkpoint_hash("o")
        did = self.gateway.journal.record_pending(
            "o", checkpoint_hash=cp, situation="Review fixture",
            choices=[{"id": "approve", "label": "Approve",
                      "action": "approve_task", "required_capability": "test_read"}],
            recommended_id="approve", affected_task_ids=affected)
        result = self.gateway.handle_telegram_reply(
            sender_id="owner", allowed_senders={"owner"}, decision_id=did,
            reply_text="1", current_checkpoint_hash=cp)
        self.assertTrue(result["accepted"])
        return did

    def test_payload_mutation_invalidates_checkpoint(self):
        self.task("a")
        did = self.decision(["a"])
        with sqlite3.connect(self.db) as conn:
            payload = {"action": "verify_file", "capability": "test_read",
                       "path": "different-fixture.txt"}
            conn.execute("UPDATE task_nodes SET payload_json=? WHERE objective_id=? AND task_id=?",
                         (json.dumps(payload), "o", "a"))
        result = self.gateway.apply_resolved_decision("o", did, "approve")
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "checkpoint_drifted")
        self.assertEqual(self.engine.graph.get_task("o", "a").status, "WAITING_APPROVAL")

    def test_one_invalid_target_prevents_partial_approval(self):
        self.task("a")
        self.task("z", "other_read")
        did = self.decision(["a", "z"])
        result = self.gateway.apply_resolved_decision("o", did, "approve")
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "capability_not_approved")
        for tid in ("a", "z"):
            task = self.engine.graph.get_task("o", tid)
            self.assertEqual(task.status, "WAITING_APPROVAL")
            self.assertIsNone(task.result_receipt)

    def test_concurrent_duplicate_approval_applies_once(self):
        self.task("a")
        did = self.decision(["a"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda _: self.gateway.apply_resolved_decision("o", did, "approve"),
                range(2)))
        self.assertEqual(sum(bool(r["applied"]) for r in results), 1)
        replay=next(r for r in results if not r["applied"])
        self.assertEqual(replay["reason"],"already_applied")
        self.assertEqual(replay["application_receipt"],next(r for r in results if r["applied"]))
        task = self.engine.graph.get_task("o", "a")
        self.assertEqual(task.status, "READY")
        self.assertEqual(task.result_receipt["approved_by_decision"], did)


if __name__ == "__main__":
    unittest.main()
