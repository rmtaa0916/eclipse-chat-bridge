"""Durability and deduplication tests for agentic Telegram delivery."""
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway


class DecisionOutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name)/"goals.db"
        self.engine = GoalEngine(self.db)
        self.engine.create_objective("o", "Outbox fixture")
        self.ai_calls = 0
        self.gateway = self.reopen()

    def generate(self, _packet):
        self.ai_calls += 1
        return {"choices": [{"id": "inspect", "label": "Inspect", "action": "inspect_evidence"}]}

    def reopen(self):
        return TelegramDecisionGateway(GoalEngine(self.db), ai_generator=self.generate)

    def propose(self, sender, event="event-1"):
        return self.gateway.present_decision({"objective_id": "o"}, send_fn=sender,
                                             source_event_id=event)

    def test_known_failure_recovers_after_restart_without_new_decision(self):
        messages = []
        p = self.propose(lambda msg: messages.append(msg) or False)
        self.assertEqual(p["delivery_status"], "RETRY")
        did = p["decision_id"]
        self.gateway = self.reopen()
        replay = self.propose(lambda msg: messages.append(msg) or True)
        self.assertEqual(replay["decision_id"], did)
        self.assertEqual(self.ai_calls, 1)
        self.assertEqual(len(messages), 1)
        due = self.gateway.outbox.get(did, "choices")["next_at"]
        result = self.gateway.outbox.retry_due(lambda msg: messages.append(msg) or True, now=due)
        self.assertEqual(result[0]["status"], "SENT")
        self.assertEqual(messages[0], messages[1])
        self.assertEqual(self.gateway.outbox.retry_due(lambda _: self.fail("duplicate"), now=due+999), [])

    def test_unknown_and_expired_send_never_blindly_replay(self):
        p = self.propose(lambda _: None)
        self.assertEqual(p["delivery_status"], "UNCERTAIN")
        self.assertEqual(self.gateway.outbox.retry_due(lambda _: self.fail("ambiguous resend"),
                                                      now=time.time()+1000), [])
        q = self.propose(lambda _: False, event="event-2")
        with sqlite3.connect(self.db) as conn:
            conn.execute("UPDATE decision_outbox SET status='SENDING',lease_until=? WHERE decision_id=?",
                         (time.time()-1, q["decision_id"]))
        self.gateway = self.reopen()
        result = self.gateway.outbox.retry_due(lambda _: self.fail("expired lease resent"))
        self.assertEqual(result[0]["status"], "UNCERTAIN")

    def test_stale_pending_message_cancelled_before_retry(self):
        p = self.propose(lambda _: False)
        self.engine.add_milestone("o", "new", "Changed checkpoint")
        due = self.gateway.outbox.get(p["decision_id"], "choices")["next_at"]
        result = self.gateway.outbox.retry_due(lambda _: self.fail("stale message sent"),
                                              now=due, checkpoint_current=self.gateway._checkpoint_current)
        self.assertEqual(result[0]["status"], "CANCELLED")

    def test_retry_budget_bounded(self):
        p = self.propose(lambda _: False)
        did = p["decision_id"]
        for _ in range(3):
            due = self.gateway.outbox.get(did, "choices")["next_at"]
            self.gateway.outbox.retry_due(lambda _: False, now=due)
        row = self.gateway.outbox.get(did, "choices")
        self.assertEqual((row["status"], row["attempts"]), ("EXHAUSTED", 4))
        self.assertEqual(self.gateway.outbox.retry_due(lambda _: self.fail("unbounded retry"),
                                                      now=row["next_at"]+1000), [])

    def test_journal_and_outbox_rollback_together(self):
        def fail(_):
            raise RuntimeError("formatting failure")
        with self.assertRaises(RuntimeError):
            self.gateway.journal.record_pending(
                "o", checkpoint_hash=self.engine.current_checkpoint_hash("o"),
                situation="test", choices=[], recommended_id="", decision_id="fixture",
                delivery_factory=fail)
        self.assertIsNone(self.gateway.journal.get("fixture"))
        self.assertIsNone(self.gateway.outbox.get("fixture", "choices"))


if __name__ == "__main__":
    unittest.main()
