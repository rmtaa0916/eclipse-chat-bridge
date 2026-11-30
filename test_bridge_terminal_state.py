import tempfile,unittest
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway
class TerminalState(unittest.TestCase):
 def test_stopped_objective_not_overwritten_by_completion(self):
  with tempfile.TemporaryDirectory() as d:
   e=GoalEngine(Path(d)/"goals.db")
   e.create_objective("o","Test")
   e.add_milestone("o","t","Task")
   e.graph.mark_status("o","t","VERIFIED",receipt={"ok":True})
   e._set_objective_status("o","STOPPED")
   self.assertIsNone(e._evaluate_completion("o"))
   e._set_objective_status("o","FAILED",active_only=True)
   self.assertEqual(e.get_objective("o")["status"],"STOPPED")
 def test_delayed_stop_cannot_rewrite_verified_objective(self):
  with tempfile.TemporaryDirectory() as d:
   e=GoalEngine(Path(d)/"goals.db")
   e.create_objective("o","Test")
   g=TelegramDecisionGateway(e)
   cp=e.current_checkpoint_hash("o")
   did=g.journal.record_pending("o",checkpoint_hash=cp,situation="Stop?",choices=[{"id":"stop","label":"Stop","action":"stop_objective"}],recommended_id="stop")
   self.assertTrue(g.handle_telegram_reply(sender_id=1,allowed_senders={1},decision_id=did,reply_text="1",current_checkpoint_hash=cp)["accepted"])
   e._set_objective_status("o","VERIFIED")
   g.apply_resolved_decision("o",did,"stop")
   self.assertEqual(e.get_objective("o")["status"],"VERIFIED")
