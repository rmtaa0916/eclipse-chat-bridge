import tempfile,unittest
from pathlib import Path
from contextlib import closing
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway,agentic_runtime_tick
class ApprovalReceiptTests(unittest.TestCase):
 def fixture(self,root):
  e=GoalEngine(root/"bridge_goals.db");e.create_objective("o","Receipt")
  e.add_milestone("o","gate","Gate",lane="read_only");e.graph.mark_status("o","gate","WAITING_APPROVAL")
  g=TelegramDecisionGateway(e);cp=e.current_checkpoint_hash("o")
  did=g.journal.record_pending("o",checkpoint_hash=cp,situation="Approval",
      choices=[{"id":"a","label":"Approve","action":"approve_task"}],recommended_id="a",affected_task_ids=["gate"])
  self.assertTrue(g.handle_telegram_reply(sender_id=1,allowed_senders={1},decision_id=did,reply_text="1",current_checkpoint_hash=cp)["accepted"])
  return e,g,did
 def test_application_receipt_survives_restart_and_checkpoint_drift(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);e,g,did=self.fixture(root)
   first=g.apply_resolved_decision("o",did,"a");self.assertTrue(first["applied"])
   self.assertIn(e.graph.get_task("o","gate").status,{"READY","APPROVED"})
   restarted=TelegramDecisionGateway(GoalEngine(root/"bridge_goals.db"))
   replay=restarted.apply_resolved_decision("o",did,"a")
   self.assertFalse(replay["applied"])
   self.assertEqual(replay["reason"],"already_applied")
   self.assertEqual(replay["application_receipt"],first)
   with closing(e._connect()) as c:
    self.assertEqual(c.execute("SELECT COUNT(*) FROM decision_application_receipts").fetchone()[0],1)
   seen=[]
   for _ in range(2):agentic_runtime_tick(root,enabled=True,min_interval_sec=0,executor=lambda n:seen.append(n.task_id) or {"ok":True},send_fn=lambda _:False,allowed_objectives=frozenset({"o"}))
   self.assertEqual(seen,["gate"])
 def test_drift_marks_approval_stale_for_context_recovery(self):
  with tempfile.TemporaryDirectory() as d:
   e,g,did=self.fixture(Path(d));e.add_milestone("o","free","Independent")
   r=g.apply_resolved_decision("o",did,"a")
   self.assertEqual(r["reason"],"checkpoint_drifted")
   self.assertEqual(g.journal.get(did)["status"],"STALE_REJECTED")
   self.assertEqual(e.graph.get_task("o","gate").status,"WAITING_APPROVAL")
