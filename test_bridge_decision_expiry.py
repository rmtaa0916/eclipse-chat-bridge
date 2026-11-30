import tempfile,unittest,time
from pathlib import Path
from contextlib import closing
from bridge_goal_engine import GoalEngine
from bridge_decision_journal import DecisionJournal
from bridge_decision_outbox import DecisionOutbox
class ExpiryTests(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
  self.e=GoalEngine(Path(td.name)/"goals.db");self.e.create_objective("o","Expiry")
  self.e.add_milestone("o","t","Task");self.e.graph.mark_status("o","t","WAITING_APPROVAL")
  self.j=DecisionJournal(self.e.db_path);self.b=DecisionOutbox(self.e.db_path)
  self.cp=self.e.current_checkpoint_hash("o")
  self.did=self.j.record_pending("o",checkpoint_hash=self.cp,situation="Approval",
     choices=[{"id":"approve","label":"Approve","action":"approve_task"}],
     recommended_id="approve",affected_task_ids=["t"],delivery_factory=lambda did:"Decision ID: "+did)
  self.send(self.did,99)
 def send(self,did,mid):
  self.assertEqual(self.b.deliver(did,"choices",lambda _:{"ok":True,"bot_id":1,"chat_id":2,"message_id":mid}),"SENT")
  with closing(self.b._connect()) as c,c:c.execute("UPDATE decision_outbox SET next_at=? WHERE decision_id=?",(time.time()-1801,did))
 def renew(self,allowed=frozenset({"o"})):
  return self.j.renew_expired(live_checkpoint=lambda oid,c:self.e.current_checkpoint_hash(oid,conn=c),allowed_objectives=allowed)
 def test_expired_receipt_replaced_once_old_choice_rejected(self):
  self.assertEqual(self.renew(frozenset()),[])
  new=self.renew()[0]["new"]
  self.assertEqual(self.j.get(self.did)["status"],"EXPIRED")
  self.assertEqual(self.b.get(self.did,"choices")["telegram_message_id"],99)
  self.assertEqual(self.renew(),[])
  self.assertFalse(self.j.resolve(self.did,selected_choice_id="approve",current_checkpoint_hash=self.cp)["accepted"])
  self.assertIn(new,self.b.get(new,"choices")["message"])
  self.send(new,100);new2=self.renew()[0]["new"];self.send(new2,101)
  self.assertEqual(self.renew()[0]["status"],"RECOVERY_EXHAUSTED");self.assertEqual(self.renew(),[])
  self.assertEqual(self.j.get(new2)["status"],"RECOVERY_EXHAUSTED")
 def test_drift_never_renews_stale_menu(self):
  self.e.add_milestone("o","independent","Other")
  self.assertEqual(self.renew()[0]["status"],"STALE_REJECTED")
  self.assertEqual(self.renew(),[])
 def test_uncertain_delivery_not_renewed(self):
  with closing(self.b._connect()) as c,c:c.execute("UPDATE decision_outbox SET status='UNCERTAIN' WHERE decision_id=?",(self.did,))
  self.assertEqual(self.renew(),[])
