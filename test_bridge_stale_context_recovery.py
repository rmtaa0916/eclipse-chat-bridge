import tempfile,unittest
from pathlib import Path
from contextlib import closing
from bridge_goal_engine import GoalEngine
from bridge_decision_journal import DecisionJournal
from bridge_decision_outbox import DecisionOutbox
from bridge_telegram_decision_gateway import agentic_runtime_tick

class StaleContextTests(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name)
  self.e=GoalEngine(self.root/"bridge_goals.db");self.e.create_objective("o","Fixture")
  self.e.add_milestone("o","gate","Gate",lane="read_only")
  self.e.graph.mark_status("o","gate","WAITING_APPROVAL")
  self.origin="11111111-1111-4111-8111-111111111111"
  self.e.store.put_memory("o","objective","origin_conv_uuid",self.origin)
  self.j=DecisionJournal(self.e.db_path);self.b=DecisionOutbox(self.e.db_path)
  self.cp=self.e.current_checkpoint_hash("o")
  self.did=self.j.record_waiting_ai("o",checkpoint_hash=self.cp,context_packet={
   "objective_id":"o","checkpoint_hash":self.cp,"origin_conv_uuid":self.origin,
   "affected_task_ids":["gate"],"evidence":{"stale":True}})
  self.e.add_milestone("o","free","Independent",lane="read_only")
 def refresh(self,allowed=frozenset({"o"})):
  return self.j.refresh_stale_context(live_checkpoint=lambda oid,c:self.e.current_checkpoint_hash(oid,conn=c),allowed_objectives=allowed)
 def test_fresh_binding_does_not_reuse_old_response(self):
  self.assertEqual(self.refresh(frozenset()),[])
  r=self.refresh()[0];new=r["new"]
  self.assertEqual(self.j.get(self.did)["status"],"STALE_REJECTED")
  w=self.j.list_waiting_ai()[0]
  self.assertEqual(w["decision_id"],new)
  self.assertEqual(w["context_packet"]["origin_conv_uuid"],self.origin)
  self.assertEqual(w["checkpoint_hash"],self.e.current_checkpoint_hash("o"))
  self.assertNotIn("evidence",w["context_packet"])
  self.assertEqual(self.j.get(new)["choices"],[])
  self.assertEqual(self.refresh(),[])
 def test_uncertain_send_remains_unreplayed(self):
  with closing(self.b._connect()) as c,c:
   DecisionOutbox.enqueue(c,self.did,"waiting","old")
   c.execute("UPDATE decision_outbox SET status='UNCERTAIN' WHERE decision_id=?",(self.did,))
  self.assertEqual(self.refresh(),[])
 def test_tick_reissues_after_independent_work(self):
  seen=[]
  result=agentic_runtime_tick(self.root,enabled=True,min_interval_sec=0,
   executor=lambda n:seen.append(n.task_id) or {"ok":True},
   send_fn=lambda _:False,allowed_objectives=frozenset({"o"}))
  self.assertEqual(seen,["free"])
  self.assertEqual(result["refreshed_contexts"][0]["status"],"WAITING_AI_SESSION")
  self.assertEqual(result["snapshot"]["waiting_ai_decisions"],1)
  self.assertEqual(self.e.graph.get_task("o","gate").status,"WAITING_APPROVAL")
