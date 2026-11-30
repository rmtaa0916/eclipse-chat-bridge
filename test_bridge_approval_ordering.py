import tempfile,unittest
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway,agentic_runtime_tick
from bridge_event_bus import EventBus
class ApprovalOrdering(unittest.TestCase):
 def test_resolution_precedes_independent_worker(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);e=GoalEngine(root/"bridge_goals.db");e.create_objective("o","Ordering")
   e.add_milestone("o","gate","Gate",lane="read_only")
   e.graph.mark_status("o","gate","WAITING_APPROVAL")
   e.add_milestone("o","free","Free",lane="read_only")
   g=TelegramDecisionGateway(e);cp=e.current_checkpoint_hash("o")
   did=g.journal.record_pending("o",checkpoint_hash=cp,situation="Approve",choices=[{"id":"a","label":"Approve","action":"approve_task"}],recommended_id="a",affected_task_ids=["gate"])
   self.assertTrue(g.handle_telegram_reply(sender_id=1,allowed_senders={1},decision_id=did,reply_text="1",current_checkpoint_hash=cp)["accepted"])
   seen=[]
   agentic_runtime_tick(root,enabled=True,min_interval_sec=0,executor=lambda n:seen.append(n.task_id) or {"ok":True},send_fn=lambda _:False,allowed_objectives=frozenset({"o"}))
   self.assertEqual(set(seen),{"gate","free"})
   self.assertEqual(e.graph.get_task("o","gate").status,"VERIFIED")
 def test_topic_filter_preserves_other_events(self):
  with tempfile.TemporaryDirectory() as d:
   b=EventBus(Path(d)/"db");seen=[]
   for t in ("task.failed","decision.resolved"):b.subscribe(t,lambda ev:seen.append(ev["topic"]));b.publish(t,{})
   b.dispatch_pending(only_topics={"decision.resolved"})
   self.assertEqual(seen,["decision.resolved"])
   b.dispatch_pending();self.assertEqual(seen,["decision.resolved","task.failed"])

 def test_bounded_prepass_does_not_dispatch_between_decisions(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);e=GoalEngine(root/"bridge_goals.db");e.create_objective("o","Ordering")
   e.add_milestone("o","gate","Gate",lane="read_only");e.graph.mark_status("o","gate","WAITING_APPROVAL")
   e.add_milestone("o","free","Free",lane="read_only")
   g=TelegramDecisionGateway(e);cp=e.current_checkpoint_hash("o")
   for action in ["request_approval"]*3+["approve_task"]:
    did=g.journal.record_pending("o",checkpoint_hash=cp,situation="Review",choices=[{"id":"a","label":"Choose","action":action}],recommended_id="a",affected_task_ids=["gate"])
    self.assertTrue(g.handle_telegram_reply(sender_id=1,allowed_senders={1},decision_id=did,reply_text="1",current_checkpoint_hash=cp)["accepted"])
   seen=[]
   def tick():
    return agentic_runtime_tick(root,enabled=True,min_interval_sec=0,executor=lambda n:seen.append(n.task_id) or {"ok":True},send_fn=lambda _:False,allowed_objectives=frozenset({"o"}))
   tick();self.assertEqual(seen,[])
   tick();self.assertEqual(set(seen),{"gate","free"})
   self.assertEqual(e.graph.get_task("o","gate").status,"VERIFIED")
