import hashlib,json,tempfile,time,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit,_validate,managed_runtime_tick
from bridge_telegram_decision_gateway import TelegramDecisionGateway
from bridge_agentic_telegram_transport import make_reply_router

class ManagedRenewalTests(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name)
  self.manifest=self.root/"manifest.json"
  self.data={"schema_version":1,"objectives":[{"id":"o","title":"Fixture","root":str(self.root),"tasks":[{"id":"t","path":"x","sha256":hashlib.sha256(b"x").hexdigest()}]}]}
  self.manifest.write_text(json.dumps(self.data));self.manifest.chmod(0o600)
  (self.root/"x").write_bytes(b"x")
  self.e=GoalEngine(self.root/"bridge_goals.db");_admit(self.e,_validate(self.data))
  self.e.graph.mark_status("o","t","WAITING_APPROVAL")
  self.g=TelegramDecisionGateway(self.e)
  self.did=self.g.journal.record_pending("o",checkpoint_hash=self.e.current_checkpoint_hash("o"),
    situation="Approval",choices=[{"id":"a","label":"Approve","action":"approve_task","required_capability":"read_file"}],
    recommended_id="a",affected_task_ids=["t"],delivery_factory=lambda d:"Decision ID: "+d)
  self.sent=[]
  self.assertEqual(self.g.outbox.deliver(self.did,"choices",lambda _:{"ok":True,"bot_id":123,"chat_id":42,"message_id":99}),"SENT")
  with closing(self.g.outbox._connect()) as c,c:c.execute("UPDATE decision_outbox SET next_at=? WHERE decision_id=?",(time.time()-1801,self.did))
  self.route=make_reply_router(self.root,123,42,42,env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(self.manifest)})
 def send(self,text):
  self.sent.append(text);return {"ok":True,"bot_id":123,"chat_id":42,"message_id":100}
 def tick(self):
  return managed_runtime_tick(self.root,enabled=True,manifest_path=self.manifest,min_interval_sec=0,send_fn=self.send)
 def callback(self,did,mid):
  return {"callback_query":{"id":"fixture","data":f"agd:{did}:1","from":{"id":42,"is_bot":False},"message":{"message_id":mid,"chat":{"id":42,"type":"private"},"from":{"id":123}}}}
 def test_runtime_renews_and_resumes_actual_file_verification(self):
  result=self.tick()
  new=result["renewed_decisions"][0]["new"]
  self.assertEqual(self.g.outbox.get(new,"choices")["status"],"SENT")
  self.assertEqual(self.g.journal.get(self.did)["status"],"EXPIRED")
  self.assertTrue(self.route(self.callback(self.did,99)))
  self.assertEqual(self.e.graph.get_task("o","t").status,"WAITING_APPROVAL")
  self.assertTrue(self.route(self.callback(new,100)))
  self.assertEqual(self.g.journal.get(new)["status"],"RESOLVED")
  self.tick()
  self.assertEqual(self.e.graph.get_task("o","t").status,"VERIFIED")
  self.assertEqual(self.e.graph.get_task("o","t").attempts,1)
  self.tick();self.assertEqual(self.e.graph.get_task("o","t").attempts,1)
  self.assertEqual(len(self.sent),1)
 def test_revocation_before_dispatch_fails_closed(self):
  self.e.graph.mark_status("o","t","READY")
  def revoke(*args,**kwargs):
   self.manifest.unlink()
   with self.assertRaises(PermissionError):kwargs["executor"](self.e.graph.get_task("o","t"))
   return {}
  with patch("bridge_telegram_decision_gateway.agentic_runtime_tick",side_effect=revoke):
   self.tick()
