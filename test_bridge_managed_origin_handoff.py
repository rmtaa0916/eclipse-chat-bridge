import hashlib,json,tempfile,unittest
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit,_validate,managed_runtime_tick
from bridge_telegram_decision_gateway import TelegramDecisionGateway
from bridge_agentic_telegram_transport import make_reply_router
class OriginHandoff(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name)
  self.manifest=self.root/"manifest.json";self.response=self.root/"response.json"
  self.origin="11111111-1111-4111-8111-111111111111"
  tasks=[{"id":n,"path":n,"sha256":hashlib.sha256(n.encode()).hexdigest()} for n in ("gate","free")]
  self.data={"schema_version":1,"objectives":[{"id":"o","title":"Origin fixture","root":str(self.root),"origin_conv_uuid":self.origin,"tasks":tasks}]}
  self.write(self.manifest,self.data)
  for n in ("gate","free"):(self.root/n).write_bytes(n.encode())
  self.e=GoalEngine(self.root/"bridge_goals.db");_admit(self.e,_validate(self.data))
  for n in ("gate","free"):self.e.graph.mark_status("o",n,"WAITING_APPROVAL")
  self.g=TelegramDecisionGateway(self.e)
  self.cp=self.e.current_checkpoint_hash("o")
  self.did=self.g.journal.record_waiting_ai("o",checkpoint_hash=self.cp,context_packet={"objective_id":"o","checkpoint_hash":self.cp,"origin_conv_uuid":self.origin,"affected_task_ids":["gate"],"task_id":"gate"})
  self.raw={"choices":[{"id":"a","label":"Verify gate file","action":"approve_task","required_capability":"read_file"}]}
  self.envelope={"schema_version":1,"objective_id":"o","decision_id":self.did,"checkpoint_hash":self.cp,"origin_conv_uuid":self.origin,"response":self.raw}
  self.sent=[]
 def write(self,path,data):
  path.write_text(json.dumps(data));path.chmod(0o600)
 def send(self,text):
  self.sent.append(text);return {"ok":True,"bot_id":123,"chat_id":42,"message_id":100+len(self.sent)}
 def tick(self):
  return managed_runtime_tick(self.root,enabled=True,manifest_path=self.manifest,response_path=self.response,min_interval_sec=0,send_fn=self.send)
 def test_wrong_session_checkpoint_and_decision_rejected_then_valid_envelope(self):
  for k,v in [("origin_conv_uuid","22222222-2222-4222-8222-222222222222"),("checkpoint_hash","wrong"),("decision_id","wrong"),("objective_id","wrong")]:
   self.write(self.response,dict(self.envelope,**{k:v}));self.tick()
   self.assertEqual(self.g.journal.get(self.did)["status"],"WAITING_AI_SESSION")
   self.assertEqual(self.sent,[])
  self.write(self.response,self.envelope);self.tick()
  self.assertEqual(self.g.journal.get(self.did)["status"],"PENDING")
  self.assertEqual(len(self.sent),1)
  self.tick();self.assertEqual(len(self.sent),1)
  route=make_reply_router(self.root,123,42,42,env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(self.manifest)})
  callback={"callback_query":{"id":"test","data":f"agd:{self.did}:1","from":{"id":42,"is_bot":False},"message":{"message_id":101,"chat":{"id":42,"type":"private"},"from":{"id":123}}}}
  self.assertTrue(route(callback));self.tick()
  self.assertEqual(self.e.graph.get_task("o","gate").status,"VERIFIED")
  self.assertEqual(self.e.graph.get_task("o","free").status,"WAITING_APPROVAL")
  self.assertEqual(self.e.graph.get_task("o","gate").attempts,1)
 def test_modify_cannot_mutate_task_outside_decision(self):
  self.write(self.response,self.envelope);self.tick()
  res=self.g.handle_telegram_reply(sender_id=42,allowed_senders={42},decision_id=self.did,reply_text="Modify instructions: defer free",current_checkpoint_hash=self.cp)
  self.assertTrue(res["accepted"])
  self.assertIn("task_outside_decision_scope",res["instruction_result"]["rejected"])
  self.assertEqual(self.e.graph.get_task("o","free").status,"WAITING_APPROVAL")

 def test_receipt_bound_empty_scope_does_not_authorize_task_mutation(self):
  did=self.g.journal.record_pending("o",checkpoint_hash=self.cp,situation="Objective review",
      choices=[{"id":"modify_instructions","label":"Modify instructions","action":"modify_instructions"}],
      recommended_id="modify_instructions")
  res=self.g.handle_telegram_reply(sender_id=42,allowed_senders={42},decision_id=did,
      reply_text="Modify instructions: defer free",current_checkpoint_hash=self.cp,authorize=lambda c,r:True)
  self.assertTrue(res["accepted"])
  self.assertIn("task_outside_decision_scope",res["instruction_result"]["rejected"])
  self.assertEqual(self.e.graph.get_task("o","free").status,"WAITING_APPROVAL")
