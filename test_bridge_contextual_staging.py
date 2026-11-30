import hashlib,json,tempfile,time,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
import bridge_contextual_staging as staging
import bridge_managed_intake as intake
from bridge_agentic_telegram_transport import make_reply_router
from bridge_live_staging import _write_new
from bridge_managed_intake import _admit,_validate,managed_runtime_tick
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway
from bridge_contextual_staging import (OBJECTIVE,TITLE,MARKER,FIXTURES,digest,arm,
    contextual_staging_tick,make_contextual_router,contextual_candidate)

class ContextualStagingTests(unittest.TestCase):
 def setUp(self):
  temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
  self.stage=self.root/"phase5-contextual-acceptance-20261130";self.stage.mkdir(mode=0o700)
  fixture=self.stage/"fixture";fixture.mkdir(mode=0o700)
  self.origin="11111111-1111-4111-8111-111111111111"
  tasks=[]
  for k,(name,content) in FIXTURES.items():
   _write_new(fixture/name,content);tasks.append({"id":k,"path":name,"sha256":hashlib.sha256(content).hexdigest()})
  manifest={"schema_version":1,"objectives":[{"id":OBJECTIVE,"title":TITLE,"root":str(fixture),"origin_conv_uuid":self.origin,"tasks":tasks}]}
  self.write("manifest.json",manifest)
  self.e=GoalEngine(self.stage/"bridge_goals.db");_admit(self.e,_validate(manifest))
  self.e.graph.mark_status(OBJECTIVE,"gate","WAITING_APPROVAL")
  managed_runtime_tick(self.stage,enabled=True,manifest_path=self.stage/"manifest.json",send_fn=lambda _:False,min_interval_sec=0)
  self.g=TelegramDecisionGateway(self.e);self.cp=self.e.current_checkpoint_hash(OBJECTIVE)
  prop=self.g.present_decision({"objective_id":OBJECTIVE,"task_id":"gate","affected_task_ids":["gate"],"objective_title":TITLE},source_event_id="test")
  self.did=prop["decision_id"]
  scope={"schema_version":1,"purpose":"isolated_read_only_contextual_acceptance","objective_id":OBJECTIVE,"origin_conv_uuid":self.origin,
    "decision_id":self.did,"checkpoint_hash":self.cp,"candidate":"a"*40,"expires_at":time.time()+120,"manifest_sha256":digest(manifest)}
  self.write("owner-scope.json",scope)
  response={"choices":[{"id":"approve_gate","label":"Verify gated.txt","action":"approve_task","required_capability":"read_file"},
    {"id":"stop","label":"Stop","action":"stop_objective"},{"id":"modify_instructions","label":"Modify instructions","action":"modify_instructions"}],
    "recommended_id":"approve_gate"}
  self.write("origin-response.json",{"schema_version":1,"objective_id":OBJECTIVE,"origin_conv_uuid":self.origin,"decision_id":self.did,"checkpoint_hash":self.cp,"response":response})
  managed_runtime_tick(self.stage,enabled=True,manifest_path=self.stage/"manifest.json",response_path=self.stage/"origin-response.json",send_fn=lambda _:False,min_interval_sec=0)
  # Reconcile known-unsent backoff only in fixture; actual runtime respects next_at.
  with closing(self.e._connect()) as c,c:c.execute("UPDATE decision_outbox SET next_at=0 WHERE decision_id=? AND stage='choices'",(self.did,))
  self.sent=[];self.acks=[]
  self.route=make_contextual_router(self.root,123,42,42,ack=lambda i,r:self.acks.append(r))
 def write(self,name,data):
  _write_new(self.stage/name,json.dumps(data,sort_keys=True).encode())
 def tick(self):
  def send(text):
   self.sent.append(text);return {"ok":True,"bot_id":123,"chat_id":42,"message_id":101}
  return contextual_staging_tick(self.root,send_fn=send,min_interval_sec=0)
 def button(self,n=1,user=42,mid=101):
  return {"callback_query":{"id":"test","data":f"cstg:{self.did}:{n}","from":{"id":user,"is_bot":False},
   "message":{"message_id":mid,"chat":{"id":42,"type":"private"},"from":{"id":123},"text":self.sent[-1]}}}
 def test_scope_arm_delivery_and_auto_continue(self):
  self.assertEqual(self.tick(),{"active":False});self.assertTrue(arm(self.root,self.stage.name)["armed"])
  self.assertEqual(self.tick()["delivery"],"SENT");self.assertTrue(self.sent[0].startswith(MARKER))
  self.assertTrue(self.route(self.button(user=7)));self.assertEqual(self.acks[-1],"rejected")
  self.assertTrue(self.route(self.button(mid=99)));self.assertEqual(self.acks[-1],"rejected")
  self.assertTrue(self.route(self.button()));self.assertEqual(self.acks[-1],"accepted")
  self.assertEqual(self.tick()["gate"],"VERIFIED")
  self.assertEqual(self.tick()["attempts"],1);self.assertEqual(len(self.sent),1)
  self.assertTrue(self.route(self.button()));self.assertEqual(self.tick()["attempts"],1)
 def test_modify_stays_inside_gate_scope(self):
  arm(self.root,self.stage.name);self.tick()
  self.assertTrue(self.route(self.button(3)));self.assertEqual(self.acks[-1],"modify_text_required")
  m=self.button(3)["callback_query"]["message"]
  update={"message":{"text":"Modify instructions: defer free","from":{"id":42},"chat":{"id":42,"type":"private"},"reply_to_message":m}}
  self.assertTrue(contextual_candidate(update));self.assertTrue(self.route(update))
  self.assertEqual(self.tick()["gate"],"WAITING_APPROVAL")
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"free").status,"VERIFIED")
 def test_scope_revocation_blocks_delivery(self):
  arm(self.root,self.stage.name);(self.stage/"owner-scope.json").unlink()
  self.assertEqual(self.tick()["blocked"],"scope_invalid_or_expired");self.assertEqual(self.sent,[])

 def test_revoked_after_active_before_reply_transaction(self):
  arm(self.root,self.stage.name);self.tick()
  def revoked(*args,**kwargs):
   (self.stage/"owner-scope.json").unlink()
   return make_reply_router(*args,**kwargs)
  with patch.object(staging,"make_reply_router",side_effect=revoked):
   self.assertTrue(self.route(self.button()))
  self.assertEqual(self.acks[-1],"rejected")
  self.assertEqual(self.g.journal.get(self.did)["status"],"PENDING")
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"gate").attempts,0)
 def test_revoked_after_active_before_managed_tick(self):
  arm(self.root,self.stage.name);self.tick();self.assertTrue(self.route(self.button()))
  def revoked(*args,**kwargs):
   (self.root/"contextual_staging.json").unlink()
   return managed_runtime_tick(*args,**kwargs)
  with patch.object(staging,"managed_runtime_tick",side_effect=revoked):self.tick()
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"gate").status,"WAITING_APPROVAL")
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"gate").attempts,0)
 def test_revoked_after_intake_before_worker_dispatch(self):
  arm(self.root,self.stage.name);self.tick();self.assertTrue(self.route(self.button()))
  original=intake.build_scoped_executor
  def revoked(*args,**kwargs):
   fn=original(*args,**kwargs)
   (self.stage/"origin-response.json").unlink()
   return fn
  with patch.object(intake,"build_scoped_executor",side_effect=revoked):self.tick()
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"gate").status,"WAITING_APPROVAL")
  self.assertEqual(self.e.graph.get_task(OBJECTIVE,"gate").attempts,0)
