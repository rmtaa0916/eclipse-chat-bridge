import json, tempfile, unittest, hashlib, os
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit,_validate
from bridge_telegram_decision_gateway import TelegramDecisionGateway
from bridge_agentic_telegram_transport import make_sender,make_reply_router
class InlineTests(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);self.root=Path(td.name)
  self.manifest=self.root/"manifest.json"
  data={"schema_version":1,"objectives":[{"id":"obj","title":"Read-only","root":str(self.root),"tasks":[{"id":"t","path":"x","sha256":hashlib.sha256(b"x").hexdigest()}]}]}
  self.manifest.write_text(json.dumps(data));self.manifest.chmod(0o600)
  self.engine=GoalEngine(self.root/"bridge_goals.db");_admit(self.engine,_validate(data))
  self.engine.graph.mark_status("obj","t","WAITING_APPROVAL")
  self.gw=TelegramDecisionGateway(self.engine)
  self.did=self.gw.journal.record_pending("obj",checkpoint_hash=self.engine.current_checkpoint_hash("obj"),situation="Fixture",choices=[{"id":"approve","label":"Approve","action":"approve_task","required_capability":"read_file"},{"id":"modify_instructions","label":"Modify instructions","action":"modify_instructions"}],recommended_id="approve",affected_task_ids=["t"],delivery_factory=lambda _:"unique message")
  self.sent=[];self.acks=[]
  def api(method,payload):
   if method=="getMe":return {"ok":True,"result":{"id":123}}
   if method=="getChat":return {"ok":True,"result":{"id":42,"type":"private"}}
   if method=="getWebhookInfo":return {"ok":True,"result":{"url":""}}
   self.sent.append(payload);return {"ok":True,"result":{"chat":{"id":42},"message_id":99}}
  env={"BRIDGE_TELEGRAM_ENABLED":"1","BRIDGE_TELEGRAM_RECEIVER_MIGRATED":"1","TELEGRAM_BOT_TOKEN":"123:fake","BRIDGE_TELEGRAM_BOT_ID":"123","BRIDGE_TELEGRAM_CHAT_ID":"42","BRIDGE_TELEGRAM_USER_ID":"42"}
  sender=make_sender(self.root,env=env,api_factory=lambda _:api)
  self.assertEqual(self.gw.outbox.deliver(self.did,"choices",sender),"SENT")
  self.route=make_reply_router(self.root,123,42,42,env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(self.manifest)},ack=lambda _,reason:self.acks.append(reason))
 def button(self,i=1,user=42,mid=99):
  return {"callback_query":{"id":"x","data":f"agd:{self.did}:{i}","from":{"id":user,"is_bot":False},"message":{"message_id":mid,"chat":{"id":42,"type":"private"},"from":{"id":123}}}}
 def test_keyboard_and_bound_approval(self):
  self.assertEqual(len(self.sent[0]["reply_markup"]["inline_keyboard"]),2)
  self.assertTrue(self.route(self.button(user=7)))
  self.assertTrue(self.route(self.button(mid=88)))
  self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")
  self.assertTrue(self.route(self.button()));self.assertEqual(self.acks[-1],"accepted")
  self.assertTrue(self.route(self.button()));self.assertEqual(self.acks[-1],"already_resolved")
 def test_modify_button_does_not_resolve_until_bound_text(self):
  self.assertTrue(self.route(self.button(2)));self.assertEqual(self.acks[-1],"modify_text_required")
  self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")
  msg={"text":"Modify instructions: defer t","from":{"id":42},"chat":{"id":42,"type":"private"},"reply_to_message":{"message_id":99,"from":{"id":123}}}
  self.assertTrue(self.route({"message":msg}))
  self.assertEqual(self.gw.journal.get(self.did)["status"],"RESOLVED")
  self.assertEqual(self.engine.graph.get_task("obj","t").status,"BLOCKED")

 def test_early_rejections_acknowledged(self):
  malformed=self.button();malformed["callback_query"]["data"]="agd:invalid"
  self.assertTrue(self.route(malformed));self.assertEqual(self.acks[-1],"rejected")
  self.assertTrue(self.route(self.button(user=7)));self.assertEqual(self.acks[-1],"rejected")
  self.manifest.unlink()
  self.assertTrue(self.route(self.button()));self.assertEqual(self.acks[-1],"rejected")
  self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")
