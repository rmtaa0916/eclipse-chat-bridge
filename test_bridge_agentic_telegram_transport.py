"""Offline transport integration: actual sender adapter and sole poller route."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from bridge_agentic_telegram_transport import make_sender, make_reply_router
from bridge_decision_outbox import DecisionOutbox
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit, _validate
from bridge_telegram_decision_gateway import TelegramDecisionGateway, register_default_handlers
from bridge_capability_registry import CapabilityRegistry
from bridge_telegram_poller import Poller
from bridge_telegram_lane import Lane
from correction_journal import Journal
from escalation_handoff import Handoff

class BoundTelegramTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        scope=self.root/"scope"
        scope.mkdir()
        (scope/"fixture").write_bytes(b"fixture")
        self.manifest=self.root/"manifest.json"
        self.manifest.write_text(json.dumps({"schema_version":1,"objectives":[{"id":"o","title":"O",
            "root":str(scope),"tasks":[{"id":"t","path":"fixture","sha256":hashlib.sha256(b"fixture").hexdigest()}]}]}))
        self.manifest.chmod(0o600)
        self.env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(self.manifest),
            "BRIDGE_TELEGRAM_ENABLED":"1","BRIDGE_TELEGRAM_RECEIVER_MIGRATED":"1",
            "TELEGRAM_BOT_TOKEN":"123:fixture","BRIDGE_TELEGRAM_BOT_ID":"123",
            "BRIDGE_TELEGRAM_CHAT_ID":"42","BRIDGE_TELEGRAM_USER_ID":"42"}
        self.engine=GoalEngine(self.root/"bridge_goals.db")
        _admit(self.engine,_validate(json.loads(self.manifest.read_text())))
        self.engine.graph.mark_status("o","t","WAITING_APPROVAL")
        self.gw=TelegramDecisionGateway(self.engine,ai_generator=lambda _:{"choices":[
            {"id":"defer","label":"Defer","action":"defer_affected"}]})
        self.calls=[]
        self.updates=[]
        def api(method,payload):
            self.calls.append(method)
            if method=="getMe": return {"ok":True,"result":{"id":123}}
            if method=="getChat": return {"ok":True,"result":{"id":42,"type":"private"}}
            if method=="getWebhookInfo": return {"ok":True,"result":{"url":""}}
            if method=="sendMessage": return {"ok":True,"result":{"message_id":99,"chat":{"id":42}}}
            if method=="getUpdates": return {"ok":True,"result":self.updates}
            raise AssertionError(method)
        self.api=api
        self.send=make_sender(self.root,env=self.env,api_factory=lambda _:api)
        self.router=make_reply_router(self.root,123,42,42,env=self.env)

    def proposal(self,send=None):
        prop=self.gw.present_decision({"objective_id":"o","task_id":"t"},send_fn=send or self.send)
        self.did=prop["decision_id"]
        return prop

    def update(self, *, user=42, chat=42, mid=99, idx=1):
        return {"update_id":idx,"message":{"text":f"DECISION {self.did}: 1",
            "from":{"id":user,"is_bot":False},"chat":{"id":chat,"type":"private"},
            "reply_to_message":{"message_id":mid,"from":{"id":123}}}}

    def test_confirmed_delivery_and_poll_reply_applied_once(self):
        self.assertEqual(self.proposal()["delivery_status"],"SENT")
        row=DecisionOutbox(self.engine.db_path).get(self.did,"choices")
        self.assertEqual((row["telegram_bot_id"],row["telegram_chat_id"],row["telegram_message_id"]),(123,42,99))
        journal=Journal(self.root/"correction.db")
        self.addCleanup(journal.close)
        poll=Poller(Lane(Handoff(journal,42,42),self.api),123,lambda _:False,agentic_handler=self.router)
        self.updates=[self.update(user=7,idx=1),self.update(mid=98,idx=2),self.update(idx=3)]
        self.assertEqual(poll.step(timeout=0),"OK")
        self.assertEqual(poll.cursor(),4)
        self.assertEqual(self.gw.journal.get(self.did)["status"],"RESOLVED")
        self.assertEqual(len(self.gw.bus.list_events()),1)
        self.assertTrue(poll.route(self.update(idx=4)))
        self.assertEqual(len(self.gw.bus.list_events()),1)
        register_default_handlers(self.engine,CapabilityRegistry(),self.gw.bus,self.gw)
        self.gw.bus.dispatch_pending()
        self.assertEqual(self.engine.graph.get_task("o","t").status,"BLOCKED")
        self.assertEqual(self.calls.count("sendMessage"),1)

    def test_reply_waits_for_delivery_receipt_commit(self):
        import sqlite3
        import time
        self.proposal()
        with sqlite3.connect(self.engine.db_path) as conn:
            conn.execute("""UPDATE decision_outbox SET status='SENDING',lease_until=?,
                telegram_bot_id=NULL,telegram_chat_id=NULL,telegram_message_id=NULL
                WHERE decision_id=? AND stage='choices'""",(time.time()+30,self.did))
        self.assertFalse(self.router(self.update()))
        self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")
        with sqlite3.connect(self.engine.db_path) as conn:
            conn.execute("""UPDATE decision_outbox SET status='SENT',lease_until=NULL,
                telegram_bot_id=123,telegram_chat_id=42,telegram_message_id=99
                WHERE decision_id=? AND stage='choices'""",(self.did,))
        self.assertTrue(self.router(self.update()))
        self.assertEqual(self.gw.journal.get(self.did)["status"],"RESOLVED")

    def test_boolean_synthetic_delivery_does_not_authorize_live_reply(self):
        self.proposal(send=lambda _:True)
        self.assertTrue(self.router(self.update()))
        self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")

    def test_revoked_manifest_rejects_reply(self):
        self.proposal()
        self.manifest.unlink()
        self.assertTrue(self.router(self.update()))
        self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")

    def test_unauthorized_sender_chat_and_wrong_message(self):
        self.proposal()
        for update in (self.update(user=7),self.update(chat=8),self.update(mid=88)):
            self.assertTrue(self.router(update))
            self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")

    def test_wrong_bot_identity_never_sends(self):
        calls=[]
        def api(method,payload):
            calls.append(method)
            return {"ok":True,"result":{"id":9,"type":"private","url":""}}
        send=make_sender(self.root,env=self.env,api_factory=lambda _:api)
        self.assertIs(send("fixture"),False)
        self.assertNotIn("sendMessage",calls)

    def test_ambiguous_send_not_retried(self):
        def api(method,payload):
            if method=="sendMessage":
                self.calls.append(method)
                raise RuntimeError("lost response")
            return self.api(method,payload)
        send=make_sender(self.root,env=self.env,api_factory=lambda _:api)
        self.assertEqual(self.proposal(send)["delivery_status"],"UNCERTAIN")
        self.assertEqual(DecisionOutbox(self.engine.db_path).deliver(self.did,"choices",send),"UNCERTAIN")
        self.assertEqual(self.calls.count("sendMessage"),1)

if __name__=="__main__":
    unittest.main()
