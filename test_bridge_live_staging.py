"""Staging route tests; fake API only, not live acceptance."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace

from correction_journal import Journal
from bridge_telegram_poller import Poller

from bridge_live_staging import prepare,status,finish,make_staging_router

class LiveStagingTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.sent=[]
        def send(text):
            self.sent.append(text)
            return {"ok":True,"bot_id":123,"chat_id":42,"message_id":99}
        self.prepared=prepare(self.root,send_fn=send)
        self.did=self.prepared["decision_id"]
        self.route=make_staging_router(self.root,123,42,42)

    def update(self,choice=1,user=42,mid=99,direct=True):
        msg={"text":f"DECISION {self.did}: {choice}","chat":{"id":42,"type":"private"},
             "from":{"id":user,"is_bot":False}}
        if direct:
            msg["reply_to_message"]={"message_id":mid,"from":{"id":123}}
        return {"update_id":1,"message":msg}

    def test_isolated_approval_and_verification_no_replay(self):
        self.assertEqual(self.prepared["delivery"],"SENT")
        self.assertEqual(finish(self.root)["status"],"WAITING_FOR_CONFIRMED_REPLY")
        self.assertTrue(self.route(self.update()))
        self.assertEqual(status(self.root)["decision_status"],"RESOLVED")
        result=finish(self.root)
        self.assertEqual(result["objective_status"],"VERIFIED")
        self.assertEqual(result["attempts"],1)
        self.assertTrue(self.route(self.update()))
        self.assertEqual(finish(self.root)["attempts"],1)
        self.assertFalse((self.root/"bridge_goals.db").exists())
        self.assertEqual(len(self.sent),1)

    def test_wrong_sender_wrong_message_and_no_direct_reply(self):
        for u in (self.update(user=7),self.update(mid=88),self.update(direct=False)):
            self.assertTrue(self.route(u))
            self.assertEqual(status(self.root)["decision_status"],"PENDING")
        self.assertIsNone(self.route({"message":{"text":"DECISION dec-other: 1"}}))

    def test_cancel_never_executes(self):
        self.assertTrue(self.route(self.update(choice=2)))
        self.assertEqual(finish(self.root)["objective_status"],"STOPPED")
        self.assertEqual(status(self.root)["attempts"],0)

    def test_expiry_prevents_reply_and_execution(self):
        p=self.root/"agentic_staging.json"
        data=json.loads(p.read_text())
        data["expires_at"]=time.time()-1
        p.write_text(json.dumps(data))
        self.assertTrue(self.route(self.update()))
        self.assertEqual(status(self.root)["decision_status"],"PENDING")
        with self.assertRaises(ValueError):
            finish(self.root)

    def test_staging_reply_behind_pending_legacy_preserves_cursor(self):
        journal=Journal(self.root/"poll.db")
        self.addCleanup(journal.close)
        old={"update_id":10,"message":{"text":"legacy pending"}}
        reply=self.update()
        reply["update_id"]=11
        other={"update_id":12,"message":{"text":"unrelated"}}
        legacy_calls=[]
        diagnostics=[]
        def api(method,payload):
            self.assertEqual(method,"getUpdates")
            self.assertEqual(payload["offset"],10)
            return {"ok":True,"result":[other,reply,old]}
        lane=SimpleNamespace(api=api,h=SimpleNamespace(j=journal),
                             handle_callback=lambda u:"IGNORED")
        poller=Poller(lane,123,lambda u:legacy_calls.append(u["update_id"]) or False,
                      agentic_handler=self.route,isolated_staging_handler=self.route,diagnostic=diagnostics.append)
        poller.advance(10)
        self.assertEqual(poller.step(0),"ROUTE_PENDING")
        self.assertEqual(poller.cursor(),10)
        self.assertEqual(status(self.root)["decision_status"],"RESOLVED")
        self.assertEqual(finish(self.root)["attempts"],1)
        self.assertEqual(poller.step(0),"ROUTE_PENDING")
        self.assertEqual(poller.cursor(),10)
        self.assertEqual(finish(self.root)["attempts"],1)
        self.assertEqual(legacy_calls,[10,10])
        self.assertEqual(diagnostics,[{"batch_size":3,"head_stage_candidate":False,
            "later_stage_candidates":1,"later_stage_handled":1,"later_stage_pending":0,
            "later_stage_ignored":0,"scan_skipped":False},
            {"batch_size":3,"head_stage_candidate":False,"later_stage_candidates":1,
             "later_stage_handled":0,"later_stage_pending":0,"later_stage_ignored":0,"scan_skipped":False}])

    def test_pending_staging_head_does_not_reorder_staging(self):
        journal=Journal(self.root/"poll.db")
        self.addCleanup(journal.close)
        first=self.update()
        first["update_id"]=10
        second=self.update(choice=2)
        second["update_id"]=11
        seen=[]
        diagnostics=[]
        def isolated(u):
            seen.append(u["update_id"])
            return False
        lane=SimpleNamespace(api=lambda method,payload:{"ok":True,"result":[first,second]},
                             h=SimpleNamespace(j=journal),handle_callback=lambda u:"IGNORED")
        poller=Poller(lane,123,lambda u:False,agentic_handler=isolated,
                      isolated_staging_handler=isolated,diagnostic=diagnostics.append)
        poller.advance(10)
        self.assertEqual(poller.step(0),"ROUTE_PENDING")
        self.assertEqual(seen,[10])
        self.assertEqual(diagnostics,[{"batch_size":2,"head_stage_candidate":True,
            "later_stage_candidates":1,"later_stage_handled":0,"later_stage_pending":0,
            "later_stage_ignored":0,"scan_skipped":True}])
        self.assertEqual(poller.cursor(),10)
        self.assertEqual(status(self.root)["decision_status"],"PENDING")

    def test_diagnostic_failure_does_not_advance_pending_cursor(self):
        journal=Journal(self.root/"poll-failure.db")
        self.addCleanup(journal.close)
        lane=SimpleNamespace(api=lambda method,payload:{"ok":True,"result":[self.update()]},
                             h=SimpleNamespace(j=journal),handle_callback=lambda u:"IGNORED")
        calls=[]
        def broken(_):
            calls.append(1)
            raise OSError("diagnostic unavailable")
        poller=Poller(lane,123,lambda u:False,agentic_handler=lambda u:False,
                      diagnostic=broken)
        poller.advance(1)
        self.assertEqual(poller.step(0),"ROUTE_PENDING")
        self.assertEqual(poller.cursor(),1)
        self.assertEqual(calls,[1])

    def button(self,choice=1,user=42,mid=99):
        return {"update_id":1,"callback_query":{"id":"test",
            "data":"stg:"+self.did+":"+str(choice),"from":{"id":user,"is_bot":False},
            "message":{"message_id":mid,"chat":{"id":42,"type":"private"},
                       "from":{"id":123,"is_bot":True}}}}

    def test_button_identity_and_exact_receipt(self):
        reasons=[];acks=[]
        route=make_staging_router(self.root,123,42,42,diagnostic=reasons.append,
                                  ack=lambda cid,reason:acks.append(reason))
        self.assertTrue(route(self.button(user=7)))
        self.assertEqual(reasons[-1],"wrong_sender")
        self.assertTrue(route(self.button(mid=88)))
        self.assertEqual(reasons[-1],"decision_scope_or_delivery_unverified")
        self.assertEqual(status(self.root)["decision_status"],"PENDING")
        self.assertTrue(route(self.button()))
        self.assertEqual(reasons[-1],"accepted")
        self.assertEqual(finish(self.root)["attempts"],1)
        self.assertTrue(route(self.button()))
        self.assertEqual(acks[-1],"already_resolved")
        self.assertEqual(finish(self.root)["attempts"],1)

    def test_button_behind_pending_legacy(self):
        journal=Journal(self.root/"button-poll.db")
        self.addCleanup(journal.close)
        b=self.button();b["update_id"]=11
        lane=SimpleNamespace(api=lambda m,p:{"ok":True,"result":[
            {"update_id":10,"message":{"text":"legacy"}},b]},
            h=SimpleNamespace(j=journal),handle_callback=lambda u:"IGNORED")
        poller=Poller(lane,123,lambda u:False,agentic_handler=self.route,
                      isolated_staging_handler=self.route)
        poller.advance(10)
        self.assertEqual(poller.step(0),"ROUTE_PENDING")
        self.assertEqual(poller.cursor(),10)
        self.assertEqual(status(self.root)["decision_status"],"RESOLVED")

    def test_expired_button_rejected(self):
        p=self.root/"agentic_staging.json"
        data=json.loads(p.read_text());data["expires_at"]=time.time()-1;p.write_text(json.dumps(data))
        self.assertTrue(self.route(self.button()))
        self.assertEqual(status(self.root)["decision_status"],"PENDING")

    def test_second_prepare_refuses_duplicate(self):
        with self.assertRaises(FileExistsError):
            prepare(self.root,send_fn=lambda _:self.fail("duplicate send"))

if __name__=="__main__":
    unittest.main()
