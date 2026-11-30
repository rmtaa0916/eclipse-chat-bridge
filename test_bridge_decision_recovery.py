"""Atomic decision resolution and owner-attested origin response tests."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bridge_event_bus import EventBus
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import managed_runtime_tick
from bridge_telegram_decision_gateway import TelegramDecisionGateway, register_default_handlers
from bridge_capability_registry import CapabilityRegistry

class DecisionRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.eng = GoalEngine(self.root/"bridge_goals.db")
        self.eng.create_objective("o","Decision fixture")
        self.eng.add_milestone("o","t","T")
        self.gw = TelegramDecisionGateway(self.eng, ai_generator=lambda _: {
            "choices":[{"id":"defer","label":"Defer","action":"defer_affected"}]})
        self.cp = self.eng.current_checkpoint_hash("o")
        self.did = self.gw.present_decision({"objective_id":"o","task_id":"t"})["decision_id"]

    def reply(self, body):
        return self.gw.handle_telegram_reply(sender_id=1, allowed_senders={1},
            decision_id=self.did,reply_text=body,current_checkpoint_hash=self.cp)

    def test_resolution_and_event_rollback_together(self):
        with patch.object(EventBus,"publish_in_transaction",side_effect=RuntimeError("interrupt")):
            with self.assertRaises(RuntimeError):
                self.reply("Modify instructions: defer t")
        self.assertEqual(self.gw.journal.get(self.did)["status"],"PENDING")
        self.assertEqual(self.eng.graph.get_task("o","t").status,"READY")
        self.assertNotIn("constraints",self.eng.store.get_memory("o","objective"))
        self.assertEqual(self.gw.bus.list_events(),[])
        self.assertTrue(self.reply("Modify instructions: defer t")["accepted"])
        self.assertEqual(self.eng.graph.get_task("o","t").status,"BLOCKED")
        self.assertEqual(len(self.gw.bus.list_events()),1)
        self.assertFalse(self.reply("Modify instructions: defer t")["accepted"])
        self.assertEqual(self.eng.store.get_memory("o","objective")["constraints"],["defer t"])

    def test_authoritative_checkpoint_rejects_caller_stale_hash(self):
        self.eng.add_milestone("o","extra","Extra")
        self.assertFalse(self.reply("Modify instructions: defer t")["accepted"])
        self.assertEqual(self.eng.graph.get_task("o","t").status,"READY")
        self.assertEqual(self.gw.bus.list_events(),[])

    def test_resolved_event_survives_gateway_restart(self):
        self.eng.graph.mark_status("o","t","WAITING_APPROVAL")
        self.cp=self.eng.current_checkpoint_hash("o")
        self.did=self.gw.present_decision({"objective_id":"o","task_id":"t"})["decision_id"]
        self.assertTrue(self.reply("1")["accepted"])
        bus=EventBus(self.eng.db_path)
        gw=TelegramDecisionGateway(GoalEngine(self.eng.db_path),bus=bus)
        register_default_handlers(gw.engine,CapabilityRegistry(),bus,gw)
        self.assertEqual(len(bus.dispatch_pending()),1)
        self.assertEqual(self.eng.graph.get_task("o","t").status,"BLOCKED")
        self.assertEqual(bus.dispatch_pending(),[])

    def test_atomic_dual_lease_renewal_rejects_lost_reservation(self):
        import sqlite3
        import time
        from bridge_scheduler import MultiLaneScheduler
        from bridge_resource_governor import ResourceGovernor
        gov=ResourceGovernor(admit_fn=lambda **kw:(True,"ok",{"mem_available_kib":4000000}),
                             load_fn=lambda:(0,0,0))
        sch=MultiLaneScheduler(db_path=self.eng.db_path,governor=gov)
        reservation=self.eng.graph.get_task("o","t")
        self.assertTrue(sch.acquire(reservation,lease_ttl=30))
        claimed=self.eng.graph.claim_specific_task("o","t",lease_ttl=30)
        self.assertTrue(sch.renew_task_and_lock(reservation,claimed,lease_ttl=30))
        before=self.eng.graph.get_task("o","t").lease_expires_at
        with sqlite3.connect(self.eng.db_path) as conn:
            conn.execute("UPDATE scheduler_locks SET lease_expires_at=?",(time.time()-1,))
        self.assertFalse(sch.renew_task_and_lock(reservation,claimed,lease_ttl=30))
        self.assertEqual(self.eng.graph.get_task("o","t").lease_expires_at,before)
        sch.release(reservation)

    def test_owner_attested_handoff_requires_exact_binding(self):
        scope=self.root/"scope"
        scope.mkdir()
        (scope/"fixture").write_bytes(b"fixture")
        origin="12345678-1234-1234-1234-123456789abc"
        manifest=self.root/"manifest.json"
        response=self.root/"response.json"
        plan={"schema_version":1,"objectives":[{"id":"bound","title":"Bound","root":str(scope),
            "origin_conv_uuid":origin,"tasks":[{"id":"file","path":"fixture","sha256":hashlib.sha256(b"fixture").hexdigest()}]}]}
        def write(p,data):
            p.write_text(json.dumps(data))
            p.chmod(0o600)
        write(manifest,plan)
        def tick():
            return managed_runtime_tick(self.root,enabled=True,manifest_path=manifest,
                response_path=response,min_interval_sec=0,send_fn=lambda _:True)
        # Intake atomically, but deliberately wait before completing the task.
        from bridge_managed_intake import _admit, _validate
        _admit(self.eng,_validate(plan))
        self.eng.graph.mark_status("bound","file","WAITING_APPROVAL")
        EventBus(self.eng.db_path).publish("decision.required",{"task_id":"file","reason":"fixture"},objective_id="bound")
        tick()
        pending=TelegramDecisionGateway(self.eng).journal.list_waiting_ai("bound")[0]
        envelope={"schema_version":1,"objective_id":"bound","decision_id":pending["decision_id"],
            "checkpoint_hash":pending["checkpoint_hash"],"origin_conv_uuid":"wrong",
            "response":{"choices":[{"id":"inspect","label":"Inspect","action":"inspect_evidence"}]}}
        write(response,envelope)
        self.assertEqual(tick()["resumed_decisions"],[])
        envelope["origin_conv_uuid"]=origin
        write(response,envelope)
        self.assertEqual(tick()["resumed_decisions"],[pending["decision_id"]])
        self.assertEqual(tick()["resumed_decisions"],[])
        self.assertEqual(TelegramDecisionGateway(self.eng).journal.get(pending["decision_id"])["status"],"PENDING")

if __name__ == "__main__":
    unittest.main()
