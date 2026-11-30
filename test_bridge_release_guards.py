"""Regression guards for the isolated Phase 5.2 acceptance candidate."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bridge_goal_engine import GoalEngine
from bridge_worker_pool import default_managed_executor
from bridge_telegram_decision_gateway import TelegramDecisionGateway, agentic_runtime_tick
from bridge_event_bus import EventBus

class ReleaseGuards(unittest.TestCase):
    def test_managed_executor_requires_trusted_scope(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            engine=GoalEngine(root/"db")
            engine.create_objective("o","scope")
            engine.add_milestone("o","cmd","command",payload={"action":"run_check","command":["mock-only"]})
            with patch("subprocess.run") as run:
                with self.assertRaises(PermissionError):
                    default_managed_executor(engine.graph.get_task("o","cmd"))
                run.assert_not_called()
            (root/"sample").write_bytes(b"sample")
            engine.add_milestone("o","file","file",payload={"action":"verify_file","capability":"read_file","path":"sample","expected_hash":hashlib.sha256(b"sample").hexdigest()})
            node=engine.graph.get_task("o","file")
            with self.assertRaises(PermissionError):
                default_managed_executor(node)
            self.assertTrue(default_managed_executor(node,authorized_root=root)["ok"])
            engine.add_milestone("o","escape","escape",payload={"action":"verify_file","capability":"read_file","path":"../outside","expected_hash":"0"*64})
            with self.assertRaises(PermissionError):
                default_managed_executor(engine.graph.get_task("o","escape"),authorized_root=root)
    def test_decision_id_and_objective_scope(self):
        with tempfile.TemporaryDirectory() as td:
            e=GoalEngine(Path(td)/"db")
            for oid in ("a","b"):
                e.create_objective(oid,oid)
            g=TelegramDecisionGateway(e,ai_generator=lambda p:{"choices":[{"id":"stop","label":"Stop","action":"stop_objective"}]})
            p=g.present_decision({"objective_id":"a"})
            self.assertIn("DECISION "+p["decision_id"]+":",p["telegram_text"])
            self.assertTrue(g.handle_telegram_reply(sender_id="1",allowed_senders={"1"},decision_id=p["decision_id"],reply_text="1",current_checkpoint_hash=e.current_checkpoint_hash("a"))["accepted"])
            self.assertFalse(g.apply_resolved_decision("b",p["decision_id"],"stop")["applied"])
            self.assertEqual(e.get_objective("b")["status"],"ACTIVE")
    def test_unhandled_events_do_not_starve_handled(self):
        with tempfile.TemporaryDirectory() as td:
            bus=EventBus(Path(td)/"db")
            for i in range(30):
                bus.publish("unhandled",{"i":i})
            bus.publish("handled",{})
            seen=[]
            bus.subscribe("handled",seen.append)
            self.assertEqual(len(bus.dispatch_pending(limit=25)),1)
            self.assertEqual(len(seen),1)
            self.assertEqual(len(bus.list_events(status="PENDING")),30)
    def test_unbound_session_not_called(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); e=GoalEngine(root/"bridge_goals.db")
            e.create_objective("o","test")
            e.store.put_memory("o","objective","origin_conv_uuid","unverified")
            EventBus(e.db_path).publish("decision.required",{"reason":"test"},objective_id="o")
            with patch("bridge_telegram_decision_gateway.chatgpt_cdp_decision_generator") as cdp:
                agentic_runtime_tick(root,enabled=True,min_interval_sec=0,send_fn=lambda _:True)
                cdp.assert_not_called()
            self.assertEqual(len(TelegramDecisionGateway(e).journal.list_waiting_ai("o")),1)

    def test_atomic_receipt_recovery_attempt_binding(self):
        with tempfile.TemporaryDirectory() as td:
            e=GoalEngine(Path(td)/"db")
            e.create_objective("o","receipt")
            e.add_milestone("o","t","task")
            n=e.graph.claim_specific_task("o","t",worker_id="owner")
            e.store.save_checkpoint("o","t",phase="VERIFIED_PENDING_RECEIPT",payload={"ok":True},attempt_id=None)
            self.assertEqual(e.recover_pending_receipts("o"),[])
            self.assertEqual(e.graph.get_task("o","t").status,"RUNNING")
            self.assertTrue(e.store.save_checkpoint_if_owner("o","t",phase="VERIFIED_PENDING_RECEIPT",payload={"ok":True,"test":"real"},worker_id=n.worker_id,attempt_id=n.attempt_id))
            self.assertFalse(e.store.finalize_verified_checkpoint("o","t",attempt_id="wrong",recovered=True))
            self.assertEqual(GoalEngine(e.db_path).recover_pending_receipts("o"),["t"])
            self.assertEqual(e.graph.get_task("o","t").status,"VERIFIED")
            self.assertTrue(e.store.get_checkpoint("o","t")["receipt_delivered"])
            self.assertEqual(e.store.get_memory("o","evidence")["receipt:t"]["test"],"real")
            self.assertEqual(e.recover_pending_receipts("o"),[])
    def test_waiting_ai_resumed_once_after_restart(self):
        with tempfile.TemporaryDirectory() as td:
            e=GoalEngine(Path(td)/"db")
            e.create_objective("o","decision")
            waiting=TelegramDecisionGateway(e).present_decision({"objective_id":"o"})
            did=waiting["decision_id"]
            sent=[]
            g=TelegramDecisionGateway(GoalEngine(e.db_path),ai_generator=lambda p:{"choices":[{"id":"inspect","label":"Inspect evidence","action":"inspect_evidence"}]})
            result=g.resume_waiting_decision(did,send_fn=lambda msg:sent.append(msg) or True)
            self.assertEqual(result["status"],"PENDING")
            self.assertEqual(result["decision_id"],did)
            self.assertEqual(g.journal.list_waiting_ai(),[])
            self.assertEqual(len(sent),1)
            self.assertEqual(g.resume_waiting_decision(did,send_fn=lambda msg:sent.append(msg))["status"],"CONFLICT")
            self.assertEqual(len(sent),1)

    def test_request_is_not_approval_and_payload_cannot_self_approve(self):
        from bridge_scheduler import MultiLaneScheduler
        from bridge_capability_registry import CapabilityRegistry, CapabilitySpec
        with tempfile.TemporaryDirectory() as td:
            e=GoalEngine(Path(td)/"db")
            e.create_objective("o","approval")
            reg=CapabilityRegistry()
            reg.register(CapabilitySpec("approval_test",lane="lightweight",requires_approval=True))
            e.add_milestone("o","t","task",payload={"capability":"approval_test","approved":True})
            e.graph.mark_status("o","t","WAITING_APPROVAL")
            g=TelegramDecisionGateway(e,registry=reg,ai_generator=lambda p:{"choices":[{"id":"request","label":"Request review","action":"request_approval"}]})
            d=g.present_decision({"objective_id":"o","task_id":"t"})
            self.assertTrue(g.handle_telegram_reply(sender_id="1",allowed_senders={"1"},decision_id=d["decision_id"],reply_text="1",current_checkpoint_hash=e.current_checkpoint_hash("o"))["accepted"])
            g.apply_resolved_decision("o",d["decision_id"],"request")
            n=e.graph.get_task("o","t")
            self.assertEqual(n.status,"WAITING_APPROVAL")
            sch=MultiLaneScheduler(db_path=e.db_path,registry=reg)
            self.assertFalse(sch._check_capability(n)[0])
            g2=TelegramDecisionGateway(e,registry=reg,ai_generator=lambda p:{"choices":[{"id":"approve","label":"Approve this test task","action":"approve_task","required_capability":"approval_test"}]})
            d2=g2.present_decision({"objective_id":"o","task_id":"t"})
            self.assertTrue(g2.handle_telegram_reply(sender_id="1",allowed_senders={"1"},decision_id=d2["decision_id"],reply_text="1",current_checkpoint_hash=e.current_checkpoint_hash("o"))["accepted"])
            self.assertEqual(g2.apply_resolved_decision("o",d2["decision_id"],"approve")["updated_tasks"],["t"])
            self.assertTrue(sch._check_capability(e.graph.get_task("o","t"))[0])

    def test_expired_scheduler_owner_cannot_renew_or_release_replacement(self):
        import sqlite3
        import time
        from bridge_scheduler import MultiLaneScheduler
        from bridge_resource_governor import ResourceGovernor
        with tempfile.TemporaryDirectory() as td:
            db = Path(td)/"db"
            engine = GoalEngine(db)
            engine.create_objective("o","fencing")
            engine.add_milestone("o","t","task",lane="read_only")
            def governor():
                return ResourceGovernor(
                    admit_fn=lambda **kw: (True, "ok", {"mem_available_kib": 4000000}),
                    load_fn=lambda: (0, 0, 0))
            a = MultiLaneScheduler(db_path=db, governor=governor())
            b = MultiLaneScheduler(db_path=db, governor=governor())
            old = engine.graph.get_task("o","t")
            fresh = engine.graph.get_task("o","t")
            self.assertTrue(a.acquire(old))
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE scheduler_locks SET lease_expires_at=?", (time.time()-1,))
            self.assertFalse(a.renew_lock(old))
            self.assertTrue(b.acquire(fresh))
            self.assertFalse(a.renew_lock(old))
            a.release(old)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM scheduler_locks").fetchone()[0],1)
            self.assertTrue(b.renew_lock(fresh))
            b.release(fresh)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM scheduler_locks").fetchone()[0],0)
            self.assertEqual(a.governor.reserved_kib(),0)
            self.assertEqual(b.governor.reserved_kib(),0)

if __name__ == "__main__":
    unittest.main()
