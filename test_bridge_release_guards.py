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

if __name__ == "__main__":
    unittest.main()
