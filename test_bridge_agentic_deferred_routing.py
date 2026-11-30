import tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from correction_journal import Journal
from bridge_telegram_poller import Poller

class DeferredRoutingTests(unittest.TestCase):
 def setUp(self):
  td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
  self.j=Journal(Path(td.name)/"poll.db");self.addCleanup(self.j.close)
  self.calls=[];self.legacy_ok=False;self.agentic_ok=True
  self.updates=[{"update_id":10,"message":{"text":"old unrelated message"}},
    {"update_id":11,"message":{"text":"DECISION stage-old: 1"}},
    {"update_id":12,"callback_query":{"data":"agd:dec-one:1"}},
    {"update_id":13,"callback_query":{"data":"agd:dec-two:1"}}]
  lane=SimpleNamespace(api=lambda *args:{"ok":True,"result":self.updates},
     h=SimpleNamespace(j=self.j),handle_callback=lambda u:"IGNORED")
  def agentic(u):
   if Poller._agentic_candidate(u):self.calls.append(u["update_id"]);return self.agentic_ok
   if u.get("message",{}).get("text","").startswith("DECISION stage-"):return True
   return None
  self.p=Poller(lane,123,lambda u:self.legacy_ok,agentic_handler=agentic,
     isolated_staging_handler=lambda u:True)
  self.p.advance(10)
 def test_retained_cursor_and_durable_one_time_routing(self):
  self.assertEqual(self.p.step(0),"ROUTE_PENDING")
  self.assertEqual(self.p.cursor(),10);self.assertEqual(self.calls,[12])
  self.assertEqual(self.p.step(0),"ROUTE_PENDING")
  self.assertEqual(self.calls,[12,13]);self.assertEqual(self.p.cursor(),10)
  self.p.step(0);self.assertEqual(self.calls,[12,13])
  self.legacy_ok=True
  self.assertEqual(self.p.step(0),"OK");self.assertEqual(self.p.cursor(),14)
  self.assertEqual(self.calls,[12,13])
  self.assertEqual(self.j.db.execute("SELECT count(*) FROM telegram_deferred_agentic").fetchone()[0],0)
 def test_transient_failure_does_not_reorder(self):
  self.agentic_ok=False
  self.p.step(0);self.p.step(0)
  self.assertEqual(self.calls,[12,12]);self.assertEqual(self.p.cursor(),10)
 def test_control_head_not_bypassed(self):
  self.updates[0]={"update_id":10,"callback_query":{"data":"mode1:pending"}}
  self.p.step(0);self.assertEqual(self.calls,[]);self.assertEqual(self.p.cursor(),10)
 def test_intervening_control_not_bypassed(self):
  self.updates[1]={"update_id":11,"message":{"text":"BRIDGE instruction: stop"}}
  self.p.step(0);self.assertEqual(self.calls,[])
