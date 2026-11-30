import tempfile,unittest
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway
class OriginChoiceValidation(unittest.TestCase):
 def test_invalid_ai_menu_stays_waiting(self):
  invalid=[
   [{"id":"x","label":"X","action":"arbitrary_exec"}],
   [{"id":"a","label":"A","action":"continue_independent"},{"id":"A","label":"B","action":"defer_affected"}],
   [{"id":"modify_instructions","label":"Wrong","action":"approve_task"}],
   [{"id":"MODIFY_INSTRUCTIONS","label":"Wrong","action":"approve_task"}],
   [{"id":"Modify_Instructions","label":"Wrong","action":"modify_instructions"}],
   [{"id":"x","label":"Modify","action":"modify_instructions"}],
   ["invalid"],
  ]
  for choices in invalid:
   with self.subTest(choices=choices),tempfile.TemporaryDirectory() as d:
    e=GoalEngine(Path(d)/"goals.db");e.create_objective("o","Test")
    g=TelegramDecisionGateway(e,ai_generator=lambda _:{"choices":choices})
    r=g.present_decision({"objective_id":"o","situation":"Blocker"})
    self.assertEqual(r["status"],"WAITING_AI_SESSION")
    self.assertEqual(r["choices"],[])

 def test_telegram_render_reserves_full_menu_and_footer(self):
  with tempfile.TemporaryDirectory() as d:
   e=GoalEngine(Path(d)/"goals.db");e.create_objective("o","Test")
   choices=[{"id":str(i),"label":"😀"*60,"action":"continue_independent"} for i in range(8)]
   g=TelegramDecisionGateway(e,ai_generator=lambda _:{"choices":choices,"situation":"😀"*5000,"recommendation":"😀"*5000,"risks":"😀"*5000})
   r=g.present_decision({"objective_id":"o","situation":"Blocker"},send_fn=lambda _:False)
   self.assertEqual(r["status"],"PENDING")
   self.assertEqual(len(r["choices"]),9)
   self.assertLessEqual(len(r["telegram_text"].encode("utf-16-le"))//2+200,4096)
   self.assertIn("Decision ID: "+r["decision_id"],r["telegram_text"])
   self.assertIn("9. Modify instructions",r["telegram_text"])
   self.assertEqual(g.outbox.get(r["decision_id"],"choices")["message"],r["telegram_text"])
