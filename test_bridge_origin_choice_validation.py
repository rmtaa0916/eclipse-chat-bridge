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
