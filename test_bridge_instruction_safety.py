import tempfile,unittest
from pathlib import Path
from bridge_goal_engine import GoalEngine
from bridge_instruction_interpreter import InstructionInterpreter
class InstructionSafety(unittest.TestCase):
 def test_negation_and_prose_do_not_mutate(self):
  with tempfile.TemporaryDirectory() as d:
   engine=GoalEngine(Path(d)/"goals.db")
   engine.create_objective("o","Test")
   engine.add_milestone("o","t","Task")
   before=engine.graph.get_task("o","t").status
   i=InstructionInterpreter(engine)
   for text in ["Do not defer t","Maybe skip t if needed","defer t and approve x","do not defer t and keep offline checks","defer t and keep offline checks if needed","approve t and keep offline checks","defer t and keep offline checks and retry x"]:
    cp=engine.current_checkpoint_hash("o")
    self.assertIn("requires_review",i.apply("o",text)["rejected"])
    self.assertEqual(engine.graph.get_task("o","t").status,before)
    self.assertNotEqual(engine.current_checkpoint_hash("o"),cp)
   self.assertIn("deferred:t",i.apply("o","defer t and keep offline checks")["applied"])
   self.assertEqual(engine.graph.get_task("o","t").status,"BLOCKED")
