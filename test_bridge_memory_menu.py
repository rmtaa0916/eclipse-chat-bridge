from unittest.mock import Mock, patch
import types, unittest
from bridge_control_menu import Menu
class MemoryMenuTests(unittest.TestCase):
 def menu(self):
  m=Menu.__new__(Menu);m.show=Mock();m.pause=Mock();return m
 def test_storage_preserves_navigation_and_adds_controls(self):
  m=self.menu();m.section=Mock(return_value="keep");self.assertEqual(m.storage(),"keep")
  items=m.section.call_args.args[1];labels=[p[0] for p in items]
  self.assertTrue(all(callable(p[1]) for p in items))
  self.assertTrue(any("sample now" in s for s in labels));self.assertTrue(any("cleanup preview" in s for s in labels))
 def test_protected_cleanup_never_closes(self):
  m=self.menu();fake=types.SimpleNamespace(status_only=Mock(return_value={"eligible":False}),cleanup=Mock())
  with patch.dict("sys.modules",{"bridge_browser_lifecycle":fake}):m.memory_cleanup()
  fake.cleanup.assert_not_called()
 def test_native_navigation_does_not_close(self):
  m=self.menu();m.choose=Mock(return_value="native_keep")
  fake=types.SimpleNamespace(status_only=Mock(return_value={"eligible":True}),cleanup=Mock())
  with patch.dict("sys.modules",{"bridge_browser_lifecycle":fake}):self.assertEqual(m.memory_cleanup(),"native_keep")
  fake.cleanup.assert_not_called()
 def test_manual_cleanup_dispatches_only_after_selection(self):
  m=self.menu();m.choose=Mock(return_value=True)
  fake=types.SimpleNamespace(status_only=Mock(return_value={"eligible":True}),cleanup=Mock(return_value={"verified":True}))
  with patch.dict("sys.modules",{"bridge_browser_lifecycle":fake}):m.memory_cleanup()
  fake.cleanup.assert_called_once_with()

 def test_missing_companion_readiness_is_displayed_without_exception(self):
  m=self.menu();result={"new_task_admission":"UNKNOWN","automatic_browser_restart":False}
  fake=types.SimpleNamespace(recovery_readiness=Mock(return_value=result))
  with patch.dict("sys.modules",{"bridge_memory_resources":fake}):m.memory_recovery()
  m.show.assert_called_once_with(result)

if __name__=="__main__":unittest.main()
