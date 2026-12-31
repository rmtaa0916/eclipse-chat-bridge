"""Candidate-only Appium/owner-native preflight contract tests; never contacts live broker."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

source=Path(__file__).with_name("owner_qualified_appium_mcp_server.py")
spec=importlib.util.spec_from_file_location("qualified_appium",source)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class ScreenGates(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary=Path(self.tmp.name)/"candidate"
        self.binary.write_text("not-executable-fake")
    def test_background_does_not_require_screen(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":""}),patch.object(m,"call_broker",
                 return_value={"ok":True}) as broker:
            result=m.handle_tools_call(1,"appium_status",{})
        self.assertEqual(result["result"]["isError"],False)
        broker.assert_called_once()
    def test_screen_capture_prepares_and_restores(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":str(self.binary)}),patch.object(m,"_preflight_call",
                 side_effect=[(True,"READY"),(True,"RESTORED")]) as gate,patch.object(
                 m,"call_broker",return_value={"value":"base64-png"}) as broker:
            result=m.handle_tools_call(7,"appium_screenshot",{})
        self.assertEqual(result["result"]["content"][0]["type"],"image")
        self.assertEqual(gate.call_count,2)
        self.assertEqual(gate.call_args_list[0].args[1],"--screen-preflight")
        self.assertEqual(gate.call_args_list[1].args[1],"--screen-restore")
        self.assertEqual(gate.call_args_list[0].args[3],gate.call_args_list[1].args[3])
        broker.assert_called_once()
    def test_screen_auth_refusal_blocks_action(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":str(self.binary)}),patch.object(m,"_preflight_call",
                 return_value=(False,"OWNER_UNLOCK_REQUIRED")) as gate,patch.object(
                 m,"call_broker") as broker:
            result=m.handle_tools_call(8,"appium_click",{"elementKey":"a"})
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(result["result"]["content"][0]["text"],"OWNER_UNLOCK_REQUIRED")
        gate.assert_called_once()
        broker.assert_not_called()
    def test_missing_binary_fails_closed(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":"/path/unapproved/none"}),patch.object(
                 m,"call_broker") as broker:
            result=m.handle_tools_call(9,"appium_type",{"text":"never-send"})
        self.assertTrue(result["result"]["isError"])
        broker.assert_not_called()
    def test_external_failure_still_triggers_restoration(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":str(self.binary)}),patch.object(m,"_preflight_call",
                 side_effect=[(True,"READY"),(False,"UNVERIFIED")]) as gate,patch.object(
                 m,"call_broker",side_effect=RuntimeError("broker test error")):
            with self.assertRaises(RuntimeError):
                m.handle_tools_call(10,"appium_swipe",{"startX":10})
        self.assertEqual(gate.call_count,2)
    def test_same_id_same_fingerprint(self):
        with patch.dict(os.environ,{"ECLIPSE_DEVICE_READINESS_ENABLED":"1",
             "ECLIPSE_DEVICE_RUNTIME_BIN":str(self.binary)}),patch.object(m,"_preflight_call",
                 return_value=(True,"READY")) as gate,patch.object(
                 m,"call_broker",return_value={"ok":True}):
            m.handle_tools_call("same-id","appium_refresh",{})
            first=gate.call_args_list[0].args[3]
            gate.reset_mock()
            m.handle_tools_call("same-id","appium_refresh",{})
            self.assertEqual(first,gate.call_args_list[0].args[3])

if __name__=="__main__": unittest.main()
