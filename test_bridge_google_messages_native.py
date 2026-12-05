import unittest
import json
import bridge_google_messages_native as m

MARKER = "BRIDGE-TEST-0123456789abcdef"

class NativeTests(unittest.TestCase):
    def test_exact_marker(self):
        self.assertEqual(m.verify_latest(json.dumps([{"body":MARKER}]),MARKER),"synthetic_sms_verified")
    def test_unrelated_not_exposed(self):
        r=m.verify_latest(json.dumps([{"body":"unrelated private content"}]),MARKER)
        self.assertEqual(r,"marker_not_found")
    def test_multiple_denied(self):
        self.assertEqual(m.verify_latest(json.dumps([{"body":MARKER}]*2),MARKER),"unexpected_response")
    def test_invalid_json(self):
        self.assertEqual(m.verify_latest("not json",MARKER),"invalid_response")
    def test_invalid_marker(self):
        self.assertEqual(m.verify_latest("[]","123456"),"invalid_marker")
    def test_empty_inbox(self):
        self.assertEqual(m.verify_latest("[]",MARKER),"no_sms")
    def test_substring_not_accepted(self):
        self.assertEqual(m.verify_latest(json.dumps([{"body":MARKER+" suffix"}]),MARKER),"marker_not_found")
