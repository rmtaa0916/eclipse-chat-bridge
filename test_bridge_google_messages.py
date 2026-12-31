import unittest
from unittest.mock import patch
import bridge_google_messages as gm


class GoogleMessagesPreflightTests(unittest.TestCase):
    def test_target_detected_without_exposing_metadata(self):
        result = gm.summarize_targets([
            {"type": "page", "url": "https://messages.google.com/web/conversations/123",
             "title": "Private conversation", "webSocketDebuggerUrl": "secret"},
        ])
        self.assertEqual(result["status"], "target_present")
        self.assertEqual(result["pairing"], "unverified")
        self.assertEqual(result["message_access"], "disabled")
        self.assertEqual(result["send_access"], "disabled")
        self.assertNotIn("secret", str(result))
        self.assertNotIn("123", str(result))
        self.assertNotIn("Private conversation", str(result))

    def test_rejects_wrong_origins_and_non_page_targets(self):
        self.assertEqual(gm.summarize_targets([
            {"type": "page", "url": "https://messages.google.com.example.com/web/"},
            {"type": "page", "url": "http://messages.google.com/web/"},
            {"type": "page", "url": "https://messages.google.com:444/web/"},
            {"type": "page", "url": "https://user@messages.google.com/web/"},
            {"type": "page", "url": "https://messages.google.com/webother/"},
            {"type": "worker", "url": "https://messages.google.com/web/"},
            {"type": "page", "url": None},
        ])["status"], "target_not_found")

    def test_invalid_target_list(self):
        with self.assertRaises(ValueError):
            gm.summarize_targets({"not": "a list"})

    @patch("bridge_google_messages.build_opener", side_effect=None)
    def test_endpoint_failure_returns_only_status(self, build):
        build.return_value.open.side_effect = OSError("private detail")
        result = gm.status()
        self.assertEqual(result["status"], "local_debug_endpoint_unavailable_or_invalid")
        self.assertNotIn("private detail", str(result))


if __name__ == "__main__":
    unittest.main()
