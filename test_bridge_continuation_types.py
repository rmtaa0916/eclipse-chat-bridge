"""Contract tests for shared continuation data models; no browser required."""
import hashlib
import unittest
from dataclasses import FrozenInstanceError

from bridge_continuation_types import DOMState, StepResult


class ContinuationTypesTests(unittest.TestCase):
    def test_normalized_snapshot(self):
        state = DOMState.from_dict({
            "url": "https://example.org/conversation",
            "title": "Example", "assistantCount": 2,
            "lastAssistantText": "result", "hasComposer": True,
            "hasSendButton": True,
        })
        self.assertEqual(state.assistant_count, 2)
        self.assertEqual(state.last_assistant_text, "result")
        self.assertTrue(state.has_composer)
        self.assertTrue(state.has_send_button)
        self.assertFalse(state.is_streaming)
        self.assertFalse(state.has_continue_button)
        self.assertEqual(state.message_hash(), hashlib.sha256(b"2:result").hexdigest())

    def test_defaults_and_hash_identity(self):
        empty = DOMState.from_dict({})
        self.assertEqual(empty.assistant_count, 0)
        self.assertEqual(empty.last_assistant_text, "")
        self.assertEqual(empty.message_hash(), DOMState.from_dict({"title": "changed"}).message_hash())
        self.assertNotEqual(empty.message_hash(), DOMState.from_dict({"assistantCount": 1}).message_hash())

    def test_poll_result_is_immutable(self):
        result = StepResult("waiting")
        self.assertEqual((result.detail, result.reply, result.assistant_count), ("", "", 0))
        with self.assertRaises(FrozenInstanceError):
            result.action = "complete"

    def test_legacy_imports_remain_compatible(self):
        from bridge_chatgpt_continuation import DOMState as LegacyState, StepResult as LegacyResult
        self.assertIs(LegacyState, DOMState)
        self.assertIs(LegacyResult, StepResult)


if __name__ == "__main__":
    unittest.main()
