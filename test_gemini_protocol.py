#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest

from gemini_protocol import (
    REQUEST_START_TOKEN,
    REQUEST_END_TOKEN,
    RESPONSE_START_TOKEN,
    RESPONSE_END_TOKEN,
    MAX_RESPONSE_PAYLOAD_CHARS,
    parse_gemini_requests,
    format_gemini_response,
    checked_path,
    SecurityError,
)


class TestGeminiProtocol(unittest.TestCase):
    def test_parse_gemini_requests(self):
        req = {"id": "gemini_req_001", "action": "list_files", "path": "/root/projects"}
        text = f"Some header chat\n{REQUEST_START_TOKEN}\n{json.dumps(req)}\n{REQUEST_END_TOKEN}\nTail chat"
        parsed = parse_gemini_requests(text)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["id"], "gemini_req_001")
        self.assertEqual(parsed[0]["action"], "list_files")

    def test_format_gemini_response_bounded(self):
        # 100,000 character output must be strictly bounded to <= 32,768 characters
        large_content = "X" * 100_000
        res = {"status": "completed", "action": "read_file", "result": {"content": large_content}}
        formatted = format_gemini_response("gemini_req_large", res)
        self.assertLessEqual(len(formatted), MAX_RESPONSE_PAYLOAD_CHARS)
        self.assertTrue(formatted.startswith(RESPONSE_START_TOKEN))
        self.assertTrue(formatted.endswith(RESPONSE_END_TOKEN))

    def test_format_gemini_response_json_expansion_bounded(self):
        # Null bytes expand 6x in JSON (\u0000)
        tricky_content = "\x00" * 15_000
        res = {"status": "completed", "action": "read_file", "result": {"content": tricky_content}}
        formatted = format_gemini_response("gemini_req_nulls", res)
        self.assertLessEqual(len(formatted), MAX_RESPONSE_PAYLOAD_CHARS)

    def test_checked_path_rejects_sensitive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "token.json").write_text("secret")
            with self.assertRaises(SecurityError):
                checked_path(root / "token.json", allowed_roots=[root])


class TestGeminiDiagnosticBoundaries(unittest.TestCase):
    @staticmethod
    def document(chunks):
        blocks = []; index = 1
        for chunk in chunks:
            end = index + len(chunk.encode('utf-16-le')) // 2
            blocks.append({'paragraph': {'elements': [
                {'startIndex': index, 'endIndex': end, 'textRun': {'content': chunk}}
            ]}, 'startIndex': index, 'endIndex': end})
            index = end
        return {'revisionId': 'revision-1', 'body': {'content': blocks}}

    def slot(self):
        import gemini_protocol as g
        return g.DIAGNOSTIC_SECTION_START + '\nold status 🌓\n' + g.DIAGNOSTIC_SECTION_END + '\n'

    def test_non_bmp_prefix_and_body_use_utf16_offsets(self):
        import gemini_protocol as g
        prefix = '😀 header\n'; slot = self.slot()
        span = g._find_gemini_diagnostic_span(self.document([prefix + slot + 'tail\n']))
        self.assertEqual(span, (1 + len(prefix.encode('utf-16-le')) // 2,
                               1 + len((prefix + slot).encode('utf-16-le')) // 2))

    def test_styled_runs_split_markers_and_unicode(self):
        import gemini_protocol as g
        prefix = '😀\n'; slot = self.slot()
        doc = self.document([prefix, slot[:12], slot[12:-9], slot[-9:], 'tail\n'])
        self.assertEqual(g._find_gemini_diagnostic_span(doc),
                         (1 + len(prefix.encode('utf-16-le')) // 2,
                          1 + len((prefix + slot).encode('utf-16-le')) // 2))

    def test_inline_tokens_preserve_request_text(self):
        import gemini_protocol as g
        prefix = 'script prints ' + g.DIAGNOSTIC_SECTION_START + ' and ' + g.DIAGNOSTIC_SECTION_END + '\n'
        span = g._find_gemini_diagnostic_span(self.document([prefix + self.slot()]))
        self.assertEqual(span[0], 1 + len(prefix))

    def test_inline_mentions_without_slot_allow_new_slot(self):
        import gemini_protocol as g
        text = 'Tokens: ' + g.DIAGNOSTIC_SECTION_START + ', ' + g.DIAGNOSTIC_SECTION_END + '\n'
        self.assertIsNone(g._find_gemini_diagnostic_span(self.document([text])))

    def test_ambiguous_partial_and_reversed_boundaries_fail_closed(self):
        import gemini_protocol as g
        from latest_response_slot import SlotError
        for text in [self.slot() * 2, g.DIAGNOSTIC_SECTION_START + '\n',
                     g.DIAGNOSTIC_SECTION_END + '\n',
                     g.DIAGNOSTIC_SECTION_END + '\nx\n' + g.DIAGNOSTIC_SECTION_START + '\n']:
            with self.subTest(text=text), self.assertRaises(SlotError):
                g._find_gemini_diagnostic_span(self.document([text]))

    def test_invalid_index_mapping_is_rejected(self):
        import gemini_protocol as g
        from latest_response_slot import SlotError
        doc = self.document([self.slot()])
        doc['body']['content'][0]['paragraph']['elements'][0]['endIndex'] -= 1
        with self.assertRaises(SlotError):
            g._find_gemini_diagnostic_span(doc)

    def test_non_text_gap_within_slot_is_rejected(self):
        import gemini_protocol as g
        from latest_response_slot import SlotError
        doc = self.document([g.DIAGNOSTIC_SECTION_START + '\n',
                             'payload\n' + g.DIAGNOSTIC_SECTION_END + '\n'])
        row = doc['body']['content'][1]['paragraph']['elements'][0]
        row['startIndex'] += 5; row['endIndex'] += 5
        with self.assertRaises(SlotError):
            g._find_gemini_diagnostic_span(doc)

    def client(self, doc):
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"documentId":"doc"}'
        opener = MagicMock(); opener.open.return_value = response
        return SimpleNamespace(get_doc=lambda _: doc, opener=opener,
                               token_mgr=SimpleNamespace(get_access_token=lambda: 'offline-test-token'))

    def test_sync_uses_revision_and_correct_unicode_range(self):
        import gemini_protocol as g
        prefix = '😀\n'; slot = self.slot()
        client = self.client(self.document([prefix + slot + 'tail\n']))
        self.assertTrue(g.sync_gemini_response_to_doc(client, 'doc', 'gemini_unicode_test',
                        {'status': 'completed', 'action': 'run', 'result': {'output': 'ok 😀'}}))
        patch = json.loads(client.opener.open.call_args.args[0].data)
        self.assertEqual(patch['writeControl'], {'requiredRevisionId': 'revision-1'})
        self.assertEqual(patch['requests'][0]['deleteContentRange']['range'],
                         {'startIndex': 4, 'endIndex': 1 + len((prefix + slot).encode('utf-16-le')) // 2})

    def test_ambiguous_sync_never_sends_write(self):
        import gemini_protocol as g
        client = self.client(self.document([self.slot() * 2]))
        self.assertFalse(g.sync_gemini_response_to_doc(client, 'doc', 'gemini_ambiguous_test', {}))
        client.opener.open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
