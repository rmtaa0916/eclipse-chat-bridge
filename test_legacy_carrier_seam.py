"""Targeted checks for the recovery branch's intentionally disconnected carrier seam."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import watch
from bridge_queue import BridgeQueue
from bridge_receipt_recovery import DOC_ID, load_candidate
from bridge_status_panel import snapshot


class CarrierSeamTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "bridge_queue.db"
        self.queue = BridgeQueue(self.db)
        self.results = self.root / "results"
        self.results.mkdir()
        self.id = "carrier_test_01"
        self.payload = {"id": self.id, "action": "run", "script": "must not execute"}
        self.fp = "b" * 64

    def raw_carrier_row(self, status="QUEUED", result=None):
        # Synthetic malformed/adversarial fixture. No production queue is used.
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,result,enqueued_at,completed_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (self.id, "https", DOC_ID, self.fp, "run", json.dumps(self.payload), status,
                 json.dumps(result) if result else None, 1, 2 if result else None),
            )

    def test_ordinary_enqueue_cannot_activate_new_carriers(self):
        for carrier in ("https", "github_v3", "encrypted_v2"):
            status, _ = self.queue.enqueue_request(self.id, carrier, "bridge:remote:" + "a"*64,
                                                   self.fp, "run", self.payload)
            self.assertEqual(status, "REJECTED")
        self.assertIsNone(self.queue.get_request(self.id))

    def test_malformed_carrier_row_not_executed_or_delivered_to_docs(self):
        self.raw_carrier_row()
        client = Mock()
        with patch.object(watch, "execute", side_effect=AssertionError("no execution")) as run, \
             patch.object(watch, "sync_response_to_doc", side_effect=AssertionError("no Docs delivery")), \
             patch.object(watch, "deliver", side_effect=AssertionError("no clipboard delivery")):
            self.assertTrue(watch.execute_next_queued_task(client, self.queue, self.results,
                            self.root/"requests.json", "auto", False, False))
            run.assert_not_called()
        row = self.queue.get_request(self.id)
        self.assertEqual(row["status"], "FAILED")
        self.assertEqual(row["doc_synced"], 0)
        self.assertFalse(json.loads(row["result"])["executed"])
        self.assertIsNone(self.queue.fetch_next_fifo())
        client.get_doc.assert_not_called()

    def test_docs_status_panel_cannot_read_carrier_row_even_with_matching_doc(self):
        self.raw_carrier_row()
        reply = snapshot(self.queue, DOC_ID, {"id":"status_test_01","action":"request_status",
                                             "request_id":self.id}, 1)
        self.assertEqual(reply["status"], "NOT_FOUND")

    def test_docs_receipt_recovery_excludes_carrier_even_with_matching_doc(self):
        result = {"action":"run","status":"completed","result":{"exit_code":0}}
        self.raw_carrier_row(status="COMPLETED", result=result)
        (self.results/(self.id+".json")).write_text(json.dumps(result))
        self.assertIsNone(load_candidate(self.db, self.results, self.id))

    def test_legacy_docs_path_remains_available(self):
        status, _ = self.queue.enqueue_request(self.id, "chatgpt", DOC_ID, self.fp,
                                               "run", self.payload)
        self.assertEqual(status, "ENQUEUED")
        self.assertEqual(self.queue.fetch_next_fifo()["protocol"], "chatgpt")

if __name__ == "__main__":
    unittest.main()
