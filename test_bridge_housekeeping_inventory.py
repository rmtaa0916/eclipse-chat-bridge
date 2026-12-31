import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from housekeeping import A, B
from bridge_housekeeping_inventory import inventory

def document(text):
    return {"revisionId": "test-revision", "body": {"content": [
        {"sectionBreak": {}, "endIndex": 1},
        {"paragraph": {"elements": [{
            "startIndex": 1, "endIndex": 1+len(text.encode("utf-16-le"))//2,
            "textRun": {"content": text}
        }]}}
    ]}}

class InventoryTests(unittest.TestCase):
    def test_reason_and_retention(self):
        state = {}
        blocks = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for i in range(9):
                q = {"id": f"request_{i:08d}", "action": "list_files"}
                blocks.append(A+"\n"+json.dumps(q)+"\n"+B+"\n")
                if i != 1:
                    state[q["id"]] = {
                        "status": "completed",
                        "sha256": hashlib.sha256(json.dumps(q, sort_keys=True).encode()).hexdigest()
                    }
                if i != 2:
                    (root/(q["id"]+".json")).write_text(json.dumps({"status": "completed"}))
            state["request_00000003"]["sha256"] = "wrong"
            report = inventory(document("Intro 🚀\n"+"".join(blocks)), state, root)
            self.assertEqual(report["block_counts"]["standard_request"], 9)
            self.assertEqual(report["standard_request_reasons"], {
                "eligible_under_existing_request_checks": 1,
                "missing_local_state": 1,
                "missing_or_unsafe_receipt": 1,
                "fingerprint_mismatch": 1,
                "retained_recent": 5,
            })
            self.assertEqual(report["existing_housekeeping_preview"]["request_blocks"], 1)
            self.assertEqual(report["mutations"], 0)

    def test_legacy_receipt_is_review_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ident = "legacy_00000001"
            local = {"status": "completed", "action": "run"}
            (root/(ident+".json")).write_text(json.dumps(local))
            text = ("[BRIDGE MANAGED INSTRUCTIONS START V1]\n"
                    "Current policy\n[BRIDGE MANAGED INSTRUCTIONS END V1]\n"
                    + A + json.dumps({"id": ident}) + B + "\n"
                    + "<<<ECLIPSE_BRIDGE_RECOVERY_RECEIPT_V1>>> "
                    + json.dumps({"request_id": ident, "result": local}) + "\n")
            report = inventory(document(text), {}, root)
            self.assertEqual(report["block_counts"]["legacy_inline_request"], 1)
            self.assertEqual(report["recovery_receipt_evidence"],
                             {"matching_local_receipt_review_only": 1})
            self.assertEqual(report["existing_housekeeping_preview"]["removed_planned"], 0)

if __name__ == "__main__":
    unittest.main()
