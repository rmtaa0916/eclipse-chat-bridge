import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from bridge_installation_evidence import collect_clasp_stage
from bridge_installation_preflight import compare_preflight


class StageEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        (self.root / "appsscript.json").write_text("{}")
        (self.root / "main.gs").write_text("function example() {}")

    def collect(self):
        return collect_clasp_stage(self.root, confirmed_project_id="fixture-project")

    def test_exact_hashes(self):
        evidence = self.collect()
        self.assertEqual(evidence["files"], {
            "appsscript.json": hashlib.sha256(b"{}").hexdigest(),
            "main.gs": hashlib.sha256(b"function example() {}").hexdigest(),
        })
        self.assertEqual(compare_preflight("clasp", evidence, self.collect())
                         ["status"], "EVIDENCE_MATCH")

    def test_detect_changed_file(self):
        before = self.collect()
        (self.root / "main.gs").write_text("function revised() {}")
        self.assertEqual(compare_preflight("clasp", before, self.collect())
                         ["status"], "EVIDENCE_MISMATCH")

    def test_clasp_metadata_excluded(self):
        (self.root / ".clasp.json").write_text("not read")
        self.assertNotIn(".clasp.json", self.collect()["files"])

    def test_nested_source(self):
        (self.root / "src").mkdir()
        (self.root / "src" / "test.html").write_text("<p>fixture</p>")
        self.assertIn("src/test.html", self.collect()["files"])

    def test_symlink_file_rejected(self):
        (self.root / "linked.gs").symlink_to(self.root / "main.gs")
        with self.assertRaises(OSError):
            self.collect()

    def test_symlink_directory_rejected(self):
        (self.root / "linked").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.collect()

    def test_hardlink_rejected(self):
        os.link(self.root / "main.gs", self.root / "linked.gs")
        with self.assertRaises(ValueError):
            self.collect()

    def test_unexpected_and_sensitive_files_rejected(self):
        for name in ("notes.txt", "credentials.js"):
            with self.subTest(name=name):
                p = self.root / name
                p.write_text("not read")
                try:
                    with self.assertRaises(ValueError):
                        self.collect()
                finally:
                    p.unlink()

    def test_manifest_required(self):
        (self.root / "appsscript.json").unlink()
        with self.assertRaises(ValueError):
            self.collect()

    def test_file_size_bound(self):
        (self.root / "large.gs").write_bytes(b"x" * (2 * 1024 * 1024 + 1))
        with self.assertRaises(ValueError):
            self.collect()


if __name__ == "__main__":
    unittest.main()
