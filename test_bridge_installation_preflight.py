import copy
import unittest

from bridge_installation_preflight import compare_preflight, retry_disposition


FIXTURES = {
    "github": {"repository": "owner/repo", "commit": "a"*40, "tree": "b"*40},
    "clasp": {"project_id": "capture-project", "files": {"a.gs": "a"*64}},
    "render": {"service_id": "srv-test", "commit": "a"*40,
               "configuration_sha256": "c"*64},
    "dependency": {"environment_id": "venv-test", "manager": "pip",
                   "package": "example", "version": "1.2.3",
                   "artifact_sha256": "d"*64},
}


class PreflightTests(unittest.TestCase):
    def test_all_four_exact_matches_are_not_approval(self):
        for kind, expected in FIXTURES.items():
            with self.subTest(kind=kind):
                result = compare_preflight(kind, expected, copy.deepcopy(expected))
                self.assertEqual(result["status"], "EVIDENCE_MATCH")
                self.assertEqual(result["expected_sha256"], result["observed_sha256"])
                self.assertFalse(result["write_authorized"])
                self.assertFalse(result["execution_verified"])

    def test_wrong_github_commit(self):
        a = FIXTURES["github"]
        self.assertEqual(compare_preflight("github", a, dict(a, commit="f"*40))
                         ["mismatched_fields"], ["commit"])

    def test_clasp_extra_file(self):
        a = FIXTURES["clasp"]
        self.assertEqual(compare_preflight("clasp", a, dict(a, files={
            **a["files"], "extra.gs": "b"*64}))["mismatched_fields"], ["files"])

    def test_wrong_clasp_project(self):
        a = FIXTURES["clasp"]
        self.assertEqual(compare_preflight("clasp", a, dict(a, project_id="wrong"))
                         ["mismatched_fields"], ["project_id"])

    def test_render_wrong_service_and_config(self):
        a = FIXTURES["render"]
        self.assertEqual(compare_preflight("render", a, dict(a,
            service_id="srv-other", configuration_sha256="f"*64))
            ["mismatched_fields"], ["configuration_sha256", "service_id"])

    def test_dependency_version_drift(self):
        a = FIXTURES["dependency"]
        self.assertEqual(compare_preflight("dependency", a, dict(a, version="2.0"))
                         ["mismatched_fields"], ["version"])

    def test_missing_or_extra_fields_rejected(self):
        for kind, a in FIXTURES.items():
            for b in ({}, dict(a, approved=True)):
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    compare_preflight(kind, a, b)

    def test_invalid_paths_rejected(self):
        a = FIXTURES["clasp"]
        for path in ("../a.gs", "/a.gs", "a//b.gs"):
            with self.assertRaises(ValueError):
                compare_preflight("clasp", a, dict(a, files={path: "a"*64}))

    def test_order_independent_hash(self):
        a = FIXTURES["github"]
        b = dict(reversed(list(a.items())))
        self.assertEqual(compare_preflight("github", a, b)["status"],
                         "EVIDENCE_MATCH")

    def test_read_retry_honors_backoff_and_limit(self):
        self.assertEqual(retry_disposition(read_only=True, http_status=423),
                         {"action": "RETRY_READ", "delay_seconds": 2})
        self.assertEqual(retry_disposition(read_only=True, http_status=429,
                         retry_after_seconds=20)["delay_seconds"], 20)
        self.assertEqual(retry_disposition(read_only=True, http_status=503,
                         attempt=3)["action"], "STOP")
        self.assertEqual(retry_disposition(read_only=True, http_status=429,
                         retry_after_seconds=120)["action"], "DEFER")

    def test_mutation_never_automatically_replayed(self):
        for status in (None, 423, 429, 500, 503):
            self.assertEqual(retry_disposition(read_only=False, http_status=status)
                             ["action"], "RECONCILE")

    def test_permanent_read_errors_stop(self):
        for status in (400, 401, 403, 404):
            self.assertEqual(retry_disposition(read_only=True, http_status=status)
                             ["action"], "STOP")


if __name__ == "__main__":
    unittest.main()
