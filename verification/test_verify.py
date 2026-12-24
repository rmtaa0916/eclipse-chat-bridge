import json
import pathlib
import sys
import tempfile
import unittest
import verify

POLICY=json.loads((pathlib.Path(__file__).with_name("policy.json")).read_text())

class SelectorTests(unittest.TestCase):
    def test_low(self):
        p=verify.select(POLICY, ["README.md"], "dev")
        self.assertEqual(p["risk"],"low")
        self.assertEqual([c["id"] for c in p["checks"]],["selector-tests"])

    def test_unknown_fails_conservatively(self):
        p=verify.select(POLICY,["new-unknown.xyz"],"merge")
        self.assertEqual(p["risk"],"critical")
        self.assertIn("new-unknown.xyz",p["unknown_paths"])
        self.assertIn("verification-loom",[c["id"] for c in p["checks"]])
        self.assertIn("rust-baseline",[c["id"] for c in p["checks"]])

    def test_transitive_dependencies(self):
        p=verify.select(POLICY,["rust-experiment/src/production_review.rs"],"merge")
        self.assertTrue({"authorization","dispatch","worker","docs"}.issubset(p["components"]))
        self.assertEqual(p["risk"],"critical")

    def test_policy_changes_not_docs_only(self):
        p=verify.select(POLICY,["AGENTS.md"],"merge")
        self.assertIn("authorization",p["components"])

    def test_empty_release_comprehensive(self):
        p=verify.select(POLICY,[],"production")
        self.assertIn("verification-loom",[c["id"] for c in p["checks"]])

    def test_missing_high_risk_kind_blocks(self):
        q=json.loads(json.dumps(POLICY))
        q["high_risk_required"]["merge"].append("formal-proof")
        self.assertTrue(verify.select(q,["new.xyz"],"merge")["blockers"])

    def test_deterministic(self):
        paths=["README.md","rust-experiment/src/production_review.rs","README.md"]
        self.assertEqual(verify.select(POLICY,paths,"merge"),verify.select(POLICY,paths[::-1],"merge"))

    def test_postdeploy_cannot_false_green(self):
        p=verify.select(POLICY,[],"post-deploy")
        self.assertEqual([c["id"] for c in p["checks"]],["verification-postdeploy"])

class RunnerTests(unittest.TestCase):
    def run_code(self, code, timeout=5, limit=4096):
        return verify.capture([sys.executable,"-B","-c",code],".",timeout,limit)

    def test_success(self):
        r=self.run_code("print('ok')")
        self.assertEqual(r["status"],"passed")
        self.assertIn("ok",r["output"])

    def test_failure_not_retried(self):
        r=self.run_code("print('counterexample');raise SystemExit(1)")
        self.assertEqual((r["status"],r["retries"]),("failed",0))
        self.assertIn("counterexample",r["output"])

    def test_timeout(self):
        self.assertEqual(self.run_code("import time;time.sleep(10)",0.2)["status"],"timeout")

    def test_log_cap_first_last(self):
        r=self.run_code("print('FIRST'+'X'*400000+'LAST')")
        self.assertTrue(r["truncated"])
        self.assertLess(len(r["output"]),4200)
        self.assertIn("FIRST",r["output"])
        self.assertIn("LAST",r["output"])

    def test_missing_binary(self):
        r=verify.capture(["/definitely/nonexistent/verification/tool"],".",1)
        self.assertEqual(r["status"],"unsupported")

if __name__ == "__main__":
    unittest.main()
