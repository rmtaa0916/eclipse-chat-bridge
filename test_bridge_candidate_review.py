import ast
import copy
import json
import unittest
from pathlib import Path
from bridge_candidate_review import review_plan

def fixture():
    return {"repository":"example/project","candidate_commit":"a"*40,"baseline_commit":"b"*40,"checkpoint":"checkpoint-01",
            "files":[{"path":"src/helper.py","operation":"patch_text","before_sha256":"c"*64,"after_sha256":"d"*64}],
            "test_scope":{"test_id":"bounded-regression","timeout_seconds":30,"restore_required":True}}

class CandidateReviewTests(unittest.TestCase):
    def test_review_does_not_authorize(self):
        r=review_plan(json.dumps(fixture()))
        for k in ("manifest_verified","approval_verified","write_authorized","execution_available"):
            self.assertIs(r[k],False)
        self.assertEqual(r["status"],"REVIEW_ONLY_NOT_ADMITTED")
    def test_deterministic_digest(self):
        p=fixture()
        self.assertEqual(review_plan(json.dumps(p))["review_sha256"],review_plan(json.dumps(p,sort_keys=True))["review_sha256"])
    def test_digest_changes_with_checkpoint(self):
        p=fixture();a=review_plan(json.dumps(p))["review_sha256"];p["checkpoint"]="checkpoint-02"
        self.assertNotEqual(a,review_plan(json.dumps(p))["review_sha256"])
    def test_digest_changes_with_scope(self):
        p=fixture();a=review_plan(json.dumps(p))["review_sha256"];p["test_scope"]["timeout_seconds"]=31
        self.assertNotEqual(a,review_plan(json.dumps(p))["review_sha256"])
    def test_bad_paths(self):
        for path in ("../helper.py","/root/helper.py","src/../x.py","src//x.py",".env","src/credentials.json","src/approval.py"):
            with self.subTest(path=path):
                p=fixture();p["files"][0]["path"]=path
                with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_no_approval_injection(self):
        p=fixture();p["approved"]=True
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):review_plan('{"a":1,"a":2}')
    def test_duplicate_file(self):
        p=fixture();p["files"].append(copy.deepcopy(p["files"][0]))
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_unsupported_operation(self):
        p=fixture();p["files"][0]["operation"]="run"
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_missing_patch_baseline(self):
        p=fixture();p["files"][0]["before_sha256"]=None
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_unbounded_test(self):
        p=fixture();p["test_scope"]["timeout_seconds"]=121
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_script_in_test_scope(self):
        p=fixture();p["test_scope"]["script"]="anything"
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_same_commit(self):
        p=fixture();p["baseline_commit"]=p["candidate_commit"]
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_no_change(self):
        p=fixture();p["files"][0]["after_sha256"]=p["files"][0]["before_sha256"]
        with self.assertRaises(ValueError):review_plan(json.dumps(p))
    def test_input_limit(self):
        with self.assertRaises(ValueError):review_plan(" "*16385)
    def test_menu_wiring_and_no_request_lane(self):
        src=Path(__file__).with_name("bridge_control_menu.py").read_text()
        node=ast.parse(src)
        method=next(n for n in ast.walk(node) if isinstance(n,ast.FunctionDef) and n.name=="candidate_review")
        calls={n.attr for n in ast.walk(method) if isinstance(n,ast.Attribute)}
        self.assertFalse(calls & {"submit","compose","append_doc","correction_enroll","run","write_text"})
        self.assertIn('("Candidate installation review (no execution)", self.candidate_review)',src)
    def test_menu_review_cancel_and_display(self):
        src=Path(__file__).with_name("bridge_control_menu.py").read_text()
        node=ast.parse(src)
        method=next(n for n in ast.walk(node) if isinstance(n,ast.FunctionDef) and n.name=="candidate_review")
        namespace={};exec(compile(ast.Module(body=[method],type_ignores=[]),"<menu-fixture>","exec"),namespace)
        class Fake:
            def __init__(self, raw): self.raw=raw;self.output=[];self.pauses=0
            def show(self,x):self.output.append(x)
            def ask(self,prompt):return self.raw
            def pause(self):self.pauses+=1
        canceled=Fake("");namespace["candidate_review"](canceled);self.assertEqual(canceled.pauses,0)
        review=Fake(json.dumps(fixture()));namespace["candidate_review"](review)
        self.assertEqual(review.output[-1]["status"],"REVIEW_ONLY_NOT_ADMITTED")
        self.assertEqual(review.pauses,1)
        denied=Fake("{}");namespace["candidate_review"](denied)
        self.assertEqual(denied.output[-1]["status"],"REVIEW_REJECTED")

if __name__=="__main__":unittest.main()
