import ast
import copy
from pathlib import Path
import tempfile
import unittest
from bridge_installation_intake import InstallationIntake, GrantEvidence, plan_digest

NOW = 1800000000
PID = "coldwatch-install-0001"
CP = "c"*64

def plan():
    return {"version":2,"plan_id":PID,"checkpoint":CP,"candidate_commit":"d"*40,
            "baseline_sha256":"b"*64,"expires_at":NOW+600,
            "steps":[{"step_id":"step-fetch","operation":"git_fetch","target_ref":"approved-git-source",
                       "artifact_sha256":"a"*64,"expected_before_sha256":"b"*64,"timeout_seconds":30},
                      {"step_id":"step-clasp","operation":"clasp_push","target_ref":"approved-capture-project",
                       "artifact_sha256":"a"*64,"expected_before_sha256":"b"*64,"timeout_seconds":30},
                      {"step_id":"step-verify","operation":"verify","target_ref":"approved-capture-project",
                       "artifact_sha256":"a"*64,"expected_before_sha256":"a"*64,"timeout_seconds":30}]}

class Backend:
    def __init__(self, p):
        self.plan=copy.deepcopy(p)
        self.grant=None
        self.decisions=set()
        self.executed=[]
        self.verify=True
        self.revoke_inside=False
        self.fail=False
    def resolve_plan(self, pid):
        return copy.deepcopy(self.plan)
    def verified_grant(self, p, digest):
        return self.grant
    def resource_keys(self, p):
        # Fixture-only canonical target namespace.
        return tuple(sorted({"fixture:"+s["target_ref"] for s in p["steps"]}))
    def request_owner_decision(self, p, digest):
        self.decisions.add(digest)
    def execute_step(self, p, s, grant, attempt, guard):
        if self.revoke_inside:
            self.grant=None
        if not guard():
            raise PermissionError("fixture revoked")
        self.executed.append(s["step_id"])
        if self.fail:
            raise RuntimeError("fixture uncertain")
        return "receipt-"+attempt
    def verify_step(self, p, s, attempt, receipt):
        return self.verify and receipt=="receipt-"+attempt

class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now=NOW
        self.db=Path(self.tmp.name)/"state.db"
        self.i=InstallationIntake(self.db,clock=lambda:self.now)
        self.p=plan()
        self.d=plan_digest(self.p)
        self.b=Backend(self.p)
        self.req={"id":"request-0001","action":"installation_submit","plan_id":PID,
                  "plan_sha256":self.d,"checkpoint":CP}
    def submit(self):
        return self.i.handle(self.req)
    def approve(self, **changes):
        fields=dict(grant_id="verified-grant-0001",plan_id=PID,plan_sha256=self.d,
                    checkpoint=CP,issued_at=NOW-1,expires_at=NOW+300)
        fields.update(changes)
        self.b.grant=GrantEvidence(**fields)
    def tick(self):
        return self.i.advance(PID,self.b)
    def test_submission_no_backend_no_write(self):
        self.assertEqual(self.submit()["status"],"WAITING_TRUSTED_BACKEND")
        self.assertEqual(self.i.advance(PID)["status"],"WAITING_TRUSTED_BACKEND")
        self.assertEqual(self.b.executed,[])
    def test_existing_watch_execute_hook(self):
        # Execute only the reviewed function with fixture state, not the watcher.
        tree=ast.parse(Path(__file__).with_name("watch.py").read_text())
        node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="execute")
        code=compile(ast.Module(body=[node],type_ignores=[]),"watch-fixture","exec",flags=0x1000000)
        ns={"STATE_DIR":Path(self.tmp.name)/"watch"}
        exec(code,ns)
        r=ns["execute"](self.req,Path(self.tmp.name))
        self.assertEqual(r["status"],"WAITING_TRUSTED_BACKEND")

    def test_fifo_rejects_installation_from_another_document(self):
        from unittest.mock import patch
        from bridge_queue import BridgeQueue
        import watch

        root = Path(self.tmp.name)
        queue = BridgeQueue(root / 'bridge_queue.db')
        results = root / 'results'
        results.mkdir()
        ident = self.req['id']
        queue.enqueue_request(ident, 'chatgpt', 'other-document', 'a' * 64,
                              self.req['action'], self.req)
        with patch.object(watch, 'STATE_DIR', root), patch.object(watch, 'deliver', return_value=(False, results)):
            self.assertTrue(watch.execute_next_queued_task(
                None, queue, results, root / 'requests.json', 'auto', True, False))
        self.assertEqual(queue.get_request(ident)['status'], 'FAILED')
        self.assertFalse((root / 'installation_intake.db').exists())

    def test_status_is_durable_and_non_authorizing(self):
        self.submit()
        other=InstallationIntake(self.db)
        r=other.handle(dict(self.req,action="installation_status"))
        self.assertEqual(r["status"],"WAITING_TRUSTED_BACKEND")
        self.assertIs(r["submission_authorizes_write"],False)
    def test_repeated_submission_and_plan_conflict(self):
        first=self.submit()
        self.assertEqual(first,self.i.handle(dict(self.req,id="request-0002")))
        self.assertEqual(self.i.handle(dict(self.req,plan_sha256="e"*64))["status"],"INSTALLATION_PLAN_CONFLICT")
    def test_reject_commands_and_caller_approval(self):
        for extra in [{"script":"echo unsafe"},{"approved":True},{"grant_id":"forged-grant"},
                      {"manifest_path":"/tmp/fake"},{"device_requirement":"foreground"}]:
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                self.i.handle(dict(self.req,**extra))
    def test_unapproved_plan_requests_decision_without_execution(self):
        self.submit()
        self.assertEqual(self.tick()["status"],"WAITING_APPROVAL")
        self.assertEqual(self.tick()["status"],"WAITING_APPROVAL")
        self.assertEqual(self.b.decisions,{self.d})
        self.assertEqual(self.b.executed,[])
    def test_one_valid_grant_three_ordered_steps(self):
        self.submit();self.tick();self.approve()
        self.assertEqual(self.tick()["status"],"READY")
        self.assertEqual(self.tick()["verified_steps"],2)
        self.assertEqual(self.tick()["status"],"VERIFIED")
        self.assertEqual(self.tick()["status"],"VERIFIED")
        self.assertEqual(self.b.executed,["step-fetch","step-clasp","step-verify"])
        self.assertEqual(len(self.b.decisions),1)
    def test_wrong_checkpoint_or_digest_never_executes(self):
        self.submit()
        self.approve(checkpoint="f"*64)
        self.assertEqual(self.tick()["status"],"WAITING_APPROVAL")
        self.approve(plan_sha256="f"*64)
        self.assertEqual(self.tick()["status"],"WAITING_APPROVAL")
        self.assertEqual(self.b.executed,[])
    def test_expired_grant_never_executes(self):
        self.submit();self.approve(expires_at=NOW)
        self.assertEqual(self.tick()["status"],"WAITING_APPROVAL")
        self.assertEqual(self.b.executed,[])
    def test_manifest_changed_fails_closed(self):
        self.submit();self.approve()
        self.b.plan["steps"][1]["target_ref"]="changed-project"
        self.assertEqual(self.tick()["status"],"PLAN_REJECTED")
        self.assertEqual(self.b.executed,[])
    def test_plan_changed_after_first_step_stops(self):
        self.submit();self.approve();self.tick()
        self.b.plan["steps"][1]["target_ref"]="changed-project"
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.b.executed,["step-fetch"])
    def test_revocation_between_steps_stops(self):
        self.submit();self.approve();self.tick();self.b.grant=None
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.b.executed,["step-fetch"])
    def test_grant_replaced_between_steps_stops(self):
        self.submit();self.approve();self.tick()
        self.approve(grant_id="different-grant-0001")
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
    def test_revocation_inside_adapter_prevents_side_effect(self):
        self.submit();self.approve();self.b.revoke_inside=True
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.b.executed,[])
    def test_failed_readback_never_advances_or_retries(self):
        self.submit();self.approve();self.b.verify=False
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.tick()["verified_steps"],0)
        self.assertEqual(self.b.executed,["step-fetch"])
    def test_ambiguous_execution_never_replays(self):
        self.submit();self.approve();self.b.fail=True
        self.assertEqual(self.tick()["status"],"RECONCILIATION_REQUIRED")
        self.tick()
        self.assertEqual(self.b.executed,["step-fetch"])
    def test_interrupted_claim_requires_reconciliation(self):
        self.submit();self.approve()
        with self.i._connect() as c:
            c.execute("UPDATE installation_packages SET status='RUNNING',attempt_id='fixture' WHERE plan_id=?",(PID,))
        self.assertEqual(self.tick()["status"],"RUNNING")
        self.assertEqual(self.i.reconcile_interrupted(PID)["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.b.executed,[])
    def test_expired_plan_rejected(self):
        self.submit();self.now=NOW+600
        self.assertEqual(self.tick()["status"],"PLAN_REJECTED")
    def test_unknown_operation_cannot_be_admitted(self):
        self.p["steps"][0]["operation"]="shell"
        self.b.plan=self.p;self.req["plan_sha256"]=plan_digest(self.p)
        self.submit()
        self.assertEqual(self.tick()["status"],"PLAN_REJECTED")
    def test_required_final_verification(self):
        self.p["steps"].pop()
        self.b.plan=self.p;self.req["plan_sha256"]=plan_digest(self.p)
        self.submit()
        self.assertEqual(self.tick()["status"],"PLAN_REJECTED")

if __name__=="__main__":
    unittest.main()
