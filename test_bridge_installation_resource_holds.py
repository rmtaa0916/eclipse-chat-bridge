"""Durable holds exercised against synthetic targets; no provider operations."""
from pathlib import Path
import tempfile
import unittest

from bridge_installation_intake import InstallationIntake, GrantEvidence, plan_digest
from bridge_installation_worker import InstallationWorker
import test_bridge_installation_intake as fixture


class ResourceHoldTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/"queue.db"
        self.now = fixture.NOW
        self.intake = InstallationIntake(self.db, clock=lambda:self.now)

    def package(self, suffix, *, independent=False, approve=True):
        p = fixture.plan()
        p["plan_id"] = "resource-package-"+suffix
        if independent:
            for s in p["steps"]:
                s["target_ref"] += "-"+suffix
        d = plan_digest(p)
        b = fixture.Backend(p)
        if approve:
            b.grant = GrantEvidence("resource-grant-"+suffix,p["plan_id"],d,
                                    p["checkpoint"],self.now-1,self.now+300)
        self.intake.handle({"id":"resource-request-"+suffix,"action":"installation_submit",
                            "plan_id":p["plan_id"],"plan_sha256":d,"checkpoint":p["checkpoint"]})
        return p["plan_id"],b

    def tick(self, pair, intake=None):
        return (intake or self.intake).advance(*pair)

    def test_conflicting_package_waits_across_steps_and_restart(self):
        a,b = self.package("aaa"),self.package("bbb")
        self.assertEqual(self.tick(a)["status"],"READY")
        reopened = InstallationIntake(self.db, clock=lambda:self.now)
        self.assertEqual(self.tick(b,reopened)["status"],"WAITING_RESOURCE")
        self.assertEqual(b[1].executed,[])
        self.assertEqual(self.tick(a,reopened)["status"],"READY")
        self.assertEqual(self.tick(b,reopened)["status"],"WAITING_RESOURCE")
        self.assertEqual(self.tick(a,reopened)["status"],"VERIFIED")
        self.assertEqual(self.tick(b,reopened)["status"],"READY")

    def test_independent_packages_can_progress(self):
        a,b = self.package("aaa"),self.package("bbb",independent=True)
        self.assertEqual(self.tick(a)["status"],"READY")
        self.assertEqual(self.tick(b)["status"],"READY")

    def test_uncertain_holds_survive_restart(self):
        a,b = self.package("aaa"),self.package("bbb")
        a[1].fail = True
        self.assertEqual(self.tick(a)["status"],"RECONCILIATION_REQUIRED")
        reopened=InstallationIntake(self.db,clock=lambda:self.now)
        self.assertEqual(self.tick(b,reopened)["status"],"WAITING_RESOURCE")
        self.assertEqual(b[1].executed,[])

    def test_revocation_retains_holds(self):
        a,b = self.package("aaa"),self.package("bbb")
        self.tick(a)
        a[1].grant=None
        self.assertEqual(self.tick(a)["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(self.tick(b)["status"],"WAITING_RESOURCE")

    def test_no_grant_no_hold(self):
        a,b = self.package("aaa",approve=False),self.package("bbb")
        self.assertEqual(self.tick(a)["status"],"WAITING_APPROVAL")
        self.assertEqual(self.tick(b)["status"],"READY")

    def test_changed_resource_mapping_stops_package(self):
        a=self.package("aaa")
        self.tick(a)
        a[1].resource_keys=lambda p: ("changed-resource",)
        self.assertEqual(self.tick(a)["status"],"RECONCILIATION_REQUIRED")
        self.assertEqual(len(a[1].executed),1)

    def test_legacy_uncertain_package_blocks_new_claim(self):
        a,b=self.package("aaa"),self.package("bbb",independent=True)
        with self.intake._connect() as conn:
            conn.execute("UPDATE installation_packages SET status='RECONCILIATION_REQUIRED',grant_id='legacy-grant' WHERE plan_id=?",(a[0],))
        self.assertEqual(self.tick(b)["status"],"WAITING_RESOURCE")

    def test_invalid_resource_mapping_never_dispatches(self):
        a=self.package("aaa")
        a[1].resource_keys=lambda p: ()
        self.assertEqual(self.tick(a)["status"],"PLAN_REJECTED")
        self.assertEqual(a[1].executed,[])

    def test_worker_respects_resource_wait_backoff(self):
        a,b=self.package("aaa"),self.package("bbb")
        self.tick(a)
        self.tick(b)
        # Finish a, then wait before retrying b through the worker.
        self.tick(a);self.tick(a)
        w=InstallationWorker(self.intake,b[1])
        self.assertEqual(w.tick()["status"],"INSTALLATION_WORKER_IDLE")
        self.now+=10
        self.assertEqual(w.tick()["status"],"READY")

if __name__=="__main__":
    unittest.main()
