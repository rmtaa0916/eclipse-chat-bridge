import tempfile
from pathlib import Path
from threading import Barrier
import unittest

from bridge_installation_intake import InstallationIntake, GrantEvidence, plan_digest
from bridge_installation_coordinator import PackageCoordinator
import test_bridge_installation_intake as fixture


class CohortTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now=fixture.NOW
        self.intake=InstallationIntake(Path(tmp.name)/"state.db",clock=lambda:self.now)

    def package(self,suffix,*,deps=None,shared=False,approved=True):
        p=fixture.plan()
        p["plan_id"]="cohort-package-"+suffix
        if not shared:
            for s in p["steps"]:
                s["target_ref"] += "-"+suffix
        if deps is not None:
            p["depends_on"]=deps
        digest=plan_digest(p)
        b=fixture.Backend(p)
        if approved:
            b.grant=GrantEvidence("cohort-grant-"+suffix,p["plan_id"],digest,
                                   p["checkpoint"],self.now-1,self.now+300)
        self.intake.handle({"id":"cohort-request-"+suffix,"action":"installation_submit",
                            "plan_id":p["plan_id"],"plan_sha256":digest,"checkpoint":p["checkpoint"]})
        return p["plan_id"],digest,b

    def coordinator(self,*items,limit=2):
        return PackageCoordinator(self.intake,{p:b for p,d,b in items},limit=limit)

    def test_real_thread_overlap_on_independent_fixture_packages(self):
        a,b=self.package("aaa"),self.package("bbb")
        barrier=Barrier(2,timeout=3)
        for p,d,backend in (a,b):
            orig=backend.execute_step
            def execute(*args,original=orig):
                barrier.wait()
                return original(*args)
            backend.execute_step=execute
        r=self.coordinator(a,b).tick()
        self.assertEqual([x["status"] for x in r["packages"]],["READY","READY"])

    def test_conflicting_resources_are_not_selected_together(self):
        a,b=self.package("aaa",shared=True),self.package("bbb",shared=True)
        c=self.coordinator(a,b)
        self.assertEqual(len(c.tick()["packages"]),1)
        self.assertEqual(len(c.tick()["packages"]),1)
        self.assertEqual(c.tick()["packages"][0]["status"],"VERIFIED")
        self.assertEqual(c.tick()["packages"][0]["plan_id"],b[0])

    def test_parent_must_be_fully_verified(self):
        a=self.package("aaa")
        b=self.package("bbb",deps={a[0]:a[1]})
        c=self.coordinator(b,a)
        for _ in range(3):
            r=c.tick()
            self.assertEqual([x["plan_id"] for x in r["packages"]],[a[0]])
        self.assertEqual(c.tick()["packages"][0]["plan_id"],b[0])

    def test_direct_broker_cannot_bypass_predecessor(self):
        a=self.package("aaa")
        b=self.package("bbb",deps={a[0]:a[1]})
        self.assertEqual(self.intake.advance(b[0],b[2])["status"],"WAITING_DEPENDENCY")
        self.assertEqual(b[2].executed,[])

    def test_wrong_predecessor_digest_fails(self):
        a=self.package("aaa")
        b=self.package("bbb",deps={a[0]:"e"*64})
        with self.assertRaises(ValueError):
            self.coordinator(a,b).tick()

    def test_missing_dependency_fails(self):
        b=self.package("bbb",deps={"missing-package":"a"*64})
        with self.assertRaises(ValueError):
            self.coordinator(b).tick()

    def test_uncertain_package_does_not_release_conflicting_resource(self):
        a,b,c=self.package("aaa",shared=True),self.package("bbb",shared=True),self.package("ccc")
        a[2].fail=True
        coordinator=self.coordinator(a,b,c)
        r=coordinator.tick()
        self.assertEqual([x["status"] for x in r["packages"]],["RECONCILIATION_REQUIRED","READY"])
        self.assertEqual(coordinator.tick()["packages"][0]["plan_id"],c[0])
        self.assertEqual(b[2].executed,[])

    def test_no_grant_means_no_execution(self):
        a=self.package("aaa",approved=False)
        r=self.coordinator(a).tick()
        self.assertEqual(r["packages"][0]["status"],"WAITING_APPROVAL")
        self.assertEqual(a[2].executed,[])

    def test_unresolvable_package_keeps_dependants_and_holds_blocked(self):
        a = self.package("aaa", shared=True)
        b = self.package("bbb", shared=True)
        child = self.package("child", deps={a[0]: a[1]})
        other = self.package("other")
        a[2].fail = True
        self.assertEqual(self.intake.advance(a[0], a[2])["status"], "RECONCILIATION_REQUIRED")

        def unavailable(_):
            raise OSError("backend unavailable")

        a[2].resolve_plan = unavailable
        result = self.coordinator(a, b, child, other).tick()
        self.assertEqual([r["plan_id"] for r in result["packages"]], [other[0]])

    def test_approval_waits_do_not_starve_ready_packages(self):
        a = self.package("aaa", approved=False)
        b = self.package("bbb", approved=False)
        c = self.package("ccc")
        coordinator = self.coordinator(a, b, c)
        self.now += 10
        coordinator.tick()
        self.now += 10
        result = coordinator.tick()
        self.assertEqual(result["packages"][0]["plan_id"], c[0])
        self.assertEqual(result["packages"][0]["status"], "READY")

    def test_stale_planning_failure_does_not_stop_a_new_ready_step(self):
        pid, _, backend = self.package("race")
        self.assertEqual(self.intake.advance(pid, backend)["verified_steps"], 1)

        class FailingPlanner:
            def resolve_plan(inner, requested):
                self.assertEqual(self.intake.advance(requested, backend)["verified_steps"], 2)
                raise OSError("stale backend failure")

        result = self.intake.advance(pid, FailingPlanner())
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["verified_steps"], 2)

if __name__=="__main__":
    unittest.main()
