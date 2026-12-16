"""Exercise global execution capacity across separate broker instances."""
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import unittest

from bridge_installation_intake import InstallationIntake, GrantEvidence, plan_digest
from bridge_installation_worker import InstallationWorker
import test_bridge_installation_intake as fixture


class GlobalCapacityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"state.db"
        self.now=fixture.NOW
        self.intake=InstallationIntake(self.db,clock=lambda:self.now)

    def package(self,suffix):
        p=fixture.plan()
        p["plan_id"]="capacity-package-"+suffix
        for s in p["steps"]:
            s["target_ref"] += "-"+suffix
        d=plan_digest(p)
        b=fixture.Backend(p)
        b.grant=GrantEvidence("capacity-grant-"+suffix,p["plan_id"],d,p["checkpoint"],
                              self.now-1,self.now+300)
        self.intake.handle({"id":"capacity-request-"+suffix,"action":"installation_submit",
                            "plan_id":p["plan_id"],"plan_sha256":d,"checkpoint":p["checkpoint"]})
        return p["plan_id"],b

    def reopened(self):
        return InstallationIntake(self.db,clock=lambda:self.now)

    def hold_running(self,pair):
        pid,b=pair
        p=b.plan
        with self.intake._connect() as c:
            c.execute("UPDATE installation_packages SET status='RUNNING',grant_id=?,attempt_id=? WHERE plan_id=?",
                      (b.grant.grant_id,"fixture-interrupted",pid))
            c.executemany("INSERT INTO installation_resource_holds VALUES(?,?,?,?)",
                          [(k,pid,plan_digest(p),self.now) for k in b.resource_keys(p)])

    def test_two_workers_block_third_across_connections(self):
        a,b,c=self.package("aaa"),self.package("bbb"),self.package("ccc")
        entered=Barrier(3,timeout=8)
        release=Event()
        for pid,backend in (a,b):
            orig=backend.execute_step
            def execute(*args,original=orig):
                entered.wait()
                if not release.wait(8):
                    raise RuntimeError("fixture timeout")
                return original(*args)
            backend.execute_step=execute
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1=pool.submit(self.reopened().advance,*a)
            f2=pool.submit(self.reopened().advance,*b)
            try:
                entered.wait()
                self.assertEqual(self.reopened().advance(*c)["status"],"WAITING_CAPACITY")
                self.assertEqual(c[1].executed,[])
            finally:
                release.set()
            self.assertEqual(f1.result()["status"],"READY")
            self.assertEqual(f2.result()["status"],"READY")
        self.assertEqual(self.reopened().advance(*c)["status"],"READY")

    def test_interrupted_rows_keep_capacity_after_restart(self):
        a,b,c=self.package("aaa"),self.package("bbb"),self.package("ccc")
        self.hold_running(a)
        self.hold_running(b)
        self.assertEqual(self.reopened().advance(*c)["status"],"WAITING_CAPACITY")
        self.assertEqual(c[1].executed,[])

    def test_confirmed_stop_releases_slot_not_resource_hold(self):
        a,b,c=self.package("aaa"),self.package("bbb"),self.package("ccc")
        self.hold_running(a)
        self.hold_running(b)
        # Fixture represents trusted confirmation that the old worker stopped.
        self.reopened().reconcile_interrupted(a[0])
        self.assertEqual(self.reopened().advance(*c)["status"],"READY")
        with self.intake._connect() as conn:
            self.assertGreater(conn.execute("SELECT COUNT(*) FROM installation_resource_holds WHERE plan_id=?",(a[0],)).fetchone()[0],0)

    def test_capacity_wait_backoff_in_sequential_worker(self):
        a,b,c=self.package("aaa"),self.package("bbb"),self.package("ccc")
        self.hold_running(a)
        self.hold_running(b)
        worker=InstallationWorker(self.intake,c[1])
        self.assertEqual(worker.tick()["status"],"WAITING_CAPACITY")
        self.assertEqual(worker.tick()["status"],"INSTALLATION_WORKER_IDLE")
        self.reopened().reconcile_interrupted(a[0])
        self.now+=10
        self.assertEqual(worker.tick()["status"],"READY")

if __name__=="__main__":
    unittest.main()
