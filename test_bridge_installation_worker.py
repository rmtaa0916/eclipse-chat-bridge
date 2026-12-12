import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import test_bridge_installation_intake as fixture
from bridge_installation_intake import InstallationIntake, GrantEvidence, plan_digest
from bridge_installation_worker import InstallationWorker


class InstallationWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = fixture.NOW
        self.intake = InstallationIntake(Path(self.tmp.name) / "queue.db",
                                         clock=lambda: self.now)
        self.plan = fixture.plan()
        self.digest = plan_digest(self.plan)
        self.backend = fixture.Backend(self.plan)
        self.request = {"id": "worker-request-0001", "action": "installation_submit",
                        "plan_id": fixture.PID, "plan_sha256": self.digest,
                        "checkpoint": fixture.CP}
        self.intake.handle(self.request)

    def approve(self):
        self.backend.grant = GrantEvidence(
            "verified-worker-grant", fixture.PID, self.digest, fixture.CP,
            fixture.NOW - 1, fixture.NOW + 300)

    def test_no_backend_never_dispatches(self):
        self.assertEqual(InstallationWorker(self.intake).tick()["status"],
                         "WAITING_TRUSTED_BACKEND")
        self.assertEqual(self.backend.executed, [])

    def test_one_step_per_tick_and_terminal_idle(self):
        self.approve()
        worker = InstallationWorker(self.intake, self.backend)
        self.assertEqual(worker.tick()["verified_steps"], 1)
        self.assertEqual(worker.tick()["verified_steps"], 2)
        self.assertEqual(worker.tick()["status"], "VERIFIED")
        self.assertEqual(worker.tick()["status"], "INSTALLATION_WORKER_IDLE")
        self.assertEqual(len(self.backend.executed), 3)

    def test_waiting_approval_backoff(self):
        worker = InstallationWorker(self.intake, self.backend, approval_poll_seconds=10)
        self.assertEqual(worker.tick()["status"], "WAITING_APPROVAL")
        self.approve()
        self.assertEqual(worker.tick()["status"], "INSTALLATION_WORKER_IDLE")
        self.now += 10
        self.assertEqual(worker.tick()["verified_steps"], 1)

    def test_uncertain_write_is_not_replayed(self):
        self.approve()
        self.backend.fail = True
        worker = InstallationWorker(self.intake, self.backend)
        self.assertEqual(worker.tick()["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(worker.tick()["status"], "INSTALLATION_WORKER_IDLE")
        self.assertEqual(len(self.backend.executed), 1)

    def test_interrupted_running_is_not_replayed(self):
        self.approve()
        with self.intake._connect() as conn:
            conn.execute("UPDATE installation_packages SET status='RUNNING' WHERE plan_id=?",
                         (fixture.PID,))
        self.assertEqual(InstallationWorker(self.intake, self.backend).tick()["status"],
                         "INSTALLATION_WORKER_IDLE")
        self.assertEqual(self.backend.executed, [])

    def test_incomplete_backend_rejected(self):
        with self.assertRaises(TypeError):
            InstallationWorker(self.intake, object())


if __name__ == "__main__":
    unittest.main()
