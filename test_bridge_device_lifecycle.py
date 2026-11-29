import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from bridge_device_lifecycle import (AndroidReadiness, DeviceNotReady,
    DeviceState, device_lease, execute_with_device, requirement)


class Backend:
    def __init__(self, awake=False, authenticated=None, wake_works=True):
        self.current = DeviceState(awake, authenticated)
        self.wake_works = wake_works
        self.wakes = 0

    def state(self):
        return self.current

    def wake(self):
        self.wakes += 1
        if self.wake_works:
            self.current = DeviceState(True, self.current.authenticated)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lock = Path(self.tmp.name) / "device.lock"

    def run_task(self, need, backend, work, **kwargs):
        return execute_with_device({"action":"run","device_requirement":need},
            work, backend=backend, lease_path=self.lock,
            enabled=kwargs.pop("enabled", True), sleep=lambda _: None, **kwargs)

    def test_background_no_device_operations(self):
        backend = Mock()
        self.assertEqual(self.run_task("background", backend, lambda: 42), 42)
        self.assertEqual(backend.mock_calls, [])
        self.assertFalse(self.lock.exists())

    def test_opt_in_required(self):
        backend = Mock()
        work = Mock()
        with self.assertRaises(DeviceNotReady):
            self.run_task("awake", backend, work, enabled=False)
        work.assert_not_called()
        self.assertEqual(backend.mock_calls, [])

    def test_wake_then_execute_once(self):
        backend = Backend()
        work = Mock(return_value="ok")
        self.assertEqual(self.run_task("awake", backend, work), "ok")
        self.assertEqual(backend.wakes, 1)
        work.assert_called_once_with()

    def test_awake_no_wake(self):
        backend = Backend(awake=True)
        self.run_task("awake", backend, lambda: None)
        self.assertEqual(backend.wakes, 0)

    def test_failed_wake_prevents_execution(self):
        work = Mock()
        with self.assertRaises(DeviceNotReady):
            self.run_task("awake", Backend(wake_works=False), work)
        work.assert_not_called()

    def test_unknown_authentication_fails_closed(self):
        work = Mock()
        with self.assertRaises(DeviceNotReady):
            self.run_task("authenticated", Backend(), work)
        work.assert_not_called()

    def test_observed_ready_allows_dispatch(self):
        work = Mock()
        self.run_task("authenticated", Backend(True, True), work)
        work.assert_called_once_with()

    def test_busy_lease_no_device_operations(self):
        backend = Mock()
        work = Mock()
        with device_lease(self.lock):
            with self.assertRaises(DeviceNotReady):
                self.run_task("awake", backend, work)
        self.assertEqual(backend.mock_calls, [])
        work.assert_not_called()

    def test_optional_restoration_only_after_owned_wake(self):
        backend = Backend()
        restore = Mock()
        self.run_task("awake", backend, lambda: None, restore=restore)
        restore.assert_called_once_with(DeviceState(False), backend)
        restore.reset_mock()
        self.run_task("awake", backend, lambda: None, restore=restore)
        restore.assert_not_called()

    def test_release_on_execution_error(self):
        backend = Backend()
        with self.assertRaises(RuntimeError):
            self.run_task("awake", backend, Mock(side_effect=RuntimeError()))
        with device_lease(self.lock):
            pass

    def test_invalid_request_rejected(self):
        for v in (None, {}, "unlock", "unknown"):
            with self.assertRaises(DeviceNotReady):
                requirement({"action":"run","device_requirement":v})
        with self.assertRaises(DeviceNotReady):
            requirement({"action":"read_file","device_requirement":"awake"})

    def test_android_power_parser(self):
        backend = AndroidReadiness()
        with patch.object(backend, "_call", return_value="  mWakefulness=Asleep"):
            self.assertEqual(backend.state(), DeviceState(False))
        with patch.object(backend, "_call", return_value="unexpected"):
            with self.assertRaises(DeviceNotReady):
                backend.state()


class TelemetryTests(unittest.TestCase):
    def test_current_user_lock_parser(self):
        from bridge_device_lifecycle import parse_current_user_lock
        report='User "a" (id=0, flags=0):\n  deviceLocked=false\nUser "b" (id=10, flags=0):\n  deviceLocked=true\n'
        self.assertIs(parse_current_user_lock(report, "0"), True)
        self.assertIs(parse_current_user_lock(report, "10"), False)
        self.assertIsNone(parse_current_user_lock(report, "12"))
        self.assertIsNone(parse_current_user_lock(report.replace("deviceLocked=false","deviceLocked=false\n deviceLocked=true"), "0"))

    def test_aosp_numeric_current_user_lock_parser(self):
        from bridge_device_lifecycle import parse_current_user_lock
        header=' User "test" (id=0, flags=0x13) (current): trustState=UNTRUSTED, trustManaged=0, deviceLocked='
        tail=', isActiveUnlockRunning=0, strongAuthRequired=0x0'
        self.assertIs(parse_current_user_lock(header+'1'+tail,"0"),False)
        self.assertIs(parse_current_user_lock(header+'0'+tail,"0"),True)
        self.assertIsNone(parse_current_user_lock(header+'2'+tail,"0"))
        self.assertIsNone(parse_current_user_lock(header+'0, deviceLocked=1'+tail,"0"))
        self.assertIsNone(parse_current_user_lock(header+'0'+tail,"10"))
        self.assertIsNone(parse_current_user_lock((header+'0'+tail).replace(" (current)",""),"0"))

    def test_telemetry_freshness(self):
        from bridge_device_lifecycle import record_lifecycle, read_lifecycle_status
        import time
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"status.json"
            record_lifecycle(p, {"stage":"EXECUTING","awake":True,"authenticated":None,"lease":True})
            self.assertEqual(read_lifecycle_status(p)["stage"], "EXECUTING")
            self.assertEqual(read_lifecycle_status(p,now=time.time()+120), {"stage":"STALE"})

    def test_observer_and_no_device_background(self):
        events=[]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"lease"
            backend=Backend()
            execute_with_device({"action":"run","device_requirement":"awake"},lambda:None,
                backend=backend,lease_path=path,enabled=True,sleep=lambda _:None,observer=events.append)
            self.assertEqual([e["stage"] for e in events],["WAITING_LEASE","CHECKING","WAKING","EXECUTING","RELEASED"])
            self.assertFalse(events[-1]["lease"])
            events.clear()
            execute_with_device({"action":"run"},lambda:None,observer=events.append)
            self.assertEqual(events, [])

    def test_unknown_or_busy_stays_blocked(self):
        events=[]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"lease"
            with self.assertRaises(DeviceNotReady):
                execute_with_device({"action":"run","device_requirement":"authenticated"},lambda:self.fail("ran"),
                    backend=Backend(awake=True),lease_path=path,enabled=True,observer=events.append)
            self.assertEqual(events[-1]["stage"],"WAITING_AUTHENTICATION")

    def test_health_view_shows_lifecycle(self):
        from bridge_presentation import render
        output="\n".join(render({"device_lifecycle":{"stage":"EXECUTING","awake":True,"authenticated":None,"lease":True}},
                                {},100,45,page=3))
        self.assertIn("Device lifecycle",output)
        self.assertIn("EXECUTING",output)
        self.assertIn("Sleep restoration",output)


class PersistentOptInTests(unittest.TestCase):
    def test_local_optin_requires_private_exact_regular_file(self):
        from bridge_device_lifecycle import device_aware_enabled
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "device-aware"
            self.assertFalse(device_aware_enabled(path, {}))
            path.write_bytes(b"enabled\n")
            path.chmod(0o600)
            self.assertTrue(device_aware_enabled(path, {}))
            self.assertFalse(device_aware_enabled(path, {"ECLIPSE_BRIDGE_DEVICE_AWARE":"0"}))
            path.chmod(0o644)
            self.assertFalse(device_aware_enabled(path, {}))
            path.chmod(0o600)
            path.write_bytes(b"invalid")
            self.assertFalse(device_aware_enabled(path, {}))
            self.assertTrue(device_aware_enabled(path, {"ECLIPSE_BRIDGE_DEVICE_AWARE":"1"}))
            link=path.with_name("link")
            link.symlink_to(path)
            self.assertFalse(device_aware_enabled(link, {}))


class GuardedSleepTests(unittest.TestCase):
    def setUp(self):
        from bridge_device_lifecycle import SleepObservation
        self.before = SleepObservation("Asleep",10,15,10,0,True)
        self.after = SleepObservation("Awake",20,15,20,0,True)
        self.slept = SleepObservation("Asleep",20,25,20,0,True)

    def test_actual_schema(self):
        from bridge_device_lifecycle import parse_sleep_observation
        report="mWakefulness=Awake\nmLastWakeTime=20 (5 ms ago)\nmLastSleepTime=15 (10 ms ago)\nlastUserActivityTime=20 (5 ms ago)\nlastUserActivityTimeNoChangeLights=0 (25 ms ago)\nmStayOn=false\nmWakeLockSummary=0x1\nmWakeLockSummary=0x1\n"
        self.assertEqual(parse_sleep_observation(report),self.after)
        self.assertFalse(parse_sleep_observation(report.replace("0x1","0x3")).safe_to_sleep)
        with self.assertRaises(DeviceNotReady):
            parse_sleep_observation(report.replace("lastUserActivityTime=20","lastUserActivityTime=bad"))

    def test_restores_only_owned_unchanged_wake(self):
        from bridge_device_lifecycle import guarded_restore
        backend=Mock()
        backend.sleep_observation.side_effect=[self.after,self.slept]
        self.assertEqual(guarded_restore(backend,self.before,self.after,lambda _:None),"RESTORED")
        backend.sleep_display.assert_called_once_with()

    def test_activity_and_preexisting_awake_preserved(self):
        from bridge_device_lifecycle import guarded_restore
        from dataclasses import replace
        for before,after,current in [
            (self.before,self.after,replace(self.after,activity=21)),
            (self.after,self.after,self.after),
            (self.before,replace(self.after,quiet_activity=21),self.after),
            (self.before,self.after,replace(self.after,safe_to_sleep=False)),
            (self.before,self.after,replace(self.after,wake=21))]:
            b=Mock();b.sleep_observation.return_value=current
            self.assertEqual(guarded_restore(b,before,after),"SKIPPED_ACTIVITY_OR_STATE")
            b.sleep_display.assert_not_called()

    def test_unknown_power_is_not_restored(self):
        from bridge_device_lifecycle import guarded_restore
        backend=Mock();backend.sleep_observation.side_effect=DeviceNotReady("unknown")
        self.assertEqual(guarded_restore(backend,self.before,self.after),"UNVERIFIED")
        backend.sleep_display.assert_not_called()

    def test_persistent_sleep_opt_in_separate(self):
        from bridge_device_lifecycle import sleep_restore_enabled
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"sleep-restore"
            self.assertFalse(sleep_restore_enabled(p,{}))
            p.write_bytes(b"enabled\n");p.chmod(0o600)
            self.assertTrue(sleep_restore_enabled(p,{}))
            self.assertFalse(sleep_restore_enabled(p,{"ECLIPSE_BRIDGE_SLEEP_RESTORE":"0"}))


if __name__ == "__main__":
    unittest.main()
