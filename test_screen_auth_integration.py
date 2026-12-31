import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from bridge_device_lifecycle import (DeviceState, AuthenticationPending,
    execute_with_device, device_lease)
from bridge_queue import BridgeQueue

class Backend:
    def __init__(self, awake=True, ready=False, succeeds=True, user="0"):
        self.awake, self.ready, self.succeeds, self.user = awake, ready, succeeds, user
        self.attempts = self.wakes = 0
        self.showing = not ready
    def state(self):
        return DeviceState(self.awake)
    def authentication_status(self):
        return self.ready
    def current_user(self):
        return self.user
    def screen_unlocked(self, user=None):
        return self.ready and not self.showing and (user is None or user == self.user)
    def wake(self):
        self.wakes += 1
        self.awake = True
    def authenticate(self):
        self.attempts += 1
        if isinstance(self.succeeds, Exception):
            raise self.succeeds
        if self.succeeds:
            self.ready, self.showing = True, False

class ScreenGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lock = Path(self.tmp.name)/"device.lock"
    def dispatch(self, b, work, **kw):
        return execute_with_device({"action":"run","device_requirement":"authenticated"},
            work, backend=b, enabled=True, lease_path=self.lock, **kw)
    def test_sleeping_authenticate_execute_restore(self):
        b=Backend(awake=False); work=Mock(return_value=42); restore=Mock()
        self.assertEqual(self.dispatch(b,work,restore=restore),42)
        self.assertEqual((b.wakes,b.attempts),(1,1));work.assert_called_once()
        restore.assert_called_once()
        with device_lease(self.lock): pass
    def test_already_unlocked_does_not_enter_credential(self):
        b=Backend(ready=True);work=Mock()
        self.dispatch(b,work);work.assert_called_once();self.assertEqual(b.attempts,0)
    def test_keyguard_showing_does_not_count_as_unlocked(self):
        b=Backend(ready=True,succeeds=False);b.showing=True;work=Mock()
        with self.assertRaises(AuthenticationPending): self.dispatch(b,work)
        work.assert_not_called()
    def test_failure_and_timeout_preserve_task_and_release(self):
        for outcome in (False,TimeoutError("timeout")):
            b=Backend(awake=False,succeeds=outcome);work=Mock();restore=Mock()
            with self.assertRaises(AuthenticationPending):self.dispatch(b,work,restore=restore)
            work.assert_not_called();restore.assert_called_once()
            with device_lease(self.lock):pass
    def test_previous_attempt_never_reenters_pin(self):
        b=Backend();work=Mock()
        with self.assertRaises(AuthenticationPending):
            self.dispatch(b,work,authentication_attempted=True)
        self.assertEqual(b.attempts,0);work.assert_not_called()
    def test_user_switch_during_authentication_blocks_execution(self):
        b=Backend();work=Mock()
        def auth():
            b.ready=True;b.showing=False;b.user="10"
        b.authenticate=auth
        with self.assertRaises(AuthenticationPending):self.dispatch(b,work)
        work.assert_not_called()
    def test_conflicting_lease_does_not_attempt_authentication(self):
        b=Backend();work=Mock()
        from bridge_device_lifecycle import DeviceNotReady
        with device_lease(self.lock):
            with self.assertRaises(DeviceNotReady):self.dispatch(b,work)
        self.assertEqual(b.attempts,0);work.assert_not_called()

class QueueAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.q=BridgeQueue(self.base/"queue.db")
        self.payload={"id":"screen_auth_test_001","action":"run","device_requirement":"authenticated",
            "cwd":"/root/projects/chat-run-docs","script":"true"}
        self.q.enqueue_request(self.payload["id"],"chatgpt","doc","fingerprint","run",self.payload)
    def wait(self):
        task=self.q.fetch_next_fifo();self.q.defer_authentication(task["id"],"0")
    def test_wait_survives_restart_without_replay(self):
        self.wait();q=BridgeQueue(self.q.db_path)
        self.assertEqual(q.recover_interrupted_tasks(),[])
        self.assertEqual(q.get_request(self.payload["id"])["status"],"WAITING_AUTH")
        self.assertTrue(q.authentication_attempted(self.payload["id"]))
        self.assertIsNone(q.fetch_next_fifo())
        self.assertFalse(q.is_safe_to_prune(self.payload["id"]))
    def test_only_confirmed_same_user_resumes(self):
        self.wait()
        for b in (Backend(awake=False,ready=True),Backend(),Backend(ready=True,user="10")):
            self.assertEqual(self.q.resume_authenticated_waiters(b,self.base/"lease"),0)
        b=Backend(ready=True)
        self.assertEqual(self.q.resume_authenticated_waiters(b,self.base/"lease"),1)
        self.assertEqual(self.q.resume_authenticated_waiters(b,self.base/"lease"),0)
        self.assertIsNotNone(self.q.fetch_next_fifo());self.assertIsNone(self.q.fetch_next_fifo())
    def test_busy_shared_lease_prevents_resume(self):
        self.wait()
        with device_lease(self.base/"lease"):
            self.assertEqual(self.q.resume_authenticated_waiters(Backend(ready=True),self.base/"lease"),0)
    def test_background_work_can_pass_waiting_auth_task(self):
        self.wait()
        self.q.enqueue_request("background_test_002","chatgpt","doc","fp2","run",{"action":"run"})
        self.assertEqual(self.q.fetch_next_fifo()["id"],"background_test_002")
    def test_duplicate_request_does_not_reset_waiting(self):
        self.wait()
        status,_=self.q.enqueue_request(self.payload["id"],"chatgpt","doc","fingerprint","run",self.payload)
        self.assertEqual(status,"DUPLICATE")
        self.assertEqual(self.q.get_request(self.payload["id"])["status"],"WAITING_AUTH")
    def test_watcher_preserves_resumes_and_executes_once(self):
        try:
            import watch
        except ModuleNotFoundError as exc:
            if exc.name == "chat_docs_core":
                self.skipTest("requires owner-local chat_docs_core unavailable on hosted CI")
            raise
        b=Backend(succeeds=False);self.base.joinpath("results").mkdir()
        options=dict(client=Mock(),queue=self.q,results_dir=self.base/"results",
            state_path=self.base/"requests.json",execution_mode="auto",
            no_sync_doc=True,housekeeping_enabled=False)
        with patch("bridge_device_lifecycle.AndroidReadiness",return_value=b), \
             patch("bridge_device_lifecycle.device_aware_enabled",return_value=True), \
             patch("bridge_device_lifecycle.sleep_restore_enabled",return_value=False), \
             patch.object(watch,"STATE_DIR",self.base), \
             patch.object(watch,"deliver",return_value=(False,"test")), \
             patch.object(watch,"execute",return_value={"exit_code":0}) as work:
            self.assertTrue(watch.execute_next_queued_task(**options))
            self.assertEqual(self.q.get_request(self.payload["id"])["status"],"WAITING_AUTH")
            self.assertEqual(b.attempts,1);work.assert_not_called()
            b.ready=True;b.showing=False;self.q._last_auth_check=-10
            self.assertTrue(watch.execute_next_queued_task(**options))
            self.assertEqual(self.q.get_request(self.payload["id"])["status"],"COMPLETED")
            work.assert_called_once();self.assertEqual(b.attempts,1)
            self.assertFalse(watch.execute_next_queued_task(**options))
            work.assert_called_once()

class SharedStateTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("eclipse_android_auth_state"), "requires companion ECLIPSE engine")
    def test_keyguard_and_authentication_must_both_confirm(self):
        from eclipse_android_auth_state import screen_unlocked
        header='User "Owner" (id=0, flags=0x13) (current): deviceLocked=0'
        def call(*args):
            if args[-1]=="get-current-user":return "0"
            if args[-1]=="trust":return header
            if args[-1]=="policy":return " showing=false\n"
            raise AssertionError(args)
        self.assertTrue(screen_unlocked(call,"0"))
        def showing(*args):
            return " showing=true\n" if args[-1]=="policy" else call(*args)
        self.assertFalse(screen_unlocked(showing,"0"))
        self.assertFalse(screen_unlocked(call,"10"))
        def ambiguous(*args):
            return " showing=false\n showing=true\n" if args[-1]=="policy" else call(*args)
        self.assertFalse(screen_unlocked(ambiguous,"0"))

if __name__=="__main__":unittest.main()

class NativeAndEngineTests(unittest.TestCase):
    def test_trusted_dismiss_does_not_load_credentials(self):
        import bridge_screen_auth
        b=Mock()
        b.authentication_status.return_value=True
        b.screen_unlocked.return_value=True
        with patch.object(bridge_screen_auth,"core_module") as core:
            self.assertTrue(bridge_screen_auth.authenticate(b)["verified"])
            core.assert_not_called()
        b._call.assert_called_once_with("shell","wm","dismiss-keyguard")
    @unittest.skipUnless(importlib.util.find_spec("eclipse_device_lease"), "requires companion ECLIPSE engine")
    def test_engine_uses_shared_executor_without_nested_lease(self):
        import eclipse_device_lease
        from contextlib import ExitStack
        import bridge_device_lifecycle
        work=Mock(return_value=42)
        with ExitStack() as stack:
            stack.enter_context(patch.object(bridge_device_lifecycle,"screen_auth_enabled",return_value=True))
            if importlib.util.find_spec("eclipse_android_auth_state") is not None:
                legacy=importlib.import_module("eclipse_android_auth_state")
                if hasattr(legacy,"screen_auth_enabled"):
                    stack.enter_context(patch.object(legacy,"screen_auth_enabled",return_value=True))
            dispatch=stack.enter_context(patch.object(bridge_device_lifecycle,"execute_with_device",side_effect=lambda req,work,**kw:work()))
            lease=stack.enter_context(patch.object(eclipse_device_lease,"device_lease"))
            self.assertEqual(eclipse_device_lease.guard_provider_exchange(work)(),42)
            dispatch.assert_called_once();work.assert_called_once();lease.assert_not_called()

class ReceiptRestorationTests(unittest.TestCase):
    def test_synthetic_activity_receipt_restores_but_later_touch_does_not(self):
        from bridge_device_lifecycle import SleepObservation, guarded_restore
        from dataclasses import replace
        before=SleepObservation("Asleep",10,15,10,0,True)
        wake=SleepObservation("Awake",20,15,20,0,True)
        injected=replace(wake,activity=23)
        asleep=replace(injected,wakefulness="Asleep",slept=30)
        b=Mock();b.sleep_observation.side_effect=[injected,asleep]
        self.assertEqual(guarded_restore(b,before,wake,lambda _:None,expected_current=injected),"RESTORED")
        b=Mock();b.sleep_observation.return_value=replace(injected,activity=24)
        self.assertEqual(guarded_restore(b,before,wake,lambda _:None,expected_current=injected),"SKIPPED_ACTIVITY_OR_STATE")
        b.sleep_display.assert_not_called()
    def test_receipt_cannot_own_a_different_wake_cycle(self):
        from bridge_device_lifecycle import SleepObservation, guarded_restore
        from dataclasses import replace
        before=SleepObservation("Asleep",10,15,10,0,True)
        wake=SleepObservation("Awake",20,15,20,0,True)
        unexpected=replace(wake,wake=25,activity=25)
        b=Mock();b.sleep_observation.return_value=unexpected
        self.assertEqual(guarded_restore(b,before,wake,lambda _:None,expected_current=unexpected),"SKIPPED_ACTIVITY_OR_STATE")
        b.sleep_display.assert_not_called()

class UnavailableDeviceTests(unittest.TestCase):
    def test_unavailable_device_preserves_unexecuted_authenticated_work(self):
        from bridge_device_lifecycle import DeviceNotReady
        b=Mock();b.state.side_effect=DeviceNotReady("Unavailable")
        work=Mock()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AuthenticationPending):
                execute_with_device({"action":"run","device_requirement":"authenticated"},work,backend=b,enabled=True,lease_path=Path(tmp)/"lease")
        work.assert_not_called()
