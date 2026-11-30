"""Deterministic recovery tests. Never launch a browser or use Telegram/network."""
import ast
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

try:
    from eclipse_gemini_recovery import RecoveryGate, RecoveryDeferred, atomic_json, guard_step
    import eclipse_gemini_headless_guard as guard
except ImportError as exc:
    raise unittest.SkipTest(f"External ECLIPSE companion unavailable: {exc}")
import bridge_gemini_recovery as bridge
from correction_journal import Journal
from escalation_handoff import Handoff
from bridge_telegram_lane import Lane


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        atomic_json(self.root / "policy.json", {"schema": 1, "enabled": True, "authorization": "test"})
        self.now = 1000
        self.gate = RecoveryGate(self.root, clock=lambda: self.now)
        self.probe = Mock(return_value=False)
        self.start = Mock()

    def step(self, delta=0):
        self.now += delta
        return self.gate.step(self.probe, self.start)

    def admitted(self):
        self.assertEqual(self.step()["status"], "CONFIRMING_OUTAGE")
        self.assertEqual(self.step(30)["status"], "CONFIRMING_OUTAGE")
        self.assertEqual(self.step(30)["status"], "BACKOFF")
        self.assertFalse(self.start.called)
        return self.step(60)

    def test_three_failures_and_first_60_second_delay(self):
        result = self.admitted()
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(result["status"], "RECOVERY_FAILED")

    def test_exact_persistent_60_120_240_backoff_and_three_attempts(self):
        result = self.admitted()
        self.assertEqual(self.start.call_count, 1)
        self.assertEqual(result["next_at"], 1240)
        self.gate = RecoveryGate(self.root, clock=lambda: self.now)
        self.assertEqual(self.step(30)["status"], "BACKOFF")
        self.assertEqual(self.step(90)["attempts"], 2)
        self.assertEqual(self.gate.load()["next_at"], 1480)
        self.assertEqual(self.step(210)["status"], "BACKOFF")
        self.assertEqual(self.step(30)["status"], "EXHAUSTED")
        for _ in range(10):
            self.assertEqual(self.step(3600)["status"], "EXHAUSTED")
        self.assertEqual(self.start.call_count, 3)

    def test_repeated_calls_do_not_count_as_consecutive_samples(self):
        self.step()
        for _ in range(10):
            self.assertEqual(self.step(1)["status"], "THROTTLED")
        self.assertEqual(self.gate.load()["failures"], 1)
        self.assertEqual(self.probe.call_count, 1)

    def test_transient_failure_does_not_restart(self):
        self.step()
        self.probe.return_value = True
        self.assertEqual(self.step(30)["status"], "HEALTHY")
        self.assertEqual(self.gate.load()["failures"], 0)
        self.assertFalse(self.start.called)

    def test_healthy_monitor_does_not_write_periodic_ledger(self):
        self.probe.return_value = True
        for _ in range(20): self.step(30)
        self.assertFalse(self.gate.path.exists())
        self.assertFalse(self.start.called)

    def test_short_healthy_flap_does_not_reset_budget(self):
        self.admitted()
        self.probe.return_value = True
        self.step(30)
        self.probe.return_value = False
        self.step(30)
        self.assertEqual(self.gate.load()["attempts"], 1)

    def test_stable_health_rearms_a_new_outage(self):
        self.admitted()
        self.probe.return_value = True
        self.step(30); self.step(30); self.step(30)
        self.assertEqual(self.gate.load()["attempts"], 0)
        self.assertEqual(self.gate.load()["outage"], "")

    def test_success_is_verified_after_start_and_timestamped(self):
        def recover(): self.probe.return_value = True
        self.start.side_effect = recover
        result = self.admitted()
        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(result["recovered_at"], self.now)

    def test_recovery_breaks_the_consecutive_failure_streak(self):
        self.start.side_effect = lambda: setattr(self.probe, "return_value", True)
        self.admitted()
        self.assertEqual(self.gate.load()["failures"], 0)
        self.probe.return_value = False
        self.assertEqual(self.step(30)["status"], "CONFIRMING_OUTAGE")
        self.assertEqual(self.step(30)["status"], "CONFIRMING_OUTAGE")
        self.assertEqual(self.start.call_count, 1)

    def test_failure_exception_is_bounded_and_charged(self):
        self.start.side_effect = RuntimeError("sensitive error should not be stored")
        self.admitted()
        self.assertEqual(self.gate.load()["error"], "RuntimeError")
        self.assertNotIn("sensitive", self.gate.path.read_text())

    def test_crash_spends_attempt_before_side_effect(self):
        self.step(); self.step(30); self.step(30)
        self.start.side_effect = SystemExit(7)
        with self.assertRaises(SystemExit): self.step(60)
        self.assertEqual(self.gate.load()["attempts"], 1)
        self.assertTrue(self.gate.load()["attempting"])
        self.start.side_effect = None
        self.gate = RecoveryGate(self.root, clock=lambda: self.now)
        self.assertEqual(self.step(30)["status"], "BACKOFF")
        self.assertEqual(self.start.call_count, 1)

    def test_concurrent_process_style_locks_prevent_second_start(self):
        self.step(); self.step(30); self.step(30); self.now += 60
        entered, release = threading.Event(), threading.Event()
        def start(): entered.set(); release.wait(3)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.gate.step, self.probe, start)
            self.assertTrue(entered.wait(2))
            other = RecoveryGate(self.root, clock=lambda: self.now)
            with self.assertRaisesRegex(RecoveryDeferred, "STARTUP_ALREADY_OWNED"):
                other.step(self.probe, self.start)
            release.set(); future.result()
        self.assertFalse(self.start.called)

    def test_intentional_shutdown_prevents_probe_and_start(self):
        self.gate.stop.write_text("operator stopped")
        self.assertEqual(self.step()["status"], "INTENTIONALLY_DISABLED")
        self.assertFalse(self.start.called); self.assertFalse(self.probe.called)

    def test_disabled_policy_never_starts(self):
        atomic_json(self.root / "policy.json", {"schema": 1, "enabled": False, "authorization": "test"})
        self.assertEqual(self.step()["status"], "INTENTIONALLY_DISABLED")

    def test_no_policy_never_starts(self):
        (self.root / "policy.json").unlink()
        self.assertEqual(self.step()["status"], "INTENTIONALLY_DISABLED")

    def test_missing_authorization_never_starts(self):
        atomic_json(self.root / "policy.json", {"schema": 1, "enabled": True})
        self.assertEqual(self.step()["status"], "INTENTIONALLY_DISABLED")

    def test_managed_service_down_marker_stops_recovery(self):
        original = Path.exists
        with patch.object(Path, "exists", lambda p: True if str(p).endswith("var/service/eclipse-bridge/down") else original(p)):
            self.assertEqual(self.step()["status"], "INTENTIONALLY_DISABLED")

    def test_corrupt_state_is_not_reset(self):
        self.gate.path.write_text("not JSON")
        with self.assertRaises(RecoveryDeferred): self.step()
        self.assertEqual(self.gate.path.read_text(), "not JSON")

    def test_corrupt_counter_is_not_reset(self):
        self.step(); state = self.gate.load(); state["attempts"] = -1
        atomic_json(self.gate.path, state)
        with self.assertRaises(RecoveryDeferred): self.step(30)

    def test_public_state_permissions_fail_closed(self):
        self.step(); self.gate.path.chmod(0o644)
        with self.assertRaises(RecoveryDeferred): self.step(30)

    def test_state_symlink_fails_closed(self):
        other = self.root / "other"; atomic_json(other, {})
        self.gate.path.symlink_to(other)
        with self.assertRaises(RecoveryDeferred): self.step()

    def test_clock_rollback_does_not_reset_budget(self):
        self.admitted(); state = self.gate.path.read_bytes()
        self.assertEqual(self.step(-100)["status"], "CLOCK_REVERSED")
        self.assertEqual(self.gate.path.read_bytes(), state)

    def test_unrelated_port_and_foreground_are_rejected(self):
        for port in (9222, 80, 9336, "9333"):
            with self.subTest(port=port), self.assertRaises(RecoveryDeferred):
                RecoveryGate(self.root, port=port)

    def test_remote_host_cannot_start_local_browser(self):
        with self.assertRaises(RecoveryDeferred): guard_step(guard, host="example.com")

    def test_live_browser_is_never_terminated(self):
        with patch.object(guard, "_headless_ready", return_value=False), patch.object(guard, "_configured_starter"), patch.object(guard, "_validate_starter"), patch.object(guard, "_headless_chromium_pids", return_value=[123]), patch.object(guard, "_stop_headless_chromium") as stop, patch.object(guard, "_start_headless") as start:
            with self.assertRaisesRegex(guard.GeminiHeadlessRoutingError, "EXISTING_BROWSER_PROTECTED"):
                guard._recover_headless_endpoint("127.0.0.1", 9333)
            stop.assert_not_called(); start.assert_not_called()

    def test_guard_rejects_foreground_before_any_action(self):
        with patch.object(guard, "_start_headless") as start:
            with self.assertRaises(guard.GeminiHeadlessRoutingError):
                guard.ensure_gemini_headless_endpoint(port=9222)
            start.assert_not_called()

    def test_monitor_confirm_mode_has_no_recovery(self):
        bridge._last_tick = 0
        with patch("eclipse_gemini_recovery.guard_step") as step:
            self.assertEqual(bridge.recovery_tick(self.root, "confirm"), "CONFIRM_MODE")
            step.assert_not_called()

    def test_stopping_watcher_has_no_recovery(self):
        stop = threading.Event(); stop.set()
        self.assertEqual(bridge.recovery_tick(self.root, stop_event=stop), "STOPPING")

    def test_notification_dedup_including_ambiguous_send(self):
        self.admitted(); self.step(120); state = self.step(240)
        factory = lambda _: Handoff(Journal(self.root / "journal.sqlite"), 123, 123)
        for _ in range(3): bridge.escalate(self.root, state, factory)
        h = factory(None)
        try:
            self.assertEqual(h.j.db.execute("select count(*) from decision").fetchone()[0], 1)
            api = Mock(side_effect=RuntimeError("response lost"))
            lane = Lane(h, api); task = "gemini-headless-" + state["outage"]
            self.assertEqual(lane.dispatch(task, "headless-exhausted"), "DELIVERY_UNCERTAIN")
            self.assertEqual(lane.dispatch(task, "headless-exhausted"), "SENDING")
            self.assertEqual(api.call_count, 1)
            payload = api.call_args.args[1]
            self.assertIn("port 9333", payload["text"])
            self.assertIn("custom instructions", payload["text"])
            self.assertEqual(len(payload["reply_markup"]["inline_keyboard"]), 6)
        finally: h.j.close()

    def test_notification_requires_exhausted_budget(self):
        factory = Mock()
        self.assertEqual(bridge.escalate(self.root, self.admitted(), factory), "NOT_EXHAUSTED")
        factory.assert_not_called()

    def test_explicit_operator_retry_is_idempotent(self):
        self.admitted()
        self.gate.stop.write_text("pause")
        self.assertTrue(self.gate.operator_retry("telegram-decision-1"))
        self.assertFalse(self.gate.operator_retry("telegram-decision-1"))
        self.assertFalse(self.gate.stop.exists())
        self.assertEqual(self.gate.load()["attempts"], 0)

    def test_watcher_hook_preserves_chatgpt_continuation(self):
        text = Path(__file__).with_name("watch.py").read_text()
        tree = ast.parse(text)
        calls = [ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)]
        self.assertEqual(calls.count("recovery_tick"), 1)
        self.assertEqual(calls.count("continuation_tick"), 1)
        self.assertEqual(calls.count("worker_tick"), 1)
        self.assertIn("stop_event", text)


if __name__ == "__main__": unittest.main()
