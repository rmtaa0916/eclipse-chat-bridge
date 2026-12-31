"""Offline unit tests for BRIDGE built-in ChatGPT CDP continuation."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bridge_chatgpt_continuation import (
    _LAST_TICK_TS,
    _LAST_WAKE_TS,
    BridgeChatGPTContinuationMonitor,
    DOMState,
    allowed_chatgpt_url,
    continuation_tick,
    derive_goal_marker,
    disable_session,
    enroll_session,
    gather_continuation_context,
    get_continuation_status,
    is_stop_condition_met,
    list_chatgpt_tabs,
    resolve_context_via_antigravity,
)
from bridge_queue import BridgeQueue


class FakeTabDriver:
    def __init__(self, states: list[DOMState]) -> None:
        self._states = list(states)
        self._idx = 0
        self.submitted_prompts: list[str] = []
        self.continue_clicks = 0

    def get_dom_state(self) -> DOMState:
        state = self._states[min(self._idx, len(self._states) - 1)]
        if self._idx < len(self._states) - 1:
            self._idx += 1
        return state

    def click_continue_button(self) -> bool:
        self.continue_clicks += 1
        return True

    def submit_prompt(self, text: str) -> bool:
        self.submitted_prompts.append(text)
        return True

    def close(self) -> None:
        pass


def make_state(
    *,
    url: str = "https://chatgpt.com/c/6b0bdaee-be18-83ec-86d6-8d5240baf0f6",
    is_streaming: bool = False,
    has_continue_button: bool = False,
    assistant_count: int = 1,
    last_assistant_text: str = "ChatGPT said:\nStep 1 complete.",
    has_composer: bool = True,
) -> DOMState:
    return DOMState(
        url=url,
        title="Production deployment continuation",
        is_streaming=is_streaming,
        has_continue_button=has_continue_button,
        assistant_count=assistant_count,
        last_assistant_text=last_assistant_text,
        has_composer=has_composer,
        has_send_button=True,
    )


class TestContextMarkerAndOrigin(unittest.TestCase):
    def test_derive_goal_marker_depends_on_context(self) -> None:
        m1 = derive_goal_marker("Production deployment certification", "https://chatgpt.com/c/111")
        m2 = derive_goal_marker("Benchmark receipt recovery", "https://chatgpt.com/c/222")
        self.assertNotEqual(m1, m2)
        self.assertTrue(m1.startswith("BRIDGE_PRODUCTION_DEPLOYMENT"))
        self.assertTrue(m2.startswith("BRIDGE_BENCHMARK_RECEIPT_RECO"))
        self.assertEqual(
            m1,
            derive_goal_marker("Production deployment certification", "https://chatgpt.com/c/111"),
        )

    def test_allowed_chatgpt_url(self) -> None:
        self.assertTrue(allowed_chatgpt_url("https://chatgpt.com/c/abc"))
        self.assertFalse(allowed_chatgpt_url("http://chatgpt.com/c/abc"))
        self.assertFalse(allowed_chatgpt_url("https://evil.example.com/"))

    @patch("bridge_chatgpt_continuation.requests.get")
    def test_list_chatgpt_tabs_extracts_sessions(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.json.return_value = [
            {
                "id": "T1",
                "type": "page",
                "title": "Session A",
                "url": "https://chatgpt.com/c/aaa-111",
                "webSocketDebuggerUrl": "ws://1",
            },
            {
                "id": "T2",
                "type": "page",
                "title": "Google",
                "url": "https://google.com",
                "webSocketDebuggerUrl": "ws://2",
            },
        ]
        mock_get.return_value = resp
        tabs = list_chatgpt_tabs("http://127.0.0.1:9222")
        self.assertEqual(len(tabs), 1)
        self.assertEqual(tabs[0]["session_id"], "aaa-111")
        self.assertEqual(tabs[0]["title"], "Session A")

    def test_contradiction_guard_rejects_premature_marker(self) -> None:
        marker = "BRIDGE_CERT_COMPLETE_12345678"
        premature = (
            f"Please end with {marker}.\n"
            f"ChatGPT said:\nRemaining blockers: pending receipt.\n{marker}"
        )
        self.assertFalse(is_stop_condition_met(premature, marker))

        genuine = (
            f"Please end with {marker}.\n"
            f"ChatGPT said:\nAll checks passed and verified.\n{marker}"
        )
        self.assertTrue(is_stop_condition_met(genuine, marker))


class TestMonitorAndBridgeQueue(unittest.TestCase):
    def test_defers_while_bridge_queue_busy_then_prompts_and_completes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "chatgpt_continuation_config.json").write_text('{"enabled": true}\n', encoding="utf-8")
            queue = BridgeQueue(tmp_dir / "bridge_queue.db")
            req_id = "req-1"
            status_code, _ = queue.enqueue_request(
                request_id=req_id,
                protocol="ECLIPSE_BRIDGE_REQUEST_V1",
                doc_id="doc-1",
                fingerprint="fp-1",
                action="run",
                payload={"req_id": req_id, "action": "run", "command": "echo hi"},
            )
            self.assertEqual(status_code, "ENQUEUED")
            marker = derive_goal_marker("Deploy certification", "https://chatgpt.com/c/1")
            states = [
                make_state(is_streaming=False, assistant_count=1, last_assistant_text="ChatGPT said:\nPending receipt."),
                make_state(is_streaming=False, assistant_count=1, last_assistant_text="ChatGPT said:\nPending receipt."),
                make_state(is_streaming=False, assistant_count=2, last_assistant_text=f"ChatGPT said:\nVerified.\n{marker}"),
            ]
            driver = FakeTabDriver(states)
            mon = BridgeChatGPTContinuationMonitor(
                driver=driver,
                stop_marker=marker,
                goal_context="Deploy certification",
                settle_polls=1,
                state_path=tmp_dir / "state.json",
                queue=queue,
            )

            self.assertEqual(mon.step().action, "deferred_bridge_busy")
            self.assertEqual(driver.submitted_prompts, [])

            queue.mark_completed(req_id, {"ok": True}, doc_synced=True)
            res = mon.step()
            self.assertEqual(res.action, "prompted")
            self.assertIn("Batch and execute ALL remaining tasks", driver.submitted_prompts[0])
            self.assertIn(marker, driver.submitted_prompts[0])

            self.assertEqual(mon.step().action, "idle_already_prompted")
            res_done = mon.step()
            self.assertEqual(res_done.action, "stopped_complete")

    def test_continue_button_and_tick_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            self.assertIsNone(continuation_tick(state_dir))

            cfg = enroll_session(
                state_dir,
                tab_url="https://chatgpt.com/c/6b0bdaee",
                goal_context="Deploy certification",
            )
            marker = cfg["stop_marker"]
            driver = FakeTabDriver(
                [make_state(is_streaming=False, has_continue_button=True, assistant_count=1)]
            )

            with patch(
                "bridge_chatgpt_continuation.find_target_tab",
                return_value={"webSocketDebuggerUrl": "ws://fake"},
            ):
                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                r1 = continuation_tick(state_dir, driver_factory=lambda _u: driver)
                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                r2 = continuation_tick(state_dir, driver_factory=lambda _u: driver)
                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                res = continuation_tick(state_dir, driver_factory=lambda _u: driver)

            self.assertEqual(r1.action, "settling")
            self.assertEqual(r2.action, "settling")
            self.assertIsNotNone(res)
            self.assertEqual(res.action, "clicked_continue")
            self.assertEqual(driver.continue_clicks, 1)
            status = get_continuation_status(state_dir)
            self.assertEqual(status["state"]["continues_sent"], 1)
            self.assertEqual(status["config"]["stop_marker"], marker)

            disable_session(state_dir)
            self.assertIsNone(continuation_tick(state_dir, driver_factory=lambda _u: driver))

    def test_gather_continuation_context_reads_tab_and_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            queue = BridgeQueue(state_dir / "bridge_queue.db")
            queue.enqueue_request(
                request_id="req-ctx-1",
                protocol="ECLIPSE_BRIDGE_REQUEST_V1",
                doc_id="doc-1",
                fingerprint="fp-ctx",
                action="run",
                payload={"req_id": "req-ctx-1", "action": "run"},
            )
            queue.mark_completed("req-ctx-1", {"ok": True}, doc_synced=True)

            fake_driver = FakeTabDriver(
                [make_state(assistant_count=3, last_assistant_text="ChatGPT said:\n481 tests passed.")]
            )
            fake_driver.evaluate_js = lambda _expr: "Full conversation transcript\n481 tests passed."  # type: ignore[attr-defined]

            with patch(
                "bridge_chatgpt_continuation.find_target_tab",
                return_value={
                    "id": "T99",
                    "title": "Production deployment continuation",
                    "url": "https://chatgpt.com/c/6b0bdaee-be18-83ec-86d6-8d5240baf0f6",
                    "webSocketDebuggerUrl": "ws://fake",
                },
            ), patch(
                "bridge_chatgpt_continuation._build_eclipse_snapshot",
                return_value={"project": "chat-run-docs", "files": [{"path": "watch.py", "score": 10}], "gaps": []},
            ):
                ctx = gather_continuation_context(
                    state_dir,
                    tab_url="6b0bdaee",
                    driver_factory=lambda _u: fake_driver,
                )

            self.assertEqual(ctx["tab"]["session_id"], "6b0bdaee-be18-83ec-86d6-8d5240baf0f6")
            self.assertEqual(ctx["latest_reply"], "481 tests passed.")
            self.assertIn("Full conversation transcript", ctx["conversation_tail"])
            self.assertEqual(len(ctx["recent_queue"]), 1)
            self.assertEqual(ctx["recent_queue"][0]["id"], "req-ctx-1")
            self.assertEqual(ctx["eclipse_context_snapshot"]["files"][0]["path"], "watch.py")

    def test_antigravity_mode_uses_agy_and_falls_back(self) -> None:
        marker = "BRIDGE_AGY_COMPLETE_11223344"
        driver = FakeTabDriver(
            [
                make_state(assistant_count=1, last_assistant_text="ChatGPT said:\nStaged observer."),
                make_state(assistant_count=2, last_assistant_text="ChatGPT said:\nNeedsUser fixed."),
                make_state(assistant_count=3, last_assistant_text="ChatGPT said:\nAll verified."),
            ]
        )
        mon = BridgeChatGPTContinuationMonitor(
            driver=driver,
            stop_marker=marker,
            goal_context="Fix NeedsUser and certify",
            settle_polls=1,
            prompt_mode="antigravity",
        )

        with patch(
            "bridge_chatgpt_continuation.decide_prompt_via_antigravity",
            return_value=(False, "Deploy the staged observer and run final verification."),
        ):
            r1 = mon.step()
        self.assertEqual(r1.action, "prompted")
        self.assertEqual(
            driver.submitted_prompts[0],
            "Deploy the staged observer and run final verification.",
        )

        with patch(
            "bridge_chatgpt_continuation.decide_prompt_via_antigravity",
            side_effect=RuntimeError("agy timeout"),
        ):
            r2 = mon.step()
        self.assertEqual(r2.action, "prompted")
        self.assertIn("Cover all remaining work in a single pass", driver.submitted_prompts[1])

        with patch(
            "bridge_chatgpt_continuation.decide_prompt_via_antigravity",
            return_value=(True, ""),
        ):
            r3 = mon.step()
        self.assertEqual(r3.action, "stopped_complete")

    def test_resolve_context_via_antigravity(self) -> None:
        bundle = {
            "tab": {"title": "Deploy cert", "url": "https://chatgpt.com/c/123"},
            "latest_reply": "495 tests passed; observer staged.",
            "recent_queue": [{"id": "v185", "action": "run", "status": "COMPLETED"}],
        }
        fake_proc = MagicMock(
            returncode=0,
            stdout='{"result": "{\\"goal_context\\": \\"Deploy observer and certify.\\", \\"stop_marker\\": \\"BRIDGE_OBSERVER_CERT_9988AABB\\"}"}',
        )
        with patch("bridge_chatgpt_continuation.subprocess.run", return_value=fake_proc):
            resolved = resolve_context_via_antigravity(bundle, agy_bin="/bin/sh")
        self.assertEqual(resolved["goal_context"], "Deploy observer and certify.")
        self.assertEqual(resolved["stop_marker"], "BRIDGE_OBSERVER_CERT_9988AABB")

    def test_missing_target_never_wakes_device(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            enroll_session(
                state_dir,
                tab_url="https://chatgpt.com/c/6b0bdaee",
                goal_context="Keep existing work",
                prompt_mode="smart",
            )
            readiness = MagicMock()
            readiness.state.return_value = MagicMock(awake=False, authenticated=None)
            with patch("bridge_chatgpt_continuation.find_target_tab",return_value=None), patch(
                "bridge_device_lifecycle.device_aware_enabled",return_value=True), patch(
                "bridge_device_lifecycle.AndroidReadiness",return_value=readiness), patch(
                "bridge_device_lifecycle.execute_with_device") as execute:
                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                result = continuation_tick(state_dir, driver_factory=lambda _:self.fail("CDP driver created"))
                self.assertEqual(result.action,"tab_not_found")
                execute.assert_not_called()
    def test_asleep_skips_wake_when_streaming_and_wakes_when_settled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            enroll_session(
                state_dir,
                tab_url="https://chatgpt.com/c/6b0bdaee",
                goal_context="Deploy cert",
                prompt_mode="smart",
            )
            streaming_drv = FakeTabDriver([make_state(is_streaming=True, assistant_count=1)])
            settled_drv = FakeTabDriver([make_state(is_streaming=False, assistant_count=1)])

            fake_readiness = MagicMock()
            fake_readiness.state.return_value = MagicMock(awake=False)

            with patch(
                "bridge_chatgpt_continuation.find_target_tab",
                return_value={"webSocketDebuggerUrl": "ws://fake"},
            ), patch(
                "bridge_device_lifecycle.device_aware_enabled",
                return_value=True,
            ), patch(
                "bridge_device_lifecycle.AndroidReadiness",
                return_value=fake_readiness,
            ), patch(
                "bridge_device_lifecycle.execute_with_device",
                side_effect=lambda req, fn: fn(),
            ) as mock_exec:
                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                r_stream = continuation_tick(state_dir, driver_factory=lambda _u: streaming_drv)
                self.assertEqual(r_stream.action, "streaming_asleep")
                mock_exec.assert_not_called()

                _LAST_TICK_TS.clear()
                _LAST_WAKE_TS.clear()
                r_settled = continuation_tick(state_dir, driver_factory=lambda _u: settled_drv)
                self.assertEqual(r_settled.action, "settling")
                mock_exec.assert_called_once()
                self.assertTrue(mock_exec.call_args[0][0]["requires_auth"])
                self.assertEqual(mock_exec.call_args[0][0]["device_requirement"], "authenticated")
                self.assertEqual(mock_exec.call_args[0][0]["action"], "run")


if __name__ == "__main__":
    unittest.main()
