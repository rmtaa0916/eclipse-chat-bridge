#!/usr/bin/env python3
"""Built-in BRIDGE ChatGPT CDP DOM continuation engine.

Monitors an enrolled ChatGPT tab over Chrome DevTools Protocol (CDP),
defers while BridgeQueue has active tasks, batches remaining work into
context-aware follow-up prompts, and stops only when the session's
context-derived completion marker is verified without unresolved blockers.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit

import requests
import websocket

LOGGER = logging.getLogger("bridge_chatgpt_continuation")

CONFIG_FILENAME = "chatgpt_continuation_config.json"
STATE_FILENAME = "chatgpt_continuation_state.json"

_ACTION_HINT_RE = re.compile(
    r"(?:next\s+step|remaining|pending|requires|paused\s+at|blocked|need\s+to|must\s+|failed|incomplete)",
    re.IGNORECASE,
)

_CONTRADICTION_RE = re.compile(
    r"(?:remaining\s+blockers|pending\s+receipt|not\s+yet\s+verified|still\s+failing|"
    r"remains\s+incomplete|final\s+certification\s+is\s+incomplete|completion\s+marker\s+is\s+(?:therefore\s+)?withheld)",
    re.IGNORECASE,
)

DOM_STATE_JS = r"""
(() => {
  const isVisible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const stopSelectors = [
    'button[data-testid="stop-button"]',
    'button[aria-label="Stop streaming"]',
    'button[aria-label*="Stop generating"]',
    'button[aria-label*="Stop"]'
  ];
  let isStreaming = false;
  for (const sel of stopSelectors) {
    const btn = document.querySelector(sel);
    if (btn && isVisible(btn) && !btn.disabled) {
      isStreaming = true;
      break;
    }
  }

  const buttons = Array.from(document.querySelectorAll('button'));
  let hasContinueButton = false;
  for (const btn of buttons) {
    const txt = (btn.innerText || btn.textContent || '').trim();
    if (/^continue generating$/i.test(txt) && isVisible(btn) && !btn.disabled) {
      hasContinueButton = true;
      break;
    }
  }

  let assistantNodes = Array.from(
    document.querySelectorAll('[data-message-author-role="assistant"]')
  );
  if (assistantNodes.length === 0) {
    const readAloudBtns = Array.from(
      document.querySelectorAll('button[aria-label="Read aloud"]')
    );
    assistantNodes = readAloudBtns
      .map((btn) => btn.closest('.group') || btn.closest('.turn-action-controls')?.parentElement)
      .filter(Boolean);
  }
  const lastAssistant = assistantNodes.length
    ? assistantNodes[assistantNodes.length - 1]
    : null;
  const lastAssistantText = lastAssistant
    ? (lastAssistant.innerText || lastAssistant.textContent || '').trim()
    : '';

  const composer =
    document.querySelector('#prompt-textarea') ||
    document.querySelector('div.ProseMirror[contenteditable="true"]') ||
    document.querySelector('div[contenteditable="true"][role="textbox"]') ||
    document.querySelector('textarea');

  const sendBtn =
    document.querySelector('button[data-testid="send-button"]') ||
    document.querySelector('button[aria-label*="Send"]');

  return {
    url: window.location.href || '',
    title: document.title || '',
    isStreaming,
    hasContinueButton,
    assistantCount: assistantNodes.length,
    lastAssistantText,
    hasComposer: Boolean(composer && isVisible(composer)),
    hasSendButton: Boolean(sendBtn && isVisible(sendBtn) && !sendBtn.disabled)
  };
})()
"""

CLICK_CONTINUE_JS = r"""
(() => {
  const buttons = Array.from(document.querySelectorAll('button'));
  for (const btn of buttons) {
    const txt = (btn.innerText || btn.textContent || '').trim();
    if (/^continue generating$/i.test(txt) && !btn.disabled) {
      btn.click();
      return true;
    }
  }
  return false;
})()
"""

FOCUS_COMPOSER_JS = r"""
(() => {
  const composer =
    document.querySelector('#prompt-textarea') ||
    document.querySelector('div.ProseMirror[contenteditable="true"]') ||
    document.querySelector('div[contenteditable="true"][role="textbox"]') ||
    document.querySelector('textarea');
  if (!composer) return false;
  composer.focus();
  if (composer.tagName === 'TEXTAREA') {
    composer.value = '';
    composer.dispatchEvent(new Event('input', { bubbles: true }));
  } else {
    const sel = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(composer);
    sel.removeAllRanges();
    sel.addRange(range);
    document.execCommand('delete', false, null);
  }
  return true;
})()
"""

CLICK_SEND_JS = r"""
(() => {
  const sendBtn =
    document.querySelector('button[data-testid="send-button"]') ||
    document.querySelector('button[aria-label*="Send"]');
  if (!sendBtn || sendBtn.disabled) return false;
  sendBtn.click();
  return true;
})()
"""


def allowed_chatgpt_url(url: str) -> bool:
    """Allow only HTTPS chatgpt.com URLs."""
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme.lower() == "https" and (
        host == "chatgpt.com" or host.endswith(".chatgpt.com")
    )


def derive_goal_marker(
    goal_context: str,
    tab_url: str = "",
    tab_title: str = "",
) -> str:
    """Derive a deterministic, context-scoped completion marker."""
    seed = f"{goal_context.strip()}|{tab_url.strip()}|{tab_title.strip()}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()
    slug_source = goal_context.strip() or tab_title.strip() or "TASK"
    slug = re.sub(r"[^A-Za-z0-9]+", "_", slug_source.upper()).strip("_")[:24] or "TASK"
    return f"BRIDGE_{slug}_COMPLETE_{digest}"


def extract_assistant_reply(text: str) -> str:
    """Isolate the assistant reply after the last 'ChatGPT said:' header if present."""
    if "ChatGPT said:" in text:
        return text.rsplit("ChatGPT said:", 1)[-1].strip()
    return text.strip()


def has_unresolved_blockers(reply_text: str) -> bool:
    """Return True if the reply explicitly states unresolved blockers/incompleteness."""
    reply = extract_assistant_reply(reply_text)
    return bool(_CONTRADICTION_RE.search(reply))


def is_stop_condition_met(text: str, marker: str) -> bool:
    """Return True when the isolated reply ends with marker and has no blocker contradiction."""
    clean_marker = marker.strip()
    if not clean_marker:
        return False
    reply = extract_assistant_reply(text)
    if not re.search(rf"\b{re.escape(clean_marker)}\b\.?\s*$", reply):
        return False
    if has_unresolved_blockers(reply):
        return False
    return True


def generate_smart_prompt(
    reply_text: str,
    stop_marker: str,
    goal_context: str = "",
    turn_index: int = 1,
) -> str:
    """Synthesize a batch-oriented, context-aware follow-up prompt."""
    reply = extract_assistant_reply(reply_text)
    lines = [ln.strip() for ln in reply.splitlines() if ln.strip()]
    focus_lines = [ln for ln in lines if _ACTION_HINT_RE.search(ln)]
    if focus_lines:
        focus = " ".join(focus_lines[-2:])
    elif lines:
        focus = " ".join(lines[-2:])
    else:
        focus = goal_context.strip() or "the remaining work"

    if len(focus) > 260:
        focus = focus[:257].rstrip() + "..."

    goal_clause = f" Goal context: {goal_context.strip()}." if goal_context.strip() else ""
    marker_clause = (
        f" Only when everything is verified and complete with no remaining blockers, "
        f"end your final response with {stop_marker}."
        if stop_marker.strip()
        else ""
    )

    if turn_index % 2 == 1:
        return (
            f"Do NOT stop after a single step. Batch and execute ALL remaining tasks and blockers in this one cycle "
            f"({focus}): complete every pending action, run all required verifications end-to-end, and only stop when "
            f"everything is done or a hard external blocker prevents further progress.{goal_clause}{marker_clause}"
        )
    return (
        f"Cover all remaining work in a single pass rather than one step at a time ({focus}): "
        f"resolve every remaining blocker, run the full verification suite, and finish all pending items in this turn."
        f"{goal_clause}{marker_clause}"
    )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


@dataclass(frozen=True)
class DOMState:
    """Snapshot of the ChatGPT page DOM obtained via CDP."""

    url: str
    title: str
    is_streaming: bool
    has_continue_button: bool
    assistant_count: int
    last_assistant_text: str
    has_composer: bool
    has_send_button: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "DOMState":
        return cls(
            url=str(raw.get("url") or ""),
            title=str(raw.get("title") or ""),
            is_streaming=bool(raw.get("isStreaming", False)),
            has_continue_button=bool(raw.get("hasContinueButton", False)),
            assistant_count=int(raw.get("assistantCount", 0)),
            last_assistant_text=str(raw.get("lastAssistantText") or ""),
            has_composer=bool(raw.get("hasComposer", False)),
            has_send_button=bool(raw.get("hasSendButton", False)),
        )

    def message_hash(self) -> str:
        payload = f"{self.assistant_count}:{self.last_assistant_text}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StepResult:
    """Outcome of a single monitor poll cycle."""

    action: str
    detail: str = ""
    reply: str = ""
    assistant_count: int = 0


class TabDriver(Protocol):
    """Minimal CDP tab interface for testability."""

    def get_dom_state(self) -> DOMState: ...
    def click_continue_button(self) -> bool: ...
    def submit_prompt(self, text: str) -> bool: ...
    def keep_page_active(self) -> None:
        """Prevent Chromium background-tab throttling/freezing when screen is off."""
        for method, params in (
            ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
            ("Page.setWebLifecycleState", {"state": "active"}),
        ):
            try:
                self.send(method, params)
            except Exception:
                pass

    def close(self) -> None: ...


class CDPClient:
    """Synchronous Chrome DevTools Protocol WebSocket client for one page target."""

    def __init__(self, ws_url: str, timeout: float = 10.0) -> None:
        self.ws_url = ws_url
        self.timeout = timeout
        self._next_id = 1
        self._ws = websocket.create_connection(
            ws_url,
            timeout=timeout,
            suppress_origin=True,
        )

    def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cmd_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": cmd_id, "method": method}
        if params:
            payload["params"] = params
        self._ws.send(json.dumps(payload))

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            raw = self._ws.recv()
            msg = json.loads(raw)
            if msg.get("id") != cmd_id:
                continue
            if "error" in msg:
                raise RuntimeError(f"CDP error on {method}: {msg['error']}")
            return msg.get("result", {})
        raise TimeoutError(f"Timed out waiting for CDP response to {method}")

    def evaluate_js(self, expression: str) -> Any:
        result = self.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        )
        if "exceptionDetails" in result:
            raise RuntimeError(f"JS exception: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")

    def get_dom_state(self) -> DOMState:
        data = self.evaluate_js(DOM_STATE_JS)
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected DOM state payload: {data!r}")
        return DOMState.from_dict(data)

    def click_continue_button(self) -> bool:
        return bool(self.evaluate_js(CLICK_CONTINUE_JS))

    def submit_prompt(self, text: str) -> bool:
        self.send("Page.bringToFront")
        if not self.evaluate_js(FOCUS_COMPOSER_JS):
            return False
        self.send("Input.insertText", {"text": text})
        time.sleep(0.15)
        if self.evaluate_js(CLICK_SEND_JS):
            return True
        self.send(
            "Input.dispatchKeyEvent",
            {"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13},
        )
        self.send(
            "Input.dispatchKeyEvent",
            {"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13},
        )
        return True

    def keep_page_active(self) -> None:
        """Prevent Chromium background-tab throttling/freezing when screen is off."""
        for method, params in (
            ("Emulation.setFocusEmulationEnabled", {"enabled": True}),
            ("Page.setWebLifecycleState", {"state": "active"}),
        ):
            try:
                self.send(method, params)
            except Exception:
                pass

    def close(self) -> None:
        try:
            self._ws.close()
        except Exception:
            pass


def list_chatgpt_tabs(cdp_http_url: str = "http://127.0.0.1:9222") -> list[dict[str, str]]:
    """Return open ChatGPT CDP page targets with title, url, tab_id, and session_id."""
    resp = requests.get(f"{cdp_http_url.rstrip('/')}/json/list", timeout=5.0)
    resp.raise_for_status()
    targets = resp.json()
    results: list[dict[str, str]] = []
    for target in targets:
        if target.get("type") != "page" or not target.get("webSocketDebuggerUrl"):
            continue
        url = str(target.get("url") or "").strip()
        if not allowed_chatgpt_url(url):
            continue
        path = urlsplit(url).path.rstrip("/")
        session_id = ""
        if "/c/" in path:
            session_id = path.rsplit("/c/", 1)[-1].split("/", 1)[0]
        results.append(
            {
                "tab_id": str(target.get("id") or ""),
                "title": str(target.get("title") or "Untitled"),
                "url": url,
                "session_id": session_id,
            }
        )
    return results


def extract_conversation_uuid(url: str) -> str | None:
    """Extract ChatGPT conversation UUID from /c/<uuid> URLs if present."""
    match = re.search(r"/c/([0-9a-fA-F-]{8,})", url or "")
    return match.group(1).lower() if match else None


def reply_digest(text: str) -> str:
    """Return a short deterministic SHA-256 digest for idempotent reply checkpoints."""
    return hashlib.sha256((text or "").strip().encode("utf-8")).hexdigest()[:16]


def find_target_tab(
    cdp_http_url: str,
    tab_title: str = "",
    tab_url: str | None = None,
    tab_id: str | None = None,
) -> dict[str, Any] | None:
    """Return an allowed ChatGPT CDP page target matching tab_id, tab_url, or tab_title."""
    resp = requests.get(f"{cdp_http_url.rstrip('/')}/json/list", timeout=5.0)
    resp.raise_for_status()
    targets = resp.json()
    pages = [
        t
        for t in targets
        if t.get("type") == "page"
        and t.get("webSocketDebuggerUrl")
        and allowed_chatgpt_url(str(t.get("url") or ""))
    ]

    if tab_id:
        for page in pages:
            if str(page.get("id") or "") == str(tab_id):
                if tab_url:
                    want_uuid = extract_conversation_uuid(tab_url)
                    got_uuid = extract_conversation_uuid(str(page.get("url") or ""))
                    if want_uuid and got_uuid != want_uuid:
                        return None
                return page

    if tab_url:
        url_needle = tab_url.strip().lower()
        for page in pages:
            if url_needle in str(page.get("url") or "").strip().lower():
                return page
        return None

    needle = tab_title.strip().lower()
    if not needle:
        return pages[0] if pages else None
    for page in pages:
        if str(page.get("title") or "").strip().lower() == needle:
            return page
    for page in pages:
        if needle in str(page.get("title") or "").strip().lower():
            return page
    return None


def is_bridge_queue_busy(queue: Any | None) -> bool:
    """Return True if BridgeQueue has QUEUED or RUNNING tasks."""
    if queue is None:
        return False
    try:
        stats = queue.get_stats()
        return int(stats.get("queued", 0)) > 0 or int(stats.get("running", 0)) > 0
    except Exception:
        return False


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Extract the first valid JSON dict from raw stdout (handles code fences or wrapper text)."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            # agy --output-format json wraps output in {"result": "..."} or similar
            inner = parsed.get("result") or parsed.get("response") or parsed.get("text")
            if isinstance(inner, str):
                inner_obj = _extract_json_object(inner)
                if inner_obj is not None:
                    return inner_obj
            return parsed
    except ValueError:
        pass
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        try:
            parsed2 = json.loads(match.group(0))
            if isinstance(parsed2, dict):
                return parsed2
        except ValueError:
            pass
    return None


def _read_recent_queue(state_dir: Path | None, limit: int = 10) -> list[dict[str, Any]]:
    """Read the most recent BridgeQueue rows from state_dir/bridge_queue.db."""
    if state_dir is None:
        return []
    db_path = state_dir / "bridge_queue.db"
    if not db_path.is_file():
        return []
    import sqlite3

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, action, status, completed_at FROM queue ORDER BY rowid DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def decide_prompt_via_antigravity(
    reply_text: str,
    *,
    stop_marker: str,
    goal_context: str = "",
    tab_title: str = "",
    tab_url: str = "",
    recent_queue: list[dict[str, Any]] | None = None,
    agy_bin: str | None = None,
    model: str = "",
    timeout_s: int = 45,
) -> tuple[bool, str]:
    """Ask Antigravity CLI (`agy -p`) to decide whether the goal is done or craft the next prompt."""
    if os.environ.get("BRIDGE_ALLOW_AUTONOMOUS_AGY", "").strip() != "1":
        raise RuntimeError("Autonomous Antigravity continuation is disabled.")
    exe = agy_bin or shutil.which("agy") or "/root/.local/bin/agy"
    if not exe or not Path(exe).is_file():
        raise FileNotFoundError("agy CLI not found")

    reply = extract_assistant_reply(reply_text)
    queue_summary = json.dumps(recent_queue or [], ensure_ascii=False)
    instruction = (
        "You are deciding the next action for an autonomous ChatGPT session operating through ECLIPSE BRIDGE.\n"
        "How BRIDGE Google Docs operations work:\n"
        "- ChatGPT emits `<<<ECLIPSE_BRIDGE_REQUEST_V1>>>` (or `<<<ECLIPSE_GEMINI_REQUEST_V1>>>`) blocks.\n"
        "- `watch.py` polls Google Docs every 5s, enqueues requests into SQLite (`bridge_queue.db`), executes them locally, "
        "and writes results back to the Google Doc `latest_response_slot` (`doc_synced`).\n"
        "- Continuation automatically defers while `BridgeQueue` has `QUEUED`/`RUNNING` tasks.\n"
        "- If ChatGPT reports an external/manual blocker (e.g., `NEEDS_USER` Telegram approval, port 9333 down, "
        "or an execution restriction that repeated prompts cannot fix), you MUST return `action: \"pause\"`.\n\n"
        f"Tab: {tab_title} ({tab_url})\n"
        f"Goal context: {goal_context or 'Complete the active task in this tab.'}\n"
        f"Completion marker: {stop_marker}\n"
        f"Recent BRIDGE queue tasks: {queue_summary}\n\n"
        f"Latest ChatGPT reply:\n{reply[-3500:]}\n\n"
        "Respond with ONLY a JSON object: "
        '{"action": "<continue | pause | done>", '
        '"done": <true only if ALL goal criteria are verified complete with no remaining blockers, else false>, '
        '"prompt": "<if action is continue, a concise batch-oriented follow-up prompt telling ChatGPT to execute ALL remaining tasks/verifications in one cycle and end with '
        + stop_marker
        + ' only when completely verified; use action=pause if ChatGPT says manual intervention/user action is required and repeating prompts cannot resolve it>"}'
    )
    cmd = [
        exe,
        "-p",
        instruction,
        "--output-format",
        "json",
        "--print-timeout",
        f"{timeout_s}s",
        "--disable-slash-commands",
    ]
    if model.strip():
        cmd.extend(["--model", model.strip()])
    proc = subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        timeout=timeout_s + 10,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"agy exited {proc.returncode}: {proc.stderr.strip()[:200]}")

    obj = _extract_json_object(proc.stdout)
    if not obj or ("done" not in obj and "prompt" not in obj):
        raise ValueError(f"Unexpected agy JSON output: {proc.stdout[:200]!r}")

    done = bool(obj.get("done", False))
    action = str(obj.get("action") or ("done" if done else "continue")).strip().lower()
    if action == "pause" or bool(obj.get("pause", False)):
        return False, "__PAUSE__"
    prompt = str(obj.get("prompt") or "").strip()
    return done, prompt


@dataclass
class BridgeContinuationConfig:
    enabled: bool = False
    tab_title: str = ""
    tab_url: str = ""
    goal_context: str = ""
    stop_marker: str = ""
    prompt_mode: str = "antigravity"
    agy_model: str = ""
    cdp_port: int = 9222
    settle_polls: int = 3
    max_continues: int = 0
    poll_interval: float = 2.0
    wake_on_sleep: bool = True
    asleep_poll_interval: float = 30.0
    dry_run: bool = False

    def resolved_marker(self) -> str:
        if self.stop_marker.strip():
            return self.stop_marker.strip()
        return derive_goal_marker(self.goal_context, self.tab_url, self.tab_title)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "BridgeContinuationConfig":
        return cls(
            enabled=bool(raw.get("enabled", False)),
            tab_title=str(raw.get("tab_title") or ""),
            tab_url=str(raw.get("tab_url") or ""),
            goal_context=str(raw.get("goal_context") or ""),
            stop_marker=str(raw.get("stop_marker") or ""),
            prompt_mode=str(raw.get("prompt_mode") or "antigravity"),
            agy_model=str(raw.get("agy_model") or ""),
            cdp_port=int(raw.get("cdp_port", 9222)),
            settle_polls=max(1, int(raw.get("settle_polls", 3))),
            max_continues=max(0, int(raw.get("max_continues", 0))),
            poll_interval=float(raw.get("poll_interval", 2.0)),
            wake_on_sleep=bool(raw.get("wake_on_sleep", True)),
            asleep_poll_interval=float(raw.get("asleep_poll_interval", 30.0)),
            dry_run=bool(raw.get("dry_run", False)),
        )


class BridgeChatGPTContinuationMonitor:
    """State machine for BRIDGE-integrated ChatGPT CDP DOM continuation."""

    def __init__(
        self,
        driver: TabDriver,
        stop_marker: str,
        goal_context: str = "",
        settle_polls: int = 3,
        max_continues: int = 0,
        dry_run: bool = False,
        prompt_mode: str = "smart",
        agy_model: str = "flash",
        state_path: Path | None = None,
        queue: Any | None = None,
    ) -> None:
        self.driver = driver
        self.stop_marker = stop_marker.strip()
        self.goal_context = goal_context.strip()
        self.settle_polls = max(1, settle_polls)
        self.max_continues = max(0, max_continues)
        self.dry_run = dry_run
        self.prompt_mode = prompt_mode
        self.agy_model = agy_model
        self.state_path = state_path
        self.queue = queue

        persisted = _read_json(state_path) if state_path else {}
        self.last_seen_hash: str | None = persisted.get("last_seen_hash")
        self.last_prompted_hash: str | None = persisted.get("last_prompted_hash")
        self.settle_count = int(persisted.get("settle_count", 0))
        self.continues_sent = int(persisted.get("continues_sent", 0))

    def _save_state(self, state: DOMState, status: str) -> None:
        if not self.state_path:
            return
        _atomic_write_json(
            self.state_path,
            {
                "status": status,
                "url": state.url,
                "title": state.title,
                "stop_marker": self.stop_marker,
                "last_seen_hash": self.last_seen_hash,
                "last_prompted_hash": self.last_prompted_hash,
                "settle_count": self.settle_count,
                "continues_sent": self.continues_sent,
                "updated_at": int(time.time()),
            },
        )

    def step(self) -> StepResult:
        if is_bridge_queue_busy(self.queue):
            return StepResult("deferred_bridge_busy", "BridgeQueue has active tasks.")

        state = self.driver.get_dom_state()
        if state.url and not allowed_chatgpt_url(state.url):
            return StepResult("blocked_origin", f"Non-ChatGPT URL blocked: {state.url}")

        if state.assistant_count == 0 and not state.has_continue_button:
            self.settle_count = 0
            return StepResult("waiting", "No assistant messages yet.")

        if state.is_streaming:
            self.settle_count = 0
            return StepResult(
                "streaming",
                f"Assistant streaming ({len(state.last_assistant_text)} chars).",
            )

        msg_hash = state.message_hash()
        if msg_hash == self.last_prompted_hash:
            return StepResult("idle_already_prompted", "Waiting for new assistant response.")

        if msg_hash != self.last_seen_hash:
            self.last_seen_hash = msg_hash
            self.settle_count = 1
        else:
            self.settle_count += 1

        if self.settle_count < self.settle_polls:
            self._save_state(state, "settling")
            return StepResult(
                "settling",
                f"Settling {self.settle_count}/{self.settle_polls} (turns={state.assistant_count}).",
            )

        reply = extract_assistant_reply(state.last_assistant_text)

        if is_stop_condition_met(state.last_assistant_text, self.stop_marker):
            self._save_state(state, "complete")
            return StepResult(
                "stopped_complete",
                f"Verified completion marker '{self.stop_marker}'.",
                reply=reply,
                assistant_count=state.assistant_count,
            )

        if self.max_continues > 0 and self.continues_sent >= self.max_continues:
            self._save_state(state, "max_continues")
            return StepResult(
                "stopped_max",
                f"Reached max_continues={self.max_continues}.",
                reply=reply,
                assistant_count=state.assistant_count,
            )

        done_by_agy = False
        chosen_prompt = ""
        if self.prompt_mode == "antigravity":
            try:
                recent_q = _read_recent_queue(self.state_path.parent if self.state_path else None)
                done_by_agy, chosen_prompt = decide_prompt_via_antigravity(
                    reply,
                    stop_marker=self.stop_marker,
                    goal_context=self.goal_context,
                    tab_title=state.title,
                    tab_url=state.url,
                    recent_queue=recent_q,
                    model=self.agy_model,
                )
            except Exception as exc:
                LOGGER.warning("Antigravity decider failed (%s); falling back to smart heuristic.", exc)
                done_by_agy = False
                chosen_prompt = ""

        if chosen_prompt == "__PAUSE__":
            self._save_state(state, "paused_blocked")
            return StepResult(
                "paused_blocked",
                "Antigravity decided to pause for manual intervention.",
                reply=reply,
                assistant_count=state.assistant_count,
            )

        if done_by_agy and not has_unresolved_blockers(reply):
            self._save_state(state, "complete")
            return StepResult(
                "stopped_complete",
                "Antigravity decider verified completion.",
                reply=reply,
                assistant_count=state.assistant_count,
            )

        if not chosen_prompt:
            chosen_prompt = generate_smart_prompt(
                reply,
                stop_marker=self.stop_marker,
                goal_context=self.goal_context,
                turn_index=self.continues_sent + 1,
            )

        if self.dry_run:
            self.last_prompted_hash = msg_hash
            self.continues_sent += 1
            self._save_state(state, "dry_run")
            return StepResult(
                "dry_run",
                f"[dry-run] Would prompt '{chosen_prompt}' (turn={state.assistant_count}).",
            )

        if self.state_path:
            cfg_file = self.state_path.parent / CONFIG_FILENAME
            cfg_now = _read_json(cfg_file)
            if not cfg_now or not bool(cfg_now.get("enabled", False)):
                self._save_state(state, "stopped_by_user")
                return StepResult("stopped_by_user", "Continuation config missing, invalid, or disabled.")

        if state.has_continue_button and self.driver.click_continue_button():
            self.last_prompted_hash = msg_hash
            self.continues_sent += 1
            self.settle_count = 0
            self._save_state(state, "clicked_continue")
            return StepResult(
                "clicked_continue",
                f"Clicked 'Continue generating' (#{self.continues_sent}).",
            )

        if not state.has_composer:
            return StepResult("waiting_composer", "Composer not visible/ready yet.")

        if self.driver.submit_prompt(chosen_prompt):
            self.last_prompted_hash = msg_hash
            self.continues_sent += 1
            self.settle_count = 0
            self._save_state(state, "prompted")
            return StepResult(
                "prompted",
                f"Sent smart prompt (#{self.continues_sent}, turn={state.assistant_count}).",
            )

        return StepResult("send_failed", "Failed to submit continuation prompt.")


def enroll_session(
    state_dir: Path,
    *,
    tab_title: str = "",
    tab_url: str = "",
    goal_context: str = "",
    stop_marker: str = "",
    prompt_mode: str = "antigravity",
    agy_model: str = "",
    dry_run: bool = False,
    max_continues: int = 0,
) -> dict[str, Any]:
    """Enable and persist ChatGPT continuation enrollment in state_dir."""
    cfg = BridgeContinuationConfig(
        enabled=True,
        tab_title=tab_title,
        tab_url=tab_url,
        goal_context=goal_context,
        stop_marker=stop_marker or derive_goal_marker(goal_context, tab_url, tab_title),
        prompt_mode=prompt_mode,
        agy_model=agy_model,
        dry_run=dry_run,
        max_continues=max_continues,
    )
    _atomic_write_json(state_dir / CONFIG_FILENAME, asdict(cfg))
    state_path = state_dir / STATE_FILENAME
    prev_state = _read_json(state_path)
    if prev_state.get("status") == "dry_run" and not dry_run:
        prev_state["last_prompted_hash"] = None
        prev_state["settle_count"] = 0
        prev_state["status"] = "enrolled"
        _atomic_write_json(state_path, prev_state)
    return asdict(cfg)


def disable_session(state_dir: Path) -> dict[str, Any]:
    """Disable ChatGPT continuation in state_dir and mark runtime state stopped."""
    cfg_path = state_dir / CONFIG_FILENAME
    raw = _read_json(cfg_path)
    raw["enabled"] = False
    _atomic_write_json(cfg_path, raw)

    state_path = state_dir / STATE_FILENAME
    state_raw = _read_json(state_path)
    if state_raw:
        state_raw["status"] = "stopped_by_user"
        state_raw["updated_at"] = int(time.time())
        _atomic_write_json(state_path, state_raw)
    return raw


def get_continuation_status(state_dir: Path) -> dict[str, Any]:
    """Return current config and runtime state for BRIDGE status/menu display."""
    return {
        "config": _read_json(state_dir / CONFIG_FILENAME),
        "state": _read_json(state_dir / STATE_FILENAME),
    }


def _build_eclipse_snapshot(
    *,
    goal: str,
    project: str = "chat-run-docs",
    workspace_root: Path = Path("/root/projects"),
    core_root: Path = Path("/root/projects/chat-run-docs"),
) -> dict[str, Any]:
    """Use BRIDGE/ECLIPSE's screened context_snapshot when available (fail-open)."""
    try:
        from context_snapshot import build_context_snapshot

        snap = build_context_snapshot(
            project=project,
            goal=goal[:200],
            workspace_root=workspace_root,
            core_root=core_root,
        )
        files = [
            {"path": f.get("path"), "score": f.get("score")}
            for f in (snap.get("files") or [])[:8]
            if isinstance(f, dict)
        ]
        return {
            "project": project,
            "files": files,
            "gaps": snap.get("gaps") or [],
            "summary": str(snap.get("summary") or "")[:1500],
        }
    except Exception as exc:
        return {"project": project, "unavailable": f"{type(exc).__name__}: {exc}"}


def gather_continuation_context(
    state_dir: Path,
    *,
    tab_title: str = "",
    tab_url: str = "",
    cdp_port: int = 9222,
    max_chars: int = 8000,
    project: str = "chat-run-docs",
    goal: str = "",
    workspace_root: Path = Path("/root/projects"),
    core_root: Path = Path("/root/projects/chat-run-docs"),
    driver_factory: Callable[[str], TabDriver] | None = None,
) -> dict[str, Any]:
    """Gather live ChatGPT tab context, BridgeQueue history, and ECLIPSE context_snapshot."""
    cdp_http = f"http://127.0.0.1:{cdp_port}"
    target = find_target_tab(cdp_http, tab_title, tab_url=tab_url or None)
    if not target:
        raise RuntimeError(
            f"No matching ChatGPT tab found on {cdp_http} (tab_url={tab_url!r}, tab_title={tab_title!r})"
        )

    ws_url = str(target["webSocketDebuggerUrl"])
    factory = driver_factory or (lambda u: CDPClient(u))
    client = factory(ws_url)
    try:
        dom_state = client.get_dom_state()
        full_text = ""
        if hasattr(client, "evaluate_js"):
            raw_text = client.evaluate_js("document.body ? document.body.innerText : ''")
            full_text = str(raw_text or "")
    finally:
        client.close()

    if max_chars > 0 and len(full_text) > max_chars:
        full_text = full_text[-max_chars:]

    recent_queue = _read_recent_queue(state_dir, limit=10)

    path = urlsplit(dom_state.url or str(target.get("url") or "")).path.rstrip("/")
    session_id = path.rsplit("/c/", 1)[-1].split("/", 1)[0] if "/c/" in path else ""

    snapshot_goal = (
        goal.strip()
        or extract_assistant_reply(dom_state.last_assistant_text)[:160]
        or dom_state.title
        or str(target.get("title") or "")
        or "Production deployment"
    )
    eclipse_snapshot = _build_eclipse_snapshot(
        goal=snapshot_goal,
        project=project,
        workspace_root=workspace_root,
        core_root=core_root,
    )

    return {
        "tab": {
            "tab_id": str(target.get("id") or ""),
            "title": dom_state.title or str(target.get("title") or ""),
            "url": dom_state.url or str(target.get("url") or ""),
            "session_id": session_id,
            "is_streaming": dom_state.is_streaming,
            "assistant_count": dom_state.assistant_count,
        },
        "latest_reply": extract_assistant_reply(dom_state.last_assistant_text),
        "conversation_tail": full_text,
        "recent_queue": recent_queue,
        "eclipse_context_snapshot": eclipse_snapshot,
    }


def resolve_context_via_antigravity(
    context_bundle: dict[str, Any],
    *,
    agy_bin: str | None = None,
    model: str = "",
    timeout_s: int = 45,
) -> dict[str, str]:
    """Use `agy -p` on tab + BridgeQueue context to derive goal_context and stop_marker."""
    exe = agy_bin or shutil.which("agy") or "/root/.local/bin/agy"
    tab = context_bundle.get("tab") or {}
    tab_title = str(tab.get("title") or "")
    tab_url = str(tab.get("url") or "")
    fallback_goal = tab_title or "Complete active ChatGPT task"
    fallback_marker = derive_goal_marker(fallback_goal, tab_url, tab_title)

    if agy_bin is None and os.environ.get("BRIDGE_ALLOW_AUTONOMOUS_AGY", "").strip() != "1":
        return {"goal_context": fallback_goal, "stop_marker": fallback_marker}

    if not exe or not Path(exe).is_file():
        return {"goal_context": fallback_goal, "stop_marker": fallback_marker}

    instruction = (
        "Analyze this ChatGPT session and BRIDGE queue context, and return ONLY a JSON object "
        'with keys "goal_context" (1-2 concise sentences summarizing the remaining work and acceptance criteria) '
        'and "stop_marker" (an uppercase underscore token like BRIDGE_<TASK>_COMPLETE_<HEX>).\n\n'
        f"Context:\n{json.dumps(context_bundle, ensure_ascii=False)[:6000]}"
    )
    try:
        cmd = [
            exe,
            "-p",
            instruction,
            "--output-format",
            "json",
            "--print-timeout",
            f"{timeout_s}s",
            "--disable-slash-commands",
        ]
        if model.strip():
            cmd.extend(["--model", model.strip()])
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=timeout_s + 10,
            check=False,
        )
        if proc.returncode != 0:
            return {"goal_context": fallback_goal, "stop_marker": fallback_marker}
        obj = _extract_json_object(proc.stdout) or {}
        goal = str(obj.get("goal_context") or "").strip() or fallback_goal
        marker = str(obj.get("stop_marker") or "").strip() or derive_goal_marker(goal, tab_url, tab_title)
        return {"goal_context": goal, "stop_marker": marker}
    except Exception:
        return {"goal_context": fallback_goal, "stop_marker": fallback_marker}


_LAST_TICK_TS: dict[str, float] = {}
_LAST_WAKE_TS: dict[str, float] = {}


def _ensure_cdp_forward(cdp_port: int) -> None:
    """Best-effort ADB forward for Chrome DevTools Protocol."""
    try:
        subprocess.run(
            ["adb", "forward", f"tcp:{cdp_port}", "localabstract:chrome_devtools_remote"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass


def continuation_tick(
    state_dir: Path,
    queue: Any | None = None,
    *,
    driver_factory: Callable[[str], TabDriver] | None = None,
) -> StepResult | None:
    """Single non-blocking tick for watch.py idle loop. Returns None if disabled/throttled."""
    env_override = os.environ.get("BRIDGE_CHATGPT_CONTINUE_ENABLED", "").strip() == "1"
    cfg_raw = _read_json(state_dir / CONFIG_FILENAME)
    cfg = BridgeContinuationConfig.from_dict(cfg_raw)
    if not cfg.enabled and not env_override:
        return None

    key = str(state_dir)
    now = time.monotonic()
    last_tick = _LAST_TICK_TS.get(key)
    if last_tick is not None and (now - last_tick) < max(0.5, cfg.poll_interval):
        return None
    _LAST_TICK_TS[key] = now

    if is_bridge_queue_busy(queue):
        return StepResult("deferred_bridge_busy", "BridgeQueue has active tasks.")

    cdp_http = f"http://127.0.0.1:{cfg.cdp_port}"
    factory = driver_factory or (lambda u: CDPClient(u))

    def _run_cdp_cycle(*, ensure_forward: bool = False) -> StepResult:
        if ensure_forward:
            _ensure_cdp_forward(cfg.cdp_port)
        try:
            target = find_target_tab(cdp_http, cfg.tab_title, tab_url=cfg.tab_url or None)
        except requests.RequestException as exc:
            return StepResult("cdp_unreachable", str(exc))
        if not target:
            return StepResult("tab_not_found", cfg.tab_url or cfg.tab_title)

        ws_url = str(target["webSocketDebuggerUrl"])
        driver = factory(ws_url)
        try:
            if hasattr(driver, "keep_page_active"):
                driver.keep_page_active()
            monitor = BridgeChatGPTContinuationMonitor(
                driver=driver,
                stop_marker=cfg.resolved_marker(),
                goal_context=cfg.goal_context,
                settle_polls=cfg.settle_polls,
                max_continues=cfg.max_continues,
                dry_run=cfg.dry_run,
                prompt_mode=cfg.prompt_mode,
                agy_model=cfg.agy_model,
                state_path=state_dir / STATE_FILENAME,
                queue=queue,
            )
            res = monitor.step()
            if res.action in {"stopped_complete", "stopped_max", "paused_blocked"}:
                disable_session(state_dir)
            return res
        finally:
            driver.close()

    # Check if device is asleep and wake-on-sleep is enabled
    if cfg.wake_on_sleep:
        try:
            from bridge_device_lifecycle import (
                AndroidReadiness,
                AuthenticationPending,
                DeviceNotReady,
                device_aware_enabled,
                execute_with_device,
            )

            if device_aware_enabled():
                readiness = AndroidReadiness().state()
                awake = readiness.awake
                if not awake or readiness.authenticated is not True:
                    # 1. Silent probe first: if CDP responds and ChatGPT is still streaming, do NOT wake.
                    try:
                        target = find_target_tab(cdp_http, cfg.tab_title, tab_url=cfg.tab_url or None)
                        if target is None:
                            return StepResult("tab_not_found", "Configured ChatGPT tab is absent; no device wake.")
                        if target:
                            probe_drv = factory(str(target["webSocketDebuggerUrl"]))
                            try:
                                if hasattr(probe_drv, "keep_page_active"):
                                    probe_drv.keep_page_active()
                                dom = probe_drv.get_dom_state()
                                if dom.is_streaming:
                                    return StepResult("streaming_asleep", "Streaming while screen asleep; skipping wake.")
                            finally:
                                probe_drv.close()
                    except Exception:
                        pass

                    # 2. Enforce asleep_poll_interval cooldown before waking the display.
                    last_wake = _LAST_WAKE_TS.get(key)
                    if last_wake is not None and (now - last_wake) < max(5.0, cfg.asleep_poll_interval):
                        return None
                    _LAST_WAKE_TS[key] = now

                    try:
                        return execute_with_device(
                            {
                                "action": "run",
                                "device_requirement": "authenticated",
                                "provider": "ChatGPT",
                                "requires_device": True,
                                "requires_auth": True,
                            },
                            lambda: _run_cdp_cycle(ensure_forward=True),
                        )
                    except AuthenticationPending as exc:
                        return StepResult("waiting_device_auth", str(exc))
                    except DeviceNotReady as exc:
                        return StepResult("device_not_ready", str(exc))
        except ImportError:
            pass
        except Exception:
            pass

    return _run_cdp_cycle(ensure_forward=False)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(description="BRIDGE ChatGPT CDP DOM continuation runner")
    parser.add_argument("--tab-title", default="")
    parser.add_argument("--tab-url", default="")
    parser.add_argument("--goal", default="")
    parser.add_argument("--stop-marker", default="")
    parser.add_argument("--cdp-port", type=int, default=9222)
    parser.add_argument("--settle-polls", type=int, default=3)
    parser.add_argument("--max-continues", type=int, default=0)
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    marker = args.stop_marker.strip() or derive_goal_marker(args.goal, args.tab_url, args.tab_title)
    cdp_http = f"http://127.0.0.1:{args.cdp_port}"
    client: CDPClient | None = None

    try:
        while True:
            if client is None:
                try:
                    target = find_target_tab(cdp_http, args.tab_title, tab_url=args.tab_url or None)
                except requests.RequestException as exc:
                    LOGGER.warning("Waiting for CDP at %s: %s", cdp_http, exc)
                    time.sleep(args.poll_interval)
                    continue
                if not target:
                    LOGGER.info("Target tab not found yet; retrying...")
                    time.sleep(args.poll_interval)
                    continue
                LOGGER.info("Attached to %r (%s) | marker=%s", target.get("title"), target.get("url"), marker)
                client = CDPClient(target["webSocketDebuggerUrl"])
                monitor = BridgeChatGPTContinuationMonitor(
                    driver=client,
                    stop_marker=marker,
                    goal_context=args.goal,
                    settle_polls=args.settle_polls,
                    max_continues=args.max_continues,
                    dry_run=args.dry_run,
                )

            res = monitor.step()
            if res.action in {"prompted", "clicked_continue", "dry_run", "send_failed"}:
                LOGGER.info("[%s] %s", res.action, res.detail)
            elif res.action in {"stopped_complete", "stopped_max"}:
                LOGGER.info("[%s] %s", res.action, res.detail)
                return 0
            time.sleep(args.poll_interval)
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
