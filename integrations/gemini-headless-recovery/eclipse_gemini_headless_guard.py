#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


PROJECT = Path("/root/projects/chat-run-docs")
STATE_FILE = (
    PROJECT
    / ".gemini-headless-routing"
    / "selected-starter.txt"
)
LOG_FILE = (
    PROJECT
    / "logs"
    / "gemini-headless-9333-guard.log"
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9333
FORBIDDEN_ANDROID_PORT = 9222


class GeminiHeadlessRoutingError(RuntimeError):
    pass


def _test_mode() -> bool:
    return (
        "pytest" in sys.modules
        or bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )


def _endpoint_payload(
    host: str,
    port: int,
    *,
    timeout: float = 1.5,
) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(
            f"http://{host}:{port}/json/version",
            timeout=timeout,
        ) as response:
            payload = json.load(response)
    except (
        OSError,
        ValueError,
        urllib.error.URLError,
    ):
        return None

    return payload if isinstance(payload, dict) else None


def _is_non_android_chromium(
    payload: dict[str, Any] | None,
) -> bool:
    if not payload:
        return False

    android_package = str(
        payload.get("Android-Package") or ""
    ).strip()

    user_agent = str(
        payload.get("User-Agent") or ""
    ).casefold()

    browser = str(
        payload.get("Browser") or ""
    ).casefold()

    return (
        not android_package
        and "android" not in user_agent
        and (
            "chrome" in browser
            or "chromium" in browser
        )
        and bool(payload.get("webSocketDebuggerUrl"))
    )



def _targets_payload(
    host: str,
    port: int,
    *,
    timeout: float = 1.5,
) -> list[dict[str, Any]]:
    try:
        with urllib.request.urlopen(
            f"http://{host}:{port}/json/list",
            timeout=timeout,
        ) as response:
            payload = json.load(response)
    except (
        OSError,
        ValueError,
        urllib.error.URLError,
    ):
        return []
    if not isinstance(payload, list):
        return []
    return [item for item in payload if isinstance(item, dict)]


def _has_gemini_page_target(host: str, port: int) -> bool:
    for target in _targets_payload(host, port):
        if (
            str(target.get("type") or "") == "page"
            and "gemini.google.com" in str(target.get("url") or "").casefold()
            and bool(target.get("webSocketDebuggerUrl"))
        ):
            return True
    return False


def _headless_chromium_pids(port: int) -> list[int]:
    matches: list[int] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return matches
    marker = f"--remote-debugging-port={int(port)}"
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        args = [
            item.decode("utf-8", errors="replace")
            for item in raw.split(b"\0")
            if item
        ]
        if not args:
            continue
        executable = Path(args[0]).name.casefold()
        if not ("chromium" in executable or "chrome" in executable):
            continue
        if marker in args[1:]:
            matches.append(int(entry.name))
    return sorted(set(matches))


def _stop_headless_chromium(port: int) -> None:
    pids = _headless_chromium_pids(port)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 8.0
    while _headless_chromium_pids(port) and time.monotonic() < deadline:
        time.sleep(0.25)
    for pid in _headless_chromium_pids(port):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    time.sleep(0.5)


def _headless_ready(host: str, port: int) -> bool:
    return bool(
        _is_non_android_chromium(_endpoint_payload(host, port))
        and _has_gemini_page_target(host, port)
    )

def _configured_starter() -> Path:
    explicit = str(
        os.environ.get(
            "ECLIPSE_GEMINI_HEADLESS_STARTER",
            "",
        )
    ).strip()

    if explicit:
        return Path(explicit).expanduser()

    if STATE_FILE.is_file():
        saved = STATE_FILE.read_text(
            encoding="utf-8",
            errors="replace",
        ).strip()

        if saved:
            return Path(saved).expanduser()

    raise GeminiHeadlessRoutingError(
        "No Gemini headless starter is configured."
    )


def _starter_is_pure_headless(path: Path) -> bool:
    if not path.is_file():
        return False

    try:
        source = path.read_text(
            encoding="utf-8",
            errors="replace",
        ).casefold()
    except OSError:
        return False

    forbidden = (
        "am start",
        "termux-open",
        "termux-open-url",
        "adb shell",
        "chrome_devtools_remote",
        "9222",
    )

    return (
        ("9333" in source or "9334" in source or "9335" in source)
        and "--headless" in source
        and (
            "chromium" in source
            or "chrome" in source
        )
        and all(
            item not in source
            for item in forbidden
        )
    )


def _validate_starter(starter: Path) -> None:
    if not _starter_is_pure_headless(starter):
        raise GeminiHeadlessRoutingError(
            "Configured Gemini starter is missing "
            "or not purely headless: "
            f"{starter}"
        )

    # The wrapper verifies the complete production starter before execution;
    # inspecting a script for headless flags cannot prove bounded output.
    from eclipse_headless_start import verified_source
    try:
        verified_source(starter)
    except (OSError, ValueError, UnicodeError) as exc:
        raise GeminiHeadlessRoutingError(f"Unapproved headless starter: {exc}") from exc

def _start_headless(starter: Path) -> None:
    _validate_starter(starter)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    subprocess.Popen(
        [sys.executable, str(PROJECT / "eclipse_headless_start.py"), str(starter), str(LOG_FILE)],
        cwd=str(starter.parent),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def ensure_gemini_headless_endpoint(
    *,
    host: str | None = None,
    port: int | None = None,
    start_if_needed: bool = True,
    wait_seconds: float | None = None,
) -> tuple[str, int]:
    resolved_host = str(
        host
        or os.environ.get(
            "ECLIPSE_GEMINI_CDP_HOST",
            DEFAULT_HOST,
        )
    ).strip() or DEFAULT_HOST

    raw_port = (
        port
        if port is not None
        else os.environ.get(
            "ECLIPSE_GEMINI_CDP_PORT",
            str(DEFAULT_PORT),
        )
    )

    try:
        resolved_port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise GeminiHeadlessRoutingError(
            f"Invalid Gemini CDP port: {raw_port!r}"
        ) from exc

    if resolved_port == FORBIDDEN_ANDROID_PORT:
        raise GeminiHeadlessRoutingError(
            "Gemini refused Android Chrome port 9222. "
            "Gemini must use Debian headless Chromium "
            "on port 9333."
        )

    if resolved_port not in (DEFAULT_PORT, 9334, 9335):
        raise GeminiHeadlessRoutingError(
            "Gemini requires dedicated headless port 9333, 9334, or 9335; "
            f"received {resolved_port}."
        )

    test_only = (
        _test_mode()
        and os.environ.get(
            "ECLIPSE_GEMINI_GUARD_TEST_LIVE",
            "",
        ).strip()
        != "1"
    )

    # Unit tests validate routing without mutating process-wide
    # ECLIPSE_* variables. This prevents unrelated provider tests
    # from inheriting strict-background mode.
    if test_only:
        return resolved_host, resolved_port

    os.environ["ECLIPSE_PLAN_PROVIDER"] = "gemini"
    os.environ["ECLIPSE_GEMINI_TRANSPORT"] = "linux-headless"
    os.environ["ECLIPSE_GEMINI_CDP_HOST"] = resolved_host
    os.environ["ECLIPSE_GEMINI_CDP_PORT"] = str(resolved_port)
    os.environ["ECLIPSE_GEMINI_HEADLESS"] = "1"
    os.environ["ECLIPSE_NO_CREATE_PROVIDER_TAB"] = "1"

    payload = _endpoint_payload(
        resolved_host,
        resolved_port,
    )

    if _headless_ready(resolved_host, resolved_port):
        return resolved_host, resolved_port

    if not start_if_needed:
        if _is_non_android_chromium(payload):
            raise GeminiHeadlessRoutingError(
                "Debian headless Chromium is running on port 9333 but has no "
                "existing Gemini page target."
            )
        raise GeminiHeadlessRoutingError(
            "Debian headless Chromium is unavailable "
            "on port 9333. Android Chrome port 9222 "
            "will not be used."
        )

    from eclipse_gemini_recovery import guard_step, RecoveryDeferred
    try:
        state = guard_step(sys.modules[__name__], host=resolved_host,
                           port=resolved_port, wait_seconds=wait_seconds or 20)
    except RecoveryDeferred as exc:
        raise GeminiHeadlessRoutingError(str(exc)) from exc
    if state["status"] in ("HEALTHY", "RECOVERED"):
        return resolved_host, resolved_port
    raise GeminiHeadlessRoutingError(
        "Gemini recovery deferred: " + state["status"]
        + "; attempts=" + str(state["attempts"])
        + "; next_at=" + str(state["next_at"]))


def _recover_headless_endpoint(resolved_host, resolved_port, wait_seconds=20):
    """Start only an absent dedicated browser; protect all existing sessions."""
    if resolved_host not in ("127.0.0.1", "localhost") or resolved_port not in (9333, 9334, 9335):
        raise GeminiHeadlessRoutingError("Dedicated local headless endpoint required")
    if _headless_ready(resolved_host, resolved_port):
        return resolved_host, resolved_port
    starter = _configured_starter()
    _validate_starter(starter)
    # An unavailable endpoint is not proof that a live browser may be terminated.
    if _headless_chromium_pids(resolved_port) or _endpoint_payload(resolved_host, resolved_port):
        raise GeminiHeadlessRoutingError("EXISTING_BROWSER_PROTECTED")
    _start_headless(starter)
    deadline = time.monotonic() + min(30.0, max(1.0, float(wait_seconds)))
    while time.monotonic() < deadline:
        if _headless_ready(resolved_host, resolved_port):
            return resolved_host, resolved_port
        time.sleep(0.5)
    raise GeminiHeadlessRoutingError("Gemini headless startup did not become ready")
