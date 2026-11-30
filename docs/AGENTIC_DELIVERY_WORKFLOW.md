# BRIDGE Agentic Delivery & ChatGPT CDP Review Workflow

Reusable runbook for **agy**, **Codex**, or any autonomous engineering agent working on `/root/projects/eclipse-chat-bridge/`.

## 1. Branch & Scope Discipline
- Always branch from `main` (`git checkout -b feat/<topic>`).
- Never modify the 14 SHA-256 baseline modules in `/root/projects/chat-run-docs/`.
- Enforce **Memory-Gated Runs Only** (`can_admit_run()` in `bridge_memory_resources.py`).

## 2. Local Verification Gate (Before Every Push)
```bash
cd /root/projects/eclipse-chat-bridge
python3 /usr/local/bin/ECL check
python3 -m unittest discover -s /root/projects/eclipse-chat-bridge -p "test_*.py"
```
For GitHub Actions parity (`.github/workflows/offline.yml`):
```bash
env -i PATH="$PATH" HOME="$HOME" PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  ECLIPSE_CORE_DIR=/tmp/eclipse-no-companion ECLIPSE_BRIDGE_SCREEN_AUTH=0 \
  ECLIPSE_BRIDGE_DEVICE_AWARE=0 ECLIPSE_BRIDGE_SLEEP_RESTORE=0 ECLIPSE_GEMINI_DOC_ID='' \
  python3 -m pytest --ignore=backups -q -p no:cacheprovider --tb=short
```

## 3. Commit, Push & Managed Watcher Verification
- Commit and push the feature branch (`git push -u origin feat/<topic>`).
- If `watch.py` or core runtime modules changed, restart the watcher (`kill -TERM <watch_pid>` so `bridge_supervisor.py` respawns it cleanly) and verify:
  - Sole `watch.py` PID + settled idle CPU/RSS (`ps -eo pid,ppid,%cpu,%mem,rss,etime,args | grep watch.py`).
  - Live `diagnostic_lanes.json` (`~/.local/state/eclipse-chat-bridge/diagnostic_lanes.json`).

## 4. Token-Conservative ChatGPT CDP DOM Review Handoff
Send **one** compact, factual summary (commit hash, branch, fixed items, exact test counts, and live status) to ChatGPT over CDP `9222` using `execute_with_device()` + `CDPClient`, then poll passively until settled:
- **Never double-submit**: if `cdp.submit_prompt()` already ran, only poll `cdp.get_dom_state()` passively.
- **Exact `execute_with_device` signature**: `execute_with_device({"request_id": "...", "device_requirement": "background"}, fn)`.
- **Reliable tab lookup**: query `http://127.0.0.1:9222/json/list` and match either `t.get("id") == "2095"` or the conversation UUID substring (`"6b0cd1b0-c4e4-83ec-b2bf-ff4f0cad256e" in (t.get("url") or "")`).

```python
import time, requests
from bridge_chatgpt_continuation import CDPClient
from bridge_device_lifecycle import execute_with_device

def send_review(prompt: str, conv_uuid: str = "6b0cd1b0-c4e4-83ec-b2bf-ff4f0cad256e") -> str:
    def _run() -> str:
        tabs = requests.get("http://127.0.0.1:9222/json/list", timeout=5).json()
        tab = next((t for t in tabs if conv_uuid in (t.get("url") or "")), None)
        if not tab:
            raise RuntimeError(f"ChatGPT tab {conv_uuid} not found")
        cdp = CDPClient(tab["webSocketDebuggerUrl"])
        try:
            cdp.keep_page_active()
            before = cdp.get_dom_state()
            if not cdp.submit_prompt(prompt):
                raise RuntimeError("submit_prompt returned False")
            deadline = time.time() + 180
            stable, last_txt = 0, ""
            while time.time() < deadline:
                time.sleep(3)
                st = cdp.get_dom_state()
                if st.assistant_count > before.assistant_count and not st.is_streaming and st.last_assistant_text:
                    stable = stable + 1 if st.last_assistant_text == last_txt else 0
                    last_txt = st.last_assistant_text
                    if stable >= 2:
                        return last_txt
            raise TimeoutError("Timed out waiting for ChatGPT reply")
        finally:
            cdp.close()

    return execute_with_device(
        {"request_id": "chatgpt-review", "device_requirement": "background"},
        _run,
    )
```
