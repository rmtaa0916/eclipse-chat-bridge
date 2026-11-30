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
Send **one** compact, factual summary (commit hash, branch URL, exact test counts, and live status) to ChatGPT over CDP `9222` using `execute_with_device()` + `CDPClient`, then poll passively until `is_streaming == False`:
```python
from bridge_chatgpt_continuation import CDPClient, extract_assistant_reply, find_target_tab
from bridge_device_lifecycle import execute_with_device
# 1. find_target_tab("http://127.0.0.1:9222", tab_url="<uuid>")
# 2. cdp.keep_page_active(); cdp.submit_prompt(COMPACT_SUMMARY)
# 3. Poll cdp.get_dom_state() every 4s until not st.is_streaming
# 4. Read extract_assistant_reply(st.last_assistant_text)
```
