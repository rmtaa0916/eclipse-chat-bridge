#!/usr/bin/env python3
"""Menu navigation for existing BRIDGE operations; lifecycle stays native."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import uuid
from contextlib import closing
from datetime import datetime
import bridge
import bridge_status_panel as status_panel

ROOT = Path("/root/projects")
STATE = Path(os.environ.get("ECLIPSE_BRIDGE_STATE", "/root/.local/state/eclipse-chat-bridge"))
NATIVE_ACTIONS = {"restart": 75, "stop": 76, "start": 77, "keep": 78}
REQUEST_ACTIONS = ("list_files", "read_file", "run", "context_snapshot",
                   "context_overview", "context_search", "read_result", "find_result")
LABELS = {
 "list_files": "Browse project files", "read_file": "Read a text file",
 "run": "Run a command or script", "context_snapshot": "Capture project context",
 "context_overview": "Context overview", "context_search": "Search project context",
 "read_result": "Read a saved result", "find_result": "Search a saved result",
}
FEATURES = {
 "Service": ("start", "restart", "stop", "status", "doctor", "supervise"),
 "Queue & requests": ("queue_status", "request_status", "recent_requests", "provider_panels"),
 "Saved results": ("receipts", "read_result", "find_result"),
 "Request tools": REQUEST_ACTIONS,
 "Storage": ("storage_watchdog", "housekeeping_preview", "supervisor_health"),
 "Logs & checks": ("logs", "test"),
 "Help & setup": ("setup", "doc", "help", "run", "once"),
 "Dashboard": ("ui", "monitor"),
}

def new_id():
    return "menu_" + uuid.uuid4().hex[:24]

class QueueView:
    """A read-only adapter for the installed status panel implementation."""
    def __init__(self, path):
        self.path = Path(path)
    def connection(self):
        c = sqlite3.connect(self.path.resolve().as_uri()+"?mode=ro", uri=True, timeout=2)
        c.row_factory = sqlite3.Row
        return c
    def get_request(self, request_id):
        with closing(self.connection()) as c:
            row = c.execute("select * from queue where id=?", (request_id,)).fetchone()
            return dict(row) if row else None
    def get_stats(self):
        with closing(self.connection()) as c:
            raw = dict(c.execute("select status,count(*) from queue group by status").fetchall())
        return {"total": sum(raw.values()), **{k.lower(): v for k, v in raw.items()}}
    def recent(self, doc_id, limit=12):
        with closing(self.connection()) as c:
            return [dict(r) for r in c.execute(
                "select id,action,status,enqueued_at,started_at,completed_at,doc_synced "
                "from queue where doc_id=? order by enqueued_at desc limit ?",
                (doc_id, min(20, max(1, limit))))]

def providers():
    bridge.prepare_runtime_imports()
    result = [("ChatGPT", os.environ.get("ECLIPSE_DOC_ID",
        "1N_TYeHUTexHaU2eiZ40hMWsaNNl-GaZJ-6H1MxHPPYM"))]
    gemini = os.environ.get("ECLIPSE_GEMINI_DOC_ID", "").strip()
    if gemini:
        result.append(("Gemini", gemini))
    return result

def bounded_integer(value, low, high):
    number = int(value)
    if not low <= number <= high:
        raise ValueError(f"Choose a number from {low} to {high}.")
    return number

def build_request(action, fields):
    """Build only supported schemas; actual execution stays in the watcher."""
    import watch
    if action not in REQUEST_ACTIONS:
        raise ValueError("Unsupported request action.")
    request = {"id": new_id(), "action": action}
    if action in ("list_files", "read_file"):
        path = watch.checked_path(fields.get("path"))
        if action == "list_files" and not path.is_dir():
            raise ValueError("Choose a directory.")
        if action == "read_file" and (not path.is_file() or path.stat().st_size > 2_000_000):
            raise ValueError("Choose a text file up to 2 MB.")
        request["path"] = str(path)
        if action == "read_file":
            request.update(start_line=bounded_integer(fields.get("start_line", 1), 1, 10**9),
                           line_count=bounded_integer(fields.get("line_count", 120), 1, 200))
    elif action in ("run", "context_overview", "context_search"):
        cwd = watch.checked_path(fields.get("cwd", str(ROOT)))
        if not cwd.is_dir():
            raise ValueError("Choose a working directory.")
        request["cwd"] = str(cwd)
        if action == "run":
            script = fields.get("script", "")
            if not isinstance(script, str) or not script.strip() or len(script.encode()) > 16000:
                raise ValueError("Enter a script up to 16 KB.")
            request.update(script=script, timeout_seconds=bounded_integer(fields.get("timeout_seconds", 30), 1, 120))
        if action == "context_search":
            query = fields.get("query", "").strip()
            if not 2 <= len(query) <= 300:
                raise ValueError("Enter a search of 2–300 characters.")
            request["query"] = query
    elif action == "context_snapshot":
        name = fields.get("project", "")
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise ValueError("Choose one project folder.")
        project = watch.checked_path(name)
        if not project.is_dir() or project.parent != watch.ROOT.resolve():
            raise ValueError("Choose a folder directly under /root/projects.")
        goal = fields.get("goal", "").strip()
        if not goal or len(goal) > 2048:
            raise ValueError("Enter a goal up to 2048 characters.")
        request.update(project=name, goal=goal)
    else:
        source = fields.get("source_id", "")
        if not status_panel.valid_id(source):
            raise ValueError("Invalid saved-result ID.")
        request["source_id"] = source
        if action == "read_result":
            request.update(offset=bounded_integer(fields.get("offset", 0), 0, 10**9),
                           max_bytes=bounded_integer(fields.get("max_bytes", 1024), 1, 1024))
        else:
            query = fields.get("query", "")
            if not isinstance(query, str) or not 2 <= len(query) <= 64 or any(not 32 <= ord(c) <= 126 for c in query):
                raise ValueError("Use an ASCII search of 2–64 characters.")
            request.update(query=query, start_offset=bounded_integer(fields.get("start_offset", 0), 0, 10**9),
                           max_bytes=1024)
    return request

class Menu:
    def __init__(self, ui, ask=None, out=None, configured=None, queue=None, client=None):
        self.ui = ui
        self.ask = ask or input
        self.out = out or print
        self.config_error = None
        if configured is not None:
            self.configured = configured
        else:
            try:
                self.configured = providers()
            except RuntimeError as exc:
                self.config_error = str(exc)
                self.configured = [("ChatGPT", os.environ.get("ECLIPSE_DOC_ID",
                    "1N_TYeHUTexHaU2eiZ40hMWsaNNl-GaZJ-6H1MxHPPYM"))]
        self.queue = queue or QueueView(STATE/"bridge_queue.db")
        self.client_override = client
    def show(self, value):
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2, default=str)
        self.out(text[:16000] + ("\n[Display limit reached]" if len(text) > 16000 else ""))
    def pause(self):
        self.ask("\nEnter to return to the menu: ")
    def choose(self, title, items, root=False):
        if sys.stdout.isatty():
            self.out("\033[2J\033[H")
        self.out("E C L I P S E  |  B R I D G E")
        self.out(title)
        if root:
            health = bridge.health_snapshot()
            self.out("Service "+health["service"]+" | Watchers "+str(health["watcher_count"])+" | "+health["heartbeat"])
            notice = os.environ.get("ECLIPSE_BRIDGE_MENU_NOTICE")
            if notice: self.out(notice[:120])
        self.out("─"*min(54, max(20, len(title)+8)))
        for i, item in enumerate(items, 1):
            self.out(f" {i:>2}  {item[0]}")
        self.out("  K  Close menu; keep BRIDGE running" if root else "  0  Back")
        if root:
            self.out("  Q  Exit and stop BRIDGE")
        answer = self.ask("\nSelect: ").strip().lower()
        if root and answer == "k":
            return NATIVE_ACTIONS["keep"]
        if root and answer in ("q", "0", "exit"):
            return 0
        if not root and answer in ("0", "b", "back"):
            return None
        if not answer.isdigit() or not 1 <= int(answer) <= len(items):
            self.out("Choose one of the menu numbers.")
            return "invalid"
        return items[int(answer)-1][1]
    def section(self, title, items):
        while True:
            selected = self.choose(title, items)
            if selected is None:
                return None
            if selected == "invalid":
                continue
            try:
                result = selected()
                if result in NATIVE_ACTIONS.values():
                    return result
            except (ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
                self.show(str(exc))
                self.pause()
    def provider(self):
        if len(self.configured) == 1:
            return self.configured[0]
        choice = self.choose("Choose provider", [(name, (name, doc)) for name, doc in self.configured])
        if choice is None:
            return None
        if choice == "invalid":
            return self.provider()
        return choice
    def client(self):
        if self.config_error:
            raise RuntimeError("Provider tools unavailable: "+self.config_error)
        if self.client_override is not None:
            return self.client_override
        import watch
        return watch.GoogleDocsClient()
    def scoped_row(self, request_id, doc_id):
        if not status_panel.valid_id(request_id):
            raise ValueError("Invalid request ID.")
        row = self.queue.get_request(request_id)
        if not row or row.get("doc_id") != doc_id:
            raise ValueError("Request not found for this provider.")
        return row
    def pick_request(self, provider, completed=False):
        rows = self.queue.recent(provider[1], 20)
        if completed:
            rows = [r for r in rows if r["status"] == "COMPLETED" and r["action"] in ("run", "context_snapshot")]
        items = [(f'{r["id"]}  [{r["status"]}]', r["id"]) for r in rows]
        items.append(("Enter another request ID", "manual"))
        result = self.choose("Saved requests — "+provider[0], items)
        if result in (None, "invalid"):
            return None
        if result == "manual":
            result = self.ask("Request ID: ").strip()
        row = self.scoped_row(result, provider[1])
        if completed and (row["status"] != "COMPLETED" or row["action"] not in ("run", "context_snapshot")):
            raise ValueError("Choose a completed run or context snapshot.")
        return result
    def project(self):
        folders = sorted(p for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith("."))
        selected = self.choose("Choose project", [(p.name, p) for p in folders[:12]]+[("Find another project", "manual")])
        if selected == "manual":
            name = self.ask("Project folder name: ").strip()
            if not name or Path(name).name != name:
                raise ValueError("Enter one project folder name.")
            selected = ROOT/name
            if not selected.is_dir():
                raise ValueError("Project folder not found.")
        return selected if isinstance(selected, Path) else None
    def inspect_status(self):
        self.show(bridge.health_snapshot()); self.pause()
    def queue_status(self):
        self.show(status_panel.snapshot(self.queue, "", {"id": new_id(), "action": "queue_status"}, __import__("time").time()))
        self.pause()
    def request_status(self):
        provider = self.provider()
        if not provider: return
        request_id = self.pick_request(provider)
        if not request_id: return
        self.show(status_panel.snapshot(self.queue, provider[1],
            {"id": new_id(), "action": "request_status", "request_id": request_id}, __import__("time").time()))
        self.pause()
    def recent(self):
        provider = self.provider()
        if provider: self.show(self.queue.recent(provider[1])); self.pause()
    def receipt(self):
        provider = self.provider()
        if not provider: return
        request_id = self.pick_request(provider)
        if request_id:
            row = self.scoped_row(request_id, provider[1])
            self.show(json.loads(row["result"]) if row.get("result") else {"status": row["status"]})
            self.pause()
    def saved(self, search=False):
        from result_reader import read_result, find_result
        provider = self.provider()
        if not provider: return
        source = self.pick_request(provider, completed=True)
        if not source: return
        at = 0
        query = self.ask("Find text (2–64 ASCII characters): ").strip() if search else None
        while True:
            if search:
                packet = find_result(STATE/"results", request_id=new_id(), source_id=source,
                                     query=query, start_offset=at, max_bytes=1024)
                self.show(packet)
                next_at = packet.get("next_search_offset")
            else:
                packet = read_result(STATE/"results", request_id=new_id(), source_id=source, offset=at, max_bytes=1024)
                self.show(packet)
                next_at = None if packet.get("eof") else packet.get("next_offset")
            if next_at is None or self.ask("N for next page/match; Enter to return: ").strip().lower() != "n":
                return
            at = next_at
    def panels(self):
        import watch
        provider = self.provider()
        if not provider: return
        payload = self.client().get_doc(provider[1])
        text = watch.document_text(payload)
        span = status_panel.span(text, status_panel.RESPONSE_START, status_panel.RESPONSE_END)
        self.show(json.loads(text[span[0]:span[1]]) if span else "Status panel unavailable.")
        self.pause()
    def compose(self, action):
        provider = self.provider()
        if not provider: return
        fields = {}
        if action in ("read_result", "find_result"):
            source = self.pick_request(provider, completed=True)
            if not source: return
            fields["source_id"] = source
            if action == "find_result":
                fields["query"] = self.ask("Find text: ").strip()
            else:
                fields["offset"] = self.ask("Byte offset [0]: ").strip() or 0
        else:
            project = self.project()
            if not project: return
            if action == "list_files":
                relative = self.ask("Folder within project [project root]: ").strip()
                fields["path"] = str(project/relative)
            elif action == "read_file":
                fields.update(path=str(project/self.ask("Text-file path within project: ").strip()),
                              start_line=self.ask("First line [1]: ").strip() or 1,
                              line_count=self.ask("Number of lines [120]: ").strip() or 120)
            elif action == "context_snapshot":
                fields.update(project=project.name, goal=self.ask("What context do you need? ").strip())
            else:
                fields["cwd"] = str(project)
                if action == "run":
                    fields.update(script=self.ask("Command or script: "),
                                  timeout_seconds=self.ask("Timeout in seconds [30]: ").strip() or 30)
                if action == "context_search":
                    fields["query"] = self.ask("Search text: ").strip()
        request = build_request(action, fields)
        self.show(request)
        if self.ask(f"Submit to {provider[0]} queue? [y/N]: ").strip().lower() != "y":
            return
        self.submit(provider, request)
        self.pause()
    def submit(self, provider, request):
        import watch
        if provider not in self.configured:
            raise ValueError("Provider is not configured.")
        if request["action"] in ("read_result", "find_result"):
            self.scoped_row(request["source_id"], provider[1])
        client = self.client()
        metadata = watch.get_doc_metadata(client, provider[1])
        if not metadata or not metadata.get("revisionId"):
            raise RuntimeError("Current document revision unavailable; request was not submitted.")
        name = "ECLIPSE_GEMINI_REQUEST_V1" if provider[0] == "Gemini" else "ECLIPSE_BRIDGE_REQUEST_V1"
        block = "\n<<<"+name+">>>\n"+json.dumps(request, ensure_ascii=True)+"\n<<<END_"+name+">>>\n"
        ok = client.append_doc(provider[1], block, required_revision_id=metadata["revisionId"])
        if not ok:
            raise RuntimeError("Submission not confirmed. Check request "+request["id"]+" before retrying.")
        self.show("Submitted "+request["id"]+". Follow its receipt in Queue & requests.")
        return request["id"]
    def storage(self):
        return self.section("Storage & Maintenance", [
            ("Disk and storage watchdog", self.storage_info),
            ("Memory: sample now", self.memory_sample),
            ("Memory: latest persistent diagnostics", self.memory_history),
            ("Completed S3 tab: cleanup preview", self.memory_preview),
            ("Completed S3 tab: retire if verified", self.memory_cleanup),
            ("Recovery: memory admission readiness", self.memory_recovery),
            ("Housekeeping preview", self.housekeeping),
        ])

    def memory_sample(self):
        import bridge_memory_resources as memory
        self.show(memory.sample_once())
        self.pause()

    def memory_history(self):
        import bridge_memory_resources as memory
        self.show(memory.history())
        self.pause()

    def memory_preview(self):
        import bridge_browser_lifecycle as lifecycle
        self.show(lifecycle.status_only())
        self.pause()

    def memory_cleanup(self):
        import bridge_browser_lifecycle as lifecycle
        proof = lifecycle.status_only()
        self.show(proof)
        if not proof.get("eligible"):
            self.pause()
            return
        decision = self.choose("Retire only this verified completed S3 tab?", [
            ("Retire verified tab; preserve standby, receipt and binding", True),
        ])
        if decision is not True:
            return decision
        self.show(lifecycle.cleanup())
        self.pause()

    def memory_recovery(self):
        import bridge_memory_resources as memory
        self.show(memory.recovery_readiness())
        self.pause()

    def agentic_status(self):
        from bridge_telegram_decision_gateway import build_agentic_status_snapshot
        self.show(build_agentic_status_snapshot(STATE / "bridge_goals.db"))
        self.pause()

    def storage_info(self):
        stat = os.statvfs(ROOT)
        self.show({"free_GiB": round(stat.f_bavail*stat.f_frsize/2**30, 3)})
        path = Path("/data/data/com.termux/files/usr/var/lib/eclipse-storage-watchdog/status.json")
        if path.is_file(): self.show(json.loads(path.read_text()[:16384]))
        self.pause()
    def housekeeping(self):
        from bridge_housekeeping_auto import maintain
        provider = self.provider()
        if not provider: return
        self.show(maintain(self.client(), provider[1], STATE/"requests.json", apply=False, max_blocks=30))
        self.pause()
    def supervisor(self):
        self.show(json.loads((STATE/"supervisor-health.json").read_text()[:16384])); self.pause()
    def logs(self):
        bridge.recent_logs(20); self.pause()
    def doctor(self):
        bridge.doctor(); self.pause()
    def setup(self):
        bridge.print_setup(); self.pause()
    def guide(self):
        self.show({"Navigation": "Choose a menu number. 0 returns. K keeps BRIDGE running; Q exits and stops it.",
                   "Available features": FEATURES,
                   "Requests": "Queued through the configured provider document with the current revision. Existing execution approval settings apply.",
                   "Restart": "Managed handoff; waits for an idle queue and verifies ownership.",
                   "Results": "Read/search saved output without executing the source request again."})
        self.pause()
    def links(self):
        self.show({name: "https://docs.google.com/document/d/"+doc+"/edit" for name, doc in self.configured})
        self.pause()
    def tests(self):
        names = [str(p) for p in sorted(Path(__file__).resolve().parent.glob("test*.py"))]
        result = subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", *names],
            cwd=Path(__file__).resolve().parent, capture_output=True, text=True, timeout=100,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"})
        self.show({"exit_code": result.returncode, "output": (result.stdout+result.stderr)[-12000:]})
        self.pause()
    def advanced(self, mode):
        if mode == "supervise": bridge.supervise(managed_service=False)
        else: bridge.direct_run(["--once"] if mode == "once" else [])
        self.pause()
    def monitor(self):
        self.ui.run_live_monitor()
    def correction_status(self):
        from bridge_correction_control import status
        self.show(status(STATE))
        self.pause()

    def correction_view(self, kind):
        from bridge_correction_control import view
        self.show(view(STATE, kind))
        self.pause()

    def correction_enroll(self):
        from bridge_correction_control import enroll
        task_id = self.ask("Existing ECLIPSE collaboration task ID: ").strip()
        confirmed = self.ask("Enroll only this task for bounded Telegram retries? Type ENROLL: ").strip() == "ENROLL"
        self.show(enroll(STATE, task_id, confirmed=confirmed))
        self.pause()

    def correction_policy_info(self):
        from bridge_correction_control import policy
        self.show(policy())
        self.pause()

    def chatgpt_continuation_status(self):
        from bridge_chatgpt_continuation import get_continuation_status
        self.show(get_continuation_status(STATE))
        self.pause()

    def chatgpt_continuation_inspect(self):
        from bridge_chatgpt_continuation import gather_continuation_context, list_chatgpt_tabs
        tabs = list_chatgpt_tabs()
        if not tabs:
            self.show("No open ChatGPT tabs found on CDP 9222.")
            self.pause()
            return
        options = [
            (f"{t['title'][:45]} ({t['session_id'][:12] or t['url']})", lambda t=t: t)
            for t in tabs
        ]
        picked = self.choose("Inspect ChatGPT tab / session", options)
        if isinstance(picked, int) or picked == "invalid":
            return
        chosen = picked()
        ctx = gather_continuation_context(STATE, tab_url=chosen["url"], tab_title=chosen["title"])
        self.show(ctx)
        self.pause()

    def chatgpt_continuation_enroll(self, dry_run=False):
        from bridge_chatgpt_continuation import (
            enroll_session,
            gather_continuation_context,
            list_chatgpt_tabs,
            resolve_context_via_antigravity,
        )
        tab_url = ""
        tab_title = ""
        try:
            tabs = list_chatgpt_tabs()
        except Exception:
            tabs = []

        if tabs:
            options = [
                (
                    f"{t['title'][:45]} ({t['session_id'][:12] or t['url']})",
                    lambda t=t: t,
                )
                for t in tabs
            ]
            options.append(("Enter URL / title manually", lambda: None))
            picked = self.choose("Pick ChatGPT tab / session", options)
            if isinstance(picked, int) or picked == "invalid":
                return
            chosen = picked()
            if isinstance(chosen, dict):
                tab_url = chosen["url"]
                tab_title = chosen["title"]

        if not tab_url and not tab_title:
            tab_url = self.ask("ChatGPT tab URL or session ID (optional): ").strip()
            tab_title = self.ask("ChatGPT tab title (optional): ").strip()

        goal = self.ask("Goal/context (leave blank for Antigravity auto-detect): ").strip()
        marker = self.ask("Custom stop marker (blank for Antigravity/auto): ").strip()
        if not goal and (tab_url or tab_title):
            try:
                ctx_bundle = gather_continuation_context(
                    STATE,
                    tab_title=tab_title,
                    tab_url=tab_url,
                )
                resolved = resolve_context_via_antigravity(ctx_bundle)
                goal = resolved["goal_context"]
                marker = marker or resolved["stop_marker"]
            except Exception:
                pass
        res = enroll_session(
            STATE,
            tab_title=tab_title,
            tab_url=tab_url,
            goal_context=goal,
            stop_marker=marker,
            dry_run=dry_run,
        )
        self.show(res)
        self.pause()

    def chatgpt_continuation_stop(self):
        from bridge_chatgpt_continuation import disable_session
        self.show(disable_session(STATE))
        self.pause()

    def candidate_review(self):
        from bridge_candidate_review import review_plan
        self.show({"status": "REVIEW_ONLY", "instruction": "Paste one JSON metadata object; no content, credentials, approval tokens or commands. This does not submit or install anything.",
                   "required": ["repository","candidate_commit","baseline_commit","checkpoint","files","test_scope"],
                   "file_fields":["path","operation","before_sha256","after_sha256"],
                   "test_scope_fields":["test_id","timeout_seconds","restore_required"]})
        raw = self.ask("Candidate metadata JSON (blank to cancel): ").strip()
        if not raw:
            return
        try:
            self.show(review_plan(raw))
        except ValueError as exc:
            self.show({"status":"REVIEW_REJECTED","reason":str(exc)})
        self.pause()

    def run(self):
        root = [
          ("Live dashboard", self.monitor),
          ("Service controls", lambda:self.section("Service", [
              ("Start / check service", lambda:NATIVE_ACTIONS["start"]),
              ("Restart safely", lambda:NATIVE_ACTIONS["restart"]),
              ("Stop safely", lambda:NATIVE_ACTIONS["stop"]),
              ("Service status", self.inspect_status), ("Health diagnostics", self.doctor)])),
          ("Queue & request status", lambda:self.section("Queue & requests", [
              ("Queue counts", self.queue_status), ("Request status", self.request_status),
              ("Recent requests", self.recent), ("Provider status panel", self.panels)])),
          ("Saved results", lambda:self.section("Saved results", [
              ("Execution receipt", self.receipt), ("Read saved output", self.saved),
              ("Search saved output", lambda:self.saved(True))])),
          ("Request tools", lambda:self.section("Create a BRIDGE request",
              [(LABELS[a], lambda a=a:self.compose(a)) for a in REQUEST_ACTIONS])),
          ("Storage & maintenance", lambda:self.section("Storage & maintenance", [
              ("Storage watchdog", self.storage), ("Housekeeping preview (no changes)", self.housekeeping),
              ("Supervisor details", self.supervisor)])),
          ("Logs & checks", lambda:self.section("Logs & checks", [
              ("Recent service logs", self.logs), ("Health diagnostics", self.doctor),
              ("Run regression tests", self.tests)])),
          ("Telegram & correction control", lambda:self.section("Telegram & correction control", [
              ("Telegram receiver status", self.correction_status),
              ("Enrolled correction tasks", lambda:self.correction_view("tasks")),
              ("Pending Telegram decisions", lambda:self.correction_view("pending")),
              ("Correction history", lambda:self.correction_view("history")),
              ("Enroll an approved task", self.correction_enroll),
              ("Policy and safeguards", self.correction_policy_info)])),
          ("ChatGPT continuation", lambda:self.section("ChatGPT continuation", [
              ("Continuation status", self.chatgpt_continuation_status),
              ("Inspect tab & queue context", self.chatgpt_continuation_inspect),
              ("Start / enroll ChatGPT tab", lambda:self.chatgpt_continuation_enroll(False)),
              ("Enroll dry-run mode", lambda:self.chatgpt_continuation_enroll(True)),
              ("Stop ChatGPT continuation", self.chatgpt_continuation_stop)])),
          ("Help, setup & advanced", lambda:self.section("Help & setup", [
              ("Navigation and feature guide", self.guide), ("Setup readiness", self.setup),
              ("Provider document links", self.links),
              ("Foreground watcher (managed-service guard)", lambda:self.advanced("run")),
              ("Single poll (managed-service guard)", lambda:self.advanced("once")),
              ("Supervisor control (service-only guard)", lambda:self.advanced("supervise")),
              ("Candidate installation review (no execution)", self.candidate_review)])),
        ]
        while True:
            try:
                selected = self.choose("CONTROL CENTER", root, root=True)
                if isinstance(selected, int):
                    return selected
                if selected == "invalid":
                    continue
                result = selected()
                if result in NATIVE_ACTIONS.values():
                    return result
            except (EOFError, KeyboardInterrupt):
                return 0
            except Exception as exc:
                self.show(type(exc).__name__+": "+str(exc)[:300])
                try: self.pause()
                except (EOFError, KeyboardInterrupt): return 0

def run_menu(ui):
    return Menu(ui).run()

def managed_console():
    """Use the native lifecycle owner without nesting another PRoot login."""
    import runpy
    native = Path("/data/data/com.termux/files/usr/bin/BRIDGE")
    namespace = runpy.run_path(str(native), run_name="bridge_debian_console")
    owner = namespace["_lc_managed_main"]
    globals_ = owner.__globals__
    globals_["_LC_DEFAULT"] = True
    globals_["main"] = lambda: subprocess.call(
        [sys.executable, str(Path(__file__).resolve().parent/"bridge_ui.py")])
    return owner()

if __name__ == "__main__":
    if sys.argv[1:] != ["--managed"]:
        raise SystemExit("Open this control center with BRIDGE.")
    raise SystemExit(managed_console())
