"""Opt-in worker hook for the BRIDGE-managed correction lane.

Uses the existing collaboration transport. No raw Telegram text is executed.
"""
import os,time
from pathlib import Path
from urllib.parse import urlsplit
from correction_journal import Journal,Conflict
from escalation_handoff import Handoff
from bridge_correction_orchestrator import Orchestrator
from bridge_telegram_runtime import configuration

def exact_gemini_binding(task,http_json,allowed_url):
    b=task.get("bindings",{}).get("gemini")
    if not isinstance(b,dict) or b.get("port")!=9333 or not b.get("target_id"):return False
    url=b.get("url","")
    if not isinstance(url,str) or not allowed_url("gemini",url):return False
    path=urlsplit(url).path.rstrip("/")
    # Only an existing concrete conversation, never a homepage or creation request.
    import re
    if not re.fullmatch(r"/(?:u/\d+/)?app/[^/]+",path):return False
    try:targets=http_json(9333,"/json/list")
    except Exception:return False
    if not isinstance(targets,list):return False
    matches=[t for t in targets if isinstance(t,dict) and t.get("id")==b["target_id"] and t.get("url")==url and t.get("type")=="page"]
    return len(matches)==1

class CorrectionWorker:
    def __init__(self,orchestrator,admission,binding_check,execute=None):
        self.o=orchestrator
        self.admission=admission
        self.binding_check=binding_check
        self.execute=execute or (lambda c,t:c.run(t))
    def step(self,execution_mode):
        if execution_mode!="auto":return "CONFIRM_MODE"
        from bridge_correction_actions import init,process_dispositions
        init(self.o.j)
        disposition=process_dispositions(self.o)
        if disposition:return disposition
        # Observe only explicitly enrolled tasks, never arbitrary Telegram-supplied IDs.
        rows=self.o.j.db.execute("SELECT task FROM enrolled_collaboration_task WHERE task NOT IN (SELECT task FROM correction_hold) ORDER BY task LIMIT 100").fetchall()
        for row in rows:
            try:self.o.observe_paused(row["task"])
            except (Conflict,ValueError,OSError):continue
        rows=self.o.j.db.execute("""SELECT p.task,p.event FROM collaboration_pause p
          JOIN escalation_outbox o ON p.task=o.task AND p.event=o.event
          WHERE o.state='DECIDED' AND o.choice='retry' AND p.task NOT IN (SELECT task FROM correction_hold) ORDER BY o.rowid LIMIT 10""").fetchall()
        if not rows:return "IDLE"
        if self.admission()!="ALLOW_NEW_WORK":return "DEFER"
        for row in rows:
            t,e=row["task"],row["event"]
            try:
                task=self.o.factory().load(t)
                if not self.binding_check(task):continue
                # Recheck admission immediately before invoking the existing worker.
                def run(c,t):
                    if self.admission()!="ALLOW_NEW_WORK":raise Conflict("Admission changed; reconcile")
                    return self.execute(c,t)
                return self.o.process_retry(t,e,gates=dict(admission="ALLOW_NEW_WORK",provider_available=True,binding_verified=True,authorized=True),managed_execute=run)
            except (Conflict,ValueError,OSError):continue
        return "NO_ELIGIBLE_RETRY"

_last_tick=0.0
def worker_tick(state_dir,execution_mode):
    global _last_tick
    if execution_mode!="auto":return "DISABLED_OR_CONFIRM"
    if os.environ.get("BRIDGE_TELEGRAM_CORRECTION_ENABLED")!="1":
        from bridge_telegram_saved_config import flags
        try:
            if "BRIDGE_TELEGRAM_ENABLED" in os.environ or flags(state_dir) is None:return "DISABLED_OR_CONFIRM"
        except (ValueError,OSError):return "CONFIG_REQUIRED"
    now=time.monotonic()
    if now-_last_tick<5:return "THROTTLED"
    _last_tick=now
    try:cfg=configuration(os.environ,state_dir=state_dir)
    except (ValueError,TypeError):return "CONFIG_REQUIRED"
    if cfg is None:return "DISABLED"
    from eclipse_collaboration import digest
    from bridge_collaboration_coordinator import BridgeCoordinator as Coordinator
    from eclipse_collaboration_transport import http_json,allowed_url
    from bridge_correction_admission import current_admission
    if not callable(getattr(Coordinator,"prepare_telegram_retry",None)):return "ENGINE_HOOK_REQUIRED"
    _,_,chat,user=cfg
    j=Journal(Path(state_dir)/"correction_journal.sqlite")
    try:
        o=Orchestrator(Handoff(j,chat,user),Coordinator,digest)
        w=CorrectionWorker(o,current_admission,lambda task:exact_gemini_binding(task,http_json,allowed_url))
        return w.step(execution_mode)
    finally:j.close()
