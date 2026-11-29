"""Local-only correction control center. Never exposes bot credentials or custom text."""
import os,json,sqlite3,re,time
from pathlib import Path
from contextlib import closing
from correction_journal import Journal
from escalation_handoff import Handoff
from bridge_correction_orchestrator import Orchestrator
from bridge_telegram_runtime import configuration

def status(root):
    root=Path(root);p=root/"telegram_status.json"
    try:
        if p.stat().st_size>4096:raise ValueError("Oversized")
        d=json.loads(p.read_text())
        state=d["state"];age=max(0,int(time.time()-float(d["updated_at"])))
        if not isinstance(state,str) or not re.fullmatch("[A-Z_]{2,64}",state):raise ValueError("Invalid")
        return {"receiver_state":state,"status_age_seconds":age,"stale":age>60}
    except (OSError,ValueError,KeyError,TypeError,OverflowError):
        return {"receiver_state":"UNVERIFIED","stale":True}

def view(root,kind):
    queries={
      "tasks":"SELECT task FROM enrolled_collaboration_task ORDER BY task LIMIT 100",
      "pending":"SELECT task,event,state,choice FROM escalation_outbox WHERE state!='DONE' ORDER BY rowid DESC LIMIT 50",
      "history":"SELECT task,event,action,reason,attempt,phase FROM decision ORDER BY rowid DESC LIMIT 50"}
    if kind not in queries:raise ValueError("Unknown view")
    p=Path(root)/"correction_journal.sqlite"
    if not p.is_file():return {"state":"NOT_INITIALIZED","rows":[]}
    try:
        with closing(sqlite3.connect(p.resolve().as_uri()+"?mode=ro",uri=True,timeout=1)) as conn:
            conn.row_factory=sqlite3.Row
            return {"state":"AVAILABLE","rows":[dict(r) for r in conn.execute(queries[kind])]}
    except sqlite3.Error:return {"state":"UNAVAILABLE","rows":[]}

def enroll(root,task_id,*,confirmed,env=None,factory=None,digest=None):
    if confirmed is not True or not isinstance(task_id,str) or not re.fullmatch("[a-f0-9]{24}",task_id):
        return {"state":"NOT_AUTHORIZED"}
    env=os.environ if env is None else env
    try:cfg=configuration(env,state_dir=root)
    except (TypeError,ValueError):return {"state":"CONFIG_REQUIRED"}
    if cfg is None:return {"state":"DISABLED"}
    if factory is None or digest is None:
        from eclipse_collaboration import Coordinator,digest
        factory=Coordinator
    _,_,chat,user=cfg
    j=Journal(Path(root)/"correction_journal.sqlite")
    try:
        Orchestrator(Handoff(j,chat,user),factory,digest).enroll(task_id,locally_authorized=True)
        return {"state":"ENROLLED","task":task_id}
    finally:j.close()

def policy():
    return {"automatic_correction":"Existing ECLIPSE attempt and time limits; no independent automatic loop.",
      "telegram_retry":"One additional candidate attempt at an eligible checkpoint; no automatic application.",
      "execution":"Existing automatic mode and ALLOW_NEW_WORK admission required.",
      "receiver":"Opt-in, single owner; legacy callback routing preserved.",
      "other_actions":"Pause, terminate, switch, inspect and custom execution are not yet connected."}
