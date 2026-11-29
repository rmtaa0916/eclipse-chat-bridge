"""Narrow orchestration for explicitly enrolled, paused ECLIPSE tasks.

The caller supplies normal execution admission and a managed-worker executor.
Telegram data never becomes a shell command, a project path, or an approval to apply.
"""
from correction_policy import Evidence
from correction_journal import Conflict
from verification_adapter import evidence_from_checks
from retry_intent import RetryIntents

def review_failure_fingerprint(c,d,digest):
    """Return only a locally receipt-bound REVISE finding; never invent failed checks."""
    import json,re
    from eclipse_collaboration import parse_object
    try:
        attempt=d.get("attempt");review=d.get("review")
        if type(attempt) is not int or attempt<1 or not isinstance(review,dict):
            return None
        if review!=d.get("feedback",{}).get("review") or review.get("verdict")!="REVISE" or review.get("schema_version")!=1:
            return None
        if d["feedback"].get("checks")!=d.get("checks") or d["checks"].get("passed") is not True:
            return None
        h=d.get("evidence_hash")
        if not isinstance(h,str) or not re.fullmatch("[a-f0-9]{64}",h) or h!=review.get("evidence_hash") or h!=digest(c.evidence()):
            return None
        if d.get("candidate_hash")!=digest(d["candidate"]) or d.get("approved_plan_hash")!=digest(d["plan"]):
            return None
        for key in ("findings","requested_corrections"):
            if not isinstance(review.get(key),list) or not all(isinstance(x,str) for x in review[key]):
                return None
        if not review["requested_corrections"] or review.get("evidence_disputes"):
            return None
        label=f"review-{attempt}"
        for suffix in ("","-format"):
            name=label+suffix
            if suffix and label not in d.get("format_requests",{}):
                continue
            req_path=c.directory/(name+"-request.json")
            resp_path=c.directory/(name+"-response.json")
            if not req_path.is_file() or not resp_path.is_file():
                continue
            if req_path.is_symlink() or resp_path.is_symlink() or max(req_path.stat().st_size,resp_path.stat().st_size)>1048576:
                continue
            req=json.loads(req_path.read_text());resp=json.loads(resp_path.read_text())
            marker=f'eclipse-{d["id"]}-{name}'
            if req.get("provider")!="chatgpt" or req.get("marker")!=marker:
                continue
            raw=resp.get("text")
            if isinstance(raw,str) and raw.startswith("ECLIPSE_REVIEW_ID="+marker+"\n") and parse_object(raw)==review:
                return digest({"kind":"independent_review_revise","review":review,"candidate":d["candidate_hash"]})
        return None
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return None

class Orchestrator:
    def __init__(self,handoff,coordinator_factory,digest):
        self.h=handoff;self.j=handoff.j;self.r=RetryIntents(handoff)
        self.factory=coordinator_factory;self.digest=digest
        self.j.db.executescript("""
        CREATE TABLE IF NOT EXISTS enrolled_collaboration_task(
          task TEXT PRIMARY KEY,root TEXT NOT NULL,plan_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS collaboration_pause(
          task TEXT NOT NULL,event TEXT NOT NULL,checkpoint TEXT NOT NULL,conversation TEXT NOT NULL,
          PRIMARY KEY(task,event), FOREIGN KEY(task,event) REFERENCES decision(task,event));
        """)
    def enroll(self,t,*,locally_authorized):
        if locally_authorized is not True:raise Conflict("Local enrollment authorization required")
        c=self.factory();d=c.load(t)
        if not d.get("plan") or d.get("approved_plan_hash")!=self.digest(d["plan"]):
            raise Conflict("Approved setup required")
        with self.j.tx():
            row=self.j.db.execute("SELECT root,plan_hash FROM enrolled_collaboration_task WHERE task=?",(t,)).fetchone()
            value=(d["root"],d["approved_plan_hash"])
            if row and tuple(row)!=value:raise Conflict("Enrollment identity changed")
            self.j.db.execute("INSERT OR IGNORE INTO enrolled_collaboration_task VALUES(?,?,?)",(t,*value))
    def check_enrolled(self,t,d):
        row=self.j.db.execute("SELECT root,plan_hash FROM enrolled_collaboration_task WHERE task=?",(t,)).fetchone()
        if not row or tuple(row)!=(d.get("root"),d.get("approved_plan_hash")) or d.get("approved_plan_hash")!=self.digest(d.get("plan")):
            raise Conflict("Task not enrolled or approved plan changed")
    def paused(self,d):
        msg=str(d.get("message",""))
        allowed=("Candidate attempt budget exhausted.","Three consecutive attempts have unchanged candidate and failure evidence.","The same blocking review finding recurred across three attempts;")
        if msg.startswith("NeedsUser: "):msg=msg[len("NeedsUser: "):]
        return (d.get("state")=="NEEDS_USER" and d.get("phase")=="generate" and not d.get("pending")
          and not d.get("execution_pending") and any(msg.startswith(x) for x in allowed))
    def observe_paused(self,t):
        c=self.factory();d=c.load(t);self.check_enrolled(t,d)
        if not self.paused(d) or (c.directory/"stop").exists():return "NOT_ELIGIBLE"
        checks=evidence_from_checks(d.get("checks"))
        if not checks.verified:return "NO_VERIFIED_FAILED_CHECK"
        fingerprint=checks.fingerprint
        if checks.passed:
            fingerprint=review_failure_fingerprint(c,d,self.digest)
            if not fingerprint:return "NO_VERIFIED_FAILED_CHECK"
        binding=d.get("bindings",{}).get("gemini")
        if not isinstance(binding,dict) or not binding.get("target_id") or not binding.get("url"):return "NO_BINDING"
        if not d.get("candidate") or d.get("candidate_hash")!=self.digest(d["candidate"]):return "STALE_CANDIDATE"
        cp=self.digest(d);conv=self.digest(binding);event="pause-"+cp
        # Existing engine exhausted the auto-correction budget. Do not start a second auto loop.
        self.j.observe(t,event,Evidence(False,fingerprint),limit=0)
        with self.j.tx():
            self.j.db.execute("INSERT OR IGNORE INTO collaboration_pause VALUES(?,?,?,?)",(t,event,cp,conv))
        return event
    def process_retry(self,t,event,*,gates,managed_execute):
        # This method is for the managed worker, never for the Telegram callback thread.
        p=self.j.db.execute("SELECT checkpoint,conversation FROM collaboration_pause WHERE task=? AND event=?",(t,event)).fetchone()
        if not p:raise Conflict("No verified paused checkpoint")
        out=self.h.get(t,event)
        if not out or out.get("choice")!="retry":return "NO_RETRY"
        old=self.r.get(t,event)
        if old and old["state"]=="COMPLETE":return "ALREADY_COMPLETE"
        if old and old["state"] in ("CLAIMED","SUBMITTED"):return "RECONCILE"
        if gates.get("admission")!="ALLOW_NEW_WORK" or any(gates.get(k) is not True for k in ("provider_available","binding_verified","authorized")):return "DEFER"
        c=self.factory();before=c.load(t);self.check_enrolled(t,before)
        if not self.paused(before) or self.digest(before)!=p["checkpoint"] or self.digest(before.get("bindings",{}).get("gemini"))!=p["conversation"]:
            raise Conflict("Paused checkpoint changed")
        self.r.prepare(t,event,provider="gemini",checkpoint=p["checkpoint"],conversation=p["conversation"])
        intent=self.r.claim(t,event,**gates)
        if not intent:return "RECONCILE"
        try:
            if c.prepare_telegram_retry(t,self.r,event,**gates)!="PREPARED":return "RECONCILE"
            self.r.submitted(t,event,intent["request_id"])
            # Fixed typed operation: the supplied worker must use normal execution/approval admission.
            result=managed_execute(c,t)
        except Exception:return "RECONCILE"
        if not isinstance(result,dict):return "RECONCILE"
        persisted=c.load(t)
        auth=persisted.get("telegram_retry_authorizations",{}).get(intent["request_id"])
        if (not auth or persisted.get("attempt")!=before["attempt"]+1
            or self.digest(persisted)!=self.digest(result)
            or persisted.get("pending") or persisted.get("execution_pending")
            or persisted.get("state") not in ("NEEDS_USER","AWAITING_APPROVAL","STOPPED")):
            return "RECONCILE"
        self.check_enrolled(t,persisted)
        self.r.complete(t,event,request_id=intent["request_id"],provider="gemini",
            checkpoint=p["checkpoint"],conversation=p["conversation"],result_digest=self.digest(persisted),terminal_verified=True)
        if self.paused(persisted):return self.observe_paused(t)
        return persisted["state"]
