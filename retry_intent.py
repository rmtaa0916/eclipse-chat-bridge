"""Durable extra-retry authorization; actual queue submission is an external adapter."""
import hashlib,json,re
from correction_journal import Conflict

REASONS={"correction_limit","repeated_failure","manual_retry_exhausted"}

class RetryIntents:
    def __init__(self,handoff):
        self.h=handoff
        self.j=handoff.j
        self.j.db.executescript("""
        CREATE TABLE IF NOT EXISTS manual_retry_guard(task TEXT PRIMARY KEY REFERENCES task(id));
        CREATE TABLE IF NOT EXISTS retry_intent(
          task TEXT NOT NULL,event TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE,
          provider TEXT NOT NULL,checkpoint TEXT NOT NULL,conversation TEXT NOT NULL,
          state TEXT NOT NULL,result_digest TEXT,
          PRIMARY KEY(task,event),
          FOREIGN KEY(task,event) REFERENCES escalation_outbox(task,event)
        );
        """)
    def get(self,t,e):
        r=self.j.db.execute("SELECT * FROM retry_intent WHERE task=? AND event=?",(t,e)).fetchone()
        return dict(r) if r else None
    def prepare(self,t,e,*,provider,checkpoint,conversation):
        # Bind from trusted existing task metadata, never from Telegram text.
        if provider!="gemini" or not all(isinstance(x,str) and x.strip() and len(x)<=512 for x in (checkpoint,conversation)):
            raise ValueError("verified Gemini checkpoint and conversation required")
        with self.j.tx():
            row=self.h.get(t,e);d=self.j.get(t,e)
            if not row or not d or (row["chat_id"],row["user_id"])!=(self.h.chat_id,self.h.user_id) or row["choice"]!="retry" or d["reason"] not in REASONS:
                raise Conflict("retry not authorized for this escalation")
            old=self.get(t,e)
            if old:
                if (old["provider"],old["checkpoint"],old["conversation"])!=(provider,checkpoint,conversation):
                    raise Conflict("task binding changed")
                return old
            if row["state"]!="DECIDED" or d["phase"]!="IN_FLIGHT":raise Conflict("decision not pending")
            rid="br-retry-"+hashlib.sha256(json.dumps([t,e],separators=(",",":")).encode()).hexdigest()[:40]
            self.j.db.execute("UPDATE escalation_outbox SET state='APPLYING' WHERE task=? AND event=?",(t,e))
            self.j.db.execute("INSERT OR IGNORE INTO manual_retry_guard VALUES(?)",(t,))
            self.j.db.execute("INSERT INTO retry_intent VALUES(?,?,?,?,?,?,'PREPARED',NULL)",(t,e,rid,provider,checkpoint,conversation))
            return self.get(t,e)
    def claim(self,t,e,*,admission,provider_available,binding_verified,authorized):
        # Production must check these under the existing admission/dispatch lease.
        if admission!="ALLOW_NEW_WORK" or provider_available is not True or binding_verified is not True or authorized is not True:return None
        with self.j.tx():
            c=self.j.db.execute("UPDATE retry_intent SET state='CLAIMED' WHERE task=? AND event=? AND state='PREPARED'",(t,e))
            if c.rowcount!=1:return None
            self.j.db.execute("UPDATE task SET attempts=attempts+1 WHERE id=?",(t,))
            return self.get(t,e)
    def submitted(self,t,e,request_id):
        with self.j.tx():
            row=self.get(t,e)
            if not row or request_id!=row["request_id"]:raise Conflict("request identity mismatch")
            if row["state"] in ("SUBMITTED","COMPLETE"):return row
            if row["state"]!="CLAIMED":raise Conflict("dispatch not claimed")
            self.j.db.execute("UPDATE retry_intent SET state='SUBMITTED' WHERE task=? AND event=?",(t,e))
            return self.get(t,e)
    def complete(self,t,e,*,request_id,provider,checkpoint,conversation,result_digest,terminal_verified):
        # The production receipt reader, not the model or Telegram user, must verify this.
        if terminal_verified is not True or not isinstance(result_digest,str) or not re.fullmatch("[0-9a-f]{64}",result_digest):raise Conflict("verified durable terminal receipt required")
        with self.j.tx():
            row=self.get(t,e)
            if not row or (row["request_id"],row["provider"],row["checkpoint"],row["conversation"])!=(request_id,provider,checkpoint,conversation):raise Conflict("receipt binding mismatch")
            if row["state"]=="COMPLETE" and row["result_digest"]==result_digest:return row
            if row["state"] not in ("CLAIMED","SUBMITTED"):raise Conflict("invalid completion")
            out=self.h.get(t,e);d=self.j.get(t,e)
            if not out or out["state"]!="APPLYING" or not d or d["phase"]!="IN_FLIGHT":raise Conflict("missing active escalation")
            receipt=request_id+":"+result_digest
            self.j.db.execute("UPDATE retry_intent SET state='COMPLETE',result_digest=? WHERE task=? AND event=?",(result_digest,t,e))
            self.j.db.execute("UPDATE escalation_outbox SET state='DONE',receipt=? WHERE task=? AND event=?",(receipt,t,e))
            self.j.db.execute("UPDATE decision SET phase='SETTLED',receipt=? WHERE task=? AND event=?",(receipt,t,e))
            return self.get(t,e)
