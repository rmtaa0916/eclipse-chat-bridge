"""Isolated transactional correction journal; no external dispatch."""
import json, sqlite3
from contextlib import contextmanager
from dataclasses import asdict, replace
from correction_policy import Action, Decision, decide

class Conflict(RuntimeError): pass

class Journal:
    def __init__(self,path):
        self.db=sqlite3.connect(path,isolation_level=None,timeout=10)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS task(id TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
          fingerprint TEXT NOT NULL DEFAULT '', repeats INTEGER NOT NULL DEFAULT 0,
          lim INTEGER NOT NULL, repeat_lim INTEGER NOT NULL, accepted INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS decision(task TEXT REFERENCES task(id), event TEXT, evidence TEXT NOT NULL,
          action TEXT NOT NULL, reason TEXT NOT NULL, attempt INTEGER NOT NULL, phase TEXT NOT NULL,
          receipt TEXT, PRIMARY KEY(task,event));
        CREATE TABLE IF NOT EXISTS manual_retry_guard(task TEXT PRIMARY KEY REFERENCES task(id));
        CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON decision(task) WHERE phase IN ('PENDING','IN_FLIGHT');
        """)
    def close(self): self.db.close()
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise
    def get(self,t,e):
        row=self.db.execute("SELECT * FROM decision WHERE task=? AND event=?",(t,e)).fetchone()
        return dict(row) if row else None
    def unresolved(self,t):
        return [dict(r) for r in self.db.execute("SELECT * FROM decision WHERE task=? AND phase IN ('PENDING','IN_FLIGHT')",(t,))]
    def observe(self,t,e,x,limit=3,repeat_limit=2):
        if not t or not e or limit<0 or repeat_limit<1 or x.attempts or x.consecutive_same:
            raise ValueError("invalid identity, limits or caller counters")
        payload=json.dumps(asdict(x),sort_keys=True)
        with self.tx():
            old=self.get(t,e)
            if old:
                if old["evidence"]!=payload: raise Conflict("event changed")
                return old
            self.db.execute("INSERT OR IGNORE INTO task(id,lim,repeat_lim) VALUES(?,?,?)",(t,limit,repeat_limit))
            row=self.db.execute("SELECT * FROM task WHERE id=?",(t,)).fetchone()
            if (row["lim"],row["repeat_lim"])!=(limit,repeat_limit) or row["accepted"] or self.unresolved(t):
                raise Conflict("policy changed, task accepted, or unresolved action")
            a,f,n=row["attempts"],row["fingerprint"],row["repeats"]
            if x.verified and not x.passed and not x.uncertain and x.fingerprint.strip():
                # Count failures only when a correction can be evaluated, not on resource deferral.
                if x.admission=="ALLOW_NEW_WORK":
                    n=n+1 if f==x.fingerprint else 1
                    f=x.fingerprint
            result=decide(replace(x,attempts=a,consecutive_same=n),limit,repeat_limit)
            if result.action==Action.CORRECT and self.db.execute("SELECT 1 FROM manual_retry_guard WHERE task=?",(t,)).fetchone():
                result=Decision(Action.ESCALATE,"manual_retry_exhausted")
            action=result.action.value
            phase="PENDING" if action in ("CORRECT","ESCALATE","RECONCILE") else "FINAL"
            a+=int(action=="CORRECT")
            self.db.execute("UPDATE task SET attempts=?,fingerprint=?,repeats=?,accepted=? WHERE id=?",(a,f,n,int(action=="ACCEPT"),t))
            self.db.execute("INSERT INTO decision VALUES(?,?,?,?,?,?,?,NULL)",(t,e,payload,action,result.reason,a,phase))
            return self.get(t,e)
    def claim(self,t,e):
        with self.tx():
            c=self.db.execute("UPDATE decision SET phase='IN_FLIGHT' WHERE task=? AND event=? AND phase='PENDING'",(t,e))
            return self.get(t,e) if c.rowcount==1 else None
    def settle(self,t,e,receipt):
        # Adapter must authenticate and validate receipt before settling.
        if not isinstance(receipt,str) or not receipt.strip(): raise ValueError("receipt required")
        with self.tx():
            row=self.get(t,e)
            if row and row["phase"]=="SETTLED" and row["receipt"]==receipt: return row
            if not row or row["phase"]!="IN_FLIGHT": raise Conflict("not claimed or receipt conflict")
            self.db.execute("UPDATE decision SET phase='SETTLED',receipt=? WHERE task=? AND event=?",(receipt,t,e))
            return self.get(t,e)
