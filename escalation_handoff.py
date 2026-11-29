"""BRIDGE-owned durable escalation handoff. No network calls or command execution."""
import secrets
from correction_journal import Conflict

CHOICES=("retry","switch_provider","inspect","custom","pause","terminate")

class Handoff:
    def __init__(self,journal,chat_id,user_id):
        self.j=journal
        if type(chat_id) is not int or type(user_id) is not int or not chat_id or user_id<=0:
            raise ValueError("explicit authorized Telegram chat and user required")
        self.chat_id=chat_id
        self.user_id=user_id
        self.j.db.executescript("""
        CREATE TABLE IF NOT EXISTS escalation_outbox(
            task TEXT NOT NULL,event TEXT NOT NULL,token TEXT NOT NULL UNIQUE,
            chat_id INTEGER NOT NULL,user_id INTEGER NOT NULL,state TEXT NOT NULL,
            message_id INTEGER,choice TEXT,custom TEXT,receipt TEXT,
            PRIMARY KEY(task,event),
            FOREIGN KEY(task,event) REFERENCES decision(task,event)
        );
        """)
    def get(self,t,e):
        r=self.j.db.execute("SELECT * FROM escalation_outbox WHERE task=? AND event=?",(t,e)).fetchone()
        return dict(r) if r else None
    def prepare(self,t,e):
        with self.j.tx():
            old=self.get(t,e)
            if old:
                if (old["chat_id"],old["user_id"])!=(self.chat_id,self.user_id):
                    raise Conflict("recipient changed")
                return old
            r=self.j.get(t,e)
            if not r or r["action"]!="ESCALATE" or r["phase"]!="PENDING":
                raise Conflict("not a pending escalation")
            self.j.db.execute("UPDATE decision SET phase='IN_FLIGHT' WHERE task=? AND event=?",(t,e))
            self.j.db.execute("INSERT INTO escalation_outbox(task,event,token,chat_id,user_id,state) VALUES(?,?,?,?,?,'READY')",(t,e,secrets.token_urlsafe(18),self.chat_id,self.user_id))
            return self.get(t,e)
    def begin_send(self,t,e):
        with self.j.tx():
            c=self.j.db.execute("UPDATE escalation_outbox SET state='SENDING' WHERE task=? AND event=? AND state='READY' AND chat_id=? AND user_id=?",(t,e,self.chat_id,self.user_id))
            return self.get(t,e) if c.rowcount==1 else None
    def confirm_sent(self,t,e,message_id):
        if type(message_id) is not int or message_id<=0: raise ValueError("message id")
        with self.j.tx():
            row=self.get(t,e)
            if not row or (row["chat_id"],row["user_id"])!=(self.chat_id,self.user_id):raise Conflict("recipient mismatch")
            if row["message_id"]==message_id and row["state"] in ("SENT","DECIDED","APPLYING","DONE"):return row
            if row["state"]!="SENDING":raise Conflict("send not in progress")
            self.j.db.execute("UPDATE escalation_outbox SET state='SENT',message_id=? WHERE task=? AND event=?",(message_id,t,e))
            return self.get(t,e)
    def record_choice(self,*,chat_id,user_id,message_id,token,choice,custom=None):
        # Transport must supply authenticated Telegram update metadata, not user-provided identity.
        if (chat_id,user_id)!=(self.chat_id,self.user_id) or choice not in CHOICES:return False
        if choice=="custom":
            if not isinstance(custom,str) or not custom.strip() or len(custom)>2000:return False
        elif custom is not None:return False
        with self.j.tx():
            row=self.j.db.execute("SELECT * FROM escalation_outbox WHERE token=? AND chat_id=? AND user_id=? AND message_id=?",(token,chat_id,user_id,message_id)).fetchone()
            if not row:return False
            if row["state"] in ("DECIDED","APPLYING","DONE"):
                return row["choice"]==choice and row["custom"]==custom
            if row["state"]!="SENT":return False
            self.j.db.execute("UPDATE escalation_outbox SET state='DECIDED',choice=?,custom=? WHERE token=?",(choice,custom,token))
            return True
    def claim_decision(self,t,e):
        with self.j.tx():
            c=self.j.db.execute("UPDATE escalation_outbox SET state='APPLYING' WHERE task=? AND event=? AND state='DECIDED' AND chat_id=? AND user_id=?",(t,e,self.chat_id,self.user_id))
            return self.get(t,e) if c.rowcount==1 else None
    def finish(self,t,e,receipt):
        if not isinstance(receipt,str) or not receipt.strip():raise ValueError("receipt required")
        with self.j.tx():
            row=self.get(t,e)
            if not row or (row["chat_id"],row["user_id"])!=(self.chat_id,self.user_id):raise Conflict("recipient mismatch")
            if row["state"]=="DONE" and row["receipt"]==receipt:return row
            if row["state"]!="APPLYING" or self.j.get(t,e)["phase"]!="IN_FLIGHT":raise Conflict("unclaimed decision")
            self.j.db.execute("UPDATE decision SET phase='SETTLED',receipt=? WHERE task=? AND event=?",(receipt,t,e))
            self.j.db.execute("UPDATE escalation_outbox SET state='DONE',receipt=? WHERE task=? AND event=?",(receipt,t,e))
            return self.get(t,e)
