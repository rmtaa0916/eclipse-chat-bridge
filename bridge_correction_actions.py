"""Durable non-executing Telegram dispositions and read-only evidence inspection."""
from correction_journal import Conflict

DISPOSITIONS={"pause":"PAUSED","terminate":"TERMINATED","switch_provider":"LOCAL_PROVIDER_REVIEW","custom":"LOCAL_INSTRUCTION_REVIEW"}

def init(j):
    j.db.execute("""CREATE TABLE IF NOT EXISTS correction_hold(
      task TEXT PRIMARY KEY,event TEXT NOT NULL,disposition TEXT NOT NULL,
      FOREIGN KEY(task,event) REFERENCES collaboration_pause(task,event))""")

def inspect_callback(lane,update):
    c=update.get("callback_query")
    if not isinstance(c,dict):return False
    data=c.get("data")
    if not isinstance(data,str) or not data.startswith("brc1:") or not data.endswith(":inspect"):return False
    parts=data.split(":")
    msg=c.get("message");u=c.get("from")
    reply="Invalid or expired correction notification."
    if len(parts)==3 and isinstance(msg,dict) and isinstance(u,dict) and isinstance(msg.get("chat"),dict):
        r=lane.h.j.db.execute("""SELECT o.task,o.event,o.state,d.reason,d.attempt
          FROM escalation_outbox o JOIN decision d ON o.task=d.task AND o.event=d.event
          WHERE token=? AND chat_id=? AND user_id=? AND message_id=?""",
          (parts[1],lane.h.chat_id,lane.h.user_id,msg.get("message_id"))).fetchone()
        if r and msg["chat"].get("id")==lane.h.chat_id and u.get("id")==lane.h.user_id and r["state"]=="SENT":
            reply=("Task "+r["task"][:24]+": "+str(r["reason"])+"; correction attempts "+str(r["attempt"])+". See BRIDGE correction history. Choose an action separately.")[:200]
    if isinstance(c.get("id"),str) and c["id"]:
        try:lane.api("answerCallbackQuery",{"callback_query_id":c["id"],"text":reply,"show_alert":True})
        except Exception:pass
    return True

def process_dispositions(o):
    """Apply a held disposition atomically; do not modify task files or invoke providers."""
    init(o.j)
    rows=o.j.db.execute("""SELECT p.task,p.event,p.checkpoint,p.conversation
      FROM collaboration_pause p JOIN escalation_outbox x ON p.task=x.task AND p.event=x.event
      WHERE x.state='DECIDED' AND x.choice IN ('pause','terminate','switch_provider','custom')
      ORDER BY x.rowid LIMIT 10""").fetchall()
    for p in rows:
        t,e=p["task"],p["event"]
        try:
            c=o.factory();d=c.load(t);o.check_enrolled(t,d)
            if not o.paused(d) or o.digest(d)!=p["checkpoint"] or (c.directory/"stop").exists():continue
            if o.digest(d.get("bindings",{}).get("gemini"))!=p["conversation"]:continue
            with o.j.tx():
                r=o.h.get(t,e);decision=o.j.get(t,e)
                if not r or r["state"]!="DECIDED" or r["choice"] not in DISPOSITIONS or not decision or decision["phase"]!="IN_FLIGHT":continue
                if (r["chat_id"],r["user_id"])!=(o.h.chat_id,o.h.user_id):continue
                if r["choice"]=="custom" and not r["custom"]:continue
                state=DISPOSITIONS[r["choice"]];receipt="LOCAL_DISPOSITION:"+state
                if o.j.db.execute("SELECT 1 FROM correction_hold WHERE task=?",(t,)).fetchone():continue
                o.j.db.execute("INSERT INTO correction_hold VALUES(?,?,?)",(t,e,state))
                a=o.j.db.execute("UPDATE escalation_outbox SET state='DONE',receipt=? WHERE task=? AND event=? AND state='DECIDED'",(receipt,t,e))
                b=o.j.db.execute("UPDATE decision SET phase='SETTLED',receipt=? WHERE task=? AND event=? AND phase='IN_FLIGHT'",(receipt,t,e))
                if a.rowcount!=1 or b.rowcount!=1:raise Conflict("Disposition changed")
                return state
        except (Conflict,ValueError,OSError):continue
    return None
