"""Candidate BRIDGE-managed Telegram polling worker. No credential loading."""
import fcntl
import os
import threading
from pathlib import Path
from bridge_telegram_lane import PREFIX

class PollOwnershipError(RuntimeError): pass

class PollOwner:
    """Local, cooperating-process ownership; external consumers still require reconciliation."""
    def __init__(self,path):
        self.path=Path(path)
        self.fd=None
    def __enter__(self):
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise PollOwnershipError("Telegram poller already owned") from None
        except BaseException:
            os.close(fd);raise
        self.fd=fd
        return self
    def __exit__(self,*args):
        if self.fd is not None:
            os.close(self.fd)
            self.fd=None

class Poller:
    def __init__(self,lane,bot_id,legacy_handler):
        if type(bot_id) is not int or bot_id<=0 or not callable(legacy_handler):
            raise ValueError("verified bot identity and legacy routing required")
        self.lane=lane
        self.api=lane.api
        self.j=lane.h.j
        self.bot_id=bot_id
        self.legacy=legacy_handler
        self.j.db.execute("CREATE TABLE IF NOT EXISTS telegram_cursor(bot_id INTEGER PRIMARY KEY,next_offset INTEGER NOT NULL)")
    def cursor(self):
        r=self.j.db.execute("SELECT next_offset FROM telegram_cursor WHERE bot_id=?",(self.bot_id,)).fetchone()
        return r[0] if r else 0
    def advance(self,n):
        with self.j.tx():
            self.j.db.execute("INSERT INTO telegram_cursor VALUES(?,?) ON CONFLICT(bot_id) DO UPDATE SET next_offset=MAX(next_offset,excluded.next_offset)",(self.bot_id,n))
    def custom_reply(self,u):
        m=u.get("message")
        if not isinstance(m,dict):return "IGNORED"
        txt=m.get("text")
        if not isinstance(txt,str) or not txt.startswith("BRIDGE instruction:"):return "IGNORED"
        a=m.get("from");c=m.get("chat");reply=m.get("reply_to_message")
        if not all(isinstance(x,dict) for x in (a,c,reply)):return "REJECTED"
        chat,user,mid=c.get("id"),a.get("id"),reply.get("message_id")
        if (chat,user)!=(self.lane.h.chat_id,self.lane.h.user_id) or type(mid) is not int:return "REJECTED"
        row=self.j.db.execute("SELECT token FROM escalation_outbox WHERE chat_id=? AND user_id=? AND message_id=?",(chat,user,mid)).fetchone()
        if not row:return "REJECTED"
        return "RECORDED" if self.lane.h.record_choice(chat_id=chat,user_id=user,message_id=mid,token=row[0],choice="custom",custom=txt[len("BRIDGE instruction:"):].strip()) else "REJECTED"
    def route(self,u):
        result=self.lane.handle_callback(u)
        if result=="IGNORED":result=self.custom_reply(u)
        if result=="IGNORED":
            m=u.get("message")
            txt=m.get("text","") if isinstance(m,dict) else ""
            if isinstance(txt,str) and txt.startswith("DECISION ") and ":" in txt:
                try:
                    import os
                    from pathlib import Path
                    if os.environ.get("ECLIPSE_AGENTIC_RUNTIME","0")=="1":
                        if (m.get("chat") or {}).get("id") != self.lane.h.chat_id or (m.get("from") or {}).get("id") != self.lane.h.user_id:
                            return True  # Reject and consume unauthorized update.
                        from bridge_goal_engine import GoalEngine
                        from bridge_telegram_decision_gateway import TelegramDecisionGateway
                        head,body=txt.split(":",1)
                        dec_id=head.split(None,1)[1].strip()
                        db=Path(os.environ.get("ECLIPSE_BRIDGE_STATE_DIR",str(Path.home()/".local/state/eclipse-chat-bridge")))/"bridge_goals.db"
                        engine=GoalEngine(db)
                        gw=TelegramDecisionGateway(engine)
                        dec=gw.journal.get(dec_id)
                        if dec:
                            live_cp=engine.current_checkpoint_hash(dec["objective_id"])
                            r=gw.handle_telegram_reply(sender_id=(m.get("from") or {}).get("id",""),allowed_senders={str(self.lane.h.user_id)},decision_id=dec_id,reply_text=body.strip(),current_checkpoint_hash=live_cp)
                            return True  # A resolved or rejected decision is a consumed update.
                except Exception:
                    return False
        if result=="IGNORED":
            # The existing receiver must explicitly confirm handling or intentional ignore.
            return self.legacy(u) is True
        if result not in ("RECORDED","REJECTED","CUSTOM_TEXT_REQUIRED"):
            return False
        c=u.get("callback_query")
        if isinstance(c,dict) and isinstance(c.get("id"),str):
            msg={"CUSTOM_TEXT_REQUIRED":"Reply to the notification with BRIDGE instruction: followed by your instructions.","RECORDED":"Decision recorded.","REJECTED":"Decision not accepted."}[result]
            try:self.api("answerCallbackQuery",{"callback_query_id":c["id"],"text":msg})
            except Exception:pass # durable decision is authoritative, not transient UI acknowledgment
        return True
    def step(self,timeout=5):
        if type(timeout) is not int or not 0<=timeout<=10:raise ValueError("bounded poll required")
        try:r=self.api("getUpdates",{"offset":self.cursor(),"timeout":timeout,"limit":25})
        except Exception:return "RETRY"
        if not isinstance(r,dict):return "RETRY"
        if r.get("error_code")==409:return "POLL_CONFLICT"
        if r.get("ok") is not True or not isinstance(r.get("result"),list):return "RETRY"
        updates=r["result"]
        if any(not isinstance(u,dict) or type(u.get("update_id")) is not int or u["update_id"]<0 for u in updates):
            return "MALFORMED"
        for u in sorted(updates,key=lambda u:u["update_id"]):
            n=u["update_id"]
            if n<self.cursor():continue
            if not self.route(u):return "ROUTE_PENDING"
            self.advance(n+1)
        return "OK"

def supervised_loop(stop_event,owner_path,factory,status=lambda x:None):
    """Run inside the managed watcher; factory creates and closes thread-local resources."""
    try:
        with PollOwner(owner_path):
            with factory() as poller:
                while not stop_event.is_set():
                    result=poller.step()
                    status(result)
                    if result=="POLL_CONFLICT":return
                    if stop_event.wait(1 if result=="OK" else 5):return
    except PollOwnershipError:
        status("LOCAL_OWNER_CONFLICT")
    except Exception:
        status("POLL_WORKER_FAILED")
