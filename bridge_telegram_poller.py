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
    def __init__(self,lane,bot_id,legacy_handler,*,agentic_handler=None,isolated_staging_handler=None,diagnostic=None):
        if type(bot_id) is not int or bot_id<=0 or not callable(legacy_handler):
            raise ValueError("verified bot identity and legacy routing required")
        self.lane=lane
        self.api=lane.api
        self.j=lane.h.j
        self.bot_id=bot_id
        self.legacy=legacy_handler
        self.agentic_handler=agentic_handler
        self.isolated_staging_handler=isolated_staging_handler
        self.diagnostic=diagnostic
        self._last_pending_diagnostic=None
        self.j.db.execute("CREATE TABLE IF NOT EXISTS telegram_cursor(bot_id INTEGER PRIMARY KEY,next_offset INTEGER NOT NULL)")
        self.j.db.execute("""CREATE TABLE IF NOT EXISTS telegram_deferred_agentic(
            bot_id INTEGER NOT NULL,update_id INTEGER NOT NULL,
            PRIMARY KEY(bot_id,update_id))""")
    def cursor(self):
        r=self.j.db.execute("SELECT next_offset FROM telegram_cursor WHERE bot_id=?",(self.bot_id,)).fetchone()
        return r[0] if r else 0
    def advance(self,n):
        with self.j.tx():
            self.j.db.execute("INSERT INTO telegram_cursor VALUES(?,?) ON CONFLICT(bot_id) DO UPDATE SET next_offset=MAX(next_offset,excluded.next_offset)",(self.bot_id,n))
            self.j.db.execute("DELETE FROM telegram_deferred_agentic WHERE bot_id=? AND update_id<?",(self.bot_id,n))
    @staticmethod
    def _agentic_candidate(u):
        c=u.get("callback_query")
        if isinstance(c,dict):
            data=c.get("data")
            return isinstance(data,str) and data.startswith("agd:")
        m=u.get("message")
        text=m.get("text") if isinstance(m,dict) else None
        return isinstance(text,str) and (
            (text.startswith("DECISION ") and not text.startswith("DECISION stage-"))
            or (text.lower().startswith("modify instructions:") and isinstance(m.get("reply_to_message"),dict)))

    @staticmethod
    def _plain_legacy_message(u):
        m=u.get("message")
        text=m.get("text") if isinstance(m,dict) else None
        return isinstance(text,str) and not text.lower().startswith(
            ("decision ","bridge instruction:","modify instructions:","/"))

    def _deferred_done(self,n):
        return self.j.db.execute("SELECT 1 FROM telegram_deferred_agentic WHERE bot_id=? AND update_id=?",(self.bot_id,n)).fetchone() is not None

    def _scan_agentic(self,head,later):
        # Only the existing poller may journal a receipt-bound production decision.
        # Never acknowledge past the pending legacy head; do not bypass a
        # control update or reorder production decisions. Staging is isolated.
        if self.agentic_handler is None or not self._plain_legacy_message(head):return
        from bridge_live_staging import staging_candidate
        from bridge_contextual_staging import contextual_candidate
        for u in later:
            if (staging_candidate(u) or contextual_candidate(u)) and self.isolated_staging_handler is not None:continue
            if self._plain_legacy_message(u):continue
            if not self._agentic_candidate(u):break
            n=u["update_id"]
            if self._deferred_done(n):continue
            if self.agentic_handler(u) is not True:break
            with self.j.tx():
                self.j.db.execute("INSERT OR IGNORE INTO telegram_deferred_agentic VALUES(?,?)",(self.bot_id,n))
            # Bound new work per poll; durable journal prevents callback replay.
            break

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
            if self.agentic_handler is not None:
                routed=self.agentic_handler(u)
                if routed is not None:
                    return routed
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
        ordered=sorted(updates,key=lambda u:u["update_id"])
        for i,u in enumerate(ordered):
            n=u["update_id"]
            if n<self.cursor():continue
            if self._deferred_done(n):
                self.advance(n+1)
                continue
            if not self.route(u):
                # A pending legacy update must retain its cursor. An independent,
                # expiring staging approval can be journaled from this SAME
                # bounded batch without acknowledging any later update.
                # Do not reorder staging decisions if one itself is pending.
                from bridge_live_staging import staging_candidate
                from bridge_contextual_staging import contextual_candidate
                def isolated_candidate(v):return staging_candidate(v) or contextual_candidate(v)
                head_stage=isolated_candidate(u)
                candidates=[v for v in ordered[i+1:] if isolated_candidate(v)]
                handled=pending=ignored=0
                if self.isolated_staging_handler is not None and not head_stage:
                    for later in candidates:
                        if self._deferred_done(later["update_id"]):continue
                        routed=self.isolated_staging_handler(later)
                        if routed is False:
                            pending+=1
                            break
                        if routed is True:
                            with self.j.tx():
                                self.j.db.execute("INSERT OR IGNORE INTO telegram_deferred_agentic VALUES(?,?)",
                                                  (self.bot_id,later["update_id"]))
                            handled+=1
                        else:ignored+=1
                # Counts and booleans only. Never store message text, sender IDs,
                # message IDs, update IDs, or credentials in this diagnostic.
                diagnostic={"batch_size":len(ordered),"head_stage_candidate":head_stage,
                    "later_stage_candidates":len(candidates),"later_stage_handled":handled,
                    "later_stage_pending":pending,"later_stage_ignored":ignored,
                    "scan_skipped":head_stage or self.isolated_staging_handler is None}
                if self.diagnostic is not None and diagnostic!=self._last_pending_diagnostic:
                    try:
                        self.diagnostic(diagnostic)
                        self._last_pending_diagnostic=diagnostic
                    except Exception:pass # diagnostics must not affect routing or cursor
                self._scan_agentic(u,ordered[i+1:])
                return "ROUTE_PENDING"
            self.advance(n+1)
        self._last_pending_diagnostic=None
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
