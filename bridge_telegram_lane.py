"""Single-step, nonblocking Telegram lane; transport and scheduling are injected."""
from escalation_handoff import CHOICES
from correction_journal import Conflict

LABELS={"retry":"Another correction","switch_provider":"Switch provider","inspect":"Inspect evidence","custom":"Provide instructions","pause":"Pause task","terminate":"Terminate task"}
PREFIX="brc1:"
class Lane:
    def __init__(self,handoff,api):
        self.h=handoff
        self.api=api
    def dispatch(self,t,e):
        row=self.h.prepare(t,e)
        if row["state"]!="READY":return row["state"]
        row=self.h.begin_send(t,e)
        if not row:return "CLAIMED_ELSEWHERE"
        d=self.h.j.get(t,e)
        ordered, labels, recommended = contextual_decision(d['reason'], CHOICES)
        keyboard = [[{'text': ('Recommended: ' if c == recommended else '') + labels[c], 'callback_data': PREFIX + row['token'] + ':' + c}] for c in ordered]
        payload={"chat_id":self.h.chat_id,"text":"BRIDGE: user decision required.\nReason: "+d["reason"]+"\nCorrection attempts: "+str(d["attempt"])+"\nSelect a decision; existing safeguards remain active.","reply_markup":{"inline_keyboard":keyboard}}
        # A lost response is ambiguous. Preserve SENDING for reconciliation; do not retry blindly.
        try:r=self.api("sendMessage",payload)
        except Exception:return "DELIVERY_UNCERTAIN"
        if not isinstance(r,dict) or r.get("ok") is not True:return "DELIVERY_UNCERTAIN"
        msg=r.get("result")
        if not isinstance(msg,dict) or not isinstance(msg.get("chat"),dict) or msg["chat"].get("id")!=self.h.chat_id or type(msg.get("message_id")) is not int or msg["message_id"]<=0:return "DELIVERY_UNCERTAIN"
        return self.h.confirm_sent(t,e,msg["message_id"])["state"]
    def handle_callback(self,update):
        # Only authenticated Bot API updates should reach this adapter.
        if not isinstance(update,dict):return "IGNORED"
        c=update.get("callback_query")
        if not isinstance(c,dict):return "IGNORED"
        data=c.get("data")
        if not isinstance(data,str) or not data.startswith(PREFIX):return "IGNORED"
        parts=data.split(":")
        if len(parts)!=3 or parts[2] not in CHOICES:return "REJECTED"
        m=c.get("message");u=c.get("from")
        if not isinstance(m,dict) or not isinstance(u,dict) or not isinstance(m.get("chat"),dict):return "REJECTED"
        chat,user,mid=m["chat"].get("id"),u.get("id"),m.get("message_id")
        if type(chat) is not int or type(user) is not int or type(mid) is not int:return "REJECTED"
        if (chat,user)!=(self.h.chat_id,self.h.user_id):return "REJECTED"
        if parts[2]=="custom":
            row=self.h.j.db.execute("SELECT state FROM escalation_outbox WHERE token=? AND chat_id=? AND user_id=? AND message_id=?",(parts[1],chat,user,mid)).fetchone()
            return "CUSTOM_TEXT_REQUIRED" if row and row["state"]=="SENT" else "REJECTED"
        return "RECORDED" if self.h.record_choice(chat_id=chat,user_id=user,message_id=mid,token=parts[1],choice=parts[2]) else "REJECTED"


def contextual_decision(reason, choices):
    """Conservative presentation only; does not confer or transfer authorization."""
    text = str(reason).lower()
    allowed = tuple(choices)
    labels = dict(LABELS)
    if any(word in text for word in ("rebind", "target", "checkpoint", "authorization", "session")):
        recommendation = "inspect"
        labels["inspect"] = "Inspect recovered session"
        labels["retry"] = "Request a fresh retry"
    elif any(word in text for word in ("port", "unavailable", "connection", "sign-in", "login")):
        recommendation = "inspect"
        labels["inspect"] = "Inspect provider availability"
        labels["retry"] = "Retry after provider recovery"
    elif any(word in text for word in ("review", "candidate", "test", "correction")):
        recommendation = "inspect"
        labels["inspect"] = "Inspect review and test evidence"
        labels["retry"] = "Request another correction"
    else:
        recommendation = "inspect"
    labels["custom"] = "Enter custom instructions"
    if recommendation not in allowed:
        recommendation = "pause" if "pause" in allowed else None
    ordered = ([recommendation] if recommendation else []) + [c for c in allowed if c != recommendation]
    return ordered, labels, recommendation

