"""Agentic decision transport sharing the existing managed Telegram identity.

No second receiver, no credential logging, no browser interaction.
Only confirmed messages to the configured private chat authorize replies.
"""
from __future__ import annotations

import os
import json
import sqlite3
from contextlib import closing
from pathlib import Path
import re
import time


def _inline_markup(root,message):
    db=Path(root)/"bridge_goals.db"
    if not db.is_file():return None
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=3)) as c:
        c.row_factory=sqlite3.Row
        rows=c.execute("""SELECT d.decision_id,d.choices_json,d.recommended_id
            FROM decision_outbox b JOIN decision_journal d USING(decision_id)
            WHERE b.message=? AND b.stage='choices' AND b.status='SENDING'
            AND d.status='PENDING'""",(message,)).fetchall()
    if len(rows)!=1:return None
    row=rows[0];did=row["decision_id"];choices=json.loads(row["choices_json"])
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}",did) or not 1<=len(choices)<=9:return None
    buttons=[]
    for i,choice in enumerate(choices,1):
        label=str(choice["label"])[:60]
        if choice["id"]==row["recommended_id"]:label="Recommended: "+label
        buttons.append([{"text":label,"callback_data":f"agd:{did}:{i}"}])
    return {"inline_keyboard":buttons}


def make_sender(state_dir, *, env=None, api_factory=None, reply_markup=None, scope_guard=None):
    env = os.environ if env is None else env

    def send(message):
        # Read the same local configuration as the sole managed poller.
        from bridge_telegram_runtime import configuration, TelegramAPI
        try:
            cfg = configuration(env, state_dir=Path(state_dir))
            if cfg is None:
                return False
            token, bot, chat, user = cfg
            if chat <= 0 or chat != user:
                return False
            api = (api_factory or TelegramAPI)(token)
            me = api("getMe", {})
            private = api("getChat", {"chat_id": chat})
            hook = api("getWebhookInfo", {})
            if not (me.get("ok") is True and me.get("result", {}).get("id") == bot
                    and private.get("ok") is True and private.get("result", {}).get("id") == chat
                    and private.get("result", {}).get("type") == "private"
                    and hook.get("ok") is True and hook.get("result", {}).get("url") == ""):
                return False
        except Exception:
            # No send has been attempted, so retry is safe.
            return False
        try:
            payload={"chat_id":chat,"text":message}
            markup=reply_markup if reply_markup is not None else _inline_markup(Path(state_dir).absolute(),message)
            if markup is not None:payload["reply_markup"]=markup
        except Exception:
            return False
        try:
            if scope_guard is not None and not scope_guard():return False
            res = api("sendMessage", payload)
            sent = res.get("result", {})
            mid = sent.get("message_id")
            if (res.get("ok") is True and sent.get("chat", {}).get("id") == chat
                    and type(mid) is int and mid > 0):
                return {"ok": True, "bot_id": bot, "chat_id": chat, "message_id": mid}
            code = res.get("error_code")
            if res.get("ok") is False and type(code) is int and 400 <= code < 500 and code != 429:
                return False
            return None
        except Exception:
            return None
    return send


def make_reply_router(state_dir, bot, chat, user, *, env=None, diagnostic=None, ack=None, scope_guard=None,
                      allow_dependencies=False, strict_modify=False, staging_grant_path=None):
    """Return None for unrelated traffic, True for handled/rejected decisions.

    False means transient failure: the existing poller must not advance its cursor.
    Local manifest scope and confirmed delivery are checked in the journal txn.
    """
    env = os.environ if env is None else env
    root = Path(state_dir)

    def route(update):
        m = update.get("message")
        callback=update.get("callback_query")
        button=isinstance(callback,dict) and isinstance(callback.get("data"),str) and callback["data"].startswith("agd:")
        def answer(reason):
            if button and ack and isinstance(callback.get("id"),str):
                try:ack(callback["id"],reason)
                except Exception:pass
        if button:
            match=re.fullmatch(r"agd:([A-Za-z0-9_-]{1,48}):([1-9])",callback["data"])
            original=callback.get("message")
            if not match or not isinstance(original,dict):answer("rejected");return True
            m={"text":"DECISION "+match.group(1)+": "+match.group(2),
               "from":callback.get("from"),"chat":original.get("chat"),
               "reply_to_message":original}
        text = m.get("text", "") if isinstance(m, dict) else ""
        direct_modify=isinstance(text,str) and text.lower().startswith("modify instructions:") and isinstance(m.get("reply_to_message"),dict)
        if not isinstance(text,str) or (not text.startswith("DECISION ") and not direct_modify):
            return None
        from bridge_managed_intake import _read_manifest, _validate, matches_existing_plan, verify_staging_grant
        grant = verify_staging_grant(root, grant_path=staging_grant_path or env.get("ECLIPSE_AGENTIC_STAGING_GRANT"))
        if env.get("ECLIPSE_AGENTIC_RUNTIME", "0") != "1" and grant is None:
            if button:answer("rejected");return True
            return None
        if chat <= 0 or user != chat:
            answer("rejected");return True
        who, where = m.get("from"), m.get("chat")
        if (not isinstance(who, dict) or not isinstance(where, dict)
                or who.get("id") != user or who.get("is_bot") is True
                or where.get("id") != chat or where.get("type") != "private"):
            answer("rejected");return True
        source = env.get("ECLIPSE_AGENTIC_MANIFEST") or (grant.get("manifest_path") if grant else None)
        db = root / "bridge_goals.db"
        if not source or not db.is_file():answer("rejected");return True
        if direct_modify:
            replied=m["reply_to_message"]
            try:
                with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=3)) as c:
                    rows=c.execute("""SELECT decision_id FROM decision_outbox
                        WHERE stage='choices' AND status='SENT' AND telegram_bot_id=?
                        AND telegram_chat_id=? AND telegram_message_id=?""",
                        (bot,chat,replied.get("message_id"))).fetchall()
                if len(rows)!=1:answer("rejected");return True
                did,body=rows[0][0],text
            except sqlite3.Error:return False
        else:
            match = re.fullmatch(r"DECISION ([A-Za-z0-9_-]{1,80}):\s*(.{1,4096})", text, re.DOTALL)
            if match is None:answer("rejected");return True
            did,body=match.groups()
        from bridge_goal_engine import GoalEngine
        from bridge_telegram_decision_gateway import TelegramDecisionGateway
        try:
            if allow_dependencies and scope_guard is None and grant is None:
                answer("rejected");return True
            plans = _validate(_read_manifest(Path(source)),allow_dependencies=allow_dependencies)
            if grant is not None and env.get("ECLIPSE_AGENTIC_RUNTIME", "0") != "1":
                oid_g = grant["objective_id"]
                if oid_g not in plans or plans[oid_g]["digest"] != grant["manifest_digest"]:
                    answer("rejected");return True
                # E5-F02: Restrict router strictly to the granted objective + manifest digest.
                plans = {oid_g: plans[oid_g]}
        except (FileNotFoundError, PermissionError, ValueError, TypeError):
            answer("rejected");return True
        except OSError:
            return False
        try:
            engine = GoalEngine(db)
            gw = TelegramDecisionGateway(engine)
            dec = gw.journal.get(did)
            if dec is None or dec["objective_id"] not in plans:
                answer("rejected");return True

            def authorize(conn, row):
                oid = row["objective_id"]
                plan = plans.get(oid)
                if not plan or not matches_existing_plan(conn, oid, plan):
                    return False
                active = conn.execute("SELECT status FROM objectives WHERE objective_id=?", (oid,)).fetchone()
                if not active or active[0] != "ACTIVE":
                    return False
                receipt = conn.execute("""SELECT telegram_message_id,next_at FROM decision_outbox
                    WHERE decision_id=? AND stage='choices' AND status='SENT'
                      AND telegram_bot_id=? AND telegram_chat_id=?""",(did,bot,chat)).fetchone()
                if receipt is None:
                    pending = conn.execute("""SELECT status,lease_until FROM decision_outbox
                        WHERE decision_id=? AND stage='choices'""",(did,)).fetchone()
                    if (pending and pending["status"] == "SENDING"
                            and pending["lease_until"] is not None
                            and pending["lease_until"] > time.time()):
                        # Sender may already have delivered the notification, but
                        # its confirmed receipt has not committed. Preserve the
                        # update cursor and retry; never authorize on uncertainty.
                        raise RuntimeError("delivery_receipt_pending")
                    return False
                if type(receipt[0]) is not int or receipt[0] <= 0:
                    return False
                if not 0<=time.time()-receipt[1]<=1800:return False
                # If the user replies directly to a message, it must be the exact notification.
                replied = m.get("reply_to_message")
                if replied is not None:
                    if (not isinstance(replied,dict) or replied.get("message_id") != receipt[0]
                            or not isinstance(replied.get("from"),dict)
                            or replied["from"].get("id") != bot):
                        return False
                # Re-read scope before resolution to reject locally revoked manifests.
                try:
                    fresh = _validate(_read_manifest(Path(source)),allow_dependencies=allow_dependencies)
                except (OSError, ValueError, TypeError):
                    return False
                if strict_modify and body.strip().lower().startswith("modify instructions:"):
                    if (not allow_dependencies or scope_guard is None
                            or not isinstance(replied, dict)
                            or body.strip().lower() != "modify instructions: approve gate"
                            or json.loads(row["affected_tasks_json"]) != ["gate"]):
                        return False
                    gate=conn.execute("SELECT status,attempts FROM task_nodes WHERE objective_id=? AND task_id='gate'",(oid,)).fetchone()
                    if not gate or gate["status"]!="WAITING_APPROVAL" or gate["attempts"]!=0:
                        return False
                grant_ok = True
                if grant is not None and env.get("ECLIPSE_AGENTIC_RUNTIME", "0") != "1":
                    grant_ok = verify_staging_grant(
                        root,
                        grant_path=staging_grant_path or env.get("ECLIPSE_AGENTIC_STAGING_GRANT"),
                        expected_objective_id=grant["objective_id"],
                        expected_manifest_digest=grant["manifest_digest"],
                        expected_candidate_sha=grant["candidate_sha"],
                        expected_grant_digest=grant["grant_digest"],
                    ) is not None
                return grant_ok and fresh.get(oid) == plan and (scope_guard is None or scope_guard())

            if button:
                idx=int(body)-1
                if not 0<=idx<len(dec["choices"]):answer("rejected");return True
                if dec["choices"][idx].get("action")=="modify_instructions":
                    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=3)) as c:
                        c.row_factory=sqlite3.Row;c.execute("BEGIN")
                        row=c.execute("SELECT * FROM decision_journal WHERE decision_id=?",(did,)).fetchone()
                        valid=(row is not None and row["status"]=="PENDING" and authorize(c,row)
                            and row["checkpoint_hash"]==engine.current_checkpoint_hash(row["objective_id"],conn=c))
                    answer("modify_text_required" if valid else "rejected")
                    return True
            outcome=gw.handle_telegram_reply(sender_id=user, allowed_senders={user},
                decision_id=did, reply_text=body,
                current_checkpoint_hash=engine.current_checkpoint_hash(dec["objective_id"]),
                authorize=authorize,strict_modify=strict_modify)
            answer("accepted" if outcome.get("accepted") is True else "already_resolved" if outcome.get("reason")=="already_resolved" else "rejected")
            if diagnostic is not None:
                reason=outcome.get("reason")
                known={"unauthorized_sender","unknown_decision","invalid_choice_selection",
                       "empty_modify_instruction","instruction_too_long","already_resolved",
                       "decision_scope_or_delivery_unverified","choice_not_presented",
                       "checkpoint_changed","concurrent_resolution"}
                diagnostic("accepted" if outcome.get("accepted") is True else
                           reason if reason in known else "rejected")
            return True
        except Exception:
            return False

    return route
