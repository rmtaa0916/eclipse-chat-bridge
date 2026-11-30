"""Agentic decision transport sharing the existing managed Telegram identity.

No second receiver, no credential logging, no browser interaction.
Only confirmed messages to the configured private chat authorize replies.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import time


def make_sender(state_dir, *, env=None, api_factory=None, reply_markup=None):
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
            if reply_markup is not None:payload["reply_markup"]=reply_markup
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


def make_reply_router(state_dir, bot, chat, user, *, env=None, diagnostic=None):
    """Return None for unrelated traffic, True for handled/rejected decisions.

    False means transient failure: the existing poller must not advance its cursor.
    Local manifest scope and confirmed delivery are checked in the journal txn.
    """
    env = os.environ if env is None else env
    root = Path(state_dir)

    def route(update):
        m = update.get("message")
        text = m.get("text", "") if isinstance(m, dict) else ""
        if not isinstance(text, str) or not text.startswith("DECISION "):
            return None
        if env.get("ECLIPSE_AGENTIC_RUNTIME", "0") != "1":
            return None
        if chat <= 0 or user != chat:
            return True
        who, where = m.get("from"), m.get("chat")
        if (not isinstance(who, dict) or not isinstance(where, dict)
                or who.get("id") != user or who.get("is_bot") is True
                or where.get("id") != chat or where.get("type") != "private"):
            return True
        match = re.fullmatch(r"DECISION ([A-Za-z0-9_-]{1,80}):\s*(.{1,4096})", text, re.DOTALL)
        if match is None:
            return True
        did, body = match.groups()
        source = env.get("ECLIPSE_AGENTIC_MANIFEST")
        db = root / "bridge_goals.db"
        if not source or not db.is_file():
            return True
        from bridge_managed_intake import _read_manifest, _validate, matches_existing_plan
        from bridge_goal_engine import GoalEngine
        from bridge_telegram_decision_gateway import TelegramDecisionGateway
        try:
            plans = _validate(_read_manifest(Path(source)))
        except (FileNotFoundError, PermissionError, ValueError, TypeError):
            return True
        except OSError:
            return False
        try:
            engine = GoalEngine(db)
            gw = TelegramDecisionGateway(engine)
            dec = gw.journal.get(did)
            if dec is None or dec["objective_id"] not in plans:
                return True

            def authorize(conn, row):
                oid = row["objective_id"]
                plan = plans.get(oid)
                if not plan or not matches_existing_plan(conn, oid, plan):
                    return False
                active = conn.execute("SELECT status FROM objectives WHERE objective_id=?", (oid,)).fetchone()
                if not active or active[0] != "ACTIVE":
                    return False
                receipt = conn.execute("""SELECT telegram_message_id FROM decision_outbox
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
                # If the user replies directly to a message, it must be the exact notification.
                replied = m.get("reply_to_message")
                if replied is not None:
                    if (not isinstance(replied,dict) or replied.get("message_id") != receipt[0]
                            or not isinstance(replied.get("from"),dict)
                            or replied["from"].get("id") != bot):
                        return False
                # Re-read scope before resolution to reject locally revoked manifests.
                try:
                    fresh = _validate(_read_manifest(Path(source)))
                except (OSError, ValueError, TypeError):
                    return False
                return fresh.get(oid) == plan

            outcome=gw.handle_telegram_reply(sender_id=user, allowed_senders={user},
                decision_id=did, reply_text=body,
                current_checkpoint_hash=engine.current_checkpoint_hash(dec["objective_id"]),
                authorize=authorize)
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
