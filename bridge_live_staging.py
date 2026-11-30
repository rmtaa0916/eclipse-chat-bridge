"""One-shot, expiring, isolated live Telegram acceptance route.

No production agentic flag, no extra receiver, no arbitrary command execution.
The operator prepares a single read-only fixture, receives a real message, and
replies directly to that message. Verification runs separately after approval.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from bridge_agentic_telegram_transport import make_reply_router, make_sender
from bridge_goal_engine import GoalEngine
from bridge_managed_intake import _admit, _read_manifest, _validate, matches_existing_plan
from bridge_telegram_decision_gateway import TelegramDecisionGateway, register_default_handlers
from bridge_capability_registry import CapabilityRegistry

FIXTURE = b"ECLIPSE BRIDGE live staging fixture v1\n"
HASH = hashlib.sha256(FIXTURE).hexdigest()
OBJECTIVE = "live-staging-acceptance"
TASK = "verify-fixture"
TTL = 1800
ID = re.compile(r"stage-[0-9a-f]{32}")


def _private_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("staging_requires_private_directory")


def _write_new(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


def _expected_plan(stage):
    return {"schema_version":1,"objectives":[{
        "id":OBJECTIVE,"title":"Live staging acceptance",
        "root":str(stage / "fixture"),
        "tasks":[{"id":TASK,"path":"acceptance.txt","sha256":HASH}]}]}


def _activation(root, *, allow_expired=False):
    raw = _read_manifest(root / "agentic_staging.json")
    if (not isinstance(raw,dict) or set(raw) != {"schema_version","decision_id","expires_at"}
            or raw["schema_version"] != 1 or not isinstance(raw["decision_id"],str)
            or not ID.fullmatch(raw["decision_id"])
            or type(raw["expires_at"]) not in (int,float)
            or not 0 < raw["expires_at"] <= time.time()+TTL+5):
        raise ValueError("invalid_staging_activation")
    if not allow_expired and raw["expires_at"] <= time.time():
        raise ValueError("staging_expired")
    base = root / "agentic-staging"
    stage = base / raw["decision_id"]
    _private_dir(base)
    _private_dir(stage)
    _private_dir(stage / "fixture")
    if _read_manifest(stage / "manifest.json") != _expected_plan(stage):
        raise ValueError("staging_plan_changed")
    return raw,stage


def prepare(root, *, send_fn=None):
    root = Path(root).absolute()
    activation = root/"agentic_staging.json"
    # Never replace a previous authorization or accidentally repeat a send.
    if activation.exists() or activation.is_symlink():
        raise FileExistsError("staging_activation_already_exists")
    base = root/"agentic-staging"
    base.mkdir(mode=0o700,exist_ok=True)
    _private_dir(base)
    did = "stage-"+uuid.uuid4().hex
    stage = base/did
    stage.mkdir(mode=0o700)
    fixture = stage/"fixture"
    fixture.mkdir(mode=0o700)
    _write_new(fixture/"acceptance.txt",FIXTURE)
    manifest = _expected_plan(stage)
    _write_new(stage/"manifest.json",json.dumps(manifest).encode())
    engine = GoalEngine(stage/"bridge_goals.db")
    _admit(engine,_validate(manifest))
    engine.graph.mark_status(OBJECTIVE,TASK,"WAITING_APPROVAL")
    gw = TelegramDecisionGateway(engine)
    cp = engine.current_checkpoint_hash(OBJECTIVE)
    # Deliberately a fixed, labeled staging menu, NOT a claim of live AI generation.
    choices = [{"id":"approve","label":"Approve read-only fixture verification",
                "action":"approve_task","required_capability":"read_file"},
               {"id":"stop","label":"Cancel staging test","action":"stop_objective"}]
    gw.journal.record_pending(OBJECTIVE,checkpoint_hash=cp,
        situation="Isolated staging acceptance; no production changes",choices=choices,
        recommended_id="approve",affected_task_ids=[TASK],decision_id=did,
        delivery_factory=lambda _: (
            "ECLIPSE BRIDGE LIVE STAGING TEST\n"
            "1 — Approve read-only SHA-256 verification of a generated fixture.\n"
            "2 — Cancel the staging test.\n"
            "Tap a choice, or reply directly to THIS message with:\nDECISION "+did+": 1\n"
            "or DECISION "+did+": 2\n"
            "Expires in 30 minutes. Production agentic engine remains disabled."))
    _write_new(activation,json.dumps({"schema_version":1,"decision_id":did,
        "expires_at":time.time()+TTL}).encode())
    markup={"inline_keyboard":[[
        {"text":"Approve","callback_data":"stg:"+did+":1"},
        {"text":"Cancel","callback_data":"stg:"+did+":2"}]]}
    status=gw.outbox.deliver(did,"choices",send_fn or make_sender(root,reply_markup=markup),
        checkpoint_current=gw._checkpoint_current)
    return {"decision_id":did,"delivery":status,"stage":"WAITING_APPROVAL"}


def staging_candidate(update):
    m=update.get("message")
    c=update.get("callback_query")
    t=m.get("text") if isinstance(m,dict) else None
    data=c.get("data") if isinstance(c,dict) else None
    return ((isinstance(t,str) and t.startswith("DECISION stage-")) or
            (isinstance(data,str) and data.startswith("stg:")))


def make_staging_router(root,bot,chat,user,*,diagnostic=None,ack=None):
    root=Path(root).absolute()

    def route(update):
        if not staging_candidate(update):return None
        callback=update.get("callback_query")
        is_button=isinstance(callback,dict) and isinstance(callback.get("data"),str) and callback["data"].startswith("stg:")
        result_reason="rejected"
        def report(reason):
            nonlocal result_reason
            result_reason=reason
            if diagnostic:
                try:diagnostic(reason)
                except Exception:pass
        def done(reason=None):
            if reason:report(reason)
            if is_button and ack and isinstance(callback.get("id"),str):
                try:ack(callback["id"],result_reason)
                except Exception:pass
            return True
        if is_button:
            match=re.fullmatch(r"stg:(stage-[0-9a-f]{32}):([12])",callback["data"])
            original=callback.get("message")
            sender=callback.get("from")
            if not match or not isinstance(original,dict) or not isinstance(sender,dict):
                return done("invalid_callback")
            # Translate authenticated callback fields only; never invent identity or receipt.
            message={"text":"DECISION "+match.group(1)+": "+match.group(2),
                     "from":sender,"chat":original.get("chat"),"reply_to_message":original}
            update={"message":message}
        else:
            message=update.get("message")
            match=re.fullmatch(r"DECISION (stage-[0-9a-f]{32}):\s*([12])",message["text"])
        if not match:return done("invalid_format")
        try:
            active,stage=_activation(root)
        except (FileNotFoundError,PermissionError,ValueError,TypeError):
            return done("inactive_or_expired")
        except OSError:
            return False
        if match.group(1)!=active["decision_id"]:return done("wrong_decision")
        if not isinstance(message.get("reply_to_message"),dict):return done("missing_direct_reply")
        who,where=message.get("from"),message.get("chat")
        if not isinstance(who,dict) or who.get("id")!=user or who.get("is_bot") is True:
            return done("wrong_sender")
        if not isinstance(where,dict) or where.get("id")!=chat or where.get("type")!="private":
            return done("wrong_chat")
        replied=message["reply_to_message"]
        if not isinstance(replied.get("from"),dict) or replied["from"].get("id")!=bot:
            return done("wrong_bot")
        # This local env belongs only to the isolated router, not os.environ.
        # The production watcher flag and database remain untouched.
        env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(stage/"manifest.json")}
        routed=make_reply_router(stage,bot,chat,user,env=env,diagnostic=report)(update)
        return done() if routed is True else routed

    return route


def status(root):
    active,stage=_activation(Path(root).absolute(),allow_expired=True)
    gw=TelegramDecisionGateway(GoalEngine(stage/"bridge_goals.db"))
    did=active["decision_id"]
    d=gw.journal.get(did)
    receipt=gw.outbox.get(did,"choices")
    task=gw.engine.graph.get_task(OBJECTIVE,TASK)
    return {"decision_id":did,"expired":active["expires_at"]<=time.time(),
            "decision_status":d["status"],"selected_choice":d["selected_choice_id"],
            "delivery":receipt["status"],"task_status":task.status,
            "attempts":task.attempts,"objective_status":gw.engine.get_objective(OBJECTIVE)["status"]}


def finish(root):
    root=Path(root).absolute()
    active,stage=_activation(root)
    engine=GoalEngine(stage/"bridge_goals.db")
    gw=TelegramDecisionGateway(engine)
    did=active["decision_id"]
    dec=gw.journal.get(did)
    receipt=gw.outbox.get(did,"choices")
    if (not dec or dec["status"]!="RESOLVED" or not receipt or receipt["status"]!="SENT"
            or not all(type(receipt[k]) is int and receipt[k]>0 for k in
                       ("telegram_bot_id","telegram_chat_id","telegram_message_id"))):
        return {"status":"WAITING_FOR_CONFIRMED_REPLY"}
    plans=_validate(_expected_plan(stage))
    with closing(engine._connect()) as conn:
        if not matches_existing_plan(conn,OBJECTIVE,plans[OBJECTIVE]):
            raise PermissionError("staging_scope_changed")
    register_default_handlers(engine,CapabilityRegistry(),gw.bus,gw,send_fn=lambda _:False)
    gw.bus.dispatch_pending(objective_id=OBJECTIVE)
    if dec["selected_choice_id"]=="stop":
        return status(root)
    if dec["selected_choice_id"]!="approve":
        raise PermissionError("staging_choice_not_approved")
    task=engine.graph.get_task(OBJECTIVE,TASK)
    # A genuine approval receipt, or a previously verified result, is required.
    if task.status!="VERIFIED":
        if (task.status not in {"READY","APPROVED"} or not task.result_receipt
                or task.result_receipt.get("approved_by_decision")!=did):
            return {"status":"APPROVAL_APPLICATION_UNVERIFIED"}
        from bridge_managed_intake import managed_runtime_tick
        managed_runtime_tick(stage,enabled=True,manifest_path=stage/"manifest.json",
                             min_interval_sec=0,send_fn=lambda _:False)
    return status(root)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=("prepare","status","finish"))
    parser.add_argument("--state-dir",type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps({"prepare":prepare,"status":status,"finish":finish}[args.action](args.state_dir),sort_keys=True))
