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
            "Reply directly to THIS message with:\nDECISION "+did+": 1\n"
            "or DECISION "+did+": 2\n"
            "Expires in 30 minutes. Production agentic engine remains disabled."))
    _write_new(activation,json.dumps({"schema_version":1,"decision_id":did,
        "expires_at":time.time()+TTL}).encode())
    status=gw.outbox.deliver(did,"choices",send_fn or make_sender(root),
        checkpoint_current=gw._checkpoint_current)
    return {"decision_id":did,"delivery":status,"stage":"WAITING_APPROVAL"}


def make_staging_router(root,bot,chat,user):
    root=Path(root).absolute()

    def route(update):
        message=update.get("message")
        text=message.get("text","") if isinstance(message,dict) else ""
        if not isinstance(text,str) or not text.startswith("DECISION stage-"):
            return None
        match=re.fullmatch(r"DECISION (stage-[0-9a-f]{32}):\s*([12])",text)
        if not match:
            return True
        try:
            active,stage=_activation(root)
        except (FileNotFoundError,PermissionError,ValueError,TypeError):
            return True
        except OSError:
            return False
        if match.group(1)!=active["decision_id"] or not isinstance(message.get("reply_to_message"),dict):
            return True
        # This local env belongs only to the isolated router, not os.environ.
        # The production watcher flag and database remain untouched.
        env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(stage/"manifest.json")}
        return make_reply_router(stage,bot,chat,user,env=env)(update)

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
