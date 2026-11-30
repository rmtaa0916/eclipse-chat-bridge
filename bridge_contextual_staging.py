"""One isolated contextual acceptance route. No browser or second receiver."""
from contextlib import closing
import hashlib,json,os,re,stat,time
from pathlib import Path
from uuid import UUID
from bridge_live_staging import _private_dir,_write_new
from bridge_managed_intake import _read_manifest,_validate,matches_existing_plan,managed_runtime_tick
from bridge_goal_engine import GoalEngine
from bridge_telegram_decision_gateway import TelegramDecisionGateway
from bridge_agentic_telegram_transport import make_sender,make_reply_router

OBJECTIVE="phase5-contextual-acceptance"
TITLE="Phase 5 contextual read-only acceptance"
MARKER="ECLIPSE BRIDGE CONTEXTUAL STAGING\n"
ACTIVATION="contextual_staging.json"
STAGE=re.compile(r"phase5-contextual-acceptance-[0-9]{8}")
DID=re.compile(r"evt-[0-9a-f]{32}")
HASH=re.compile(r"[0-9a-f]{64}")
_LAST_TICK={}
FIXTURES={"gate":("gated.txt",b"ECLIPSE contextual acceptance: owner-gated SHA256 fixture\n"),
          "free":("independent.txt",b"ECLIPSE contextual acceptance: independent SHA256 fixture\n")}

def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()

def _load(root,name):
    if not isinstance(name,str) or not STAGE.fullmatch(name):raise ValueError("invalid_stage")
    stage=Path(root).absolute()/name
    _private_dir(stage);_private_dir(stage/"fixture")
    scope=_read_manifest(stage/"owner-scope.json")
    if (not isinstance(scope,dict) or set(scope)!={"schema_version","purpose","objective_id","origin_conv_uuid",
        "decision_id","checkpoint_hash","candidate","expires_at","manifest_sha256"}
        or scope["schema_version"]!=1 or scope["purpose"]!="isolated_read_only_contextual_acceptance"
        or scope["objective_id"]!=OBJECTIVE or not isinstance(scope["decision_id"],str)
        or not DID.fullmatch(scope["decision_id"])
        or not isinstance(scope["checkpoint_hash"],str) or not HASH.fullmatch(scope["checkpoint_hash"])
        or not isinstance(scope["candidate"],str) or not re.fullmatch(r"[0-9a-f]{40}",scope["candidate"])
        or type(scope["expires_at"]) not in (int,float) or not time.time()<scope["expires_at"]<=time.time()+1805):
        raise ValueError("invalid_or_expired_scope")
    origin=scope["origin_conv_uuid"]
    if not isinstance(origin,str) or str(UUID(origin))!=origin:raise ValueError("invalid_origin")
    manifest=_read_manifest(stage/"manifest.json")
    expected={"schema_version":1,"objectives":[{"id":OBJECTIVE,"title":TITLE,
        "root":str(stage/"fixture"),"origin_conv_uuid":origin,
        "tasks":[{"id":k,"path":n,"sha256":hashlib.sha256(b).hexdigest()} for k,(n,b) in FIXTURES.items()]}]}
    if manifest!=expected or digest(manifest)!=scope["manifest_sha256"]:raise ValueError("manifest_changed")
    envelope=_read_manifest(stage/"origin-response.json")
    if (not isinstance(envelope,dict) or set(envelope)!={"schema_version","objective_id","decision_id","checkpoint_hash","origin_conv_uuid","response"}
        or envelope["schema_version"]!=1 or any(envelope[k]!=scope[k] for k in
            ("objective_id","decision_id","checkpoint_hash","origin_conv_uuid"))):raise ValueError("response_binding_changed")
    raw=envelope["response"]
    choices=raw.get("choices") if isinstance(raw,dict) else None
    if not isinstance(choices,list) or not 1<=len(choices)<=8 or not all(isinstance(c,dict) for c in choices):raise ValueError("invalid_response")
    allowed={"approve_task","defer_affected","stop_objective","modify_instructions"}
    if any(c.get("action") not in allowed or (c.get("action")=="approve_task" and c.get("required_capability")!="read_file") for c in choices):raise ValueError("unapproved_choice")
    db=stage/"bridge_goals.db";info=db.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid():raise PermissionError("invalid_stage_db")
    engine=GoalEngine(db);gw=TelegramDecisionGateway(engine)
    with closing(engine._connect()) as c:
        if not matches_existing_plan(c,OBJECTIVE,_validate(manifest)[OBJECTIVE]):raise ValueError("plan_changed")
    dec=gw.journal.get(scope["decision_id"])
    if (not dec or dec["objective_id"]!=OBJECTIVE or dec["checkpoint_hash"]!=scope["checkpoint_hash"]
        or dec["affected_task_ids"]!=["gate"] or dec["choices"]!=choices or dec["recommended_id"]!=raw.get("recommended_id")):
        raise ValueError("decision_changed")
    free=engine.graph.get_task(OBJECTIVE,"free")
    if free.status!="VERIFIED" or free.attempts!=1:raise ValueError("independent_evidence_changed")
    return stage,scope,envelope,gw,dec

def _active(root):
    a=_read_manifest(Path(root).absolute()/ACTIVATION)
    if not isinstance(a,dict) or set(a)!={"schema_version","stage","scope_sha256","response_sha256"} or a["schema_version"]!=1:
        raise ValueError("invalid_activation")
    stage,scope,envelope,gw,dec=_load(root,a["stage"])
    if digest(scope)!=a["scope_sha256"] or digest(envelope)!=a["response_sha256"]:raise ValueError("activation_changed")
    # Capture immutable authorization identities from the validated activation.
    # This guard is filesystem-only: safe inside the reply/application SQLite
    # transactions and immediately before a worker or outbound call.
    def scope_guard():
        try:
            _private_dir(stage);_private_dir(stage/"fixture")
            return (_read_manifest(Path(root).absolute()/ACTIVATION)==a
                and _read_manifest(stage/"owner-scope.json")==scope
                and digest(_read_manifest(stage/"manifest.json"))==scope["manifest_sha256"]
                and digest(_read_manifest(stage/"origin-response.json"))==a["response_sha256"]
                and time.time()<scope["expires_at"])
        except (OSError,ValueError,TypeError):return False
    return stage,scope,gw,dec,scope_guard

def arm(root,name):
    """Explicit local operator action after receiver installation; no send here."""
    root=Path(root).absolute();activation=root/ACTIVATION
    if activation.exists() or activation.is_symlink():raise FileExistsError("activation_exists")
    stage,scope,envelope,gw,dec=_load(root,name)
    gate=gw.engine.graph.get_task(OBJECTIVE,"gate")
    if dec["status"]!="PENDING" or gw.engine.current_checkpoint_hash(OBJECTIVE)!=scope["checkpoint_hash"] or gate.status!="WAITING_APPROVAL" or gate.attempts!=0:
        raise ValueError("not_waiting_for_current_approval")
    # Prefix the exact persisted outbound text only while proven unsent.
    with closing(gw.engine._connect()) as c,c:
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT * FROM decision_outbox WHERE decision_id=? AND stage='choices'",(dec["decision_id"],)).fetchone()
        if not row or row["status"] not in {"PENDING","RETRY"} or row["telegram_message_id"] is not None:raise ValueError("delivery_not_known_unsent")
        if not row["message"].startswith(MARKER):
            c.execute("UPDATE decision_outbox SET message=? WHERE decision_id=? AND stage='choices'",
                (MARKER+row["message"],dec["decision_id"]))
    _write_new(activation,json.dumps({"schema_version":1,"stage":name,"scope_sha256":digest(scope),
        "response_sha256":digest(envelope)},sort_keys=True).encode())
    return {"armed":True}

def contextual_candidate(update):
    cb=update.get("callback_query")
    if isinstance(cb,dict) and isinstance(cb.get("data"),str) and cb["data"].startswith("cstg:"):return True
    m=update.get("message")
    if not isinstance(m,dict) or not isinstance(m.get("text"),str):return False
    original=m.get("reply_to_message")
    return (isinstance(original,dict) and isinstance(original.get("text"),str)
        and original["text"].startswith(MARKER)
        and (m["text"].startswith("DECISION ") or m["text"].lower().startswith("modify instructions:")))

def make_contextual_router(root,bot,chat,user,*,ack=None):
    def route(update):
        if not contextual_candidate(update):return None
        cb=update.get("callback_query")
        def reject():
            if isinstance(cb,dict) and ack and isinstance(cb.get("id"),str):
                try:ack(cb["id"],"rejected")
                except Exception:pass
            return True
        try:stage,scope,gw,dec,scope_guard=_active(root)
        except (FileNotFoundError,PermissionError,ValueError,TypeError):return reject()
        except OSError:return False
        did=dec["decision_id"]
        if isinstance(cb,dict):
            match=re.fullmatch(r"cstg:(evt-[0-9a-f]{32}):([1-9])",cb["data"])
            if not match or match.group(1)!=did:return reject()
            update=dict(update,callback_query=dict(cb,data="agd:"+did+":"+match.group(2)))
        else:
            m=update["message"];text=m["text"]
            if text.startswith("DECISION ") and not text.startswith("DECISION "+did+":"):return reject()
            # Direct reply must match exact confirmed receipt, not only marker.
            receipt=gw.outbox.get(did,"choices")
            if not receipt or receipt["status"]!="SENT" or m["reply_to_message"].get("message_id")!=receipt["telegram_message_id"]:return reject()
        env={"ECLIPSE_AGENTIC_RUNTIME":"1","ECLIPSE_AGENTIC_MANIFEST":str(stage/"manifest.json")}
        return make_reply_router(stage,bot,chat,user,env=env,ack=ack,scope_guard=scope_guard)(update)
    return route

def contextual_staging_tick(root,*,send_fn=None,min_interval_sec=5.0):
    """Existing watcher idle lane only, bounded isolated work, no production flag."""
    root=Path(root).absolute()
    if not (root/ACTIVATION).is_file():return {"active":False}
    key=str(root);now=time.monotonic()
    if now-_LAST_TICK.get(key,-1e9)<min_interval_sec:return {"throttled":True}
    _LAST_TICK[key]=now
    try:stage,scope,gw,dec,scope_guard=_active(root)
    except (FileNotFoundError,PermissionError,ValueError,TypeError):return {"active":False,"blocked":"scope_invalid_or_expired"}
    did=dec["decision_id"];e=gw.engine;gate=e.graph.get_task(OBJECTIVE,"gate")
    out=gw.outbox.get(did,"choices")
    if not out or not out["message"].startswith(MARKER):return {"blocked":"outbox_unverified"}
    if dec["status"]=="PENDING":
        if e.current_checkpoint_hash(OBJECTIVE)!=scope["checkpoint_hash"] or gate.status!="WAITING_APPROVAL" or gate.attempts!=0:
            return {"blocked":"checkpoint_changed"}
        if out["status"] in {"SENT","UNCERTAIN","EXHAUSTED"}:return {"delivery":out["status"],"decision":"PENDING"}
        markup={"inline_keyboard":[[{"text":("Recommended: " if c["id"]==dec["recommended_id"] else "")+c["label"][:60],
            "callback_data":f"cstg:{did}:{i}"}] for i,c in enumerate(dec["choices"],1)]}
        # The configured sender belongs to the existing receiver's root.
        sender=send_fn or make_sender(root,reply_markup=markup,scope_guard=scope_guard)
        def guarded_send(message):
            return sender(message) if scope_guard() else False
        status=gw.outbox.deliver(did,"choices",guarded_send,
            checkpoint_current=lambda oid,cp:scope_guard() and gw._checkpoint_current(oid,cp))
        return {"delivery":status,"decision":"PENDING"}
    if dec["status"]!="RESOLVED":return {"blocked":"decision_not_resolved"}
    if out["status"]!="SENT" or not all(type(out[k]) is int and out[k]>0 for k in ("telegram_bot_id","telegram_chat_id","telegram_message_id")):
        return {"blocked":"receipt_unverified"}
    # Process only the exact existing isolated manifest. No new delivery or browser action.
    if e.get_objective(OBJECTIVE)["status"]=="ACTIVE":
        managed_runtime_tick(stage,enabled=True,manifest_path=stage/"manifest.json",response_path=stage/"origin-response.json",
            min_interval_sec=0,send_fn=lambda _:False,scope_guard=scope_guard)
    gate=e.graph.get_task(OBJECTIVE,"gate")
    return {"decision":"RESOLVED","selected":dec["selected_choice_id"],"gate":gate.status,
        "attempts":gate.attempts,"objective":e.get_objective(OBJECTIVE)["status"]}
