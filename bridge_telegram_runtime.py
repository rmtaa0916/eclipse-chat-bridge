"""Opt-in Telegram notification/decision lifecycle for the managed BRIDGE watcher."""
import json,os,threading,time,re,urllib.request,urllib.error
from contextlib import contextmanager, nullcontext
from pathlib import Path
from correction_journal import Journal
from escalation_handoff import Handoff
from bridge_telegram_lane import Lane
from bridge_telegram_poller import Poller,supervised_loop,PollOwner

class TelegramAPI:
    def __init__(self,token):
        if not isinstance(token,str) or not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+",token):
            raise ValueError("Invalid bot configuration")
        self._url="https://api.telegram.org/bot"+token+"/"
    def __call__(self,method,payload):
        if method not in ("getMe","getWebhookInfo","getChat","getUpdates","sendMessage","answerCallbackQuery"):
            raise ValueError("Unsupported bot method")
        req=urllib.request.Request(self._url+method,data=json.dumps(payload).encode(),headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(req,timeout=15) as r:
                data=r.read(1000001)
        except urllib.error.HTTPError as e:
            return {"ok":False,"error_code":e.code}
        except Exception:
            raise RuntimeError("Telegram transport unavailable") from None
        if len(data)>1000000:raise RuntimeError("Telegram response too large")
        return json.loads(data)

def configuration(env,*,state_dir=None):
    if env.get("BRIDGE_TELEGRAM_ENABLED")!="1":
        if state_dir is None or "BRIDGE_TELEGRAM_ENABLED" in env:return None
        from bridge_telegram_saved_config import load
        return load(state_dir)
    # Explicit migration authorization; never take over a legacy poller silently.
    if env.get("BRIDGE_TELEGRAM_RECEIVER_MIGRATED")!="1":raise ValueError("Receiver migration not confirmed")
    token=env.get("TELEGRAM_BOT_TOKEN","")
    bot=int(env.get("BRIDGE_TELEGRAM_BOT_ID","0"))
    chat=int(env.get("BRIDGE_TELEGRAM_CHAT_ID","0"))
    user=int(env.get("BRIDGE_TELEGRAM_USER_ID","0"))
    if bot<=0 or not chat or user<=0 or not token:raise ValueError("Incomplete bot configuration")
    return token,bot,chat,user

def write_status(root,state):
    p=root/"telegram_status.json"
    t=root/("telegram_status."+str(os.getpid())+".tmp")
    fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:json.dump({"state":state,"updated_at":time.time()},f)
    os.replace(t,p)

def write_route_diagnostic(root,diagnostic):
    p=root/"telegram_route_diagnostic.json"
    t=root/("telegram_route_diagnostic."+str(os.getpid())+".tmp")
    fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump({"observed_at":time.time(),**diagnostic},f,sort_keys=True)
    os.replace(t,p)

class ManagedPoller(Poller):
    def route(self, update):
        from bridge_correction_actions import inspect_callback
        if inspect_callback(self.lane,update):return True
        return super().route(update)
    def step(self,timeout=5):
        # Only persisted escalation decisions are eligible; no provider execution here.
        rows=self.j.db.execute("SELECT task,event FROM decision WHERE action='ESCALATE' AND phase='PENDING' ORDER BY rowid LIMIT 1").fetchall()
        for row in rows:self.lane.dispatch(row["task"],row["event"])
        # READY outbox rows can be recovered after an interrupted preparation.
        rows=self.j.db.execute("SELECT task,event FROM escalation_outbox WHERE state='READY' ORDER BY rowid LIMIT 1").fetchall()
        for row in rows:self.lane.dispatch(row["task"],row["event"])
        return super().step(timeout)

def make_factory(root,config,api_factory=TelegramAPI,legacy_handler=None,*,legacy_lock=None,env=None):
    token,bot,chat,user=config
    @contextmanager
    def factory():
        with (PollOwner(legacy_lock) if legacy_lock is not None else nullcontext()):
            api=api_factory(token)
            identity=api("getMe",{})
            webhook=api("getWebhookInfo",{})
            if identity.get("ok") is not True or identity.get("result",{}).get("id")!=bot or webhook.get("ok") is not True or webhook.get("result",{}).get("url")!="":
                raise RuntimeError("Bot identity or receiver ownership unverified")
            if legacy_lock is not None:
                private=api("getChat",{"chat_id":chat})
                if identity.get("result",{}).get("username","").casefold()!="alkahestry_bot" or private.get("ok") is not True or private.get("result",{}).get("id")!=chat or private.get("result",{}).get("type")!="private" or user!=chat:
                    raise RuntimeError("Saved private chat identity unverified")
            j=Journal(root/"correction_journal.sqlite")
            try:
                h=Handoff(j,chat,user)
                def legacy(u):
                    obj=u.get("callback_query")
                    if isinstance(obj,dict):
                        msg=obj.get("message",{})
                        if not isinstance(msg,dict) or msg.get("chat",{}).get("id")!=chat or obj.get("from",{}).get("id")!=user:return True
                        if isinstance(obj.get("data"),str) and obj["data"].startswith("mode1:"):
                            if legacy_handler is None:return False
                            return legacy_handler(u) is True
                    # Do not advance the cursor past unrelated traffic on this shared bot.
                    return False
                from bridge_agentic_telegram_transport import make_reply_router
                from bridge_live_staging import make_staging_router
                def staging_diagnostic(reason):
                    # Only reason codes, no identifiers or message content.
                    p=root/"telegram_staging_reason.json"
                    t=root/("telegram_staging_reason."+str(os.getpid())+".tmp")
                    fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,"w") as f:json.dump({"reason":reason,"observed_at":time.time()},f)
                    os.replace(t,p)
                def ack(callback_id,reason):
                    text="Decision recorded." if reason=="accepted" else "Decision already recorded." if reason=="already_resolved" else "Decision not accepted."
                    api("answerCallbackQuery",{"callback_query_id":callback_id,"text":text})
                staging = make_staging_router(root,bot,chat,user,diagnostic=staging_diagnostic,ack=ack)
                def agentic_ack(callback_id,reason):
                    messages={"accepted":"Decision recorded.","already_resolved":"Decision already recorded.",
                        "modify_text_required":"Reply directly to this notification with Modify instructions: followed by your changes.",
                        "rejected":"Decision not accepted."}
                    api("answerCallbackQuery",{"callback_query_id":callback_id,"text":messages.get(reason,"Decision not accepted.")})
                from bridge_contextual_staging import make_contextual_router
                contextual=make_contextual_router(root,bot,chat,user,ack=agentic_ack)
                from bridge_managed_intake import verify_staging_grant
                grant_path = env.get("ECLIPSE_AGENTIC_STAGING_GRANT")
                def _agentic_for_update(update):
                    # E5-F12: Refresh grant between updates while pinning grant_digest per transaction.
                    prod_runtime = env.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1"
                    grant = None if prod_runtime else verify_staging_grant(root, grant_path=grant_path)
                    allow_deps = (env.get("ECLIPSE_AGENTIC_ALLOW_DEPENDENCIES", "0") == "1") or bool(grant and grant.get("allow_dependencies") is True)
                    strict_mod = (env.get("ECLIPSE_AGENTIC_STRICT_MODIFY", "0") == "1") or bool(grant and grant.get("strict_modify") is True)
                    if not (allow_deps or strict_mod):
                        grant = None
                    if prod_runtime:
                        router_scope = (lambda: env.get("ECLIPSE_AGENTIC_RUNTIME", "0") == "1") if (allow_deps or strict_mod) else None
                    else:
                        router_scope = (
                            (lambda g=grant: verify_staging_grant(
                                root,
                                grant_path=grant_path,
                                expected_objective_id=g["objective_id"],
                                expected_manifest_digest=g["manifest_digest"],
                                expected_candidate_sha=g["candidate_sha"],
                                expected_grant_digest=g["grant_digest"],
                            ) is not None)
                            if grant is not None else ((lambda: False) if (allow_deps or strict_mod) else None)
                        )
                    return make_reply_router(
                        root, bot, chat, user, env=env, ack=agentic_ack,
                        scope_guard=router_scope, allow_dependencies=allow_deps,
                        strict_modify=strict_mod, staging_grant_path=grant_path,
                    )(update)
                def isolated(update):
                    routed=staging(update)
                    return contextual(update) if routed is None else routed
                def route_decision(update):
                    routed=isolated(update)
                    return _agentic_for_update(update) if routed is None else routed
                yield ManagedPoller(Lane(h,api),bot,legacy,agentic_handler=route_decision,
                                     isolated_staging_handler=isolated,
                                     diagnostic=lambda data:write_route_diagnostic(root,data))
            finally:j.close()
    return factory

def start_managed_telegram(stop_event,state_dir,*,env=None,api_factory=TelegramAPI,legacy_handler=None):
    root=Path(state_dir)
    env=os.environ if env is None else env
    try:config=configuration(env,state_dir=root)
    except (ValueError,TypeError):
        write_status(root,"CONFIG_REQUIRED")
        return None
    if config is None:return None
    if legacy_handler is None:
        write_status(root,"LEGACY_ROUTER_REQUIRED")
        return None
    def report(state):write_status(root,state)
    def worker():
        report("STARTING")
        from bridge_telegram_saved_config import OLD_RECEIVER_DIR
        old_lock=OLD_RECEIVER_DIR/"poller.lock" if "BRIDGE_TELEGRAM_ENABLED" not in env else None
        supervised_loop(stop_event,root/"telegram_receiver.lock",make_factory(root,config,api_factory,legacy_handler,legacy_lock=old_lock,env=env),report)
        if stop_event.is_set():report("STOPPED")
    thread=threading.Thread(target=worker,name="BridgeTelegramThread",daemon=True)
    thread.start()
    return thread

def start_from_watcher(stop_event,state_dir):
    # Do not import legacy Telegram code or load any bot settings when disabled.
    try:cfg=configuration(os.environ,state_dir=state_dir)
    except (ValueError,TypeError):
        write_status(Path(state_dir),"CONFIG_REQUIRED");return None
    if cfg is None:return None
    from mode1_telegram_escalation import handle_mode1_telegram_update
    def legacy(u):
        return handle_mode1_telegram_update(u,bot_token=cfg[0])
    return start_managed_telegram(stop_event,state_dir,legacy_handler=legacy)
