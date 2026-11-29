"""Narrow integration of a durable Telegram retry into an existing Mode 2 task."""
import re

def prepare_retry(coordinator,task_id,intents,event,*,admission,provider_available,binding_verified,authorized,exclusive,digest,NeedsUser):
    if admission!="ALLOW_NEW_WORK" or provider_available is not True or binding_verified is not True or authorized is not True:
        raise NeedsUser("Telegram retry blocked by normal dispatch admission.")
    intent=intents.get(task_id,event)
    out=intents.h.get(task_id,event)
    decision=intents.j.get(task_id,event)
    if (not intent or not out or not decision or intent["provider"]!="gemini"
        or intent["state"] not in ("CLAIMED","SUBMITTED")
        or out["state"]!="APPLYING" or out["choice"]!="retry" or decision["phase"]!="IN_FLIGHT"
        or (out["chat_id"],out["user_id"])!=(intents.h.chat_id,intents.h.user_id)):
        raise NeedsUser("Durable, claimed Telegram retry authorization required.")
    rid=intent["request_id"]
    coordinator.load(task_id)
    with exclusive(coordinator.home/f"{task_id}.lock"),exclusive(coordinator.home/("root-"+digest(coordinator.task["root"])+".lock")):
        task=coordinator.load(task_id)
        prior=task.get("telegram_retry_authorizations",{}).get(rid)
        if prior:
            if prior["checkpoint"]!=intent["checkpoint"] or prior["conversation"]!=intent["conversation"]:
                raise NeedsUser("Existing retry authorization binding changed.")
            # Never call resume again on the strength of a replayed authorization.
            return "ALREADY_PREPARED"
        if task.get("state")!="NEEDS_USER" or task.get("phase")!="generate" or task.get("pending") or task.get("execution_pending") or (coordinator.directory/"stop").exists():
            raise NeedsUser("Task is not at a safe paused correction checkpoint.")
        msg=str(task.get("message",""))
        allowed=("Candidate attempt budget exhausted.", "Three consecutive attempts have unchanged candidate and failure evidence.", "The same blocking review finding recurred across three attempts;")
        if not any(s in msg for s in allowed):
            raise NeedsUser("Pause reason is not a verified correction-exhaustion condition.")
        attempt=task.get("attempt")
        if type(attempt) is not int or not 1<=attempt<50 or task.get("elapsed",0)>=task.get("active_seconds",0):
            raise NeedsUser("Existing task time or absolute attempt ceiling exhausted.")
        if task.get("approved_plan_hash")!=digest(task.get("plan")) or not task.get("candidate") or task.get("candidate_hash")!=digest(task["candidate"]):
            raise NeedsUser("Approved plan or saved candidate identity changed.")
        if not task.get("feedback") or not task.get("checks"):
            raise NeedsUser("Retained verification and correction feedback required.")
        binding=task.get("bindings",{}).get("gemini")
        if not isinstance(binding,dict) or not binding.get("target_id") or not binding.get("url") or digest(binding)!=intent["conversation"] or digest(task)!=intent["checkpoint"]:
            raise NeedsUser("Gemini conversation or task checkpoint changed.")
        coordinator.verify_base()
        coordinator.verify_engine_baseline()
        # Preserve all prior evidence and budget information. Grant exactly one candidate attempt.
        # Existing run/generation/check/review path enforces approved commands and final approval.
        task.setdefault("telegram_retry_authorizations",{})[rid]={"checkpoint":intent["checkpoint"],"conversation":intent["conversation"],"after_attempt":attempt,"previous_max_attempts":task["max_attempts"],"authorized_max_attempts":attempt+1}
        task["max_attempts"]=attempt+1
        task["phase"]="generate"
        coordinator.transition("READY","One additional candidate attempt authorized through BRIDGE Telegram; existing verification and approval required.")
        return "PREPARED"
