"""Read-only evidence gate. This module cannot approve, rebind or submit a provider request."""
import re
from urllib.parse import urlsplit

def evaluate(task_id,binding,targets,observe):
    if not isinstance(task_id,str) or not re.fullmatch(r"[a-f0-9]{24}",task_id):
        return "INVALID_TASK"
    if not isinstance(binding,dict) or type(binding.get("port")) is not int or binding["port"]!=9333:
        return "INVALID_BINDING"
    url=binding.get("url")
    old=binding.get("target_id")
    marker=binding.get("intent_marker")
    previous=binding.get("previous_user")
    if not all(isinstance(v,str) and v for v in (url,old,marker)) or not isinstance(previous,str):
        return "INVALID_BINDING"
    if not marker.startswith("eclipse-"+task_id+"-"):
        return "INVALID_MARKER"
    try:
        u=urlsplit(url)
        if u.scheme!="https" or u.netloc!="gemini.google.com" or not re.fullmatch(r"/(?:u/[0-9]+/)?app/[^/]+/?",u.path):
            return "INVALID_URL"
    except ValueError:
        return "INVALID_URL"
    if not isinstance(targets,list) or not all(isinstance(t,dict) for t in targets):
        return "INVALID_TARGET_LIST"
    if any(t.get("id")==old for t in targets):
        return "ORIGINAL_TARGET_PRESENT"
    matches=[t for t in targets if t.get("type")=="page" and t.get("url")==url]
    if len(matches)!=1 or not isinstance(matches[0].get("id"),str) or not matches[0]["id"]:
        return "AMBIGUOUS_TARGET"
    v=observe(matches[0],dict(binding,target_id=matches[0]["id"]))
    if not isinstance(v,dict) or v.get("url")!=url:
        return "OBSERVATION_MISMATCH"
    if v.get("ready") is not True or v.get("login") is not False or v.get("busy") is not False or not isinstance(v.get("draft"),str) or v["draft"].strip():
        return "NOT_IDLE"
    user=v.get("user")
    if not isinstance(user,str) or user==previous or user.splitlines()[:1]!=["ECLIPSE_REVIEW_ID="+marker]:
        return "TASK_MARKER_MISMATCH"
    if v.get("response_after_user") is not True:
        return "UNSETTLED_TURN"
    return "FRESH_APPROVAL_REQUIRED"
