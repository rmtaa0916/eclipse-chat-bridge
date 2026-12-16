"""Bounded read-only status panel. No command dispatch or execution-state mutation."""
import json
import re
import time
import urllib.request
from latest_response_slot import _runs, _location

REQUEST_START = "<<<ECLIPSE_STATUS_QUERIES_V1>>>"
REQUEST_END = "<<<END_ECLIPSE_STATUS_QUERIES_V1>>>"
RESPONSE_START = "<<<ECLIPSE_STATUS_REPLIES_V1>>>"
RESPONSE_END = "<<<END_ECLIPSE_STATUS_REPLIES_V1>>>"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}\Z")
MAX_QUERIES = 8

def span(text, start, end):
    a=list(re.finditer(r"(?m)^"+re.escape(start)+r"$",text))
    b=list(re.finditer(r"(?m)^"+re.escape(end)+r"$",text))
    if not a and not b:
        return None
    if len(a)!=1 or len(b)!=1 or a[0].end()>=b[0].start():
        raise ValueError("Invalid status panel markers")
    return a[0].end(),b[0].start()

def valid_id(value):
    return isinstance(value,str) and ID.fullmatch(value) is not None

def queries(raw):
    value=json.loads(raw)
    if not isinstance(value,list) or len(value)>MAX_QUERIES:
        raise ValueError("Invalid status batch")
    seen=set()
    for q in value:
        if not isinstance(q,dict) or not valid_id(q.get("id")) or q["id"] in seen:
            raise ValueError("Invalid or duplicate status ID")
        seen.add(q["id"])
        action=q.get("action")
        if action=="request_status":
            if set(q)!={"id","action","request_id"} or not valid_id(q["request_id"]):
                raise ValueError("Invalid request status query")
        elif action=="queue_status":
            if set(q)!={"id","action"}:
                raise ValueError("Invalid queue status query")
        else:
            raise ValueError("Unsupported status action")
    return value

def snapshot(queue,doc_id,q,now):
    reply={"id":q["id"],"action":q["action"],"observed_at":now}
    if q["action"]=="queue_status":
        counts=queue.get_stats()
        reply["scope"]="shared_queue"
        reply["counts"]={k:int(counts.get(k,0)) for k in ("queued","running","completed","failed","declined","interrupted","waiting_auth")}
        return reply
    ident=q["request_id"]
    row=queue.get_request(ident)
    reply["request_id"]=ident
    if not row or row.get("doc_id")!=doc_id:
        reply["status"]="NOT_FOUND"
        return reply
    reply["status"]=row["status"]
    for key in ("enqueued_at","started_at","completed_at"):
        if type(row.get(key)) in (int,float):
            reply[key]=row[key]
    reply["doc_synced"]=bool(row.get("doc_synced"))
    if row["status"] in ("COMPLETED","FAILED") and isinstance(row.get("result"),str):
        try:
            saved=json.loads(row["result"])
            sub=saved.get("result")
            if isinstance(sub,dict):
                if type(sub.get("exit_code")) is int:reply["exit_code"]=sub["exit_code"]
                if type(sub.get("timeout_or_output_limit")) is bool:reply["timeout_or_output_limit"]=sub["timeout_or_output_limit"]
        except (ValueError,TypeError,AttributeError):
            pass
    return reply

def build_patch(doc,doc_id,queue):
    text,runs=_runs(doc)
    qspan=span(text,REQUEST_START,REQUEST_END)
    rspan=span(text,RESPONSE_START,RESPONSE_END)
    if qspan is None and rspan is None:return None
    if qspan is None or rspan is None or qspan[1]>=rspan[0]:
        raise ValueError("Missing or misordered status panel")
    raw=text[qspan[0]:qspan[1]].strip()
    if len(raw)>8192:raise ValueError("Status batch too large")
    batch=queries(raw)
    previous=json.loads(text[rspan[0]:rspan[1]].strip())
    if not isinstance(previous,dict):raise ValueError("Invalid status reply panel")
    revision=doc.get("revisionId")
    if not isinstance(revision,str) or not revision:raise ValueError("Missing revision")
    now=time.time()
    result={"queries":batch,"replies":[snapshot(queue,doc_id,q,now) for q in batch]}
    def without_time(rows):
        if not isinstance(rows,list) or not all(isinstance(x,dict) for x in rows):
            return None
        return [{k:v for k,v in x.items() if k!="observed_at"} for x in rows]
    if previous.get("queries")==batch and without_time(previous.get("replies"))==without_time(result["replies"]):
        return None
    body="\n"+json.dumps(result,ensure_ascii=True,separators=(",",":"))+"\n"
    if len(body)>16384:raise ValueError("Status reply too large")
    covered=[row for row in runs if row[1]>rspan[0] and row[0]<rspan[1]]
    if not covered or any(a[3]!=b[2] for a,b in zip(covered,covered[1:])):
        raise ValueError("Nontext status panel")
    start,end=(_location(runs,n) for n in rspan)
    return {"requests":[{"deleteContentRange":{"range":{"startIndex":start,"endIndex":end}}},{"insertText":{"location":{"index":start},"text":body}}],"writeControl":{"requiredRevisionId":revision}}

def process_status_panel(client,doc_id,doc,queue):
    patch=build_patch(doc,doc_id,queue)
    if patch is None:return False
    token=client.token_mgr.get_access_token()
    request=urllib.request.Request("https://docs.googleapis.com/v1/documents/"+doc_id+":batchUpdate",data=json.dumps(patch).encode("utf-8"),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
    with client.opener.open(request,timeout=10) as response:
        result=json.loads(response.read())
    if not isinstance(result,dict):raise ValueError("Unacknowledged status reply")
    return True
