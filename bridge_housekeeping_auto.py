"""Revision-protected, locally backed-up Google Docs bridge housekeeping."""
import hashlib,json,os,re,time,urllib.request
from pathlib import Path
import housekeeping

RESPONSE_START="<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>"
RESPONSE_END="<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>"
response_pat=re.compile(r"(?m)^"+re.escape(RESPONSE_START)+r"\r?\n(.*?)\r?\n"+re.escape(RESPONSE_END)+r"(?=\r?\n|$)",re.S)

def response_candidates(text,state,receipts,keep=5):
    matches=[]
    for m in response_pat.finditer(text):
        try:x=json.loads(m.group(1))
        except ValueError:continue
        ident=x.get("id") if isinstance(x,dict) else None
        if not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}",ident):continue
        st=state.get(ident,{})
        f=receipts/(ident+".json")
        if st.get("status") not in ("completed","error") or not f.is_file() or f.is_symlink():continue
        try:local=json.loads(f.read_text())
        except (OSError,ValueError):continue
        if x.get("result")!=local:continue
        matches.append((m.start(),m.end(),ident))
    return matches[:-keep] if len(matches)>keep else []


# Only normalize redundant empty paragraphs at known protocol boundaries.
# Treat nested Gemini diagnostic/response markers as protected and fail closed
# on mismatched boundaries; never modify payloads or the managed instruction header.
PAIRS = {
    housekeeping.A: housekeeping.B,
    RESPONSE_START: RESPONSE_END,
    "<<<ECLIPSE_BRIDGE_LATEST_DIAGNOSTIC_START_V1>>>": "<<<ECLIPSE_BRIDGE_LATEST_DIAGNOSTIC_END_V1>>>",
    "<<<ECLIPSE_GEMINI_REQUEST_V1>>>": "<<<END_ECLIPSE_GEMINI_REQUEST_V1>>>",
    "<<<ECLIPSE_GEMINI_RESPONSE_V1>>>": "<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>",
    "<<<ECLIPSE_DIAGNOSTIC_SECTION_V1>>>": "<<<END_ECLIPSE_DIAGNOSTIC_SECTION_V1>>>",
    "[BRIDGE MANAGED INSTRUCTIONS START V1]": "[BRIDGE MANAGED INSTRUCTIONS END V1]",
    "<<<ECLIPSE_STATUS_QUERIES_V1>>>": "<<<END_ECLIPSE_STATUS_QUERIES_V1>>>",
    "<<<ECLIPSE_STATUS_REPLIES_V1>>>": "<<<END_ECLIPSE_STATUS_REPLIES_V1>>>",
}
RECEIPT = "<<<ECLIPSE_BRIDGE_RECOVERY_RECEIPT_V1>>> "

def top_level_history(text, runs):
    """Return exact history spans outside every managed protocol section."""
    stack, spans, offset = [], set(), 0
    ends = set(PAIRS.values())
    for line in text.splitlines(keepends=True):
        marker = line.rstrip('\r\n')
        if marker in PAIRS:
            stack.append((PAIRS[marker], offset))
        elif marker in ends:
            if not stack or stack[-1][0] != marker:
                return set()
            _, start = stack.pop()
            if not stack and marker in (housekeeping.B, RESPONSE_END):
                spans.add((housekeeping.pos_at(runs, start),
                           housekeeping.pos_at(runs, offset + len(marker))))
        offset += len(line)
    return set() if stack else spans


def whitespace_candidates(text):
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    stack, candidates = [], []
    ends = set(PAIRS.values())
    def receipt(line):
        if not line.startswith(RECEIPT):
            return False
        try:
            value = json.loads(line[len(RECEIPT):])
            return isinstance(value, dict) and isinstance(value.get("request_id"), str)
        except ValueError:
            return False
    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\r\n")
        if line in PAIRS:
            stack.append(PAIRS[line])
        elif line in ends:
            if not stack or stack.pop() != line:
                return []
        elif line == "" and not stack and lines[i] in ("\n", "\r\n"):
            j = i + 1
            while j < len(lines) and lines[j] in ("\n", "\r\n"):
                j += 1
            prev = lines[i-1].rstrip("\r\n") if i else ""
            nxt = lines[j].rstrip("\r\n") if j < len(lines) else ""
            if j-i >= 2 and (prev in ends or receipt(prev)) and (
                    nxt in PAIRS or receipt(nxt) or j == len(lines)):
                # Preserve one empty paragraph, including the mandatory final newline.
                candidates.append((offsets[i+1], offsets[j]))
                if j == len(lines):
                    candidates[-1] = (offsets[i], offsets[j-1])
            i = j
            continue
        i += 1
    return [] if stack else candidates


def prepare(doc,state,receipts,keep=5,max_blocks=30):
    text,runs=housekeeping.flatten(doc)
    history = top_level_history(text, runs)
    request_payload,request_info=housekeeping.plan(doc,state,receipts,keep=keep,limit=max_blocks)
    selections=[(x["deleteContentRange"]["range"]["startIndex"],
                 x["deleteContentRange"]["range"]["endIndex"],"request")
                for x in request_payload["requests"]]
    selections = [(a,b,kind) for a,b,kind in selections if (a,b) in history]
    if len(selections)<max_blocks:
        for a,b,ident in response_candidates(text,state,receipts,keep):
            lo,hi = housekeeping.pos_at(runs,a),housekeeping.pos_at(runs,b)
            if (lo,hi) not in history:
                continue
            selections.append((lo,hi,"response"))
            if len(selections)>=max_blocks:break
    # Validate contiguous UTF-16 indexing before mapping any deletions.
    expected=1
    for _,_,lo,chunk in runs:
        if lo != expected:raise ValueError("Noncontiguous cleanup indices")
        expected += len(chunk.encode("utf-16-le"))//2
    selections.sort(reverse=True)
    encoded=text.encode("utf-16-le")
    for k,(a,b,_) in enumerate(selections):
        if a>=b or (k and b>selections[k-1][0]):
            raise ValueError("Invalid/overlapping cleanup ranges")
        segment=encoded[(a-1)*2:(b-1)*2].decode("utf-16-le")
        if not (segment.startswith(housekeeping.A) or segment.startswith(RESPONSE_START)):
            raise ValueError("Cleanup range fails exact marker validation")
        if not (segment.rstrip().endswith(housekeeping.B) or segment.rstrip().endswith(RESPONSE_END)):
            raise ValueError("Cleanup range fails end-marker validation")
        if re.search(r"(?m)^<<<ECLIPSE_BRIDGE_LATEST_DIAGNOSTIC_START_V1>>>\r?$",segment):
            raise ValueError("Cleanup intersects active diagnostic slot")
    # Include the pruned block's line terminator, but never delete the final
    # paragraph newline. Existing marker and receipt validation remains intact.
    revised=[]
    for a,b,kind in selections:
        tail=encoded[(b-1)*2:]
        sep=4 if tail.startswith(b"\r\x00\n\x00") else 2 if tail.startswith(b"\n\x00") else 0
        if sep and len(tail)>sep:
            b+=sep//2
        revised.append((a,b,kind))
    # Existing blank gaps are independent of block acknowledgments. Bound the
    # number of additional ranges and preserve all protected protocol contents.
    for x,y in whitespace_candidates(text)[:max_blocks]:
        a,b=housekeeping.pos_at(runs,x),housekeeping.pos_at(runs,y)
        if a<b and all(b<=lo or a>=hi for lo,hi,_ in revised):
            revised.append((a,b,"whitespace"))
    revised.sort(reverse=True)
    for k,(a,b,_) in enumerate(revised):
        if a>=b or (k and b>revised[k-1][0]):
            raise ValueError("Invalid/overlapping final cleanup ranges")
    return {"requests":[{"deleteContentRange":{"range":{"startIndex":a,"endIndex":b}}} for a,b,_ in revised],
            "writeControl":{"requiredRevisionId":doc["revisionId"]}},{"removed_planned":len(selections),
            "request_blocks":sum(t=="request" for *_,t in selections),
            "response_blocks":sum(t=="response" for *_,t in selections),
            "whitespace_ranges":sum(t=="whitespace" for *_,t in revised),
            "whitespace_units":sum(b-a for a,b,t in revised if t=="whitespace")}

def normalize_failed_for_housekeeping(state, db_path, receipts):
    import sqlite3
    from pathlib import Path
    import json
    import re
    if not isinstance(state, dict):
        raise ValueError('invalid state')
    db_path, receipts = Path(db_path), Path(receipts)
    if not db_path.is_file() or db_path.is_symlink():
        return state
    result = dict(state)
    from contextlib import closing
    with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True, timeout=3)) as conn:
        cols = {r[1] for r in conn.execute('PRAGMA table_info(queue)')}
        key = 'request_id' if 'request_id' in cols else 'id'
        if not {key, 'sha256', 'status', 'completed_at', 'doc_synced'} <= cols:
            return state
        for ident, rec in state.items():
            if not isinstance(ident, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{7,63}', ident):
                continue
            if not isinstance(rec, dict) or rec.get('status') != 'failed':
                continue
            fingerprint = rec.get('sha256')
            if not isinstance(fingerprint, str) or not re.fullmatch('[0-9a-f]{64}', fingerprint):
                continue
            row = conn.execute('SELECT status, completed_at, doc_synced, sha256 FROM queue WHERE ' + key + '=?', (ident,)).fetchone()
            if row is None or row[0] != 'FAILED' or row[1] is None or row[2] != 1 or row[3] != fingerprint:
                continue
            receipt = receipts / (ident + '.json')
            if not receipt.is_file() or receipt.is_symlink():
                continue
            try:
                saved = json.loads(receipt.read_text())
            except (OSError, ValueError):
                continue
            if not isinstance(saved, dict) or saved.get('status') != 'error':
                continue
            result[ident] = dict(rec, status='error')
    return result

def acknowledged_state(doc,state,db_path,receipts):
    """Only exact, synchronized terminal receipts may authorize ordinary pruning."""
    from bridge_status_panel import span,queries,REQUEST_START,REQUEST_END
    import sqlite3
    from contextlib import closing
    text,_=housekeeping.flatten(doc)
    qspan=span(text,REQUEST_START,REQUEST_END)
    protected={q["request_id"] for q in queries(text[qspan[0]:qspan[1]].strip())
               if q["action"]=="request_status"} if qspan else set()
    db_path,receipts=Path(db_path),Path(receipts)
    if not db_path.is_file() or db_path.is_symlink():
        return {}
    out={}
    with closing(sqlite3.connect(db_path.resolve().as_uri()+"?mode=ro",uri=True,timeout=3)) as conn:
        for ident,rec in state.items():
            if ident in protected or not isinstance(rec,dict):
                continue
            if not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}",ident):
                continue
            if rec.get("status") not in ("completed","error"):
                continue
            row=conn.execute("SELECT status,completed_at,doc_synced,sha256,doc_id,result FROM queue WHERE id=?",(ident,)).fetchone()
            if not row or row[0]!=("COMPLETED" if rec["status"]=="completed" else "FAILED") or row[1] is None or row[2]!=1 or row[3]!=rec.get("sha256") or row[4]!=doc.get("documentId"):
                continue
            f=receipts/(ident+".json")
            if f.is_symlink() or not f.is_file():
                continue
            try:
                saved=json.loads(f.read_text()); expected=json.loads(row[5])
                if isinstance(expected,dict) and expected.get("status")==rec["status"] and saved==expected:
                    out[ident]=rec
            except (OSError,ValueError,TypeError):
                continue
    return out

def maintain(client,doc_id,state_path,*,apply=False,max_blocks=30):
    base=Path(state_path)
    state=json.loads(base.read_text())
    state = normalize_failed_for_housekeeping(state, base.parent / 'bridge_queue.db', base.parent / 'results')
    doc=client.get_doc(doc_id)
    state=acknowledged_state(doc,state,base.parent/"bridge_queue.db",base.parent/"results")
    patch,summary=prepare(doc,state,base.parent/"results",max_blocks=max_blocks)
    # Journal compaction shares the same backup and revision-protected batch.
    from bridge_housekeeping_journal import plan_journal
    journal, journal_info = plan_journal(
        doc, base.parent / "bridge_queue.db", base.parent / "results",
        keep=5, limit=max(0,max_blocks-summary["removed_planned"]))
    ranges = [(x["deleteContentRange"]["range"]["startIndex"],
               x["deleteContentRange"]["range"]["endIndex"]) for x in patch["requests"]]
    for a,b in journal:
        if any(a < hi and b > lo for lo,hi in ranges):
            raise ValueError("Overlapping journal cleanup range")
        ranges.append((a,b))
    patch["requests"] = [
        {"deleteContentRange":{"range":{"startIndex":a,"endIndex":b}}}
        for a,b in sorted(ranges,reverse=True)]
    summary["journal"] = journal_info
    summary["status"]="DRY_RUN"
    if not apply or not patch["requests"]:return summary
    archive=Path(__file__).parent/"backups"
    archive.mkdir(exist_ok=True)
    name="bridge_auto_pre_"+time.strftime("%Y%m%d_%H%M%S",time.gmtime())+"_"+str(os.getpid())+".json"
    dest=archive/name
    original = json.dumps({"document_id":doc_id,"document":doc},ensure_ascii=False).encode("utf-8")
    fd = os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(original); f.flush(); os.fsync(f.fileno())
    if dest.read_bytes()!=original:
        raise RuntimeError("Full backup verification failed")
    token=client.token_mgr.get_access_token()
    request=urllib.request.Request("https://docs.googleapis.com/v1/documents/"+doc_id+":batchUpdate",
        data=json.dumps(patch).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
    with client.opener.open(request,timeout=25) as reply:
        ack=json.load(reply)
    if ack.get("documentId")!=doc_id:raise RuntimeError("Docs did not acknowledge cleanup")
    summary["status"]="APPLIED"
    summary["backup"]=str(dest)
    if apply:
        try:
            from bridge_archive_compression import maintain_archives
            maintain_archives(Path(__file__).parent/"backups", replace=False, limit=1)
        except Exception as archive_exc:
            print("archive compression failed closed: "+type(archive_exc).__name__, flush=True)
    return summary
