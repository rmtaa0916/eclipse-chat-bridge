"""Explicit, lease-protected retirement of the completed S3 benchmark tab only.

No auto cleanup, generic process termination, new browser or prompt submission.
"""
from __future__ import annotations
from contextlib import closing, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
import bridge_memory_resources as memory

S3 = Path.home()/'.local/state/eclipse/gemini-stress-s3-r2-p18jlk75'
QUEUE = Path.home()/'.local/state/eclipse-chat-bridge/bridge_queue.db'
RECEIPT = 'gemini_stress_reasoning_20261129_s3_r2'

class ProtectedSession(RuntimeError): pass

def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def record_attempt(proof,state=memory.STATE):
    state.mkdir(parents=True,exist_ok=True,mode=0o700)
    # Exclusive durable intent is retained even if the caller loses its receipt.
    fd=os.open(state/'close-attempt.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump({'target_id':proof['target_id'],'at':time.time(),'phase':'submitted_or_uncertain'},f)
        f.flush();os.fsync(f.fileno())

def record_retired(result,state=memory.STATE):
    if result.get('event')!='cleanup_verified' or result.get('response_and_binding_unchanged') is not True:
        raise ProtectedSession('unverified_retirement_record')
    record={'target_id':result['target_id'],'at':result['at'],
            'reply_sha256':digest(S3/'reply.txt'),'binding_sha256':digest(S3/'binding.json')}
    state.mkdir(parents=True,exist_ok=True,mode=0o700)
    temporary=state/'retired-session.tmp'
    with temporary.open('w') as f:
        os.chmod(temporary,0o600);json.dump(record,f);f.flush();os.fsync(f.fileno())
    os.replace(temporary,state/'retired-session.json')
    return record

def retired_record(state=memory.STATE):
    try:
        record=json.loads((state/'retired-session.json').read_text())
        if record['reply_sha256']==digest(S3/'reply.txt') and record['binding_sha256']==digest(S3/'binding.json'):
            return record
    except (OSError,ValueError,KeyError):pass
    return None

def guard_live(evidence, view, reply, marker, expected_url):
    """Pure gate: all observations are required; absence never means idle."""
    reasons=[]
    required={'queue_idle','dedicated_headless_browser','no_pending_checkpoint',
              'standby_preserved','no_other_task_or_recovery_binding'}
    for name in required | set(evidence):
        if evidence.get(name) is not True: reasons.append(name)
    if not marker or 'ECLIPSE_REVIEW_ID='+marker not in view.get('user',''): reasons.append('ownership_marker')
    if view.get('url') != expected_url: reasons.append('current_url')
    if view.get('ready') is not True or view.get('busy') is not False or view.get('login') is not False: reasons.append('page_state')
    if view.get('draft') != '': reasons.append('draft_or_pending_turn')
    if view.get('response_after_user') is not True: reasons.append('response_order')
    if not reply.strip() or view.get('assistant','').strip()!=reply.strip(): reasons.append('saved_response_match')
    if reasons: raise ProtectedSession('PROTECTED: '+','.join(reasons))
    return True

def _imports():
    capability = memory.companion_status('cleanup')
    if not capability['available']:
        raise ProtectedSession('Cleanup unavailable: missing companion modules '+', '.join(capability['missing_modules'])+'. Memory telemetry remains available.')
    if str(memory.ENGINE) not in sys.path: sys.path.insert(0,str(memory.ENGINE))
    try:
        from eclipse_browser_retention_policy import RetentionEvidence, eligible_for_review
        from eclipse_device_lease import device_lease
        from eclipse_collaboration_transport import CDP, BrowserProviders, http_json
        if not all(callable(value) for value in (RetentionEvidence, eligible_for_review, device_lease, CDP, BrowserProviders, http_json)):
            raise TypeError('Unsupported cleanup contract')
    except Exception as error:
        raise ProtectedSession('Cleanup unavailable: companion contract error ('+type(error).__name__+'). Memory telemetry remains available.') from error
    return RetentionEvidence,eligible_for_review,device_lease,CDP,BrowserProviders,http_json

def read_receipt(con):
    row=con.execute('SELECT status,doc_synced,completed_at,result FROM queue WHERE id=?',(RECEIPT,)).fetchone()
    if row is None or row[0]!='COMPLETED' or row[1]!=1 or not row[2]: raise ProtectedSession('receipt_not_synchronized')
    value=json.loads(row[3]);result=value.get('result',{})
    if value.get('status')!='completed' or result.get('exit_code')!=0 or result.get('timeout_or_output_limit') is not False: raise ProtectedSession('receipt_not_successful')
    return float(row[2])

@contextmanager
def session_lock(path):
    # Never manufacture ownership by creating a replacement provider lock.
    fd=os.open(path,os.O_RDWR)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally: os.close(fd)

def _queue_idle(con, own_request):
    rows=con.execute("SELECT id,status FROM queue WHERE status IN ('RUNNING','QUEUED','WAITING_AUTH')").fetchall()
    return not any(not (r[0]==own_request and r[1]=='RUNNING') for r in rows)

def observe_closed(http,target,standby,attempts=20,sleep=time.sleep):
    """Bounded observation of asynchronous closure; never resends close."""
    for i in range(attempts):
        ids={p.get('id') for p in http(9333,'/json/list')}
        if not set(standby)<=ids:raise ProtectedSession('standby_not_preserved')
        if target not in ids:return True
        if i+1<attempts:sleep(0.1)
    raise ProtectedSession('close_not_settled; observe only, never replay')

def no_other_binding(target, spec=S3):
    """Conservative bounded scan of engine task/recovery registries, not credentials."""
    started=time.monotonic();count=0;scanned=0
    parent=spec.parent
    def relevant(p):return any(k in p.name.lower() for k in ('binding','pending','recovery','task','registry','lease'))
    try:
        for directory in parent.iterdir():
            if directory==spec:continue
            if any(k in directory.name.lower() for k in ('credential','secret','token','auth')):continue
            paths=directory.rglob('*.json') if directory.is_dir() else [directory]
            for p in paths:
                count+=1
                if count>5000 or time.monotonic()-started>5: return False
                if p.suffix!='.json' or not relevant(p):continue
                if any(k in str(p.relative_to(parent)).lower() for k in ('credential','secret','token','auth')):return False
                size=p.stat().st_size
                if size>2*1024*1024 or scanned+size>32*1024*1024:return False
                scanned+=size;needle=target.encode();carry=b''
                # Old task snapshots are large: stream them without retaining
                # their content or skipping recovery-reference evidence.
                with p.open('rb') as f:
                    while True:
                        block=f.read(65536)
                        if not block:break
                        value=carry+block
                        if needle in value:return False
                        carry=value[-len(needle):]
                        if time.monotonic()-started>5:return False
        return True
    except (OSError,ValueError):return False

def _inspect(con, spec=S3, own_request=None):
    Evidence,eligible,_,CDP,Providers,http=_imports()
    binding_path=spec/'binding.json';reply_path=spec/'reply.txt'
    binding=json.loads(binding_path.read_text()).get('gemini',{})
    target_id=binding.get('target_id');url=binding.get('url');marker=binding.get('intent_marker')
    if binding.get('port')!=9333 or not target_id or urllib.parse.urlsplit(url or '').hostname!='gemini.google.com': raise ProtectedSession('unverified_binding')
    completed=read_receipt(con);reply=reply_path.read_text();saved_hashes=(digest(binding_path),digest(reply_path))
    sample=memory.snapshot();roots=[p for p in sample['processes'] if p['role']=='browser' and p['headless']]
    pages=http(9333,'/json/list')
    matches=[p for p in pages if p.get('id')==target_id and p.get('type')=='page']
    standby=[p for p in pages if p.get('type')=='page' and p.get('id')!=target_id and urllib.parse.urlsplit(p.get('url','')).hostname=='gemini.google.com']
    if len(matches)!=1 or matches[0].get('url')!=url or not standby: raise ProtectedSession('target_identity_or_standby_unverified')
    ev=Evidence(owned=True,terminal_success=True,receipt_saved=True,binding_verified=True,pending_turn=False,active_lease=False,recovery_needed=False,foreground_or_user_tab=False,age_seconds=time.time()-completed)
    # The existing pure policy remains unchanged and review-only globally.
    if not eligible(ev): raise ProtectedSession('retention_age_or_policy')
    # Explicit live evidence establishes the optimistic fields above before apply.
    proof={'queue_idle':_queue_idle(con,own_request),'dedicated_headless_browser':len(roots)==1 and not sample['warnings'],
           'no_pending_checkpoint':not any((spec/n).exists() for n in ['pending.json','task.json','recovery.json']),
           'standby_preserved':bool(standby),'no_other_task_or_recovery_binding':no_other_binding(target_id,spec)}
    session=CDP(matches[0])
    try:
        providers=Providers(spec)
        view=providers.snapshot(session,'gemini',binding)
        guard_live(proof,view,reply,marker,url)
    finally: session.close()
    return {'target_id':target_id,'port':9333,'age_seconds':int(time.time()-completed),'reply_sha256':saved_hashes[1],
            'binding_sha256':saved_hashes[0],'standby_ids':[p['id'] for p in standby],
            'before':sample,'eligible':True,'renderer_attribution':'unverified; do not kill renderer PIDs'}

def preview(own_request=None):
    _,_,lease,_,_,_=_imports()
    binding=json.loads((S3/'binding.json').read_text()).get('gemini',{})
    target=binding.get('target_id','')
    if not target or any(c not in '0123456789abcdefABCDEF' for c in target): raise ProtectedSession('invalid_target_id')
    with lease(), session_lock(S3/('provider-9333-'+target+'.lock')):
        with closing(sqlite3.connect(QUEUE.as_uri()+'?mode=ro',uri=True,timeout=1)) as con:
            return _inspect(con,own_request=own_request)

def cleanup(own_request=None, state=memory.STATE):
    if (state/'retired-session.json').exists() or (state/'close-attempt.json').exists():
        raise ProtectedSession('already_retired_or_checkpoint_uncertain; no duplicate close')
    _,_,lease,CDP,_,http=_imports()
    binding=json.loads((S3/'binding.json').read_text()).get('gemini',{})
    target=binding.get('target_id','')
    if not target or any(c not in '0123456789abcdefABCDEF' for c in target): raise ProtectedSession('invalid_target_id')
    with lease(),session_lock(S3/('provider-9333-'+target+'.lock')):
        con=sqlite3.connect(QUEUE,timeout=1)
        try:
            # Prevent a queue-write race during the short retirement transaction.
            con.execute('BEGIN IMMEDIATE')
            proof=_inspect(con,own_request=own_request)
            record={'event':'cleanup_prepared','at':time.time(),'proof':proof}
            fd=memory._lock(state)
            try: memory._append(state,record)
            finally:os.close(fd)
            # Recheck exact retained files immediately before the single close.
            if digest(S3/'binding.json')!=proof['binding_sha256'] or digest(S3/'reply.txt')!=proof['reply_sha256']: raise ProtectedSession('checkpoint_changed')
            record_attempt(proof,state)
            version=http(9333,'/json/version')
            browser=CDP(version)
            try:
                answer=browser.call('Target.closeTarget',{'targetId':proof['target_id']})
            except Exception as error:
                raise ProtectedSession('CLOSE_OUTCOME_UNKNOWN: observe existing target; never repeat automatically') from error
            finally:browser.close()
            if answer.get('success') is not True:raise ProtectedSession('close_ack_unknown; observe only, never replay')
            observe_closed(http,proof['target_id'],proof['standby_ids'])
            if digest(S3/'binding.json')!=proof['binding_sha256'] or digest(S3/'reply.txt')!=proof['reply_sha256']: raise ProtectedSession('checkpoint_changed_after_close')
            after=memory.snapshot();result={'event':'cleanup_verified','at':time.time(),'target_id':proof['target_id'],'before':proof['before'],'after':after,'response_and_binding_unchanged':True}
            fd=memory._lock(state)
            try:memory._append(state,result)
            finally:os.close(fd)
            record_retired(result,state)
            return result
        finally:con.rollback();con.close()

def status_only(own_request=None):
    retired=retired_record()
    if retired:return {'eligible':False,'retired':True,'record':retired,'reason':'Already retired; response and binding preserved.'}
    if (memory.STATE/'retired-session.json').exists():return {'eligible':False,'reason':'Retirement checkpoint uncertain; reconcile before any cleanup.'}
    if (memory.STATE/'close-attempt.json').exists():return {'eligible':False,'reason':'Close outcome pending; observe without resubmitting.'}
    try:return preview(own_request)
    except Exception as error:return {'eligible':False,'reason':type(error).__name__+': '+str(error)[:240]}
