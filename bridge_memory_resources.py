"""Bounded read-only browser telemetry. No browser creation, prompt sending or killing."""
from __future__ import annotations
import argparse
import fcntl
import json
import os
from pathlib import Path
import sys
import time
import urllib.request
import shlex
import threading
import importlib

ENGINE = Path('/root/projects/chat-run-docs')
STATE = Path.home() / '.local/state/eclipse-chat-bridge/memory'
MAX_BYTES = 512 * 1024
MAX_RECORD = 64 * 1024
INTERVAL = 300
DEFAULT_MIN_AVAILABLE_KIB = int(os.environ.get('BRIDGE_MIN_MEM_AVAILABLE_MIB', '256')) * 1024
DEFAULT_MAX_BROWSER_RSS_KIB = int(os.environ.get('BRIDGE_MAX_BROWSER_RSS_MIB', '1536')) * 1024
_WORKER_LOCK = threading.Lock()
_NEXT_CHECK = 0.0
_ADMIT_LOCK = threading.Lock()
_ADMIT_CACHE_MAX = 64
_ADMIT_CACHE: dict[tuple[int, int, str, int], tuple[float, tuple[bool, str, dict]]] = {}

COMPANION_CONTRACTS = {
    'cleanup': ('eclipse_browser_retention_policy', 'eclipse_device_lease',
                'eclipse_collaboration_transport'),
    'recovery': ('eclipse_memory_advisory',),
}

def companion_status(feature):
    """Check optional companion files without importing code or contacting a device."""
    required = COMPANION_CONTRACTS[feature]
    missing = []
    for name in required:
        try:
            present = (ENGINE/(name+'.py')).is_file()
        except OSError:
            present = False
        if not present: missing.append(name)
    return {'feature': feature, 'available': not missing,
            'engine_root': str(ENGINE), 'missing_modules': missing}

def recovery_readiness():
    """Observe an optional admission service; never create a browser or admit work."""
    capability = companion_status('recovery')
    result = {'new_task_admission': 'UNKNOWN', 'automatic_browser_restart': False,
              'companion': capability,
              'recovery': 'Use the existing profile and binding. Do not replay unanswered prompts.',
              'memory_gate': 'Only ALLOW_NEW_WORK admits new tasks.'}
    if not capability['available']:
        result['reason'] = 'Companion memory admission is unavailable; no new task is authorized.'
        return result
    try:
        if str(ENGINE) not in sys.path: sys.path.insert(0, str(ENGINE))
        advisory = importlib.import_module('eclipse_memory_advisory')
        admission = advisory.advise(advisory.sample())
        if admission not in {'ALLOW_NEW_WORK', 'DEFER_NEW_WORK', 'UNKNOWN'}:
            raise ValueError('Unsupported admission response')
        result['new_task_admission'] = admission
    except Exception as error:
        result['companion']['available'] = False
        result['reason'] = 'Companion memory admission unavailable ('+type(error).__name__+'); no new task is authorized.'
    return result

def quantities(text):
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition(':')
        parts = value.split()
        if sep and parts and parts[0].isdigit():
            result[key] = int(parts[0])
    return result

def process_identity(text):
    # comm can contain spaces and parentheses. starttime identifies PID reuse.
    rest = text[text.rfind(')') + 2:].split()
    return int(rest[1]), int(rest[19])

def process_arguments(raw):
    parts=[p for p in raw.split(b'\0') if p]
    # Chromium rewrites child process titles into one flattened argv entry.
    if len(parts)==1:
        try:
            return [os.fsencode(p) for p in shlex.split(os.fsdecode(parts[0]))]
        except ValueError:
            return parts
    return parts

def browser_processes(proc=Path('/proc'), port=9333):
    entries, roots, warnings = {}, [], []
    try:
        paths = list(proc.iterdir())
    except OSError:
        return [], ['proc_unavailable']
    for p in paths:
        if not p.name.isdigit():
            continue
        try:
            cmd = process_arguments((p/'cmdline').read_bytes())
            ppid, started = process_identity((p/'stat').read_text())
            chrome = bool(cmd and ('chromium' in os.fsdecode(cmd[0]) or 'chrome' in os.fsdecode(cmd[0])))
            entries[int(p.name)] = (ppid, started, cmd, chrome)
            if chrome and ('--remote-debugging-port='+str(port)).encode() in cmd and not any(x.startswith(b'--type=') for x in cmd):
                roots.append(int(p.name))
        except (OSError, ValueError, IndexError):
            continue
    if len(roots) != 1:
        return [], ['browser_root_missing_or_ambiguous']
    selected = {roots[0]}
    for _ in range(32):
        added = {pid for pid, row in entries.items() if row[0] in selected} - selected
        if not added:
            break
        selected.update(added)
    if len(selected) > 64:
        return [], ['process_limit_exceeded']
    rows = []
    for pid in sorted(selected):
        ppid, started, cmd, chrome = entries[pid]
        # Linux Chromium renderer children can use /proc/self/exe as argv[0].
        # Membership follows ancestry, never an executable-name substring.
        p = proc/str(pid)
        values = {}
        try:
            values = quantities((p/'smaps_rollup').read_text())
        except OSError:
            warnings.append('smaps_unavailable:'+str(pid))
        try:
            status = quantities((p/'status').read_text())
        except OSError:
            status = {}
        try:
            if process_identity((p/'stat').read_text())[1] != started:
                warnings.append('pid_changed:'+str(pid)); continue
        except (OSError, ValueError, IndexError):
            warnings.append('pid_disappeared:'+str(pid)); continue
        kind = next((os.fsdecode(c).split('=',1)[1] for c in cmd if c.startswith(b'--type=')), 'browser')
        rows.append({'pid':pid, 'start_ticks':started, 'role':kind,
                     'headless':any(c == b'--headless' or c.startswith(b'--headless=') for c in cmd),
                     'rss_kib':values.get('Rss',status.get('VmRSS')),
                     'pss_kib':values.get('Pss'), 'swap_pss_kib':values.get('SwapPss'),
                     'private_kib':sum(values[k] for k in ('Private_Clean','Private_Dirty')) if all(k in values for k in ('Private_Clean','Private_Dirty')) else None})
    return rows, warnings

def snapshot(proc=Path('/proc'), port=9333):
    warnings = []
    try:
        m = quantities((proc/'meminfo').read_text())
    except OSError:
        m = {}; warnings.append('meminfo_unavailable')
    rows, process_warnings = browser_processes(proc, port)
    warnings.extend(process_warnings)
    totals = {}
    for key in ('rss_kib','pss_kib','swap_pss_kib','private_kib'):
        vals = [r[key] for r in rows]
        totals[key] = sum(vals) if vals and all(v is not None for v in vals) else None
    return {'version':1,'at':time.time(), 'port':port,
            'system':{k:m.get(k) for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree')},
            'processes':rows, 'totals':totals, 'renderer_count':sum(r['role']=='renderer' for r in rows),
            'warnings':warnings, 'attribution':'browser_tree_only; per-page renderer PID unverified'}

def _lock(state):
    state.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd = os.open(state/'telemetry.lock',os.O_CREAT|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BaseException:
        os.close(fd); raise
    return fd

def _append(state, record, limit=MAX_BYTES):
    raw = (json.dumps(record,sort_keys=True,separators=(',',':'))+'\n').encode()
    if len(raw)>MAX_RECORD or len(raw)>limit:
        raise ValueError('telemetry_record_too_large')
    path=state/'samples.jsonl'
    if path.exists() and path.stat().st_size+len(raw)>limit:
        os.replace(path,state/'samples.previous.jsonl')
    fd=os.open(path,os.O_CREAT|os.O_WRONLY|os.O_APPEND,0o600)
    with os.fdopen(fd,'ab') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return record

def sample_once(state=STATE, proc=Path('/proc'), label='manual'):
    fd=_lock(state)
    try:
        record=snapshot(proc);record['label']=label[:64]
        return _append(state,record)
    finally:
        os.close(fd)

def can_admit_run(min_available_kib=DEFAULT_MIN_AVAILABLE_KIB, max_browser_rss_kib=DEFAULT_MAX_BROWSER_RSS_KIB, proc=Path('/proc'), port=9333, cache_ttl=10.0):
    """Return (allowed, reason, metrics) gating runs on available system/browser memory."""
    now = time.monotonic()
    key = (int(min_available_kib), int(max_browser_rss_kib), str(proc), int(port))
    if cache_ttl > 0:
        with _ADMIT_LOCK:
            cached = _ADMIT_CACHE.get(key)
            if cached and (now - cached[0]) < cache_ttl:
                allowed,reason,metrics=cached[1]
                return allowed,reason,dict(metrics)
    snap = snapshot(proc=proc, port=port)
    avail = (snap.get('system') or {}).get('MemAvailable')
    rss = (snap.get('totals') or {}).get('rss_kib')
    metrics = {'mem_available_kib': avail, 'browser_rss_kib': rss, 'min_available_kib': min_available_kib, 'max_browser_rss_kib': max_browser_rss_kib}
    if avail is None:
        result = (False, 'meminfo_unavailable', metrics)
    elif avail < min_available_kib:
        result = (False, 'low_system_memory', metrics)
    elif max_browser_rss_kib > 0 and rss is not None and rss > max_browser_rss_kib:
        result = (False, 'browser_rss_exceeded', metrics)
    else:
        result = (True, 'ok', metrics)
    if cache_ttl > 0:
        with _ADMIT_LOCK:
            # Reservation-dependent thresholds can create many distinct keys.
            # Bound the cache and keep its metrics isolated from callers.
            expired=[k for k,(at,_) in _ADMIT_CACHE.items() if now-at>=cache_ttl]
            for k in expired:_ADMIT_CACHE.pop(k,None)
            if key not in _ADMIT_CACHE and len(_ADMIT_CACHE)>=_ADMIT_CACHE_MAX:
                oldest=min(_ADMIT_CACHE,key=lambda k:_ADMIT_CACHE[k][0])
                _ADMIT_CACHE.pop(oldest,None)
            _ADMIT_CACHE[key] = (now, (result[0],result[1],dict(metrics)))
    return result

def telemetry_tick(state=STATE, now=None, collect=snapshot):
    """Existing watcher calls this; no additional watcher or background browser."""
    try:
        fd=_lock(state)
    except (OSError,BlockingIOError):
        return 'BUSY_OR_UNAVAILABLE'
    try:
        now=time.time() if now is None else now
        clock=state/'last-sample.json'
        try:
            last=json.loads(clock.read_text())['at']
        except (OSError,ValueError,KeyError,TypeError):
            last=None
        if isinstance(last,(int,float)) and 0 <= now-last < INTERVAL:
            return 'NOT_DUE'
        record=collect();record['label']='watcher'
        _append(state,record)
        temporary=state/'last-sample.tmp'
        with temporary.open('w') as f:
            os.chmod(temporary,0o600);json.dump({'at':now},f);f.flush();os.fsync(f.fileno())
        os.replace(temporary,clock)
        return 'SAMPLED'
    except (OSError,ValueError,TypeError):
        return 'SAMPLE_UNAVAILABLE'
    finally:
        os.close(fd)

def history(state=STATE):
    path=state/'samples.jsonl'
    if not path.exists(): return {'samples':0,'latest':None}
    # Both files are bounded. No arbitrary log paths accepted by the UI.
    lines=path.read_text().splitlines()
    return {'samples':len(lines),'latest':json.loads(lines[-1]) if lines else None,
            'cap_bytes':2*MAX_BYTES,'interval_seconds':INTERVAL}

def watcher_tick():
    """At most one sampler thread; document polling never waits for smaps."""
    global _NEXT_CHECK
    now=time.monotonic()
    if now < _NEXT_CHECK or not _WORKER_LOCK.acquire(blocking=False):return 'NOT_DUE_OR_BUSY'
    _NEXT_CHECK=now+INTERVAL
    def run():
        try:telemetry_tick()
        finally:_WORKER_LOCK.release()
    try:
        threading.Thread(target=run,name='bridge-memory-sample',daemon=True).start()
    except Exception:
        _WORKER_LOCK.release();return 'UNAVAILABLE'
    return 'SCHEDULED'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['sample','history','tick'])
    args=p.parse_args()
    result=sample_once() if args.action=='sample' else history() if args.action=='history' else telemetry_tick()
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__': main()
