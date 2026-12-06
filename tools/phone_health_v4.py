#!/usr/bin/env python3
"""Health-only Termux pilot. No network, SMS, ADB, or Android settings changes."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

WINDOW, LIMIT, INTERVAL = 300, 5, 15


def put(path, value, mode=0o600):
    tmp = path.with_name(path.name + '.v4.tmp')
    tmp.write_text(value)
    tmp.chmod(mode)
    os.replace(tmp, path)


def read(path, default):
    try:
        with path.open() as f:
            return json.loads(f.read(4096))
    except (OSError, ValueError):
        return default


def recent(values, now):
    if not isinstance(values, list):
        return []
    return sorted(t for t in values if type(t) in (int, float) and 0 <= now-t < WINDOW)[-LIMIT:]


def cooldown(values, now):
    values = recent(values, now)
    return max(0, WINDOW-(now-values[0])) if len(values) == LIMIT else 0


def beat(state, starts, started, mode, wait=0):
    now = int(time.time())
    put(state/'heartbeat', f'pid={os.getpid()} timestamp={now} starts={starts} uptime={int(time.monotonic()-started)}\n')
    put(state/'health_v4.json', json.dumps(dict(pid=os.getpid(), mode=mode, timestamp=now, cooldown_s=int(wait), network='disabled'))+'\n')


def worker(state):
    with (state/'health_v4.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        counter = state/'restart_count'
        count = read(counter, 0)
        starts = count+1 if type(count) is int and count >= 0 else 1
        put(counter, str(starts))
        started = time.monotonic()
        history = state/'health_admissions.json'
        while True:
            now = time.time()
            old = recent(read(history, []), now)
            delay = cooldown(old, now)
            if delay <= 0:
                put(history, json.dumps((old+[now])[-LIMIT:]))
                break
            beat(state, starts, started, 'BACKOFF', delay)
            time.sleep(min(INTERVAL, max(0.1, delay)))
        while True:
            beat(state, starts, started, 'HEALTH_ONLY')
            time.sleep(INTERVAL)


def finish(state, code, sig):
    now = time.time()
    put(state/'last_exit', f'timestamp={int(now)} exit={code} signal={sig}\n')
    bad = state/'health_abnormal_exits.json'
    history = recent(read(bad, []), now)
    if sig == 9 or (sig not in (0, 15)) or (sig == 0 and code != 0):
        history = (history+[now])[-LIMIT:]
        put(bad, json.dumps(history))
        delay = min(30, 2**len(history))
    else:
        delay = 2
    put(state/'health_v4.json', json.dumps(dict(mode='FINISH_DELAY', timestamp=int(now), cooldown_s=delay, network='disabled'))+'\n')
    time.sleep(delay)
    return 0


def status(state):
    for name in ('heartbeat', 'last_exit', 'health_v4.json'):
        try:
            with (state/name).open() as f:
                print(name+'='+f.read(1024).strip())
        except OSError:
            print(name+'=MISSING')
    print('NETWORK=DISABLED; SMS=DISABLED')


def setup(state, rollback=False):
    prefix = Path(os.environ['PREFIX'])
    svc = prefix/'var/service/bridge-phone-health'
    workerfile = state/'heartbeat.py'
    if not svc.is_dir() or not workerfile.is_file() or not (svc/'run').is_file():
        raise RuntimeError('existing pilot service required')
    sv = str(prefix/'bin/sv')
    def control(action):
        subprocess.run([sv, '-w', '10', action, str(svc)], check=True, timeout=15)
    files = {'heartbeat.py': workerfile, 'run': svc/'run', 'finish': svc/'finish'}
    pointer = state/'health_v4_backup.json'
    py = shlex.quote(str(prefix/'bin/python'))
    target = shlex.quote(str(workerfile))
    head = '#!'+str(prefix/'bin/sh')+'\numask 077\n'
    run = head+f'exec {py} -u {target} --worker\n'
    end = head+f'exec {py} -u {target} --finish "$1" "$2"\n'
    def restore(backup):
        for key, path in files.items():
            saved = backup/key
            if saved.is_file():
                put(path, saved.read_text(), saved.stat().st_mode & 0o777)
            elif key == 'finish':
                path.unlink(missing_ok=True)
            else:
                raise RuntimeError('incomplete backup')
    if rollback:
        name = read(pointer, '')
        if not isinstance(name, str) or not name.startswith('v4-backup-') or Path(name).name != name:
            raise RuntimeError('no valid backup pointer')
        backup = state/name
        if not (backup/'run').is_file() or not (backup/'heartbeat.py').is_file():
            raise RuntimeError('backup missing')
        control('down')
        restore(backup)
        control('up')
        print('ROLLBACK_COMPLETE', flush=True)
        return
    source = Path(__file__).read_text()
    if workerfile.read_text() == source and (svc/'run').read_text() == run and (svc/'finish').is_file() and (svc/'finish').read_text() == end:
        print('ALREADY_INSTALLED')
        status(state)
        return
    backup = Path(tempfile.mkdtemp(prefix='v4-backup-', dir=state))
    for key, path in files.items():
        if path.is_file():
            shutil.copy2(path, backup/key)
    put(pointer, json.dumps(backup.name))
    print('BACKUP='+str(backup), flush=True)
    control('down')
    try:
        put(workerfile, source)
        put(svc/'run', run, 0o700)
        put(svc/'finish', end, 0o700)
        control('up')
    except Exception:
        control('down')
        restore(backup)
        control('up')
        raise
    print('INSTALL_COMPLETE', flush=True)
    time.sleep(2)
    status(state)


def selftest():
    assert recent([0,1,2,3,4,5], 6) == [1,2,3,4,5]
    assert cooldown([1,2,3,4], 5) == 0
    assert cooldown([1,2,3,4,5], 6) == 295
    assert cooldown([1,2,3,4,5], 301) == 0
    assert recent([400, 'bad', None, True, 1], 10) == [1]
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        assert read(p/'absent', []) == []
        put(p/'sample', json.dumps([1,2]))
        assert read(p/'sample', []) == [1,2]
        assert not (p/'sample.v4.tmp').exists()
        beat(p, 3, time.monotonic(), 'BACKOFF', 30)
        assert 'starts=3' in (p/'heartbeat').read_text()
        assert read(p/'health_v4.json', {})['network'] == 'disabled'
    print('SELFTEST_PASS 10 checks')


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    for option in ('selftest', 'install', 'rollback', 'worker', 'status'):
        g.add_argument('--'+option, action='store_true')
    g.add_argument('--finish', nargs=2, type=int, metavar=('EXIT', 'SIGNAL'))
    a = p.parse_args()
    state = Path(__file__).resolve().parent if a.worker or a.finish is not None else Path.home()/'.bridge-phone/state'
    if a.selftest:
        selftest()
    elif a.install:
        setup(state)
    elif a.rollback:
        setup(state, True)
    elif a.worker:
        return worker(state)
    elif a.finish is not None:
        return finish(state, *a.finish)
    else:
        status(state)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
