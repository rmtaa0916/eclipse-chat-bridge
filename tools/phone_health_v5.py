#!/usr/bin/env python3
"""Health-only pilot: a bounded one-shot trial, no network or SMS."""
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


def put(p, obj):
    tmp = p.with_name(p.name + '.tmp')
    tmp.write_text(json.dumps(obj) + '\n')
    os.replace(tmp, p)


def read(p):
    try:
        with p.open() as f:
            return json.loads(f.read(4096))
    except (OSError, ValueError):
        return None


def trial(state, seconds):
    with (state / 'v5.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        start = last = time.monotonic()
        max_gap = 0.0
        samples = 0
        while True:
            now = time.monotonic()
            max_gap = max(max_gap, now - last)
            last = now
            samples += 1
            done = now - start >= seconds
            put(state / 'v5_trial.json', dict(pid=os.getpid(), timestamp=int(time.time()), elapsed_s=round(now-start, 2), samples=samples, max_gap_s=round(max_gap, 2), mode='DONE' if done else 'RUNNING'))
            if done:
                return 0
            time.sleep(min(5, max(0, seconds-(now-start))))


def status(state):
    for name in ('v5_trial.json', 'v5_exit.json'):
        print(name + '=' + json.dumps(read(state / name)))
    print('POLICY=ONE_SHOT_NO_AUTOMATIC_RESTART; NETWORK=OFF; SMS=OFF')


def manage(state, action):
    prefix = Path(os.environ['PREFIX'])
    svc = prefix / 'var/service/bridge-phone-health'
    sv = str(prefix / 'bin/sv')
    def call(*args):
        return subprocess.run([sv, *args, str(svc)], check=True, timeout=12, capture_output=True, text=True).stdout.strip()
    files = ('run', 'finish', 'down')
    installed = state / 'phone_health_v5.py'
    backup = state / 'v5_backup'
    if not svc.is_dir():
        raise RuntimeError('existing pilot required')
    if action == 'install':
        if backup.exists():
            raise RuntimeError('backup exists; use status or rollback')
        backup.mkdir(mode=0o700)
        for name in files:
            if (svc/name).is_file():
                shutil.copy2(svc/name, backup/name)
        (svc/'down').touch()
        print(call('-w', '8', 'down'), flush=True)
        shutil.copy2(Path(__file__).resolve(), installed)
        head = '#!' + str(prefix/'bin/sh') + '\numask 077\n'
        cmd = shlex.quote(str(prefix/'bin/python'))+' '+shlex.quote(str(installed))
        for name, body in [('run', 'exec '+cmd+' --worker\n'), ('finish', 'exec '+cmd+' --finish "$1" "$2"\n')]:
            tmp = svc/(name+'.v5tmp')
            tmp.write_text(head+body)
            tmp.chmod(0o700)
            os.replace(tmp, svc/name)
        print('INSTALLED; SERVICE NORMALLY DOWN')
    elif action == 'trial':
        if not installed.is_file() or not (svc/'down').is_file() or not backup.is_dir():
            raise RuntimeError('install first')
        if not call('status').startswith('down:'):
            raise RuntimeError('service not down; no overlapping trial')
        for name in ('v5_trial.json', 'v5_exit.json'):
            (state/name).unlink(missing_ok=True)
        print(call('once'), flush=True)
        print('TRIAL_REQUESTED; MAX_TARGET=120s; NO_RESTART', flush=True)
    elif action == 'rollback':
        if not (backup/'run').is_file():
            raise RuntimeError('backup missing')
        (svc/'down').touch()
        print(call('-w', '8', 'down'), flush=True)
        for name in ('run','finish'):
            if (backup/name).is_file():
                shutil.copy2(backup/name, svc/name)
            else:
                (svc/name).unlink(missing_ok=True)
        print('ROLLBACK_COMPLETE; SERVICE LEFT DOWN')
    print(call('status'))
    status(state)


def selftest():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        assert read(p/'missing') is None
        put(p/'test', {'a':1})
        assert read(p/'test') == {'a':1}
        assert not (p/'test.tmp').exists()
        assert trial(p, 0) == 0
        assert read(p/'v5_trial.json')['mode'] == 'DONE'
        with (p/'v5.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
            assert trial(p, 0) == 75
    print('SELFTEST_PASS 6 checks')


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    for opt in ('selftest','install','trial','status','rollback','worker'):
        g.add_argument('--'+opt, action='store_true')
    g.add_argument('--finish', nargs=2, type=int)
    a = p.parse_args()
    state = Path.home()/'.bridge-phone/state'
    if a.selftest:
        selftest()
    elif a.worker:
        return trial(state, 120)
    elif a.finish is not None:
        put(state/'v5_exit.json', dict(timestamp=int(time.time()), exit=a.finish[0], signal=a.finish[1]))
    elif a.status:
        status(state)
    else:
        manage(state, 'install' if a.install else 'trial' if a.trial else 'rollback')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
