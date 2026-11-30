"""Opt-in pytest isolation. Never import this plugin into the production watcher.

Usage: PYTHONPATH=<bridge>:<engine> python3 -m pytest -p offline_device_boundary ...
Only the pytest process sees mocked screen-auth configuration. Persisted settings
are untouched. Real device subprocesses and production CDP ports fail closed.
"""
import importlib
import os
import re
import sys
from pathlib import Path

_PRODUCTION_MEMORY = Path.home()/'.local/state/eclipse-chat-bridge/memory'

_FORBIDDEN=re.compile(r'(^|[\s/])(?:adb|input|am|termux-wake-lock|termux-wake-unlock|termux-brightness|termux-dialog|termux-api|chromium|chromium-browser|google-chrome|chrome)(?=$|[\s;])')

def audit(event,args):
    if event in {'open','os.mkdir','os.rename','os.remove','os.rmdir'}:
        paths=args[:2] if event=='os.rename' else args[:1]
        writing=event!='open' or any(c in (args[1] or '') for c in 'wax+') or bool(args[2] & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))
        if writing:
            for value in paths:
                if isinstance(value,(str,bytes,os.PathLike)):
                    path=Path(os.fsdecode(value)).absolute()
                    if path==_PRODUCTION_MEMORY or _PRODUCTION_MEMORY in path.parents:
                        raise PermissionError('OFFLINE_DEVICE_BOUNDARY: production telemetry state write forbidden')
    if event in {'subprocess.Popen','os.system','os.exec','os.posix_spawn'}:
        def flatten(value):
            if isinstance(value,(list,tuple)):return ' '.join(flatten(v) for v in value)
            return os.fsdecode(value) if isinstance(value,bytes) else str(value)
        command=' '.join(flatten(x) for x in args[:2])
        if _FORBIDDEN.search(command) or any(x in command for x in ('eclipse_android_device_lifecycle.py','eclipse_supervisor_local_unlock.py')):
            raise RuntimeError('OFFLINE_DEVICE_BOUNDARY: real device command forbidden')
    if event=='socket.connect':
        address=args[1]
        if isinstance(address,tuple) and len(address)>1 and address[1] in {5037,5555,9222,9333,9335}:
            raise RuntimeError('OFFLINE_DEVICE_BOUNDARY: production device/CDP port forbidden')

def forbid_lifecycle(*args,**kwargs):
    raise RuntimeError('OFFLINE_DEVICE_BOUNDARY: real lifecycle requires an explicit test mock')

def pytest_configure(config):
    sys.addaudithook(audit)
    lifecycle=importlib.import_module('bridge_device_lifecycle')
    original=lifecycle.screen_auth_enabled
    production_home=Path.home()
    # Ignore inherited production opt-in in this child only. Tests may still
    # exercise explicit env/path fixtures and fake backends normally.
    os.environ.pop('ECLIPSE_BRIDGE_SCREEN_AUTH',None)
    def isolated_screen_auth(path=None,environ=None):
        if path is None and environ is None and Path.home()==production_home and 'ECLIPSE_BRIDGE_SCREEN_AUTH' not in os.environ:
            return False
        return original(path,environ)
    lifecycle.screen_auth_enabled=isolated_screen_auth
