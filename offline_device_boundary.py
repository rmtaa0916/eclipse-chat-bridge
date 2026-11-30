"""Opt-in pytest isolation. Never import this plugin into the production watcher.

Usage: PYTHONPATH=<bridge>:<engine> python3 -m pytest -p offline_device_boundary ...
Only the pytest process sees mocked screen-auth configuration. Persisted settings
are untouched. Real device subprocesses and production CDP ports fail closed.
"""
import importlib
import os
import re
import sys

_FORBIDDEN=re.compile(r'(^|[\s/])(?:adb|input|am|termux-wake-lock|termux-wake-unlock|termux-brightness|termux-dialog)(?=$|[\s;])')

def audit(event,args):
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
    lifecycle.screen_auth_enabled=lambda:False
    lifecycle.execute_with_device=forbid_lifecycle
