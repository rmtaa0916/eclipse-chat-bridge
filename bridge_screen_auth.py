"""Shared local authentication adapter. No credential parameters or storage."""
import importlib
import os
from pathlib import Path
import sys

def core_module(name):
    core = Path(os.environ.get("ECLIPSE_CORE_DIR", "/root/projects/chat-run-docs")).resolve()
    if str(core) not in sys.path:
        sys.path.insert(0, str(core))
    return importlib.import_module(name)

def authenticated_state(backend):
    return core_module("eclipse_android_auth_state").authentication_status(backend._call)

def current_user(backend):
    return core_module("eclipse_android_auth_state").current_user(backend._call)

def screen_unlocked(backend, user=None):
    return core_module("eclipse_android_auth_state").screen_unlocked(backend._call, user)

def authenticate(backend):
    if backend.authentication_status() is True:
        backend._call("shell", "wm", "dismiss-keyguard")
        if backend.screen_unlocked() is True:
            return {"verified": True, "pin_submitted": False}
    lifecycle = core_module("eclipse_android_device_lifecycle").DeviceLifecycle()
    return lifecycle.ensure_supervisor_ready("authorized_device_task", authorized=True)
