import unittest
import os
from pathlib import Path
import types
from unittest.mock import patch
import offline_device_boundary as b

class BoundaryTests(unittest.TestCase):
    def test_direct_adb_denied(self):
        with self.assertRaises(RuntimeError):b.audit('subprocess.Popen',('/usr/bin/adb',['adb','shell','input','keyevent','26']))
    def test_shell_adb_denied(self):
        with self.assertRaises(RuntimeError):b.audit('subprocess.Popen',('/bin/sh',['sh','-c','adb devices']))
    def test_device_ports_denied(self):
        for port in [5037,5555,9222,9333,9335]:
            with self.assertRaises(RuntimeError):b.audit('socket.connect',(None,('127.0.0.1',port)))
    def test_mock_test_server_allowed(self):b.audit('socket.connect',(None,('127.0.0.1',19876)))
    def test_normal_unit_process_allowed(self):b.audit('subprocess.Popen',('/usr/bin/python3',['python3','-c','print(1)']))
    def test_real_lifecycle_denied(self):
        with self.assertRaises(RuntimeError):b.forbid_lifecycle()
    def test_real_browser_launch_denied(self):
        with self.assertRaises(RuntimeError):b.audit('subprocess.Popen',('/usr/bin/chromium',['chromium','--headless']))
    def test_production_telemetry_is_read_only_during_tests(self):
        with patch.object(b,'_PRODUCTION_MEMORY',Path('/protected/memory')):
            with self.assertRaises(PermissionError):b.audit('open',('/protected/memory/samples.jsonl','w',os.O_WRONLY|os.O_CREAT))
            with self.assertRaises(PermissionError):b.audit('os.rename',('/tmp/source','/protected/memory/samples.jsonl',-1,-1))
            b.audit('open',('/protected/memory/samples.jsonl','r',os.O_RDONLY))
            b.audit('open',('/tmp/unit-memory/samples.jsonl','w',os.O_WRONLY|os.O_CREAT))
    def test_configure_preserves_fake_backend_lifecycle_and_explicit_config(self):
        execute=object();fake=types.SimpleNamespace(screen_auth_enabled=lambda path=None,environ=None:True,execute_with_device=execute)
        with patch.object(b.sys,'addaudithook') as hook,patch.object(b.importlib,'import_module',return_value=fake),patch.dict(os.environ,{},clear=True):
            b.pytest_configure(None)
            self.assertFalse(fake.screen_auth_enabled())
            self.assertTrue(fake.screen_auth_enabled(path=Path('/test/screen-auth')))
            self.assertTrue(fake.screen_auth_enabled(environ={}))
            self.assertIs(fake.execute_with_device,execute)
            hook.assert_called_once_with(b.audit)

if __name__=='__main__':unittest.main()
