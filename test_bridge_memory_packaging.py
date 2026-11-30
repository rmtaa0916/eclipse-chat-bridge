"""Standalone packaging and optional-companion failure boundaries."""
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock,patch
import bridge_memory_resources as memory
import bridge_browser_lifecycle as lifecycle

class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def files(self,feature):
        for name in memory.COMPANION_CONTRACTS[feature]:(self.root/(name+'.py')).touch()
    def test_absent_companion_probe_does_not_import_or_modify_sys_path(self):
        before=list(sys.path)
        with patch.object(memory,'ENGINE',self.root),patch.object(memory.importlib,'import_module') as imports:
            result=memory.companion_status('cleanup')
        self.assertFalse(result['available']);self.assertEqual(len(result['missing_modules']),3)
        imports.assert_not_called();self.assertEqual(sys.path,before)
    def test_partial_companion_is_not_available(self):
        (self.root/'eclipse_device_lease.py').touch()
        with patch.object(memory,'ENGINE',self.root):result=memory.companion_status('cleanup')
        self.assertFalse(result['available']);self.assertEqual(len(result['missing_modules']),2)
    def test_unreadable_companion_is_unavailable(self):
        with patch.object(Path,'is_file',side_effect=PermissionError('mock inaccessible')):
            self.assertFalse(memory.companion_status('cleanup')['available'])
    def test_telemetry_works_without_companion(self):
        (self.root/'meminfo').write_text('MemTotal: 10000 kB\nMemAvailable: 2000 kB\nSwapTotal: 5000 kB\nSwapFree: 3000 kB\n')
        with patch.object(memory,'ENGINE',self.root/'absent'),patch.object(memory.importlib,'import_module') as imports:
            result=memory.snapshot(self.root)
        self.assertEqual(result['system']['MemAvailable'],2000);imports.assert_not_called()
    def test_missing_admission_returns_unknown_without_import(self):
        with patch.object(memory,'ENGINE',self.root),patch.object(memory.importlib,'import_module') as imports:
            result=memory.recovery_readiness()
        self.assertEqual(result['new_task_admission'],'UNKNOWN');self.assertFalse(result['automatic_browser_restart']);imports.assert_not_called()
    def test_admission_retains_supported_values(self):
        self.files('recovery')
        for value in ['ALLOW_NEW_WORK','DEFER_NEW_WORK','UNKNOWN']:
            with self.subTest(value=value),patch.object(memory,'ENGINE',self.root),patch.object(sys,'path',list(sys.path)):
                advisory=types.SimpleNamespace(sample=Mock(return_value=object()),advise=Mock(return_value=value))
                with patch.object(memory.importlib,'import_module',return_value=advisory):result=memory.recovery_readiness()
                self.assertEqual(result['new_task_admission'],value);self.assertFalse(result['automatic_browser_restart'])
    def test_broken_admission_cannot_allow_work(self):
        self.files('recovery')
        with patch.object(memory,'ENGINE',self.root),patch.object(sys,'path',list(sys.path)):
            advisory=types.SimpleNamespace(sample=Mock(side_effect=PermissionError('mock meminfo')),advise=Mock())
            with patch.object(memory.importlib,'import_module',return_value=advisory):result=memory.recovery_readiness()
        self.assertEqual(result['new_task_admission'],'UNKNOWN');self.assertIn('PermissionError',result['reason']);advisory.advise.assert_not_called()
        self.assertFalse(result['companion']['available'])
    def test_missing_admission_api_is_unknown(self):
        self.files('recovery')
        with patch.object(memory,'ENGINE',self.root),patch.object(sys,'path',list(sys.path)),patch.object(memory.importlib,'import_module',return_value=types.SimpleNamespace()):
            result=memory.recovery_readiness()
        self.assertEqual(result['new_task_admission'],'UNKNOWN')
    def test_invalid_admission_value_is_unknown(self):
        self.files('recovery')
        with patch.object(memory,'ENGINE',self.root),patch.object(sys,'path',list(sys.path)),patch.object(memory.importlib,'import_module',return_value=types.SimpleNamespace(sample=lambda:object(),advise=lambda _: 'ALLOW')):
            result=memory.recovery_readiness()
        self.assertEqual(result['new_task_admission'],'UNKNOWN')
    def test_cleanup_missing_companion_is_protected_before_import(self):
        before=list(sys.path)
        with patch.object(memory,'ENGINE',self.root):
            with self.assertRaisesRegex(lifecycle.ProtectedSession,'Cleanup unavailable'):
                lifecycle._imports()
        self.assertEqual(sys.path,before)
    def test_cleanup_broken_contract_is_protected(self):
        self.files('cleanup')
        fake=types.ModuleType('eclipse_browser_retention_policy')
        with patch.object(memory,'ENGINE',self.root),patch.object(sys,'path',list(sys.path)),patch.dict(sys.modules,{'eclipse_browser_retention_policy':fake}):
            with self.assertRaisesRegex(lifecycle.ProtectedSession,'companion contract error'):
                lifecycle._imports()
    def test_cleanup_status_does_not_crash_without_companion(self):
        with patch.object(memory,'ENGINE',self.root),patch.object(memory,'STATE',self.root/'memory'),patch.object(lifecycle,'retired_record',return_value=None):
            result=lifecycle.status_only()
        self.assertFalse(result['eligible']);self.assertIn('Cleanup unavailable',result['reason'])

if __name__=='__main__':unittest.main()
