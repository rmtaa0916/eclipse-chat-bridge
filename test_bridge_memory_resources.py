import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import bridge_memory_resources as m

class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def process(self,pid,ppid,cmd,pss=10,swap=20):
        p=self.root/str(pid);p.mkdir()
        fields=['S',str(ppid)]+['0']*17+['100']
        (p/'stat').write_text(str(pid)+' (chrome worker) '+' '.join(fields))
        (p/'cmdline').write_bytes(b'\0'.join(c.encode() for c in cmd)+b'\0')
        (p/'smaps_rollup').write_text(f'Rss: 30 kB\nPss: {pss} kB\nSwapPss: {swap} kB\nPrivate_Clean: 1 kB\nPrivate_Dirty: 2 kB\n')
        (p/'status').write_text('VmRSS: 30 kB\n')
        return p
    def browser(self): return self.process(10,1,['/usr/lib/chromium/chromium','--remote-debugging-port=9333','--headless'])
    def test_process_tree_excludes_unrelated_chrome(self):
        self.browser();self.process(11,10,['chromium','--type=renderer']);self.process(20,1,['chromium','--type=renderer'],1000)
        rows,w=m.browser_processes(self.root);self.assertEqual([r['pid'] for r in rows],[10,11]);self.assertFalse(w)
    def test_totals_use_pss_and_proportional_swap_separately(self):
        self.browser();self.process(11,10,['chromium','--type=renderer'],40,80)
        s=m.snapshot(self.root);self.assertEqual(s['totals']['pss_kib'],50);self.assertEqual(s['totals']['swap_pss_kib'],100);self.assertEqual(s['renderer_count'],1)
    def test_renderer_self_exe_is_included(self):
        self.browser();self.process(11,10,['/proc/self/exe','--type=renderer'])
        s=m.snapshot(self.root);self.assertEqual(s['renderer_count'],1);self.assertEqual(s['totals']['pss_kib'],20)
    def test_flattened_renderer_process_title(self):
        self.browser();p=self.process(11,10,['chromium','--type=renderer'])
        (p/'cmdline').write_bytes(b'/usr/lib/chromium/chromium --type=renderer --foo=bar\0\0')
        self.assertEqual(m.snapshot(self.root)['renderer_count'],1)
    def test_ambiguous_root_has_no_guessed_totals(self):
        self.browser();self.process(12,1,['chromium','--remote-debugging-port=9333'])
        s=m.snapshot(self.root);self.assertIsNone(s['totals']['pss_kib']);self.assertIn('browser_root_missing_or_ambiguous',s['warnings'])
    def test_unavailable_smaps_is_unknown(self):
        p=self.browser();(p/'smaps_rollup').unlink();s=m.snapshot(self.root)
        self.assertIsNone(s['totals']['pss_kib']);self.assertEqual(s['totals']['rss_kib'],30)
    def test_missing_meminfo_unknown_not_zero(self):
        self.assertIsNone(m.snapshot(self.root)['system']['MemAvailable'])
    def test_restart_uses_persistent_schedule(self):
        state=self.root/'state';calls=[]
        def collect(): calls.append(1);return {'at':1}
        self.assertEqual(m.telemetry_tick(state,1000,collect),'SAMPLED')
        self.assertEqual(m.telemetry_tick(state,1001,collect),'NOT_DUE')
        self.assertEqual(len(calls),1)
        self.assertEqual(m.telemetry_tick(state,1300,collect),'SAMPLED')
    def test_clock_rollback_resamples(self):
        state=self.root/'state'
        self.assertEqual(m.telemetry_tick(state,1000,lambda:{'at':1}),'SAMPLED')
        self.assertEqual(m.telemetry_tick(state,500,lambda:{'at':1}),'SAMPLED')
    def test_concurrent_sampler_defers(self):
        state=self.root/'state';fd=m._lock(state)
        try:self.assertEqual(m.telemetry_tick(state,1,lambda:{}),'BUSY_OR_UNAVAILABLE')
        finally:m.os.close(fd)
    def test_rotation_is_bounded(self):
        for i in range(100):m._append(self.root,{'at':i,'payload':'x'*30},limit=128)
        for name in ['samples.jsonl','samples.previous.jsonl']:self.assertLessEqual((self.root/name).stat().st_size,128)
        self.assertEqual(len(list(self.root.glob('*.jsonl'))),2)
    def test_large_record_rejected(self):
        with self.assertRaises(ValueError):m._append(self.root,{'data':'x'*m.MAX_RECORD})
    def test_pid_parser_handles_parentheses(self):
        self.assertEqual(m.process_identity('10 (strange (name)) '+' '.join(['S','2']+['0']*17+['123'])),(2,123))
    def test_watcher_schedules_only_one_nonblocking_sampler(self):
        saved=m._NEXT_CHECK;m._NEXT_CHECK=0
        try:
            with patch.object(m.threading,'Thread') as thread:
                self.assertEqual(m.watcher_tick(),'SCHEDULED')
                self.assertEqual(m.watcher_tick(),'NOT_DUE_OR_BUSY')
                thread.assert_called_once();self.assertTrue(thread.call_args.kwargs['daemon'])
        finally:
            if m._WORKER_LOCK.locked():m._WORKER_LOCK.release()
            m._NEXT_CHECK=saved
    def test_watcher_thread_failure_does_not_hold_lock(self):
        saved=m._NEXT_CHECK;m._NEXT_CHECK=0
        try:
            with patch.object(m.threading,'Thread',side_effect=RuntimeError('mock start failure')):
                self.assertEqual(m.watcher_tick(),'UNAVAILABLE')
            self.assertFalse(m._WORKER_LOCK.locked())
        finally:m._NEXT_CHECK=saved

if __name__=='__main__':unittest.main()
