import subprocess
import time
import unittest

from bridge_start_notice import StartNoticePool

class FakeChild:
    next_pid = 1
    def __init__(self):
        self.pid = self.next_pid
        FakeChild.next_pid += 1
        self.code = None
    def poll(self): return self.code
    def wait(self, timeout=None):
        if self.code is None: raise subprocess.TimeoutExpired("test", timeout)
        return self.code

class NoticePoolTests(unittest.TestCase):
    def setUp(self):
        self.children = {}
        self.calls = []
        def spawn(args, **kwargs):
            self.calls.append((args, kwargs))
            c = FakeChild()
            self.children[c.pid] = c
            return c
        def kill_group(pid, sig):
            self.children[pid].code = -sig
        self.pool = StartNoticePool(spawn=spawn, kill_group=kill_group)

    def tearDown(self):
        self.pool.close()

    def test_bounded_spawn_and_reap(self):
        for i in range(4):
            self.assertTrue(self.pool.submit(str(i), ["notice"]))
        self.assertFalse(self.pool.submit("extra", ["notice"]))
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(self.calls[0][0][:4], ["/usr/bin/timeout","-k","0.5s","7.5s"])
        self.assertTrue(self.calls[0][1]["start_new_session"])
        next(iter(self.children.values())).code = 0
        self.pool.reap()
        self.assertTrue(self.pool.submit("extra", ["notice"]))

    def test_cancel_prevents_late_notice(self):
        self.assertTrue(self.pool.submit("first", ["notice"]))
        self.assertTrue(self.pool.submit("second", ["notice"]))
        self.pool.cancel("first")
        self.assertFalse(self.pool.submit("first", ["notice"]))
        self.assertIsNotNone(self.children[min(self.children)].poll())
        self.assertIsNone(self.children[max(self.children)].poll())

    def test_cancel_before_submit(self):
        self.pool.cancel("already_done")
        self.assertFalse(self.pool.submit("already_done", ["notice"]))

    def test_spawn_error_does_not_block(self):
        def missing(*args, **kwargs): raise FileNotFoundError
        with_pool = StartNoticePool(spawn=missing)
        self.assertFalse(with_pool.submit("a", ["notice"]))
        with_pool.close()

    def test_close_stops_owned_children(self):
        for i in range(3): self.assertTrue(self.pool.submit(str(i), ["notice"]))
        self.pool.close()
        self.assertTrue(all(c.poll() is not None for c in self.children.values()))
        self.assertFalse(self.pool.submit("extra", ["notice"]))

    def test_real_child_submit_nonblocking(self):
        pool = StartNoticePool()
        try:
            t = time.monotonic()
            self.assertTrue(pool.submit("slow", ["/bin/sleep", "0.35"]))
            self.assertLess(time.monotonic() - t, 0.2)
            pool.cancel("slow")
            self.assertFalse(pool.submit("slow", ["/bin/sleep", "0.35"]))
        finally:
            pool.close()

if __name__ == "__main__":
    unittest.main()
