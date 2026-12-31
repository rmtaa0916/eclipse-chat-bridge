import unittest
import urllib.error
from bridge_docs_cooldown import Cooldown

class CooldownTests(unittest.TestCase):
    def test_timeout_and_wrapped_cause(self):
        t=[0.0]; c=Cooldown(clock=lambda:t[0])
        ex=RuntimeError("read failed"); ex.__cause__=TimeoutError()
        self.assertTrue(c.fail(ex))
        self.assertEqual(c.remaining(),15)
        c.success(); self.assertEqual(c.failures,1)
        t[0]=15; self.assertEqual(c.remaining(),0)
        self.assertTrue(c.fail(ex)); self.assertEqual(c.remaining(),30)
    def test_quota_retry_after(self):
        t=[0.0]; c=Cooldown(clock=lambda:t[0])
        e=urllib.error.HTTPError("https://example.invalid",429,"quota",{"Retry-After":"180"},None)
        self.assertTrue(c.fail(e)); self.assertEqual(c.remaining(),180)
    def test_nontransient_http(self):
        c=Cooldown(clock=lambda:0)
        e=urllib.error.HTTPError("https://example.invalid",403,"denied",{},None)
        self.assertFalse(c.fail(e)); self.assertEqual(c.remaining(),0)
if __name__=="__main__":
    unittest.main()
