import unittest
from bridge_google_messages_admission import evaluate, MIN_AVAILABLE_KIB, MIN_FREE_BYTES

class AdmissionTests(unittest.TestCase):
    def sample(self, avail=MIN_AVAILABLE_KIB, rss=100000, headless=True):
        return {"system":{"MemAvailable":avail},"totals":{"rss_kib":rss},
                "processes":[{"role":"browser","headless":headless}]}
    def test_eligible_is_not_authorization(self):
        r=evaluate(self.sample(),"ALLOW_NEW_WORK",MIN_FREE_BYTES)
        self.assertEqual(r["preview"],"eligible_for_further_review")
        self.assertFalse(r["launch_allowed"])
    def test_low_ram(self):
        self.assertEqual(evaluate(self.sample(avail=1000),"ALLOW_NEW_WORK",MIN_FREE_BYTES)["preview"],"defer")
    def test_unknown_companion(self):
        self.assertEqual(evaluate(self.sample(),"UNKNOWN",MIN_FREE_BYTES)["preview"],"defer")
    def test_unknown_rss(self):
        self.assertEqual(evaluate(self.sample(rss=None),"ALLOW_NEW_WORK",MIN_FREE_BYTES)["preview"],"defer")
    def test_no_space(self):
        self.assertEqual(evaluate(self.sample(),"ALLOW_NEW_WORK",0)["preview"],"defer")
    def test_foreground(self):
        self.assertEqual(evaluate(self.sample(headless=False),"ALLOW_NEW_WORK",MIN_FREE_BYTES)["preview"],"defer")
