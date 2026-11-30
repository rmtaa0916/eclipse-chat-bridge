import unittest
from unittest.mock import patch
import bridge_memory_resources as m
class AdmissionCache(unittest.TestCase):
 def test_cache_bounded_and_metrics_isolated(self):
  with patch.object(m,"_ADMIT_CACHE",{}),patch.object(m,"snapshot",return_value={"system":{"MemAvailable":2000000},"totals":{"rss_kib":1234}}) as probe:
   for threshold in range(1000,1100):m.can_admit_run(min_available_kib=threshold,cache_ttl=60)
   self.assertLessEqual(len(m._ADMIT_CACHE),64)
   r=m.can_admit_run(min_available_kib=1099,cache_ttl=60)
   r[2]["mem_available_kib"]=0
   before=probe.call_count
   self.assertEqual(m.can_admit_run(min_available_kib=1099,cache_ttl=60)[2]["mem_available_kib"],2000000)
   self.assertEqual(probe.call_count,before)
