
import unittest,tempfile,json,gzip
from unittest import mock
from pathlib import Path
from bridge_archive_compression import compress,restore,maintain_archives,MAX_ARCHIVE_BYTES
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.d=Path(self.tmp.name);self.p=self.d/'bridge_old.json';self.raw=json.dumps({'text':'x'*10000}).encode();self.p.write_bytes(self.raw)
 def tearDown(self):self.tmp.cleanup()
 def test_roundtrip(self):
  a,b=compress(self.p,True);self.assertLess(b,a);self.assertFalse(self.p.exists());self.assertEqual(restore(self.p.with_suffix('.json.gz')).read_bytes(),self.raw)
 def test_retention(self):
  compress(self.p);self.assertTrue(self.p.exists())
 def test_mismatch(self):
  self.p.with_suffix('.json.gz').write_bytes(gzip.compress(b'wrong'));self.assertRaises(ValueError,compress,self.p,True);self.assertTrue(self.p.exists())
 def test_recent(self):
  self.assertEqual(maintain_archives(self.d,min_age=999999,keep=0),[])
 def test_keep(self):
  self.assertEqual(maintain_archives(self.d,min_age=0,keep=1),[])
 def test_bad_json(self):
  self.p.write_bytes(b'not json');self.assertRaises(ValueError,compress,self.p,True);self.assertTrue(self.p.exists())
 def test_restore_conflict(self):
  compress(self.p);self.p.write_bytes(b'{}');self.assertRaises(ValueError,restore,self.p.with_suffix('.json.gz'))
 def test_symlink(self):
  q=self.d/'bridge_link.json';q.symlink_to(self.p);self.assertRaises(ValueError,compress,q,True)
 def test_restore_failure_keeps_source(self):
  with mock.patch('bridge_archive_compression.restore',side_effect=OSError('restore failed')) as check:
   self.assertRaises(OSError,compress,self.p,True)
   check.assert_called_once()
  self.assertEqual(self.p.read_bytes(),self.raw)
 def test_restore_runs_in_private_directory_before_unlink(self):
  real_restore=restore
  def inspect(path):
   self.assertTrue(self.p.exists())
   self.assertNotEqual(path.parent,self.d)
   return real_restore(path)
  with mock.patch('bridge_archive_compression.restore',side_effect=inspect) as check:
   compress(self.p,True)
   check.assert_called_once()
  self.assertFalse(self.p.exists())
 def test_oversized_compressed_output_rejected_for_both_paths(self):
  z=self.p.with_suffix('.json.gz')
  with gzip.open(z,'wb') as f:
   chunk=b'x'*65536
   for _ in range(MAX_ARCHIVE_BYTES//len(chunk)+1):f.write(chunk)
  self.assertRaises(ValueError,compress,self.p,True)
  self.assertEqual(self.p.read_bytes(),self.raw)
  self.assertRaises(ValueError,restore,z)
  self.assertEqual(self.p.read_bytes(),self.raw)
 def test_hardlinked_source_preserved(self):
  other=self.d/'other';other.hardlink_to(self.p)
  self.assertRaises(ValueError,compress,self.p,True)
  self.assertEqual(other.read_bytes(),self.raw)
 def test_hardlinked_archive_preserves_source(self):
  compress(self.p)
  other=self.d/'other';other.hardlink_to(self.p.with_suffix('.json.gz'))
  self.assertRaises(ValueError,compress,self.p,True)
  self.assertEqual(self.p.read_bytes(),self.raw)
 def test_bounded(self):
  (self.d/'bridge_2.json').write_bytes(self.raw);self.assertEqual(len(maintain_archives(self.d,keep=0,min_age=0,limit=1)),1)
if __name__=='__main__':unittest.main()
