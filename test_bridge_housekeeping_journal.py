import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from bridge_housekeeping_journal import plan_journal
from bridge_receipt_recovery import envelope, PREFIX, canonical

def doc(text):
    return {"documentId":"doc-test","revisionId":"r1","body":{"content":[
      {"sectionBreak":{},"endIndex":1},
      {"paragraph":{"elements":[{"startIndex":1,"endIndex":1+len(text.encode("utf-16-le"))//2,
      "textRun":{"content":text}}]}}]}}

class JournalTests(unittest.TestCase):
    def test_protect_recent_unsynced_and_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); db=root/"queue.db"; c=sqlite3.connect(db)
            c.execute("create table queue(id,status,result,completed_at,doc_id,doc_synced)")
            records=[]
            for i in range(10):
                ident=f"request_{i:08d}"
                saved={"action":"run","status":"completed","result":{"exit_code":0,"output":"ok"}}
                row=(ident,"COMPLETED",json.dumps(saved),1,"doc-test",0)
                receipt=envelope(row)
                records.append(receipt)
                c.execute("insert into queue values(?,?,?,?,?,?)", (*row[:5],0 if i==1 else 1))
                (root/(ident+".json")).write_text(json.dumps(saved if i!=2 else {"status":"error"}))
            c.commit();c.close()
            records[3]["result_sha256"]="bad"
            text="Intro 🚀\n"+"\n".join(PREFIX+canonical(x).decode() for x in records)+"\n"
            ranges, info=plan_journal(doc(text),db,root)
            self.assertEqual(info["eligible"],2)
            self.assertEqual(info["protected"],8)
            encoded=text.encode("utf-16-le")
            for a,b in sorted(ranges,reverse=True):
                encoded=encoded[:(a-1)*2]+encoded[(b-1)*2:]
            after=encoded.decode("utf-16-le")
            self.assertNotIn("request_00000000",after)
            self.assertNotIn("request_00000004",after)
            for i in [1,2,3,5,6,7,8,9]:
                self.assertIn(f"request_{i:08d}",after)
    def test_unclosed_markers_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); db=root/"queue.db"; sqlite3.connect(db).close()
            ranges,info=plan_journal(doc("<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n"),db,root)
            self.assertEqual(ranges,[])
            self.assertEqual(info["reason"],"unclosed_markers")
if __name__=="__main__":
    unittest.main()
