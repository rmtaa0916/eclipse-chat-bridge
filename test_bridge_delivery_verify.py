import json,sqlite3,tempfile,unittest
from contextlib import closing
from pathlib import Path
import latest_response_slot as chat
import gemini_protocol as gemini
from bridge_delivery_verify import readback_matches,load_pending,mark_verified

IDENT="mirror_fixture_001"
DOC="doc-fixture"
FINGER="a"*64
RESULT={"status":"completed","action":"run","result":{"exit_code":0,"output":"sample ☀"}}
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def body(protocol,result=RESULT,ident=IDENT):
    if protocol=="chatgpt":
        return chat.START+"\n"+json.dumps({"id":ident,"result":chat._bound_slot_result(result)},ensure_ascii=False,indent=2)+"\n"+chat.END+"\n"
    return gemini.DIAGNOSTIC_SECTION_START+"\n"+gemini.LATEST_DIAGNOSTIC_HEADING+"\n"+gemini.format_gemini_response(ident,result)+"\n"+gemini.DIAGNOSTIC_SECTION_END+"\n"
def doc(text):
    return {"documentId":DOC,"revisionId":"fixture-rev","body":{"content":[{"paragraph":{"elements":[{"startIndex":1,"endIndex":1+len(text.encode("utf-16-le"))//2,"textRun":{"content":text}}]}}]}}
class DeliveryVerifyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name);self.db=self.root/"queue.db"
        self.allowed={"chatgpt":{DOC},"gemini":{DOC}}
        with closing(sqlite3.connect(self.db)) as c,c:
            c.execute("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT,doc_id TEXT,sha256 TEXT,status TEXT,result TEXT,completed_at REAL,delivery_channel TEXT,doc_synced INTEGER)")
        (self.root/(IDENT+".json")).write_text(json.dumps(RESULT))
    def tearDown(self): self.temp.cleanup()
    def put(self,protocol):
        with closing(sqlite3.connect(self.db)) as c,c:
            c.execute("INSERT INTO queue VALUES(?,?,?,?,?,?,?,?,?)",(IDENT,protocol,DOC,FINGER,"COMPLETED",canon(RESULT),123.5,"local",0))
    def row(self):
        with closing(sqlite3.connect(self.db)) as c:return c.execute("SELECT status,completed_at,doc_synced,delivery_channel FROM queue").fetchone()
    def test_chatgpt_and_gemini_exact(self):
        for protocol in ("chatgpt","gemini"):
            self.assertTrue(readback_matches(doc(body(protocol)),protocol,IDENT,RESULT))
            self.assertFalse(readback_matches(doc(body(protocol,ident="mirror_fixture_002")),protocol,IDENT,RESULT))
    def test_duplicate_marker_and_tamper_rejected(self):
        for protocol in ("chatgpt","gemini"):
            t=body(protocol)
            self.assertFalse(readback_matches(doc(t+t),protocol,IDENT,RESULT))
            self.assertFalse(readback_matches(doc(t.replace("sample","tampered")),protocol,IDENT,RESULT))
    def test_chatgpt_bounded_output_preview(self):
        r={"status":"completed","action":"run","result":{"output":"x"*3000}}
        self.assertTrue(readback_matches(doc(body("chatgpt",r)),"chatgpt",IDENT,r))
    def test_mark_verified_preserves_terminal_metadata(self):
        self.put("gemini")
        snap=load_pending(self.db,self.root,IDENT,self.allowed)
        self.assertIsNotNone(snap)
        self.assertTrue(mark_verified(self.db,self.root,snap,self.allowed,DOC,doc(body("gemini"))))
        self.assertEqual(self.row(),("COMPLETED",123.5,1,"google_doc"))
        self.assertFalse(mark_verified(self.db,self.root,snap,self.allowed,DOC,doc(body("gemini"))))
    def test_wrong_scope_or_local_result(self):
        self.put("chatgpt")
        self.assertIsNone(load_pending(self.db,self.root,IDENT,{"chatgpt":{"wrong"}}))
        snap=load_pending(self.db,self.root,IDENT,self.allowed)
        self.assertFalse(mark_verified(self.db,self.root,snap,self.allowed,"other",doc(body("chatgpt"))))
        (self.root/(IDENT+".json")).write_text("{}")
        self.assertFalse(mark_verified(self.db,self.root,snap,self.allowed,DOC,doc(body("chatgpt"))))
        self.assertEqual(self.row(),("COMPLETED",123.5,0,"local"))
    def test_stale_terminal_or_newer_mirror_never_marks(self):
        self.put("chatgpt")
        snap=load_pending(self.db,self.root,IDENT,self.allowed)
        self.assertFalse(mark_verified(self.db,self.root,snap,self.allowed,DOC,doc(body("chatgpt",ident="mirror_fixture_002"))))
        with closing(sqlite3.connect(self.db)) as c,c:
            c.execute("UPDATE queue SET completed_at=124.5")
        self.assertFalse(mark_verified(self.db,self.root,snap,self.allowed,DOC,doc(body("chatgpt"))))
        self.assertEqual(self.row(),("COMPLETED",124.5,0,"local"))
if __name__=="__main__": unittest.main()
