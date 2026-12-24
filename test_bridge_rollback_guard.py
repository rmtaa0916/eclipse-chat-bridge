import hashlib, json, os, sqlite3, tempfile, unittest
from pathlib import Path
from bridge_queue import BridgeQueue
from bridge_rollback_guard import RollbackGuardError, MARKER, LEDGER

class TestRollbackGuard(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name).resolve()
        self.ledger_root=self.root/"sealed"
        self.ledger_root.mkdir(mode=0o700)
        self.ledger=self.ledger_root/LEDGER
        c=sqlite3.connect(self.ledger)
        c.executescript("""PRAGMA application_id=1380075605; PRAGMA user_version=1;
        CREATE TABLE identity(id TEXT PRIMARY KEY NOT NULL,provider TEXT,fingerprint TEXT,ambiguous INTEGER NOT NULL,state TEXT NOT NULL);
        CREATE TABLE binding(old_sha TEXT NOT NULL,native_sha TEXT NOT NULL,kind TEXT NOT NULL);
        INSERT INTO identity VALUES('old-job','chatgpt','a',0,'HOLD'),('native-job',NULL,NULL,1,'HOLD');
        """)
        c.execute("INSERT INTO binding VALUES(?,?,'ROLLBACK_TOMBSTONES_ONLY')",("a"*64,"b"*64))
        c.commit(); c.close()
        self.ledger.chmod(0o600)
        self.queue_path=self.root/"queue.db"
    def tearDown(self):
        self.tmp.cleanup()
    def marker(self):
        p=self.root/MARKER
        p.write_text(json.dumps({"version":1,"ledger":str(self.ledger),"sha256":hashlib.sha256(self.ledger.read_bytes()).hexdigest()}))
        p.chmod(0o600)
    def put(self,q,id):
        return q.enqueue_request(id,"gemini","dummy-doc","a"*64,"run",{"script":"not executed"})
    def test_unconfigured_normal_queue(self):
        q=BridgeQueue(self.queue_path)
        self.assertEqual(self.put(q,"old-job")[0],"ENQUEUED")
        self.assertEqual(q.fetch_next_fifo()["id"],"old-job")
    def test_marker_appearance_blocks_old_running_service(self):
        q=BridgeQueue(self.queue_path);self.marker()
        with self.assertRaises(RollbackGuardError):self.put(q,"fresh")
    def test_all_prior_ids_held_even_if_fingerprint_provider_differs(self):
        self.marker();q=BridgeQueue(self.queue_path)
        self.assertEqual(self.put(q,"old-job")[0],"REJECTED")
        self.assertEqual(self.put(q,"native-job")[0],"REJECTED")
        self.assertEqual(self.put(q,"fresh")[0],"ENQUEUED")
        self.assertEqual(q.fetch_next_fifo()["id"],"fresh")
    def test_pending_historical_row_not_started_on_fallback(self):
        q=BridgeQueue(self.queue_path);self.assertEqual(self.put(q,"old-job")[0],"ENQUEUED");self.marker()
        q=BridgeQueue(self.queue_path)
        self.assertIsNone(q.fetch_next_fifo())
        self.assertEqual(q.get_request("old-job")["status"],"INTERRUPTED")
        self.assertEqual(self.put(q,"future")[0],"ENQUEUED")
        self.assertEqual(q.fetch_next_fifo()["id"],"future")
    def test_removed_marker_fails_closed(self):
        self.marker();q=BridgeQueue(self.queue_path);(self.root/MARKER).unlink()
        with self.assertRaises(RollbackGuardError):self.put(q,"fresh")
    def test_invalid_hash_and_permissions_fail_closed(self):
        self.marker();self.ledger.chmod(0o644)
        with self.assertRaises(RollbackGuardError):BridgeQueue(self.queue_path)
        self.ledger.chmod(0o600)
        self.marker();self.ledger.write_bytes(self.ledger.read_bytes()+b"tamper")
        with self.assertRaises(RollbackGuardError):BridgeQueue(self.queue_path)
    def test_sqlite_sidecar_fails_closed(self):
        self.marker();Path(str(self.ledger)+"-wal").write_text("not safe")
        with self.assertRaises(RollbackGuardError):BridgeQueue(self.queue_path)
    def test_legacy_migration_cannot_queue_known_id(self):
        self.marker();q=BridgeQueue(self.queue_path)
        state=self.root/"requests.json"
        state.write_text(json.dumps({"native-job":{"status":"queued","sha256":"xx"}}))
        self.assertEqual(q.migrate_legacy_state(state),1)
        self.assertIsNone(q.fetch_next_fifo())
        self.assertEqual(q.get_request("native-job")["status"],"INTERRUPTED")

if __name__=="__main__":unittest.main()
