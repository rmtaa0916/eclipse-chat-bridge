#!/usr/bin/env python3
"""Synthetic parity and bounded benchmark; no production state or credentials."""
import json, os, pathlib, sqlite3, subprocess, sys, tempfile, hashlib, shutil, fcntl
ROWS=15000
def make(path, rows=ROWS):
    path.mkdir(mode=0o700)
    db=path/"bridge_queue.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE queue(id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, status TEXT NOT NULL)")
        c.executemany("INSERT INTO queue VALUES(?,?,?)", [
            (f"instant-http-{n:08x}-1234-4321-8123-{n:012x}",hashlib.sha256(str(n).encode()).hexdigest(),("COMPLETED","FAILED","RUNNING","INTERRUPTED")[n%4]) for n in range(rows)
        ])
        if rows: c.execute("INSERT INTO queue VALUES(?,?,?)", ('synthetic\t"\\\u0001雪', "test\nsha", "WAITING_AUTH"))
    db.chmod(0o600)
    return db
def baseline(path):
    with sqlite3.connect(path/"bridge_queue.db") as c:
        c.row_factory=sqlite3.Row
        cur=c.cursor()
        cur.execute("SELECT id, sha256, status FROM queue")
        legacy_dict={}
        for row in cur.fetchall():legacy_dict[row["id"]]={"sha256":row["sha256"],"status":row["status"].lower()}
    target=path/"requests.json"
    tmp=target.with_suffix(f".tmp.{os.getpid()}")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        json.dump(legacy_dict,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())
    os.replace(tmp,target)
def timed(cmd):
    r=subprocess.run(["/usr/bin/time","-f","PEAK_RSS_KIB=%M ELAPSED_S=%e",*map(str,cmd)],capture_output=True,text=True,check=True)
    print(r.stdout.strip(),r.stderr.strip(),flush=True)
def run(binary):
    with tempfile.TemporaryDirectory() as tmp:
        path=pathlib.Path(tmp)/"fixture";db=make(path);out=path/"requests.json"
        timed([sys.executable,__file__,"baseline",path]);before=out.read_bytes()
        timed([binary,db,out]);assert out.read_bytes()==before,"byte parity failed"
        assert len(json.loads(before))==ROWS+1
        print("BYTE_PARITY_PASS rows=",ROWS+1,"bytes=",len(before),"sha256=",hashlib.sha256(before).hexdigest())
        # Exact prior file remains intact on bad field/error.
        with sqlite3.connect(db) as c:c.execute("INSERT INTO queue VALUES(?,?,?)",("oversize","x"*4097,"COMPLETED"))
        r=subprocess.run([binary,db,out],capture_output=True);assert r.returncode and out.read_bytes()==before
        assert not list(path.glob(".requests-stream-*.tmp"))
        print("OVERSIZE_FAIL_CLOSED_PASS")
        with sqlite3.connect(db) as c:c.execute("DELETE FROM queue WHERE id='oversize'")
        # Refuse a symlink, leave the unrelated target unchanged.
        out.unlink();other=path/"unrelated";other.write_text("keep");out.symlink_to(other)
        r=subprocess.run([binary,db,out],capture_output=True);assert r.returncode and out.is_symlink() and other.read_text()=="keep"
        print("SYMLINK_FAIL_CLOSED_PASS")
        p2=pathlib.Path(tmp)/"empty";d2=make(p2,0);o2=p2/"requests.json"
        subprocess.run([binary,d2,o2],check=True); assert o2.read_bytes()==b"{}"
        print("EMPTY_PARITY_PASS")
        # Exercise the actual candidate BridgeQueue adapter, not a mock.
        sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]))
        from bridge_queue import BridgeQueue
        d3=pathlib.Path(tmp)/"hook";d3.mkdir(mode=0o700)
        db=d3/"bridge_queue.db";out=d3/"requests.json";helper=d3/"bridge-snapshot-stream"
        legacy=BridgeQueue(db)
        fp=hashlib.sha256(b"synthetic").hexdigest()
        assert legacy.enqueue_request("synthetic-first","chatgpt","fixture",fp,"task",{})[0]=="ENQUEUED"
        legacy.sync_legacy_state_file(out);expected=out.read_bytes()
        shutil.copyfile(binary,helper);helper.chmod(0o700)
        digest=hashlib.sha256(helper.read_bytes()).hexdigest()
        try: BridgeQueue(db,snapshot_stream_sha256="0"*64);raise AssertionError("wrong digest accepted")
        except Exception as e:
            assert type(e).__name__=="RollbackGuardError"
        stream=BridgeQueue(db,snapshot_stream_sha256=digest)
        stream.sync_legacy_state_file(out);assert out.read_bytes()==expected and not stream._snapshot_stream_degraded
        print("ACTUAL_QUEUE_HOOK_BYTE_PARITY_PASS")
        assert stream.enqueue_request("synthetic-second","chatgpt","fixture",fp,"task",{})[0]=="ENQUEUED"
        helper.unlink();shutil.copyfile(binary,helper);helper.chmod(0o700)
        stream.sync_legacy_state_file(out)
        assert stream._snapshot_stream_degraded and out.read_bytes()==expected
        assert stream.enqueue_request("synthetic-second","chatgpt","fixture",fp,"task",{})[0]=="DUPLICATE"
        assert stream.enqueue_request("synthetic-second","chatgpt","fixture","f"*64,"task",{})[0]=="REJECTED"
        # Explicit legacy-mode queue is a separate operator-selected fallback,
        # not invoked automatically after an ambiguous helper result.
        legacy.sync_legacy_state_file(out);assert len(json.loads(out.read_bytes()))==2
        print("HOOK_CHANGED_IDENTITY_DEGRADED_NO_FALLBACK_DEDUPE_PASS")
        # Exact live SQLite WAL read-snapshot contract: keep writer and
        # sidecars open, qualify without touching any real queue.
        d4=pathlib.Path(tmp)/"wal";d4.mkdir(mode=0o700)
        db4=d4/"bridge_queue.db";out4=d4/"requests.json";h4=d4/"bridge-snapshot-stream"
        q4=BridgeQueue(db4)
        assert q4.enqueue_request("fixture-committed","chatgpt","fixture",fp,"task",{})[0]=="ENQUEUED"
        shutil.copyfile(binary,h4);h4.chmod(0o700)
        q4s=BridgeQueue(db4,snapshot_stream_sha256=hashlib.sha256(h4.read_bytes()).hexdigest())
        w4=sqlite3.connect(db4)
        try:
            assert w4.execute("PRAGMA journal_mode=WAL").fetchone()[0]=="wal"
            w4.execute("BEGIN IMMEDIATE")
            w4.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,enqueued_at) VALUES(?,?,?,?,?,?,?,?)",("fixture-uncommitted","chatgpt","fixture",fp,"task","{}","QUEUED",0))
            assert (d4/"bridge_queue.db-wal").exists() and (d4/"bridge_queue.db-shm").exists()
            q4s.sync_legacy_state_file(out4)
            assert not q4s._snapshot_stream_degraded
            before4=out4.read_bytes()
            assert set(json.loads(before4))=={"fixture-committed"}
            w4.commit()
            q4s.sync_legacy_state_file(out4)
            assert set(json.loads(out4.read_bytes()))=={"fixture-committed","fixture-uncommitted"}
            assert not q4s._snapshot_stream_degraded
            after4=out4.read_bytes()
            # Another snapshot writer holds lock: reject before publication.
            with (d4/".requests-stream.lock").open("r+") as lock:
                fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                q4s.sync_legacy_state_file(out4)
                assert q4s._snapshot_stream_degraded and out4.read_bytes()==after4
            q4s.sync_legacy_state_file(out4)
            assert not q4s._snapshot_stream_degraded and out4.read_bytes()==after4
            print("REAL_WAL_DESCRIPTOR_COMMIT_BOUNDARY_LOCK_PASS")
        finally:w4.close()

if __name__=="__main__":
    if sys.argv[1]=="baseline":baseline(pathlib.Path(sys.argv[2]))
    else:run(pathlib.Path(sys.argv[1]).resolve())
