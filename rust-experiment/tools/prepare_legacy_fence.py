#!/usr/bin/env python3
"""Local additive patch planner/applier. Never stops/starts a service.
plan writes private copies only. apply requires stopped managed service,
drained queue, exact reviewed plan digest, both incumbent lock inodes, and
absence of captured/known legacy process identities. Keep persistent marker
on every partial failure; never auto-restore or remove it.
"""
import ast, fcntl, hashlib, json, os, sqlite3, stat, subprocess, sys
from pathlib import Path

ROOT = Path("/root/projects/eclipse-chat-bridge")
STATE = Path("/root/.local/state/eclipse-chat-bridge")
SV = Path("/data/data/com.termux/files/usr/bin/sv")
SERVICE = Path("/data/data/com.termux/files/usr/var/service/eclipse-bridge")
NAMES = ("watch.py", "bridge_supervisor.py")
HELPER = "bridge_restart_fence.py"
FENCE = "legacy-launch.lock"
HOLD = "legacy-restart.hold"
HOLD_DATA = b"RUST_OWNS_LEGACY_LAUNCH_V1\n"
QUEUE_BASE_BLOB="7cc91c03879c9645c472c7ba66317b3ee2bf1930"
QUEUE_NEW_BLOB="1f2c137a88b3788e37867b81e6a47219bcd8e764"
GUARD_NEW_BLOB="4c886754d861650032917e6daace9965d7c475f0"
FALLBACK_GUARD="bridge_rollback_guard.py"
HELPER_SHA="89d277976697b9a04adb7be6a12aa41a057269549f98fa753cb1c64b96521d18"
INSERT = b'    from pathlib import Path as _BridgeFencePath; import hashlib as _BridgeFenceHash; _bridge_fence_data = _BridgeFencePath(__file__).resolve().with_name("bridge_restart_fence.py").read_bytes(); _bridge_fence_ns = {}; (_BridgeFenceHash.sha256(_bridge_fence_data).hexdigest() == "89d277976697b9a04adb7be6a12aa41a057269549f98fa753cb1c64b96521d18") or (_ for _ in ()).throw(SystemExit("LEGACY_START_FENCED")); exec(compile(_bridge_fence_data, "<bridge-restart-fence>", "exec"), _bridge_fence_ns); _bridge_fence_ns["hold_legacy_launch"]()'
LIMIT = 2 * 1024 * 1024

def sha(data): return hashlib.sha256(data).hexdigest()
def git_blob(data):return hashlib.sha1(("blob "+str(len(data))+"\0").encode()+data).hexdigest()
def absent(p):
    try:p.lstat()
    except FileNotFoundError:return
    raise ValueError("target already exists")
def private_dir(p, exact=True):
    m=p.lstat()
    if p.resolve(strict=True)!=p or not stat.S_ISDIR(m.st_mode) or m.st_uid!=os.getuid() or m.st_mode&0o022 or (exact and stat.S_IMODE(m.st_mode)!=0o700):
        raise ValueError("scope")
def safe_read(p, private=False):
    before=p.lstat()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.getuid() or m.st_nlink!=1 or m.st_mode&0o022 or (private and stat.S_IMODE(m.st_mode)!=0o600) or (m.st_dev,m.st_ino)!=(before.st_dev,before.st_ino):
            raise ValueError("file")
        b=f.read(LIMIT+1)
        if len(b)>LIMIT:raise ValueError("bound")
        return b,m

def patch_bytes(raw):
    original=ast.parse(raw)
    funcs=[x for x in original.body if isinstance(x,ast.FunctionDef) and x.name=="main"]
    if len(funcs)!=1:raise ValueError("main")
    n=funcs[0];lines=raw.splitlines(keepends=True)
    if ast.get_docstring(n,clean=False) is not None:raise ValueError("main docstring needs local review")
    if n.lineno<1 or not lines[n.lineno-1].rstrip(b"\r\n").endswith(b":") or n.decorator_list:raise ValueError("header")
    if INSERT in raw:raise ValueError("already patched")
    newline=b"\r\n" if lines[n.lineno-1].endswith(b"\r\n") else b"\n"
    lines.insert(n.lineno,INSERT+newline);patched=b"".join(lines)
    altered=ast.parse(patched)
    main=[x for x in altered.body if isinstance(x,ast.FunctionDef) and x.name=="main"][0]
    added=len(ast.parse(INSERT.lstrip()).body)
    if added<1:raise ValueError("patch")
    del main.body[:added]
    if ast.dump(original,include_attributes=False)!=ast.dump(altered,include_attributes=False):raise ValueError("unexpected semantic delta")
    return patched

def new_file(p,data,mode=0o600):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)
def plan(stage,helper,candidate_queue,candidate_guard):
    private_dir(ROOT,False);private_dir(stage.parent)
    if not stage.is_absolute() or not stage.name.startswith("rust-stage-fence-") or stage.exists() or stage.is_symlink():raise ValueError("scope")
    source,_=safe_read(helper)
    ast.parse(source)
    if sha(source)!=HELPER_SHA:raise ValueError("helper content mismatch")
    old_queue,qm=safe_read(ROOT/"bridge_queue.py")
    new_queue,_=safe_read(candidate_queue)
    guard,_=safe_read(candidate_guard)
    absent(ROOT/FALLBACK_GUARD)
    if git_blob(old_queue)!=QUEUE_BASE_BLOB or git_blob(new_queue)!=QUEUE_NEW_BLOB or git_blob(guard)!=GUARD_NEW_BLOB:raise ValueError("fallback source drift")
    ast.parse(new_queue);ast.parse(guard)
    stage.mkdir(mode=0o700)
    review={"schema_version":1,"files":{},"helper_sha256":sha(source),"rollback_guard_sha256":sha(guard)}
    for name in NAMES:
        original,m=safe_read(ROOT/name);patched=patch_bytes(original)
        new_file(stage/(name+".original"),original);new_file(stage/(name+".patched"),patched)
        review["files"][name]={"original_sha256":sha(original),"patched_sha256":sha(patched),"mode":stat.S_IMODE(m.st_mode)}
    new_file(stage/HELPER,source)
    new_file(stage/"bridge_queue.py.original",old_queue);new_file(stage/"bridge_queue.py.patched",new_queue);new_file(stage/FALLBACK_GUARD,guard)
    review["files"]["bridge_queue.py"]={"original_sha256":sha(old_queue),"patched_sha256":sha(new_queue),"mode":stat.S_IMODE(qm.st_mode)}
    for n in ("bridge.py","bin/eclipse-bridge","bin/BRIDGE-managed"):
        b,_=safe_read(ROOT/n);review["files"][n]={"original_sha256":sha(b)}
    data=json.dumps(review,sort_keys=True,separators=(",",":")).encode()
    new_file(stage/"plan.json",data);sync_dir(stage);sync_dir(stage.parent)
    print(json.dumps({"prepared":True,"plan_sha256":sha(data),"source_files_modified":0}))

def existing_lock(name):
    p=STATE/name;before=p.lstat()
    fd=os.open(p,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        m=os.fstat(fd)
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.getuid() or m.st_nlink!=1 or m.st_mode&0o022 or (m.st_dev,m.st_ino)!=(before.st_dev,before.st_ino):
            raise ValueError("lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
    except Exception:
        os.close(fd);raise

def process_absent(capture):
    # Capture file created by native capture_production before stop. Never
    # print argv or inspect process environments. Unknown same-owner process
    # data fails closed. Root's actual release verifier independently rescans.
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if sha(boot.encode())!=capture["boot_sha256"]:raise ValueError("boot")
    ids={(x["pid"],x["start_ticks"]) for x in [capture["watcher"],capture["supervisor"],*capture["descendants"]]}
    if len(ids)<2 or len(ids)>4096:raise ValueError("capture")
    own=Path("/proc/self").stat().st_uid
    entries=list(Path("/proc").iterdir())
    if len(entries)>4096:raise ValueError("process bound")
    for p in entries:
        if not p.name.isdigit():continue
        try:
            if p.stat().st_uid!=own:continue
            raw=(p/"stat").read_text()[:65536]
            fields=raw.rsplit(")",1)[1].split()
            if fields[0] in ("Z","X"):continue
            if (int(p.name),int(fields[19])) in ids:raise ValueError("active")
            with (p/"cmdline").open("rb") as f:cmd=f.read(65537)
            if not cmd or len(cmd)>65536:raise ValueError("unknown process")
            for n in ("watch.py","bridge_supervisor.py","bin/eclipse-bridge","bin/BRIDGE-managed"):
                # Current cutover scripts must not contain a legacy source argv.
                if os.fsencode(ROOT/n) in cmd or os.fsencode(n) in cmd.split(b"\0"):raise ValueError("active")
        except FileNotFoundError:continue

def stopped_and_drained(capture):
    # sv status only: no service action. Caller must first explicitly stop and
    # disable old managed restart. If this fixed read-only probe is unavailable,
    # refuse rather than infer down from an empty process list.
    r=subprocess.run([str(SV),"status",str(SERVICE)],capture_output=True,timeout=3,check=False)
    if r.returncode!=0 or not r.stdout.startswith(b"down:") or len(r.stdout)>1024:raise ValueError("service not observed down")
    process_absent(capture)
    src=STATE/"bridge_queue.db"
    if src.is_symlink() or not src.is_file():raise ValueError("queue")
    with sqlite3.connect(src.as_uri()+"?mode=ro",uri=True,timeout=1) as c:
        c.execute("PRAGMA query_only=ON")
        count=c.execute("SELECT count(*) FROM queue WHERE upper(status) IN ('QUEUED','RUNNING','WAITING_AUTH')").fetchone()[0]
        if count!=0:raise ValueError("active queue")

def replace_exact(path,expected,new,mode):
    old,m=safe_read(path)
    if sha(old)!=expected:raise ValueError("source drift")
    tmp=path.with_name("."+path.name+".rust-fence-new")
    new_file(tmp,new,mode)
    os.chmod(tmp,mode)
    # Recheck before atomic replacement; local owner must exclude other edits.
    current,now=safe_read(path)
    if sha(current)!=expected or (now.st_dev,now.st_ino)!=(m.st_dev,m.st_ino):raise ValueError("source drift")
    os.replace(tmp,path);sync_dir(path.parent)

def apply(stage,digest,capture_path):
    private_dir(stage);private_dir(ROOT,False);private_dir(STATE)
    raw,_=safe_read(stage/"plan.json",True)
    if sha(raw)!=digest:raise ValueError("review digest")
    review=json.loads(raw)
    if set(review)!= {"schema_version","files","helper_sha256","rollback_guard_sha256"} or review["schema_version"]!=1:raise ValueError("schema")
    if set(review["files"])!=set(NAMES)|{"bridge.py","bin/eclipse-bridge","bin/BRIDGE-managed","bridge_queue.py"}:raise ValueError("schema")
    cap_raw,_=safe_read(capture_path,True);capture=json.loads(cap_raw)
    # Review original bytes before any state change.
    for name,row in review["files"].items():
        current,_=safe_read(ROOT/name)
        if sha(current)!=row["original_sha256"]:raise ValueError("source drift")
    helper,_=safe_read(stage/HELPER,True)
    if sha(helper)!=review["helper_sha256"]:raise ValueError("helper drift")
    absent(ROOT/FALLBACK_GUARD)
    old_queue,_=safe_read(ROOT/"bridge_queue.py")
    staged_old,_=safe_read(stage/"bridge_queue.py.original",True)
    staged_queue,_=safe_read(stage/"bridge_queue.py.patched",True)
    staged_guard,_=safe_read(stage/FALLBACK_GUARD,True)
    if git_blob(old_queue)!=QUEUE_BASE_BLOB or old_queue!=staged_old or git_blob(staged_queue)!=QUEUE_NEW_BLOB or git_blob(staged_guard)!=GUARD_NEW_BLOB or sha(staged_guard)!=review["rollback_guard_sha256"] or sha(staged_queue)!=review["files"]["bridge_queue.py"]["patched_sha256"]:raise ValueError("fallback drift")
    for name in NAMES:
        original,_=safe_read(stage/(name+".original"),True);patched,_=safe_read(stage/(name+".patched"),True)
        if sha(original)!=review["files"][name]["original_sha256"] or sha(patched)!=review["files"][name]["patched_sha256"] or patched!=patch_bytes(original):raise ValueError("patch drift")
    a=existing_lock("supervisor.lock")
    try:
        b=existing_lock("watch.lock")
        try:
            stopped_and_drained(capture)
            # Marker persistent on every partial failure. No automatic remove.
            new_file(STATE/HOLD,HOLD_DATA);new_file(STATE/FENCE,b"");sync_dir(STATE)
            new_file(ROOT/HELPER,helper)
            new_file(ROOT/FALLBACK_GUARD,staged_guard)
            row=review["files"]["bridge_queue.py"]
            replace_exact(ROOT/"bridge_queue.py",row["original_sha256"],staged_queue,row["mode"])
            for name in NAMES:
                patched,_=safe_read(stage/(name+".patched"),True)
                row=review["files"][name]
                replace_exact(ROOT/name,row["original_sha256"],patched,row["mode"])
            sync_dir(ROOT);stopped_and_drained(capture)
            print(json.dumps({"applied":True,"persistent_hold":True,"legacy_service_not_started":True}))
        finally:os.close(b)
    finally:os.close(a)
def make_manifest(stage,digest,capture_path,history_path,destination):
    private_dir(stage);private_dir(ROOT,False);private_dir(STATE);private_dir(destination.parent)
    raw,_=safe_read(stage/"plan.json",True)
    if sha(raw)!=digest:raise ValueError("review digest")
    review=json.loads(raw)
    cap_raw,_=safe_read(capture_path,True);capture=json.loads(cap_raw)
    stopped_and_drained(capture)
    source={}
    for name,row in review["files"].items():
        data,_=safe_read(ROOT/name)
        expected=row.get("patched_sha256",row["original_sha256"])
        if sha(data)!=expected:raise ValueError("installed source drift")
        source[name]=sha(data)
    helper,_=safe_read(ROOT/HELPER)
    if sha(helper)!=review["helper_sha256"]:raise ValueError("helper drift")
    source[HELPER]=sha(helper)
    guard,_=safe_read(ROOT/FALLBACK_GUARD)
    if sha(guard)!=review["rollback_guard_sha256"] or git_blob(guard)!=GUARD_NEW_BLOB:raise ValueError("guard drift")
    installed_queue,_=safe_read(ROOT/"bridge_queue.py")
    if git_blob(installed_queue)!=QUEUE_NEW_BLOB:raise ValueError("fallback drift")
    source[FALLBACK_GUARD]=sha(guard)
    marker,hm=safe_read(STATE/HOLD,True)
    _,fm=safe_read(STATE/FENCE,True)
    if marker!=HOLD_DATA:raise ValueError("hold missing")
    private_dir(history_path.parent)
    if history_path.name!="history-rehearsal.sqlite" or history_path.resolve(strict=True)!=history_path:raise ValueError("history path")
    for suffix in ("-wal","-shm","-journal"):
        if Path(str(history_path)+suffix).exists() or Path(str(history_path)+suffix).is_symlink():raise ValueError("history overlay")
    h=hashlib.sha256();fd=os.open(history_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.getuid() or m.st_nlink!=1 or stat.S_IMODE(m.st_mode)!=0o600 or m.st_size>256*1024*1024:raise ValueError("history file")
        for chunk in iter(lambda:f.read(65536),b""):h.update(chunk)
    with sqlite3.connect(history_path.as_uri()+"?mode=ro",uri=True,timeout=1) as db:
        db.execute("PRAGMA query_only=ON")
        if db.execute("PRAGMA application_id").fetchone()[0]!=0x52424841 or db.execute("PRAGMA user_version").fetchone()[0]!=1:raise ValueError("history schema")
        if db.execute("SELECT count(*) FROM history_identity WHERE state<>'HOLD'").fetchone()[0]!=0:raise ValueError("history state")
    record={"schema_version":1,"legacy_root":str(ROOT),"state_root":str(STATE),"history_path":str(history_path),
       "history_sha256":h.hexdigest(),"capture":capture,"fence_dev":fm.st_dev,"fence_ino":fm.st_ino,
       "hold_dev":hm.st_dev,"hold_ino":hm.st_ino,"source_sha256":source}
    data=json.dumps(record,sort_keys=True,separators=(",",":")).encode()
    new_file(destination,data);sync_dir(destination.parent)
    print(json.dumps({"manifest_saved":True,"manifest_sha256":sha(data),"history_sha256":h.hexdigest(),"persistent_hold":True}))
def run():
    a=sys.argv[1:]
    if len(a)==5 and a[0]=="plan":plan(Path(a[1]),Path(a[2]),Path(a[3]),Path(a[4]));return
    if len(a)==4 and a[0]=="apply":apply(Path(a[1]),a[2],Path(a[3]));return
    if len(a)==6 and a[0]=="manifest":make_manifest(Path(a[1]),a[2],Path(a[3]),Path(a[4]),Path(a[5]));return
    raise ValueError("usage")
if __name__=="__main__":
    try:run()
    except Exception:print("LEGACY_FENCE_HOLD_REVIEW_REQUIRED",file=sys.stderr);sys.exit(1)
