"""Sculta v0.5.1 host-side session pool. Only call after existing host authorization."""
import fcntl, hashlib, json, os, pathlib, re, select, shutil, sqlite3, struct, subprocess, time, threading
BIN='/root/.local/opt/sculta/v0.5.1/sculta-mcp'
ROOT=pathlib.Path('/root/projects/sculta-models')
NAMES={'sculta_eval':'eval','sculta_inspect':'inspect','sculta_tx':'tx','sculta_export':'export'}
NAME=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')
MAX=1024*1024

class Session:
    def __init__(self,root):
        limit=shutil.which('prlimit')
        if not limit: raise RuntimeError('resource limiter unavailable')
        self.p=subprocess.Popen([limit,'--as=536870912','--fsize=67108864','--cpu=120','--nofile=64','--',BIN,'--root',str(root)],cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        self.buf=b'';self.n=0;self.last=time.monotonic()
        try:self.rpc('initialize',{})
        except BaseException:self.close();raise
    def rpc(self,method,params):
        self.n+=1; self.last=time.monotonic()
        data=json.dumps(dict(jsonrpc='2.0',id=self.n,method=method,params=params),separators=(',',':')).encode()+b'\n'
        if len(data)>65536:raise ValueError('request too large')
        end=time.monotonic()+15
        # Bound writes as well as reads; no shell or untrusted command arguments.
        fd=self.p.stdin.fileno();os.set_blocking(fd,False)
        while data:
            left=end-time.monotonic()
            if left<=0 or not select.select([],[fd],[],max(0,left))[1]:raise TimeoutError('Sculta write')
            try:data=data[os.write(fd,data):]
            except BlockingIOError:continue
        while b'\n' not in self.buf:
            left=end-time.monotonic()
            if left<=0 or not select.select([self.p.stdout],[],[],max(0,left))[0]:raise TimeoutError('Sculta response')
            chunk=os.read(self.p.stdout.fileno(),16384)
            if not chunk:raise RuntimeError('Sculta exited')
            self.buf+=chunk
            if len(self.buf)>MAX:raise ValueError('response too large')
        line,self.buf=self.buf.split(b'\n',1)
        r=json.loads(line)
        if r.get('id')!=self.n or 'error' in r:raise RuntimeError('Sculta protocol error')
        return r['result']
    def close(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:self.p.wait(2)
            except subprocess.TimeoutExpired:self.p.kill();self.p.wait()
        self.p.stdin.close();self.p.stdout.close()

def checked_args(tool,args):
    if not isinstance(args,dict):raise ValueError('invalid arguments')
    a=dict(args)
    if tool=='eval':
        if set(a)-{'code'} or not isinstance(a.get('code'),str) or not 0<len(a['code'].encode())<=32768:raise ValueError('bounded code required')
        # Recovery replays only in-memory modeling operations, never file I/O.
        if re.search(r'\b(?:load|import|export|read|write|open|include|save)\b',a['code'],re.I):raise ValueError('file operations disabled in eval; use scoped export')
        a.update(strict=True,inline=False)
    elif tool=='inspect':
        if set(a)-{'part','lint','topic'}:raise ValueError('invalid inspect arguments')
    elif tool=='tx':
        if set(a)-{'action','tag'} or a.get('action') not in ('checkpoint','rollback','undo','reset'):raise ValueError('invalid transaction')
        if 'tag' in a and (not isinstance(a['tag'],str) or not NAME.fullmatch(a['tag'])):raise ValueError('invalid checkpoint tag')
    elif tool=='export':
        if set(a)-{'path','part','scene','view','mode','size'}:raise ValueError('invalid export arguments')
        p=a.get('path')
        if not isinstance(p,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(?:glb|png)',p):raise ValueError('only project-local GLB/PNG filenames')
        if 'size' in a and (type(a['size']) is not int or not 64<=a['size']<=1024):raise ValueError('preview size outside bound')
        a['inline']=False
    else:raise ValueError('unknown tool')
    return a

def verify_file(path):
    if path.is_symlink() or not path.is_file() or not 12<=path.stat().st_size<=67108864:raise RuntimeError('invalid export file')
    with path.open('rb') as f:head=f.read(24)
    if path.suffix=='.glb':
        magic,ver,size=struct.unpack('<4sII',head[:12])
        if magic!=b'glTF' or ver!=2 or size!=path.stat().st_size:raise RuntimeError('invalid GLB')
    elif head[:8]!=b'\x89PNG\r\n\x1a\n' or head[12:16]!=b'IHDR':raise RuntimeError('invalid PNG')
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(65536),b''):h.update(chunk)
    return {'file':path.name,'bytes':path.stat().st_size,'sha256':h.hexdigest()}

class Pool:
    """Single host owner; serialize mutations; deduplicate with durable operation IDs."""
    def __init__(self,root=ROOT):
        self.root=pathlib.Path(root).resolve(strict=True)
        self.state=self.root/'.adapter-state'
        self.state.mkdir(mode=0o700,exist_ok=True)
        if self.state.is_symlink():raise ValueError('unsafe state path')
        self.lock=open(self.state/'owner.lock','a+b')
        try:fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:self.lock.close();raise
        self.db=sqlite3.connect(self.state/'receipts.db',check_same_thread=False)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS operations(seq INTEGER PRIMARY KEY, project TEXT, op TEXT, fingerprint TEXT, tool TEXT, args TEXT, result TEXT, status TEXT, UNIQUE(project,op))');self.db.commit()
        self.sessions={};self.guard=threading.RLock()
    def close(self):
        with self.guard:
            for s in self.sessions.values():s.close()
            self.sessions.clear();self.db.close();self.lock.close()
    def reap(self):
        with self.guard:
            for k,s in list(self.sessions.items()):
                if s.p.poll() is not None or time.monotonic()-s.last>300:s.close();del self.sessions[k]
    def project(self,key):
        if not isinstance(key,str) or not NAME.fullmatch(key):raise ValueError('invalid project')
        p=self.root/key;p.mkdir(mode=0o700,exist_ok=True)
        if p.is_symlink() or p.resolve()!=p or not p.is_dir():raise ValueError('unsafe project')
        if any(x.is_symlink() for x in p.rglob('*')):raise ValueError('symlink in project')
        return p
    def session(self,key,p):
        self.reap()
        if key not in self.sessions:
            if len(self.sessions)>=2:
                k=min(self.sessions,key=lambda k:self.sessions[k].last);self.sessions.pop(k).close()
            s=Session(p)
            try:
                for tool,args in self.db.execute("SELECT tool,args FROM operations WHERE project=? AND status='OK' AND tool IN ('eval','tx') ORDER BY seq",(key,)):
                    a=json.loads(args);r=s.rpc('tools/call',{'name':tool,'arguments':a})
                    if r.get('isError'):raise RuntimeError('confirmed model recovery failed')
            except BaseException:s.close();raise
            self.sessions[key]=s
        return self.sessions[key]
    def pending_operations(self,project):
        if not isinstance(project,str) or not NAME.fullmatch(project):raise ValueError('invalid project')
        with self.guard:
            return [dict(operation_id=op,tool=tool,fingerprint=fp) for op,tool,fp in self.db.execute(
                "SELECT op,tool,fingerprint FROM operations WHERE project=? AND status='PENDING' ORDER BY seq",(project,))]
    def reconcile_abandoned(self,project,op,fingerprint):
        # Local owner maintenance only; deliberately not exposed through NAMES/RPC.
        # Acknowledges uncertainty, never claims success or replays the operation.
        if not os.isatty(0) or not os.isatty(1) or os.tcgetpgrp(0)!=os.getpgrp():
            raise RuntimeError('foreground owner terminal required')
        if not isinstance(project,str) or not NAME.fullmatch(project) or not isinstance(op,str) or not NAME.fullmatch(op):
            raise ValueError('invalid project or operation')
        with self.guard:
            row=self.db.execute("SELECT fingerprint,tool FROM operations WHERE project=? AND op=? AND status='PENDING'",(project,op)).fetchone()
            if not row or row[0]!=fingerprint:raise ValueError('exact pending identity required')
            if input('Type ABANDON '+project+' '+op+' '+fingerprint+': ')!='ABANDON '+project+' '+op+' '+fingerprint:
                raise RuntimeError('owner confirmation required')
            session=self.sessions.pop(project,None)
            if session:session.close()
            result=json.dumps({'isError':True,'content':[{'type':'text','text':'OWNER_ABANDONED_UNCERTAIN_NO_REPLAY'}]})
            self.db.execute("UPDATE operations SET status='ABANDONED',result=? WHERE project=? AND op=? AND fingerprint=? AND status='PENDING'",(result,project,op,fingerprint))
            self.db.commit()
    def call(self,project,op,name,args):
        # project and op come from the authorized host, not an unauthenticated client.
        if name not in NAMES or not isinstance(op,str) or not NAME.fullmatch(op):raise ValueError('invalid tool or operation ID')
        tool=NAMES[name]; a=checked_args(tool,args)
        encoded=json.dumps(a,sort_keys=True,separators=(',',':'))
        fp=hashlib.sha256((tool+'\0'+encoded).encode()).hexdigest()
        with self.guard:
            p=self.project(project)
            row=self.db.execute('SELECT fingerprint,status,result FROM operations WHERE project=? AND op=?',(project,op)).fetchone()
            if row:
                if row[0]!=fp:raise ValueError('operation ID conflict')
                if row[1]=='PENDING':raise RuntimeError('uncertain operation; not replayed')
                return {'recovered':True,'result':json.loads(row[2])}
            if self.db.execute("SELECT 1 FROM operations WHERE project=? AND status='PENDING'",(project,)).fetchone():raise RuntimeError('project has uncertain operation; reconcile before mutation')
            # Refuse silent overwrite, including preexisting exports.
            if tool=='export' and (p/a['path']).exists():raise ValueError('export already exists')
            if tool in ('eval','tx') and self.db.execute("SELECT count(*) FROM operations WHERE project=? AND status='OK' AND tool IN ('eval','tx')",(project,)).fetchone()[0]>=256:raise RuntimeError('model history limit; use a new project')
            s=self.session(project,p)
            # Match Session.rpc's exact UTF-8 wire encoding before durable PENDING.
            candidate=json.dumps(dict(jsonrpc='2.0',id=s.n+1,method='tools/call',
                params={'name':tool,'arguments':a}),separators=(',',':')).encode()+b'\n'
            if len(candidate)>65536:raise ValueError('encoded RPC too large before admission')
            self.db.execute("INSERT INTO operations(project,op,fingerprint,tool,args,status) VALUES(?,?,?,?,?,'PENDING')",(project,op,fp,tool,encoded));self.db.commit()
            try:
                result=s.rpc('tools/call',{'name':tool,'arguments':a})
                if tool=='export' and not result.get('isError'):result['artifact']=verify_file(p/a['path'])
                data=json.dumps(result,separators=(',',':'))
                if len(data.encode())>MAX:raise ValueError('receipt too large')
                self.db.execute('UPDATE operations SET status=?,result=? WHERE project=? AND op=?',('ERROR' if result.get('isError') else 'OK',data,project,op));self.db.commit()
                return {'recovered':False,'result':result}
            except BaseException:
                self.sessions.pop(project).close()
                raise
