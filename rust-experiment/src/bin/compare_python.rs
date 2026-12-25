//! Isolated comparison of actual repo components; no network, credentials or live queues.
use eclipse_bridge_rust_experiment::{
    protocol::{self, Protocol}, queue::{Queue, Mode, RetryPolicy, Enqueue},
    read_actions::ReadWorkspace, installed_recipes::OwnerRecipe,
    runtime_profile::{self, ProfileRunner, RuntimeProfile, ReviewedPath, ReviewedTool, Stop},
};
use serde_json::{json,Value};
use std::{env, fs, io::Write, path::{Path,PathBuf}, process::{Command,Stdio},
    os::unix::fs::{DirBuilderExt,OpenOptionsExt}, time::Instant};
const DOC:&str="synthetic-benchmark-document";
const WARM:usize=5;
const CASES:[(&str,usize);4]=[("parse",60),("queue",80),("read_list",100),("git",24)];
// Thin Python function-call adapter; all bridge logic remains the exact checked
// in functions (no Python implementation of any bridge operation). timeit
// supplies warm samples; Rust orchestrates runs and verifies results.
const PY:&str=r#"
import ast, functools, hashlib, itertools, json, os, re, resource, signal, sqlite3, subprocess, sys, time, timeit
from pathlib import Path
from typing import Any, Dict, List
from bridge_queue import BridgeQueue
mode,base,count=sys.argv[1],Path(sys.argv[2]),int(sys.argv[3])
# watch.py imports unavailable live Google Docs modules and contains a production
# entry point. Compile ONLY these unchanged source functions and constants.
tree=ast.parse(Path('watch.py').read_text())
names={'parse_requests','checked_path','execute','run_script'}
constants={'START','END','ID','MAX_OUTPUT','MAX_SCRIPT_BYTES'}
selected=[n for n in tree.body if (isinstance(n,ast.FunctionDef) and n.name in names) or (isinstance(n,ast.Assign) and all(isinstance(t,ast.Name) and t.id in constants for t in n.targets))]
assert sum(isinstance(n,ast.FunctionDef) for n in selected)==4
exec(compile(ast.Module(body=selected,type_ignores=[]),'watch.py','exec'))
ROOT=base/'workspace'
doc=(base/'frames.txt').read_text()
fp=lambda req:hashlib.sha256(json.dumps(req,sort_keys=True).encode()).hexdigest()
seq=itertools.count()
if mode in ('parse','cold'):
    stmt="records=parse_requests(doc); hashes=[fp(x) for x in records]; assert len(records)==128 and hashes[0]==expected_first and hashes[-1]==expected_last"
    expected_first,expected_last=json.loads((base/'fingerprints.json').read_text())
elif mode=='queue':
    q=BridgeQueue(base/'python-queue.sqlite')
    stmt="""i=next(seq)
rid=f'bench-queue-{i:06}'
req={'id':rid,'action':'list_files','path':'data'}
rawfp=fp(req)
assert q.enqueue_request(rid,'chatgpt','synthetic-benchmark-document',rawfp,'list_files',req)[0]=='ENQUEUED'
assert q.enqueue_request(rid,'chatgpt','synthetic-benchmark-document',rawfp,'list_files',req)[0]=='DUPLICATE'
changed=dict(req,path='other')
assert q.enqueue_request(rid,'chatgpt','synthetic-benchmark-document',fp(changed),'list_files',changed)[0]=='REJECTED'
job=q.fetch_next_fifo()
assert job['id']==rid
q.mark_completed(rid,{'status':'completed','result':{'entries':['sample.txt']}})
assert q.get_request(rid)['status']=='COMPLETED'"""
elif mode=='read_list':
    r={'id':'bench-read-fixture','action':'read_file','path':'data/sample.txt','start_line':1,'line_count':120}
    l={'id':'bench-list-fixture','action':'list_files','path':'data'}
    stmt="a=execute(r,base); b=execute(l,base); assert a['total_lines']==150 and a['content'].startswith('1: synthetic line 000') and len(b['entries'])==65 and 'sample.txt' in b['entries']"
elif mode=='git':
    # Exact existing legacy watcher command path; literal harmless Git version
    # is the only fixture script, no new generated commands.
    stmt="""rid=f'bench-git-{next(seq):06}'
r=run_script({'id':rid,'script':'/usr/bin/git --version','timeout_seconds':5},ROOT,base)
assert r['exit_code']==0 and not r['timeout_or_output_limit'] and r['output'].strip()==expected_version"""
    expected_version=(base/'git-version.txt').read_text().strip()
else: raise ValueError(mode)
timer=timeit.Timer(stmt,globals=globals())
if mode=='cold':
    timer.timeit(number=1)
    print('cold-ok')
else:
    timer.timeit(number=5)
    before=resource.getrusage(resource.RUSAGE_SELF)
    child0=resource.getrusage(resource.RUSAGE_CHILDREN)
    durations=timer.repeat(repeat=count,number=1)
    after=resource.getrusage(resource.RUSAGE_SELF)
    child1=resource.getrusage(resource.RUSAGE_CHILDREN)
    print(json.dumps({'language':'python','case':mode,'samples_ns':[round(x*1e9) for x in durations],
        'cpu_self_s':after.ru_utime-before.ru_utime+after.ru_stime-before.ru_stime,
        'cpu_child_s':child1.ru_utime-child0.ru_utime+child1.ru_stime-child0.ru_stime,
        'peak_self_rss_kib':after.ru_maxrss,'peak_child_rss_kib':child1.ru_maxrss}))
"#;
struct Temp(PathBuf);
impl Temp{
 fn new()->Self{
  let base=env::temp_dir().canonicalize().unwrap().join(format!("eclipse-bench-{}-{}",std::process::id(),runtime_profile::unix_now().unwrap()));
  fs::DirBuilder::new().mode(0o700).create(&base).unwrap();Self(base)
 }
}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn dir(p:&Path){fs::DirBuilder::new().mode(0o700).create(p).unwrap()}
fn file(p:&Path,bytes:&[u8]){let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap();f.write_all(bytes).unwrap()}
fn setup(base:&Path,workspace:&Path){
 if !workspace.exists(){dir(workspace)}
 dir(&workspace.join("data"));
 let content=(0..150).map(|i|format!("synthetic line {i:03}\n")).collect::<String>();
 file(&workspace.join("data/sample.txt"),content.as_bytes());
 for i in 0..64{file(&workspace.join(format!("data/item-{i:02}.txt")),b"synthetic\n")}
 let document=(0..128).map(|i|format!("<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n{{\"id\":\"bench-parser-{i:06}\",\"action\":\"read_file\",\"path\":\"data/sample.txt\",\"start_line\":1,\"line_count\":120}}\n<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>\n")).collect::<String>();
 file(&base.join("frames.txt"),document.as_bytes());
 let req=protocol::parse_document(&document).unwrap();
 assert_eq!(req.len(),128);
 file(&base.join("fingerprints.json"),json!([req[0].fingerprint,req[127].fingerprint]).to_string().as_bytes());
 let out=Command::new("/usr/bin/git").arg("--version").env_clear().env("PATH","/usr/bin:/bin").output().unwrap();
 assert!(out.status.success());file(&base.join("git-version.txt"),&out.stdout);
}
fn request(id:&str, path:&str, action:&str)->protocol::Request{
 protocol::parse_request(Protocol::Chatgpt,&json!({"id":id,"action":action,"path":path}).to_string()).unwrap()
}
fn usage(which:i32)->(f64,i64){
 let mut r:libc::rusage=unsafe{std::mem::zeroed()};assert_eq!(unsafe{libc::getrusage(which,&mut r)},0);
 (r.ru_utime.tv_sec as f64+r.ru_stime.tv_sec as f64+(r.ru_utime.tv_usec+r.ru_stime.tv_usec) as f64/1e6,r.ru_maxrss as i64)
}
fn sample<F:FnMut()>(case:&str,n:usize,mut f:F){
 for _ in 0..WARM{f()}
 let s=usage(libc::RUSAGE_SELF);let c=usage(libc::RUSAGE_CHILDREN);
 let mut samples=Vec::with_capacity(n);
 for _ in 0..n{let now=Instant::now();f();samples.push(now.elapsed().as_nanos() as u64)}
 let e=usage(libc::RUSAGE_SELF);let d=usage(libc::RUSAGE_CHILDREN);
 println!("{}",json!({"language":"rust","case":case,"samples_ns":samples,"cpu_self_s":e.0-s.0,"cpu_child_s":d.0-c.0,"peak_self_rss_kib":e.1,"peak_child_rss_kib":d.1}));
}
fn rust_child(case:&str,base:&Path,n:usize){
 let doc=fs::read_to_string(base.join("frames.txt")).unwrap();
 let expected:Vec<String>=serde_json::from_slice(&fs::read(base.join("fingerprints.json")).unwrap()).unwrap();
 match case{
  "parse"|"cold"=>{
   let work=||{let r=protocol::parse_document(&doc).unwrap();assert_eq!(r.len(),128);assert_eq!(r[0].fingerprint,expected[0]);assert_eq!(r[127].fingerprint,expected[1]);std::hint::black_box(r);};
   if case=="cold"{work();println!("cold-ok")}else{sample(case,n,work)}
  },
  "queue"=>{
   let mut q=Queue::create(&base.join("rust-queue.sqlite")).unwrap();let mut i=0usize;
   sample(case,n,||{
    let rid=format!("bench-queue-{i:06}");i+=1;
    let r=request(&rid,"data","list_files");let raw=r.payload.to_string();
    assert_eq!(q.enqueue(&rid,&r.fingerprint,&raw,0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).unwrap(),Enqueue::Inserted);
    assert_eq!(q.enqueue(&rid,&r.fingerprint,&raw,0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).unwrap(),Enqueue::Duplicate);
    let changed=request(&rid,"other","list_files");
    assert_eq!(q.enqueue(&rid,&changed.fingerprint,&changed.payload.to_string(),0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).unwrap(),Enqueue::FingerprintConflict);
    let now=runtime_profile::unix_now().unwrap() as i64;
    let job=q.claim(Mode::LegacyFifo,"bench-worker",now,60).unwrap().unwrap();assert_eq!(job.id,rid);
    assert!(q.finish(&job,now,true,r#"{"status":"completed","result":{"entries":["sample.txt"]}}"#).unwrap());
    assert_eq!(q.status(&rid).unwrap().as_deref(),Some("COMPLETED"))
   });assert!(q.claim(Mode::LegacyFifo,"bench-worker",runtime_profile::unix_now().unwrap() as i64,60).unwrap().is_none())
  },
  "read_list"=>{
   let ws=ReadWorkspace::open(&base.join("rust-read")).unwrap();
   let r=protocol::parse_request(Protocol::Chatgpt,r#"{"id":"bench-read-fixture","action":"read_file","path":"data/sample.txt","start_line":1,"line_count":120}"#).unwrap();
   let l=request("bench-list-fixture","data","list_files");
   sample(case,n,||{let a=ws.execute(&r).unwrap();let b=ws.execute(&l).unwrap();
    assert_eq!(a["total_lines"],150);assert!(a["content"].as_str().unwrap().starts_with("1: synthetic line 000"));
    assert_eq!(b["entries"].as_array().unwrap().len(),65);
    assert!(b["entries"].as_array().unwrap().contains(&json!("sample.txt")));});
  },
  "git"=>{
   let review=|p:&Path|ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()};
   let git=Path::new("/usr/bin/git");let profile=RuntimeProfile::review_local("benchmark-git-profile",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
   let mut runner=ProfileRunner::create(&base.join("rust-runtime-benchmark"),DOC,profile).unwrap();
   let recipe_path=base.join("benchmark-recipe.json");
   file(&recipe_path,json!({"schema_version":1,"recipe_id":"benchmark-git-version","profile_digest":runner.profile_digest(),"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}).to_string().as_bytes());
   let recipe=OwnerRecipe::load_private(&recipe_path).unwrap();
   let expected=fs::read_to_string(base.join("git-version.txt")).unwrap();
   let mut i=0usize;
   sample(case,n,||{
    let id=format!("bench-git-{i:06}");let grant=format!("bench-grant-{i:06}");i+=1;
    let s=recipe.selector(&id).unwrap();
    recipe.approve_local(&mut runner,&grant,&s,runtime_profile::unix_now().unwrap()+60).unwrap();
    let receipt=recipe.execute_local(&mut runner,DOC,&s).unwrap();
    assert_eq!(receipt.stop,Stop::Completed);assert_eq!(receipt.exit_code,Some(0));assert_eq!(receipt.stdout.trim(),expected.trim());
   })
  },_=>panic!("unexpected case"),
 }
}
fn child(lang:&str,case:&str,base:&Path,n:usize)->Command{
 let mut cmd=if lang=="rust"{let mut c=Command::new(env::current_exe().unwrap());c.arg("child");c}
  else{let mut c=Command::new("/usr/bin/python3");c.args(["-B","-c",PY]);c};
 cmd.arg(case).arg(base).arg(n.to_string()).env_clear().env("PATH","/usr/bin:/bin").env("HOME",base).env("LC_ALL","C.UTF-8").stdin(Stdio::null());
 cmd
}
fn run_cmd(cmd:&mut Command)->String{let out=cmd.output().unwrap();
 assert!(out.status.success(),"child failed {:?}: {}",out.status,String::from_utf8_lossy(&out.stderr));
 assert!(out.stdout.len()<1_000_000);
 String::from_utf8(out.stdout).unwrap()
}
fn summary(mut row:Value)->Value{
 let mut ns:Vec<u64>=row["samples_ns"].as_array().unwrap().iter().map(|v|v.as_u64().unwrap()).collect();
 ns.sort_unstable();let n=ns.len();let p50=if n%2==0{(ns[n/2-1] as f64+ns[n/2] as f64)/2.0}else{ns[n/2] as f64};
 let p95=ns[((n*95+99)/100).saturating_sub(1)] as f64;
 row["n"]=json!(n);row["median_ms"]=json!(p50/1e6);row["p95_ms"]=json!(p95/1e6);
 row["min_ms"]=json!(ns[0] as f64/1e6);row["max_ms"]=json!(ns[n-1] as f64/1e6);
 println!("BENCH_SUMMARY {}",json!({"language":row["language"],"case":row["case"],"n":n,"median_ms":row["median_ms"],"p95_ms":row["p95_ms"],"cpu_self_s":row["cpu_self_s"],"cpu_child_s":row["cpu_child_s"],"peak_self_rss_kib":row["peak_self_rss_kib"],"peak_child_rss_kib":row["peak_child_rss_kib"]}));
 row
}
fn main(){
 let args:Vec<String>=env::args().skip(1).collect();
 if args.first().is_some_and(|x|x=="child"){assert_eq!(args.len(),4);rust_child(&args[1],Path::new(&args[2]),args[3].parse().unwrap());return}
 assert!(args.is_empty(),"isolated benchmark accepts no paths");
 assert!(Path::new("watch.py").is_file()&&Path::new("bridge_queue.py").is_file());
 let t=Temp::new();let mut rows=Vec::new();
 for (index,(case,n)) in CASES.iter().enumerate(){
  let base=t.0.join(case);dir(&base);
  let workspace=base.join("workspace");setup(&base,&workspace);
  if *case=="read_list"{
   let ws=ReadWorkspace::create(&base.join("rust-read")).unwrap();drop(ws);
   // Use the identical synthetic file tree, moved only before either benchmark.
   fs::rename(base.join("rust-read/workspace"),base.join("empty-workspace")).unwrap();
   fs::DirBuilder::new().mode(0o700).create(base.join("rust-read/workspace")).unwrap();
   let dest=base.join("rust-read/workspace/data");dir(&dest);
   for e in fs::read_dir(workspace.join("data")).unwrap(){let p=e.unwrap().path();file(&dest.join(p.file_name().unwrap()),&fs::read(p).unwrap())}
  }
  let order=if index%2==0{["python","rust"]}else{["rust","python"]};
  for lang in order{let raw=run_cmd(&mut child(lang,case,&base,*n));let row:Value=serde_json::from_str(raw.trim()).unwrap();rows.push(summary(row));}
 }
 // Cold process launch + first 128-frame parse, including adapter initialization.
 let base=t.0.join("cold");dir(&base);setup(&base,&base.join("workspace"));
 let mut rust=Vec::new();let mut python=Vec::new();
 for i in 0..12{
  let order=if i%2==0{["python","rust"]}else{["rust","python"]};
  for lang in order{let now=Instant::now();let out=run_cmd(&mut child(lang,"cold",&base,1));assert_eq!(out.trim(),"cold-ok");let ns=now.elapsed().as_nanos() as u64;if lang=="rust"{rust.push(ns)}else{python.push(ns)}}
 }
 rows.push(summary(json!({"language":"rust","case":"cold_process_parse","samples_ns":rust})));
 rows.push(summary(json!({"language":"python","case":"cold_process_parse","samples_ns":python})));
 println!("BENCH_RAW {}",serde_json::to_string(&rows).unwrap());
}
