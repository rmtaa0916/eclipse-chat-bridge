use serde_json::{json, Value};
use std::{collections::{BTreeMap,BTreeSet,VecDeque}, env, fs, io::{self,Read}, os::{fd::{FromRawFd,IntoRawFd},unix::{fs::PermissionsExt,net::UnixStream,process::CommandExt}}, path::{Path,PathBuf}, process::{Command,Stdio}, sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}, thread, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};

const PHASES: [&str;4]=["dev","merge","production","post-deploy"];
const RISKS: [&str;4]=["low","medium","high","critical"];
const MAX_LOG:usize=256*1024;
static CANCEL:AtomicBool=AtomicBool::new(false);
extern "C" fn cancel(_:libc::c_int){ CANCEL.store(true,Ordering::Relaxed); }
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
fn string<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().ok_or_else(||format!("missing string: {k}"))}
fn strings(v:&Value)->Result<Vec<String>,String>{v.as_array().ok_or("expected array".to_owned())?.iter().map(|x|x.as_str().map(str::to_owned).ok_or("expected string".to_owned())).collect()}
fn opts(v:&Value,k:&str)->Vec<String>{if v.get(k).is_none(){vec![]}else{strings(&v[k]).expect("invalid policy array")}}
fn req(c:&Value)->bool{c["required"].as_bool().unwrap_or(true)}
fn glob(p:&str,s:&str)->bool{
    // Policy only uses '*' and '?'; both include path separators as in fnmatchcase.
    let a:Vec<char>=p.chars().collect();let b:Vec<char>=s.chars().collect();
    let mut row=vec![false;b.len()+1];row[0]=true;
    for c in a{let mut next=vec![false;b.len()+1];if c=='*'{next[0]=row[0];}
        for j in 1..=b.len(){next[j]=if c=='*'{row[j]||next[j-1]}else{row[j-1]&&(c=='?'||c==b[j-1])};} row=next;}
    row[b.len()]
}
fn validate(p:&Value)->Result<(),String>{
    let checks=p["checks"].as_array().ok_or("missing checks")?;
    let components=p["components"].as_object().ok_or("missing components")?;
    let mut ids=BTreeSet::new();
    for c in checks{
        let id=string(c,"id")?;
        if id.is_empty()||!id.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'-'||x==b'_')||!ids.insert(id.to_owned()){return Err(format!("invalid or duplicate check id: {id}"))}
        if strings(&c["argv"])?.is_empty(){return Err(format!("empty argv: {id}"))}
        let phases=strings(&c["phases"])?;
        if phases.is_empty()||phases.iter().any(|x|!PHASES.contains(&x.as_str())){return Err(format!("invalid phases: {id}"))}
        string(c,"kind")?;
    }
    let known=|x:&str|ids.contains(x);
    for (id,c) in components{
        if !RISKS.contains(&string(c,"risk")?){return Err(format!("invalid risk {id}"))}
        for pat in strings(&c["paths"])?{if pat.contains('['){return Err(format!("unsupported bracket pattern {pat}"))}}
        for k in strings(&c["checks"])?{if !known(&k){return Err(format!("unknown check {k}"))}}
        for d in opts(c,"dependents"){if !components.contains_key(&d){return Err(format!("unknown component {d}"))}}
    }
    for c in checks{for k in opts(c,"supersedes"){if !known(&k){return Err(format!("unknown superseded check {k}"))}}}
    for phase in PHASES{for k in opts(&p["mandatory"],phase){if !known(&k){return Err(format!("unknown mandatory check {k}"))}}}
    Ok(())
}
fn select(p:&Value, paths:Vec<String>, phase:&str, all:bool)->Result<Value,String>{
    validate(p)?;
    let comps=p["components"].as_object().unwrap();
    let checks:BTreeMap<String,Value>=p["checks"].as_array().unwrap().iter().map(|c|(c["id"].as_str().unwrap().to_owned(),c.clone())).collect();
    let paths:BTreeSet<String>=paths.into_iter().collect();
    let mut affected=BTreeSet::new();let mut unknown=Vec::new(); let mut risk=0;
    for path in &paths{
        let mut found=false;
        for (id,c) in comps{if opts(c,"paths").iter().any(|pat|glob(pat,path)){affected.insert(id.clone());found=true;}}
        if !found{unknown.push(path.clone())}
    }
    if all||!unknown.is_empty(){affected.extend(comps.keys().cloned());risk=3;}
    let mut queue:VecDeque<_>=affected.iter().cloned().collect();
    while let Some(id)=queue.pop_front(){let c=&comps[&id];risk=risk.max(RISKS.iter().position(|x|*x==c["risk"].as_str().unwrap()).unwrap());
        for d in opts(c,"dependents"){if affected.insert(d.clone()){queue.push_back(d)}}}
    let mut wanted:BTreeSet<_>=opts(&p["mandatory"],phase).into_iter().collect();
    for id in &affected{wanted.extend(opts(&comps[id],"checks"))}
    if all||!unknown.is_empty(){wanted.extend(checks.keys().cloned())}
    let mut eligible:Vec<Value>=wanted.iter().filter_map(|id|{let c=&checks[id];if opts(c,"phases").iter().any(|s|s==phase){Some(c.clone())}else{None}}).collect();
    let superseded:BTreeSet<_>=eligible.iter().flat_map(|c|opts(c,"supersedes")).collect();
    eligible.retain(|c|!superseded.contains(c["id"].as_str().unwrap()));
    for c in &mut eligible{if c.get("lane").is_none(){c["lane"]=json!("native")} c["environment"]=c["env_by_phase"][phase].as_object().map(|x|json!(x)).unwrap_or(json!({}));}
    let mut blockers=vec![];
    if phase!="dev"&&eligible.is_empty(){blockers.push("No eligible verification checks configured".to_string())}
    if ["merge","production"].contains(&phase)&&risk>=2{
        let required=opts(&p["high_risk_required"],phase);
        if required.is_empty(){blockers.push("High-risk requirements not configured".to_string())}
        for kind in required{if !eligible.iter().any(|c|req(c)&&c["kind"]==kind){blockers.push(format!("Missing required high-risk check kind: {kind}"));}}
    }
    Ok(json!({"phase":phase,"risk":RISKS[risk],"paths":paths,"components":affected,"unknown_paths":unknown,"checks":eligible,"superseded":superseded,"blockers":blockers,"coverage_scope":"all selected checks"}))
}

struct Bounded {first:Vec<u8>,tail:VecDeque<u8>,total:usize,max:usize}
impl Bounded{
    fn new(max:usize)->Self{Self{first:vec![],tail:VecDeque::new(),total:0,max}}
    fn append(&mut self,b:&[u8]){self.total+=b.len();let n=(self.max/2).saturating_sub(self.first.len()).min(b.len());self.first.extend(&b[..n]);for &byte in &b[n..]{self.tail.push_back(byte);if self.tail.len()>self.max/2{self.tail.pop_front();}}}
    fn omitted(&self)->usize{self.total-self.first.len()-self.tail.len()}
    fn output(&self)->String{let mut o=self.first.clone();if self.omitted()>0{o.extend(format!("\n... {} output bytes omitted ...\n",self.omitted()).as_bytes())}o.extend(self.tail.iter().copied());String::from_utf8_lossy(&o).into_owned()}
}
fn cap(argv:&[String], cwd:&Path, timeout:u64, limit:usize, memory:u64, extra:&Value)->Value{
    let start=Instant::now();let mut retry=0;let mut buf=Bounded::new(limit);
    let error=|msg:String,status:&str,retries:i32|json!({"status":status,"code":null,"retries":retries,"bytes":0,"error":msg,"output":"","cpu_seconds":0.0,"peak_child_rss_kib":0,"truncated":false});
    if argv.is_empty()||timeout==0{return error("invalid command or timeout".into(),"error",0)}
    let (mut pipe, writer)=match UnixStream::pair(){Ok(p)=>p,Err(e)=>return error(e.to_string(),"error",0)};
    if let Err(e)=pipe.set_nonblocking(true){return error(e.to_string(),"error",0)}
    let mut command=Command::new(&argv[0]);command.args(&argv[1..]).current_dir(cwd).env_clear().stdin(Stdio::null());
    const SAFE:&[&str]=&["PATH","HOME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TMP","TEMP","TERM","NO_COLOR","CI","CARGO_HOME","CARGO_TARGET_DIR","CARGO_NET_OFFLINE","CARGO_INCREMENTAL","CARGO_PROFILE_DEV_DEBUG","RUSTUP_HOME","RUSTUP_TOOLCHAIN"];
    for key in SAFE{if let Some(v)=env::var_os(key){command.env(key,v);}}
    if let Some(extra)=extra.as_object(){for(k,v)in extra{if !["PROPTEST_CASES","LOOM_MAX_PREEMPTIONS","FUZZ_SECONDS"].contains(&k.as_str()){return error(format!("unreviewed verification environment variable: {k}"),"error",0)}
        let val=if let Some(s)=v.as_str(){s.to_owned()}else{v.to_string()};command.env(k,val);}}
    command.env("CARGO_BUILD_JOBS","2");
    let writer2=match writer.try_clone(){Ok(p)=>p,Err(e)=>return error(e.to_string(),"error",0)};
    command.stdout(unsafe{Stdio::from_raw_fd(writer.into_raw_fd())}).stderr(unsafe{Stdio::from_raw_fd(writer2.into_raw_fd())});
    // Only async-signal-safe syscalls execute here after fork.
    unsafe{command.pre_exec(move||{
        if libc::setsid()<0{return Err(io::Error::last_os_error())}
        let core=libc::rlimit{rlim_cur:0,rlim_max:0};
        if libc::setrlimit(libc::RLIMIT_CORE,&core)<0{return Err(io::Error::last_os_error())}
        if memory>0{let mut old:libc::rlimit=std::mem::zeroed();if libc::getrlimit(libc::RLIMIT_AS,&mut old)<0{return Err(io::Error::last_os_error())}let max=(memory.saturating_mul(1024*1024) as libc::rlim_t).min(old.rlim_max);old.rlim_cur=max;if libc::setrlimit(libc::RLIMIT_AS,&old)<0{return Err(io::Error::last_os_error())}}
        Ok(())
    });}
    let child=loop{match command.spawn(){Ok(x)=>break x,Err(e)=>{
        if retry==0&&matches!(e.raw_os_error(),Some(libc::EAGAIN|libc::EINTR)){retry+=1;thread::sleep(Duration::from_millis(200));continue}
        return error(e.to_string(),if e.kind()==io::ErrorKind::NotFound{"unsupported"}else{"error"},retry)
    }}};
    drop(command);
    let pid=child.id() as libc::pid_t;
    let mut stat=0;let mut usage:libc::rusage=unsafe{std::mem::zeroed()};let mut eof=false;let mut reaped=false;let mut exited=false;let mut status="passed";let mut msg=String::new();
    let mut chunk=[0u8;16384];let mut killed=false;
    loop{
        // Bound drain per cycle so continuous output cannot postpone timeouts.
        for _ in 0..16{match pipe.read(&mut chunk){Ok(0)=>{eof=true;break},Ok(n)=>buf.append(&chunk[..n]),Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>{msg=e.to_string();status="error";eof=true;break}}}
        if !exited{let mut info:libc::siginfo_t=unsafe{std::mem::zeroed()};let r=unsafe{libc::waitid(libc::P_PID,pid as libc::id_t,&mut info,libc::WEXITED|libc::WNOHANG|libc::WNOWAIT)};if r==0&&unsafe{info.si_pid()}==pid{exited=true}else if r<0&&io::Error::last_os_error().raw_os_error()!=Some(libc::EINTR){status="error";msg="waitid failed".into();break}}
        if exited&&eof{break}
        if CANCEL.load(Ordering::Relaxed)||start.elapsed()>=Duration::from_secs(timeout)||status=="error"{
            status=if CANCEL.load(Ordering::Relaxed){"cancelled"}else if status=="error"{"error"}else{"timeout"};
            unsafe{libc::kill(-pid,libc::SIGTERM);}thread::sleep(Duration::from_millis(if argv[0].ends_with("fuzz_smoke"){2000}else{150}));unsafe{libc::kill(-pid,libc::SIGKILL);}killed=true;break
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Ensure remaining descendants in the owned group are not left running.
    if !killed{unsafe{libc::kill(-pid,libc::SIGKILL);}}
    if !reaped{loop{let r=unsafe{libc::wait4(pid,&mut stat,0,&mut usage)};if r==pid{reaped=true;break}if r<0&&io::Error::last_os_error().raw_os_error()!=Some(libc::EINTR){break}}}
    let code=if reaped&&libc::WIFEXITED(stat){Some(libc::WEXITSTATUS(stat))}else if reaped&&libc::WIFSIGNALED(stat){Some(-libc::WTERMSIG(stat))}else{None};
    if status=="passed"&&code!=Some(0){status="failed"}
    let cpu=usage.ru_utime.tv_sec as f64+usage.ru_utime.tv_usec as f64/1e6+usage.ru_stime.tv_sec as f64+usage.ru_stime.tv_usec as f64/1e6;
    json!({"status":status,"code":code,"retries":retry,"bytes":buf.total,"error":msg,"output":buf.output(),"truncated":buf.omitted()>0,"cpu_seconds":cpu,"peak_child_rss_kib":usage.ru_maxrss})
}
fn git_paths(root:&Path,base:&str)->Result<Vec<String>,String>{
    let run=|a:&[&str]|->Result<String,String>{let argv=a.iter().map(|x|x.to_string()).collect::<Vec<_>>();let r=cap(&argv,root,30,4*1024*1024,0,&json!({}));let out=r["output"].as_str().unwrap_or("");if r["status"]!="passed"||r["truncated"]==true||out.contains('\u{fffd}') {return Err(format!("Git change discovery failed: {}",r["status"]))}Ok(out.to_string())};
    let sha=run(&["git","rev-parse","--verify","--end-of-options",&format!("{base}^{{commit}}")])?.trim().to_owned();
    if sha.len()!=40&&sha.len()!=64||!sha.bytes().all(|b|b.is_ascii_hexdigit()){return Err("invalid Git commit".into())}
    let a=run(&["git","diff","--name-only","-z","--no-renames",&sha,"--"])?;
    let b=run(&["git","ls-files","--others","--exclude-standard","-z"])?;
    Ok(a.split('\0').chain(b.split('\0')).filter(|s|!s.is_empty()&&!s.starts_with(".verification-runs/")).map(str::to_owned).collect::<BTreeSet<_>>().into_iter().collect())
}
fn execute(c:&Value,root:&Path,logdir:&Path)->Result<Value,String>{
    let started=now();let t=Instant::now();
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let cwd=root.join(c["cwd"].as_str().unwrap_or(".")).canonicalize().map_err(|e|e.to_string())?;
    if !cwd.starts_with(&root){return Err("check cwd outside project".into())}
    let resolve=|mut a:Vec<String>|->Result<Vec<String>,String>{
        if let Some(tool)=a.first_mut(){if tool=="@verify"||tool=="@fuzz_smoke"{let name=tool.trim_start_matches('@').to_string();let exe=env::current_exe().map_err(|e|e.to_string())?;*tool=exe.parent().ok_or("no executable parent")?.join(name).to_str().ok_or("non-UTF8 executable path")?.to_owned();}}Ok(a)
    };
    let argv=resolve(strings(&c["argv"])?)?;let tool=argv.first().ok_or("empty argv")?;
    let versions=if c.get("version_argv").is_some(){resolve(strings(&c["version_argv"])?)?}else{vec![tool.clone(),"--version".into()]};
    let ver=cap(&versions,&cwd,12,4096,0,&json!({}));
    let mut row=cap(&argv,&cwd,c["timeout_s"].as_u64().unwrap_or(120),MAX_LOG,c["memory_mb"].as_u64().unwrap_or(0),&c["environment"]);
    let out=row.as_object_mut().unwrap().remove("output").unwrap().as_str().unwrap().to_owned();
    if c["kind"]=="targeted-tests"&&row["status"]=="passed"&&!out.lines().any(|l|l.starts_with("running ")&&l!="running 0 tests"){row["status"]=json!("blocked");row["error"]=json!("Targeted test filter matched zero tests or test count missing");}
    let id=string(c,"id")?;if !id.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'-'||x==b'_')||id.is_empty(){return Err("invalid check ID".into())}
    let log=format!("{id}.log");fs::write(logdir.join(&log),&out).map_err(|e|e.to_string())?;
    row["cpu_seconds"]=json!(row["cpu_seconds"].as_f64().unwrap_or(0.0)+ver["cpu_seconds"].as_f64().unwrap_or(0.0));
    row["peak_child_rss_kib"]=json!(row["peak_child_rss_kib"].as_i64().unwrap_or(0).max(ver["peak_child_rss_kib"].as_i64().unwrap_or(0)));
    for(k,v)in json!({"id":id,"tool":tool,"version":ver["output"].as_str().unwrap_or("").trim(),"version_status":ver["status"],"component":c["component"],"invariant":c["invariant"],"evidence_kind":c["kind"],"required":req(c),"start_unix":started,"duration_seconds":t.elapsed().as_secs_f64(),"memory_limit_mb":c["memory_mb"],"log":log,"recommendation":c["recommendation"]}).as_object().unwrap(){row[k]=v.clone();}
    Ok(row)
}
fn run_plan(mut plan:Value,root:&Path,jobs:usize,report_root:&Path)->Result<Value,String>{
    fs::create_dir_all(report_root).map_err(|e|e.to_string())?;
    let dir=report_root.join(format!("run-{:020}-{}-{}",now(),std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos()));
    fs::create_dir(&dir).map_err(|e|e.to_string())?;fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).map_err(|e|e.to_string())?;
    let mut lanes:BTreeMap<String,Vec<Value>>=BTreeMap::new();
    for c in plan["checks"].as_array().ok_or("missing selected checks")?{lanes.entry(c["lock"].as_str().unwrap_or(c["id"].as_str().unwrap()).into()).or_default().push(c.clone());}
    let q=Arc::new(Mutex::new(lanes.into_values().collect::<VecDeque<_>>()));let results=Arc::new(Mutex::new(vec![]));
    thread::scope(|s|{for _ in 0..jobs{let q=q.clone();let results=results.clone();let dir=&dir;s.spawn(move||loop{
        let lane=q.lock().unwrap().pop_front();let Some(lane)=lane else{break};
        for c in lane{let r=if CANCEL.load(Ordering::Relaxed){json!({"id":c["id"],"required":req(&c),"status":"cancelled"})}else{execute(&c,root,dir).unwrap_or_else(|e|json!({"id":c["id"],"required":req(&c),"status":"error","error":e}))};results.lock().unwrap().push(r);}
    });}});
    let mut results=Arc::try_unwrap(results).unwrap().into_inner().unwrap();results.sort_by_key(|x|x["id"].as_str().unwrap_or("").to_owned());
    let failed=plan["blockers"].as_array().unwrap().len()>0||CANCEL.load(Ordering::Relaxed)||results.iter().any(|r|r["status"]!="passed"&&(req(r)||r["status"]!="unsupported"));
    plan["results"]=json!(results);plan["passed"]=json!(!failed);
    let report=dir.join("report.json");plan["report_path"]=json!(report);
    plan["resource_note"]=json!("Linux wait4 CPU and peak child RSS, not aggregate process-tree RSS; memory ceiling is per-process virtual address space; descendants escaping their session are outside this boundary.");
    fs::write(&report,serde_json::to_vec_pretty(&plan).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    fs::write(dir.join(".complete"),b"eclipse-verification-run-v1\n").map_err(|e|e.to_string())?;
    let mut old:Vec<_>=fs::read_dir(report_root).map_err(|e|e.to_string())?.flatten().filter_map(|e|{let p=e.path();if e.file_type().ok()?.is_dir()&&p.file_name()?.to_str()?.starts_with("run-")&&fs::read(p.join(".complete")).ok()?.as_slice()==b"eclipse-verification-run-v1\n"&&p.join("report.json").is_file(){Some(p)}else{None}}).collect();old.sort();old.reverse();
    for p in old.into_iter().skip(8){if p!=dir{let _=fs::remove_dir_all(p);}}
    Ok(plan)
}
#[derive(Default)]
struct Args {root:Option<PathBuf>,policy:Option<PathBuf>,phase:String,base:Option<String>,all:bool,plan:bool,jobs:usize,reports:Option<PathBuf>,lane:Option<String>}
fn cli(a:&[String])->Result<Args,String>{
    let mut o=Args{phase:"dev".into(),jobs:1,..Default::default()};let mut i=0;
    while i<a.len(){let k=&a[i];i+=1;match k.as_str(){"--all"=>o.all=true,"--plan"=>o.plan=true,
        "--root"|"--policy"|"--phase"|"--base"|"--jobs"|"--report-root"|"--lane"=>{let v=a.get(i).ok_or_else(||format!("missing value for {k}"))?;i+=1;match k.as_str(){"--root"=>o.root=Some(v.into()),"--policy"=>o.policy=Some(v.into()),"--phase"=>o.phase=v.clone(),"--base"=>o.base=Some(v.clone()),"--jobs"=>o.jobs=v.parse().map_err(|_|"invalid jobs")?,"--report-root"=>o.reports=Some(v.into()),"--lane"=>o.lane=Some(v.clone()),_=>unreachable!()}},_=>return Err(format!("unknown option {k}"))}}
    Ok(o)
}
fn plan_args(a:&Args)->Result<(PathBuf,Value),String>{
    if !PHASES.contains(&a.phase.as_str())||!(1..=4).contains(&a.jobs){return Err("invalid phase or jobs".into())}
    let root=a.root.clone().unwrap_or(env::current_dir().map_err(|e|e.to_string())?);
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let policy:Value=serde_json::from_slice(&fs::read(a.policy.clone().unwrap_or(root.join("verification/policy.json"))).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    if a.phase!="dev"&&!a.all&&a.base.is_none(){return Err("non-development phases require --base or --all".into())}
    let paths=if a.all{vec![]}else{git_paths(&root,a.base.as_deref().unwrap_or("HEAD"))?};let mut p=select(&policy,paths,&a.phase,a.all)?;
    if let Some(lane)=&a.lane{
        if !policy["checks"].as_array().unwrap().iter().any(|c|c["lane"].as_str().unwrap_or("native")==lane){return Err("unknown verification lane".into())}
        p["all_planned_checks"]=json!(p["checks"].as_array().unwrap().iter().map(|x|&x["id"]).collect::<Vec<_>>());
        p["checks"].as_array_mut().unwrap().retain(|c|c["lane"]==lane.as_str());
        p["coverage_scope"]=json!(format!("partial lane: {lane}"));
    }
    Ok((root,p))
}
fn ci_args(plan:bool)->Args{
    let base=env::var("BASE").ok().filter(|x|!x.is_empty()&&x.bytes().any(|b|b!=b'0'));
    let phase=env::var("PHASE").ok().filter(|s|!s.is_empty()).unwrap_or_else(||"merge".into());
    Args{all:base.is_none(),base,phase,plan,jobs:2,lane:if plan{None}else{env::var("LANE").ok().filter(|s|!s.is_empty())},reports:env::var_os("REPORT_ROOT").map(PathBuf::from),..Default::default()}
}
fn main_inner()->Result<i32,String>{
    unsafe{libc::signal(libc::SIGINT,cancel as libc::sighandler_t);libc::signal(libc::SIGTERM,cancel as libc::sighandler_t);}
    let args:Vec<String>=env::args().skip(1).collect();
    match args.first().map(String::as_str){
        Some("--version")=>{println!("eclipse-verification-runner {}",env!("CARGO_PKG_VERSION"));return Ok(0)}
        Some("blocked")=>{eprintln!("BLOCKED: no authorized and isolated post-deployment fixture configured; validate approved receipts separately");return Ok(1)}
        Some("_execute") if args.len()==4=>{let c:Value=serde_json::from_str(&args[1]).map_err(|e|e.to_string())?;println!("{}",execute(&c,Path::new(&args[2]),Path::new(&args[3]))?);return Ok(0)}
        Some("ci-plan")=>{
            let a=ci_args(true);let (_,p)=plan_args(&a)?;let lanes:BTreeSet<_>=p["checks"].as_array().unwrap().iter().filter_map(|c|c["lane"].as_str()).collect();
            let out=env::var("GITHUB_OUTPUT").map_err(|_|"GITHUB_OUTPUT missing")?;
            use std::io::Write;let mut f=fs::OpenOptions::new().create(true).append(true).open(out).map_err(|e|e.to_string())?;
            let trial=env::var("TRIAL").or_else(|_|env::var("BASELINE_TRIAL")).map(|x|x=="true"||x=="1").unwrap_or(false)||a.base.is_none();
            writeln!(f,"lanes={}\nphase={}\nbase={}\ntrial={}",json!(lanes),a.phase,a.base.as_deref().unwrap_or(""),trial).map_err(|e|e.to_string())?;
            println!("{}",serde_json::to_string_pretty(&p).unwrap());return Ok(if p["blockers"].as_array().unwrap().is_empty(){0}else{1});
        }
        _=>{}
    }
    let ci=args.first().map(String::as_str)==Some("ci-run");
    let a=if ci{ci_args(false)}else{cli(&args)?};if ci&&a.lane.is_none(){return Err("LANE missing".into())}
    let (root,p)=plan_args(&a)?;
    let p=if a.plan{p}else{run_plan(p,&root,a.jobs,&a.reports.unwrap_or(root.join(".verification-runs")))?};
    if ci{if let Some(rows)=p["results"].as_array(){for row in rows{println!("CHECK_METRIC {}",serde_json::to_string(row).unwrap());
        if let (Some(report),Some(log))=(p["report_path"].as_str(),row["log"].as_str()){let path=Path::new(report).parent().unwrap().join(log);if let Ok(s)=fs::read_to_string(path){let important:Vec<_>=s.lines().filter(|line|line.contains("test result:")||line.contains("VERIFICATION")||line.contains("verification results::")||line.contains("abstract states=")||line.contains("DONE")||line.contains("stat::")||line.contains("error:")||line.contains("counterexample")).collect();for line in important.into_iter().rev().take(65).collect::<Vec<_>>().into_iter().rev(){println!("{}",line.chars().take(800).collect::<String>());} if row["status"]!="passed"{let tail=s.chars().rev().take(6000).collect::<Vec<_>>().into_iter().rev().collect::<String>();println!("FAILURE_TAIL {tail}");}}}
    }}}
    println!("{}",serde_json::to_string_pretty(&p).unwrap());Ok(if p["blockers"].as_array().unwrap().is_empty()&&p["passed"].as_bool().unwrap_or(true){0}else{1})
}
fn main(){std::process::exit(match main_inner(){Ok(code)=>code,Err(e)=>{eprintln!("{}",json!({"passed":false,"error":e}));2}})}
#[cfg(test)]
mod tests{
    use super::*;
    fn policy()->Value{serde_json::from_str(include_str!("../../../policy.json")).unwrap()}
    #[test]fn encrypted_parity_changes_select_exact_relevant_checks(){
        for(path,check)in [
          ("rust-experiment/src/https_encrypted_client.rs","rust-https-parity-e2e"),
          ("rust-experiment/src/bin/https_ingress_client.rs","rust-https-parity-e2e"),
          ("rust-experiment/src/bin/https_parity_owner.rs","rust-https-parity-e2e"),
          ("rust-experiment/tools/continuous_lifecycle_preflight.rs","rust-https-parity-e2e"),
          ("rust-experiment/src/installed_recipes.rs","rust-https-parity-e2e"),
          ("rust-experiment/src/production_docs_read.rs","rust-direct-receipt-inventory"),
          ("rust-experiment/src/auth.rs","rust-shared-oauth-refresh")
        ]{
            let plan=select(&policy(),vec![path.into()],"dev",false).unwrap();
            assert!(plan["checks"].as_array().unwrap().iter().any(|c|c["id"]==check),"missing selected check {check} for {path}");
        }
    }
    #[test]fn docs_low(){let p=select(&policy(),vec!["README.md".into()],"dev",false).unwrap();assert_eq!(p["risk"],"low");assert_eq!(p["checks"][0]["id"],"selector-tests");}
    #[test]fn unknown_high(){let p=select(&policy(),vec!["unknown.xyz".into()],"merge",false).unwrap();assert_eq!(p["risk"],"critical");assert!(p["checks"].as_array().unwrap().iter().any(|c|c["id"]=="verification-loom"));}
    #[test]fn transitive(){let p=select(&policy(),vec!["rust-experiment/src/production_review.rs".into()],"merge",false).unwrap();let cs=strings(&p["components"]).unwrap();for x in ["authorization","dispatch","worker","docs"]{assert!(cs.contains(&x.into()));}}
    #[test]fn critical_instructions(){let p=select(&policy(),vec!["AGENTS.md".into()],"merge",false).unwrap();assert_eq!(p["risk"],"critical");}
    #[test]fn baseline_supersedes(){let p=select(&policy(),vec![],"production",true).unwrap();assert!(p["checks"].as_array().unwrap().iter().any(|c|c["id"]=="rust-baseline"));assert!(!p["checks"].as_array().unwrap().iter().any(|c|c["id"]=="rust-review"));}
    #[test]fn missing_requirement(){let mut q=policy();q["high_risk_required"]["merge"].as_array_mut().unwrap().push(json!("imaginary"));assert!(!select(&q,vec!["unknown".into()],"merge",false).unwrap()["blockers"].as_array().unwrap().is_empty());}
    #[test]fn deterministic(){let q=policy();let a=vec!["README.md".into(),"AGENTS.md".into()];let mut b=a.clone();b.reverse();assert_eq!(select(&q,a,"merge",false).unwrap(),select(&q,b,"merge",false).unwrap());}
    #[test]fn retained_bounds(){let mut b=Bounded::new(100);b.append(b"FIRST");b.append(&[b'x';1000]);b.append(b"LAST");let o=b.output();assert!(o.starts_with("FIRST")&&o.ends_with("LAST")&&o.len()<150&&b.omitted()>0);}
    #[test]fn post_deploy_explicit(){let p=select(&policy(),vec![],"post-deploy",true).unwrap();assert_eq!(p["checks"][0]["id"],"verification-postdeploy");}
    #[test]fn glob_paths(){assert!(glob("rust-experiment/src/*queue*","rust-experiment/src/queue/mod.rs"));assert!(!glob("*.md","x.rs"));}
    #[test]fn missing_tool(){let r=cap(&["/definitely/nonexistent/tool".into()],Path::new("."),1,1024,0,&json!({}));assert_eq!(r["status"],"unsupported");}
    #[test]fn actual_success(){let r=cap(&["printf".into(),"ready".into()],Path::new("."),2,1024,0,&json!({}));assert_eq!(r["status"],"passed");assert_eq!(r["output"],"ready");}
    #[test]fn no_retry_on_failure(){let r=cap(&["false".into()],Path::new("."),2,1024,0,&json!({}));assert_eq!(r["status"],"failed");assert_eq!(r["retries"],0);}
    #[test]fn timeout(){let r=cap(&["sleep".into(),"6".into()],Path::new("."),1,1024,0,&json!({}));assert_eq!(r["status"],"timeout");}
}
