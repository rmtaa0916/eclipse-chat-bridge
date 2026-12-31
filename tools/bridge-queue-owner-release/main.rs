//! One-time owner-foreground queue mirror installation transaction.
//! Source is generic: every device-specific predecessor and artifact digest
//! comes from an independently verified private activation plan.
use std::{collections::BTreeMap,env,fs::{self,File,OpenOptions},io::{self,BufRead,BufReader,IsTerminal,Read,Write},os::unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},io::AsRawFd},path::{Path,PathBuf},process::{Child,ChildStdin,Command,Stdio},sync::mpsc,thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
type R<T>=Result<T,Box<dyn std::error::Error>>;
const PREFIX:&str="/data/data/com.termux/files/usr";
const HOME:&str="/data/data/com.termux/files/home";
const ROOTFS:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs";
const NAMES:[&str;4]=["watch.py","bridge_queue.py","bridge_rollback_guard.py","bridge_supervisor.py"];
const SERVICE:&str="/data/data/com.termux/files/usr/var/service/eclipse-bridge";
const BRIDGE:&str="/data/data/com.termux/files/usr/bin/BRIDGE";
const NOFOLLOW:i32=0o400000;
#[repr(C)]struct PollFd{fd:i32,events:i16,revents:i16}
extern "C"{fn geteuid()->u32;fn getpgrp()->i32;fn tcgetpgrp(fd:i32)->i32;fn tcflush(fd:i32,q:i32)->i32;fn poll(f:*mut PollFd,n:usize,ms:i32)->i32;fn flock(fd:i32,op:i32)->i32;}
fn err(s:&str)->Box<dyn std::error::Error>{io::Error::other(s).into()}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn nonce()->R<String>{Ok(format!("{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()))}
fn hashbin()->&'static str{if cfg!(target_os="android"){"/data/data/com.termux/files/usr/bin/sha256sum"}else{"/usr/bin/sha256sum"}}
fn sha_bytes(b:&[u8])->R<String>{
 let mut c=Command::new(hashbin()).arg("-").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
 c.stdin.take().ok_or("hash stdin missing")?.write_all(b)?;let o=c.wait_with_output()?;
 let v=std::str::from_utf8(&o.stdout)?.split_whitespace().next().ok_or("hash output missing")?;
 if !o.status.success()||!hex(v){return Err(err("hash tool failed"))}Ok(v.into())
}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p)?;
 if !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o077!=0||fs::canonicalize(p)?!=p{return Err(err("private directory identity invalid"))}Ok(())
}
fn regular(p:&Path,max:u64)->R<fs::Metadata>{
 let m=fs::symlink_metadata(p)?;
 if !m.is_file()||m.uid()!=unsafe{geteuid()}||m.nlink()!=1||m.mode()&0o022!=0||m.len()>max{return Err(err("owner regular file identity invalid"))}Ok(m)
}
fn read_file(p:&Path,max:u64)->R<Vec<u8>>{
 let m=regular(p,max)?;
 let mut f=OpenOptions::new().read(true).custom_flags(NOFOLLOW).open(p)?;
 let a=f.metadata()?;if (a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())!=(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()){return Err(err("file changed before read"))}
 let mut b=Vec::new();Read::by_ref(&mut f).take(max+1).read_to_end(&mut b)?;
 let z=f.metadata()?;if b.len() as u64!=m.len()||(z.dev(),z.ino(),z.len(),z.mtime(),z.mtime_nsec(),z.ctime(),z.ctime_nsec())!=(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()){return Err(err("file changed during read"))}Ok(b)
}
fn digest(p:&Path)->R<String>{sha_bytes(&read_file(p,16*1024*1024)?)}
fn require_hash(p:&Path,h:&str)->R<()>{if digest(p)?!=h{return Err(err("file digest mismatch"))}Ok(())}
fn atomic(p:&Path,data:&[u8],mode:u32)->R<()>{
 let parent=p.parent().ok_or("output parent missing")?;
 let temp=parent.join(format!(".queue-release-{}.tmp",nonce()?));
 let result=(||->R<()>{
  let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(NOFOLLOW).open(&temp)?;
  f.write_all(data)?;f.set_permissions(fs::Permissions::from_mode(mode))?;f.sync_all()?;
  fs::rename(&temp,p)?;File::open(parent)?.sync_all()?;Ok(())
 })();if result.is_err(){let _=fs::remove_file(&temp);}result
}
#[derive(Clone)]struct Spec{old:String,new:String,mode:u32}
#[derive(Clone)]struct Gate{rel:String,table:String,column:String,terminal:Vec<String>,empty:Option<String>,empty_null:Option<String>}
#[derive(Clone)]struct Plan{manifest:String,helper:String,launcher:String,gate_run_rel:String,gate_run_sha:String,gate_exe_rel:String,gate_exe_sha:String,gate_contract:String,gates:Vec<Gate>,files:Vec<Spec>}
fn ident(s:&str)->bool{!s.is_empty()&&s.len()<=64&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')}
fn safe_rel(s:&str)->bool{!s.is_empty()&&s.len()<=240&&!s.starts_with('/')&&s.split('/').all(|x|!x.is_empty()&&x!="."&&x!=".."&&x.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.')))}
fn approved_gate(p:&Plan)->bool{option_env!("ECLIPSE_REVIEWED_INDEPENDENT_DRAIN_CONTRACT").is_some_and(|h|hex(h)&&p.gate_contract==h)}
fn parse_plan(b:&[u8])->R<Plan>{
 if b.len()>16384{return Err(err("plan too large"))}
 let s=std::str::from_utf8(b)?;let mut lines=s.lines();if lines.next()!=Some("ECLIPSE_QUEUE_ACTIVATION_V1"){return Err(err("plan schema invalid"))}
 let mut m=BTreeMap::new();for l in lines{let (k,v)=l.split_once('=').ok_or("malformed plan")?;if m.insert(k,v).is_some(){return Err(err("duplicate plan field"))}}
 let takehex=|m:&mut BTreeMap<&str,&str>,k:&str|->R<String>{let v=m.remove(k).ok_or("plan field missing")?;if !hex(v){return Err(err("invalid plan digest"))}Ok(v.into())};
 let manifest=takehex(&mut m,"manifest")?;let helper=takehex(&mut m,"helper")?;let launcher=takehex(&mut m,"launcher")?;
 let gate_run_sha=takehex(&mut m,"gate_run_sha")?;let gate_exe_sha=takehex(&mut m,"gate_exe_sha")?;
 let gate_run_rel=m.remove("gate_run_rel").ok_or("gate run path missing")?.to_owned();let gate_exe_rel=m.remove("gate_exe_rel").ok_or("gate executable path missing")?.to_owned();
 if !safe_rel(&gate_run_rel)||!gate_run_rel.ends_with("/run")||!safe_rel(&gate_exe_rel){return Err(err("independent gate path invalid"))}
 let gate_contract=m.remove("gate_contract").ok_or("independent drain contract missing")?.to_owned();
 let mut gates=Vec::new();
 for i in 1..=2{
  let get=|m:&mut BTreeMap<&str,&str>,field:&str|->R<String>{Ok(m.remove(format!("gate{i}.{field}").as_str()).ok_or("gate field missing")?.to_owned())};
  let rel=get(&mut m,"rel")?;let table=get(&mut m,"table")?;let column=get(&mut m,"column")?;let terminal:Vec<String>=get(&mut m,"terminal")?.split(',').map(str::to_owned).collect();let x=get(&mut m,"empty")?;let empty=if x=="-"{None}else{Some(x)};let y=get(&mut m,"empty_null")?;let empty_null=if y=="-"{None}else{Some(y)};
  if !safe_rel(&rel)||!rel.ends_with(".db")||!ident(&table)||!ident(&column)||terminal.is_empty()||terminal.len()>8||!terminal.iter().all(|v|ident(v))||empty.as_ref().is_some_and(|v|!ident(v))||empty_null.as_ref().is_some_and(|v|!ident(v))||(empty.is_none()&&empty_null.is_some()){return Err(err("independent gate schema invalid"))}
  gates.push(Gate{rel,table,column,terminal,empty,empty_null});
 }
 if gates[0].rel==gates[1].rel{return Err(err("independent gate databases must differ"))}

 let mut files=Vec::new();for n in NAMES{let old=takehex(&mut m,&format!("old.{n}"))?;let new=takehex(&mut m,&format!("new.{n}"))?;let mode=u32::from_str_radix(m.remove(format!("mode.{n}").as_str()).ok_or("mode missing")?,8)?;if mode&0o022!=0||mode>0o777{return Err(err("unsafe source mode"))}files.push(Spec{old,new,mode})}
 if !m.is_empty(){return Err(err("unknown plan field"))}Ok(Plan{manifest,helper,launcher,gate_run_rel,gate_run_sha,gate_exe_rel,gate_exe_sha,gate_contract,gates,files})
}
struct Tx<'a>{stage:&'a Path,target:&'a Path,helper:&'a Path,plan:&'a Plan}
impl Tx<'_>{
 fn stage_verified(&self)->R<()>{private_dir(self.stage)?;private_dir(&self.stage.join("source"))?;private_dir(&self.stage.join("rollback"))?;require_hash(&self.stage.join("activation-manifest.json"),&self.plan.manifest)?;
  for (i,n) in NAMES.iter().enumerate(){let x=&self.plan.files[i];require_hash(&self.stage.join("source").join(n),&x.new)?;require_hash(&self.stage.join("rollback").join(n),&x.old)?}
  require_hash(&self.stage.join("bridge-snapshot-stream"),&self.plan.helper)
 }
 fn check(&self,mode:&str)->R<()>{
  for (i,n) in NAMES.iter().enumerate(){let p=self.target.join(n);let x=&self.plan.files[i];let h=digest(&p)?;if regular(&p,16*1024*1024)?.mode()&0o777!=x.mode{return Err(err("source mode changed"))}
   if (mode=="old"&&h!=x.old)||(mode=="new"&&h!=x.new)||(mode=="mixed"&&h!=x.old&&h!=x.new){return Err(err("unknown or wrong predecessor/candidate source"))}}
  match fs::symlink_metadata(self.helper){Ok(_)=>{if mode=="old"{return Err(err("helper unexpectedly present"))}require_hash(self.helper,&self.plan.helper)?;if regular(self.helper,16*1024*1024)?.mode()&0o777!=0o700{return Err(err("helper mode mismatch"))}},
   Err(e) if e.kind()==io::ErrorKind::NotFound=>{if mode=="new"{return Err(err("helper missing"))}},Err(e)=>return Err(e.into())}
  Ok(())
 }
 fn apply(&self,mut event:impl FnMut(&str)->R<()>)->R<()>{
  self.stage_verified()?;self.check("old")?;
  for(i,n)in NAMES.iter().enumerate(){let x=&self.plan.files[i];let p=self.target.join(n);require_hash(&p,&x.old)?;atomic(&p,&read_file(&self.stage.join("source").join(n),16*1024*1024)?,x.mode)?;require_hash(&p,&x.new)?;event(n)?}
  if fs::symlink_metadata(self.helper).is_ok(){return Err(err("helper appeared before publication"))}
  atomic(self.helper,&read_file(&self.stage.join("bridge-snapshot-stream"),16*1024*1024)?,0o700)?;require_hash(self.helper,&self.plan.helper)?;event("helper")?;self.check("new")
 }
 fn restore(&self,mut event:impl FnMut(&str)->R<()>)->R<()>{
  self.stage_verified()?;self.check("mixed")?; // refuse all unknown files before any mutation
  for(i,n)in NAMES.iter().enumerate(){let x=&self.plan.files[i];let p=self.target.join(n);if digest(&p)?==x.new{atomic(&p,&read_file(&self.stage.join("rollback").join(n),16*1024*1024)?,x.mode)?}require_hash(&p,&x.old)?;event(n)?}
  if fs::symlink_metadata(self.helper).is_ok(){require_hash(self.helper,&self.plan.helper)?;fs::remove_file(self.helper)?;File::open(self.helper.parent().ok_or("helper parent missing")?)?.sync_all()?;event("helper")?}
  self.check("old")
 }
}
fn journal(stage:&Path,manifest:&str,review:&str,state:&str)->R<()>{
 atomic(&stage.join("activation-journal"),format!("manifest={manifest}\nreview={review}\nstate={state}\n").as_bytes(),0o600)
}
fn read_journal(stage:&Path,manifest:&str)->R<Option<String>>{
 let p=stage.join("activation-journal");
 match fs::symlink_metadata(&p){Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e.into()),Ok(_)=>{
  let b=read_file(&p,4096)?;let s=std::str::from_utf8(&b)?;let l:Vec<_>=s.lines().collect();
  if l.len()!=3||l[0]!=format!("manifest={manifest}")||!l[1].strip_prefix("review=").is_some_and(hex){return Err(err("journal identity invalid"))}
  Ok(Some(l[2].strip_prefix("state=").ok_or("journal state missing")?.into()))
 }}
}
fn foreground()->R<File>{
 if !cfg!(target_os="android")||unsafe{geteuid()}==0||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(err("native owner-local Android foreground terminal required"))}
 let f=OpenOptions::new().read(true).write(true).custom_flags(NOFOLLOW).open("/dev/tty")?;
 let rows=proc_rows()?;let mut pid=std::process::id();let mut native_shell=false;
 for _ in 0..32{let Some(row)=rows.iter().find(|r|r.0==pid)else{break};if row.2.iter().any(|a|a.ends_with("/watch.py")||a.ends_with("/bridge_supervisor.py")||a.ends_with("/independent_v3_broker")||a.ends_with("/proot")){return Err(err("background/PRoot authority refused"))}if row.2.first().is_some_and(|a|a.starts_with(PREFIX)&&["/bash","/sh","/zsh","/fish"].iter().any(|x|a.ends_with(x))){native_shell=true;}if row.1==0||row.1==pid{break}pid=row.1;}
 if !native_shell||!fs::read_link("/proc/self/fd/0")?.to_string_lossy().starts_with("/dev/pts/"){return Err(err("native Termux owner-shell ancestry required"))}
 if !f.is_terminal()||unsafe{tcgetpgrp(f.as_raw_fd())}!=unsafe{getpgrp()}{return Err(err("native owner foreground controlling TTY required"))}Ok(f)
}
fn confirm(mut tty:File,action:&str,manifest:&str,plan_sha:&str)->R<String>{
 let challenge=nonce()?;let desc=format!("ECLIPSE BRIDGE QUEUE\nAction: {action}\nActivation manifest: {manifest}\nExact plan: {plan_sha}\nScope: four verified watcher files and one helper; managed BRIDGE stop/start only if drained; preserve V3, queue history and rollback.\nNo persistent authority, no remote signing. Independent admission/status route remains running; do not launch new jobs during this brief owner-approved maintenance window. New conflicting work causes deferral.\nChallenge: {challenge}\n");
 let review=sha_bytes(desc.as_bytes())?;let phrase=format!("APPROVE BRIDGE QUEUE {} {} {}",action.to_uppercase(),&review[..16],challenge);
 let mut p=PollFd{fd:tty.as_raw_fd(),events:1,revents:0};let n=unsafe{poll(&mut p,1,0)};if n<0{return Err(err("owner terminal poll failed"))}if n>0&&unsafe{tcflush(tty.as_raw_fd(),0)}!=0{return Err(err("queued input flush failed"))}
 write!(tty,"{desc}Owner review SHA256: {review}\nType exactly (120 seconds; Enter cancels):\n{phrase}\n> ")?;tty.flush()?;
 if unsafe{poll(&mut p,1,120000)}<=0{return Err(err("owner review timed out"))}
 let mut b=Vec::new();while b.len()<192{let mut c=[0];if tty.read(&mut c)?==0{break}if c[0]==b'\n'||c[0]==b'\r'{break}b.push(c[0]);}
 if b!=phrase.as_bytes()||unsafe{poll(&mut p,1,120)}>0{return Err(err("owner confirmation did not match"))}Ok(review)
}
fn process_argv(p:&Path)->Option<Vec<String>>{let b=fs::read(p.join("cmdline")).ok()?;Some(b.split(|x|*x==0).filter(|s|!s.is_empty()).map(|s|String::from_utf8_lossy(s).into_owned()).collect())}
fn proc_rows()->R<Vec<(u32,u32,Vec<String>,String)>>{
 let mut r=Vec::new();for e in fs::read_dir("/proc")?{let e=e?;let Some(id)=e.file_name().to_str().and_then(|x|x.parse::<u32>().ok())else{continue};
  let Some(a)=process_argv(&e.path())else{continue};let Ok(s)=fs::read_to_string(e.path().join("stat"))else{continue};let Some((_,t))=s.rsplit_once(") ")else{continue};let Some(ppid)=t.split_whitespace().nth(1).and_then(|x|x.parse::<u32>().ok())else{continue};let Some(start)=t.split_whitespace().nth(19)else{continue};r.push((id,ppid,a,start.into()))}Ok(r)
}
fn is_desc(rows:&[(u32,u32,Vec<String>,String)],mut p:u32,root:u32)->bool{for _ in 0..32{if p==root{return true}let Some(q)=rows.iter().find(|r|r.0==p)else{return false};if q.1==p||q.1==0{return false}p=q.1;}false}
fn bounded_output(mut c:Command,seconds:u64)->R<std::process::Output>{
 c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());let mut child=c.spawn()?;let t=Instant::now();
 while t.elapsed()<Duration::from_secs(seconds){if child.try_wait()?.is_some(){return Ok(child.wait_with_output()?)}thread::sleep(Duration::from_millis(50))}
 let _=child.kill();let _=child.wait();Err(err("bounded managed service command timed out"))
}
fn service_pid()->R<Option<u32>>{
 let mut c=Command::new(format!("{PREFIX}/bin/sv"));c.args(["status",SERVICE]);let o=bounded_output(c,5)?;
 let s=std::str::from_utf8(&o.stdout)?;let head=s.split(';').next().ok_or("service status missing")?;
 if head.starts_with("down:"){return Ok(None)}
 if !o.status.success()||!head.starts_with("run:"){return Err(err("service status uncertain"))}
 let p=head.split_once("(pid ").and_then(|(_,t)|t.split_once(')').map(|(v,_)|v)).ok_or("service pid missing")?.parse()?;Ok(Some(p))
}
#[derive(PartialEq,Eq,Debug)]struct View{service:u32,watch:u32,supervisor:u32,start:String,watch_start:String,supervisor_start:String}
fn view(expected:Option<&str>)->R<Option<View>>{
 let p=service_pid()?;let rows=proc_rows()?;
 let w:Vec<_>=rows.iter().filter(|r|r.2.iter().any(|a|a=="/root/projects/eclipse-chat-bridge/watch.py")).collect();
 let s:Vec<_>=rows.iter().filter(|r|r.2.iter().any(|a|a=="/root/projects/eclipse-chat-bridge/bridge_supervisor.py")).collect();
 let Some(pid)=p else{if w.is_empty()&&s.is_empty(){return Ok(None)}return Err(err("service stopped but watcher/supervisor remains"))};
 let srv=rows.iter().find(|r|r.0==pid).ok_or("managed service process missing")?;
 if !srv.2.iter().take(2).any(|a|a.ends_with("/proot"))||!srv.2.iter().any(|a|a.contains("/root/projects/eclipse-chat-bridge/bridge.py supervise --service"))||w.len()!=1||s.len()!=1||!is_desc(&rows,w[0].0,pid)||!is_desc(&rows,s[0].0,pid){return Err(err("managed watcher ancestry unverified"))}
 if let Some(h)=expected{if h=="legacy"{if w[0].2.iter().any(|a|a=="--snapshot-stream-sha256"){return Err(err("legacy watcher unexpectedly opted in"))}}
 else if !w[0].2.windows(2).any(|a|a[0]=="--snapshot-stream-sha256"&&a[1]==h){return Err(err("candidate watcher opt-in missing"))}}
 Ok(Some(View{service:pid,watch:w[0].0,supervisor:s[0].0,start:srv.3.clone(),watch_start:w[0].3.clone(),supervisor_start:s[0].3.clone()}))
}
fn no_build_model()->R<()>{
 let names=["cargo","rustc","clang","clang++","cc1","cc1plus","ld","ld.lld","llama-completion","llama-cli","llama-tokenize"];
 for e in fs::read_dir("/proc")?{let e=e?;if e.file_name().to_str().and_then(|v|v.parse::<u32>().ok()).is_none(){continue}if let Ok(c)=fs::read_to_string(e.path().join("comm")){if names.contains(&c.trim()){return Err(err("active compiler/model detected; defer"))}}}Ok(())
}
struct Reservation{child:Child,stdin:Option<ChildStdin>}
impl Reservation{
 fn take(db:&Path,sql:&str)->R<Self>{
  regular(db,1024*1024*1024)?;
  let mut child=Command::new(format!("{PREFIX}/bin/sqlite3")).arg(db).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
  let stdin=child.stdin.take().ok_or("sqlite stdin missing")?;let out=child.stdout.take().ok_or("sqlite stdout missing")?;let mut r=Self{child,stdin:Some(stdin)};
  let (tx,rx)=mpsc::channel();thread::spawn(move||{let mut b=BufReader::new(out);let mut result=String::new();for _ in 0..4{let mut l=String::new();if b.read_line(&mut l).unwrap_or(0)==0{break}result.push_str(&l);if l.trim()=="ECLIPSE_DRAIN_READY"{break}}let _=tx.send(result);});
  let input=r.stdin.as_mut().ok_or("sqlite stdin missing")?;input.write_all(format!(".bail on\n.timeout 2000\nBEGIN IMMEDIATE;\n{sql}\n.print ECLIPSE_DRAIN_READY\n").as_bytes())?;input.flush()?;
  let msg=rx.recv_timeout(Duration::from_secs(5)).map_err(|_|err("drain reservation timed out"))?;
  if msg.lines().collect::<Vec<_>>()!=["0","ECLIPSE_DRAIN_READY"]{return Err(err("queue active or reservation unverified"))}r.alive()?;Ok(r)
 }
 fn alive(&mut self)->R<()>{if self.child.try_wait()?.is_some(){return Err(err("drain reservation lost"))}Ok(())}
}
impl Drop for Reservation{fn drop(&mut self){if let Some(mut s)=self.stdin.take(){let _=s.write_all(b"ROLLBACK;\n.quit\n");}let t=Instant::now();while t.elapsed()<Duration::from_secs(2){if self.child.try_wait().ok().flatten().is_some(){return}thread::sleep(Duration::from_millis(30));}let _=self.child.kill();let _=self.child.wait();}}
fn independent_pid(plan:&Plan)->R<u32>{
 let run=Path::new(PREFIX).join("var/service").join(&plan.gate_run_rel);
 let service=run.parent().ok_or("independent service path missing")?;
 let mut c=Command::new(format!("{PREFIX}/bin/sv"));c.arg("status").arg(service);
 let o=bounded_output(c,5)?;let s=std::str::from_utf8(&o.stdout)?;let head=s.split(';').next().ok_or("independent status missing")?;
 if !o.status.success()||!head.starts_with("run:"){return Err(err("independent service not verified running"))}
 Ok(head.split_once("(pid ").and_then(|(_,t)|t.split_once(')').map(|(v,_)|v)).ok_or("independent pid missing")?.parse()?)
}
fn independent_idle(plan:&Plan,expected:Option<u32>)->R<u32>{
 // This is a reviewed read-only admission/status carrier contract. Never
 // reserve its SQLite writer locks: its poll loop may otherwise fail/exit.
 // This is a bounded conflict check, not a distributed admission lock.
 if !approved_gate(plan){return Err(err("independent drain contract unverified; no activation"))}
 let pid=independent_pid(plan)?;if expected.is_some_and(|v|v!=pid){return Err(err("independent service identity changed"))}
 let base=Path::new(ROOTFS).join("root/.local/state");
 let svc=Path::new(PREFIX).join("var/service").join(&plan.gate_run_rel);
 let exe=base.join(&plan.gate_exe_rel);
 require_hash(&svc,&plan.gate_run_sha)?;require_hash(&exe,&plan.gate_exe_sha)?;
 for gate in &plan.gates{
  let db=base.join(&gate.rel);regular(&db,1024*1024*1024)?;
  if fs::canonicalize(&db)?!=db{return Err(err("independent journal path identity changed"))}
  let states=gate.terminal.iter().map(|s|format!("'{s}'")).collect::<Vec<_>>().join(",");
  let extra=gate.empty.as_ref().map(|e|{
   let predicate=gate.empty_null.as_ref().map(|c|format!(" WHERE \"{c}\" IS NOT NULL")).unwrap_or_default();
   format!("+(SELECT count(*) FROM \"{e}\"{predicate})")
  }).unwrap_or_default();
  let sql=format!("SELECT (SELECT count(*) FROM \"{}\" WHERE \"{}\" IS NULL OR \"{}\" NOT IN ({})){};",gate.table,gate.column,gate.column,states,extra);
  let mut c=Command::new(format!("{PREFIX}/bin/sqlite3"));c.args(["-readonly","-cmd",".timeout 1000"]).arg(&db).arg(&sql);
  let o=bounded_output(c,4)?;
  if !o.status.success()||o.stdout!=b"0\n"{return Err(err("independent work active or idle state unverified; defer"))}
 }
 if independent_pid(plan)?!=pid{return Err(err("independent service changed during idle read"))}Ok(pid)
}
fn reservations(plan:&Plan,v3_pid:u32)->R<Vec<Reservation>>{
 independent_idle(plan,Some(v3_pid))?;
 let legacy=Path::new(ROOTFS).join("root/.local/state/eclipse-chat-bridge/bridge_queue.db");
 let out=vec![Reservation::take(&legacy,"SELECT count(*) FROM queue WHERE status IS NULL OR status NOT IN ('COMPLETED','FAILED','ERROR','INTERRUPTED','DECLINED');")?];
 independent_idle(plan,Some(v3_pid))?;Ok(out)
}
fn check_res(v:&mut[Reservation])->R<()>{for r in v{r.alive()?}Ok(())}
fn sv(op:&str)->R<()>{if !matches!(op,"down"|"up"){return Err(err("invalid managed lifecycle action"))}let mut c=Command::new(format!("{PREFIX}/bin/sv"));c.args(["-w","8",op,SERVICE]);let o=bounded_output(c,12)?;if !o.status.success(){return Err(err("managed service action failed"))}Ok(())}
fn stopped()->R<()>{let deadline=Instant::now()+Duration::from_secs(12);while Instant::now()<deadline{if matches!(view(None),Ok(None)){return Ok(())}thread::sleep(Duration::from_millis(250));}Err(err("managed service stop unverified"))}
fn heartbeat(v:&View)->R<bool>{
 let p=Path::new(ROOTFS).join("root/.local/state/eclipse-chat-bridge/supervisor-health.json");
 let m=regular(&p,8192)?;let age=SystemTime::now().duration_since(m.modified()?)?;
 if age>Duration::from_secs(30){return Ok(false)}
 let raw=read_file(&p,8192)?;let s=std::str::from_utf8(&raw)?;
 fn field(s:&str,k:&str)->Option<String>{let needle=format!("\"{k}\":");let mut a=s.match_indices(&needle);let (i,_)=a.next()?;if a.next().is_some(){return None}let t=s[i+needle.len()..].trim_start();if let Some(rest)=t.strip_prefix('"'){let end=rest.find('"')?;return Some(rest[..end].into())}Some(t.chars().take_while(|c|c.is_ascii_digit()).collect())}
 Ok(field(s,"mode").as_deref()==Some("MANAGED_RUNNING")&&field(s,"supervisor_pid").as_deref()==Some(v.supervisor.to_string().as_str())&&field(s,"managed_watcher_pid").as_deref()==Some(v.watch.to_string().as_str()))
}
fn settled(expected:&str)->R<View>{let deadline=Instant::now()+Duration::from_secs(30);while Instant::now()<deadline{if let Ok(Some(v))=view(Some(expected)){if heartbeat(&v).unwrap_or(false){return Ok(v)}}thread::sleep(Duration::from_millis(300));}Err(err("managed watcher/heartbeat start unverified; no blind retry"))}
fn console_lock()->R<File>{let p=Path::new(HOME).join(".cache/eclipse-bridge-console.lock");let f=OpenOptions::new().create(true).read(true).write(true).mode(0o600).custom_flags(NOFOLLOW).open(&p)?;regular(&p,1024)?;if unsafe{flock(f.as_raw_fd(),2|4)}!=0{return Err(err("managed console/restart already active; close view"))}Ok(f)}
fn run()->R<()>{
 let args:Vec<String>=env::args().skip(1).collect();if args.len()!=4||!matches!(args[0].as_str(),"apply"|"recover"|"rollback")||!hex(&args[2])||!hex(&args[3]){return Err(err("usage: queue-release-owner apply|recover|rollback STAGE PLAN_SHA INSTALLER_SHA"))}
 let tty=foreground()?;let stage=PathBuf::from(&args[1]);let root=Path::new(HOME).join(".local/share/eclipse-bridge-incoming");
 if stage.parent()!=Some(root.as_path())||!stage.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.ends_with("-activation")){return Err(err("unexpected stage directory"))}
 private_dir(&root)?;private_dir(&stage)?;
 let exe=env::current_exe()?;if exe!=stage.join("queue-release-owner"){return Err(err("installer must be exact staged native executable"))}require_hash(&exe,&args[3])?;
 let pb=read_file(&stage.join("activation-plan.env"),16384)?;if sha_bytes(&pb)?!=args[2]{return Err(err("activation plan digest mismatch"))}let plan=parse_plan(&pb)?;
 require_hash(Path::new(BRIDGE),&plan.launcher)?;
 let target=Path::new(ROOTFS).join("root/projects/eclipse-chat-bridge");let tm=fs::symlink_metadata(&target)?;if !tm.is_dir()||tm.uid()!=unsafe{geteuid()}||tm.mode()&0o022!=0||fs::canonicalize(&target)?!=target{return Err(err("live source directory identity invalid"))}let state=Path::new(ROOTFS).join("root/.local/state/eclipse-chat-bridge");private_dir(&state)?;
 let helper=state.join("bridge-snapshot-stream");let tx=Tx{stage:&stage,target:&target,helper:&helper,plan:&plan};tx.stage_verified()?;
 let current=read_journal(&stage,&plan.manifest)?;
 let action=args[0].as_str();
 if action=="apply"&&current.as_deref().is_some_and(|v|!matches!(v,"ROLLBACK_WATCHER_VERIFIED"|"CONFLICT_NO_FILES_CHANGED_PRIOR_SERVICE_RESTORED")){return Err(err("existing journal; use explicit recover/rollback, no replay"))}
 if action=="rollback"&&current.as_deref()!=Some("ACTIVE_WATCHER_VERIFIED"){return Err(err("rollback requires verified active candidate journal"))}
 if action=="recover"&&(current.is_none()||matches!(current.as_deref(),Some("ACTIVE_WATCHER_VERIFIED"|"ROLLBACK_WATCHER_VERIFIED"))){return Err(err("recovery requires incomplete transaction journal"))}
 tx.check(if action=="apply"{"old"}else{"mixed"})?;
 if !approved_gate(&plan){return Err(err("independent drain contract unverified; no owner action permitted"))}require_hash(&stage.join("independent-drain-contract.json"),&plan.gate_contract)?;let v3_pid=independent_idle(&plan,None)?;
 let review=confirm(tty,action,&plan.manifest,&args[2])?;
 let _console=console_lock()?;no_build_model()?;
 if read_journal(&stage,&plan.manifest)?!=current||sha_bytes(&read_file(&stage.join("activation-plan.env"),16384)?)?!=args[2]{return Err(err("reviewed transaction changed"))}require_hash(Path::new(BRIDGE),&plan.launcher)?;require_hash(&stage.join("independent-drain-contract.json"),&plan.gate_contract)?;tx.stage_verified()?;tx.check(if action=="apply"{"old"}else{"mixed"})?;
 let initial=view(None)?;if action=="apply"&&initial.is_none(){return Err(err("expected running managed predecessor"))}
 let mut locks=reservations(&plan,v3_pid)?;check_res(&mut locks)?;no_build_model()?;
 if view(None)?!=initial{return Err(err("service changed before drain"))}
 journal(&stage,&plan.manifest,&review,"REVIEWED_DRAIN_RESERVED")?;
 if initial.is_some(){if sv("down").and_then(|_|stopped()).is_err(){let _=sv("up");journal(&stage,&plan.manifest,&review,"STOP_UNVERIFIED_NO_FILES_CHANGED")?;return Err(err("managed stop unverified; no files changed"))}}
 journal(&stage,&plan.manifest,&review,"SERVICE_STOPPED")?;
 if check_res(&mut locks).is_err()||independent_idle(&plan,Some(v3_pid)).is_err()||no_build_model().is_err(){
  let started=if initial.is_some(){sv("up").is_ok()}else{false};drop(locks);
  if started&&settled(if action=="apply"{"legacy"}else{plan.helper.as_str()}).is_ok(){journal(&stage,&plan.manifest,&review,"CONFLICT_NO_FILES_CHANGED_PRIOR_SERVICE_RESTORED")?;return Err(err("independent work changed; prior service restored without file changes"))}
  journal(&stage,&plan.manifest,&review,"DRAIN_LOST_NO_FILES_CHANGED")?;return Err(err("drain reservation or independent state changed; no files changed"))
 }
 let mut event=|n:&str|journal(&stage,&plan.manifest,&review,&format!("FILES_IN_PROGRESS:{n}"));
 let change=if action=="apply"{tx.apply(&mut event)}else{tx.restore(&mut event)};
 if change.is_err(){
  if check_res(&mut locks).is_ok()&&stopped().is_ok()&&tx.restore(&mut event).is_ok(){journal(&stage,&plan.manifest,&review,"ROLLED_BACK_FILES_AFTER_FAILURE")?;let started=sv("up");drop(locks);if started.is_ok()&&settled("legacy").is_ok(){journal(&stage,&plan.manifest,&review,"ROLLBACK_WATCHER_VERIFIED")?;return Err(err("file activation failed; prior files and watcher restored"))}journal(&stage,&plan.manifest,&review,"ROLLBACK_START_UNVERIFIED_RECOVER")?;return Err(err("prior files restored; watcher start unverified"))}
  journal(&stage,&plan.manifest,&review,"RECOVERY_REQUIRED")?;return Err(err("file transaction failed; explicit recovery required"))
 }
 check_res(&mut locks)?;journal(&stage,&plan.manifest,&review,"FILES_VERIFIED")?;
 if independent_idle(&plan,Some(v3_pid)).is_err()||no_build_model().is_err(){
  if action=="apply"&&check_res(&mut locks).is_ok()&&matches!(view(None),Ok(None))&&tx.restore(&mut event).is_ok(){
   journal(&stage,&plan.manifest,&review,"CONFLICT_ROLLBACK_FILES_VERIFIED")?;let started=sv("up");drop(locks);
   if started.is_ok()&&settled("legacy").is_ok(){journal(&stage,&plan.manifest,&review,"ROLLBACK_WATCHER_VERIFIED")?;return Err(err("new independent work observed before start; prior files/watcher restored"))}
   journal(&stage,&plan.manifest,&review,"ROLLBACK_START_UNVERIFIED_RECOVER")?;return Err(err("prior files restored; watcher start unverified"))
  }
  if action!="apply"&&tx.check("old").is_ok()&&matches!(view(None),Ok(None)){
   let started=sv("up");drop(locks);
   if started.is_ok()&&settled("legacy").is_ok(){journal(&stage,&plan.manifest,&review,"ROLLBACK_WATCHER_VERIFIED")?;return Err(err("independent work changed; prior files/watcher restored without interruption"))}
  }
  journal(&stage,&plan.manifest,&review,"RECOVERY_REQUIRED_NEW_CONFLICT")?;return Err(err("independent work changed during file transaction; owner recovery required"))
 }
 if sv("up").is_err(){
  if action=="apply"&&check_res(&mut locks).is_ok()&&matches!(view(None),Ok(None))&&tx.restore(&mut event).is_ok(){
   journal(&stage,&plan.manifest,&review,"ROLLED_BACK_FILES_AFTER_START_FAILURE")?;let started=sv("up");drop(locks);
   if started.is_ok()&&settled("legacy").is_ok(){journal(&stage,&plan.manifest,&review,"ROLLBACK_WATCHER_VERIFIED")?;return Err(err("candidate start failed; prior files and watcher restored"))}
   journal(&stage,&plan.manifest,&review,"ROLLBACK_START_UNVERIFIED_RECOVER")?;return Err(err("prior files restored; watcher start unverified"))
  }
  journal(&stage,&plan.manifest,&review,"START_UNVERIFIED_RECOVER")?;return Err(err("managed start unverified; explicit recovery required"))
 }
 drop(locks);
 let expected=if action=="apply"{plan.helper.as_str()}else{"legacy"};
 let v=match settled(expected){Ok(v)=>v,Err(e)=>{journal(&stage,&plan.manifest,&review,"START_UNVERIFIED_RECOVER")?;return Err(e)}};
 journal(&stage,&plan.manifest,&review,if action=="apply"{"ACTIVE_WATCHER_VERIFIED"}else{"ROLLBACK_WATCHER_VERIFIED"})?;
 if independent_idle(&plan,Some(v3_pid)).is_err(){println!("INDEPENDENT_WORK_RESUMED_OR_STATUS_UNAVAILABLE_AFTER_START; no interruption or rollback");}
 println!("OWNER_REVIEWED_QUEUE_RELEASE action={action} manifest={} review={review} service={} watcher={} remote_dispatch=false",plan.manifest,v.service,v.watch);
 Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("QUEUE_RELEASE_BLOCKED: {e}");std::process::exit(1)}}
#[cfg(test)]mod tests{
 use super::*;
 fn fixture()->R<(PathBuf,PathBuf,PathBuf,Plan)>{
  let root=env::temp_dir().join(format!("queue-owner-fixture-{}",nonce()?));fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o700))?;
  let stage=root.join("stage");let target=root.join("target");for p in [&stage,&target,&stage.join("source"),&stage.join("rollback")]{fs::create_dir(p)?;fs::set_permissions(p,fs::Permissions::from_mode(0o700))?}
  let mut files=Vec::new();for n in NAMES{let a=format!("old {n}");let b=format!("new {n}");atomic(&target.join(n),a.as_bytes(),0o600)?;atomic(&stage.join("rollback").join(n),a.as_bytes(),0o600)?;atomic(&stage.join("source").join(n),b.as_bytes(),0o600)?;files.push(Spec{old:sha_bytes(a.as_bytes())?,new:sha_bytes(b.as_bytes())?,mode:0o600})}
  atomic(&stage.join("bridge-snapshot-stream"),b"helper",0o700)?;atomic(&stage.join("activation-manifest.json"),b"fixture",0o600)?;
  let plan=Plan{manifest:sha_bytes(b"fixture")?,helper:sha_bytes(b"helper")?,launcher:"0".repeat(64),gate_run_rel:"fixture/run".into(),gate_run_sha:"0".repeat(64),gate_exe_rel:"fixture/broker".into(),gate_exe_sha:"0".repeat(64),gate_contract:"UNVERIFIED".into(),gates:vec![],files};let helper=root.join("helper");Ok((stage,target,helper,plan))
 }
 #[test]fn exact_apply_rollback_and_unknown_refusal(){let (s,t,h,p)=fixture().unwrap();let tx=Tx{stage:&s,target:&t,helper:&h,plan:&p};tx.apply(|_|Ok(())).unwrap();tx.check("new").unwrap();tx.restore(|_|Ok(())).unwrap();tx.check("old").unwrap();atomic(&t.join(NAMES[0]),b"outside edit",0o600).unwrap();assert!(tx.restore(|_|Ok(())).is_err());assert_eq!(fs::read(t.join(NAMES[0])).unwrap(),b"outside edit");fs::remove_dir_all(s.parent().unwrap()).unwrap();}
 #[test]fn interrupted_swap_recovers_only_known_files(){let (s,t,h,p)=fixture().unwrap();let tx=Tx{stage:&s,target:&t,helper:&h,plan:&p};assert!(tx.apply(|n|if n==NAMES[1]{Err(err("injected crash boundary"))}else{Ok(())}).is_err());tx.check("mixed").unwrap();tx.restore(|_|Ok(())).unwrap();tx.check("old").unwrap();fs::remove_dir_all(s.parent().unwrap()).unwrap();}
 #[test]fn plan_schema_and_gate_fail_closed(){
  let z="0".repeat(64);let mut p=format!("ECLIPSE_QUEUE_ACTIVATION_V1\nmanifest={z}\nhelper={z}\nlauncher={z}\ngate_run_sha={z}\ngate_exe_sha={z}\ngate_run_rel=fixture/run\ngate_exe_rel=fixture/broker\ngate_contract=UNVERIFIED\n");
  for i in 1..=2{p.push_str(&format!("gate{i}.rel=fixture/gate{i}.db\ngate{i}.table=tasks\ngate{i}.column=status\ngate{i}.terminal=DONE,FAILED\ngate{i}.empty=-\ngate{i}.empty_null=-\n"))}
  for n in NAMES{p.push_str(&format!("old.{n}={z}\nnew.{n}={z}\nmode.{n}=644\n"))}
  let plan=parse_plan(p.as_bytes()).unwrap();assert!(!approved_gate(&plan));assert!(parse_plan(p.replace("table=tasks","table=tasks;DROP").as_bytes()).is_err());assert!(parse_plan(format!("{p}manifest={z}\n").as_bytes()).is_err());assert!(parse_plan(p.replace("mode.watch.py=644","mode.watch.py=666").as_bytes()).is_err());
 }
 #[test]fn journal_identity_and_v3_block(){let (s,t,h,p)=fixture().unwrap();journal(&s,&p.manifest,&"a".repeat(64),"SERVICE_STOPPED").unwrap();assert_eq!(read_journal(&s,&p.manifest).unwrap().as_deref(),Some("SERVICE_STOPPED"));assert!(read_journal(&s,&"b".repeat(64)).is_err());assert!(reservations(&p,0).is_err());let _=(t,h);fs::remove_dir_all(s.parent().unwrap()).unwrap();}
}
