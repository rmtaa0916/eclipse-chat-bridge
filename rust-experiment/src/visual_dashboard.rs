//! Responsive, lightweight perspective-projected terminal artwork and live UI.
//! Animation is decorative; all job numbers come from typed durable snapshots.
#![cfg(target_os="linux")]
use crate::terminal_dashboard::{Dashboard,Lane,Status};
use crate::managed_transport::TransportState;
use std::{io::{self,Write,IsTerminal},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},thread::{self,JoinHandle},time::Duration};
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum ViewRole{Worker,Viewer}
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum Notice{Ready,Authorized,Confirmed,Waiting,Attention}
#[derive(Clone,Copy)]
struct Point{x:f32,y:f32,z:f32}
fn p(x:f32,y:f32,z:f32)->Point{Point{x,y,z}}
#[derive(Clone,Copy,Default)]
struct Cell{dots:u8,shade:u8}
struct Scene{w:usize,h:usize,grid:Vec<Cell>,yaw:f32,pitch:f32}
impl Scene{
 fn new(w:usize,h:usize,frame:u64)->Self{Self{w,h,grid:vec![Cell::default();w*h],yaw:0.43+0.14*((frame as f32)*0.035).sin(),pitch:0.27}}
 fn project(&self,a:Point)->(i32,i32){
  let (sy,cy)=self.yaw.sin_cos();let(sp,cp)=self.pitch.sin_cos();
  let x=a.x*cy+a.z*sy;let z=-a.x*sy+a.z*cy;let y=a.y-1.8;
  let yy=y*cp-z*sp;let zz=y*sp+z*cp;let perspective=18.0/(18.0+zz);
  let px=(self.w as f32*2.0-1.0)*0.5+x*perspective*(self.w as f32*2.0/11.3);
  let py=(self.h as f32*4.0-1.0)*0.52-yy*perspective*(self.h as f32*4.0/5.2);
  (px.round() as i32,py.round() as i32)
 }
 fn dot(&mut self,x:i32,y:i32,shade:u8){
  if x<0||y<0||x>=self.w as i32*2||y>=self.h as i32*4{return}
  let(x,y)=(x as usize,y as usize);let bits=[[1u8,2,4,64],[8u8,16,32,128]];
  let c=&mut self.grid[(y/4)*self.w+x/2];c.dots|=bits[x%2][y%4];c.shade=c.shade.max(shade);
 }
 fn line(&mut self,a:Point,b:Point,shade:u8){
  let(x0,y0)=self.project(a);let(x1,y1)=self.project(b);let n=(x1-x0).abs().max((y1-y0).abs()).max(1);
  for i in 0..=n{self.dot(x0+(x1-x0)*i/n,y0+(y1-y0)*i/n,shade)}
 }
 fn glow(&mut self,a:Point,shade:u8){let(x,y)=self.project(a);self.dot(x,y,shade);self.dot(x-1,y,shade);self.dot(x+1,y,shade);self.dot(x,y-1,shade);self.dot(x,y+1,shade)}
 fn build(&mut self,frame:u64,working:bool){
  // Far and near deck rails, truss crossbeams, two portal towers, suspended cables.
  for z in [-0.7,0.7]{
   let near=z>0.0;let shade=if near{3}else{1};
   for y in [0.38,0.68]{self.line(p(-4.65,y,z),p(4.65,y,z),shade)}
   for j in 0..18{let x=-4.5+j as f32*0.5;self.line(p(x,0.38,z),p(x+0.5,0.68,z),if near{2}else{1});}
   for x in [-3.0,3.0]{
    self.line(p(x,0.0,z),p(x,3.95,z),if near{4}else{2});
    self.line(p(x-0.18,0.0,z),p(x-0.18,3.95,z),shade);
    self.line(p(x+0.18,0.0,z),p(x+0.18,3.95,z),shade);
    self.line(p(x-0.18,3.95,z),p(x+0.18,3.95,z),4);
   }
   let cable=|x:f32|->f32{if x.abs()<=3.0{1.22+2.55*(x/3.0).powi(2)}else{3.77-(x.abs()-3.0)*1.78}};
   for i in 0..92{let x=-4.6+i as f32*0.1;self.line(p(x,cable(x),z),p(x+0.1,cable(x+0.1),z),if near{4}else{2});}
   for i in 0..19{let x=-4.5+i as f32*0.5;self.line(p(x,0.68,z),p(x,cable(x),z),if near{2}else{1});}
  }
  for x in [-3.0,3.0]{for y in [0.68,2.42,3.95]{self.line(p(x,y,-0.7),p(x,y,0.7),3)} self.glow(p(x,3.95,0.7),if frame%8<4{5}else{4});}
  for i in 0..19{let x=-4.5+i as f32*0.5;self.line(p(x,0.68,-0.7),p(x,0.68,0.7),2);}
  // Decorative bidirectional light motion. Does not assert measured throughput.
  let speed=if working{0.38}else{0.14};
  let pos=(frame as f32*speed).rem_euclid(9.2)-4.6;
  self.glow(p(pos,0.88,0.7),5);self.glow(p(-pos,0.88,-0.7),6);
 }
 fn lines(&self)->Vec<String>{
  const COLORS:[&str;7]=["","38;5;24","38;5;61","38;5;39","38;5;51","1;38;5;123","1;38;5;213"];
  (0..self.h).map(|y|{let mut s=String::new();let mut last=0u8;for c in &self.grid[y*self.w..(y+1)*self.w]{
   if c.shade!=last{if c.shade==0{s.push_str("\x1b[0m")}else{s.push_str(&format!("\x1b[{}m",COLORS[c.shade as usize]))}last=c.shade}
   s.push(if c.dots==0{' '}else{char::from_u32(0x2800+c.dots as u32).unwrap()});
  }if last!=0{s.push_str("\x1b[0m")}s}).collect()
 }
}
fn paint(s:&str,code:&str)->String{format!("\x1b[{code}m{s}\x1b[0m")}
fn fit(s:&str,w:usize)->String{s.chars().take(w).collect()}
fn center(s:&str,w:usize)->String{let body=fit(s,w);format!("{}{}"," ".repeat(w.saturating_sub(body.chars().count())/2),body)}
fn lane_status(l:Lane)->(&'static str,&'static str){if l.needs_attention>0{("REVIEW","1;38;5;220")}else if l.working>0{("WORKING","1;38;5;51")}else if l.waiting>0{("QUEUED","1;38;5;141")}else{("READY","1;38;5;120")}}
fn lane_lines(name:&str,l:Lane,w:usize)->Vec<String>{
 let (label,col)=lane_status(l);let mut out=vec![format!("{}  {}",paint(&fit(name,w.saturating_sub(label.len()+2)),"1;38;5;255"),paint(label,col))];
 let counts=format!("Done {}  Queue {}  Active {}  Review {}{}{}",l.completed,l.waiting,l.working,l.needs_attention,if l.abandoned>0{format!("  Abandoned {}",l.abandoned)}else{String::new()},if l.failed>0{format!("  Failed {}",l.failed)}else{String::new()});
 if counts.chars().count()<=w{out.push(paint(&counts,"38;5;252"))}else{
  out.push(paint(&fit(&format!("Done {} | Queue {}",l.completed,l.waiting),w),"38;5;252"));
  out.push(paint(&fit(&format!("Active {} | Review {}",l.working,l.needs_attention),w),"38;5;252"));
  if l.failed>0{out.push(paint(&fit(&format!("Failed {}",l.failed),w),"38;5;252"));}
  if l.abandoned>0{out.push(paint(&fit(&format!("Abandoned {} (no replay)",l.abandoned),w),"38;5;252"));}
 }out
}
// GitHub V3 state is observational only: no authentication, request data,
// remote calls, worker ownership or service mutation in the dashboard.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum GithubService { Running, Stopped, Unverified }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct GithubCounts { queued:u8,active:u8,receipts:u8,pending:u8,review:u8 }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct GithubLocal {service:GithubService,age:Option<u64>,counts:Option<GithubCounts>}
const GITHUB_JOURNAL:&str="/root/.local/state/eclipse-rust-v3/v3-journal.sqlite";
const GITHUB_SERVICE:&str="/data/data/com.termux/files/home/.eclipse-services/eclipse-execution";
fn bounded_file(path:&std::path::Path,cap:u64)->Option<Vec<u8>> {
 use std::io::Read;
 let m=std::fs::symlink_metadata(path).ok()?;
 if !m.is_file()||m.len()>cap{return None}
 let mut bytes=Vec::new();
 std::fs::File::open(path).ok()?.take(cap+1).read_to_end(&mut bytes).ok()?;
 if bytes.len()as u64>cap{return None}Some(bytes)
}
fn valid_native_entry(raw:&[u8])->bool {
 let Ok(s)=std::str::from_utf8(raw)else{return false};
 let prefix="#!/data/data/com.termux/files/usr/bin/sh\nexec 2>&1\nexec /data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release run-worker ";
 s.strip_prefix(prefix).and_then(|r|r.strip_suffix('\n')).is_some_and(|token|token.len()==64&&token.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum RunitState {Down,Up(u32),Unknown}
fn runit_state(raw:&[u8])->RunitState {
 // runsv's fixed 20-byte supervise/status format, PID little endian.
 if raw.len()!=20{return RunitState::Unknown}
 let pid=u32::from_le_bytes(raw[12..16].try_into().unwrap());
 match (raw[19],pid) { (0,0)=>RunitState::Down,(1,p) if p>0=>RunitState::Up(p),_=>RunitState::Unknown }
}
fn local_service(root:&std::path::Path)->GithubService {
 if !bounded_file(&root.join("run"),8192).is_some_and(|b|valid_native_entry(&b)){return GithubService::Unverified}
 let p=root.join("supervise/status");
 let Some(raw)=bounded_file(&p,20)else{return GithubService::Unverified};
 match runit_state(&raw){
  RunitState::Down=>GithubService::Stopped,
  RunitState::Up(pid)=>{
   // No command line text is retained or exposed. A reused PID or an
   // older worker must not appear as a confirmed V3 service.
   let proc_path=std::path::PathBuf::from(format!("/proc/{pid}/cmdline"));
   let Some(args)=bounded_file(&proc_path,8192)else{return GithubService::Unverified};
   let mut exact=false;let mut serve=false;
   for arg in args.split(|b|*b==0){if arg.starts_with(b"/root/.local/state/eclipse-rust-v3/release-")&&arg.ends_with(b"/github_production_v3"){exact=true}if arg==b"serve"{serve=true}}
   if exact&&serve&&bounded_file(&p,20).as_deref()==Some(raw.as_slice()){GithubService::Running}else{GithubService::Unverified}
  }
  RunitState::Unknown=>GithubService::Unverified
 }
}
fn read_local_counts(c:&rusqlite::Connection,now:u64)->Option<(Option<u64>,GithubCounts)>{
 let floor:i64=c.query_row("SELECT floor FROM v3_control WHERE singleton=1",[],|r|r.get(0)).ok()?;
 let age=u64::try_from(floor).ok().and_then(|f|if f>0{now.checked_sub(f)}else{None});
 let mut counts=GithubCounts{queued:0,active:0,receipts:0,pending:0,review:0};
 let mut stmt=c.prepare("SELECT s.slot,s.request_id IS NULL,r.state,p.published FROM slots s LEFT JOIN requests r ON r.id=s.request_id AND r.slot=s.slot AND r.generation=s.generation LEFT JOIN v3_payloads p ON p.id=r.id ORDER BY s.slot LIMIT 5").ok()?;
 let mut rows=stmt.query([]).ok()?;let mut n=0;
 while let Some(r)=rows.next().ok()?{n+=1;
  let i:i64=r.get(0).ok()?;let empty:bool=r.get(1).ok()?;let state:Option<String>=r.get(2).ok()?;let published:Option<i64>=r.get(3).ok()?;
  if i!=n||n>4{return None}
  match(empty,state.as_deref(),published){
   (true,None,None)=>(),(false,Some("queued"),Some(0))=>counts.queued+=1,(false,Some("running"),Some(0))=>counts.active+=1,
   (false,Some("complete"),Some(1))=>counts.receipts+=1,(false,Some("complete"),Some(0))=>counts.pending+=1,
   (false,Some("uncertain"),Some(0))=>counts.review+=1,_=>return None
  }
 }
 if n!=4{return None}Some((age,counts))
}
fn github_sample()->Option<GithubLocal>{
 use std::{path::Path,time::{SystemTime,UNIX_EPOCH}};
 use rusqlite::{Connection,OpenFlags};
 let path=Path::new(GITHUB_JOURNAL);
 if !path.exists(){return None}
 let service=local_service(Path::new(GITHUB_SERVICE));
 let unavailable=GithubLocal{service,age:None,counts:None};
 let Ok(m)=std::fs::symlink_metadata(path)else{return Some(unavailable)};
 if !m.is_file()||path.canonicalize().ok().as_deref()!=Some(path){return Some(unavailable)}
 // Require existing WAL companions for live observation. Never create a DB,
 // run schema migrations, issue checkpoint commands or use a stale immutable DB.
 if !Path::new(&format!("{GITHUB_JOURNAL}-wal")).is_file()||!Path::new(&format!("{GITHUB_JOURNAL}-shm")).is_file(){return Some(unavailable)}
 let Ok(c)=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX)else{return Some(unavailable)};
 if c.busy_timeout(Duration::from_millis(35)).is_err(){return Some(unavailable)}
 if c.execute_batch("PRAGMA query_only=ON;").is_err(){return Some(unavailable)}
 let Ok(now)=SystemTime::now().duration_since(UNIX_EPOCH)else{return Some(unavailable)};
 match read_local_counts(&c,now.as_secs()){Some((age,counts))=>Some(GithubLocal{service,age,counts:Some(counts)}),None=>Some(unavailable)}
}
fn github_line(g:GithubLocal,w:usize)->String{
 let (label,color)=match(g.service,g.age) {
  (GithubService::Stopped,_)=>("stopped","38;5;220"),
  (GithubService::Running,Some(age))if age<=45=>("active","38;5;120"),
  (GithubService::Running,_)=>("check activity","38;5;220"),
  (GithubService::Unverified,Some(age))if age<=45=>("recent activity","38;5;250"),
  _=>("unverified","38;5;220")
 };
 let detail=match g.counts {
  Some(c)if w>=64=>format!(" | Queue {} Active {} Receipts {} Pending {} Review {}",c.queued,c.active,c.receipts,c.pending,c.review),
  Some(c)if c.review>0=>format!(" H{} Q{} A{} R{} P{}",c.review,c.queued,c.active,c.receipts,c.pending),
  Some(c)=>format!(" Q{} A{} R{} P{}",c.queued,c.active,c.receipts,c.pending),None=>String::new()
 };
 paint(&fit(&format!("GitHub {label}{detail}"),w),color)
}

pub fn frame_lines(d:Option<Dashboard>,cols:usize,rows:usize,frame:u64,standing:Option<bool>,role:ViewRole,notice:Notice)->Vec<String>{frame_lines_transport(d,cols,rows,frame,standing,role,notice,None)}
fn frame_lines_transport(d:Option<Dashboard>,cols:usize,rows:usize,frame:u64,standing:Option<bool>,role:ViewRole,notice:Notice,transport:Option<TransportState>)->Vec<String>{frame_lines_github(d,cols,rows,frame,standing,role,notice,transport,None)}
fn frame_lines_github(d:Option<Dashboard>,cols:usize,rows:usize,frame:u64,standing:Option<bool>,role:ViewRole,notice:Notice,transport:Option<TransportState>,github:Option<GithubLocal>)->Vec<String>{
 let w=cols.clamp(1,100); if w<24||rows<14{return vec![paint(&fit("ECLIPSE BRIDGE",w),"1;36"),fit("Expand terminal for live view",w)]}
 let mut out=vec![paint(&center("E C L I P S E",w),"1;38;5;51"),paint(&center("RUST  |  LIVE BRIDGE",w),"1;38;5;255")];
 let work=d.is_some_and(|x|x.status==Status::Working)||notice==Notice::Authorized;
 let extra=d.map_or(0,|x|usize::from(x.chatgpt.abandoned>0)+usize::from(x.gemini.abandoned>0)+usize::from(x.chatgpt.failed>0)+usize::from(x.gemini.failed>0));
 let h=rows.saturating_sub((if w<40{13}else{11})+usize::from(transport.is_some())+usize::from(github.is_some())+extra).clamp(2,10);
 let aw=w.min(86);let mut scene=Scene::new(aw,h,frame);scene.build(frame,work);
 for line in scene.lines(){out.push(format!("{}{}"," ".repeat((w-aw)/2),line))}
 out.push(paint(&center("GOOGLE DOCS  <->  TERMUX",w),"38;5;117"));
 out.push(paint(&"─".repeat(w),"38;5;24"));
 if let Some(d)=d{out.extend(lane_lines("ChatGPT",d.chatgpt,w));out.extend(lane_lines("Gemini",d.gemini,w));}
 else{out.push(paint("Loading worker status...","38;5;220"));}
 let policy=match standing{Some(true)=>"Saved command scope active",Some(false)=>"Local review mode",None=>"Live status view"};
 let event=match notice{Notice::Ready=>"Ready for work",Notice::Authorized=>"Next request authorized",Notice::Confirmed=>"Result confirmed",Notice::Waiting=>"Waiting for requests",Notice::Attention=>"Check connection or review"};
 if let Some(g)=github{out.push(github_line(g,w));}
 out.push(paint(&fit(&format!("{policy} | {event}"),w),"38;5;120"));
 if let Some(t)=transport{out.push(paint(&fit(t.label(),w),if t==TransportState::Online{"38;5;120"}else{"38;5;220"}));}
 out.push(paint(&fit(match role{ViewRole::Worker if transport.is_some()=>"Ctrl+C: stop Bridge safely",ViewRole::Worker=>"Ctrl+C: stop worker safely",ViewRole::Viewer=>"Ctrl+C: close view only"},w),"38;5;250"));
 out.truncate(rows.saturating_sub(1));out
}
fn dimensions()->(usize,usize){let mut ws:libc::winsize=unsafe{std::mem::zeroed()};if unsafe{libc::ioctl(libc::STDOUT_FILENO,libc::TIOCGWINSZ,&mut ws)}==0&&ws.ws_col>0&&ws.ws_row>0{(ws.ws_col as usize,ws.ws_row as usize)}else{(80,24)}}
#[derive(Clone,Copy)]
struct State{dashboard:Option<Dashboard>,standing:Option<bool>,notice:Notice,transport:Option<TransportState>}
pub struct LiveView{shared:Arc<Mutex<State>>,stop:Arc<AtomicBool>,thread:Option<JoinHandle<()>>}
impl LiveView{
 pub fn start(role:ViewRole,standing:Option<bool>)->Self{
  let shared=Arc::new(Mutex::new(State{dashboard:None,standing,notice:Notice::Ready,transport:None}));let stop=Arc::new(AtomicBool::new(false));
  let enabled=io::stdout().is_terminal()&&std::env::var_os("NO_COLOR").is_none()&&std::env::var("TERM").map_or(true,|v|v!="dumb");
  let join=if enabled{let(s,halt)=(shared.clone(),stop.clone());thread::Builder::new().name("bridge-visual-ui".into()).spawn(move||{
   // Alternate screen and cursor restoration are owned by this one thread.
   struct Restore;impl Drop for Restore{fn drop(&mut self){let _=write!(io::stdout(),"\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l");let _=io::stdout().flush();}}
   let _restore=Restore;let _=write!(io::stdout(),"\x1b[?1049h\x1b[?25l\x1b[?7l");let _=io::stdout().flush();
   let mut frame=0u64;let mut prior:Vec<String>=Vec::new();let mut last_size=(0usize,0usize);
   let mut github=github_sample();let mut github_checked=std::time::Instant::now();
   while !halt.load(Ordering::Acquire){
    let (w,h)=dimensions();let state=match s.lock(){Ok(v)=>*v,Err(_)=>break};
    if github_checked.elapsed()>=Duration::from_secs(5){github=github_sample();github_checked=std::time::Instant::now();}
    let lines=frame_lines_github(state.dashboard,w,h,frame,state.standing,role,state.notice,state.transport,github);
    let mut delta=String::new();if last_size!=(w,h){delta.push_str("\x1b[2J");prior.clear();last_size=(w,h)}
    for (i,line) in lines.iter().enumerate(){if prior.get(i)!=Some(line){delta.push_str(&format!("\x1b[{};1H{}\x1b[0m\x1b[K",i+1,line));}}
    for i in lines.len()..prior.len(){delta.push_str(&format!("\x1b[{};1H\x1b[K",i+1));}
    if !delta.is_empty(){let mut out=io::stdout().lock();if out.write_all(delta.as_bytes()).and_then(|_|out.flush()).is_err(){break}}
    prior=lines;frame=frame.wrapping_add(1);
    let busy=state.dashboard.is_some_and(|d|d.status==Status::Working)||state.notice==Notice::Authorized;
    for _ in 0..if busy{4}else{6}{if halt.load(Ordering::Acquire){break}thread::sleep(Duration::from_millis(50));}
   }
  }).ok()}else{None};
  Self{shared,stop,thread:join}
 }
 pub fn active(&self)->bool{self.thread.is_some()}
 pub fn snapshot(&self,d:Dashboard){if let Ok(mut s)=self.shared.lock(){s.dashboard=Some(d)}}
 pub fn notice(&self,n:Notice){if let Ok(mut s)=self.shared.lock(){s.notice=n}}
 pub fn standing(&self,v:Option<bool>){if let Ok(mut s)=self.shared.lock(){s.standing=v}}
 pub fn transport(&self,v:Option<TransportState>){if let Ok(mut s)=self.shared.lock(){s.transport=v}}
}
impl Drop for LiveView{fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(j)=self.thread.take(){let _=j.join();}}}
#[cfg(test)]
mod tests{
 use super::*;use crate::terminal_dashboard::{Lane,LastEvent,NextAction};
 fn shape()->Dashboard{Dashboard{status:Status::Working,chatgpt:Lane::new(1,1,3,0,LastEvent::Started),gemini:Lane::new(0,0,2,0,LastEvent::ReceiptConfirmed),next_action:NextAction::WaitForRequests}}
 fn strip(s:&str)->String{let mut out=String::new();let mut c=s.chars();while let Some(x)=c.next(){if x=='\x1b'{assert_eq!(c.next(),Some('['));for y in c.by_ref(){if y=='m'{break}}}else{out.push(x)}}out}
 #[test]fn projected_bridge_animated_and_visible(){let a=frame_lines(Some(shape()),60,24,0,Some(true),ViewRole::Worker,Notice::Ready);let b=frame_lines(Some(shape()),60,24,17,Some(true),ViewRole::Worker,Notice::Ready);assert_ne!(a,b);assert!(a.join("").chars().any(|c|('⠀'..='⣿').contains(&c)));assert!(a.join("").contains("ChatGPT"));assert!(a.join("").contains("Gemini"));}
 #[test]fn addressed_failure_is_visible_without_review(){let mut d=shape();d.chatgpt.needs_attention=0;d.chatgpt.failed=2;for w in [24,36,80]{let lines=frame_lines_transport(Some(d),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online));assert!(lines.join("").contains("Failed 2"));assert!(lines.join("").contains("Review 0"));assert!(lines.iter().all(|x|strip(x).chars().count()<=w));}}
 #[test]fn abandoned_review_is_separate_from_completed(){let mut d=shape();d.chatgpt.abandoned=1;for w in [24,36,80]{let lines=frame_lines_transport(Some(d),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online));assert!(lines.join("").contains("Abandoned 1"));assert!(lines.iter().all(|x|strip(x).chars().count()<=w));}}
 #[test]fn managed_transport_status_visible_compact(){for w in [24,30,36,60,80]{let lines=frame_lines_transport(Some(shape()),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online));assert!(lines.join("").contains("HTTPS online"));assert!(lines.iter().all(|v|strip(v).chars().count()<=w));}}
 #[test]fn github_runit_state_fails_closed(){let mut raw=[0u8;20];assert_eq!(runit_state(&raw),RunitState::Down);raw[12..16].copy_from_slice(&123u32.to_le_bytes());raw[19]=1;assert_eq!(runit_state(&raw),RunitState::Up(123));raw[19]=2;assert_eq!(runit_state(&raw),RunitState::Unknown);assert_eq!(runit_state(&raw[..19]),RunitState::Unknown);}
 #[test]fn github_status_counts_slots_only_and_fails_on_bad_state(){let c=rusqlite::Connection::open_in_memory().unwrap();c.execute_batch("CREATE TABLE v3_control(singleton INTEGER,floor INTEGER);INSERT INTO v3_control VALUES(1,100);CREATE TABLE slots(slot INTEGER,request_id TEXT,generation INTEGER);CREATE TABLE requests(id TEXT,slot INTEGER,generation INTEGER,state TEXT);CREATE TABLE v3_payloads(id TEXT,published INTEGER);INSERT INTO slots VALUES(1,'a',1),(2,'b',1),(3,'c',1),(4,NULL,0);INSERT INTO requests VALUES('a',1,1,'queued'),('b',2,1,'complete'),('c',3,1,'uncertain'),('history',4,3,'complete');INSERT INTO v3_payloads VALUES('a',0),('b',1),('c',0),('history',1);").unwrap();let(age,k)=read_local_counts(&c,110).unwrap();assert_eq!(age,Some(10));assert_eq!(k,GithubCounts{queued:1,active:0,receipts:1,pending:0,review:1});assert_eq!(read_local_counts(&c,90).unwrap().0,None);c.execute("UPDATE requests SET state='bad' WHERE id='a'",[]).unwrap();assert!(read_local_counts(&c,110).is_none());}
 #[test]fn github_status_never_implies_service_up_without_evidence(){let counts=GithubCounts{queued:1,active:0,receipts:0,pending:0,review:0};let local=GithubLocal{service:GithubService::Unverified,age:Some(5),counts:Some(counts)};assert!(strip(&github_line(local,80)).contains("recent activity"));assert!(!strip(&github_line(local,80)).contains("GitHub active"));let stale=GithubLocal{service:GithubService::Running,age:Some(200),counts:None};assert!(strip(&github_line(stale,80)).contains("check activity"));}
 #[test]fn github_status_integrated_compact_and_redacted(){let g=GithubLocal{service:GithubService::Running,age:Some(3),counts:Some(GithubCounts{queued:1,active:2,receipts:1,pending:0,review:0})};for w in [24,30,36,60,80]{let lines=frame_lines_github(Some(shape()),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online),Some(g));assert!(lines.join("").contains("GitHub active"));assert!(lines.join("").contains("HTTPS online"));assert!(lines.len()<24);assert!(lines.iter().all(|v|strip(v).chars().count()<=w));let text=lines.join("\n");assert!(!text.contains("/root/")&&!text.contains("token")&&!text.contains("fingerprint"));}}
 #[test]fn mobile_and_wide_frames_fit_without_secrets(){for w in [24,30,36,40,60,80,120]{for h in [14,16,20,24,40]{let lines=frame_lines(Some(shape()),w,h,7,Some(true),ViewRole::Viewer,Notice::Confirmed);assert!(lines.len()<h);for line in &lines{assert!(strip(line).chars().count()<=w);}let s=lines.join("\n");assert!(!s.contains("/root/")&&!s.contains("token")&&!s.contains("fingerprint"));}}}
}
