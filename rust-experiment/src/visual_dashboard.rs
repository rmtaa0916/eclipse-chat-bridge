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
 let counts=format!("Done {}  Queue {}  Active {}  Review {}{}",l.completed,l.waiting,l.working,l.needs_attention,if l.abandoned>0{format!("  Abandoned {}",l.abandoned)}else{String::new()});
 if counts.chars().count()<=w{out.push(paint(&counts,"38;5;252"))}else{
  out.push(paint(&fit(&format!("Done {} | Queue {}",l.completed,l.waiting),w),"38;5;252"));
  out.push(paint(&fit(&format!("Active {} | Review {}",l.working,l.needs_attention),w),"38;5;252"));
  if l.abandoned>0{out.push(paint(&fit(&format!("Abandoned {} (no replay)",l.abandoned),w),"38;5;252"));}
 }out
}
pub fn frame_lines(d:Option<Dashboard>,cols:usize,rows:usize,frame:u64,standing:Option<bool>,role:ViewRole,notice:Notice)->Vec<String>{frame_lines_transport(d,cols,rows,frame,standing,role,notice,None)}
fn frame_lines_transport(d:Option<Dashboard>,cols:usize,rows:usize,frame:u64,standing:Option<bool>,role:ViewRole,notice:Notice,transport:Option<TransportState>)->Vec<String>{
 let w=cols.clamp(1,100); if w<24||rows<14{return vec![paint(&fit("ECLIPSE BRIDGE",w),"1;36"),fit("Expand terminal for live view",w)]}
 let mut out=vec![paint(&center("E C L I P S E",w),"1;38;5;51"),paint(&center("RUST  |  LIVE BRIDGE",w),"1;38;5;255")];
 let work=d.is_some_and(|x|x.status==Status::Working)||notice==Notice::Authorized;
 let extra=d.map_or(0,|x|usize::from(x.chatgpt.abandoned>0)+usize::from(x.gemini.abandoned>0));
 let h=rows.saturating_sub((if w<40{13}else{11})+usize::from(transport.is_some())+extra).clamp(2,10);
 let aw=w.min(86);let mut scene=Scene::new(aw,h,frame);scene.build(frame,work);
 for line in scene.lines(){out.push(format!("{}{}"," ".repeat((w-aw)/2),line))}
 out.push(paint(&center("GOOGLE DOCS  <->  TERMUX",w),"38;5;117"));
 out.push(paint(&"─".repeat(w),"38;5;24"));
 if let Some(d)=d{out.extend(lane_lines("ChatGPT",d.chatgpt,w));out.extend(lane_lines("Gemini",d.gemini,w));}
 else{out.push(paint("Loading worker status...","38;5;220"));}
 let policy=match standing{Some(true)=>"Saved command scope active",Some(false)=>"Local review mode",None=>"Live status view"};
 let event=match notice{Notice::Ready=>"Ready for work",Notice::Authorized=>"Next request authorized",Notice::Confirmed=>"Result confirmed",Notice::Waiting=>"Waiting for requests",Notice::Attention=>"Check connection or review"};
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
   while !halt.load(Ordering::Acquire){
    let (w,h)=dimensions();let state=match s.lock(){Ok(v)=>*v,Err(_)=>break};
    let lines=frame_lines_transport(state.dashboard,w,h,frame,state.standing,role,state.notice,state.transport);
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
 #[test]fn abandoned_review_is_separate_from_completed(){let mut d=shape();d.chatgpt.abandoned=1;for w in [24,36,80]{let lines=frame_lines_transport(Some(d),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online));assert!(lines.join("").contains("Abandoned 1"));assert!(lines.iter().all(|x|strip(x).chars().count()<=w));}}
 #[test]fn managed_transport_status_visible_compact(){for w in [24,30,36,60,80]{let lines=frame_lines_transport(Some(shape()),w,24,7,Some(true),ViewRole::Worker,Notice::Waiting,Some(TransportState::Online));assert!(lines.join("").contains("HTTPS online"));assert!(lines.iter().all(|v|strip(v).chars().count()<=w));}}
 #[test]fn mobile_and_wide_frames_fit_without_secrets(){for w in [24,30,36,40,60,80,120]{for h in [14,16,20,24,40]{let lines=frame_lines(Some(shape()),w,h,7,Some(true),ViewRole::Viewer,Notice::Confirmed);assert!(lines.len()<h);for line in &lines{assert!(strip(line).chars().count()<=w);}let s=lines.join("\n");assert!(!s.contains("/root/")&&!s.contains("token")&&!s.contains("fingerprint"));}}}
}
