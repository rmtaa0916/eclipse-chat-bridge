use std::{io::{Read,Write},net::TcpStream,os::fd::AsRawFd,time::{Duration,Instant},process::{Child,ChildStdin,ChildStdout,Command,Stdio},sync::{Mutex,OnceLock}};
unsafe extern "C" { fn fcntl(fd:i32,cmd:i32,arg:i32)->i32; }
const TOOLS:&str=include_str!("sculta/tools.json");
struct Worker { child:Child, input:ChildStdin, output:ChildStdout }
impl Worker {
 fn launch(path:&str)->std::io::Result<Self>{
  let mut child=Command::new("python3").arg("-u").arg(path).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
  let input=child.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
  let output=child.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
  Ok(Self{child,input,output})
 }
 fn call(&mut self,request:&str)->std::io::Result<String>{
  use std::io::{Error,ErrorKind};
  if request.len()>1048576{return Err(ErrorKind::InvalidData.into())}
  for fd in [self.input.as_raw_fd(),self.output.as_raw_fd()] {
   let flags=unsafe{fcntl(fd,3,0)};
   if flags<0 || unsafe{fcntl(fd,4,flags|2048)}<0{return Err(Error::last_os_error())}
  }
  let deadline=Instant::now()+Duration::from_secs(40);
  let data=format!("{}\n",request);
  let mut pending=data.as_bytes();
  while !pending.is_empty(){
   if Instant::now()>=deadline{return Err(ErrorKind::TimedOut.into())}
   match self.input.write(pending){
    Ok(0)=>return Err(ErrorKind::WriteZero.into()),
    Ok(n)=>pending=&pending[n..],
    Err(e) if matches!(e.kind(),ErrorKind::WouldBlock|ErrorKind::Interrupted)=>std::thread::sleep(Duration::from_millis(10)),
    Err(e)=>return Err(e),
   }
  }
  let mut line=Vec::new();let mut buf=[0u8;8192];
  loop{
   if Instant::now()>=deadline{return Err(ErrorKind::TimedOut.into())}
   match self.output.read(&mut buf){
    Ok(0)=>return Err(ErrorKind::UnexpectedEof.into()),
    Ok(n)=>{
     line.extend_from_slice(&buf[..n]);
     if line.len()>1048576{return Err(ErrorKind::InvalidData.into())}
     if let Some(i)=line.iter().position(|b|*b==b'\n'){
      if i+1!=line.len(){return Err(ErrorKind::InvalidData.into())}
      return String::from_utf8(line).map_err(|_|ErrorKind::InvalidData.into())
     }
    },
    Err(e) if matches!(e.kind(),ErrorKind::WouldBlock|ErrorKind::Interrupted)=>std::thread::sleep(Duration::from_millis(10)),
    Err(e)=>return Err(e),
   }
  }
 }
}
impl Drop for Worker{fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}
static SESSION:OnceLock<Mutex<Option<Worker>>>=OnceLock::new();
pub fn enabled()->bool{std::env::var("ECLIPSE_SCULTA_ENABLED").as_deref()==Ok("1")}
pub fn is_tool(s:&str)->bool{matches!(s,"\"sculta_eval\""|"\"sculta_inspect\""|"\"sculta_tx\""|"\"sculta_export\"")}
pub fn extend_list(original:&str)->String{
 if !enabled(){return original.to_owned()}
 format!("{},{}]}}",original.strip_suffix("]}").unwrap_or(original),TOOLS.trim().trim_start_matches('[').trim_end_matches(']'))
}
pub fn dispatch(mut socket:TcpStream,rid:String,request:String){
 let path=std::env::var("ECLIPSE_SCULTA_WORKER").ok()
    .filter(|p|p.starts_with("/root/projects/") && p.ends_with("/native-mcp/sculta/worker.py")
        && std::path::Path::new(p).is_file());
 if path.is_none(){
  super::reply(&mut socket,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"OWNER_SCULTA_WORKER_REQUIRED"}}],"isError":true}}}}"#,rid));
  return
 }
 let worker_path=path.unwrap();
 let busy=r#"{"content":[{"type":"text","text":"Sculta busy; retry only with the same operation ID"}],"isError":true}"#;
 let uncertain=r#"{"content":[{"type":"text","text":"Sculta worker unavailable or uncertain; recover using the same operation ID; no replay performed"}],"isError":true}"#;
 let result=match SESSION.get_or_init(||Mutex::new(None)).try_lock(){
  Ok(mut slot)=>{
   if slot.is_none(){*slot=Worker::launch(&worker_path).ok();}
   match slot.as_mut().map(|w|w.call(&request)){Some(Ok(r))=>r,None|Some(Err(_))=>{*slot=None;uncertain.to_owned()}}
  },Err(_)=>busy.to_owned()
 };
 super::reply(&mut socket,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,rid,result.trim()));
}
