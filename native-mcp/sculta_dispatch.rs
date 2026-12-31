use std::{io::{BufRead,BufReader,Read,Write},net::TcpStream,process::{Child,ChildStdin,ChildStdout,Command,Stdio},sync::{Mutex,OnceLock}};
const TOOLS:&str=include_str!("sculta/tools.json");
struct Worker { child:Child, input:ChildStdin, output:BufReader<ChildStdout> }
impl Worker {
 fn launch(path:&str)->std::io::Result<Self>{
  let mut child=Command::new("python3").arg("-u").arg(path).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
  let input=child.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
  let output=BufReader::new(child.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?);
  Ok(Self{child,input,output})
 }
 fn call(&mut self,request:&str)->std::io::Result<String>{
  self.input.write_all(request.as_bytes())?;self.input.write_all(b"\n")?;self.input.flush()?;
  let mut line=Vec::new();self.output.by_ref().take(1048577).read_until(b'\n',&mut line)?;
  if line.is_empty()||line.len()>1048576||line.last()!=Some(&b'\n'){return Err(std::io::ErrorKind::InvalidData.into())}
  String::from_utf8(line).map_err(|_|std::io::ErrorKind::InvalidData.into())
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
