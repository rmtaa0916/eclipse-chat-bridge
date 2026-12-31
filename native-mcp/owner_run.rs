mod sculta_dispatch;
mod device_readiness;
mod device_runtime;
mod device_screen_guard;
mod device_dispatch;
use std::{env,fs,io::{self,Read,Write},net::{TcpListener,TcpStream},path::Path,process::{Command,Stdio},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const STATE:&str="/root/.local/state/eclipse-chat-bridge";
const MAX:usize=32768;
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
fn reply(s:&mut TcpStream,code:&str,b:&str){let _=write!(s,"HTTP/1.1 {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",code,b.as_bytes().len(),b);}
fn state(id:&str,v:&str)->String{format!(r#"{{"state":"{}","request_id":"{}","receipt_source":"legacy_guarded_docs_queue"}}"#,v,id)}
fn jq(path:&Path,f:&str,args:&[&str])->Option<String>{let o=Command::new("jq").args(["-ce"]).args(args).arg(f).arg(path).stderr(Stdio::null()).output().ok()?;if !o.status.success(){return None}Some(String::from_utf8(o.stdout).ok()?.trim().to_owned())}
fn row(id:&str)->String{let q=format!("SELECT status||'|'||doc_synced FROM queue WHERE id='{}' AND protocol='chatgpt' AND doc_id='1N_TYeHUTexHaU2eiZ40hMWsaNNl-GaZJ-6H1MxHPPYM';",id);Command::new("sqlite3").args(["-readonly",&format!("{}/bridge_queue.db",STATE),&q]).output().ok().filter(|x|x.status.success()).map(|x|String::from_utf8_lossy(&x.stdout).trim().to_owned()).unwrap_or_default()}
fn report(id:&str,dir:&Path,wait:bool)->String{
 let deadline=Instant::now()+Duration::from_secs(if wait{12}else{0});
 loop{
  let r=row(id);
  if r.starts_with("DECLINED|"){
   let synced=r.split('|').nth(1)==Some("1");
   return format!(r#"{{"state":"BRIDGE_TERMINAL_RECEIPT","request_id":"{}","queue_state":"DECLINED","doc_synced":{},"receipt_source":"legacy_guarded_docs_queue","bridge_status":"declined","exit_code":null,"output":""}}"#,id,synced)
  }
  if ["COMPLETED","FAILED","ERROR","INTERRUPTED"].iter().any(|v|r.starts_with(&format!("{}|",v))){
   let mut q=r.split('|');let st=q.next().unwrap_or("UNKNOWN");let sync=q.next().unwrap_or("0");
   let path=Path::new(STATE).join("results").join(format!("{}.json",id));
   let f=r#"select(type=="object" and .action=="run" and (.status|type=="string"))|{state:"BRIDGE_TERMINAL_RECEIPT",request_id:$id,queue_state:$st,doc_synced:($sync=="1"),receipt_source:"legacy_guarded_docs_queue",bridge_status:.status,exit_code:(.result.exit_code//null),output:((.result.output//.error//"")|tostring|.[0:6000]),truncated:((.result.truncated//false) or ((.result.output//.error//"")|tostring|length>6000))}"#;
   if let Some(v)=jq(&path,f,&["--arg","id",id,"--arg","st",st,"--arg","sync",sync]){return v}
   return state(id,"BRIDGE_TERMINAL_RECEIPT_UNAVAILABLE")
  }
  if Instant::now()>=deadline{let st=if r.starts_with("QUEUED|"){"QUEUED"}else if r.starts_with("RUNNING|"){"RUNNING"}else if r.is_empty(){"NOT_YET_OBSERVED"}else{"OTHER"};let a=fs::read_to_string(dir.join("attempts").join(format!("{}.state",id))).ok().filter(|v|v=="APPEND_CONFIRMED"||v=="APPEND_UNCERTAIN_NO_REPLAY").unwrap_or_else(||"ATTEMPT_RECORDED".to_owned());return format!(r#"{{"state":"PENDING_STATUS_ONLY","request_id":"{}","queue_state":"{}","admission":"{}","receipt_source":"legacy_guarded_docs_queue"}}"#,id,st,a)}
  thread::sleep(Duration::from_millis(500));
 }
}
fn verify(dir:&Path,body:&[u8],sig:&[u8])->bool{
 let m=dir.join("message");let s=dir.join("signature");
 if fs::write(&m,body).is_err()||fs::write(&s,sig).is_err(){return false}
 let ok=Command::new("openssl").args(["pkeyutl","-verify","-rawin","-pubin","-inkey"]).arg(dir.join("public.pem")).arg("-in").arg(&m).arg("-sigfile").arg(&s).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|x|x.success()).unwrap_or(false);
 let _=fs::remove_file(s);ok
}
fn legacy_live()->bool{Command::new("/data/data/com.termux/files/usr/bin/sv").args(["status","/data/data/com.termux/files/usr/var/service/eclipse-bridge"]).output().ok().map(|o|o.status.success()&&String::from_utf8_lossy(&o.stdout).starts_with("run:")).unwrap_or(false)}
fn old_payload(id:&str)->Option<String>{
 let q=format!("SELECT payload FROM queue WHERE id='{}' AND protocol='chatgpt' AND doc_id='1N_TYeHUTexHaU2eiZ40hMWsaNNl-GaZJ-6H1MxHPPYM' AND action='run';",id);
 let o=Command::new("sqlite3").args(["-readonly",&format!("{}/bridge_queue.db",STATE),&q]).output().ok()?;
 if !o.status.success()||o.stdout.is_empty(){return None}
 let mut c=Command::new("jq").args(["-ce","[.id,.action,.cwd,.device_requirement,.timeout_seconds,.script]"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
 c.stdin.take()?.write_all(&o.stdout).ok()?;let got=c.wait_with_output().ok()?;if !got.status.success(){return None}Some(String::from_utf8(got.stdout).ok()?.trim().to_owned())
}
fn run(dir:&Path,id:&str,wait:bool)->String{
 let m=dir.join("message");let p=dir.join("attempts").join(id);
 let canonical=match jq(&m,".request|[.id,.action,.cwd,.device_requirement,.timeout_seconds,.script]",&[]){Some(v)=>v,None=>return state(id,"INVALID_REQUEST")};
 if !row(id).is_empty(){if old_payload(id).as_deref()!=Some(canonical.as_str()){return state(id,"REQUEST_ID_CONFLICT")}return report(id,dir,false)}
 if !legacy_live(){return state(id,"BRIDGE_NOT_RUNNING")}
 // The exact payload fingerprint is retained before contacting Docs, so an ambiguous append never replays.
 let mut child=match Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn(){Ok(c)=>c,Err(_)=>return state(id,"JOURNAL_ERROR")};
 if child.stdin.take().unwrap().write_all(canonical.as_bytes()).is_err(){return state(id,"JOURNAL_ERROR")}
 let fp=match child.wait_with_output(){Ok(o)if o.status.success()=>String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_owned(),_=>return state(id,"JOURNAL_ERROR")};
 if fp.len()!=64{return state(id,"JOURNAL_ERROR")}
 match fs::OpenOptions::new().write(true).create_new(true).open(&p){
  Ok(mut f)=>{
   if f.write_all(fp.as_bytes()).is_err()||f.sync_all().is_err(){return state(id,"JOURNAL_ERROR")}
   if row(id).is_empty(){
    let a=Command::new("timeout").args(["25","/usr/bin/python3"]).arg(dir.join("append.py")).arg(&m).env("PYTHONDONTWRITEBYTECODE","1").current_dir("/root/projects/eclipse-chat-bridge").stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _=fs::write(dir.join("attempts").join(format!("{}.state",id)),if a.map(|v|v.success()).unwrap_or(false){"APPEND_CONFIRMED"}else{"APPEND_UNCERTAIN_NO_REPLAY"});
   }
  }
  Err(e)if e.kind()==io::ErrorKind::AlreadyExists=>{if fs::read_to_string(&p).ok().as_deref()!=Some(fp.as_str()){return state(id,"REQUEST_ID_CONFLICT")}}
  Err(_)=>return state(id,"JOURNAL_ERROR")
 }
 report(id,dir,wait)
}
fn decode_hex(s:&str)->Option<Vec<u8>>{if s.len()!=128||!s.as_bytes().iter().all(|v|v.is_ascii_hexdigit()){return None}(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).ok()).collect()}
fn handle(mut s:TcpStream,dir:&Path,until:u64){
 let _=s.set_read_timeout(Some(Duration::from_secs(3)));let _=s.set_write_timeout(Some(Duration::from_secs(5)));
 let limit=Instant::now()+Duration::from_secs(6);let mut data=Vec::new();let mut b=[0u8;4096];let end;
 loop{if Instant::now()>limit{return}match s.read(&mut b){Ok(0)|Err(_)=>return,Ok(n)=>{data.extend_from_slice(&b[..n]);if data.len()>MAX+8192{return}if let Some(k)=data.windows(4).position(|x|x==b"\r\n\r\n"){end=k+4;break}}}}
 if end>8192{return}
 let hdr=match std::str::from_utf8(&data[..end]){Ok(v)=>v,Err(_)=>return};let mut ls=hdr.split("\r\n");let line=ls.next().unwrap_or("");
 let mcp=line=="POST /mcp HTTP/1.1"||line=="POST /mcp HTTP/1.0"; if !mcp&&line!="POST /v1/owner-run HTTP/1.1"&&line!="POST /v1/owner-run HTTP/1.0"{reply(&mut s,"404 Not Found",r#"{"state":"NOT_FOUND"}"#);return}
 if now()>=until{reply(&mut s,"410 Gone",r#"{"state":"SESSION_EXPIRED"}"#);return}
 let(mut len,mut sig)=(None,None);for l in ls{if let Some((k,v))=l.split_once(':'){match k.trim().to_ascii_lowercase().as_str(){"content-length"=>{if len.is_some(){return}len=v.trim().parse::<usize>().ok()},"x-eclipse-signature"=>{if sig.is_some(){return}sig=decode_hex(v.trim())},"transfer-encoding"=>return,_=>{}}}}
 let sig=match sig{Some(v)=>v,None=>{reply(&mut s,"401 Unauthorized",r#"{"state":"SIGNATURE_REQUIRED"}"#);return}};
 let len=match len{Some(v)if v>0&&v<=MAX=>v,_=>{reply(&mut s,"400 Bad Request",r#"{"state":"INVALID_LENGTH"}"#);return}};
 while data.len()<end+len{if Instant::now()>limit{return}match s.read(&mut b){Ok(0)|Err(_)=>return,Ok(n)=>{data.extend_from_slice(&b[..n]);if data.len()>MAX+8192{return}}}}
 if data.len()!=end+len{return}
 if !verify(dir,&data[end..],&sig){reply(&mut s,"401 Unauthorized",r#"{"state":"SIGNATURE_INVALID"}"#);return}
 let clock=now();if clock>=until{return}
  if mcp { mcp_dispatch(&mut s,dir,until); return; }
 let val=r#"select(type=="object" and .version==1 and (.id|type=="string" and test("^instant-http-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")) and (.issued_at|type=="number" and floor==.) and (.expires_at|type=="number" and floor==.) and .issued_at <= $now+15 and .issued_at >= $now-120 and .expires_at > $now and .expires_at <= .issued_at+120 and .expires_at <= $until and ((.op=="status" and keys==["expires_at","id","issued_at","op","version"]) or (.op=="run" and keys==["expires_at","id","issued_at","op","request","version"] and .request.id==.id and .request.action=="run" and .request.device_requirement=="background" and (.request|keys==["action","cwd","device_requirement","id","script","timeout_seconds"]) and (.request.cwd|type=="string" and startswith("/") and length<=512 and (contains("\u0000")|not)) and (.request.script|type=="string" and length>0 and length<=12000 and (contains("\u0000")|not)) and (.request.timeout_seconds|type=="number" and floor==. and .>=1 and .<=120))))|[.op,.id]|@tsv"#;
 let m=dir.join("message");let n=clock.to_string();let u=until.to_string();
 let o=Command::new("jq").args(["-er","--argjson","now",&n,"--argjson","until",&u,val]).arg(&m).stderr(Stdio::null()).output();
 let parsed=match o{Ok(o)if o.status.success()=>String::from_utf8_lossy(&o.stdout).trim().to_owned(),_=>{reply(&mut s,"400 Bad Request",r#"{"state":"INVALID_OR_EXPIRED_ENVELOPE"}"#);let _=fs::remove_file(m);return}};
 let (op,id)=match parsed.split_once('\t'){Some(v)=>v,None=>return};
 let result=if op=="run"{run(dir,id,true)}else if dir.join("attempts").join(id).is_file()||!row(id).is_empty(){report(id,dir,false)}else{state(id,"REQUEST_NOT_OBSERVED")};
 let _=fs::remove_file(m);reply(&mut s,"200 OK",&result);
}
fn main()->io::Result<()>{let a:Vec<_>=env::args().collect();if let Some(code)=device_screen_guard::cli(&a){std::process::exit(code)}if a.len()!=3{return Ok(())}let dir=Path::new(&a[1]);let until=a[2].parse::<u64>().unwrap_or(0);let l=TcpListener::bind(("127.0.0.1",0))?;l.set_nonblocking(true)?;println!("{}",l.local_addr()?.port());io::stdout().flush()?;while now()<until{match l.accept(){Ok((s,_))=>handle(s,dir,until),Err(e)if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(70)),Err(_)=>break}}Ok(())}



fn mcp_dispatch(s:&mut TcpStream,dir:&Path,until:u64){
 let m=dir.join("message");
 let filter=r#"select(type=="object" and .jsonrpc=="2.0" and (.method|type=="string") and (.params|type=="object") and (.params.issued_at|type=="number") and (.params.expires_at|type=="number") and .params.issued_at >= $now-120 and .params.issued_at <= $now+15 and .params.expires_at > $now and .params.expires_at <= .params.issued_at+120 and .params.expires_at <= $until)"#;
 let n=now().to_string();let u=until.to_string();
 if jq(&m,filter,&["--argjson","now",&n,"--argjson","until",&u]).is_none(){let _=fs::remove_file(&m);reply(s,"400 Bad Request",r#"{"error":"invalid signed MCP envelope"}"#);return}
 let method=jq(&m,".method",&[]).unwrap_or_default();
 let rid=jq(&m,".id // null",&[]).unwrap_or("null".into());
 let stream=jq(&m,".params.arguments.stream // false",&[]).unwrap_or_default()=="true";
 if device_dispatch::enabled() && method.trim_matches(char::from(34))=="tools/call" {
  let name=jq(&m,".params.name",&[]).unwrap_or_default();
  if device_dispatch::is_tool(&name) {
   let request=jq(&m,".params|{name,arguments}",&[]);
   let _=fs::remove_file(&m);
   if let (Some(request),Ok(socket))=(request,s.try_clone()){
    let id=rid.clone();let _=thread::Builder::new().name("device-mcp".into()).spawn(move||device_dispatch::dispatch(socket,id,request));return
   }
   reply(s,"400 Bad Request",r#"{"error":"invalid Device request"}"#);return
  }
 }
 if sculta_dispatch::enabled() && method.trim_matches(char::from(34))=="tools/call" {
  let name=jq(&m,".params.name",&[]).unwrap_or_default();
  if sculta_dispatch::is_tool(&name) {
   let request=jq(&m,".params|{name,arguments}",&[]);
   let _=fs::remove_file(&m);
   if let (Some(request),Ok(socket))=(request,s.try_clone()){
    let id=rid.clone();let _=thread::Builder::new().name("sculta-mcp".into()).spawn(move||sculta_dispatch::dispatch(socket,id,request));return
   }
   reply(s,"400 Bad Request",r#"{"error":"invalid Sculta request"}"#);return
  }
 }

 if stream && method.trim_matches(char::from(34))=="tools/call" {
 let id=jq(&m,r#"select(.params.name=="eclipse_run_status")|.params.arguments.id|select(type=="string" and test("^instant-http-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))"#,&[]);
 if let Some(v)=id {
 let expiry=jq(&m,".params.expires_at",&[]).and_then(|v|v.parse::<u64>().ok()).unwrap_or(0);
 let _=fs::remove_file(&m);
 if let Ok(socket)=s.try_clone(){let path=dir.to_path_buf();let id=v.trim_matches(char::from(34)).to_owned();let _=thread::Builder::new().name("mcp-status".into()).spawn(move||mcp_stream(socket,path,id,rid,expiry.min(until)));}
 return
 }
 }
 if method.trim_matches(char::from(34))=="tools/call" && jq(&m,".params.name",&[]).as_deref()==Some(r#""eclipse_run""#){
 let envelope=jq(&m,".params.arguments.envelope",&[]);
 if let Some(v)=envelope{
 if fs::write(&m,v).is_ok(){
 let val=r#"select(type=="object" and .version==1 and (.id|type=="string" and test("^instant-http-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")) and (.issued_at|type=="number" and floor==.) and (.expires_at|type=="number" and floor==.) and .issued_at <= $now+15 and .issued_at >= $now-120 and .expires_at > $now and .expires_at <= .issued_at+120 and .expires_at <= $until and ((.op=="status" and keys==["expires_at","id","issued_at","op","version"]) or (.op=="run" and keys==["expires_at","id","issued_at","op","request","version"] and .request.id==.id and .request.action=="run" and .request.device_requirement=="background" and (.request|keys==["action","cwd","device_requirement","id","script","timeout_seconds"]) and (.request.cwd|type=="string" and startswith("/") and length<=512 and (contains("\u0000")|not)) and (.request.script|type=="string" and length>0 and length<=12000 and (contains("\u0000")|not)) and (.request.timeout_seconds|type=="number" and floor==. and .>=1 and .<=120))))|[.op,.id]|@tsv"#;
 let parsed=Command::new("jq").args(["-er","--argjson","now",&n,"--argjson","until",&u,val]).arg(&m).stderr(Stdio::null()).output();
 if let Ok(o)=parsed{if o.status.success(){let parsed=String::from_utf8_lossy(&o.stdout);if let Some(("run",id))=parsed.trim().split_once(char::from(9)){
 let result=run(dir,id,false);let _=fs::remove_file(&m);
 reply(s,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":{}}}]}}}}"#,rid,json_string(&result)));return
 }}}
 }}
 let _=fs::remove_file(&m);reply(s,"400 Bad Request",r#"{"error":"invalid durable run envelope"}"#);return
 }
 let mut error=false;
 let result=match method.trim_matches(char::from(34)){
 "initialize"=>r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"eclipse-native-mcp","version":"0.1.0"}}"#.to_owned(),
 "ping"=>"{}".to_owned(),
 "tools/list"=>device_dispatch::extend_list(&sculta_dispatch::extend_list(r#"{"tools":[{"name":"eclipse_run","description":"Submit signed durable execution envelope","inputSchema":{"type":"object","properties":{"envelope":{"type":"object"}},"required":["envelope"],"additionalProperties":false}},{"name":"eclipse_run_status","description":"Read durable receipt","inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}]}"#)),
 "tools/call"=>{
 let id=jq(&m,r#"select(.params.name=="eclipse_run_status")|.params.arguments.id|select(type=="string" and test("^instant-http-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))"#,&[]);
 if let Some(v)=id {let id=v.trim_matches(char::from(34));let r=if dir.join("attempts").join(id).is_file()||!row(id).is_empty(){report(id,dir,false)}else{state(id,"REQUEST_NOT_OBSERVED")};format!(r#"{{"content":[{{"type":"text","text":{}}}]}}"#,json_string(&r))}
 else{error=true;r#"{"code":-32602,"message":"Invalid tool arguments"}"#.into()}
 },
 _=>{error=true;r#"{"code":-32601,"message":"Method not found"}"#.into()}
 };
 let _=fs::remove_file(&m);
 if rid=="null" && method.trim_matches(char::from(34)).starts_with("notifications/"){let crlf=String::from_utf8(vec![13,10]).unwrap();let _=write!(s,"HTTP/1.1 202 Accepted{0}Content-Length: 0{0}Connection: close{0}{0}",crlf);return}
 reply(s,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"{}":{}}}"#,rid,if error{"error"}else{"result"},result));
}
fn json_string(s:&str)->String{
 let mut o=String::new();o.push(char::from(34));
 for c in s.chars(){match c as u32{34|92=>{o.push(char::from(92));o.push(c)},0..=31=>{o.push(char::from(92));o.push('u');o.push_str(&format!("{:04x}",c as u32));},_=>o.push(c)}}
 o.push(char::from(34));o
}

static MCP_STREAMS:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
fn mcp_stream(mut s:TcpStream,dir:std::path::PathBuf,id:String,rid:String,expiry:u64){
 use std::sync::atomic::Ordering;
 if MCP_STREAMS.fetch_add(1,Ordering::AcqRel)>=4{MCP_STREAMS.fetch_sub(1,Ordering::AcqRel);reply(&mut s,"503 Service Unavailable",r#"{"error":"stream capacity"}"#);return}
 struct Guard;impl Drop for Guard{fn drop(&mut self){MCP_STREAMS.fetch_sub(1,Ordering::AcqRel);}}let _guard=Guard;
 let crlf=String::from_utf8(vec![13,10]).unwrap();
 if write!(s,"HTTP/1.1 200 OK{0}Content-Type: text/event-stream{0}Cache-Control: no-store{0}Connection: close{0}{0}",crlf).is_err(){return}
 let nl=char::from(10);let mut last:Option<String>=None;let started=Instant::now();let mut heartbeat=Instant::now();
 while now()<expiry{
 let current=row(&id);
 let display=if current.is_empty(){"UNKNOWN_OR_NOT_YET_OBSERVED"}else{current.as_str()};
 if last.as_deref()!=Some(display){
 let msg=format!(r#"{{"jsonrpc":"2.0","method":"notifications/message","params":{{"level":"info","data":{}}}}}"#,json_string(display));
 if write!(s,"event: message{0}data: {1}{0}{0}",nl,msg).is_err()||s.flush().is_err(){return}
 last=Some(display.to_owned());heartbeat=Instant::now();
 }else if heartbeat.elapsed()>=Duration::from_secs(8){
 if write!(s,": keepalive{0}{0}",nl).is_err()||s.flush().is_err(){return}heartbeat=Instant::now();
 }
 if matches!(current.split(char::from(124)).next().unwrap_or("").to_ascii_uppercase().as_str(),"COMPLETED"|"FAILED"|"ERROR"|"INTERRUPTED"|"DECLINED"){break}
 thread::sleep(Duration::from_millis(if started.elapsed()<Duration::from_secs(4){1000}else{2000}));
 }
 let result=if now()<expiry{report(&id,&dir,false)}else{state(&id,"STREAM_EXPIRED_STATUS_ONLY")};
 let msg=format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":{}}}]}}}}"#,rid,json_string(&result));
 let _=write!(s,"event: message{0}data: {1}{0}{0}",nl,msg);let _=s.flush();
}
