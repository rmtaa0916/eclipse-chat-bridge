//! Explicit one-shot network client for the encrypted HTTPS transport.
//! No automatic retries, arbitrary origin, redirects, or plaintext logs.
//! The caller must verify the signed inner receipt before using or saving it.
#![cfg(target_os="linux")]
use crate::{https_ingress::Envelope,https_ingress_crypto::{ClientPending,ServerHello,EncryptedMessage,SecureOperation,MAX_HELLO_BYTES,MAX_REQUEST_PLAINTEXT,MAX_RESPONSE_WIRE},tunnel_discovery::{self,SignedRecord},tunnel_discovery_state::{self,VerifierState}};
use ring::signature::{Ed25519KeyPair,KeyPair};
use serde_json::Value;
use std::{path::Path,io::Read,time::{Duration,SystemTime,UNIX_EPOCH}};

pub struct Exchange{pub payload_json:String,pub server_public:String,pub signed_body:Vec<u8>,pub http_code:u16}

fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|"Local clock unavailable".into())}
fn read(path:&Path,max:usize)->Result<Vec<u8>,String>{
 tunnel_discovery_state::private_dir(path.parent().ok_or("Private parent missing")?).map_err(|_|"Private parent refused")?;
 tunnel_discovery_state::read_private(path,max as u64).map_err(|_|"Private input refused".into())
}
fn field<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().ok_or_else(||format!("Missing exact field {k}"))}

// Pinned ureq 2.12 supports explicit HTTP CONNECT proxies. Its own parser
// silently defaults malformed ports, and supports other proxy modes; validate
// the configured HTTPS proxy before constructing a single fixed agent.
// Never report the configured URI, credentials or ureq's proxy error detail.
fn validate_http_proxy(value:&str)->Result<ureq::Proxy,String>{
 let refused=||"Configured HTTPS proxy refused (expected HTTP CONNECT authority)".to_owned();
 if value.is_empty()||value.len()>2048||!value.bytes().all(|b|(0x21..=0x7e).contains(&b)){
  return Err(refused())
 }
 let authority=value.strip_prefix("http://").unwrap_or(value);
 let authority=authority.strip_suffix('/').unwrap_or(authority);
 if authority.is_empty()||authority.bytes().any(|b|matches!(b,b'/'|b'\\'|b'?'|b'#'|b'%')){
  return Err(refused())
 }
 let hostport=if let Some((credentials,hostport))=authority.split_once('@'){
  let (user,password)=credentials.split_once(':').ok_or_else(refused)?;
  if user.is_empty()||password.is_empty()||hostport.contains('@'){return Err(refused())}
  hostport
 }else{authority};
 let host=if let Some((host,port))=hostport.rsplit_once(':'){
  if port.is_empty()||!port.bytes().all(|b|b.is_ascii_digit())||!port.parse::<u16>().ok().is_some_and(|p|p!=0){return Err(refused())}
  host
 }else{hostport};
 // Pinned ureq's HTTP proxy parser does not safely support IPv6 address
 // literals. Refuse ambiguous/unsupported forms instead of silently
 // substituting a different host/port.
 if host.is_empty()||host.len()>253||!host.split('.').all(|label|!label.is_empty()&&label.len()<=63&&
   !label.starts_with('-')&&!label.ends_with('-')&&label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')){
  return Err(refused())
 }
 ureq::Proxy::new(format!("http://{authority}")).map_err(|_|refused())
}
fn select_https_proxy(upper:Option<std::ffi::OsString>,lower:Option<std::ffi::OsString>,other_proxy_configured:bool)->Result<Option<ureq::Proxy>,String>{
 let value=match (upper,lower){
  (Some(a),Some(b))=>{if a!=b{return Err("Conflicting HTTPS proxy configuration; no network action".into())}a},
  (Some(a),None)|(None,Some(a))=>a,
  (None,None)=>{if other_proxy_configured{return Err("Other proxy configured without explicit HTTPS proxy; no direct fallback".into())}return Ok(None)}
 };
 let value=value.to_str().ok_or("Configured HTTPS proxy is not valid UTF-8; no network action")?;
 validate_http_proxy(value).map(Some)
}
fn configured_https_proxy()->Result<Option<ureq::Proxy>,String>{
 // No implicit ALL_PROXY/HTTP_PROXY precedence, NO_PROXY bypass, or fallback
 // to direct DNS if a configured HTTPS proxy fails. Absence of all proxy
 // configuration preserves the previously authorized direct transport path.
 let other=["ALL_PROXY","all_proxy","HTTP_PROXY","http_proxy"].iter().any(|k|
  std::env::var_os(k).is_some_and(|v|!v.is_empty()));
 select_https_proxy(std::env::var_os("HTTPS_PROXY"),std::env::var_os("https_proxy"),other)
}
fn network_agent(proxy:Option<ureq::Proxy>)->ureq::Agent{
 let builder=ureq::AgentBuilder::new().try_proxy_from_env(false).https_only(true).redirects(0)
   .timeout_connect(Duration::from_secs(8)).timeout_read(Duration::from_secs(12))
   .timeout_write(Duration::from_secs(12)).timeout(Duration::from_secs(22));
 match proxy{Some(proxy)=>builder.proxy(proxy).build(),None=>builder.build()}
}

fn post(agent:&ureq::Agent,origin:&str,path:&str,raw:&[u8],cap:usize)->Result<(u16,Vec<u8>),String>{
 // Only fixed endpoints under a verified exact discovery origin.
 tunnel_discovery::quick_origin(origin).map_err(|_|"Verified origin refused")?;
 if !matches!(path,"/v2/hello"|"/v2/submit"|"/v2/status"){return Err("Unexpected encrypted endpoint".into())}
 let response=match agent.post(&format!("{origin}{path}")).set("Content-Type","application/json")
  .set("Accept","application/json").send_bytes(raw){
    Ok(v)=>v,Err(ureq::Error::Status(_,r))=>r,Err(_)=>return Err("Encrypted HTTPS transport unavailable; execution state unknown. Do not choose a replacement ID.".into())
 };
 let status=response.status();
 if !(200..600).contains(&status)||(300..400).contains(&status){return Err("Redirect refused".into())}
 if !response.header("Content-Type").is_some_and(|v|v.eq_ignore_ascii_case("application/json")){return Err("Unexpected response type".into())}
 if let Some(v)=response.header("Content-Length"){
  if !v.parse::<usize>().ok().is_some_and(|n|n<=cap){return Err("Encrypted response exceeds bound".into())}
 }
 let mut body=Vec::new();response.into_reader().take((cap+1) as u64).read_to_end(&mut body).map_err(|_|"Encrypted response interrupted; execution state unknown")?;
 if body.len()>cap{return Err("Encrypted response exceeds bound".into())}Ok((status,body))
}

/// Invoke only after the caller has determined that the signed command/status
/// request is authorized and network access is explicitly intended. Input
/// files are private, an exact origin comes only from signed discovery and
/// persisted high-water verification, and all sensitive HTTP payloads use the
/// one-shot handshake. No raw response body is printed. A network failure
/// gives no evidence that execution did or did not occur.
pub fn exchange(setup_path:&Path,key_path:&Path,signed_input_path:&Path,operation:SecureOperation,
 discovery_state_path:&Path,record_path:&Path)->Result<Exchange,String>{
 let setup:Value=serde_json::from_slice(&read(setup_path,64*1024)?).map_err(|_|"Setup JSON refused")?;
 let server_public=field(&setup,"server_public_key")?.to_owned();
 let owner_public=field(&setup,"discovery_owner_public_key")?;
 let raw=read(signed_input_path,MAX_REQUEST_PLAINTEXT)?;
 let envelope:Envelope=serde_json::from_slice(&raw).map_err(|_|"Signed request envelope refused")?;
 let payload:Value=serde_json::from_str(&envelope.payload_json).map_err(|_|"Signed request payload refused")?;
 let provider=field(&payload,"provider")?;
 if !matches!(provider,"chatgpt"|"gemini"){return Err("Unknown provider".into())}
 let expiry=payload["expires_at"].as_u64().ok_or("Request expiry unavailable")?;
 let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&read(key_path,1024)?).map_err(|_|"Private Ed25519 key refused")?;
 let rule=setup["scope"]["rules"].as_array().and_then(|rules|rules.iter().find(|r|r["provider"].as_str()==Some(provider))).ok_or("Provider not enrolled in local setup")?;
 let pin=tunnel_discovery::bytes::<32>(field(rule,"client_public_key")?).map_err(|_|"Client public pin refused")?;
 if key.public_key().as_ref()!=pin.as_slice(){return Err("Client private key does not match enrolled public pin".into())}
 let signed=SignedRecord::parse(std::str::from_utf8(&read(record_path,2048)?).map_err(|_|"Discovery record refused")?.trim()).map_err(|_|"Discovery record refused")?;
 signed.verify_signature(owner_public,&server_public).map_err(|_|"Discovery signature or pin refused")?;
 let mut state=VerifierState::open(discovery_state_path).map_err(|_|"Private discovery state refused")?;
 let t=now()?;
 let origin=state.verify_and_persist(&signed,t).map_err(|_|"Discovery record stale, conflicting or revoked")?.ok_or("No currently verified origin")?;
 drop(state);
 if expiry<=t||signed.record.expires_at<=t{return Err("Request or discovery expired".into())}
 let agent=network_agent(configured_https_proxy()?);
 let (hello,pending)=ClientPending::begin(provider,operation,&key,t).map_err(|_|"Client hello refused")?;
 let hello_bytes=serde_json::to_vec(&hello).map_err(|_|"Client hello encoding refused")?;
 debug_assert!(hello_bytes.len()<=MAX_HELLO_BYTES);
 let (status,response)=post(&agent,&origin,"/v2/hello",&hello_bytes,MAX_HELLO_BYTES)?;
 if status!=200{return Err("Authenticated handshake refused".into())}
 let reply=ServerHello::parse(&response).map_err(|_|"Server hello refused")?;
 let t=now()?;if expiry<=t||signed.record.expires_at<=t{return Err("Request or discovery expired during handshake; no command submitted".into())}
 let session=pending.finish(&reply,&server_public,t).map_err(|_|"Server handshake signature, transcript or freshness refused")?;
 let (message,opener)=session.seal(&raw,t).map_err(|_|"Request encryption refused")?;
 let wire=serde_json::to_vec(&message).map_err(|_|"Encrypted request encoding refused")?;
 let endpoint=match operation{SecureOperation::Submit=>"/v2/submit",SecureOperation::Status=>"/v2/status"};
 let (http_code,reply)=post(&agent,&origin,endpoint,&wire,MAX_RESPONSE_WIRE)?;
 let encrypted=EncryptedMessage::parse_response(&reply).map_err(|_|"No authenticated encrypted reply; execution state unknown. Do not choose a replacement ID.")?;
 let signed_body=opener.open(&encrypted).map_err(|_|"Encrypted reply authentication refused; execution state unknown")?;
 Ok(Exchange{payload_json:envelope.payload_json,server_public,signed_body,http_code})
}

#[cfg(test)]
mod proxy_tests{
 use super::*;
 use std::{ffi::OsString,os::unix::ffi::OsStringExt,net::{TcpListener,TcpStream},io::Write,thread,time::Instant};
 fn config(a:Option<&str>,b:Option<&str>,other:bool)->Result<Option<ureq::Proxy>,String>{
  select_https_proxy(a.map(OsString::from),b.map(OsString::from),other)
 }
 #[test]fn strict_proxy_selection_refuses_bad_and_conflicting_values(){
  assert!(config(None,None,false).unwrap().is_none());
  assert!(config(None,None,true).is_err());
  for proxy in ["http://proxy.example:8080","http://proxy.example:8080/","proxy.example:8080","http://user:pass@proxy.example:8080","http://localhost","http://127.0.0.1:8080"]{
   assert!(config(Some(proxy),None,false).unwrap().is_some());
   assert!(config(None,Some(proxy),true).unwrap().is_some());
   assert!(config(Some(proxy),Some(proxy),true).unwrap().is_some());
  }
  assert!(config(Some("http://proxy.example:80"),Some("http://proxy2.example:80"),false).is_err());
  for bad in ["","https://proxy.example:443","socks5://proxy.example:1080","http://","http://proxy.example:","http://proxy.example:xyz","http://proxy.example:0","http://proxy.example:65536","http://proxy.example:+80","http://proxy.example:80:90","http://proxy.example:80/x","http://proxy.example:80?x","http://proxy.example:80#x","http://proxy.example:80//","http://[::1]:8080","http://proxy.example\\evil:80","http://:secret@proxy.example:80","http://user@proxy.example:80","http://user:@proxy.example:80","http://user:bad%40@proxy.example:80","http://a:b@c@proxy.example:80","http://x y:80","http://x\n:80","http://-example:80","http://example..com:80"]{
   assert!(config(Some(bad),None,false).is_err(),"malformed synthetic proxy was accepted");
   assert!(config(None,Some(bad),false).is_err(),"malformed synthetic proxy was accepted");
  }
  let bad=OsString::from_vec(vec![0xff]);
  assert!(select_https_proxy(Some(bad),None,false).is_err());
  let err=config(Some("http://user:secret@proxy.example:bogus"),None,false).unwrap_err();
  assert!(!err.contains("secret")&&!err.contains("proxy.example"));
 }
 fn accept_bounded(listener:&TcpListener)->TcpStream{
  listener.set_nonblocking(true).unwrap();let end=Instant::now()+Duration::from_secs(4);
  loop{match listener.accept(){Ok((s,_))=>return s,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<end=>thread::sleep(Duration::from_millis(10)),_=>panic!("synthetic CONNECT absent")}}
 }
 fn read_head(stream:&mut TcpStream)->Vec<u8>{
  stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let mut buf=Vec::new();let mut byte=[0u8;1];
  while !buf.ends_with(b"\r\n\r\n")&&buf.len()<8192{stream.read_exact(&mut byte).unwrap();buf.push(byte[0]);}
  assert!(buf.ends_with(b"\r\n\r\n"));buf
 }
 #[test]fn explicit_http_connect_refusal_does_not_fallback_to_origin(){
  let origin=TcpListener::bind("127.0.0.1:0").unwrap();origin.set_nonblocking(true).unwrap();
  let dest=origin.local_addr().unwrap().port();
  let proxy=TcpListener::bind("127.0.0.1:0").unwrap();let port=proxy.local_addr().unwrap().port();
  let worker=thread::spawn(move||{
   let mut stream=accept_bounded(&proxy);let header=read_head(&mut stream);
   let text=std::str::from_utf8(&header).unwrap();
   assert!(text.starts_with(&format!("CONNECT 127.0.0.1:{dest} HTTP/1.1\r\n")));
   assert!(!text.contains("synthetic-private-request"));
   stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
  });
  let agent=network_agent(config(Some(&format!("http://127.0.0.1:{port}")),None,false).unwrap());
  assert!(agent.post(&format!("https://127.0.0.1:{dest}/v2/hello")).send_bytes(b"synthetic-private-request").is_err());
  worker.join().unwrap();
  assert!(matches!(origin.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
 }
 #[test]fn accepted_connect_still_requires_tls_and_refuses_plaintext_peer(){
  let origin=TcpListener::bind("127.0.0.1:0").unwrap();origin.set_nonblocking(true).unwrap();
  let dest=origin.local_addr().unwrap().port();
  let proxy=TcpListener::bind("127.0.0.1:0").unwrap();let port=proxy.local_addr().unwrap().port();
  let worker=thread::spawn(move||{
   let mut stream=accept_bounded(&proxy);let header=read_head(&mut stream);
   assert!(std::str::from_utf8(&header).unwrap().starts_with(&format!("CONNECT 127.0.0.1:{dest} HTTP/1.1\r\n")));
   stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
   let mut tls=[0u8;5];stream.read_exact(&mut tls).unwrap();
   assert_eq!(tls[0],0x16);assert_eq!(tls[1],3); // TLS handshake record, not plaintext application data.
   stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").unwrap();
  });
  let agent=network_agent(config(Some(&format!("http://127.0.0.1:{port}")),None,false).unwrap());
  assert!(agent.post(&format!("https://127.0.0.1:{dest}/v2/hello")).send_bytes(b"synthetic-private-request").is_err());
  worker.join().unwrap();
  assert!(matches!(origin.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
 }
}
