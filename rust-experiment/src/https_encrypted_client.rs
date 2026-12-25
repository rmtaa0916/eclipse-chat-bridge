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
// Fixed Linux distribution trust file. The managed cloud maps system owner
// IDs (not necessarily UID 0), so bind all path components to /etc's system
// owner, refuse writable/symlink components and refuse an unprivileged
// process-owned anchor. No URI, payload, environment CA override or remote
// certificate can supply trust material.
const OS_CA_FILE:&str="/etc/ssl/certs/ca-certificates.crt";
const MAX_CA_BYTES:usize=8*1024*1024;
const MAX_CA_ROOTS:usize=1024;
fn read_system_ca_bundle()->Result<Vec<u8>,String>{
 use std::{fs::{self,OpenOptions},os::unix::fs::{MetadataExt,OpenOptionsExt}};
 let denied=||"Established OS CA bundle unavailable or unsafe; no network action".to_owned();
 let etc=fs::symlink_metadata("/etc").map_err(|_|denied())?;
 let owner=etc.uid();
 if owner!=0&&owner==unsafe{libc::geteuid()}{return Err(denied())}
 for path in ["/etc","/etc/ssl","/etc/ssl/certs"]{
  let m=fs::symlink_metadata(path).map_err(|_|denied())?;
  if !m.is_dir()||m.uid()!=owner||m.mode()&0o022!=0{return Err(denied())}
 }
 let path=Path::new(OS_CA_FILE);
 if path.canonicalize().map_err(|_|denied())?!=path{return Err(denied())}
 let before=fs::symlink_metadata(path).map_err(|_|denied())?;
 if !before.is_file()||before.uid()!=owner||before.mode()&0o022!=0||before.len()==0||before.len()>MAX_CA_BYTES as u64{return Err(denied())}
 let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|denied())?;
 let signature=|m:&fs::Metadata|(m.dev(),m.ino(),m.uid(),m.mode(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
 let fd=file.metadata().map_err(|_|denied())?;
 if signature(&before)!=signature(&fd){return Err(denied())}
 let mut bytes=Vec::with_capacity(before.len() as usize);
 (&mut file).take((MAX_CA_BYTES+1) as u64).read_to_end(&mut bytes).map_err(|_|denied())?;
 let after=file.metadata().map_err(|_|denied())?;let current=fs::symlink_metadata(path).map_err(|_|denied())?;
 if bytes.len()!=before.len() as usize||signature(&before)!=signature(&after)||signature(&after)!=signature(&current){return Err(denied())}
 Ok(bytes)
}
fn tls_roots_from_pem(bytes:&[u8])->Result<rustls::RootCertStore,String>{
 use rustls::pki_types::{CertificateDer,pem::PemObject};
 let denied=||"Established OS CA bundle cannot be parsed; no network action".to_owned();
 if bytes.is_empty()||bytes.len()>MAX_CA_BYTES{return Err(denied())}
 let mut roots=rustls::RootCertStore::empty();
 for parsed in CertificateDer::pem_slice_iter(bytes){
  if roots.len()>=MAX_CA_ROOTS{return Err(denied())}
  roots.add(parsed.map_err(|_|denied())?).map_err(|_|denied())?;
 }
 if roots.is_empty(){return Err(denied())}
 Ok(roots)
}
fn tls_config(roots:rustls::RootCertStore)->Result<std::sync::Arc<rustls::ClientConfig>,String>{
 let config=rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
  .with_protocol_versions(&[&rustls::version::TLS12,&rustls::version::TLS13])
  .map_err(|_|"TLS protocol configuration refused")?
  .with_root_certificates(roots).with_no_client_auth();
 Ok(std::sync::Arc::new(config))
}
fn native_system_tls()->Result<std::sync::Arc<rustls::ClientConfig>,String>{
 // Ordinary WebPKI chain/hostname/time/signature verification remains
 // active. Only the already-installed Linux CA bundle is the trust store.
 // Do not follow SSL_CERT_FILE or SSL_CERT_DIR environment overrides.
 tls_config(tls_roots_from_pem(&read_system_ca_bundle()?)?)
}
fn network_agent(proxy:Option<ureq::Proxy>,tls:Option<std::sync::Arc<rustls::ClientConfig>>)->ureq::Agent{
 let builder=ureq::AgentBuilder::new().try_proxy_from_env(false).https_only(true).redirects(0)
   .timeout_connect(Duration::from_secs(8)).timeout_read(Duration::from_secs(12))
   .timeout_write(Duration::from_secs(12)).timeout(Duration::from_secs(22));
 let builder=match tls{Some(tls)=>builder.tls_config(tls),None=>builder};
 match proxy{Some(proxy)=>builder.proxy(proxy).build(),None=>builder.build()}
}


// The underlying Transport Display and Debug include the URL and may include
// proxy details. Emit only closed, typed category labels and fixed phase.
// Never print source strings, certificate data, hostnames, headers or bodies.
fn tls_category(error:&rustls::Error)->&'static str{
 match error{
  rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)=>"tls_unknown_issuer",
  rustls::Error::InvalidCertificate(_)=>"tls_certificate_rejected",
  _=>"tls_peer_rejected"
 }
}
fn transport_category(error:&ureq::Transport)->&'static str{
 use std::error::Error as _;
 use ureq::ErrorKind;
 match error.kind(){
  ErrorKind::ProxyUnauthorized=>return "proxy_authentication_refused",
  ErrorKind::ProxyConnect=>return "proxy_connect_refused",
  ErrorKind::InvalidProxyUrl=>return "proxy_configuration_refused",
  ErrorKind::Dns=>return "dns_failed",
  ErrorKind::InvalidUrl|ErrorKind::UnknownScheme|ErrorKind::InsecureRequestHttpsOnly|ErrorKind::TooManyRedirects=>return "transport_policy_refused",
  ErrorKind::BadStatus|ErrorKind::BadHeader=>return "http_protocol_invalid",
  _=>()
 }
 let mut cursor=error.source();let mut io_kind=None;
 for _ in 0..8{
  let Some(source)=cursor else{break};
  if let Some(tls)=source.downcast_ref::<rustls::Error>(){return tls_category(tls)}
  if let Some(io)=source.downcast_ref::<std::io::Error>(){
   if let Some(tls)=io.get_ref().and_then(|inner|inner.downcast_ref::<rustls::Error>()){return tls_category(tls)}
   io_kind=Some(io.kind());
  }
  cursor=source.source();
 }
 if matches!(io_kind,Some(std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock)){return "transport_timeout"}
 // Pinned upstream ureq uses this static label for TLS init errors. It is
 // compared for equality, never output (nor are any other dynamic strings).
 if error.message()==Some("tls connection init failed")||error.message()==Some("tls connection creation failed"){return "tls_handshake_failed"}
 match io_kind{
  Some(std::io::ErrorKind::ConnectionRefused)=>"connection_refused",
  Some(std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionAborted|std::io::ErrorKind::BrokenPipe|std::io::ErrorKind::UnexpectedEof)=>"connection_interrupted",
  _=>if error.kind()==ErrorKind::ConnectionFailed{"connection_failed"}else{"transport_io"}
 }
}
fn sanitized_transport_failure(path:&str,error:&ureq::Transport)->String{
 let phase=match path{"/v2/hello"=>"hello","/v2/submit"=>"submit","/v2/status"=>"status",_=>"unknown"};
 let consequence=match phase{
  "hello"=>"No command submitted by this handshake attempt; prior execution state may remain unknown.",
  "status"=>"Status-only attempt; prior execution state remains unknown.",
  _=>"Execution state unknown."
 };
 format!("Encrypted HTTPS transport unavailable (phase={phase}, category={}); {consequence} Use fresh same-ID status only.",transport_category(error))
}

fn post(agent:&ureq::Agent,origin:&str,path:&str,raw:&[u8],cap:usize)->Result<(u16,Vec<u8>),String>{
 // Only fixed endpoints under a verified exact discovery origin.
 tunnel_discovery::quick_origin(origin).map_err(|_|"Verified origin refused")?;
 if !matches!(path,"/v2/hello"|"/v2/submit"|"/v2/status"){return Err("Unexpected encrypted endpoint".into())}
 let response=match agent.post(&format!("{origin}{path}")).set("Content-Type","application/json")
  .set("Accept","application/json").send_bytes(raw){
    Ok(v)=>v,Err(ureq::Error::Status(_,r))=>r,Err(ureq::Error::Transport(error))=>return Err(sanitized_transport_failure(path,&error))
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
 let envelope:Envelope=match serde_json::from_slice(&raw){Ok(v)=>v,Err(_)=>{
  if operation!=SecureOperation::Status{return Err("Delivery acknowledgment is status-only".into())}
  let a:crate::https_ingress::DeliveryAckEnvelope=serde_json::from_slice(&raw).map_err(|_|"Signed request envelope refused")?;a.envelope
 }};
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
 let proxy=configured_https_proxy()?;
 let tls=if proxy.is_some(){Some(native_system_tls()?)}else{None};
 let agent=network_agent(proxy,tls);
 let (hello,pending)=ClientPending::begin(provider,operation,&key,t).map_err(|_|"Client hello refused")?;
 let hello_bytes=serde_json::to_vec(&hello).map_err(|_|"Client hello encoding refused")?;
 debug_assert!(hello_bytes.len()<=MAX_HELLO_BYTES);
 let (status,response)=post(&agent,&origin,"/v2/hello",&hello_bytes,MAX_HELLO_BYTES)?;
 if status!=200{return Err(format!("Authenticated handshake refused (HTTP {status}); no command submitted by this attempt"))}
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
  let agent=network_agent(config(Some(&format!("http://127.0.0.1:{port}")),None,false).unwrap(),None);
  let error=agent.post(&format!("https://127.0.0.1:{dest}/v2/hello")).send_bytes(b"synthetic-private-request").unwrap_err().into_transport().unwrap();
  assert_eq!(transport_category(&error),"proxy_authentication_refused");
  let diagnostic=sanitized_transport_failure("/v2/status",&error);
  assert!(diagnostic.contains("phase=status")&&diagnostic.contains("proxy_authentication_refused")&&!diagnostic.contains("127.0.0.1")&&!diagnostic.contains("synthetic-private-request"));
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
  let agent=network_agent(config(Some(&format!("http://127.0.0.1:{port}")),None,false).unwrap(),None);
  assert!(agent.post(&format!("https://127.0.0.1:{dest}/v2/hello")).send_bytes(b"synthetic-private-request").is_err());
  worker.join().unwrap();
  assert!(matches!(origin.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
 }
 #[test]fn malformed_or_empty_ca_bundle_is_refused(){
  for bytes in [b"".as_slice(),b"arbitrary untrusted bytes".as_slice(),b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".as_slice()]{
   assert!(tls_roots_from_pem(bytes).is_err());
  }
  assert!(tls_roots_from_pem(&vec![0;MAX_CA_BYTES+1]).is_err());
 }
 fn fixture_server(cert:&Path,key:&Path)->std::sync::Arc<rustls::ServerConfig>{
  use rustls::pki_types::{CertificateDer,PrivateKeyDer,pem::PemObject};
  let certs=CertificateDer::pem_file_iter(cert).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
  let key=PrivateKeyDer::from_pem_file(key).unwrap();
  std::sync::Arc::new(rustls::ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
    .with_protocol_versions(&[&rustls::version::TLS12,&rustls::version::TLS13]).unwrap()
    .with_no_client_auth().with_single_cert(certs,key).unwrap())
 }
 fn fixture_chain_through_connect(server:std::sync::Arc<rustls::ServerConfig>,client:std::sync::Arc<rustls::ClientConfig>,host:&'static str,expected:Option<&'static str>){
  let origin=TcpListener::bind("127.0.0.1:0").unwrap();origin.set_nonblocking(true).unwrap();let dest=origin.local_addr().unwrap().port();
  let proxy=TcpListener::bind("127.0.0.1:0").unwrap();let port=proxy.local_addr().unwrap().port();
  let worker=thread::spawn(move||{
   let mut stream=accept_bounded(&proxy);let header=read_head(&mut stream);
   assert!(std::str::from_utf8(&header).unwrap().starts_with(&format!("CONNECT {host}:{dest} HTTP/1.1\r\n")));
   stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
   stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
   let mut conn=rustls::ServerConnection::new(server).unwrap();
   let handshake=conn.complete_io(&mut stream);
   if expected.is_some(){assert!(handshake.is_err(),"client unexpectedly trusted the synthetic peer");return}
   handshake.unwrap();
   let mut tls=rustls::StreamOwned::new(conn,stream);
   let mut header=Vec::new();let mut byte=[0u8;1];
   while !header.ends_with(b"\r\n\r\n")&&header.len()<8192{tls.read_exact(&mut byte).unwrap();header.push(byte[0]);}
   // Pinned ureq 2.12.1 uses absolute-form when configured with an
   // HTTP proxy, including a CONNECT tunnel. Require the exact synthetic
   // authority/path (not an arbitrary target) and matching Host.
   let text=std::str::from_utf8(&header).unwrap();
   assert!(text.starts_with(&format!("POST https://{host}:{dest}/v2/hello HTTP/1.1\r\n")));
   assert!(text.lines().any(|line|line.eq_ignore_ascii_case(&format!("Host: {host}:{dest}"))));
   let mut payload=[0u8;4];tls.read_exact(&mut payload).unwrap();assert_eq!(&payload,b"test");
   tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
   tls.flush().unwrap();tls.conn.send_close_notify();let _=tls.flush();
  });
  let agent=network_agent(config(Some(&format!("http://127.0.0.1:{port}")),None,false).unwrap(),Some(client));
  let result=agent.post(&format!("https://{host}:{dest}/v2/hello")).send_bytes(b"test");
  if let Some(category)=expected{
   let error=result.unwrap_err().into_transport().unwrap();
   assert_eq!(transport_category(&error),category);
   let diagnostic=sanitized_transport_failure("/v2/hello",&error);
   assert!(diagnostic.contains(category)&&diagnostic.contains("phase=hello")&&!diagnostic.contains(host));
  }else{
   let reply=result.unwrap();assert_eq!(reply.status(),200);assert_eq!(reply.into_string().unwrap(),"{}");
  }
  worker.join().unwrap();assert!(matches!(origin.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
 }
 /// CI generates disposable localhost certificates; no production/private
 /// credentials in the repository. Ordinary tests do not need those files.
 #[test]#[ignore="requires isolated synthetic OpenSSL-generated TLS fixture"]
 fn synthetic_proxy_tls_trust_and_hostname_categories(){
  let path=|name:&str|std::path::PathBuf::from(std::env::var_os(name).expect("synthetic CI fixture required"));
  let ca=std::fs::read(path("ECLIPSE_TLS_FIXTURE_CA")).unwrap();
  let wrong_ca=std::fs::read(path("ECLIPSE_TLS_FIXTURE_WRONG_CA")).unwrap();
  let cert=path("ECLIPSE_TLS_FIXTURE_CERT");let key=path("ECLIPSE_TLS_FIXTURE_KEY");
  // Also prove the installed fixed OS CA file parses on the actual CI host.
  assert!(native_system_tls().is_ok());
  let server=fixture_server(&cert,&key);
  let trusted=||tls_config(tls_roots_from_pem(&ca).unwrap()).unwrap();
  fixture_chain_through_connect(server.clone(),trusted(),"localhost",None);
  fixture_chain_through_connect(server.clone(),trusted(),"127.0.0.1",Some("tls_certificate_rejected"));
  fixture_chain_through_connect(server,tls_config(tls_roots_from_pem(&wrong_ca).unwrap()).unwrap(),"localhost",Some("tls_unknown_issuer"));
 }

}
