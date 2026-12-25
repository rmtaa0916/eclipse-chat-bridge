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
 let agent=ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(8)).timeout_read(Duration::from_secs(12))
  .timeout_write(Duration::from_secs(12)).timeout(Duration::from_secs(22)).build();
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
