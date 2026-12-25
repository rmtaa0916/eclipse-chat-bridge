//! Explicit split E2EE client for an externally mediated carrier.
//! No network, GitHub credentials, remote grants, or plaintext carrier messages.
//! Same underlying request ID must be reconciled on any uncertain submit.
#[cfg(target_os = "linux")]
mod client {
 use eclipse_bridge_rust_experiment::{https_ingress::{self,Envelope},https_ingress_crypto::{ClientPending,ServerHello,EncryptedMessage,SecureOperation,MAX_REQUEST_PLAINTEXT},tunnel_discovery,tunnel_discovery_state};
 use ring::signature::{Ed25519KeyPair,KeyPair};
 use serde_json::{Value,json};
 use std::{fs::{self,OpenOptions},io::{self,Write},os::unix::fs::OpenOptionsExt,path::{Path,PathBuf},time::{Duration,SystemTime,UNIX_EPOCH}};
 const CAP:usize=24*1024;
 fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|"Clock unavailable".into())}
 fn private_dir(p:&Path)->Result<(),String>{tunnel_discovery_state::private_dir(p).map_err(|_|"Private directory refused".into())}
 fn read(p:&Path,cap:usize)->Result<Vec<u8>,String>{private_dir(p.parent().ok_or("Private parent missing")?)?;tunnel_discovery_state::read_private(p,cap as u64).map_err(|_|"Exact private input refused".into())}
 fn field<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().ok_or_else(||format!("Missing field {k}"))}
 fn absent(p:&Path)->Result<(),String>{match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),_=>Err("Output or response already exists; no new exchange".into())}}
 fn write_new(p:&Path,data:&[u8])->Result<(),String>{
   let parent=p.parent().ok_or("Private output parent missing")?;private_dir(parent)?;absent(p)?;
   let tmp=p.with_extension("writing");absent(&tmp)?;
   let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&tmp).map_err(|_|"Private output temporarily refused")?;
   f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"Private output write refused")?;
   // hard_link is atomic no-overwrite publication inside same private directory.
   fs::hard_link(&tmp,p).map_err(|_|"Private output publication refused")?;
   fs::remove_file(&tmp).map_err(|_|"Private temporary cleanup refused")?;
   Ok(())
 }
 fn action(op:&str,message:Value)->Result<Vec<u8>,String>{
   let data=serde_json::to_vec(&json!({"kind":"registered_encrypted","operation":op,"message":message})).map_err(|_|"Action encoding refused")?;
   if data.len()>CAP{return Err("Carrier action exceeds bound".into())}Ok(data)
 }
 fn extract(v:&Value,op:&str)->Result<Vec<u8>,String>{
   if v["operation"]!=op||v["execution_confirmed"]!=false||!v["carrier"].is_string()||!v["response"].is_object(){return Err("Carrier result refused".into())}
   let raw=serde_json::to_vec(&v["response"]).map_err(|_|"Carrier result encoding refused")?;
   if raw.len()>CAP{return Err("Carrier response exceeds bound".into())}Ok(raw)
 }
 fn wait(path:&Path,op:&str,deadline:u64)->Result<Vec<u8>,String>{
   loop{
     if now()?>=deadline{return Err("Carrier response deadline expired".into())}
     match fs::symlink_metadata(path){
       Ok(_)=>{let value:Value=serde_json::from_slice(&read(path,CAP+4096)?).map_err(|_|"Carrier result JSON refused")?;return extract(&value,op)},
       Err(e) if e.kind()==io::ErrorKind::NotFound=>std::thread::sleep(Duration::from_millis(100)),
       Err(_)=>return Err("Carrier response location refused".into()),
     }
   }
 }
 fn signal(stage:&str)->Result<(),String>{println!("{stage}");io::stdout().flush().map_err(|_|"Progress output unavailable".into())}
 pub fn run()->Result<(),String>{
   let args=std::env::args_os().skip(1).collect::<Vec<_>>();
   if args.len()!=8{return Err("SETUP PRIVATE_KEY SIGNED_INPUT submit|status HELLO_OUT HELLO_RESULT ENCRYPTED_OUT ENCRYPTED_RESULT (signed result written alongside ENCRYPTED_RESULT)".into())}
   let setup=PathBuf::from(&args[0]);let key=PathBuf::from(&args[1]);let signed=PathBuf::from(&args[2]);
   let op=args[3].to_str().ok_or("Operation refused")?;
   let operation=match op{"submit"=>SecureOperation::Submit,"status"=>SecureOperation::Status,_=>return Err("Operation refused".into())};
   let hello_out=PathBuf::from(&args[4]);let hello_in=PathBuf::from(&args[5]);let enc_out=PathBuf::from(&args[6]);let enc_in=PathBuf::from(&args[7]);let result=enc_in.with_extension("signed-result");
   let distinct=[&hello_out,&hello_in,&enc_out,&enc_in,&result];
   for (i,p) in distinct.iter().enumerate(){private_dir(p.parent().ok_or("Output parent missing")?)?;absent(p)?;if distinct[..i].contains(p){return Err("Exchange paths must be distinct".into())}}
   let setup:Value=serde_json::from_slice(&read(&setup,65536)?).map_err(|_|"Setup refused")?;
   if setup["scope"]["schema_version"]!=2 || !setup["scope"]["registered_only"].is_object(){return Err("Registered-only v2 setup required".into())}
   let server=field(&setup,"server_public_key")?;
   let raw=read(&signed,MAX_REQUEST_PLAINTEXT)?;
   let input:Value=serde_json::from_slice(&raw).map_err(|_|"Signed input refused")?;
   let envelope_value=if let Some(value)=input.get("envelope"){
     if op!="status"||!input["delivery_ack"].is_object()||input.as_object().is_none_or(|m|m.len()!=2){return Err("Delivery acknowledgement envelope refused".into())}value
   }else{&input};
   let envelope:Envelope=serde_json::from_value(envelope_value.clone()).map_err(|_|"Signed envelope refused")?;
   let payload:Value=serde_json::from_str(&envelope.payload_json).map_err(|_|"Signed payload refused")?;
   let provider=field(&payload,"provider")?;
   let expiry=payload["expires_at"].as_u64().ok_or("Signed request expiry missing")?;
   let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&read(&key,1024)?).map_err(|_|"Private signing key refused")?;
   let rule=setup["scope"]["rules"].as_array().and_then(|rules|rules.iter().find(|r|r["provider"].as_str()==Some(provider))).ok_or("Provider not enrolled")?;
   let pin=tunnel_discovery::bytes::<32>(field(rule,"client_public_key")?).map_err(|_|"Client pin refused")?;
   if key.public_key().as_ref()!=pin.as_slice(){return Err("Private key does not match enrollment".into())}
   let selected_action=field(&payload["request"],"action")?;
   if !matches!(selected_action,"run_registered"|"run_capability")||payload["transport_scope_digest"]!=setup["transport_scope_digest"]||payload["registry_digest"]!=setup["scope"]["registered_only"]["registry_digest"]||payload["route_digest"]!=setup["scope"]["route_digest"]||payload["root_policy_digest"]!=setup["scope"]["root_policy_digest"]||!setup["scope"]["rules"].as_array().is_some_and(|rules|rules.iter().any(|r|r["provider"]==provider&&r["root_alias"]==payload["root_alias"]&&r["actions"].as_array().is_some_and(|actions|actions.iter().any(|a|a==selected_action)))){return Err("Exact enrolled registered/capability operation required".into())}
   let t=now()?;if expiry<=t.saturating_add(5){return Err("Signed request expired or nearly expired".into())}
   let (hello,pending)=ClientPending::begin(provider,operation,&key,t).map_err(|_|"Client hello refused")?;
   let hello_deadline=t.saturating_add(30).min(expiry);
   write_new(&hello_out,&action("hello",serde_json::to_value(&hello).map_err(|_|"Hello encoding refused")?)?)?;
   signal("HELLO_READY")?;
   let reply=ServerHello::parse(&wait(&hello_in,"hello",hello_deadline)?).map_err(|_|"Server hello refused")?;
   let t=now()?;if t>=expiry{return Err("Expired before encrypted action; no command submitted".into())}
   let session=pending.finish(&reply,server,t).map_err(|_|"Authenticated hello refused")?;
   let (message,opener)=session.seal(&raw,t).map_err(|_|"Encryption refused")?;
   write_new(&enc_out,&action(op,serde_json::to_value(&message).map_err(|_|"Encrypted action encoding refused")?)?)?;
   signal("ENCRYPTED_READY; never choose replacement inner ID")?;
   let reply=wait(&enc_in,op,expiry).map_err(|_|"Encrypted response unavailable; use same-ID status only")?;
   let encrypted=EncryptedMessage::parse_response(&reply).map_err(|_|"Encrypted response refused; use same-ID status only")?;
   let signed_body=opener.open(&encrypted).map_err(|_|"Encrypted response authentication refused; use same-ID status only")?;
   let v=https_ingress::verify_parity_response(server,&envelope.payload_json,&signed_body).map_err(|_|"Signed exact inner receipt refused; use same-ID status only")?;
   write_new(&result,&signed_body).map_err(|_|"Verified result not saved; use same-ID status only")?;
   println!("VERIFIED_INNER_STATUS {:?}",v.state());Ok(())
 }
 #[cfg(test)]mod tests{
   use super::*;
   #[test]fn outer_action_is_opaque(){let v:Value=serde_json::from_slice(&action("submit",json!({"session":"x","ciphertext":"abc"})).unwrap()).unwrap();assert_eq!(v["kind"],"registered_encrypted");assert!(v.get("request").is_none());}
   #[test]fn response_is_not_execution_claim(){let v=json!({"carrier":"registered_encrypted","operation":"status","execution_confirmed":false,"response":{"ciphertext":"abc"}});assert!(extract(&v,"status").is_ok());assert!(extract(&v,"submit").is_err());let mut v=v;v["execution_confirmed"]=json!(true);assert!(extract(&v,"status").is_err());}
 }
}
#[cfg(target_os="linux")]fn main(){if let Err(e)=client::run(){eprintln!("{e}");std::process::exit(2)}}
#[cfg(not(target_os="linux"))]fn main(){eprintln!("Linux only");std::process::exit(2)}
