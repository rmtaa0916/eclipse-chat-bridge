//! Exact signed HTTPS envelopes and dedicated discovery. Only the explicit
//! send-parity command invokes the encrypted network client; no automatic
//! fallback, retries, browser use, or plaintext request/receipt display.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{https_ingress::{self,DocsState,Fallback},tunnel_discovery::{self,SignedRecord},tunnel_discovery_state::{self,VerifierState}};
 use ring::signature::{Ed25519KeyPair,KeyPair};
 use serde_json::Value;
 use std::{fs::OpenOptions,io::Write,os::unix::fs::OpenOptionsExt,path::Path,time::{SystemTime,UNIX_EPOCH}};
 fn read(path:&str,max:u64)->Result<Vec<u8>,String>{tunnel_discovery_state::read_private(Path::new(path),max).map_err(|_|"Private input refused".into())}
 fn json(path:&str,max:u64)->Result<Value,String>{serde_json::from_slice(&read(path,max)?).map_err(|_|"Invalid JSON input".into())}
 fn str_field<'a>(v:&'a Value,name:&str)->Result<&'a str,String>{v[name].as_str().ok_or_else(||format!("Missing exact field {name}"))}
 fn valid_id(v:&str)->bool{v.starts_with("auto-")&&(8..=80).contains(&v.len())&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
 fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|"Clock unavailable".into())}
 fn write_private(path:&str,data:&[u8])->Result<(),String>{
  let path=Path::new(path);tunnel_discovery_state::private_dir(path.parent().ok_or("Private parent missing")?).map_err(|_|"Private parent refused")?;
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Output already exists or unavailable")?;
  f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|"Private output refused".into())
 }
 let a:Vec<String>=std::env::args().skip(1).collect();let args=a.iter().map(String::as_str).collect::<Vec<_>>();
 match args.as_slice(){
  ["verify-generation-rebind",old_setup,new_setup,manifest_sha]=>{
   let prior=json(old_setup,64*1024)?;let next=json(new_setup,64*1024)?;
   https_ingress::verify_generation_rebind(&prior,&next,manifest_sha).map_err(|e|format!("Owner-signed generation binding refused: {e:?}"))?;
   println!("Exact owner-signed generation binding verified. No action or network access.");Ok(())
  },
  ["bind-renewal",setup,certificate,output]=>{
   let setup=json(setup,64*1024)?;let certificate=json(certificate,8192)?;
   let cert=certificate.get("transport_renewal").unwrap_or(&certificate);
   let bound=https_ingress::bind_transport_renewal(&setup,cert).map_err(|e|format!("Owner-signed renewal certificate refused: {e:?}"))?;
   write_private(output,&serde_json::to_vec(&bound).map_err(|_|"Bound setup encoding refused")?)?;
   println!("Public-only renewal certificate bound to exact existing scope. No new action rights or network access.");Ok(())
  },
  ["sign-parity",setup,key_file,provider,root_alias,profile,registry,request,operation,output]=>{
   let op=match *operation{"submit"=>https_ingress::Operation::Submit,"status"=>https_ingress::Operation::Status,_=>return Err("Specify submit or status".into())};
   let setup=json(setup,64*1024)?;let request=json(request,48*1024)?;
   let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&read(key_file,1024)?).map_err(|_|"Private signing key refused")?;
   let profile=if *profile=="-"{None}else{Some(*profile)};let registry=if *registry=="-"{None}else{Some(*registry)};
   let e=https_ingress::sign_parity(&setup,&key,provider,root_alias,profile,registry,&request,op).map_err(|e|format!("Exact signed scope refused: {e:?}"))?;
   let raw=serde_json::to_vec(&e).map_err(|_|"Envelope encoding refused")?;
   if raw.len()>64*1024{return Err("Signed encrypted-transport input exceeds bound".into())}
   write_private(output,&raw)?;println!("Exact v2 signed request saved privately; no network action.");Ok(())
  },
  ["sign-delivery-ack",setup,key_file,original,response,output]=>{
   let setup=json(setup,64*1024)?;let original:https_ingress::Envelope=serde_json::from_slice(&read(original,64*1024)?).map_err(|_|"Original signed request refused")?;
   let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&read(key_file,1024)?).map_err(|_|"Private signing key refused")?;
   let a=https_ingress::sign_verified_delivery_ack(&setup,&key,&original,&read(response,4*1024*1024+8192)?).map_err(|e|format!("Verified terminal receipt acknowledgment refused: {e:?}"))?;
   write_private(output,&serde_json::to_vec(&a).map_err(|_|"Delivery ACK encoding refused")?)?;
   println!("Signed exact receipt delivery ACK saved. Send only via existing status carrier; no command replay.");Ok(())
  },
  ["send-parity",setup,key_file,request,operation,state,record,output]=>{
   let op=match *operation{"submit"=>eclipse_bridge_rust_experiment::https_ingress_crypto::SecureOperation::Submit,"status"=>eclipse_bridge_rust_experiment::https_ingress_crypto::SecureOperation::Status,_=>return Err("Specify submit or status".into())};
   // Reject unavailable output before sending. If the output fails later,
   // execution may already be complete: use same-ID status, never resubmit.
   let path=Path::new(output);tunnel_discovery_state::private_dir(path.parent().ok_or("Private output parent missing")?).map_err(|_|"Private output parent refused")?;
   match std::fs::symlink_metadata(path){Ok(_)=>return Err("Output already exists; no network action".into()),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),Err(_)=>return Err("Output location unavailable; no network action".into())}
   // The caller explicitly invokes the network operation. A timeout gives no
   // execution evidence and must never cause a new logical ID.
   let exchange=eclipse_bridge_rust_experiment::https_encrypted_client::exchange(Path::new(setup),Path::new(key_file),Path::new(request),op,Path::new(state),Path::new(record))?;
   let v=https_ingress::verify_parity_response(&exchange.server_public,&exchange.payload_json,&exchange.signed_body).map_err(|e|format!("Signed encrypted response refused: {e:?}; do not choose a replacement ID"))?;
   write_private(output,&exchange.signed_body).map_err(|_|"Verified response could not be saved; execution may be complete. Use fresh same-ID status only.")?;
   println!("Verified encrypted status: {:?}. Signed response saved privately.",v.state());Ok(())
  },
  ["verify-parity",setup,request,response,output]=>{
   let setup=json(setup,64*1024)?;let request=json(request,64*1024)?;
   let v=https_ingress::verify_parity_response(str_field(&setup,"server_public_key")?,str_field(request.get("envelope").unwrap_or(&request),"payload_json")?,&read(response,4*1024*1024+8192)?).map_err(|e|format!("Exact response refused: {e:?}"))?;
   write_private(output,&serde_json::to_vec(v.value()).map_err(|_|"Verified result encoding refused")?)?;
   println!("Verified encrypted status: {:?}. Result saved privately.",v.state());Ok(())
  },
  ["fallback-parity",setup,request,response,verified_docs_state,output]=>{
   let setup=json(setup,64*1024)?;let request=json(request,64*1024)?;
   let v=https_ingress::verify_parity_response(str_field(&setup,"server_public_key")?,str_field(&request,"payload_json")?,&read(response,4*1024*1024+8192)?).map_err(|_|"Exact response refused")?;
   let docs=match *verified_docs_state{"verified-absent"=>DocsState::VerifiedAbsent,"exact-pending"=>DocsState::ExactPending,"exact-receipt"=>DocsState::ExactReceipt,_=>DocsState::ConflictOrUnknown};
   match https_ingress::fallback(&v,docs){
    Fallback::SameIdDocsProposal(payload)=>{write_private(output,&serde_json::to_vec(&payload).map_err(|_|"Same ID encoding refused")?)?;println!("Same-ID Docs proposal saved privately. No send.");},
    Fallback::UseTerminalReceipt=>println!("Use the verified terminal receipt; no new action."),
    Fallback::Wait=>println!("Wait for exact result."),
    Fallback::Review=>println!("Review required; no replacement request.")
   }Ok(())
  },
  ["sign",setup,key_file,provider,id,operation,output]=>{
   if !matches!(*provider,"chatgpt"|"gemini")||!valid_id(id)||!matches!(*operation,"submit"|"status"){return Err("Invalid exact selector or operation".into())}
   let setup=json(setup,8192)?;let owner=&setup["scope"];
   if owner["schema_version"]!=1{return Err("Invalid scope schema".into())}
   let expiry=owner["expires_at"].as_u64().ok_or("Scope expiry unavailable")?;let n=now()?;
   if expiry<=n.saturating_add(5){return Err("Existing owner registry scope expired or nearly expired".into())}
   let rule=owner["rules"].as_array().and_then(|v|v.iter().find(|r|r["provider"].as_str()==Some(provider))).ok_or("Provider not enrolled")?;
   let key=Ed25519KeyPair::from_pkcs8_maybe_unchecked(&read(key_file,1024)?).map_err(|_|"Private Ed25519 key refused")?;
   if key.public_key().as_ref()!=tunnel_discovery::bytes::<32>(str_field(rule,"client_public_key")?).map_err(|_|"Client public pin refused")?.as_slice(){return Err("Client private key does not match enrolled public pin".into())}
   let value=serde_json::json!({"schema_version":1,"provider":provider,"route_digest":str_field(owner,"route_digest")?,"root_policy_digest":str_field(owner,"root_policy_digest")?,"registry_digest":str_field(owner,"registry_digest")?,"profile_digest":str_field(rule,"profile_digest")?,"root_alias":str_field(rule,"root_alias")?,"issued_at":n,"expires_at":n.saturating_add(55).min(expiry),"request":{"id":id,"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":str_field(rule,"recipe_digest")?,"device_requirement":"background"}});
   let payload=serde_json::to_string(&value).map_err(|_|"Payload encoding failed")?;
   let signature:String=key.sign(format!("ECLIPSE_HTTPS_INGRESS_V1\n{operation}\n{payload}\n").as_bytes()).as_ref().iter().map(|b|format!("{b:02x}")).collect();
   let e=serde_json::to_vec(&serde_json::json!({"payload_json":payload,"signature":signature})).map_err(|_|"Envelope encoding failed")?;
   write_private(output,&e)?;println!("Exact signed {operation} request saved privately.");Ok(())
  },
  ["verify",setup,request,response]=>{
   let setup=json(setup,8192)?;let request=json(request,12000)?;
   let v=https_ingress::verify_response(str_field(&setup,"server_public_key")?,str_field(&request,"payload_json")?,&read(response,8192)?).map_err(|e|format!("Response refused: {e:?}"))?;
   println!("{}",serde_json::to_string(v.value()).map_err(|_|"Display refused")?);Ok(())
  },
  ["fallback",setup,request,response,verified_docs_state]=>{
   let setup=json(setup,8192)?;let request=json(request,12000)?;
   let v=https_ingress::verify_response(str_field(&setup,"server_public_key")?,str_field(&request,"payload_json")?,&read(response,8192)?).map_err(|e|format!("Response refused: {e:?}"))?;
   let docs=match *verified_docs_state{"verified-absent"=>DocsState::VerifiedAbsent,"exact-pending"=>DocsState::ExactPending,"exact-receipt"=>DocsState::ExactReceipt,_=>DocsState::ConflictOrUnknown};
   match https_ingress::fallback(&v,docs){
    Fallback::SameIdDocsProposal(payload)=>println!("{}",serde_json::json!({"decision":"same_id_docs_proposal","request":payload})),
    Fallback::UseTerminalReceipt=>println!("{}",serde_json::json!({"decision":"use_terminal_receipt"})),
    Fallback::Wait=>println!("{}",serde_json::json!({"decision":"wait"})),
    Fallback::Review=>println!("{}",serde_json::json!({"decision":"review"}))
   }Ok(())
  },
  ["pin-discovery",setup,state]=>{
   let setup=json(setup,64*1024)?;
   VerifierState::initialize(Path::new(state),str_field(&setup,"discovery_owner_public_key")?,str_field(&setup,"server_public_key")?).map_err(|e|format!("Discovery pins refused: {e:?}"))?;
   println!("Discovery trust pins saved privately. No network action.");Ok(())
  },
  ["discover",state,record]=>{
   let bytes=read(record,2048)?;let text=std::str::from_utf8(&bytes).map_err(|_|"Discovery record invalid")?;
   let signed=SignedRecord::parse(text.trim()).map_err(|e|format!("Discovery record refused: {e:?}"))?;
   let mut v=VerifierState::open(Path::new(state)).map_err(|e|format!("Discovery state refused: {e:?}"))?;
   let origin=v.verify_and_persist(&signed,now()?).map_err(|e|format!("Discovery verification refused: {e:?}"))?;
   println!("{}",serde_json::json!({"origin":origin,"generation":signed.record.generation,"expires_at":signed.record.expires_at,"revoked":signed.record.revoked}));Ok(())
  },
  _=>Err("bind-renewal SETUP CERTIFICATE OUTPUT | sign-parity SETUP KEY PROVIDER ROOT PROFILE|- REGISTRY|- REQUEST_JSON submit|status OUTPUT | send-parity SETUP KEY SIGNED submit|status DISCOVERY_STATE RECORD OUTPUT | verify-parity SETUP SIGNED RESPONSE OUTPUT | fallback-parity SETUP SIGNED RESPONSE VERIFIED_DOCS_STATE OUTPUT | sign SETUP_JSON PRIVATE_KEY_DER PROVIDER ID submit|status OUTPUT | verify SETUP_JSON REQUEST RESPONSE | fallback SETUP_JSON REQUEST RESPONSE VERIFIED_DOCS_STATE | pin-discovery SETUP_JSON PRIVATE_STATE | discover PRIVATE_STATE RECORD_FILE".into())
 }
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
