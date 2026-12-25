//! Local, exact V3 opaque-carrier quarantine retirement. This program never
//! executes or retries the held request. Its only subprocess is the exact
//! owner-reviewed V3 broker retirement entry point, under both core locks.
#[cfg(target_os="linux")]
mod linux{
 use eclipse_bridge_rust_experiment::{approved_runner::unix_now,global_admission::{HistoryBinding,Scope},production_controller::{self,WorkerPaths},production_review::{LocalReviewRoutes,RootPolicy},production_drain::DrainGuard,production_interlock::{self,Interlock},https_ingress::{Ingress,public_key},managed_transport,protocol::Protocol,tunnel_discovery_state};
 use ring::signature::Ed25519KeyPair;
 use serde::{Serialize,Deserialize};
 use serde_json::{Value,json};
 use sha2::{Digest,Sha256};
 use std::{fs::{self,File,OpenOptions},io::{self,BufRead,Read,Write,IsTerminal,BufReader},os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::Child,sync::mpsc,time::{Duration,Instant},thread};
 fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
 fn hex(v:&str,n:usize)->bool{v.len()==n*2&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
 fn id(v:&str)->bool{(8..=128).contains(&v.len())&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
 fn now()->Result<u64,String>{unix_now().map_err(|_|"Clock unavailable".into())}
 fn fixed(v:&str)->Result<&str,String>{if hex(v,32){Ok(v)}else{Err("Exact SHA-256 required".into())}}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 struct HeldOuterEvidence{
  schema_version:u8,outer_id:String,broker_session:String,fingerprint:String,slot:u8,generation:u64,
  outer_payload_sha256:String,signed_hello_request_sha256:String,signed_hello_receipt_sha256:String,server_session_id:String,
  signed_session_expiry:i64,outer_issued_at:i64,scheduler_claimed_at:i64,scheduler_blocked_at:i64,scheduler_attempt:u8,
  scheduler_state:String,reservation_state:String,outer_response_known:bool,
 }
 impl HeldOuterEvidence{
  fn validate(&self,n:u64)->Result<(),String>{
   if self.schema_version!=1||!id(&self.outer_id)||!id(&self.broker_session)||!(1..=4).contains(&self.slot)||self.generation==0||
    [&self.fingerprint,&self.outer_payload_sha256,&self.signed_hello_request_sha256,&self.signed_hello_receipt_sha256,&self.server_session_id].iter().any(|s|!hex(s,32))||
    self.fingerprint!=self.outer_payload_sha256||self.signed_session_expiry<=0||self.outer_issued_at<self.signed_session_expiry||
    self.scheduler_claimed_at<self.outer_issued_at||self.scheduler_blocked_at<self.scheduler_claimed_at||self.scheduler_blocked_at<0||
    self.scheduler_blocked_at as u64>n||self.scheduler_attempt!=1||self.scheduler_state!="BLOCKED"||self.reservation_state!="HOLD"||self.outer_response_known{return Err("Not exact expired opaque outer hold".into())}
   Ok(())
  }
 }
 fn signed(key:&Ed25519KeyPair,domain:&str,body:&Value)->Result<Value,String>{
  let raw=serde_json::to_string(body).map_err(|_|"Canonical body refused")?;
  if raw.len()>8192{return Err("Canonical body exceeds bound".into())}
  let sig=key.sign(format!("{domain}\n{raw}\n").as_bytes());
  let signature:String=sig.as_ref().iter().map(|b|format!("{b:02x}")).collect();
  Ok(json!({"body":body,"signature":signature}))
 }
 fn private_bytes(path:&Path,max:usize)->Result<Vec<u8>,String>{
  tunnel_discovery_state::private_dir(path.parent().ok_or("Private input parent refused")?).map_err(|_|"Private input parent refused")?;
  let bytes=tunnel_discovery_state::read_private(path,max as u64).map_err(|_|"Private input refused")?;
  if bytes.is_empty()||bytes.len()>max{return Err("Private input size refused".into())}Ok(bytes)
 }
 fn private_new(path:&Path,raw:&[u8])->Result<(),String>{
  let parent=path.parent().ok_or("Private witness parent missing")?;
  let m=fs::symlink_metadata(parent).map_err(|_|"Private witness parent refused")?;
  if !parent.is_absolute()||parent.canonicalize().map_err(|_|"Private witness parent refused")?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err("Private witness parent refused".into())}
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Witness already exists or refused")?;
  f.write_all(raw).and_then(|_|f.sync_all()).map_err(|_|"Witness write refused")?;
  File::open(parent).and_then(|f|f.sync_all()).map_err(|_|"Witness sync refused".into())
 }
 struct HeldChild(Child);
 impl Drop for HeldChild{fn drop(&mut self){if self.0.try_wait().ok().flatten().is_none(){let _=self.0.kill();let _=self.0.wait();}}}
 fn callback(drain:&DrainGuard,interlock:&Interlock,binary:&Path,binary_sha:&str,config:&Path,outer:&str,comment:&str,witness:&Path,evidence_sha:&str,witness_sha:&str,review_sha:&str,key:&Ed25519KeyPair,expires:u64,
  recheck:impl Fn()->Result<(),String>)->Result<String,String>{
  let mut child=HeldChild(production_controller::spawn_v3_retirement_callback(drain,interlock,binary,binary_sha,config,outer,comment,witness,evidence_sha).map_err(|_|"Exact V3 callback/retained interlock launch refused")?);
  let output=child.0.stdout.take().ok_or("V3 callback stdout refused")?;
  let(tx,rx)=mpsc::sync_channel::<Result<String,String>>(3);
  let reader=thread::spawn(move||{
   let mut r=BufReader::new(output);
   for _ in 0..2{
    let mut line=Vec::new();
    match r.by_ref().take(513).read_until(b'\n',&mut line){
     Ok(n) if n>0&&n<=512&&line.last()==Some(&b'\n')=>{
      line.pop();let result=String::from_utf8(line).map_err(|_|"V3 callback protocol refused".into());if tx.send(result).is_err(){return}
     },_=>{let _=tx.send(Err("V3 callback protocol refused".into()));return}
    }
   }
  });
  let result=(||{
   let remaining=expires.checked_sub(now()?).filter(|v|*v>0).ok_or("Owner review expired")?;
   let line=rx.recv_timeout(Duration::from_secs(remaining.min(300))).map_err(|_|"V3 challenge timed out")??;
   let tokens=line.split(' ').collect::<Vec<_>>();
   if tokens.len()!=3||tokens[0]!="V3_DRAIN_CHALLENGE"||!hex(tokens[1],32)||tokens[2]!=evidence_sha{return Err("V3 exact live challenge refused".into())}
   recheck()?;
   if now()?>=expires{return Err("Owner review expired before live witness".into())}
   let body=json!({"schema_version":1,"nonce":tokens[1],"evidence_sha256":evidence_sha,"witness_sha256":witness_sha,"owner_review_sha256":review_sha,"server_public_key":public_key(key)});
   let response=signed(key,"ECLIPSE_V3_OUTER_QUARANTINE_LIVE_GUARD_V1",&body)?;
   let mut input=child.0.stdin.take().ok_or("V3 callback input unavailable")?;
   input.write_all(&serde_json::to_vec(&response).map_err(|_|"Live proof encoding refused")?).and_then(|_|input.write_all(b"\n")).and_then(|_|input.flush()).map_err(|_|"V3 callback live proof refused")?;drop(input);
   // After the live proof, a partial checkpoint is possible. Never retry
   // automatically. Keep both core locks until actual child termination.
   let remaining=expires.checked_sub(now()?).filter(|v|*v>0).ok_or("Owner review expired; inspect V3 checkpoint before any retry")?;
   let line=rx.recv_timeout(Duration::from_secs(remaining.min(300))).map_err(|_|"V3 commit outcome unknown; inspect durable checkpoint")??;
   let tokens=line.split(' ').collect::<Vec<_>>();
   if tokens.len()!=2||tokens[0]!="V3_RETIREMENT_COMMITTED"||!hex(tokens[1],32){return Err("V3 exact checkpoint marker refused; inspect durable checkpoint".into())}
   let until=Instant::now()+Duration::from_secs(10);
   loop{match child.0.try_wait().map_err(|_|"V3 callback exit unavailable")?{Some(s)if s.success()=>break,Some(_)=>return Err("V3 callback failed; inspect durable checkpoint".into()),None if Instant::now()<until=>thread::sleep(Duration::from_millis(50)),None=>return Err("V3 callback exit unconfirmed; inspect durable checkpoint".into())}}
   recheck()?;Ok(tokens[1].to_owned())
  })();
  // On any error, close/terminate and wait while the authoritative guards
  // remain held by caller; the outcome stays unknown until inspected.
  drop(child);let _=reader.join();result
 }
 pub fn run()->Result<(),String>{
  let v:Vec<String>=std::env::args().skip(1).collect();
  if v.len()!=27||v[0]!="resume-generation"||v[11]!="-"{return Err("Use exact 19 current resume-generation launch args followed by EVIDENCE_JSON EVIDENCE_SHA CHILD_BINARY CHILD_SHA CONFIG CONFIG_SHA COMMENT_ID WITNESS_FILE".into())}
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal review required".into())}
  let a=&v[..19];
  let evidence_path=Path::new(&v[19]);let expected_evidence=fixed(&v[20])?;let binary=Path::new(&v[21]);let expected_binary=fixed(&v[22])?;let config=Path::new(&v[23]);let expected_config=fixed(&v[24])?;let comment=&v[25];let witness_path=PathBuf::from(&v[26]);
  if comment.is_empty()||comment.len()>20||!comment.bytes().all(|b|b.is_ascii_digit())||comment.parse::<u64>().ok().filter(|n|*n>0).is_none(){return Err("Exact comment ID required".into())}
  let evidence_raw=private_bytes(evidence_path,8192)?;
  let evidence:HeldOuterEvidence=serde_json::from_slice(&evidence_raw).map_err(|_|"Opaque evidence schema refused")?;
  evidence.validate(now()?)?;
  if serde_json::to_vec(&evidence).map_err(|_|"Opaque evidence canonicalization refused")?!=evidence_raw||sha(&evidence_raw)!=expected_evidence{return Err("Exact immutable opaque evidence hash refused".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let history=HistoryBinding::new(Path::new(&a[4]),&a[5]).map_err(|_|"History refused")?;
  let scope=Scope::new(&a[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|_|"Scope refused")?;
  let paths=WorkerPaths::under(Path::new(&a[1])).map_err(|_|"Worker state refused")?;
  let selected=production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&policy,a).map_err(|_|"Committed current generation refused")?;
  let resume=selected.resume_witness(&paths,&scope,&history).map_err(|_|"Current generation resume witness refused")?;
  let drain=DrainGuard::acquire_resume(Path::new(&a[8]),&a[9],&resume,routes.route_digest()).map_err(|e|e.code())?;
  if !drain.matches_history(&history){return Err("Exact drained history mismatch".into())}
  let n=now()?;let expiry=n.checked_add(300).ok_or("Clock overflow")?;
  let binding=drain.review_binding(n,expiry).map_err(|e|e.code())?;
  let binding_sha=binding.digest().map_err(|_|"Exact core drain binding refused")?;
  let interlock:Interlock=production_interlock::Interlock::acquire_production(&binding,&binding_sha,||drain.observe().map(|o|o.0).map_err(|_|production_interlock::Error::DrainRequired)).map_err(|_|"Core interlock refused")?;
  let _transport=managed_transport::acquire_generation_transport_idle(Path::new(&a[12]),&routes,&policy)?;
  let active=Ingress::open(Path::new(&a[12]),&routes,&policy).map_err(|_|"Current ingress refused")?;
  let setup=active.registered_only_public_setup().map_err(|_|"Current registered-only scope refused")?;
  let scope_digest=setup["transport_scope_digest"].as_str().ok_or("Scope missing")?;
  fixed(scope_digest)?;fixed(&a[14])?;
  let key=active.server_key().map_err(|_|"Current server key refused")?;let pin=public_key(&key);
  if setup["server_public_key"].as_str()!=Some(pin.as_str()){return Err("Current server pin refused".into())}
  let inventory=selected.v3_outer_retirement_inventory(&paths,&scope,&history,&active).map_err(|_|"Core durable queue is not globally drained")?;
  let guard_hash=sha(&serde_json::to_vec(&json!({"schema_version":1,"core_drain_binding_sha256":binding_sha,"current_scope_digest":scope_digest,"current_manifest_sha256":a[14],"evidence_sha256":expected_evidence,"durable_inventory_sha256":inventory})).map_err(|_|"Core guard witness encoding refused")?);
  if production_controller::v3_retirement_callback_sha(binary).map_err(|_|"Pinned V3 callback refused")?!=expected_binary||sha(&private_bytes(config,24*1024)?)!=expected_config{return Err("Exact V3 callback/config hash refused".into())}
  let witness_body=json!({"schema_version":1,"evidence_sha256":expected_evidence,"current_scope_digest":scope_digest,"current_manifest_sha256":a[14],"core_guard_witness_sha256":guard_hash,"durable_inventory_sha256":inventory,"server_public_key":pin,"inflight_count":0,"unresolved_count":0,"issued_at":n,"expires_at":expiry,"classification":"global_drained_no_unresolved_effects"});
  let witness=signed(&key,"ECLIPSE_V3_OUTER_QUARANTINE_DRAIN_V1",&witness_body)?;
  let witness_raw=serde_json::to_vec(&witness).map_err(|_|"Witness encoding refused")?;let witness_sha=sha(&witness_raw);
  let plan=json!({"schema_version":1,"evidence_sha256":expected_evidence,"signed_witness_sha256":witness_sha,"current_scope_digest":scope_digest,"current_manifest_sha256":a[14],"outer_id":evidence.outer_id,"broker_session":evidence.broker_session,"slot":evidence.slot,"generation":evidence.generation,"comment_id":comment,"callback_binary":binary,"callback_sha256":expected_binary,"config":config,"config_sha256":expected_config,"classification":"outer_transport_retired_unknown","inner_plaintext_binding":"unverified","outcome_unknown":true,"execution_confirmed":false,"replay_performed":false,"expires_at":expiry});
  let review_sha=sha(&serde_json::to_vec(&plan).map_err(|_|"Owner review encoding refused")?);
  println!("Retire only the exact expired opaque outer delivery. Its inner plaintext and external outcome stay UNKNOWN; original signed evidence and execution history remain. No replay or new grant.\n{}\nType RETIRE OUTER {review_sha} or press Enter to cancel.",serde_json::to_string_pretty(&plan).map_err(|_|"Owner review encoding refused")?);
  print!("> ");io::stdout().flush().map_err(|_|"Owner console refused")?;
  let mut line=String::new();io::stdin().lock().take(160).read_line(&mut line).map_err(|_|"Owner console refused")?;
  if line.trim_end_matches(['\r','\n'])!=format!("RETIRE OUTER {review_sha}"){return Err("Cancelled; no witness or retirement written".into())}
  let recheck=||{
   drain.assert_fence_intact().map_err(|e|e.code())?;interlock.assert_production_intact().map_err(|_|"Core interlock no longer intact")?;
   if selected.v3_outer_retirement_inventory(&paths,&scope,&history,&active).map_err(|_|"Core drain no longer exact")?!=inventory{return Err("Core durable inventory changed".into())}
   if sha(&private_bytes(evidence_path,8192)?)!=expected_evidence||sha(&private_bytes(config,24*1024)?)!=expected_config||
    production_controller::v3_retirement_callback_sha(binary).map_err(|_|"Pinned V3 callback changed")?!=expected_binary{return Err("Exact reviewed callback evidence changed".into())}
   Ok(())
  };
  if now()?>=expiry{return Err("Owner review expired; no retirement written".into())}recheck()?;
  private_new(&witness_path.with_extension("owner-review.json"),&serde_json::to_vec(&plan).map_err(|_|"Owner review archive encoding refused")?)?;
  private_new(&witness_path,&witness_raw)?;
  let checkpoint=callback(&drain,&interlock,binary,expected_binary,config,&evidence.outer_id,comment,&witness_path,expected_evidence,&witness_sha,&review_sha,&key,expiry,recheck)?;
  println!("V3_OUTER_RETIREMENT_VERIFIED {checkpoint}\nOutcome remains unknown; no replay performed; core worker unchanged.");
  Ok(())
 }
 #[cfg(test)]mod tests{
  use super::*;
  #[test]fn opaque_evidence_validation_rejects_live_session_or_known_response(){
   let mut e=HeldOuterEvidence{schema_version:1,outer_id:"fixture-outer".into(),broker_session:"fixture-session".into(),fingerprint:"a".repeat(64),slot:2,generation:3,outer_payload_sha256:"a".repeat(64),signed_hello_request_sha256:"b".repeat(64),signed_hello_receipt_sha256:"c".repeat(64),server_session_id:"d".repeat(64),signed_session_expiry:100,outer_issued_at:101,scheduler_claimed_at:103,scheduler_blocked_at:104,scheduler_attempt:1,scheduler_state:"BLOCKED".into(),reservation_state:"HOLD".into(),outer_response_known:false};
   assert!(e.validate(105).is_ok());e.outer_response_known=true;assert!(e.validate(105).is_err());e.outer_response_known=false;e.signed_session_expiry=102;assert!(e.validate(105).is_err());
  }
 }
}
#[cfg(target_os="linux")]
fn main(){if let Err(e)=linux::run(){eprintln!("{e}");std::process::exit(1)}}
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("Linux owner-local validation required.");std::process::exit(1)}
