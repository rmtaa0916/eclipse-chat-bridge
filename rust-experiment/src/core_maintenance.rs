//! Exact signed maintenance quiescence handoff. No process signals, service
//! restart, new grants, or execution. An independent owner-enrolled local
//! supervisor must use the signed ready receipt and acquire all existing
//! release locks before it can invoke the standing installer.
use super::{R,Authority,ArtifactIdentity,hash,hex,decode,signed,private,pinned,pinned_mode,create,sync_dir,absent,verify_chain,standing_release};
use crate::https_ingress::Ingress;
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Serialize,Deserialize};
use serde_json::Value;
use std::{fs,path::{Path,PathBuf}};
const FREEZE_DOMAIN:&str="ECLIPSE_CORE_MAINTENANCE_FREEZE_V1";
const READY_DOMAIN:&str="ECLIPSE_CORE_MAINTENANCE_DRAIN_READY_V1";
const MAX_ATTEMPTS:usize=16;
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Trigger{
 pub schema_version:u32,pub sequence:u64,pub request_id:String,pub policy_sha256:String,pub previous_record_sha256:String,pub request_sha256:String,
 pub candidate_path:PathBuf,pub source_sha:String,pub binary_sha256:String,pub build_receipt_path:PathBuf,pub signed_request_path:PathBuf,pub archive_path:PathBuf,
}
#[derive(Clone)]
pub struct Request{trigger:Trigger,digest:String,expires_at:u64}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct FreezeBody{
 schema_version:u32,scope_digest:String,authority_sha256:String,activation_commit_sha256:String,generation_manifest_sha256:String,previous_record_sha256:String,sequence:u64,
 request_id:String,policy_sha256:String,request_sha256:String,trigger_sha256:String,issued_at:u64,expires_at:u64,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedFreeze{body:FreezeBody,signature:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadyBody{
 schema_version:u32,scope_digest:String,authority_sha256:String,previous_record_sha256:String,sequence:u64,
 request_id:String,freeze_sha256:String,ledger_inventory_sha256:String,observed_at:u64,expires_at:u64,core_process_id:u32,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedReady{body:ReadyBody,signature:String}
pub struct Context{
 stage:PathBuf,args:Vec<String>,authority:Authority,activation:String,head:String,heads:Vec<String>,sequence:u64,
 standing_ids:std::collections::BTreeSet<String>,active:Option<Request>,rejected:std::collections::BTreeSet<String>,
}
fn trigger_path(stage:&Path,id:&str)->PathBuf{stage.join(format!("standing-maintenance-request-{id}.json"))}
fn freeze_path(stage:&Path,id:&str)->PathBuf{stage.join(format!("standing-maintenance-freeze-{id}.json"))}
fn ready_path(stage:&Path,id:&str)->PathBuf{stage.join(format!("standing-maintenance-ready-{id}.json"))}
fn canonical<T:for<'de>Deserialize<'de>+Serialize>(path:&Path)->R<(T,Vec<u8>)>{
 let raw=private(path,16384)?;let t:T=serde_json::from_slice(&raw).map_err(|_|"Maintenance evidence malformed")?;
 if serde_json::to_vec(&t).map_err(|_|"Maintenance evidence encode refused")?!=raw{return Err("Noncanonical maintenance evidence".into())}Ok((t,raw))
}
fn verify<T:Serialize>(pin:&str,domain:&str,body:&T,sig:&str)->R<()>{
 let mut msg=domain.as_bytes().to_vec();msg.push(b'\n');msg.extend(serde_json::to_vec(body).map_err(|_|"Maintenance signature encode refused")?);msg.push(b'\n');
 UnparsedPublicKey::new(&ED25519,decode::<32>(pin)?).verify(&msg,&decode::<64>(sig)?).map_err(|_|"Maintenance signature refused".into())
}
fn entries(stage:&Path,prefix:&str)->R<Vec<(String,PathBuf)>>{
 let mut out=Vec::new();
 for e in fs::read_dir(stage).map_err(|_|"Maintenance stage unavailable")?{
  let e=e.map_err(|_|"Maintenance inventory refused")?;let nm=e.file_name();let nm=nm.to_str().ok_or("Maintenance filename refused")?;
  if let Some(id)=nm.strip_prefix(prefix).and_then(|s|s.strip_suffix(".json")){
   if !hex(id,64)||out.len()>=32*MAX_ATTEMPTS{return Err("Maintenance inventory bound refused".into())}out.push((id.to_owned(),e.path()));
  }
 }
 Ok(out)
}
pub fn policy_present(args:&[String])->bool{args.get(13).and_then(|p|Path::new(p).parent()).is_some_and(|p|!absent(&p.join(standing_release::POLICY_FILE))&&!absent(&p.join(standing_release::LOCK_FILE)))}
pub fn wake_stamp(args:&[String])->Option<(i64,i64)>{
 use std::os::unix::fs::MetadataExt;
 if !policy_present(args){return None}
 let s=fs::symlink_metadata(Path::new(args.get(13)?).parent()?).ok()?;
 Some((s.mtime(),s.mtime_nsec()))
}
pub fn context(args:&[String])->R<Context>{
 if args.len()!=19{return Err("Maintenance requires exact current signed generation".into())}
 let stage=Path::new(&args[13]).parent().ok_or("Maintenance stage refused")?.to_path_buf();
 let chain=verify_chain(args)?;
 if chain.interrupted{return Err("Interrupted artifact switch already needs recovery".into())}
 let activation=hash(&private(&stage.join("activation-commit.json"),8192)?);
 Ok(Context{stage,args:args.to_vec(),authority:chain.authority,activation,head:chain.head.record_sha256().into(),heads:chain.heads,sequence:chain.head.sequence().checked_add(1).ok_or("Chain capacity refused")?,standing_ids:chain.standing_ids,active:None,rejected:std::collections::BTreeSet::new()})
}
pub(super) fn signer_replacement_idle(stage:&Path,seq:u64,now:u64)->R<()>{
 for(_,path)in entries(stage,"standing-maintenance-freeze-")?{let(s,_)=canonical::<SignedFreeze>(&path)?;if s.body.sequence==seq&&now<s.body.expires_at{return Err("Current maintenance freeze must finish or expire before signer replacement".into())}}
 for(_,path)in entries(stage,"standing-maintenance-request-")?{let(t,_)=canonical::<Trigger>(&path)?;if t.sequence==seq{let raw=private(&t.signed_request_path,8192)?;let r:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|"Current maintenance request malformed")?;if r["body"]["expires_at"].as_u64().is_none_or(|expiry|now<expiry){return Err("Current maintenance request remains pending; no signer replacement".into())}}}Ok(())
}
pub(super) fn publish_trigger(stage:&Path,t:&Trigger)->R<()>{
 if !hex(&t.request_id,64){return Err("Maintenance request ID refused".into())}
 let mut n=0;
 for(_,p)in entries(stage,"standing-maintenance-request-")?{
  if let Ok((x,_))=canonical::<Trigger>(&p){if x.sequence==t.sequence{n+=1}}
 }
 if n>=MAX_ATTEMPTS{return Err("Maintenance attempt bound reached".into())}
 let raw=serde_json::to_vec(t).map_err(|_|"Maintenance request encode refused")?;let p=trigger_path(stage,&t.request_id);
 if absent(&p){create(&p,&raw,0o600)?;sync_dir(stage)?;}else if private(&p,16384)?!=raw{return Err("Maintenance request ID conflict".into())}
 if private(&p,16384)?!=raw{return Err("Maintenance trigger readback refused".into())}
 Ok(())
}
impl Request{pub fn id(&self)->&str{&self.trigger.request_id}}
impl Context{
 fn enabled(&self)->bool{standing_release::authority_present(&self.stage)}
 fn verify_trigger(&self,id:&str,path:&Path,now:u64)->R<Request>{
  if !self.enabled()||self.standing_ids.contains(id){return Err("Maintenance authority revoked or request consumed".into())}
  let(t,raw)=canonical::<Trigger>(path)?;
  if t.schema_version!=1||t.request_id!=id||t.sequence!=self.sequence||t.previous_record_sha256!=self.head||!hex(&t.source_sha,40)||!hex(&t.binary_sha256,64)||!hex(&t.request_sha256,64){return Err("Maintenance request current chain differs".into())}
  let (_,original)=pinned(&self.stage.join("bridge-launch.generation-final.sh"),32768,true)?;
  let launcher=crate::production_controller::artifact_repair_launcher(&original,&t.candidate_path).map_err(|_|"Maintenance candidate launcher refused")?;
  if pinned(&t.candidate_path,512*1024*1024,false)?.0!=t.binary_sha256{return Err("Maintenance actual binary differs".into())}
  let art=ArtifactIdentity{launcher_sha256:hash(&launcher),binary_sha256:t.binary_sha256.clone(),source_sha:t.source_sha.clone()};
  let base=private(&t.build_receipt_path,8192)?;let signed=private(&t.signed_request_path,8192)?;
  let archive=pinned_mode(&t.archive_path,512*1024*1024,false,0o600)?.0;
  if hash(&signed)!=t.request_sha256{return Err("Maintenance signed request bytes changed".into())}
  let auth=standing_release::authorize_freeze(&self.stage,&self.authority,&self.activation,&self.args[14],&self.heads,&self.head,self.sequence,&art,&base,&signed,&archive,now)?;
  if auth.policy_sha256!=t.policy_sha256||auth.request_id!=t.request_id{return Err("Maintenance signer/policy binding differs".into())}
  Ok(Request{trigger:t,digest:hash(&raw),expires_at:auth.expires_at})
 }
 /// One authenticated, unexpired current-chain request at a time. Invalid
 /// untrusted descriptors do not cause a process stop or an execution grant.
 pub fn poll(&mut self)->R<Option<Request>>{
  let now=crate::approved_runner::unix_now().map_err(|_|"Maintenance clock unavailable")?;
  if !self.enabled(){self.active=None;return Ok(None)}
  if let Some(r)=&self.active{
   if now<r.expires_at{
    if self.verify_trigger(r.id(),&trigger_path(&self.stage,r.id()),now).is_ok_and(|v|v.digest==r.digest){return Ok(Some(r.clone()))}
   }
  }
  self.active=None;let mut found=None;let mut count=0;
  for(id,path)in entries(&self.stage,"standing-maintenance-request-")?{
   let(t,raw)=match canonical::<Trigger>(&path){Ok(v)=>v,Err(_)=>continue};if t.sequence!=self.sequence{continue}count+=1;if count>MAX_ATTEMPTS{return Err("Maintenance request bound reached".into())}
   let digest=hash(&raw);if self.rejected.contains(&digest){continue}
   if let Ok(r)=self.verify_trigger(&id,&path,now){
    // A previously signed ready handoff is consumed as a stop signal.
    // A manually resumed prior core must not immediately stop again.
    if self.valid_ready(&id,now).is_ok(){continue}
    if found.is_some(){return Err("Multiple valid maintenance requests; no automatic freeze".into())}found=Some(r)
   }else{self.rejected.insert(digest);}
  }
  self.active=found.clone();Ok(found)
 }
 fn matches_freeze(&self,b:&FreezeBody,now:u64)->R<bool>{
  Ok(self.enabled()&&b.schema_version==1&&b.scope_digest==self.authority.scope_digest&&b.authority_sha256==super::authority_hash(&self.authority)?&&b.activation_commit_sha256==self.activation&&b.generation_manifest_sha256==self.args[14]&&b.previous_record_sha256==self.head&&b.sequence==self.sequence&&hex(&b.request_id,64)&&hex(&b.policy_sha256,64)&&hex(&b.request_sha256,64)&&hex(&b.trigger_sha256,64)&&b.issued_at<=now&&now<b.expires_at&&b.expires_at<=super::authority_expiry(&self.authority))
 }
 fn read_freeze(&self,id:&str,now:u64)->R<(SignedFreeze,Vec<u8>)>{
  let(s,raw)=canonical::<SignedFreeze>(&freeze_path(&self.stage,id))?;
  if s.body.request_id!=id||!self.matches_freeze(&s.body,now)?{return Err("Maintenance freeze no longer matches current live authority".into())}
  let(policy_sha,policy_expiry)=standing_release::active_policy_identity(&self.stage,&self.authority,&self.activation,&self.args[14],&self.heads,self.sequence,now)?;
  if policy_sha!=s.body.policy_sha256||s.body.expires_at>policy_expiry{return Err("Maintenance freeze policy changed".into())}
  verify(&self.authority.server_public_key,FREEZE_DOMAIN,&s.body,&s.signature)?;Ok((s,raw))
 }

 fn valid_ready(&self,id:&str,now:u64)->R<(SignedReady,Vec<u8>)>{
  let(_,fraw)=self.read_freeze(id,now)?;
  let(s,raw)=canonical::<SignedReady>(&ready_path(&self.stage,id))?;let b=&s.body;
  if b.schema_version!=1||b.scope_digest!=self.authority.scope_digest||b.authority_sha256!=super::authority_hash(&self.authority)?||b.previous_record_sha256!=self.head||b.sequence!=self.sequence||b.request_id!=id||b.freeze_sha256!=hash(&fraw)||!hex(&b.ledger_inventory_sha256,64)||b.observed_at>now||now>=b.expires_at||b.core_process_id<=1{return Err("Maintenance ready witness refused".into())}
  verify(&self.authority.server_public_key,READY_DOMAIN,b,&s.signature)?;Ok((s,raw))
 }
 /// Called by exact live worker while holding its normal production lock.
 pub fn freeze(&self,r:&Request,ingress:&Ingress)->R<()>{
  let now=crate::approved_runner::unix_now().map_err(|_|"Maintenance clock unavailable")?;
  if !self.enabled()||now>=r.expires_at{return Err("Maintenance request expired/revoked".into())}
  let p=freeze_path(&self.stage,r.id());
  if !absent(&p){
   let(s,_)=self.read_freeze(r.id(),now)?;
   if s.body.trigger_sha256!=r.digest||s.body.request_sha256!=r.trigger.request_sha256||s.body.expires_at!=r.expires_at{return Err("Maintenance freeze conflict".into())}return Ok(())
  }
  let measured=self.verify_trigger(r.id(),&trigger_path(&self.stage,r.id()),now)?;
  if measured.digest!=r.digest{return Err("Maintenance trigger changed before freeze".into())}
  let b=FreezeBody{schema_version:1,scope_digest:self.authority.scope_digest.clone(),authority_sha256:super::authority_hash(&self.authority)?,activation_commit_sha256:self.activation.clone(),generation_manifest_sha256:self.args[14].clone(),previous_record_sha256:self.head.clone(),sequence:self.sequence,request_id:r.id().into(),policy_sha256:r.trigger.policy_sha256.clone(),request_sha256:r.trigger.request_sha256.clone(),trigger_sha256:r.digest.clone(),issued_at:now,expires_at:r.expires_at};
  let key=ingress.server_key().map_err(|_|"Maintenance owner signer unavailable")?;
  let signature=signed(&key,FREEZE_DOMAIN,&b)?;verify(&self.authority.server_public_key,FREEZE_DOMAIN,&b,&signature)?;
  let raw=serde_json::to_vec(&SignedFreeze{body:b,signature}).map_err(|_|"Freeze encode refused")?;
  create(&p,&raw,0o600)?;sync_dir(&self.stage)?;
  self.read_freeze(r.id(),now)?;Ok(())
 }
 /// Called only after the current core's strict globally drained inventory
 /// check succeeds. Ready proves an observation, not that locks are already
 /// free. The installer must acquire the original locks and recheck itself.
 pub fn ready(&self,r:&Request,drained:&str,ingress:&Ingress)->R<()>{
  if !hex(drained,64){return Err("Exact drained inventory digest required".into())}
  let now=crate::approved_runner::unix_now().map_err(|_|"Maintenance clock unavailable")?;
  let (_,freeze)=self.read_freeze(r.id(),now)?;
  let measured=self.verify_trigger(r.id(),&trigger_path(&self.stage,r.id()),now)?;
  if measured.digest!=r.digest{return Err("Maintenance candidate changed before ready".into())}
  let body=ReadyBody{schema_version:1,scope_digest:self.authority.scope_digest.clone(),authority_sha256:super::authority_hash(&self.authority)?,previous_record_sha256:self.head.clone(),sequence:self.sequence,request_id:r.id().into(),freeze_sha256:hash(&freeze),ledger_inventory_sha256:drained.into(),observed_at:now,expires_at:r.expires_at,core_process_id:std::process::id()};
  let key=ingress.server_key().map_err(|_|"Maintenance owner signer unavailable")?;
  let signature=signed(&key,READY_DOMAIN,&body)?;verify(&self.authority.server_public_key,READY_DOMAIN,&body,&signature)?;
  let raw=serde_json::to_vec(&SignedReady{body,signature}).map_err(|_|"Maintenance ready encode refused")?;
  let p=ready_path(&self.stage,r.id());if absent(&p){create(&p,&raw,0o600)?;sync_dir(&self.stage)?;}else{let(s,_)=canonical::<SignedReady>(&p)?;verify(&self.authority.server_public_key,READY_DOMAIN,&s.body,&s.signature)?;if s.body.sequence!=self.sequence||s.body.request_id!=r.id()||s.body.freeze_sha256!=hash(&freeze)||s.body.ledger_inventory_sha256!=drained{return Err("Existing maintenance ready receipt differs".into())}}
  Ok(())
 }
}
/// Called only at an authenticated ingress submit boundary. Status and
/// receipt acknowledgments remain online; the core itself stops Docs intake
/// while draining existing admitted work. Invalid/expired records do not
/// authorize a freeze or stop a process.
pub fn blocks_submissions(args:&[String],core_pid:u32)->R<bool>{
 if !policy_present(args){return Ok(false)}
 let stage=Path::new(&args[13]).parent().ok_or("Maintenance stage refused")?;
 let entries=entries(stage,"standing-maintenance-freeze-")?;if entries.is_empty(){return Ok(false)}
 let now=crate::approved_runner::unix_now().map_err(|_|"Maintenance clock unavailable")?;
 // Cheap filter before rechecking authenticated chain, no expensive artifact
 // hashing on ordinary traffic after old freezes have expired.
 let mut pending=Vec::new();for(id,path)in entries{if let Ok((s,_))=canonical::<SignedFreeze>(&path){if s.body.issued_at<=now&&now<s.body.expires_at{pending.push(id)}}}
 if pending.is_empty(){return Ok(false)}
 let ctx=context(args)?;if !ctx.enabled(){return Ok(false)}
 Ok(pending.iter().any(|id|ctx.read_freeze(id,now).is_ok()&&ctx.valid_ready(id,now).map_or(true,|(ready,_)|ready.body.core_process_id==core_pid)))
}
pub fn status(args:&[String],id:&str)->R<Value>{
 if !hex(id,64){return Err("Exact maintenance request ID required".into())}
 let ctx=context(args)?;let now=crate::approved_runner::unix_now().map_err(|_|"Maintenance clock unavailable")?;
 let req=ctx.verify_trigger(id,&trigger_path(&ctx.stage,id),now)?;
 if absent(&freeze_path(&ctx.stage,id)){return Ok(serde_json::json!({"status":"authenticated_pending","request_id":id,"expires_at":req.expires_at}))}
 let(_,fraw)=ctx.read_freeze(id,now)?;
 if absent(&ready_path(&ctx.stage,id)){return Ok(serde_json::json!({"status":"frozen_draining","request_id":id,"expires_at":req.expires_at}))}
 let(s,raw)=canonical::<SignedReady>(&ready_path(&ctx.stage,id))?;
 let b=&s.body;
 if b.schema_version!=1||b.scope_digest!=ctx.authority.scope_digest||b.authority_sha256!=super::authority_hash(&ctx.authority)?||b.previous_record_sha256!=ctx.head||b.sequence!=ctx.sequence||b.request_id!=id||b.freeze_sha256!=hash(&fraw)||!hex(&b.ledger_inventory_sha256,64)||b.observed_at>now||b.expires_at!=req.expires_at||now>=b.expires_at||b.core_process_id<=1{return Err("Maintenance ready scope/witness refused".into())}
 verify(&ctx.authority.server_public_key,READY_DOMAIN,b,&s.signature)?;
 Ok(serde_json::json!({"status":"core_drained_ready","request_id":id,"ready_receipt_sha256":hash(&raw),"ledger_inventory_sha256":b.ledger_inventory_sha256,"expires_at":b.expires_at,"core_process_id":b.core_process_id,"lock_release_not_asserted":true,"native_v3_idle_not_asserted":true}))
}
