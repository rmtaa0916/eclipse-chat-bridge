//! Exact owner-enrolled native filesystem handoff. No listener, no shell,
//! no independent remote authorization. Only existing production dispatcher
//! can issue a signed grant after consuming its one-use permit.
#![cfg(target_os="linux")]
#[path="../native-fs-dispatch/src/wire.rs"]pub(crate) mod wire;
use crate::{production_review::BackgroundProof,protocol::{Protocol,Action,extended::ExtendedAction}};
use ring::signature::{Ed25519KeyPair,KeyPair};
use serde::{Serialize,Deserialize};
use std::{ffi::CString,fs::{self,File,OpenOptions},io::{Read,Write},os::unix::{fs::{MetadataExt,OpenOptionsExt},io::{AsRawFd,FromRawFd}},path::{Path,PathBuf},time::{Duration,Instant}};
use wire::{Provider,Operation,Grant,SignedGrant,SignedReceipt,Status};
type R<T>=Result<T,crate::production_dispatch::Error>;
use crate::production_dispatch::Error;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Pin{physical:PathBuf,dev:u64,ino:u64,uid:u32}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Rule{alias:String,pin:Pin,providers:Vec<Provider>,operations:Vec<Operation>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct OwnerPolicy{schema_version:u32,issuer_public_key:String,receipt_public_key:String,route_digest:String,bridge_root_policy_digest:String,expires_at:u64,journal:Pin,ipc:Pin,rules:Vec<Rule>}
#[derive(Clone)]
pub struct NativeFsIssuer{path:PathBuf,policy_sha:String,key_path:PathBuf}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeRecord{grant:SignedGrant,issuer_public_key:String,receipt_public_key:String,ipc:Pin,#[serde(default,skip_serializing_if="Option::is_none")] registered:Option<RegisteredNativeEvidence>,#[serde(default,skip_serializing_if="Option::is_none")] capability_policy_sha:Option<String>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisteredNativeEvidence{pub recipe_digest:String,pub profile_digest:String,pub scope_digest:String}
fn local_read(p:&Path,limit:usize)->R<Vec<u8>>{
 let a=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=p||!a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.nlink()!=1||a.mode()&0o777!=0o600||a.len()>limit as u64{return Err(Error::Scope)}
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|Error::Scope)?;
 let same=|b:&fs::Metadata|(a.dev(),a.ino(),a.mode(),a.len(),a.nlink(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.dev(),b.ino(),b.mode(),b.len(),b.nlink(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec());
 if !same(&f.metadata().map_err(|_|Error::Scope)?){return Err(Error::Scope)}
 let mut bytes=Vec::new();(&f).take(limit as u64+1).read_to_end(&mut bytes).map_err(|_|Error::Scope)?;
 if bytes.len() as u64!=a.len()||!same(&f.metadata().map_err(|_|Error::Scope)?)||!same(&fs::symlink_metadata(p).map_err(|_|Error::Scope)?){return Err(Error::Scope)}Ok(bytes)
}
fn private_ipc(pin:&Pin)->R<()>{
 let p=&pin.physical;let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;
 // Native Android validates actual uid separately. Debian PRoot translates
 // uid but must still see exact device/inode and owner-private directory.
 if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Scope)?!=*p||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700||(m.dev(),m.ino())!=(pin.dev,pin.ino){return Err(Error::Scope)}Ok(())
}
/// Exact create-new spool publication through a pinned owner IPC directory.
/// The previous hard-link implementation is not supported on some Android
/// filesystems. One no-replace rename is allowed; no overwrite, ordinary
/// rename fallback, path search or replay. A kernel/runtime refusal is a hold.
fn publish_atomic_new(pin:&Pin,final_path:&Path,raw:&[u8],ack:bool)->R<()>{
 private_ipc(pin)?;
 if final_path.parent()!=Some(pin.physical.as_path())||raw.is_empty()||raw.len()>wire::MAX_ENVELOPE{return Err(Error::Held)}
 let final_name=final_path.file_name().and_then(|v|v.to_str()).ok_or(Error::Held)?;
 let prefix=if ack{"ack-"}else{"request-"};
 let digest=final_name.strip_prefix(prefix).and_then(|s|s.strip_suffix(".json")).ok_or(Error::Held)?;
 if !wire::hex_valid(digest,32){return Err(Error::Held)}
 let dir=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&pin.physical).map_err(|_|Error::Held)?;
 let valid_dir=|m:&fs::Metadata|m.is_dir()&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o777==0o700&&(m.dev(),m.ino())==(pin.dev,pin.ino);
 if !valid_dir(&dir.metadata().map_err(|_|Error::Held)?){return Err(Error::Held)}
 let mut nonce=[0;16];getrandom::getrandom(&mut nonce).map_err(|_|Error::Held)?;
 let tmp_name=format!(".issuer-{}",wire::hex(&nonce));let tmp_path=pin.physical.join(&tmp_name);
 let old=CString::new(tmp_name.as_bytes()).map_err(|_|Error::Held)?;let new=CString::new(final_name.as_bytes()).map_err(|_|Error::Held)?;
 let fd=unsafe{libc::openat(dir.as_raw_fd(),old.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC,0o600 as libc::mode_t)};
 if fd<0{return Err(Error::Held)}
 let mut f=unsafe{File::from_raw_fd(fd)};let initial=f.metadata().map_err(|_|Error::Held)?;
 let same_file=|m:&fs::Metadata|m.is_file()&&m.uid()==unsafe{libc::geteuid()}&&m.mode()&0o777==0o600&&m.nlink()==1&&(m.dev(),m.ino())==(initial.dev(),initial.ino());
 if !same_file(&initial){return Err(Error::Held)}
 let cleanup=||{
  // Never remove a final name or an uncertain replacement. Only this
  // private create-new, pinned temporary inode may be discarded on refusal.
  if fs::symlink_metadata(&tmp_path).is_ok_and(|m|same_file(&m)){
   let _=unsafe{libc::unlinkat(dir.as_raw_fd(),old.as_ptr(),0)};
  }
 };
 if f.write_all(raw).and_then(|_|f.sync_all()).is_err(){cleanup();return Err(Error::Held)}
 let after=f.metadata().map_err(|_|Error::Held)?;
 if !same_file(&after)||after.len()!=raw.len() as u64||!fs::symlink_metadata(&tmp_path).is_ok_and(|m|same_file(&m)&&m.len()==after.len()){return Err(Error::Held)}
 private_ipc(pin)?;
 if !valid_dir(&dir.metadata().map_err(|_|Error::Held)?){return Err(Error::Held)}
 // Only Linux RENAME_NOREPLACE, both names relative to the same pinned
 // directory descriptor. PRoot/kernel support must pass the device fixture.
 let result=unsafe{libc::syscall(libc::SYS_renameat2,dir.as_raw_fd(),old.as_ptr(),dir.as_raw_fd(),new.as_ptr(),libc::RENAME_NOREPLACE)};
 if result!=0{cleanup();return Err(Error::Held)}
 dir.sync_all().map_err(|_|Error::Held)?;private_ipc(pin)?;
 if !valid_dir(&dir.metadata().map_err(|_|Error::Held)?){return Err(Error::Held)}
 match fs::symlink_metadata(final_path){
  Ok(m)=>{if !same_file(&m)||m.len()!=raw.len() as u64||local_read(final_path,wire::MAX_ENVELOPE)?!=raw{return Err(Error::Held)}},
  Err(e) if ack&&e.kind()==std::io::ErrorKind::NotFound=>(), // authenticated ACK may already have been retired
  Err(_)=>return Err(Error::Held),
 }
 Ok(())
}
fn same_rights_renewal(old:&OwnerPolicy,new:&OwnerPolicy,expiry:u64)->bool{
 let mut expected=old.clone();expected.expires_at=expiry;
 expected.ipc=new.ipc.clone();
 expiry>old.expires_at&&new==&expected&&old.ipc.uid==new.ipc.uid&&old.ipc.dev==new.ipc.dev&&old.ipc.ino!=new.ipc.ino&&old.ipc.physical!=new.ipc.physical&&old.ipc.physical.parent()==new.ipc.physical.parent()&&new.ipc.physical.file_name().and_then(|s|s.to_str())==Some(format!("ipc-renewal-{expiry}").as_str())
}
fn selected_action(proof:&BackgroundProof)->R<wire::Action>{
 let relative=proof.target_relative().ok_or(Error::Root)?.to_owned();
 let a=match &proof.request().action{
 ExtendedAction::Existing(Action::ReadFile{start_line,line_count,..})=>wire::Action::NativeRead{relative,start_line:*start_line,line_count:*line_count},
 ExtendedAction::Existing(Action::ListFiles{..})=>wire::Action::NativeList{relative},
 _=>return Err(Error::Unsupported)};
 if proof.profile_digest().is_some()||!a.valid(){return Err(Error::Scope)}Ok(a)
}
fn provider(p:Protocol)->Provider{match p{Protocol::Chatgpt=>Provider::Chatgpt,Protocol::Gemini=>Provider::Gemini}}
impl NativeFsIssuer{
 /// Caller must pass exact owner-enrolled policy raw SHA and existing issuer
 /// key explicitly on local launch. No config discovery from remote requests.
 pub fn load(policy:&Path,policy_sha:&str,key:&Path)->R<Self>{
  let out=Self{path:policy.to_owned(),policy_sha:policy_sha.into(),key_path:key.to_owned()};
  out.policy()?;Ok(out)
 }
 fn policy(&self)->R<(OwnerPolicy,Ed25519KeyPair)>{
  let raw=local_read(&self.path,65536)?;
  if wire::hash(&raw)!=self.policy_sha{return Err(Error::Scope)}
  let p:OwnerPolicy=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
  let key=Ed25519KeyPair::from_pkcs8(&local_read(&self.key_path,2048)?).map_err(|_|Error::Scope)?;
  if p.schema_version!=1||!wire::hex_valid(&p.route_digest,32)||!wire::hex_valid(&p.bridge_root_policy_digest,32)||!wire::hex_valid(&p.receipt_public_key,32)||p.receipt_public_key==p.issuer_public_key||wire::hex(key.public_key().as_ref())!=p.issuer_public_key||p.rules.is_empty()||p.rules.len()>16{return Err(Error::Scope)}
  if p.rules.iter().any(|r|r.pin.physical.starts_with(&p.ipc.physical)||p.ipc.physical.starts_with(&r.pin.physical)||self.key_path.starts_with(&r.pin.physical)||self.path.starts_with(&r.pin.physical))||p.journal.physical.starts_with(&p.ipc.physical)||p.ipc.physical.starts_with(&p.journal.physical)||self.key_path.starts_with(&p.ipc.physical)||self.path.starts_with(&p.ipc.physical){return Err(Error::Scope)}
  private_ipc(&p.ipc)?;Ok((p,key))
 }
 pub(crate) fn validate(&self,proof:&BackgroundProof,now:u64)->R<()>{
  let (p,_)=self.policy()?;let a=selected_action(proof)?;
  if p.route_digest!=proof.route_digest()||p.bridge_root_policy_digest!=proof.root_policy_digest()||p.expires_at<=now||proof.expires_at()<=now||!p.rules.iter().any(|r|r.alias==proof.root_alias()&&r.providers.contains(&provider(proof.request().protocol))&&r.operations.contains(&a.operation())){return Err(Error::Scope)}Ok(())
 }
 /// Does not sign, publish, reserve, or execute anything. Used only for
 /// deciding whether a locally opted-in filesystem proof matches the backend.
 pub(crate) fn matches_operation(&self,proof:&BackgroundProof)->bool{selected_action(proof).is_ok()}
 pub(crate) fn issue_after_gate(&self,permit:crate::production_dispatch::NativeFsRunPermit,proof:&BackgroundProof,global_digest:&str,now:u64)->R<NativeRecord>{
  if !permit.matches(proof,global_digest){return Err(Error::Held)}
  self.validate(proof,now)?;let(p,key)=self.policy()?;
  let expires=proof.expires_at().min(p.expires_at).min(now.saturating_add(300));
  let grant=Grant{schema_version:1,provider:provider(proof.request().protocol),request_id:proof.request().id.clone(),grant_id:proof.grant_id().into(),request_fingerprint:proof.request().fingerprint.clone(),proof_digest:proof.proof_digest().into(),global_gate_digest:global_digest.into(),route_digest:proof.route_digest().into(),bridge_root_policy_digest:proof.root_policy_digest().into(),native_policy_digest:self.policy_sha.clone(),root_alias:proof.root_alias().into(),issued_at:now,expires_at:expires,action:selected_action(proof)?};
  let grant=SignedGrant::sign_after_gate(grant,&key).ok_or(Error::Held)?;
  Ok(NativeRecord{grant,issuer_public_key:p.issuer_public_key,receipt_public_key:p.receipt_public_key,ipc:p.ipc,registered:None,capability_policy_sha:None})
 }
 /// Renewal is an explicit local successor, never an edit to the active policy.
 pub fn policy_digest(&self)->&str{&self.policy_sha}
 pub fn renewal_expiry(&self)->R<u64>{Ok(self.policy()?.0.expires_at)}
 pub fn verify_same_rights_renewal(&self,candidate:&Self,expected_expiry:u64)->R<()>{
  if self.path==candidate.path||self.path.parent()!=candidate.path.parent()||self.policy_sha==candidate.policy_sha||self.key_path!=candidate.key_path{return Err(Error::Scope)}
  let(old,_)=self.policy()?;let(new,_)=candidate.policy()?;
  let now=crate::approved_runner::unix_now().map_err(|_|Error::Expired)?;
  if expected_expiry<=now||expected_expiry>now.saturating_add(90*24*3600)||!same_rights_renewal(&old,&new,expected_expiry){return Err(Error::Scope)}
  private_ipc(&old.journal)?;private_ipc(&new.journal)?;
  if fs::read_dir(&new.ipc.physical).map_err(|_|Error::Scope)?.next().is_some(){return Err(Error::Scope)}
  Ok(())
 }
 pub(crate) fn enrollment_expiry(&self)->R<u64>{Ok(self.policy()?.0.expires_at)}
 pub(crate) fn verify_enrollment(&self,alias:&str,route:&str,root_policy:&str,native:&crate::installed_recipes::NativeSelector)->R<()>{
  let(p,_)=self.policy()?;
  if p.expires_at<=crate::approved_runner::unix_now().map_err(|_|Error::Expired)?||native.native_policy_sha256!=self.policy_sha||p.route_digest!=route||p.bridge_root_policy_digest!=root_policy||!native.action.valid()||!p.rules.iter().any(|r|r.alias==alias&&r.providers.contains(&Provider::Chatgpt)&&r.operations.contains(&native.action.operation())){return Err(Error::Scope)}
  Ok(())
 }
 pub(crate) fn capability_expiry(&self)->R<u64>{Ok(self.policy()?.0.expires_at)}
 pub(crate) fn verify_capability_enrollment(&self,provider_name:&str,root_alias:&str,operation:Operation,policy_sha:&str,route:&str,root_policy:&str)->R<()>{
  let(p,_)=self.policy()?;let provider=match provider_name{"chatgpt"=>Provider::Chatgpt,"gemini"=>Provider::Gemini,_=>return Err(Error::Scope)};
  if self.policy_sha!=policy_sha||p.route_digest!=route||p.bridge_root_policy_digest!=root_policy||p.expires_at<=crate::approved_runner::unix_now().map_err(|_|Error::Expired)?||!p.rules.iter().any(|r|r.alias==root_alias&&r.providers.contains(&provider)&&r.operations.contains(&operation)){return Err(Error::Scope)}Ok(())
 }
 pub(crate) fn verify_native_root_identity(&self,alias:&str,device:u64,inode:u64)->R<()>{
  let(p,_)=self.policy()?;
  if !p.rules.iter().any(|r|r.alias==alias&&r.pin.dev==device&&r.pin.ino==inode){return Err(Error::Scope)}Ok(())
 }
 pub(crate) fn validate_capability(&self,proof:&BackgroundProof,admission:&crate::owner_capabilities::CapabilityAdmission,now:u64)->R<wire::Action>{
  let(sha,action)=admission.native_action().ok_or(Error::Unsupported)?;let(p,_)=self.policy()?;
  if sha!=self.policy_sha||admission.fingerprint()!=proof.request().fingerprint||admission.request().id!=proof.request().id||admission.request().root_alias!=proof.root_alias()||proof.profile_digest().is_some()||p.route_digest!=proof.route_digest()||p.bridge_root_policy_digest!=proof.root_policy_digest()||p.expires_at<=now||proof.expires_at()<=now||proof.expires_at()>admission.request().expires_at||!p.rules.iter().any(|r|r.alias==proof.root_alias()&&r.providers.contains(&provider(proof.request().protocol))&&r.operations.contains(&action.operation())){return Err(Error::Scope)}
  Ok(action)
 }
 pub(crate) fn issue_capability_after_gate(&self,permit:crate::production_dispatch::NativeFsRunPermit,proof:&BackgroundProof,global_digest:&str,admission:&crate::owner_capabilities::CapabilityAdmission,now:u64)->R<NativeRecord>{
  if !permit.matches(proof,global_digest){return Err(Error::Held)}let action=self.validate_capability(proof,admission,now)?;let(p,key)=self.policy()?;
  let grant=Grant{schema_version:1,provider:provider(proof.request().protocol),request_id:proof.request().id.clone(),grant_id:proof.grant_id().into(),request_fingerprint:proof.request().fingerprint.clone(),proof_digest:proof.proof_digest().into(),global_gate_digest:global_digest.into(),route_digest:proof.route_digest().into(),bridge_root_policy_digest:proof.root_policy_digest().into(),native_policy_digest:self.policy_sha.clone(),root_alias:proof.root_alias().into(),issued_at:now,expires_at:proof.expires_at().min(p.expires_at).min(admission.policy_expires_at()).min(now+300),action};
  let grant=SignedGrant::sign_after_gate(grant,&key).ok_or(Error::Held)?;Ok(NativeRecord{grant,issuer_public_key:p.issuer_public_key,receipt_public_key:p.receipt_public_key,ipc:p.ipc,registered:None,capability_policy_sha:Some(admission.request().policy_sha256.clone())})
 }
 pub(crate) fn validate_registered(&self,proof:&BackgroundProof,native:&crate::installed_recipes::NativeSelector,now:u64)->R<String>{
  let(p,_)=self.policy()?;let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&proof.request().action else{return Err(Error::Scope)};
  let profile=proof.profile_digest().ok_or(Error::Profile)?;
  if native.native_policy_sha256!=self.policy_sha||crate::installed_recipes::native_selector_digest(recipe_id,profile,native.clone()).map_err(|_|Error::Scope)?!=*recipe_digest||p.route_digest!=proof.route_digest()||p.bridge_root_policy_digest!=proof.root_policy_digest()||p.expires_at<=now||proof.expires_at()<=now||!p.rules.iter().any(|r|r.alias==proof.root_alias()&&r.providers.contains(&provider(proof.request().protocol))&&r.operations.contains(&native.action.operation())){return Err(Error::Scope)}
  Ok(wire::hash(format!("native-registered-scope-v1\n{}\n{}\n{}\n{}\n{}\n{}",proof.route_digest(),proof.root_policy_digest(),proof.root_alias(),profile,recipe_digest,self.policy_sha).as_bytes()))
 }
 pub(crate) fn issue_registered_after_gate(&self,permit:crate::production_dispatch::NativeFsRunPermit,proof:&BackgroundProof,global_digest:&str,native:&crate::installed_recipes::NativeSelector,scope_digest:&str,now:u64)->R<NativeRecord>{
  if !permit.matches(proof,global_digest)||self.validate_registered(proof,native,now)?!=scope_digest{return Err(Error::Held)}
  let(p,key)=self.policy()?;let ExtendedAction::RunRegistered{recipe_digest,..}=&proof.request().action else{return Err(Error::Scope)};
  let grant=Grant{schema_version:1,provider:provider(proof.request().protocol),request_id:proof.request().id.clone(),grant_id:proof.grant_id().into(),request_fingerprint:proof.request().fingerprint.clone(),proof_digest:proof.proof_digest().into(),global_gate_digest:global_digest.into(),route_digest:proof.route_digest().into(),bridge_root_policy_digest:proof.root_policy_digest().into(),native_policy_digest:self.policy_sha.clone(),root_alias:proof.root_alias().into(),issued_at:now,expires_at:proof.expires_at().min(p.expires_at).min(now+300),action:native.action.clone()};
  let grant=SignedGrant::sign_after_gate(grant,&key).ok_or(Error::Held)?;
  let evidence=RegisteredNativeEvidence{recipe_digest:recipe_digest.clone(),profile_digest:proof.profile_digest().ok_or(Error::Profile)?.into(),scope_digest:scope_digest.into()};
  Ok(NativeRecord{grant,issuer_public_key:p.issuer_public_key,receipt_public_key:p.receipt_public_key,ipc:p.ipc,registered:Some(evidence),capability_policy_sha:None})
 }

}
impl NativeRecord{
 pub(crate) fn verify_proof(&self,proof:&BackgroundProof,global_digest:&str)->R<()>{
  let g=&self.grant.grant;
  if !self.grant.verify(&self.issuer_public_key)||g.provider!=provider(proof.request().protocol)||g.request_id!=proof.request().id||g.grant_id!=proof.grant_id()||g.request_fingerprint!=proof.request().fingerprint||g.proof_digest!=proof.proof_digest()||g.global_gate_digest!=global_digest||g.route_digest!=proof.route_digest()||g.bridge_root_policy_digest!=proof.root_policy_digest()||g.root_alias!=proof.root_alias()||g.expires_at>proof.expires_at(){return Err(Error::Receipt)}
  match (&self.registered,&proof.request().action){(Some(reg),ExtendedAction::RunRegistered{recipe_id,recipe_digest})=>{
   let reconstructed=crate::installed_recipes::NativeSelector{native_policy_sha256:g.native_policy_digest.clone(),action:g.action.clone()};
   if reg.recipe_digest!=*recipe_digest||proof.profile_digest()!=Some(reg.profile_digest.as_str())||crate::installed_recipes::native_selector_digest(recipe_id,&reg.profile_digest,reconstructed).map_err(|_|Error::Receipt)?!=*recipe_digest{return Err(Error::Receipt)}
  },(None,ExtendedAction::Existing(_)) if self.capability_policy_sha.is_none()&&g.action==selected_action(proof)?=>{},
  (None,ExtendedAction::RunCapability{capability_json})=>{
   let request=crate::owner_capabilities::CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::Receipt)?;
   if self.capability_policy_sha.as_deref()!=Some(request.policy_sha256.as_str())||request.fingerprint().map_err(|_|Error::Receipt)?!=g.request_fingerprint||request.root_alias!=g.root_alias{return Err(Error::Receipt)}
   use crate::owner_capabilities::CapabilityAction;let action=match request.action{CapabilityAction::NativeRead{relative,start_line,line_count}=>wire::Action::NativeRead{relative,start_line,line_count},CapabilityAction::NativeList{relative}=>wire::Action::NativeList{relative},CapabilityAction::NativeCreateNew{relative,text,content_sha256}=>wire::Action::NativeCreateNew{relative,text,content_sha256},_=>return Err(Error::Receipt)};if action!=g.action{return Err(Error::Receipt)}
  },_=>return Err(Error::Receipt)}Ok(())
 }
 fn raw(&self)->R<Vec<u8>>{let b=serde_json::to_vec(&self.grant).map_err(|_|Error::Receipt)?;if b.len()>wire::MAX_ENVELOPE{return Err(Error::Capacity)}Ok(b)}
 fn path(&self,prefix:&str)->R<PathBuf>{Ok(self.ipc.physical.join(format!("{prefix}-{}.json",wire::hash(&self.raw()?))))}
 /// Exactly one creation attempt, after the durable dispatcher row. No call
 /// from recovery; replay is never used to repair a missing publication.
 pub(crate) fn publish_once(&self)->R<()>{
  let raw=self.raw()?;let final_path=self.path("request")?;
  publish_atomic_new(&self.ipc,&final_path,&raw,false)
 }
 pub(crate) fn response(&self)->R<Option<SignedReceipt>>{
  private_ipc(&self.ipc)?;let p=self.path("response")?;
  match fs::symlink_metadata(&p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err(Error::Held),_=>{}}
  let raw=local_read(&p,wire::MAX_RECEIPT)?;let receipt:SignedReceipt=serde_json::from_slice(&raw).map_err(|_|Error::Receipt)?;
  if serde_json::to_vec(&receipt).map_err(|_|Error::Receipt)?!=raw||!receipt.verify_for(&self.receipt_public_key,&self.grant.grant){return Err(Error::Receipt)}
  Ok(Some(receipt))
 }
 pub(crate) fn wait_response(&self)->R<SignedReceipt>{
  let start=Instant::now();loop{if let Some(r)=self.response()?{return Ok(r)}if start.elapsed()>=Duration::from_secs(6){return Err(Error::Held)}std::thread::sleep(Duration::from_millis(100));}
 }
 /// Receipt-only native retirement after opaque existing publication witness.
 /// Native policy may expire after legitimate execution; this does not mint an
 /// action grant. Its exact owner key/policy bytes must still match issuance.
 pub(crate) fn acknowledge_confirmed(&self,issuer:&NativeFsIssuer,permit:crate::production_dispatch::NativeFsPublicationPermit,verified:&crate::production_dispatch::VerifiedProductionReceipt,now:u64)->R<()>{
  if !permit.matches(verified){return Err(Error::Receipt)}
  let(p,key)=issuer.policy()?;
  let g=&self.grant.grant;
  if issuer.policy_sha!=g.native_policy_digest||p.issuer_public_key!=self.issuer_public_key||p.receipt_public_key!=self.receipt_public_key||p.ipc!=self.ipc||verified.request().id!=g.request_id||verified.request().fingerprint!=g.request_fingerprint||verified.route_digest()!=g.route_digest{return Err(Error::Receipt)}
  let signed:SignedReceipt=serde_json::from_value(verified.receipt().result["native_receipt"].clone()).map_err(|_|Error::Receipt)?;
  let(status,result)=self.projection(&signed)?;
  if status!=verified.receipt().status||result!=verified.receipt().result{return Err(Error::Receipt)}
  let envelope=self.raw()?;let response=serde_json::to_vec(&signed).map_err(|_|Error::Receipt)?;
  let ack_path=self.path("ack")?;private_ipc(&self.ipc)?;
  // Exact readback of an already published signed ACK is idempotent. No
  // second ACK timestamp or replacement may be emitted on retry.
  match fs::symlink_metadata(&ack_path){
   Ok(_)=>{let raw=local_read(&ack_path,wire::MAX_ENVELOPE)?;let old:wire::SignedAck=serde_json::from_slice(&raw).map_err(|_|Error::Receipt)?;
    if !old.verify(&self.issuer_public_key)||!old.ack.matches(g,&envelope,&response,&self.receipt_public_key)||old.ack.verified_publication_digest!=verified.receipt_digest()||serde_json::to_vec(&old).map_err(|_|Error::Receipt)?!=raw{return Err(Error::Receipt)}return Ok(())},
   Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(_)=>return Err(Error::Held)
  }
  let body=wire::Ack::for_verified_publication(g,&envelope,&response,&self.receipt_public_key,verified.receipt_digest(),now).ok_or(Error::Receipt)?;
  let signed=wire::SignedAck::sign_after_publication(body,&key).ok_or(Error::Receipt)?;
  let raw=serde_json::to_vec(&signed).map_err(|_|Error::Receipt)?;
  publish_atomic_new(&self.ipc,&ack_path,&raw,true)
 }
 pub(crate) fn projection(&self,receipt:&SignedReceipt)->R<(&'static str,serde_json::Value)>{
  if !self.grant.verify(&self.issuer_public_key)||!receipt.verify_for(&self.receipt_public_key,&self.grant.grant){return Err(Error::Receipt)}
  let status=match receipt.receipt.status{Status::Completed=>"completed",Status::Failed=>"failed",Status::Uncertain=>return Err(Error::Held)};
  let mut out=serde_json::json!({"native_filesystem":true,"native_receipt":receipt,"native_result":receipt.receipt.result,"native_code":receipt.receipt.code});
  if let Some(obj)=receipt.receipt.result.as_object(){for name in ["relative","content","entries","truncated","total_lines","start_line"]{if let Some(v)=obj.get(name){out[name]=v.clone();}}}
  if let Some(x)=&self.registered{let g=&self.grant.grant;out["recipe_digest"]=x.recipe_digest.clone().into();out["recipe_grant_id"]=g.grant_id.clone().into();out["recipe_scope_digest"]=x.scope_digest.clone().into();out["profile_digest"]=x.profile_digest.clone().into();out["id"]=g.request_id.clone().into();out["request_fingerprint"]=g.request_fingerprint.clone().into();out["display_schema"]=2.into();}
  Ok((status,out))
 }
 pub(crate) fn check_terminal(&self,r:&crate::protocol::extended::ExtendedRequest,grant_id:&str,doc:&str,route:&str,global_digest:&str,receipt:&crate::action_dispatch::DispatchReceipt)->R<()>{
  let g=&self.grant.grant;
  if doc.is_empty()||g.provider!=provider(r.protocol)||g.request_id!=r.id||g.grant_id!=grant_id||g.request_fingerprint!=r.fingerprint||g.route_digest!=route||g.global_gate_digest!=global_digest{return Err(Error::Receipt)}
  let signed:SignedReceipt=serde_json::from_value(receipt.result.get("native_receipt").ok_or(Error::Receipt)?.clone()).map_err(|_|Error::Receipt)?;
  let(status,value)=self.projection(&signed)?;if receipt.status!=status||receipt.result!=value{return Err(Error::Receipt)}Ok(())
 }
}

#[cfg(test)]mod atomic_publication_tests{
 use super::*;
 struct Fixture(PathBuf,u64,u64);
 impl Drop for Fixture{fn drop(&mut self){if fs::symlink_metadata(&self.0).is_ok_and(|m|m.is_dir()&&(m.dev(),m.ino())==(self.1,self.2)){for f in fs::read_dir(&self.0).into_iter().flatten().flatten(){let _=fs::remove_file(f.path());}let _=fs::remove_dir(&self.0);}}}
 #[test]fn native_ipc_noreplace_publication_exact_collision_and_ack(){
  use std::os::unix::fs::DirBuilderExt;
  let parent=std::env::var_os("ECLIPSE_NATIVE_IPC_FIXTURE_ROOT").map(PathBuf::from).unwrap_or_else(||std::env::temp_dir());
  let parent=parent.canonicalize().unwrap();let mut nonce=[0;16];getrandom::getrandom(&mut nonce).unwrap();
  let dir=parent.join(format!("eclipse-native-ipc-test-{}",wire::hex(&nonce)));
  fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();let m=fs::symlink_metadata(&dir).unwrap();
  let _fixture=Fixture(dir.clone(),m.dev(),m.ino());
  let p=Pin{physical:dir.clone(),dev:m.dev(),ino:m.ino(),uid:m.uid()};
  let request=dir.join(format!("request-{}.json","a".repeat(64)));let ack=dir.join(format!("ack-{}.json","b".repeat(64)));
  assert!(publish_atomic_new(&p,&request,b"first-synthetic",false).is_ok(),"RENAME_NOREPLACE required on actual IPC runtime");
  assert_eq!(local_read(&request,1024).unwrap(),b"first-synthetic");
  assert!(publish_atomic_new(&p,&request,b"collision",false).is_err());
  assert_eq!(local_read(&request,1024).unwrap(),b"first-synthetic");
  assert!(publish_atomic_new(&p,&ack,b"synthetic-ack",true).is_ok());
  assert_eq!(local_read(&ack,1024).unwrap(),b"synthetic-ack");
  let mutated=Pin{ino:p.ino.saturating_add(1),..p.clone()};let extra=dir.join(format!("request-{}.json","c".repeat(64)));
  assert!(publish_atomic_new(&mutated,&extra,b"refused",false).is_err());assert!(!extra.exists());
  assert_eq!(fs::read_dir(&dir).unwrap().count(),2);
 }
}

#[cfg(test)]mod cross_runtime_publication_fixture{
 use super::*;
 // Native owner creates an empty private directory, invokes this test from
 // Debian, then lstat/hash-checks both retained synthetic files in Bionic.
 #[test]fn retain_two_synthetic_records_for_native_lstat(){
  let dir=PathBuf::from(std::env::var_os("ECLIPSE_NATIVE_IPC_CROSS_RUNTIME_FIXTURE").expect("explicit native empty fixture path required"));
  assert_eq!(dir.canonicalize().unwrap(),dir);
  assert!(dir.file_name().unwrap().to_string_lossy().starts_with("eclipse-ipc-crossabi-"));
  let m=fs::symlink_metadata(&dir).unwrap();assert!(m.is_dir());assert_eq!(m.mode()&0o7777,0o700);
  assert_eq!(fs::read_dir(&dir).unwrap().count(),0);
  let p=Pin{physical:dir.clone(),dev:m.dev(),ino:m.ino(),uid:m.uid()};
  let req=dir.join(format!("request-{}.json","a".repeat(64)));let ack=dir.join(format!("ack-{}.json","b".repeat(64)));
  assert!(publish_atomic_new(&p,&req,b"first-synthetic",false).is_ok(),"native no-replace publication must work");
  assert!(publish_atomic_new(&p,&req,b"collision",false).is_err());
  assert_eq!(local_read(&req,1024).unwrap(),b"first-synthetic");
  assert!(publish_atomic_new(&p,&ack,b"synthetic-ack",true).is_ok());
  assert_eq!(local_read(&ack,1024).unwrap(),b"synthetic-ack");
  assert_eq!(fs::read_dir(&dir).unwrap().count(),2);
 }
}

#[cfg(test)]mod native_same_rights_renewal_tests{
 use super::*;
 #[test]fn only_expiry_can_advance(){
  let pin=Pin{physical:"/fixture".into(),dev:17,ino:18,uid:19};
  let mut old=OwnerPolicy{schema_version:1,issuer_public_key:"a".repeat(64),receipt_public_key:"b".repeat(64),route_digest:"c".repeat(64),bridge_root_policy_digest:"d".repeat(64),expires_at:100,journal:pin.clone(),ipc:Pin{ino:20,..pin.clone()},rules:vec![Rule{alias:"test".into(),pin,providers:vec![Provider::Chatgpt],operations:vec![Operation::NativeRead]}]};
  let mut new=old.clone();new.expires_at=200;new.ipc.physical="/ipc-renewal-200".into();new.ipc.ino=21;
  assert!(same_rights_renewal(&old,&new,200));assert!(!same_rights_renewal(&new,&old,100));
  assert!(!same_rights_renewal(&old,&new,201));
  let exact=new.clone();
  new.rules[0].operations.push(Operation::NativeCreateNew);assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.rules[0].providers.push(Provider::Gemini);assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.rules[0].pin.uid+=1;assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.ipc.ino=old.ipc.ino;assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.ipc.physical="/other/ipc-renewal-200".into();assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.journal.dev+=1;assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.receipt_public_key="e".repeat(64);assert!(!same_rights_renewal(&old,&new,200));
  new=exact.clone();new.issuer_public_key="f".repeat(64);assert!(!same_rights_renewal(&old,&new,200));
  old.route_digest="e".repeat(64);assert!(!same_rights_renewal(&old,&exact,200));
 }
}
