//! Independent, domain-separated owner enrollment for Docs capability intake.
//! This module does not itself grant or execute requests. Its verified result
//! must be used only with the existing generation/queue admission path.
use crate::{owner_capabilities::{CapabilityPolicy,CapabilityRequest},production_review::{LocalReviewRoutes,RootPolicy},protocol::{Protocol,extended::{ExtendedRequest,ExtendedAction,DeviceRequirement}}};
use ring::signature::{Ed25519KeyPair,UnparsedPublicKey,ED25519};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
const DOMAIN:&[u8]=b"eclipse-docs-capability-owner-enrollment-v1\0";
const ACL_DOMAIN:&[u8]=b"eclipse-docs-owner-only-acl-v1\0";
const MAX_BYTES:usize=32768;
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(crate) enum Error{Malformed,Scope,Signature,Acl,Expiry}
type R<T>=Result<T,Error>;
fn sha(data:&[u8])->String{format!("{:x}",Sha256::digest(data))}
fn hex<const N:usize>(s:&str)->R<[u8;N]>{
 if s.len()!=N*2||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Malformed)}
 let mut out=[0;N];for (i,d) in out.iter_mut().enumerate(){*d=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|Error::Malformed)?;}Ok(out)
}
fn provider(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct Binding{pub root_alias:String,pub capability_id:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentBody{
 pub schema_version:u32,pub provider:String,pub doc_id:String,pub owner_permission_id:String,
 pub acl_digest:String,pub route_digest:String,pub root_policy_digest:String,pub capability_policy_digest:String,
 pub active_scope_digest:String,pub issued_at:u64,pub expires_at:u64,pub bindings:Vec<Binding>,
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct SignedEnrollment{body:EnrollmentBody,signature:String}
/// Created only by the exact Drive owner-only metadata/permission check.
/// Permission identity digest excludes content revisions; revision remains an
/// independent witness for the bounded pre/post observation interval.
pub(crate) struct AclWitness{doc:String,owner:String,digest:String,version:String,at:u64}
impl AclWitness{
 pub(crate) fn from_owner_only_drive(doc:&str,account:&str,file:&serde_json::Value,permissions:&serde_json::Value,at:u64)->R<Self>{
  if file["id"].as_str()!=Some(doc)||file["mimeType"].as_str()!=Some("application/vnd.google-apps.document")||file["ownedByMe"].as_bool()!=Some(true)||file["shared"].as_bool()!=Some(false)||file["trashed"].as_bool()!=Some(false)||file.get("driveId").is_some()||permissions.get("nextPageToken").is_some(){return Err(Error::Acl)}
  let owners=file["owners"].as_array().ok_or(Error::Acl)?;
  let entries=permissions["permissions"].as_array().ok_or(Error::Acl)?;
  if owners.len()!=1||entries.len()!=1||account.is_empty()||account.len()>256||owners[0]["permissionId"].as_str()!=Some(account)||owners[0]["me"].as_bool()!=Some(true){return Err(Error::Acl)}
  let q=&entries[0];
  if q["id"].as_str()!=Some(account)||q["type"].as_str()!=Some("user")||q["role"].as_str()!=Some("owner")||q["deleted"].as_bool()==Some(true)||q.get("permissionDetails").is_some()||q.get("expirationTime").is_some()||q.get("pendingOwner").is_some_and(|v|v.as_bool()!=Some(false)){return Err(Error::Acl)}
  let version=file["version"].as_str().filter(|s|!s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_digit())).ok_or(Error::Acl)?.to_owned();
  let mut bytes=ACL_DOMAIN.to_vec();bytes.extend(serde_json::to_vec(&(doc,account,"user","owner")).map_err(|_|Error::Acl)?);
  Ok(Self{doc:doc.into(),owner:account.into(),digest:sha(&bytes),version,at})
 }
 pub(crate) fn digest(&self)->&str{&self.digest}
 pub(crate) fn doc(&self)->&str{&self.doc}
 pub(crate) fn owner(&self)->&str{&self.owner}
}
pub(crate) fn same_observation(a:&AclWitness,b:&AclWitness,now:u64)->R<()>{
 if a.doc!=b.doc||a.owner!=b.owner||a.digest!=b.digest||a.version!=b.version||a.at>b.at||b.at>now||now-a.at>60{return Err(Error::Acl)}Ok(())
}
impl EnrollmentBody{
 pub(crate) fn sign(&self,key:&Ed25519KeyPair)->R<Vec<u8>>{let signature=key.sign(&self.signed_bytes()?).as_ref().iter().map(|v|format!("{v:02x}")).collect();serde_json::to_vec(&SignedEnrollment{body:self.clone(),signature}).map_err(|_|Error::Malformed)}
 pub(crate) fn signed_bytes(&self)->R<Vec<u8>>{let mut out=DOMAIN.to_vec();out.extend(serde_json::to_vec(self).map_err(|_|Error::Malformed)?);Ok(out)}
}
pub(crate) struct VerifiedEnrollment(EnrollmentBody);
pub(crate) fn verify(raw:&[u8],p:Protocol,routes:&LocalReviewRoutes,roots:&RootPolicy,policy:&CapabilityPolicy,scope_digest:&str,scope_expiry:u64,owner_pin:&str,scope_bindings:&[Binding],acl:&AclWitness,now:u64)->R<VerifiedEnrollment>{
 if raw.len()>MAX_BYTES{return Err(Error::Malformed)}
 let signed:SignedEnrollment=serde_json::from_slice(raw).map_err(|_|Error::Malformed)?;
 if serde_json::to_vec(&signed).map_err(|_|Error::Malformed)?!=raw{return Err(Error::Malformed)}
 let b=signed.body;let sig=hex::<64>(&signed.signature)?;let key=hex::<32>(owner_pin)?;
 UnparsedPublicKey::new(&ED25519,key).verify(&b.signed_bytes()?,&sig).map_err(|_|Error::Signature)?;
 if b.schema_version!=1||b.provider!=provider(p)||b.doc_id!=routes.doc_for(p)||b.route_digest!=routes.route_digest()||b.root_policy_digest!=roots.digest()||b.capability_policy_digest!=policy.digest()||b.active_scope_digest!=scope_digest{return Err(Error::Scope)}
 if b.issued_at>now||b.expires_at<=now||b.expires_at>b.issued_at.saturating_add(604800)||b.expires_at>scope_expiry||b.expires_at>policy.expires_at(){return Err(Error::Expiry)}
 if acl.doc!=b.doc_id||acl.owner!=b.owner_permission_id||acl.digest!=b.acl_digest||acl.at>now||now-acl.at>60{return Err(Error::Acl)}
 if b.bindings.is_empty()||b.bindings.len()>64||!b.bindings.windows(2).all(|w|(&w[0].root_alias,&w[0].capability_id)<(&w[1].root_alias,&w[1].capability_id)){return Err(Error::Scope)}
 let mut available=policy.native_bindings(routes,roots).map_err(|_|Error::Scope)?;
 available.extend(policy.reviewed_tool_bindings(routes,roots).map_err(|_|Error::Scope)?);
 if b.bindings.iter().any(|v|!scope_bindings.contains(v)) {return Err(Error::Scope)}
 if b.bindings.iter().any(|v|!available.iter().any(|a|a.0==b.provider&&a.1==v.root_alias&&a.2==v.capability_id)){return Err(Error::Scope)}
 Ok(VerifiedEnrollment(b))
}
impl VerifiedEnrollment{
 /// The caller must still obtain the existing distinct durable local proof,
 /// validate the actual tool profile or native operation and global admission.
 pub(crate) fn allows(&self,r:&ExtendedRequest,policy:&CapabilityPolicy,routes:&LocalReviewRoutes,roots:&RootPolicy,now:u64)->R<bool>{
  let b=&self.0;
  if provider(r.protocol)!=b.provider||r.device_requirement!=DeviceRequirement::Background||!r.id.starts_with("auto-")||now>=b.expires_at||policy.digest()!=b.capability_policy_digest{return Err(Error::Scope)}
  let ExtendedAction::RunCapability{capability_json}=&r.action else{return Err(Error::Scope)};
  let c=CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::Malformed)?;
  if c.id!=r.id||c.provider!=b.provider||c.policy_sha256!=b.capability_policy_digest||c.fingerprint().map_err(|_|Error::Malformed)?!=r.fingerprint||c.issued_at<b.issued_at||c.expires_at>b.expires_at||c.expires_at<=now||!b.bindings.iter().any(|v|v.root_alias==c.root_alias&&v.capability_id==c.capability_id){return Err(Error::Scope)}
  if policy.authorize_native_extended(r,routes,roots).is_ok(){return Ok(true)}
  let tool=policy.authorize_tool_extended(r,routes,roots).map_err(|_|Error::Scope)?;
  if !crate::reviewed_tool_execution::supports(&tool){return Err(Error::Scope)}
  Ok(false)
 }
}
