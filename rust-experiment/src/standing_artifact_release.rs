//! Domain-separated owner-enrolled artifact-release authority. This does not
//! grant execution, broaden an existing scope, or authorize arbitrary code.
//! The pinned external release signer attests exact CI/repository provenance;
//! the installer additionally hashes the actual artifact archive and executable.
use super::{Authority,ArtifactIdentity,R,hash,hex,decode,authority_hash,authority_expiry,private,absent};
use ring::signature::{UnparsedPublicKey,ED25519,Ed25519KeyPair,KeyPair};
use serde::{Serialize,Deserialize};
use serde_json::Value;
use std::path::Path;

pub(super) const POLICY_FILE:&str="standing-core-release-policy.json";
pub(super) const REVOKED_FILE:&str="standing-core-release-policy.revoked.json";
pub(super) const SUCCESSOR_FILE:&str="standing-core-release-client-successor.json";
pub(super) const SUCCESSOR_PENDING:&str="standing-core-release-client-successor.pending";
pub(super) const SUCCESSOR_REVOKED:&str="standing-core-release-client-successor.revoked.json";
pub(super) const SUCCESSOR_KEY:&str="standing-core-release-client-successor.pk8";
pub(super) const SUCCESSOR_DOMAIN:&str="ECLIPSE_STANDING_RELEASE_CLIENT_SUCCESSOR_V1";
pub(super) const POSSESSION_DOMAIN:&str="ECLIPSE_STANDING_RELEASE_CLIENT_POSSESSION_V1";
pub(super) const SUCCESSOR_REVOKE_DOMAIN:&str="ECLIPSE_STANDING_RELEASE_CLIENT_SUCCESSOR_REVOCATION_V1";
pub(super) const LOCK_FILE:&str="standing-core-release-policy.lock";
pub(super) const POLICY_DOMAIN:&str="ECLIPSE_STANDING_ARTIFACT_RELEASE_POLICY_V1";
pub(super) const RELEASE_DOMAIN:&str="ECLIPSE_STANDING_ARTIFACT_RELEASE_REQUEST_V1";
pub(super) const REVOKE_DOMAIN:&str="ECLIPSE_STANDING_ARTIFACT_RELEASE_REVOCATION_V1";
pub(super) const TARGET:&str="aarch64-unknown-linux-gnu";
const TTL:u64=900;
pub(super) const RESERVED:[&str;3]=["standing_release_policy_sha256","standing_release_authorization","standing_release_base_receipt"];
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyBody{
 pub schema_version:u32,pub activation_commit_sha256:String,pub generation_manifest_sha256:String,pub scope_digest:String,pub authority_sha256:String,pub server_public_key:String,
 pub enrolled_head_sha256:String,pub first_sequence:u64,pub last_sequence:u64,pub issued_at:u64,pub expires_at:u64,
 pub release_client_public_key:String,pub repository:String,pub source_ref:String,pub workflow_path:String,pub workflow_sha256:String,pub target:String,pub installer_path:String,pub installer_sha256:String,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedPolicy{pub body:PolicyBody,pub signature:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseBody{
 pub schema_version:u32,pub policy_sha256:String,pub activation_commit_sha256:String,pub scope_digest:String,pub authority_sha256:String,pub previous_record_sha256:String,pub sequence:u64,pub request_id:String,
 pub repository:String,pub source_ref:String,pub source_sha:String,pub workflow_path:String,pub workflow_sha256:String,pub target:String,pub workflow_run_id:u64,pub workflow_attempt:u64,
 pub artifact_archive_sha256:String,pub binary_sha256:String,pub build_receipt_sha256:String,pub issued_at:u64,pub expires_at:u64,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedRelease{pub body:ReleaseBody,pub signature:String}
pub(super) struct Authorized{pub augmented:Vec<u8>,pub expires_at:u64,pub policy_sha256:String,pub request_id:String}
fn canonical<T:for<'de>Deserialize<'de>+Serialize>(raw:&[u8])->R<T>{
 if raw.len()>8192{return Err("Bounded standing release evidence refused".into())}
 let v:T=serde_json::from_slice(raw).map_err(|_|"Standing release evidence malformed")?;
 if serde_json::to_vec(&v).map_err(|_|"Standing evidence encode refused")?!=raw{return Err("Standing evidence is not exact canonical typed JSON".into())}Ok(v)
}
fn verify<T:Serialize>(pin:&str,domain:&str,body:&T,sig:&str)->R<()>{
 let raw=serde_json::to_vec(body).map_err(|_|"Standing signed body encode refused")?;
 let mut msg=domain.as_bytes().to_vec();msg.push(b'\n');msg.extend(raw);msg.push(b'\n');
 UnparsedPublicKey::new(&ED25519,decode::<32>(pin)?).verify(&msg,&decode::<64>(sig)?).map_err(|_|"Standing release signature refused".into())
}
fn digest(v:&str)->bool{hex(v,64)&&v.bytes().any(|b|b!=b'0')}
fn component(s:&str)->bool{!s.is_empty()&&s!="."&&s!=".."&&s.bytes().all(|c|c.is_ascii_alphanumeric()||b"_.-".contains(&c))}
fn repo(s:&str)->bool{if s.len()>200{return false}let Some((a,b))=s.split_once('/')else{return false};component(a)&&component(b)}
fn source_ref(s:&str)->bool{s.len()<=240&&s.strip_prefix("refs/heads/").is_some_and(|x|!x.is_empty()&&x.split('/').all(component)&&!x.contains(".."))}
fn workflow(s:&str)->bool{s.len()<=200&&s.strip_prefix(".github/workflows/").is_some_and(|x|component(x)&&(x.ends_with(".yml")||x.ends_with(".yaml")))}
pub(super) fn validate_policy_body(b:&PolicyBody,a:&Authority,activation:&str,manifest:&str,heads:&[String])->R<()>{
 if b.schema_version!=1||b.activation_commit_sha256!=activation||b.generation_manifest_sha256!=manifest||b.scope_digest!=a.scope_digest||b.authority_sha256!=authority_hash(a)?||b.server_public_key!=a.server_public_key||!digest(&b.release_client_public_key)||b.release_client_public_key==b.server_public_key||
    b.first_sequence==0||b.last_sequence<b.first_sequence||b.last_sequence>32||heads.get((b.first_sequence-1)as usize)!=Some(&b.enrolled_head_sha256)||
    b.issued_at==0||b.expires_at<=b.issued_at||b.expires_at>authority_expiry(a)||!repo(&b.repository)||!source_ref(&b.source_ref)||!workflow(&b.workflow_path)||!digest(&b.workflow_sha256)||b.target!=TARGET||!digest(&b.installer_sha256)||!super::safe_path(Path::new(&b.installer_path))||Path::new(&b.installer_path).file_name().and_then(|f|f.to_str())!=Some("core_artifact_install_preflight"){return Err("Standing policy scope, signer, source or bounded expiry refused".into())}
 Ok(())
}
pub(super) fn verify_policy(p:&SignedPolicy,a:&Authority,activation:&str,manifest:&str,heads:&[String])->R<()>{validate_policy_body(&p.body,a,activation,manifest,heads)?;verify(&a.server_public_key,POLICY_DOMAIN,&p.body,&p.signature)}
pub(super) fn load_policy(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String])->R<(SignedPolicy,Vec<u8>)>{
 let raw=private(&stage.join(POLICY_FILE),8192)?;let p=canonical::<SignedPolicy>(&raw)?;verify_policy(&p,a,activation,manifest,heads)?;Ok((p,raw))
}
/// The original signed policy remains byte-for-byte immutable. This separate,
/// one-use owner record only replaces its release-client signer. The new
/// verifier identity is explicit implementation evidence, not a transport grant.
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientSuccessorBody{
 pub schema_version:u32,pub predecessor_policy_sha256:String,pub activation_commit_sha256:String,pub generation_manifest_sha256:String,
 pub scope_digest:String,pub authority_sha256:String,pub prior_release_client_public_key:String,pub replacement_release_client_public_key:String,
 pub predecessor_record_sha256:String,pub first_sequence:u64,pub nonce:String,pub activated_at:u64,pub expires_at:u64,
 pub old_revocation_sha256:String,pub reviewed_core_sha256:String,pub verifier_path:String,pub verifier_sha256:String,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientSuccessor{pub body:ClientSuccessorBody,pub possession_signature:String,pub owner_signature:String,pub old_revocation:Value}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SuccessorRevocationBody{schema_version:u32,successor_sha256:String,scope_digest:String,activation_commit_sha256:String,revoked_at:u64}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SuccessorRevocation{body:SuccessorRevocationBody,signature:String}
fn old_revocation_bytes(s:&ClientSuccessor)->R<Vec<u8>>{serde_json::to_vec(&s.old_revocation).map_err(|_|"Original revocation encode refused".into())}
fn verify_client_successor(p:&SignedPolicy,original:&[u8],s:&ClientSuccessor)->R<PolicyBody>{
 let b=&s.body;let t=&p.body;
 if b.schema_version!=1||b.predecessor_policy_sha256!=hash(original)||b.activation_commit_sha256!=t.activation_commit_sha256||b.generation_manifest_sha256!=t.generation_manifest_sha256||
 b.scope_digest!=t.scope_digest||b.authority_sha256!=t.authority_sha256||b.prior_release_client_public_key!=t.release_client_public_key||
 !digest(&b.replacement_release_client_public_key)||b.replacement_release_client_public_key==t.release_client_public_key||b.replacement_release_client_public_key==t.server_public_key||
 !digest(&b.predecessor_record_sha256)||!digest(&b.nonce)||b.first_sequence==0||b.first_sequence<t.first_sequence||b.first_sequence>t.last_sequence||b.activated_at<t.issued_at||b.activated_at>=b.expires_at||b.expires_at!=t.expires_at||
 !digest(&b.reviewed_core_sha256)||!digest(&b.verifier_sha256)||!super::safe_path(Path::new(&b.verifier_path))||Path::new(&b.verifier_path).file_name().and_then(|v|v.to_str())!=Some("core_artifact_install_preflight"){
 return Err("Release-client successor exact same-policy boundary refused".into())}
 let old=old_revocation_bytes(s)?;
 if hash(&old)!=b.old_revocation_sha256{return Err("Original release-client retirement digest differs".into())}
 let r=&s.old_revocation;let rb=&r["body"];
 if r.as_object().is_none_or(|o|o.len()!=2)||rb.as_object().is_none_or(|o|o.len()!=5)||rb["schema_version"]!=1||rb["policy_sha256"]!=b.predecessor_policy_sha256||rb["activation_commit_sha256"]!=b.activation_commit_sha256||rb["scope_digest"]!=b.scope_digest||rb["revoked_at"]!=b.activated_at{return Err("Original release-client retirement differs".into())}
 verify(&t.server_public_key,REVOKE_DOMAIN,rb,r["signature"].as_str().ok_or("Original retirement signature required")?)?;
 verify(&b.replacement_release_client_public_key,POSSESSION_DOMAIN,b,&s.possession_signature)?;
 verify(&t.server_public_key,SUCCESSOR_DOMAIN,b,&s.owner_signature)?;
 let mut effective=t.clone();effective.release_client_public_key=b.replacement_release_client_public_key.clone();Ok(effective)
}
pub(super) fn verify_successor_record(original:&[u8],raw:&[u8],heads:&[String])->R<ClientSuccessor>{
 let p=canonical::<SignedPolicy>(original)?;let s=canonical::<ClientSuccessor>(raw)?;
 verify(&p.body.server_public_key,POLICY_DOMAIN,&p.body,&p.signature)?;
 verify_client_successor(&p,original,&s)?;
 if heads.get((s.body.first_sequence-1)as usize)!=Some(&s.body.predecessor_record_sha256){return Err("Release-client successor predecessor/sequence not retained".into())}
 Ok(s)
}
pub(super) fn verified_retirement(s:&ClientSuccessor)->R<Vec<u8>>{old_revocation_bytes(s)}
fn successor_revoked_at(stage:&Path,s:&ClientSuccessor,raw:&[u8])->R<Option<u64>>{
 let path=stage.join(SUCCESSOR_REVOKED);if absent(&path){return Ok(None)}
 let r=canonical::<SuccessorRevocation>(&private(&path,8192)?)?;let b=&r.body;
 if b.schema_version!=1||b.successor_sha256!=hash(raw)||b.scope_digest!=s.body.scope_digest||b.activation_commit_sha256!=s.body.activation_commit_sha256||b.revoked_at<s.body.activated_at{return Err("Release-client successor revocation differs".into())}
 // Server pin comes from original verified policy at the call site.
 let p=canonical::<SignedPolicy>(&private(&stage.join(POLICY_FILE),8192)?)?;
 verify(&p.body.server_public_key,SUCCESSOR_REVOKE_DOMAIN,b,&r.signature)?;Ok(Some(b.revoked_at))
}
pub(super) fn successor_revocation(stage:&Path,raw:&[u8],s:&ClientSuccessor,key:&Ed25519KeyPair,now:u64)->R<Vec<u8>>{
 if !absent(&stage.join(SUCCESSOR_REVOKED))||now<s.body.activated_at{return Err("Release-client successor already revoked or clock refused".into())}
 let body=SuccessorRevocationBody{schema_version:1,successor_sha256:hash(raw),scope_digest:s.body.scope_digest.clone(),activation_commit_sha256:s.body.activation_commit_sha256.clone(),revoked_at:now};
 let signature=super::signed(key,SUCCESSOR_REVOKE_DOMAIN,&body)?;serde_json::to_vec(&SuccessorRevocation{body,signature}).map_err(|_|"Successor revocation encode refused".into())
}
struct SelectedPolicy{body:PolicyBody,digest:String,min_seq:u64,min_time:u64,revoked:Option<u64>,verifier:Option<(String,String)>}
fn selected_policy(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],seq:u64,archived:Option<&str>)->R<SelectedPolicy>{
 let(p,original)=load_policy(stage,a,activation,manifest,heads)?;let ph=hash(&original);
 // Historical records select their exact signed policy digest. The original
 // policy can never be used for a new admission once its revocation exists.
 if archived==Some(ph.as_str())||absent(&stage.join(SUCCESSOR_FILE)){
  if archived==Some(ph.as_str())&&!absent(&stage.join(SUCCESSOR_FILE)){
   let raw=private(&stage.join(SUCCESSOR_FILE),8192)?;let sc=canonical::<ClientSuccessor>(&raw)?;
   verify_client_successor(&p,&original,&sc)?;
   if seq>=sc.body.first_sequence{return Err("Original release-client receipt crosses successor sequence".into())}
  }
  if archived.is_some_and(|d|d!=ph){return Err("Archived standing policy digest differs".into())}
  if archived.is_none()&&!absent(&stage.join(SUCCESSOR_PENDING)){return Err("Incomplete release-client successor; no standing admission".into())}
  let revoked=revoked_at(stage,&p,&ph)?;let min_seq=p.body.first_sequence;let min_time=p.body.issued_at;
  return Ok(SelectedPolicy{body:p.body,digest:ph,min_seq,min_time,revoked,verifier:None})
 }
 if !absent(&stage.join(SUCCESSOR_PENDING)){return Err("Ambiguous release-client successor state".into())}
 let raw=private(&stage.join(SUCCESSOR_FILE),8192)?;let s=verify_successor_record(&original,&raw,heads)?;
 if private(&stage.join(REVOKED_FILE),8192)?!=old_revocation_bytes(&s)?{return Err("Original release-client retirement not committed".into())}
 let effective=verify_client_successor(&p,&original,&s)?;let digest=hash(&raw);
 if seq<s.body.first_sequence||archived.is_some_and(|d|d!=digest){return Err("Release-client successor sequence/digest refused".into())}
 let revoked=successor_revoked_at(stage,&s,&raw)?;
 Ok(SelectedPolicy{body:effective,digest,min_seq:s.body.first_sequence,min_time:s.body.activated_at,revoked,verifier:Some((s.body.verifier_path,s.body.verifier_sha256))})
}
/// Advisory only; the actual request is always cryptographically rechecked.
pub(super) fn authority_present(stage:&Path)->bool{
 !absent(&stage.join(POLICY_FILE))&&absent(&stage.join(SUCCESSOR_PENDING))&&
 if absent(&stage.join(SUCCESSOR_FILE)){absent(&stage.join(REVOKED_FILE))}else{!absent(&stage.join(REVOKED_FILE))&&absent(&stage.join(SUCCESSOR_REVOKED))}
}
pub(super) fn active_policy_identity(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],seq:u64,now:u64)->R<(String,u64)>{
 let v=selected_policy(stage,a,activation,manifest,heads,seq,None)?;
 if v.revoked.is_some()||now<v.min_time||now>=v.body.expires_at{return Err("Standing release authority revoked or expired".into())}Ok((v.digest,v.body.expires_at))
}
fn base_receipt(v:&Value,art:&ArtifactIdentity)->R<()>{
 if v.as_object().is_none()||v["schema_version"]!=1||v["compiled"]!=true||v["source_sha"]!=art.source_sha||v["binary_sha256"]!=art.binary_sha256||
    RESERVED.iter().any(|k|v.get(*k).is_some())||v.get("profile_rebind_review_sha256").is_some()||v.get("original_build_receipt_sha256").is_some(){return Err("Standing release requires unaugmented exact compiled build receipt; no profile rebind".into())}Ok(())
}
fn verify_release(r:&SignedRelease,t:&PolicyBody,policy_sha:&str,previous:&str,seq:u64,art:&ArtifactIdentity,base:&[u8],approved:u64,committed:u64)->R<()>{
 let b=&r.body;
 if b.schema_version!=1||b.policy_sha256!=policy_sha||b.activation_commit_sha256!=t.activation_commit_sha256||b.scope_digest!=t.scope_digest||b.authority_sha256!=t.authority_sha256||b.previous_record_sha256!=previous||
    b.sequence!=seq||seq<t.first_sequence||seq>t.last_sequence||!digest(&b.request_id)||b.repository!=t.repository||b.source_ref!=t.source_ref||b.source_sha!=art.source_sha||!hex(&b.source_sha,40)||b.workflow_path!=t.workflow_path||b.workflow_sha256!=t.workflow_sha256||b.target!=t.target||
    b.workflow_run_id==0||b.workflow_attempt==0||!digest(&b.artifact_archive_sha256)||b.binary_sha256!=art.binary_sha256||b.build_receipt_sha256!=hash(base)||
    b.issued_at<t.issued_at||b.expires_at<=b.issued_at||b.expires_at-b.issued_at>TTL||b.expires_at>t.expires_at||approved<b.issued_at||committed<approved||committed>=b.expires_at{return Err("Standing release exact signer artifact/CI/chain/time binding refused".into())}
 verify(&t.release_client_public_key,RELEASE_DOMAIN,b,&r.signature)
}
pub(super) fn authorize(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],previous:&str,seq:u64,art:&ArtifactIdentity,base:&[u8],request_raw:&[u8],archive_sha:&str,now:u64)->R<Authorized>{authorize_inner(stage,a,activation,manifest,heads,previous,seq,art,base,request_raw,archive_sha,now,true)}
/// Core worker validates a signed request for freeze only. It never invokes an installer or signs a release.
pub(super) fn authorize_freeze(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],previous:&str,seq:u64,art:&ArtifactIdentity,base:&[u8],request_raw:&[u8],archive_sha:&str,now:u64)->R<Authorized>{authorize_inner(stage,a,activation,manifest,heads,previous,seq,art,base,request_raw,archive_sha,now,false)}
fn authorize_inner(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],previous:&str,seq:u64,art:&ArtifactIdentity,base:&[u8],request_raw:&[u8],archive_sha:&str,now:u64,require_installer:bool)->R<Authorized>{
 let p=selected_policy(stage,a,activation,manifest,heads,seq,None)?;let ph=p.digest.clone();
 if p.revoked.is_some()||now<p.min_time||now>=p.body.expires_at{return Err("Standing release policy revoked or expired".into())}
 if require_installer{let actual=super::current_installer_identity()?;let expected=p.verifier.clone().unwrap_or_else(||(p.body.installer_path.clone(),p.body.installer_sha256.clone()));if actual!=expected{return Err("Standing installer is not exact owner-reviewed maintenance helper".into())}}
 let r=canonical::<SignedRelease>(request_raw)?;
 if seq<p.min_seq||r.body.issued_at<p.min_time{return Err("Standing release client successor boundary refused".into())}
 verify_release(&r,&p.body,&ph,previous,seq,art,base,now,now)?;
 if archive_sha!=r.body.artifact_archive_sha256{return Err("Actual downloaded artifact archive differs from signed release".into())}
 let mut v:Value=serde_json::from_slice(base).map_err(|_|"Build receipt malformed")?;base_receipt(&v,art)?;
 let m=v.as_object_mut().ok_or("Build receipt object required")?;
 m.insert(RESERVED[0].into(),Value::String(ph.clone()));
 m.insert(RESERVED[1].into(),serde_json::to_value(&r).map_err(|_|"Signed release archive encode refused")?);
 m.insert(RESERVED[2].into(),Value::String(std::str::from_utf8(base).map_err(|_|"Build receipt UTF8 refused")?.into()));
 let augmented=serde_json::to_vec(&v).map_err(|_|"Augmented standing build receipt encode refused")?;
 if augmented.len()>8192{return Err("Augmented standing receipt bound refused".into())}
 Ok(Authorized{augmented,expires_at:r.body.expires_at,policy_sha256:ph,request_id:r.body.request_id})
}

/// A revocation prevents future standing use without invalidating historical
/// signed artifacts. A malformed marker is not new permission.
fn revoked_at(stage:&Path,p:&SignedPolicy,ph:&str)->R<Option<u64>>{
 let path=stage.join(REVOKED_FILE);if absent(&path){return Ok(None)}
 let raw=private(&path,8192)?;let v:Value=serde_json::from_slice(&raw).map_err(|_|"Standing revocation malformed")?;
 if v.as_object().is_none_or(|o|o.len()!=2)||serde_json::to_vec(&v).map_err(|_|"Revocation encode refused")?!=raw{return Err("Standing revocation envelope refused".into())}
 let b=&v["body"];let sig=v["signature"].as_str().ok_or("Standing revocation signature refused")?;
 let n=b["revoked_at"].as_u64().filter(|n|*n>=p.body.issued_at).ok_or("Standing revocation time refused")?;
 if b.as_object().is_none_or(|o|o.len()!=5)||b["schema_version"]!=1||b["policy_sha256"]!=ph||b["activation_commit_sha256"]!=p.body.activation_commit_sha256||b["scope_digest"]!=p.body.scope_digest{return Err("Standing revocation scope refused".into())}
 verify(&p.body.server_public_key,REVOKE_DOMAIN,b,sig)?;Ok(Some(n))
}
/// Preserve historical authorization evidence after policy expiry/revocation.
pub(super) fn verify_archived(stage:&Path,a:&Authority,activation:&str,manifest:&str,heads:&[String],previous:&str,seq:u64,art:&ArtifactIdentity,raw:&[u8],approved:u64,committed:u64)->R<Option<String>>{
 let mut v:Value=serde_json::from_slice(raw).map_err(|_|"Archived build receipt malformed")?;
 let present=RESERVED.iter().filter(|k|v.get(**k).is_some()).count();
 if present==0{return Ok(None)}if present!=RESERVED.len()||serde_json::to_vec(&v).map_err(|_|"Standing archive encode refused")?!=raw{return Err("Incomplete or noncanonical standing release archive".into())}
 let m=v.as_object_mut().ok_or("Build receipt object required")?;
 let ph=m.remove(RESERVED[0]).and_then(|x|x.as_str().map(str::to_owned)).ok_or("Archived standing policy digest missing")?;
 let r:SignedRelease=serde_json::from_value(m.remove(RESERVED[1]).ok_or("Archived standing request missing")?).map_err(|_|"Archived standing request malformed")?;
 let base=m.remove(RESERVED[2]).and_then(|x|x.as_str().map(str::to_owned)).ok_or("Archived exact base receipt missing")?;
 let base_v:Value=serde_json::from_str(&base).map_err(|_|"Archived base receipt malformed")?;
 if base_v!=v{return Err("Standing build augmentation changed original evidence".into())}base_receipt(&v,art)?;
 let p=selected_policy(stage,a,activation,manifest,heads,seq,Some(&ph))?;
 if seq<p.min_seq||r.body.issued_at<p.min_time{return Err("Archived release-client successor boundary refused".into())}
 verify_release(&r,&p.body,&ph,previous,seq,art,base.as_bytes(),approved,committed)?;
 if p.revoked.is_some_and(|n|committed>n){return Err("Standing release committed after signed policy revocation".into())}
 Ok(Some(r.body.request_id))
}

/// Trusted release client signer. The caller first obtains genuine CI
/// repository/run/workflow identity and source/artifact digests from its
/// authenticated GitHub client; this function cannot attest a remote CI
/// claim by itself. It measures the received actual binary/archive/receipt,
/// checks the authentic owner-enrolled policy, and signs only the exact
/// typed request. The client private key never leaves its local process.
pub(super) fn sign_client_request(key:&Ed25519KeyPair,owner_pin:&str,policy_raw:&[u8],body_raw:&[u8],base:&[u8],binary_sha:&str,archive_sha:&str,now:u64)->R<Vec<u8>>{
 sign_client_request_inner(key,owner_pin,policy_raw,None,body_raw,base,binary_sha,archive_sha,now)
}
pub(super) fn sign_client_successor_request(key:&Ed25519KeyPair,owner_pin:&str,policy_raw:&[u8],successor_raw:&[u8],body_raw:&[u8],base:&[u8],binary_sha:&str,archive_sha:&str,now:u64)->R<Vec<u8>>{
 sign_client_request_inner(key,owner_pin,policy_raw,Some(successor_raw),body_raw,base,binary_sha,archive_sha,now)
}
fn sign_client_request_inner(key:&Ed25519KeyPair,owner_pin:&str,policy_raw:&[u8],successor_raw:Option<&[u8]>,body_raw:&[u8],base:&[u8],binary_sha:&str,archive_sha:&str,now:u64)->R<Vec<u8>>{
 let p=canonical::<SignedPolicy>(policy_raw)?;let t=&p.body;
 if !digest(owner_pin)||t.server_public_key!=owner_pin||t.schema_version!=1||!digest(&t.activation_commit_sha256)||!digest(&t.generation_manifest_sha256)||!digest(&t.scope_digest)||!digest(&t.authority_sha256)||!digest(&t.enrolled_head_sha256)||
    !digest(&t.release_client_public_key)||t.release_client_public_key==owner_pin||t.first_sequence==0||t.first_sequence>t.last_sequence||t.last_sequence>32||t.issued_at>now||now>=t.expires_at||!repo(&t.repository)||!source_ref(&t.source_ref)||!workflow(&t.workflow_path)||!digest(&t.workflow_sha256)||t.target!=TARGET{return Err("Client standing policy refuses scope/signer/time".into())}
 verify(owner_pin,POLICY_DOMAIN,t,&p.signature)?;
 let (effective,ph,min_seq,min_time)=if let Some(raw)=successor_raw{let s=canonical::<ClientSuccessor>(raw)?;let body=verify_client_successor(&p,policy_raw,&s)?;(body,hash(raw),s.body.first_sequence,s.body.activated_at)}else{(t.clone(),hash(policy_raw),t.first_sequence,t.issued_at)};
 let t=&effective;
 let actual=key.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 if actual!=t.release_client_public_key{return Err("Release signing client key is not enrolled".into())}
 if body_raw.len()>8192{return Err("Release request body bound refused".into())}
 let b:ReleaseBody=serde_json::from_slice(body_raw).map_err(|_|"Prepared release request body malformed")?;
 if b.sequence<min_seq||b.issued_at<min_time||!digest(&b.previous_record_sha256)||b.artifact_archive_sha256!=archive_sha||b.binary_sha256!=binary_sha||b.build_receipt_sha256!=hash(base){return Err("Client actual artifact or predecessor differs".into())}
 let art=ArtifactIdentity{launcher_sha256:hash(b"launcher derived only by owner-local signed transaction"),binary_sha256:binary_sha.into(),source_sha:b.source_sha.clone()};
 let base_v:Value=serde_json::from_slice(base).map_err(|_|"Base build receipt malformed")?;base_receipt(&base_v,&art)?;
 let signature=super::signed(key,RELEASE_DOMAIN,&b)?;
 let request=SignedRelease{body:b,signature};
 verify_release(&request,t,&ph,&request.body.previous_record_sha256,request.body.sequence,&art,base,now,now)?;
 serde_json::to_vec(&request).map_err(|_|"Signed release request encode refused".into())
}

#[cfg(test)]
mod release_client_successor_tests{
 use super::*;
 use serde_json::json;
 fn d(v:char)->String{std::iter::repeat(v).take(64).collect()}
 fn key(n:u8)->Ed25519KeyPair{Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap()}
 fn pin(k:&Ed25519KeyPair)->String{k.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect()}
 fn fixture()->(SignedPolicy,Vec<u8>,ClientSuccessor,Vec<String>){
  // Deterministic synthetic test identities only; no real replacement key or filesystem state.
  let owner=key(1);let old=key(2);let new=key(3);
  let t=PolicyBody{schema_version:1,activation_commit_sha256:d('1'),generation_manifest_sha256:d('2'),scope_digest:d('3'),authority_sha256:d('4'),server_public_key:pin(&owner),enrolled_head_sha256:d('5'),first_sequence:1,last_sequence:32,issued_at:100,expires_at:1000,release_client_public_key:pin(&old),repository:"owner/repo".into(),source_ref:"refs/heads/stable".into(),workflow_path:".github/workflows/build.yml".into(),workflow_sha256:d('6'),target:TARGET.into(),installer_path:"/private/original/core_artifact_install_preflight".into(),installer_sha256:d('7')};
  let p=SignedPolicy{signature:super::super::signed(&owner,POLICY_DOMAIN,&t).unwrap(),body:t.clone()};let original=serde_json::to_vec(&p).unwrap();
  let rb=json!({"schema_version":1,"policy_sha256":hash(&original),"activation_commit_sha256":t.activation_commit_sha256,"scope_digest":t.scope_digest,"revoked_at":200});
  let old_revocation=json!({"body":rb,"signature":super::super::signed(&owner,REVOKE_DOMAIN,&rb).unwrap()});
  let b=ClientSuccessorBody{schema_version:1,predecessor_policy_sha256:hash(&original),activation_commit_sha256:t.activation_commit_sha256,generation_manifest_sha256:t.generation_manifest_sha256,scope_digest:t.scope_digest,authority_sha256:t.authority_sha256,prior_release_client_public_key:t.release_client_public_key,replacement_release_client_public_key:pin(&new),predecessor_record_sha256:d('8'),first_sequence:2,nonce:d('9'),activated_at:200,expires_at:1000,old_revocation_sha256:hash(&serde_json::to_vec(&old_revocation).unwrap()),reviewed_core_sha256:d('a'),verifier_path:"/private/reviewed/core_artifact_install_preflight".into(),verifier_sha256:d('b')};
  let s=ClientSuccessor{possession_signature:super::super::signed(&new,POSSESSION_DOMAIN,&b).unwrap(),owner_signature:super::super::signed(&owner,SUCCESSOR_DOMAIN,&b).unwrap(),body:b,old_revocation};(p,original,s,vec![d('5'),d('8')])
 }
 fn resign(s:&mut ClientSuccessor){s.owner_signature=super::super::signed(&key(1),SUCCESSOR_DOMAIN,&s.body).unwrap();s.possession_signature=super::super::signed(&key(3),POSSESSION_DOMAIN,&s.body).unwrap();}
 #[test]fn release_client_successor_exact_same_policy_and_chain(){let(p,raw,s,heads)=fixture();let wire=serde_json::to_vec(&s).unwrap();assert!(verify_successor_record(&raw,&wire,&heads).is_ok());let mut expected=p.body.clone();expected.release_client_public_key=pin(&key(3));assert!(verify_client_successor(&p,&raw,&s).unwrap()==expected);assert!(verify_successor_record(&raw,&wire,&[d('5'),d('a')]).is_err());let mut expanded=s.clone();expanded.body.scope_digest=d('a');resign(&mut expanded);assert!(verify_client_successor(&p,&raw,&expanded).is_err());let mut expired=s.clone();expired.body.expires_at+=1;resign(&mut expired);assert!(verify_client_successor(&p,&raw,&expired).is_err());let mut bad=s.clone();bad.possession_signature="0".repeat(128);assert!(verify_client_successor(&p,&raw,&bad).is_err());let mut bad=s.clone();bad.owner_signature="0".repeat(128);assert!(verify_client_successor(&p,&raw,&bad).is_err());let mut bad=s.clone();bad.old_revocation["body"]["revoked_at"]=json!(201);assert!(verify_client_successor(&p,&raw,&bad).is_err());}
 #[test]fn release_client_successor_new_signer_only_and_archived_original(){let(p,raw,s,_)=fixture();let sw=serde_json::to_vec(&s).unwrap();let binary=d('a');let archive=d('b');let source="c".repeat(40);let base=serde_json::to_vec(&json!({"schema_version":1,"compiled":true,"source_sha":source,"binary_sha256":binary})).unwrap();let mut b=ReleaseBody{schema_version:1,policy_sha256:hash(&sw),activation_commit_sha256:p.body.activation_commit_sha256.clone(),scope_digest:p.body.scope_digest.clone(),authority_sha256:p.body.authority_sha256.clone(),previous_record_sha256:s.body.predecessor_record_sha256.clone(),sequence:2,request_id:d('d'),repository:p.body.repository.clone(),source_ref:p.body.source_ref.clone(),source_sha:source,workflow_path:p.body.workflow_path.clone(),workflow_sha256:p.body.workflow_sha256.clone(),target:TARGET.into(),workflow_run_id:1,workflow_attempt:1,artifact_archive_sha256:archive.clone(),binary_sha256:binary.clone(),build_receipt_sha256:hash(&base),issued_at:201,expires_at:300};
 let body=serde_json::to_vec(&b).unwrap();assert!(sign_client_successor_request(&key(3),&p.body.server_public_key,&raw,&sw,&body,&base,&binary,&archive,205).is_ok());assert!(sign_client_successor_request(&key(2),&p.body.server_public_key,&raw,&sw,&body,&base,&binary,&archive,205).is_err());b.sequence=1;assert!(sign_client_successor_request(&key(3),&p.body.server_public_key,&raw,&sw,&serde_json::to_vec(&b).unwrap(),&base,&binary,&archive,205).is_err());b.policy_sha256=hash(&raw);b.previous_record_sha256=p.body.enrolled_head_sha256.clone();b.issued_at=150;b.expires_at=180;assert!(sign_client_request(&key(2),&p.body.server_public_key,&raw,&serde_json::to_vec(&b).unwrap(),&base,&binary,&archive,160).is_ok());}
 #[test]fn release_client_successor_archive_and_one_use_admission(){
  use std::os::unix::fs::DirBuilderExt;
  let(mut p,_,mut sc,heads)=fixture();let owner=key(1);
  let a=Authority{scope_digest:p.body.scope_digest.clone(),server_public_key:p.body.server_public_key.clone(),client_pins_sha256:d('1'),root_policy_sha256:d('1'),registry_sha256:d('1'),capability_policy_sha256:d('1'),native_policy_sha256:d('1'),routes_sha256:d('1'),profile_parent_sha256:d('1'),ingress_setup_sha256:d('1'),v3_config_sha256:d('1'),v3_marker_sha256:d('1'),v3_plan_sha256:d('1'),native_v3_state_sha256:d('1'),standing_expires_at:1000,transport_lease_expires_at:1000,registry_expires_at:1000,capability_expires_at:1000,native_policy_expires_at:1000};
  p.body.authority_sha256=authority_hash(&a).unwrap();p.signature=super::super::signed(&owner,POLICY_DOMAIN,&p.body).unwrap();let raw=serde_json::to_vec(&p).unwrap();
  sc.body.predecessor_policy_sha256=hash(&raw);sc.body.authority_sha256=p.body.authority_sha256.clone();sc.old_revocation["body"]["policy_sha256"]=json!(hash(&raw));sc.old_revocation["signature"]=json!(super::super::signed(&owner,REVOKE_DOMAIN,&sc.old_revocation["body"]).unwrap());sc.body.old_revocation_sha256=hash(&serde_json::to_vec(&sc.old_revocation).unwrap());resign(&mut sc);let sw=serde_json::to_vec(&sc).unwrap();
  let stage=std::env::temp_dir().join(format!("eclipse-release-successor-test-{}",std::process::id()));std::fs::DirBuilder::new().mode(0o700).create(&stage).unwrap();
  super::super::create(&stage.join(POLICY_FILE),&raw,0o600).unwrap();let act=&p.body.activation_commit_sha256;let manifest=&p.body.generation_manifest_sha256;
  assert_eq!(active_policy_identity(&stage,&a,act,manifest,&heads[..1],1,150).unwrap().0,hash(&raw));
  super::super::create(&stage.join(SUCCESSOR_PENDING),&sw,0o600).unwrap();assert!(active_policy_identity(&stage,&a,act,manifest,&heads,2,205).is_err());
  let retirement=verified_retirement(&sc).unwrap();super::super::create(&stage.join(REVOKED_FILE),&retirement,0o600).unwrap();assert!(active_policy_identity(&stage,&a,act,manifest,&heads,2,205).is_err());
  std::fs::rename(stage.join(SUCCESSOR_PENDING),stage.join(SUCCESSOR_FILE)).unwrap();assert_eq!(active_policy_identity(&stage,&a,act,manifest,&heads,2,205).unwrap().0,hash(&sw));
  let old=selected_policy(&stage,&a,act,manifest,&heads[..1],1,Some(&hash(&raw))).unwrap();assert_eq!(old.body.release_client_public_key,p.body.release_client_public_key);assert_eq!(old.revoked,Some(200));
  assert!(selected_policy(&stage,&a,act,manifest,&heads,2,Some(&hash(&raw))).is_err());assert!(active_policy_identity(&stage,&a,act,manifest,&heads,2,1000).is_err());
  assert!(super::super::create(&stage.join(SUCCESSOR_FILE),&sw,0o600).is_err());assert_eq!(private(&stage.join(POLICY_FILE),8192).unwrap(),raw);
  let revoked=successor_revocation(&stage,&sw,&sc,&owner,210).unwrap();super::super::create(&stage.join(SUCCESSOR_REVOKED),&revoked,0o600).unwrap();assert!(active_policy_identity(&stage,&a,act,manifest,&heads,2,211).is_err());assert!(selected_policy(&stage,&a,act,manifest,&heads[..1],1,Some(&hash(&raw))).is_ok());
  std::fs::remove_dir_all(stage).unwrap();
 }

}
