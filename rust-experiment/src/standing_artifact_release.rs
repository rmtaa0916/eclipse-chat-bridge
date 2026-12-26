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
fn base_receipt(v:&Value,art:&ArtifactIdentity)->R<()>{
 if v.as_object().is_none()||v["schema_version"]!=1||v["compiled"]!=true||v["source_sha"]!=art.source_sha||v["binary_sha256"]!=art.binary_sha256||
    RESERVED.iter().any(|k|v.get(*k).is_some())||v.get("profile_rebind_review_sha256").is_some()||v.get("original_build_receipt_sha256").is_some(){return Err("Standing release requires unaugmented exact compiled build receipt; no profile rebind".into())}Ok(())
}
fn verify_release(r:&SignedRelease,p:&SignedPolicy,policy_sha:&str,previous:&str,seq:u64,art:&ArtifactIdentity,base:&[u8],approved:u64,committed:u64)->R<()>{
 let b=&r.body;let t=&p.body;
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
 if !absent(&stage.join(REVOKED_FILE)){return Err("Standing release policy revoked or revocation state unavailable".into())}
 let(p,policy_raw)=load_policy(stage,a,activation,manifest,heads)?;let ph=hash(&policy_raw);
 if require_installer{let(installer,installer_sha)=super::current_installer_identity()?;if p.body.installer_path!=installer||p.body.installer_sha256!=installer_sha{return Err("Standing installer is not exact enrolled maintenance helper".into())}}
 let r=canonical::<SignedRelease>(request_raw)?;
 verify_release(&r,&p,&ph,previous,seq,art,base,now,now)?;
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
 let(p,policy_raw)=load_policy(stage,a,activation,manifest,heads)?;
 if ph!=hash(&policy_raw){return Err("Archived standing policy digest differs".into())}
 verify_release(&r,&p,&ph,previous,seq,art,base.as_bytes(),approved,committed)?;
 if revoked_at(stage,&p,&ph)?.is_some_and(|n|committed>n){return Err("Standing release committed after signed policy revocation".into())}
 Ok(Some(r.body.request_id))
}

/// Trusted release client signer. The caller first obtains genuine CI
/// repository/run/workflow identity and source/artifact digests from its
/// authenticated GitHub client; this function cannot attest a remote CI
/// claim by itself. It measures the received actual binary/archive/receipt,
/// checks the authentic owner-enrolled policy, and signs only the exact
/// typed request. The client private key never leaves its local process.
pub(super) fn sign_client_request(key:&Ed25519KeyPair,owner_pin:&str,policy_raw:&[u8],body_raw:&[u8],base:&[u8],binary_sha:&str,archive_sha:&str,now:u64)->R<Vec<u8>>{
 let p=canonical::<SignedPolicy>(policy_raw)?;let t=&p.body;
 if !digest(owner_pin)||t.server_public_key!=owner_pin||t.schema_version!=1||!digest(&t.activation_commit_sha256)||!digest(&t.generation_manifest_sha256)||!digest(&t.scope_digest)||!digest(&t.authority_sha256)||!digest(&t.enrolled_head_sha256)||
    !digest(&t.release_client_public_key)||t.release_client_public_key==owner_pin||t.first_sequence==0||t.first_sequence>t.last_sequence||t.last_sequence>32||t.issued_at>now||now>=t.expires_at||!repo(&t.repository)||!source_ref(&t.source_ref)||!workflow(&t.workflow_path)||!digest(&t.workflow_sha256)||t.target!=TARGET{return Err("Client standing policy refuses scope/signer/time".into())}
 verify(owner_pin,POLICY_DOMAIN,t,&p.signature)?;
 let actual=key.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 if actual!=t.release_client_public_key{return Err("Release signing client key is not enrolled".into())}
 if body_raw.len()>8192{return Err("Release request body bound refused".into())}
 let b:ReleaseBody=serde_json::from_slice(body_raw).map_err(|_|"Prepared release request body malformed")?;
 if !digest(&b.previous_record_sha256)||b.artifact_archive_sha256!=archive_sha||b.binary_sha256!=binary_sha||b.build_receipt_sha256!=hash(base){return Err("Client actual artifact or predecessor differs".into())}
 let art=ArtifactIdentity{launcher_sha256:hash(b"launcher derived only by owner-local signed transaction"),binary_sha256:binary_sha.into(),source_sha:b.source_sha.clone()};
 let base_v:Value=serde_json::from_slice(base).map_err(|_|"Base build receipt malformed")?;base_receipt(&base_v,&art)?;
 let signature=super::signed(key,RELEASE_DOMAIN,&b)?;
 let request=SignedRelease{body:b,signature};
 verify_release(&request,&p,&hash(policy_raw),&request.body.previous_record_sha256,request.body.sequence,&art,base,now,now)?;
 serde_json::to_vec(&request).map_err(|_|"Signed release request encode refused".into())
}
