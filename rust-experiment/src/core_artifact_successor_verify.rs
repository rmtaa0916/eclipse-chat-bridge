//! Cryptographic verifier only. Not connected to any launcher or transport.
//! A verified review/commit is evidence, NOT execution or installation authority.
//! The future owner-local transaction must supply descriptor-pinned observations,
//! hold production/native/ingress locks, and persist a unique chain atomically.
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::collections::BTreeSet;

const REVIEW_DOMAIN:&str="ECLIPSE_CORE_ARTIFACT_SUCCESSOR_REVIEW_V1";
const COMMIT_DOMAIN:&str="ECLIPSE_CORE_ARTIFACT_SUCCESSOR_COMMIT_V1";
const MAX_WIRE:usize=16*1024;
const MAX_CHAIN:usize=32;
const REVIEW_TTL:u64=300;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum VerifyError {Malformed,Signature,Anchor,Authority,Artifact,Predecessor,Replay,Expired,Observation,Capacity}
type Result<T>=std::result::Result<T,VerifyError>;

fn hash(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
fn hex<const N:usize>(s:&str)->Result<[u8;N]>{
    if s.len()!=N*2||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(VerifyError::Malformed)}
    let mut out=[0;N];
    for(i,v)in out.iter_mut().enumerate(){*v=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_|VerifyError::Malformed)?;}
    if out==[0;N]{return Err(VerifyError::Malformed)}Ok(out)
}
fn canonical<T:for<'de>Deserialize<'de>+Serialize>(raw:&[u8])->Result<T>{
    if raw.is_empty()||raw.len()>MAX_WIRE{return Err(VerifyError::Capacity)}
    let parsed:T=serde_json::from_slice(raw).map_err(|_|VerifyError::Malformed)?;
    if serde_json::to_vec(&parsed).map_err(|_|VerifyError::Malformed)?!=raw{return Err(VerifyError::Malformed)}Ok(parsed)
}
fn signature_message<T:Serialize>(domain:&str,body:&T)->Result<Vec<u8>>{
    let canonical=serde_json::to_vec(body).map_err(|_|VerifyError::Malformed)?;
    if canonical.len()>MAX_WIRE{return Err(VerifyError::Capacity)}
    let mut message=domain.as_bytes().to_vec();message.push(b'\n');message.extend(canonical);message.push(b'\n');Ok(message)
}
fn verify_signature<T:Serialize>(pin:&str,domain:&str,body:&T,sig:&str)->Result<()>{
    UnparsedPublicKey::new(&ED25519,hex::<32>(pin)?)
        .verify(&signature_message(domain,body)?,&hex::<64>(sig)?).map_err(|_|VerifyError::Signature)
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity{
    pub launcher_sha256:String,pub binary_sha256:String,pub source_sha:String,
}
impl ArtifactIdentity{
    fn validate(&self)->Result<()>{hex::<32>(&self.launcher_sha256)?;hex::<32>(&self.binary_sha256)?;hex::<20>(&self.source_sha)?;Ok(())}
}
/// Must be measured from the existing verified, owner-private generation, NOT
/// populated from an untrusted review. V3 state digest includes native binding,
/// run/helper, deployment, config/marker/plan and key identity evidence.
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority{
    pub scope_digest:String,pub server_public_key:String,pub client_pins_sha256:String,
    pub root_policy_sha256:String,pub registry_sha256:String,pub capability_policy_sha256:String,
    pub native_policy_sha256:String,pub routes_sha256:String,pub profile_parent_sha256:String,
    pub ingress_setup_sha256:String,pub v3_config_sha256:String,pub v3_marker_sha256:String,pub v3_plan_sha256:String,
    pub native_v3_state_sha256:String,
    pub standing_expires_at:u64,pub transport_lease_expires_at:u64,pub registry_expires_at:u64,
    pub capability_expires_at:u64,pub native_policy_expires_at:u64,
}
impl Authority{
    fn validate(&self)->Result<()>{
        for d in [&self.scope_digest,&self.server_public_key,&self.client_pins_sha256,&self.root_policy_sha256,
            &self.registry_sha256,&self.capability_policy_sha256,&self.native_policy_sha256,&self.routes_sha256,
            &self.profile_parent_sha256,&self.ingress_setup_sha256,&self.v3_config_sha256,&self.v3_marker_sha256,
            &self.v3_plan_sha256,&self.native_v3_state_sha256]{hex::<32>(d)?;}
        if self.effective_expiry()==0{return Err(VerifyError::Authority)}Ok(())
    }
    fn effective_expiry(&self)->u64{
        self.standing_expires_at.min(self.transport_lease_expires_at).min(self.registry_expires_at)
            .min(self.capability_expires_at).min(self.native_policy_expires_at)
    }
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewBody{
    pub schema_version:u32,pub original_activation_sha256:String,pub original_approval_sha256:String,
    pub generation_manifest_sha256:String,pub previous_record_sha256:String,pub successor_id:String,
    pub sequence:u64,pub prior_artifact:ArtifactIdentity,pub candidate_artifact:ArtifactIdentity,
    pub authority:Authority,pub candidate_build_sha256:String,pub quiescence_witness_sha256:String,
    pub history_sha256:String,pub ledger_sha256:String,pub approved_at:u64,pub review_expires_at:u64,
    // Absent on prior signed records; omit to preserve their exact bytes.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub profile_rebind_review_sha256:Option<String>,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReview{pub body:ReviewBody,pub signature:String}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitBody{
    pub schema_version:u32,pub review_sha256:String,pub previous_record_sha256:String,
    pub successor_id:String,pub sequence:u64,pub committed_at:u64,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCommit{pub body:CommitBody,pub signature:String}

/// Trusted measured values before switch, obtained while the appropriate
/// interlocks are held. The verifier itself cannot prove filesystem/lock state.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Observed {
    pub authority:Authority,pub prior_artifact:ArtifactIdentity,pub candidate_artifact:ArtifactIdentity,
    pub candidate_build_sha256:String,pub quiescence_witness_sha256:String,pub history_sha256:String,pub ledger_sha256:String,
}

/// Opaque in-memory verified chain. Reconstruct from exact verified anchor and
/// the durable ordered successor records. It does not allocate a sequence or
/// guarantee unique persistent writes; the transaction's locks and journal must.
#[derive(Clone,Debug)]
pub struct ChainHead{
    activation_sha256:String,approval_sha256:String,manifest_sha256:String,pinned_owner_key:String,
    authority:Authority,artifact:ArtifactIdentity,record_sha256:String,sequence:u64,last_committed_at:u64,
    used_ids:BTreeSet<String>,
}
impl ChainHead {
    pub fn record_sha256(&self)->&str{&self.record_sha256}
    pub fn sequence(&self)->u64{self.sequence}
    pub fn artifact(&self)->&ArtifactIdentity{&self.artifact}
}
fn field(v:&serde_json::Value,k:&str)->Result<String>{Ok(v.get(k).and_then(serde_json::Value::as_str).ok_or(VerifyError::Anchor)?.to_owned())}
fn signed_file(raw:&[u8],expected:&str,max:usize)->Result<serde_json::Value>{
    if raw.is_empty()||raw.len()>max||hash(raw)!=expected{return Err(VerifyError::Anchor)}
    serde_json::from_slice(raw).map_err(|_|VerifyError::Anchor)
}
/// One canonical digest over the exact enrolled public identities, deduping
/// repeated root rules. Owner-state callers use this same representation.
pub fn client_pins_digest(scope:&serde_json::Value)->Result<String>{
    let rules=scope["rules"].as_array().filter(|r|!r.is_empty()&&r.len()<=128).ok_or(VerifyError::Anchor)?;
    let mut pins=BTreeSet::new();
    for rule in rules{
        let provider=field(rule,"provider")?;let pin=field(rule,"client_public_key")?;
        if !matches!(provider.as_str(),"chatgpt"|"gemini"){return Err(VerifyError::Anchor)}
        hex::<32>(&pin)?;pins.insert((provider,pin));
    }
    Ok(hash(&serde_json::to_vec(&pins).map_err(|_|VerifyError::Malformed)?))
}

/// Verify the original signed activation using the existing production
/// signature verifier, and bind only the exact observed current generation.
/// Older artifact-repair witnesses need a separately reviewed adapter; this
/// anchor intentionally refuses a post-repair original binary mismatch.
pub fn verified_anchor(original_commit:&[u8],original_approval:&[u8],original_owner_review:&[u8],
    original_manifest:&[u8],original_ingress_setup:&[u8],expected_authority:&Authority,
    pinned_owner_public_key:&str,observed_original:&ArtifactIdentity)->Result<ChainHead>{
    expected_authority.validate()?;observed_original.validate()?;hex::<32>(pinned_owner_public_key)?;
    let commit:serde_json::Value=canonical(original_commit)?;
    let approval:serde_json::Value=canonical(original_approval)?;
    crate::https_ingress::verify_generation_activation_commit(&commit,&approval,pinned_owner_public_key)
        .map_err(|_|VerifyError::Anchor)?;
    let body=&commit["body"];
    // Bind the actual immutable signed owner evidence bytes, not a caller's
    // claimed hash. Existing generation startup remains responsible for full
    // manifest/route/native-policy semantics and descriptor identity.
    let owner_review=signed_file(original_owner_review,&field(body,"review_sha256")?,64*1024)?;
    let manifest_digest=field(body,"generation_manifest_sha256")?;
    let manifest=signed_file(original_manifest,&manifest_digest,128*1024)?;
    let setup=signed_file(original_ingress_setup,&field(body,"ingress_setup_sha256")?,128*1024)?;
    let scope=&setup["scope"];let preview=&manifest["preview"];let input=&owner_review["generation_review"]["native_generation_input"];
    let standing=setup["transport_renewal"]["body"]["standing_expires_at"].as_u64()
        .or_else(||scope["expires_at"].as_u64()).ok_or(VerifyError::Anchor)?;
    if setup["server_public_key"]!=pinned_owner_public_key||setup["transport_scope_digest"]!=expected_authority.scope_digest||
        scope["root_policy_digest"]!=expected_authority.root_policy_sha256||
        scope["route_digest"]!=expected_authority.routes_sha256||
        scope["registered_only"]["registry_digest"]!=expected_authority.registry_sha256||
        scope["registered_only"]["capability_scope"]["policy_digest"]!=expected_authority.capability_policy_sha256||
        preview["candidate_policy_digest"]!=expected_authority.root_policy_sha256||
        preview["candidate_registry_digest"]!=expected_authority.registry_sha256||
        preview["route_digest"]!=expected_authority.routes_sha256||
        input["native_policy_sha256"]!=expected_authority.native_policy_sha256||
        input["capability_policy_sha256"]!=expected_authority.capability_policy_sha256||
        client_pins_digest(scope)?!=expected_authority.client_pins_sha256||
        standing!=expected_authority.standing_expires_at||expected_authority.transport_lease_expires_at>standing{
        return Err(VerifyError::Anchor)
    }
    if expected_authority.server_public_key!=pinned_owner_public_key||
        expected_authority.scope_digest!=field(body,"new_scope_digest")?||
        expected_authority.ingress_setup_sha256!=field(body,"ingress_setup_sha256")?||
        expected_authority.v3_config_sha256!=field(body,"v3_config_sha256")?||
        expected_authority.v3_marker_sha256!=field(body,"v3_marker_sha256")?||
        expected_authority.v3_plan_sha256!=field(body,"v3_plan_sha256")?{
        return Err(VerifyError::Anchor)
    }
    if observed_original.launcher_sha256!=field(body,"launcher_sha256")?||
        observed_original.binary_sha256!=field(body,"candidate_binary_sha256")?||
        observed_original.source_sha!=field(body,"candidate_source_sha")?{
        return Err(VerifyError::Artifact)
    }
    let activation=hash(original_commit);
    let manifest=manifest_digest;hex::<32>(&manifest)?;
    let committed=body["committed_at"].as_u64().ok_or(VerifyError::Anchor)?;
    Ok(ChainHead{activation_sha256:activation.clone(),approval_sha256:hash(original_approval),manifest_sha256:manifest,
        pinned_owner_key:pinned_owner_public_key.into(),authority:expected_authority.clone(),artifact:observed_original.clone(),
        record_sha256:activation,sequence:0,last_committed_at:committed,used_ids:BTreeSet::new()})
}

fn review_bound(head:&ChainHead,review:&SignedReview,observed:&Observed)->Result<()>{
    let p=&review.body;
    if p.schema_version!=1{return Err(VerifyError::Malformed)}
    for d in [&p.original_activation_sha256,&p.original_approval_sha256,&p.generation_manifest_sha256,
        &p.previous_record_sha256,&p.successor_id,&p.candidate_build_sha256,&p.quiescence_witness_sha256,
        &p.history_sha256,&p.ledger_sha256]{hex::<32>(d)?;}
    if let Some(d)=&p.profile_rebind_review_sha256{hex::<32>(d)?;}
    p.authority.validate()?;p.prior_artifact.validate()?;p.candidate_artifact.validate()?;
    verify_signature(&head.pinned_owner_key,REVIEW_DOMAIN,p,&review.signature)?;
    if head.used_ids.len()>=MAX_CHAIN{return Err(VerifyError::Capacity)}
    if head.used_ids.contains(&p.successor_id)||p.successor_id==head.record_sha256{return Err(VerifyError::Replay)}
    if p.original_activation_sha256!=head.activation_sha256||p.original_approval_sha256!=head.approval_sha256||
        p.generation_manifest_sha256!=head.manifest_sha256||p.previous_record_sha256!=head.record_sha256||
        head.sequence.checked_add(1)!=Some(p.sequence){return Err(VerifyError::Predecessor)}
    if p.authority!=head.authority||observed.authority!=head.authority{return Err(VerifyError::Authority)}
    if p.prior_artifact!=head.artifact||observed.prior_artifact!=head.artifact||
        p.candidate_artifact!=observed.candidate_artifact||
        p.candidate_artifact.binary_sha256==p.prior_artifact.binary_sha256||
        p.candidate_artifact.launcher_sha256==p.prior_artifact.launcher_sha256||
        p.candidate_artifact.source_sha==p.prior_artifact.source_sha{return Err(VerifyError::Artifact)}
    if p.candidate_build_sha256!=observed.candidate_build_sha256||
        p.quiescence_witness_sha256!=observed.quiescence_witness_sha256||
        p.history_sha256!=observed.history_sha256||p.ledger_sha256!=observed.ledger_sha256{return Err(VerifyError::Observation)}
    if p.approved_at<head.last_committed_at||p.review_expires_at>head.authority.effective_expiry()||
        p.review_expires_at.checked_sub(p.approved_at).is_none_or(|v|v==0||v>REVIEW_TTL){return Err(VerifyError::Expired)}
    Ok(())
}
/// Review preflight only; the caller must still recheck pinned observations
/// and local-owner consent before any transaction writes.
pub fn verify_fresh_review(head:&ChainHead,review_bytes:&[u8],observed:&Observed,now:u64)->Result<()>{
    let review:SignedReview=canonical(review_bytes)?;review_bound(head,&review,observed)?;
    if now<review.body.approved_at||now>=review.body.review_expires_at{return Err(VerifyError::Expired)}Ok(())
}
/// Verify one committed successor and return the next opaque chain head.
/// This validates identity and signatures, not actual commit durability.
/// Historical review TTL is not a live grant; the exact current authority
/// must still be nonexpired. Integration must validate committed disk marker,
/// measured launcher readback and same durable native/ledger state separately.
pub fn verify_committed_successor(head:&ChainHead,review_bytes:&[u8],commit_bytes:&[u8],
    observed:&Observed,now:u64)->Result<ChainHead>{
    let review:SignedReview=canonical(review_bytes)?;let commit:SignedCommit=canonical(commit_bytes)?;
    review_bound(head,&review,observed)?;
    let c=&commit.body;let p=&review.body;
    if c.schema_version!=1{return Err(VerifyError::Malformed)}
    for d in [&c.review_sha256,&c.previous_record_sha256,&c.successor_id]{hex::<32>(d)?;}
    verify_signature(&head.pinned_owner_key,COMMIT_DOMAIN,c,&commit.signature)?;
    if c.review_sha256!=hash(review_bytes)||c.previous_record_sha256!=p.previous_record_sha256||
        c.successor_id!=p.successor_id||c.sequence!=p.sequence{return Err(VerifyError::Predecessor)}
    if now>=head.authority.effective_expiry()||c.committed_at>now||c.committed_at<p.approved_at||
        c.committed_at>=p.review_expires_at{return Err(VerifyError::Expired)}
    let mut next=head.clone();
    // Hash both signed wire records as canonical typed tuple so the next
    // predecessor commits to the exact review + commit pair, not either alone.
    next.record_sha256=hash(&serde_json::to_vec(&(&review,&commit)).map_err(|_|VerifyError::Malformed)?);
    next.artifact=p.candidate_artifact.clone();next.sequence=p.sequence;next.last_committed_at=c.committed_at;
    if !next.used_ids.insert(p.successor_id.clone()){return Err(VerifyError::Replay)}
    Ok(next)
}

#[cfg(test)]
mod tests{
    use super::*;
    use ring::signature::{Ed25519KeyPair,KeyPair};
    use serde_json::json;
    fn d(n:u8)->String{format!("{n:02x}").repeat(32)}
    fn source(n:u8)->String{format!("{n:02x}").repeat(20)}
    fn sig_hex(s:&[u8])->String{s.iter().map(|v|format!("{v:02x}")).collect()}
    fn signature<T:Serialize>(key:&Ed25519KeyPair,domain:&str,body:&T)->String{
        sig_hex(key.sign(&signature_message(domain,body).unwrap()).as_ref())
    }
    fn fixture()->(Ed25519KeyPair,ChainHead,ReviewBody,Observed,u64){
        let now=crate::approved_runner::unix_now().unwrap();let key=Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();
        let pin=sig_hex(key.public_key().as_ref());
        let mut auth=Authority{scope_digest:d(10),server_public_key:pin.clone(),client_pins_sha256:d(11),
            root_policy_sha256:d(12),registry_sha256:d(13),capability_policy_sha256:d(14),native_policy_sha256:d(15),
            routes_sha256:d(16),profile_parent_sha256:d(17),ingress_setup_sha256:d(18),v3_config_sha256:d(19),
            v3_marker_sha256:d(20),v3_plan_sha256:d(21),native_v3_state_sha256:d(22),
            standing_expires_at:now+3600,transport_lease_expires_at:now+3500,registry_expires_at:now+3400,
            capability_expires_at:now+3300,native_policy_expires_at:now+3200};
        let old=ArtifactIdentity{launcher_sha256:d(23),binary_sha256:d(24),source_sha:source(25)};
        let scope=json!({"rules":[{"provider":"chatgpt","client_public_key":d(11)}],
            "expires_at":auth.transport_lease_expires_at,"root_policy_digest":auth.root_policy_sha256,"route_digest":auth.routes_sha256,
            "registered_only":{"registry_digest":auth.registry_sha256,"capability_scope":{"policy_digest":auth.capability_policy_sha256}}});
        auth.client_pins_sha256=client_pins_digest(&scope).unwrap();
        let setup=serde_json::to_vec(&json!({"scope":scope,"server_public_key":pin,"transport_scope_digest":auth.scope_digest,
            "transport_renewal":{"body":{"standing_expires_at":auth.standing_expires_at}}})).unwrap();
        auth.ingress_setup_sha256=hash(&setup);
        let manifest=serde_json::to_vec(&json!({"preview":{"candidate_policy_digest":auth.root_policy_sha256,
            "candidate_registry_digest":auth.registry_sha256,"route_digest":auth.routes_sha256}})).unwrap();
        let owner_review=serde_json::to_vec(&json!({"generation_review":{"native_generation_input":{"native_policy_sha256":auth.native_policy_sha256,
            "capability_policy_sha256":auth.capability_policy_sha256}}})).unwrap();
        let review=json!({"schema_version":1,"review_sha256":hash(&owner_review),"generation_manifest_sha256":hash(&manifest),
            "prior_scope_digest":d(28),"new_scope_digest":auth.scope_digest,"server_public_key":pin,
            "v3_plan_sha256":auth.v3_plan_sha256,"launcher_sha256":old.launcher_sha256,"candidate_binary_sha256":old.binary_sha256,
            "candidate_source_sha":old.source_sha,"approved_at":now-30,"expires_at":now-10});
        let signed=json!({"body":review,"signature":signature(&key,"ECLIPSE_GENERATION_OWNER_REVIEW_V1",&review)});
        let approval_bytes=serde_json::to_vec(&signed).unwrap();
        let mut commit=review;commit["approval_sha256"]=json!(hash(&approval_bytes));commit["generation_setup_sha256"]=json!(d(29));
        commit["ingress_setup_sha256"]=json!(auth.ingress_setup_sha256);commit["v3_config_sha256"]=json!(auth.v3_config_sha256);
        commit["v3_marker_sha256"]=json!(auth.v3_marker_sha256);commit["committed_at"]=json!(now-20);
        let signed_commit=json!({"body":commit,"signature":signature(&key,"ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1",&commit)});
        let anchor=serde_json::to_vec(&signed_commit).unwrap();
        let head=verified_anchor(&anchor,&approval_bytes,&owner_review,&manifest,&setup,&auth,&pin,&old).unwrap();
        assert_eq!(verified_anchor(&anchor,&approval_bytes,&owner_review,b"changed manifest",&setup,&auth,&pin,&old).unwrap_err(),VerifyError::Anchor);
        let mut bad_authority=auth.clone();bad_authority.native_policy_sha256=d(80);
        assert_eq!(verified_anchor(&anchor,&approval_bytes,&owner_review,&manifest,&setup,&bad_authority,&pin,&old).unwrap_err(),VerifyError::Anchor);
        let mut bad_authority=auth.clone();bad_authority.client_pins_sha256=d(80);
        assert_eq!(verified_anchor(&anchor,&approval_bytes,&owner_review,&manifest,&setup,&bad_authority,&pin,&old).unwrap_err(),VerifyError::Anchor);
        let candidate=ArtifactIdentity{launcher_sha256:d(30),binary_sha256:d(31),source_sha:source(32)};
        let observed=Observed{authority:auth.clone(),prior_artifact:old.clone(),candidate_artifact:candidate.clone(),
            candidate_build_sha256:d(33),quiescence_witness_sha256:d(34),history_sha256:d(35),ledger_sha256:d(36)};
        let p=ReviewBody{schema_version:1,original_activation_sha256:hash(&anchor),original_approval_sha256:hash(&approval_bytes),
            generation_manifest_sha256:hash(&manifest),previous_record_sha256:head.record_sha256().into(),successor_id:d(37),sequence:1,
            prior_artifact:old,candidate_artifact:candidate,authority:auth,candidate_build_sha256:d(33),
            quiescence_witness_sha256:d(34),history_sha256:d(35),ledger_sha256:d(36),approved_at:now,review_expires_at:now+120,profile_rebind_review_sha256:None};
        (key,head,p,observed,now)
    }
    fn signed_review(k:&Ed25519KeyPair,p:&ReviewBody)->Vec<u8>{
        serde_json::to_vec(&SignedReview{body:p.clone(),signature:signature(k,REVIEW_DOMAIN,p)}).unwrap()
    }
    fn signed_commit(k:&Ed25519KeyPair,p:&ReviewBody,review:&[u8],now:u64)->Vec<u8>{
        let body=CommitBody{schema_version:1,review_sha256:hash(review),previous_record_sha256:p.previous_record_sha256.clone(),
            successor_id:p.successor_id.clone(),sequence:p.sequence,committed_at:now};
        serde_json::to_vec(&SignedCommit{signature:signature(k,COMMIT_DOMAIN,&body),body}).unwrap()
    }
    #[test]fn valid_review_commit_and_replay_refused(){
        let(k,h,p,o,n)=fixture();let r=signed_review(&k,&p);let c=signed_commit(&k,&p,&r,n+1);
        assert!(verify_fresh_review(&h,&r,&o,n).is_ok());
        let next=verify_committed_successor(&h,&r,&c,&o,n+1).unwrap();
        assert_eq!(next.sequence(),1);assert_eq!(next.artifact(),&p.candidate_artifact);
        assert_ne!(next.record_sha256(),h.record_sha256());
        assert_eq!(verify_committed_successor(&next,&r,&c,&o,n+1).unwrap_err(),VerifyError::Replay);
    }
    #[test]fn signed_mutation_of_scope_expiry_pins_native_or_hash_refused(){
        let(k,h,p,o,n)=fixture();
        for mutate in [
            (|p:&mut ReviewBody|p.authority.scope_digest=d(80)) as fn(&mut ReviewBody),
            |p|p.authority.standing_expires_at+=1,|p|p.authority.transport_lease_expires_at+=1,
            |p|p.authority.client_pins_sha256=d(80),|p|p.authority.native_v3_state_sha256=d(80),
            |p|p.authority.registry_sha256=d(80),|p|p.candidate_artifact.binary_sha256=d(80),
            |p|p.prior_artifact.launcher_sha256=d(80),|p|p.candidate_build_sha256=d(80),
            |p|p.ledger_sha256=d(80),|p|p.quiescence_witness_sha256=d(80),
            |p|p.previous_record_sha256=d(80),|p|p.sequence=2,
        ]{
            let mut bad=p.clone();mutate(&mut bad);
            assert!(verify_fresh_review(&h,&signed_review(&k,&bad),&o,n).is_err());
        }
    }
    #[test]fn wrong_key_domain_malformed_and_tampered_review_refused(){
        let(k,h,p,o,n)=fixture();let other=Ed25519KeyPair::from_seed_unchecked(&[8;32]).unwrap();
        assert_eq!(verify_fresh_review(&h,&signed_review(&other,&p),&o,n),Err(VerifyError::Signature));
        let mut bad:SignedReview=serde_json::from_slice(&signed_review(&k,&p)).unwrap();
        bad.signature=signature(&k,COMMIT_DOMAIN,&p);
        assert_eq!(verify_fresh_review(&h,&serde_json::to_vec(&bad).unwrap(),&o,n),Err(VerifyError::Signature));
        let mut bad:SignedReview=serde_json::from_slice(&signed_review(&k,&p)).unwrap();
        bad.body.candidate_artifact.binary_sha256=d(81);
        assert_eq!(verify_fresh_review(&h,&serde_json::to_vec(&bad).unwrap(),&o,n),Err(VerifyError::Signature));
        let mut raw=signed_review(&k,&p);raw.push(b'\n');
        assert_eq!(verify_fresh_review(&h,&raw,&o,n),Err(VerifyError::Malformed));
        let raw=String::from_utf8(signed_review(&k,&p)).unwrap().replace("\"schema_version\":1","\"schema_version\":1,\"schema_version\":1");
        assert_eq!(verify_fresh_review(&h,raw.as_bytes(),&o,n),Err(VerifyError::Malformed));
    }
    #[test]fn commit_binds_exact_review_and_fresh_times(){
        let(k,h,p,o,n)=fixture();let r=signed_review(&k,&p);
        assert_eq!(verify_fresh_review(&h,&r,&o,n+120),Err(VerifyError::Expired));
        let c=signed_commit(&k,&p,&r,n+120);
        assert_eq!(verify_committed_successor(&h,&r,&c,&o,n+120).unwrap_err(),VerifyError::Expired);
        let c=signed_commit(&k,&p,b"different review",n+1);
        assert_eq!(verify_committed_successor(&h,&r,&c,&o,n+1).unwrap_err(),VerifyError::Predecessor);
        let c=signed_commit(&k,&p,&r,n+1);
        assert_eq!(verify_committed_successor(&h,&r,&c,&o,n).unwrap_err(),VerifyError::Expired);
        let other=Ed25519KeyPair::from_seed_unchecked(&[8;32]).unwrap();
        assert_eq!(verify_committed_successor(&h,&r,&signed_commit(&other,&p,&r,n+1),&o,n+1).unwrap_err(),VerifyError::Signature);
    }
    #[test]fn next_record_requires_exact_previous_hash_and_monotonic_sequence(){
        let(k,h,p,o,n)=fixture();let r=signed_review(&k,&p);let c=signed_commit(&k,&p,&r,n+1);
        let next=verify_committed_successor(&h,&r,&c,&o,n+1).unwrap();
        let mut p2=p.clone();p2.previous_record_sha256=next.record_sha256().into();p2.sequence=2;p2.successor_id=d(90);
        p2.prior_artifact=next.artifact().clone();p2.candidate_artifact=ArtifactIdentity{launcher_sha256:d(91),binary_sha256:d(92),source_sha:source(93)};p2.approved_at=n+2;
        let mut o2=o.clone();o2.prior_artifact=p2.prior_artifact.clone();o2.candidate_artifact=p2.candidate_artifact.clone();
        let r2=signed_review(&k,&p2);let c2=signed_commit(&k,&p2,&r2,n+3);
        assert_eq!(verify_committed_successor(&next,&r2,&c2,&o2,n+3).unwrap().sequence(),2);
        p2.previous_record_sha256=h.record_sha256().into();
        assert_eq!(verify_fresh_review(&next,&signed_review(&k,&p2),&o2,n+2),Err(VerifyError::Predecessor));
    }
}
