//! Owner-local exact timestamp-only profile rebind review evidence.
//! Source staging only: neither preparation nor signature verification
//! modifies the active profile, grant ledger, generation, or V3 service.
//! A verified review is not an activation commit; future runtime integration
//! must verify the owner-authorized commit and current immutable anchor.
use super::*;
use ring::signature::{UnparsedPublicKey,ED25519};
use std::{collections::BTreeSet,sync::{Mutex,OnceLock}};

const INDEX:usize=3;
const LOCAL_BIN:&str="/root/.local/bin";
const DOMAIN:&str="ECLIPSE_EXACT_PROFILE_TIMESTAMP_REBIND_REVIEW_V1";
const MAX_ENTRIES:usize=512;
const REVIEW_SECONDS:u64=300;

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryEntry {
    name:String,
    identity:Identity,
    link_target:Option<String>,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEvidence {
    profile_root:PathBuf,document_sha256:String,
    prior_profile_digest:String,physical_candidate_digest:String,
    path_index:usize,prior_path:BoundPath,candidate_path:BoundPath,
    tool_count:usize,reviewed_tools_sha256:String,directory_inventory:Vec<DirectoryEntry>,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub activation_commit_sha256:String,
    pub generation_manifest_sha256:String,
    pub scope_digest:String,
    pub history_sha256:String,
    pub profile_parent_sha256:String,
    pub profile_parent:PathBuf,
    pub server_public_key:String,
    // The minimum existing authority horizon, measured from immutable
    // signed transport/registry/capability/native policy. No renewal here.
    pub existing_expires_at:u64,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewBody {
    schema_version:u32,anchor:Anchor,
    chatgpt:ProfileEvidence,gemini:ProfileEvidence,
    issued_at:u64,review_expires_at:u64,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReview {
    pub body:ReviewBody,pub signature:String,
}

fn typed<T:Serialize>(v:&T)->Result<Vec<u8>>{serde_json::to_vec(v).map_err(|_|Error::Storage)}
fn same_except_timestamps(a:&Identity,b:&Identity)->bool{
    (a.dev,a.ino,a.len,a.mode,a.uid,a.nlink)==(b.dev,b.ino,b.len,b.mode,b.uid,b.nlink)
}
// Mutable directory identity is evidence for stale hold or an explicitly
// signed V2 standing policy only, never implicit execution authorization.
pub(super) fn same_local_bin_directory(a:&Identity,b:&Identity)->bool{
    a.mode&libc::S_IFMT==libc::S_IFDIR && b.mode&libc::S_IFMT==libc::S_IFDIR &&
    a.mode&0o7077==0 && b.mode&0o7077==0 &&
    (a.dev,a.ino,a.mode,a.uid)==(b.dev,b.ino,b.mode,b.uid) &&
    a.nlink>=2 && b.nlink>=2
}
fn profile_relative_name(path:&Path)->Result<String>{
    let name=path.file_name().and_then(|s|s.to_str()).ok_or(Error::UnsafePath)?;
    if name.is_empty()||name.len()>255||name.chars().any(char::is_control)||name.contains('/') {
        return Err(Error::UnsafePath)
    }
    Ok(name.into())
}
fn directory_inventory(path:&BoundPath)->Result<Vec<DirectoryEntry>>{
    // The exact recorded candidate directory is pinned before and after
    // the bounded inventory. Never follow a directory entry to read bytes.
    reopen(path,true)?;
    let mut rows=Vec::new();
    for item in fs::read_dir(&path.canonical).map_err(|_|Error::UnsafePath)? {
        if rows.len()>=MAX_ENTRIES{return Err(Error::Capacity)}
        let entry=item.map_err(|_|Error::UnsafePath)?;
        let p=entry.path();let name=profile_relative_name(&p)?;
        let m=fs::symlink_metadata(&p).map_err(|_|Error::Changed)?;
        if !m.is_file()&&!m.is_symlink()&&!m.is_dir(){return Err(Error::UnsafePath)}
        let link_target=if m.is_symlink(){
            let target=fs::read_link(&p).map_err(|_|Error::UnsafePath)?;
            let value=target.to_str().filter(|v|v.len()<=4096&&!v.chars().any(char::is_control)).ok_or(Error::UnsafePath)?;
            Some(value.to_owned())
        }else{None};
        rows.push(DirectoryEntry{name,identity:Identity::from(&m),link_target});
    }
    reopen(path,true)?;
    rows.sort_by(|a,b|a.name.cmp(&b.name));
    if rows.windows(2).any(|p|p[0].name==p[1].name){return Err(Error::Changed)}
    Ok(rows)
}
// A changed PATH directory may not shadow any reviewed alias or executable
// basename. If the new directory contains such a name, require the first
// actual executable resolution to be the original reviewed canonical tool.
// Existing unrelated names remain visible in the exact owner review inventory.
fn verify_no_reviewed_shadow(profile:&RuntimeProfile)->Result<()>{
    let changed=profile.path.get(INDEX).ok_or(Error::InvalidProfile)?;
    for tool in &profile.tools{
        let names:BTreeSet<String>=[tool.alias.clone(),profile_relative_name(&tool.file.path)?].into_iter().collect();
        for name in names {
            let candidate=changed.path.join(&name);
            match fs::symlink_metadata(&candidate){
                Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,
                Err(_)=>return Err(Error::UnsafePath),
                Ok(_)=>(),
            }
            // Reject an ambiguous, non-regular or broken alias at the
            // changed directory rather than certify it as harmless.
            let selected=fs::metadata(&candidate).map_err(|_|Error::UnsafePath)?;
            if !selected.is_file()||selected.mode()&0o111==0{return Err(Error::Changed)}
            let mut resolved=None;
            for dir in &profile.path{
                let p=dir.path.join(&name);
                match fs::metadata(&p) {
                    Ok(m) if m.is_file()&&m.mode()&0o111!=0=>{
                        resolved=Some(p.canonicalize().map_err(|_|Error::UnsafePath)?);break
                    }
                    Ok(_)=>continue,
                    Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,
                    Err(_)=>return Err(Error::UnsafePath),
                }
            }
            if resolved.as_ref()!=Some(&tool.file.canonical){return Err(Error::Changed)}
        }
    }
    Ok(())
}

pub fn prepare_exact_profile(root:&Path,doc:&str,expected_digest:&str)->Result<ProfileEvidence>{
    prepare_profile(root,doc,expected_digest,false)
}
fn prepare_profile(root:&Path,doc:&str,expected_digest:&str,mutable_local_bin:bool)->Result<ProfileEvidence>{
    // This verifies the committed profile identity and existing profile DB
    // without returning an executable runner for the stale environment.
    if ProfileRunner::open_for_rebind_probe(root,doc,expected_digest)?.is_some(){return Err(Error::Changed)}
    let raw=read_private(&root.join("profile.json"),MAX_PROFILE)?;
    let old:RuntimeProfile=serde_json::from_slice(&raw).map_err(|_|Error::InvalidProfile)?;
    if old.digest()?!=expected_digest{return Err(Error::Changed)}
    let r=|p:&BoundPath|ReviewedPath{path:p.path.clone(),canonical:p.canonical.clone()};
    let paths=old.path.iter().map(r).collect::<Vec<_>>();
    let py=old.pythonpath.iter().map(r).collect::<Vec<_>>();
    let venv=old.venv.as_ref().map(|v|r(&v.root));
    let tools=old.tools.iter().map(|t|ReviewedTool{alias:t.alias.clone(),executable:r(&t.file)}).collect::<Vec<_>>();
    // Full byte rehash, not just metadata. The resulting object is evidence
    // ONLY and cannot be passed to dispatch through this API.
    let mut fresh=RuntimeProfile::review_local(&old.id,&paths,&py,venv.as_ref(),&tools)?;
    fresh.isolated_home=old.isolated_home.clone();
    if fresh.version!=old.version||fresh.id!=old.id||fresh.pythonpath!=old.pythonpath||
       fresh.venv!=old.venv||fresh.isolated_home!=old.isolated_home||fresh.tools!=old.tools||
       fresh.path.len()!=old.path.len(){return Err(Error::Changed)}
    let prior=old.path.get(INDEX).ok_or(Error::InvalidProfile)?;
    let candidate=fresh.path.get(INDEX).ok_or(Error::InvalidProfile)?;
    if prior.path!=Path::new(LOCAL_BIN)||prior.canonical!=Path::new(LOCAL_BIN)||
       candidate.path!=prior.path||candidate.canonical!=prior.canonical||prior==candidate||
       !(if mutable_local_bin{same_local_bin_directory(&prior.identity,&candidate.identity)}else{same_except_timestamps(&prior.identity,&candidate.identity)}){
        return Err(Error::Changed)
    }
    if old.path.iter().zip(&fresh.path).enumerate().any(|(i,(a,b))|i!=INDEX&&a!=b){return Err(Error::Changed)}
    verify_no_reviewed_shadow(&fresh)?;
    let inventory=directory_inventory(candidate)?;
    fresh.verify_identities()?;
    Ok(ProfileEvidence{profile_root:root.to_owned(),document_sha256:sha(doc.as_bytes()),
        prior_profile_digest:expected_digest.into(),physical_candidate_digest:fresh.digest()?,
        path_index:INDEX,prior_path:prior.clone(),candidate_path:candidate.clone(),
        tool_count:fresh.tools.len(),reviewed_tools_sha256:sha(&typed(&fresh.tools)?),directory_inventory:inventory})
}

fn validate_anchor(anchor:&Anchor)->Result<()>{
    for d in [&anchor.activation_commit_sha256,&anchor.generation_manifest_sha256,
        &anchor.scope_digest,&anchor.history_sha256,&anchor.profile_parent_sha256,&anchor.server_public_key]{
        if !valid_hash(d){return Err(Error::InvalidProfile)}
    }
    if anchor.existing_expires_at==0||anchor.server_public_key.bytes().all(|b|b==b'0')||
       anchor.profile_parent.canonicalize().map_err(|_|Error::UnsafeState)?!=anchor.profile_parent {
        return Err(Error::UnsafeState)
    }
    private_dir(&anchor.profile_parent)?;
    // Same measurement used by core_artifact_install::measure_authority.
    let mut profile=Vec::new();
    for provider in ["chatgpt","gemini"] {
        let root=anchor.profile_parent.join(format!("rust-runtime-{provider}"));
        private_dir(&root)?;
        for file in ["profile.json","identity"]{
            let raw=read_private(&root.join(file),MAX_PROFILE)?;
            profile.push(sha(&raw));
        }
    }
    if sha(&typed(&(&anchor.profile_parent,profile))?)!=anchor.profile_parent_sha256{return Err(Error::Changed)}
    Ok(())
}

/// Called by a future owner-local release coordinator after it independently
/// verifies the existing signed activation and measures Anchor. No caller-
/// supplied anchor is accepted as authorization by this source module.
pub fn prepare_review(anchor:&Anchor,chatgpt_doc:&str,chatgpt_digest:&str,
    gemini_doc:&str,gemini_digest:&str,now:u64)->Result<ReviewBody>{
    prepare_review_mode(anchor,chatgpt_doc,chatgpt_digest,gemini_doc,gemini_digest,now,false)
}
fn prepare_review_mode(anchor:&Anchor,chatgpt_doc:&str,chatgpt_digest:&str,
    gemini_doc:&str,gemini_digest:&str,now:u64,mutable_local_bin:bool)->Result<ReviewBody>{
    validate_anchor(anchor)?;
    let expiry=now.checked_add(REVIEW_SECONDS).ok_or(Error::Capacity)?.min(anchor.existing_expires_at);
    if now>=expiry{return Err(Error::Expired)}
    let chatgpt=prepare_profile(&anchor.profile_parent.join("rust-runtime-chatgpt"),chatgpt_doc,chatgpt_digest,mutable_local_bin)?;
    let gemini=prepare_profile(&anchor.profile_parent.join("rust-runtime-gemini"),gemini_doc,gemini_digest,mutable_local_bin)?;
    // Both provider profiles must agree on the exact shared directory.
    if chatgpt.prior_path!=gemini.prior_path||chatgpt.candidate_path!=gemini.candidate_path||
        chatgpt.directory_inventory!=gemini.directory_inventory{return Err(Error::Changed)}
    validate_anchor(anchor)?;
    Ok(ReviewBody{schema_version:1,anchor:anchor.clone(),chatgpt,gemini,issued_at:now,review_expires_at:expiry})
}
pub fn signature_message(body:&ReviewBody)->Result<Vec<u8>>{
    let mut bytes=format!("{DOMAIN}\n").into_bytes();bytes.extend(typed(body)?);Ok(bytes)
}
pub fn review_digest(body:&ReviewBody)->Result<String>{Ok(sha(&typed(body)?))}
fn hex_bytes<const N:usize>(s:&str)->Result<[u8;N]>{
    if s.len()!=N*2||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::InvalidProfile)}
    let mut bytes=[0u8;N];
    for (i,v) in bytes.iter_mut().enumerate(){*v=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|Error::InvalidProfile)?;}
    Ok(bytes)
}
/// Exact owner signature and live remeasurement; a signed candidate review
/// remains inert until independently committed by the active generation's
/// owner-local cutover. Reconstruct the expected trusted anchor separately.
pub fn verify_review(raw:&[u8],expected_anchor:&Anchor,chatgpt_doc:&str,chatgpt_digest:&str,
    gemini_doc:&str,gemini_digest:&str,now:u64)->Result<ReviewBody>{
    if raw.is_empty()||raw.len()>2*1024*1024{return Err(Error::Capacity)}
    let signed:SignedReview=serde_json::from_slice(raw).map_err(|_|Error::InvalidProfile)?;
    if typed(&signed)?!=raw||signed.body.schema_version!=1||signed.body.anchor!=*expected_anchor{return Err(Error::Changed)}
    let b=&signed.body;
    if now<b.issued_at||now>=b.review_expires_at||
       b.review_expires_at!=b.issued_at.checked_add(REVIEW_SECONDS).ok_or(Error::Capacity)?.min(expected_anchor.existing_expires_at){
        return Err(Error::Expired)
    }
    UnparsedPublicKey::new(&ED25519,hex_bytes::<32>(&expected_anchor.server_public_key)?)
        .verify(&signature_message(b)?,&hex_bytes::<64>(&signed.signature)?).map_err(|_|Error::GrantMismatch)?;
    let measured=prepare_review(expected_anchor,chatgpt_doc,chatgpt_digest,gemini_doc,gemini_digest,b.issued_at)?;
    if measured!=*b{return Err(Error::Changed)}
    Ok(measured)
}

// Only a verified signed artifact successor can construct this opaque
// value. It is intentionally separate from a user-supplied SignedReview.
#[derive(Clone)]
pub(crate) struct VerifiedCommittedReview(ReviewBody);
pub(crate) fn verify_committed_review(raw:&[u8],expected_anchor:&Anchor,expected_review_sha:&str,
    artifact_approved_at:u64,artifact_committed_at:u64)->Result<VerifiedCommittedReview>{
    if raw.is_empty()||raw.len()>2*1024*1024{return Err(Error::Capacity)}
    let signed:SignedReview=serde_json::from_slice(raw).map_err(|_|Error::InvalidProfile)?;
    if typed(&signed)?!=raw||signed.body.schema_version!=1||
        signed.body.anchor!=*expected_anchor||review_digest(&signed.body)?!=expected_review_sha{
        return Err(Error::Changed)
    }
    let b=&signed.body;
    if b.issued_at!=artifact_approved_at||artifact_committed_at<b.issued_at||artifact_committed_at>=b.review_expires_at||
       b.review_expires_at!=b.issued_at.checked_add(REVIEW_SECONDS).ok_or(Error::Capacity)?.min(expected_anchor.existing_expires_at){
        return Err(Error::Expired)
    }
    UnparsedPublicKey::new(&ED25519,hex_bytes::<32>(&expected_anchor.server_public_key)?)
        .verify(&signature_message(b)?,&hex_bytes::<64>(&signed.signature)?).map_err(|_|Error::GrantMismatch)?;
    // Historical signature verification must not depend on CURRENT metadata;
    // actual activation independently remeasures the selected evidence.
    for (name,evidence) in [("chatgpt",&b.chatgpt),("gemini",&b.gemini)]{
        if evidence.profile_root!=b.anchor.profile_parent.join(format!("rust-runtime-{name}"))||
            !valid_hash(&evidence.document_sha256)||!valid_hash(&evidence.prior_profile_digest)||
            !valid_hash(&evidence.physical_candidate_digest)||!valid_hash(&evidence.reviewed_tools_sha256)||
            evidence.path_index!=INDEX||evidence.prior_path.path!=Path::new(LOCAL_BIN)||
            evidence.prior_path.canonical!=Path::new(LOCAL_BIN)||evidence.candidate_path.path!=evidence.prior_path.path||
            evidence.candidate_path.canonical!=evidence.prior_path.canonical||evidence.prior_path==evidence.candidate_path||
            !same_except_timestamps(&evidence.prior_path.identity,&evidence.candidate_path.identity)||
            evidence.tool_count==0||evidence.tool_count>MAX_TOOLS||evidence.directory_inventory.len()>MAX_ENTRIES{
            return Err(Error::Changed)
        }
    }
    if b.chatgpt.prior_path!=b.gemini.prior_path||b.chatgpt.candidate_path!=b.gemini.candidate_path||
        b.chatgpt.directory_inventory!=b.gemini.directory_inventory{return Err(Error::Changed)}
    Ok(VerifiedCommittedReview(signed.body))
}

/// Logical profile digest from owner-private identity, to be used ONLY
/// after the current signed authority independently pins the profile parent.
pub(crate) fn logical_digest(root:&Path,doc:&str)->Result<String>{
    private_dir(root)?;
    let raw=read_private(&root.join("identity"),512)?;
    let text=std::str::from_utf8(&raw).map_err(|_|Error::InvalidProfile)?;
    let mut lines=text.lines();
    if lines.next()!=Some(MARKER)||lines.next()!=Some(doc){return Err(Error::WrongDocument)}
    let digest=lines.next().filter(|d|valid_hash(d)).ok_or(Error::InvalidProfile)?;
    if lines.next().is_some(){return Err(Error::InvalidProfile)}
    let profile:RuntimeProfile=serde_json::from_slice(&read_private(&root.join("profile.json"),MAX_PROFILE)?).map_err(|_|Error::InvalidProfile)?;
    if profile.digest()?!=digest{return Err(Error::Changed)}
    Ok(digest.into())
}

// Internal ephemeral runtime attestation. Cannot be deserialized or
// directly constructed outside this module. The original profile data and
// logical digest remain unchanged.
#[derive(Clone,Debug,Eq,PartialEq)]
pub(super) struct EffectivePath {
    profile_root:PathBuf,document_sha256:String,
    logical_digest:String,prior:BoundPath,candidate:BoundPath,
    expires_at:u64,standing:Option<StandingPin>,standing_inventory_sha256:Option<String>,
}
impl EffectivePath {
    pub(super) fn select<'a>(&'a self,profile:&RuntimeProfile,index:usize,original:&'a BoundPath)->Result<&'a BoundPath>{
        if profile.digest()?!=self.logical_digest||unix_now()?>=self.expires_at{return Err(Error::Changed)}
        if let Some(pin)=&self.standing{pin.check()?;if self.standing_inventory_sha256.as_deref()!=Some(sha(&typed(&directory_inventory(&self.candidate)?)?).as_str()){return Err(Error::Changed)}}
        if index!=INDEX{return Ok(original)}
        if original!=&self.prior{return Err(Error::Changed)}
        Ok(&self.candidate)
    }
}
static EFFECTIVE:OnceLock<Mutex<Vec<EffectivePath>>>=OnceLock::new();
fn mounted()->&'static Mutex<Vec<EffectivePath>>{EFFECTIVE.get_or_init(||Mutex::new(Vec::new()))}
pub(crate) fn clear_effective()->Result<()>{mounted().lock().map_err(|_|Error::UnsafeState)?.clear();Ok(())}
fn current_effective(root:&Path,doc:&str,digest:&str)->Result<Option<EffectivePath>>{
    let guard=mounted().lock().map_err(|_|Error::UnsafeState)?;
    let Some(e)=guard.iter().find(|e|e.profile_root==root&&e.document_sha256==sha(doc.as_bytes())&&e.logical_digest==digest)
        else{return Ok(None)};
    if unix_now()?>=e.expires_at||e.standing.as_ref().is_some_and(|p|p.check().is_err()){return Ok(None)}
    if e.standing.is_some(){match directory_inventory(&e.candidate){Ok(rows)=>{if e.standing_inventory_sha256.as_deref()!=Some(sha(&typed(&rows)?).as_str()){return Ok(None)}},Err(Error::Changed)=>return Ok(None),Err(x)=>return Err(x)}}
    match reopen(&e.candidate,true){
        Ok(_)=>Ok(Some(e.clone())),
        Err(Error::Changed)=>Ok(None),
        Err(e)=>Err(e),
    }
}
pub(super) fn effective_for(root:&Path,doc:&str,digest:&str)->Result<Option<EffectivePath>>{
    if let Some(e)=current_effective(root,doc,digest)?{return Ok(Some(e))}
    let mut standing=standing_state().lock().map_err(|_|Error::UnsafeState)?;
    let Some(p)=standing.as_mut()else{return Ok(None)};
    if !p.matches(root,doc,digest)||p.pin.check().is_err()||unix_now()?>=p.policy.expires_at{return Ok(None)}
    if p.retry_after>Instant::now(){return Ok(None)}
    // Only the authenticated owner policy can authorize a new measurement.
    // The probe opens the original immutable profile without attaching an
    // effective path, so this cannot recursively select a refreshed path.
    let now=unix_now()?;
    match p.measure(now){
        Ok(measured)=>{
            let mut state=mounted().lock().map_err(|_|Error::UnsafeState)?;
            state.clear();
            for e in [&measured.chatgpt,&measured.gemini]{
                state.push(EffectivePath{profile_root:e.profile_root.clone(),document_sha256:e.document_sha256.clone(),
                    logical_digest:e.prior_profile_digest.clone(),prior:e.prior_path.clone(),candidate:e.candidate_path.clone(),
                    expires_at:p.policy.expires_at,standing:Some(p.pin.clone()),standing_inventory_sha256:Some(sha(&typed(&e.directory_inventory)?))});
            }
            eprintln!("PROFILE_TIMESTAMP_STANDING_REFRESH_VERIFIED evidence_sha256={}",review_digest(&measured)?);
            p.last_error=None;drop(state);
        },
        Err(e)=>{
            p.retry_after=Instant::now()+Duration::from_secs(5);
            if p.last_error!=Some(e){eprintln!("PROFILE_TIMESTAMP_STANDING_REFRESH_HELD reason={e:?}");p.last_error=Some(e);}
            return Ok(None)
        }
    }
    current_effective(root,doc,digest)
}
/// Invoked exclusively by the verified active core artifact chain loader.
/// A historical signature is not enough: exact live remeasurement must pass
/// again, and the runtime attestation is erased whenever it does not.
pub(crate) fn activate_verified_review(verified:&VerifiedCommittedReview,chatgpt_doc:&str,gemini_doc:&str,now:u64)->Result<bool>{
    clear_effective()?;
    let b=&verified.0;
    if now>=b.anchor.existing_expires_at{return Err(Error::Expired)}
    validate_anchor(&b.anchor)?;
    let c_digest=logical_digest(&b.chatgpt.profile_root,chatgpt_doc)?;
    let g_digest=logical_digest(&b.gemini.profile_root,gemini_doc)?;
    if c_digest!=b.chatgpt.prior_profile_digest||g_digest!=b.gemini.prior_profile_digest{return Err(Error::Changed)}
    let measured=match prepare_review(&b.anchor,chatgpt_doc,&c_digest,gemini_doc,&g_digest,b.issued_at){
        Ok(v)=>v,
        Err(Error::Changed)=>return Ok(false),
        Err(e)=>return Err(e),
    };
    if measured!=*b{return Ok(false)}
    let mut state=mounted().lock().map_err(|_|Error::UnsafeState)?;
    for e in [&b.chatgpt,&b.gemini]{
        state.push(EffectivePath{profile_root:e.profile_root.clone(),document_sha256:e.document_sha256.clone(),
            logical_digest:e.prior_profile_digest.clone(),prior:e.prior_path.clone(),candidate:e.candidate_path.clone(),expires_at:b.anchor.existing_expires_at,standing:None,standing_inventory_sha256:None});
    }
    Ok(true)
}

pub(crate) fn verified_effective_ready()->Result<bool>{
    let state=mounted().lock().map_err(|_|Error::UnsafeState)?;
    if state.len()!=2{return Ok(false)}
    for e in state.iter(){if unix_now()?>=e.expires_at||e.standing.as_ref().is_some_and(|p|p.check().is_err()){return Ok(false)}match reopen(&e.candidate,true){Ok(_)=>(),Err(Error::Changed)=>return Ok(false),Err(x)=>return Err(x)}}
    Ok(true)
}

// Separate standing timestamp refresh authority, never an artifact release
// grant. The fixed namespace is deliberately narrow and not configurable.
pub(crate) const STANDING_FILE:&str="standing-profile-timestamp-refresh.json";
pub(crate) const STANDING_REVOKED:&str="standing-profile-timestamp-refresh.revoked";
const LEGACY_STANDING_DOMAIN:&str="ECLIPSE_STANDING_PROFILE_TIMESTAMP_REFRESH_V1";
pub(crate) const STANDING_DOMAIN:&str="ECLIPSE_STANDING_PROFILE_CONTENT_REFRESH_V2";
const PREFIX:&str="eclipse-mode7-";
const V2_PREFIX:&str="eclipse-";
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstHit{name:String,index:Option<usize>,canonical:Option<PathBuf>}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StandingBody{
 schema_version:u32,anchor:Anchor,committed_review_sha256:String,
 current_measurement_sha256:String,
 chatgpt_first_hits:Vec<FirstHit>,gemini_first_hits:Vec<FirstHit>,
 allowed_unrelated_prefix:String,pub issued_at:u64,pub expires_at:u64,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedStanding{pub body:StandingBody,pub signature:String}
#[derive(Clone,Debug,Eq,PartialEq)]
struct StandingPin{file:BoundPath,revoked:PathBuf}
impl StandingPin{
 fn check(&self)->Result<()>{
  private_file(&self.file.path)?;reopen(&self.file,false)?;
  match fs::symlink_metadata(&self.revoked){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),_=>Err(Error::Changed)}
 }
}
struct StandingRuntime{
 policy:StandingBody,review:VerifiedCommittedReview,pin:StandingPin,chatgpt_doc:String,gemini_doc:String,
 retry_after:Instant,last_error:Option<Error>,
}
static STANDING:OnceLock<Mutex<Option<StandingRuntime>>>=OnceLock::new();
fn standing_state()->&'static Mutex<Option<StandingRuntime>>{STANDING.get_or_init(||Mutex::new(None))}
pub(crate) fn clear_standing()->Result<()>{*standing_state().lock().map_err(|_|Error::UnsafeState)?=None;Ok(())}
fn get_profile(e:&ProfileEvidence)->Result<RuntimeProfile>{
 let p:RuntimeProfile=serde_json::from_slice(&read_private(&e.profile_root.join("profile.json"),MAX_PROFILE)?).map_err(|_|Error::InvalidProfile)?;
 if p.digest()?!=e.prior_profile_digest{return Err(Error::Changed)}Ok(p)
}
fn first_hits(p:&RuntimeProfile)->Result<Vec<FirstHit>>{
 let mut approved=std::collections::BTreeMap::new();
 for t in &p.tools{
  for name in [t.alias.clone(),profile_relative_name(&t.file.path)?]{
   if let Some(old)=approved.insert(name,t.file.canonical.clone()){if old!=t.file.canonical{return Err(Error::Changed)}}
  }
 }
 let mut rows=Vec::new();
 for (name,expected) in approved{
  let mut first=FirstHit{name:name.clone(),index:None,canonical:None};
  for (i,d) in p.path.iter().enumerate(){
   let file=d.path.join(&name);
   match fs::symlink_metadata(&file){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>continue,Err(_)=>return Err(Error::UnsafePath),Ok(_)=>()}
   let m=fs::metadata(&file).map_err(|_|Error::Changed)?;
   if !m.is_file()||m.mode()&0o111==0{continue}
   let canon=file.canonicalize().map_err(|_|Error::UnsafePath)?;
   if canon!=expected{return Err(Error::Changed)}
   first.index=Some(i);first.canonical=Some(canon);break
  }
  rows.push(first);
 }
 Ok(rows)
}
fn acceptable_prefix(e:&DirectoryEntry,uid:u32)->bool{
 e.name.strip_prefix(PREFIX).is_some_and(|v|!v.is_empty()&&v.len()<=100&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'))&&
 e.link_target.is_none()&&e.identity.mode&libc::S_IFMT==libc::S_IFREG&&e.identity.uid==uid&&
 e.identity.nlink==1&&e.identity.mode&0o6022==0&&e.identity.mode&0o111!=0
}
fn acceptable_v2_entry(e:&DirectoryEntry,uid:u32)->bool{
  if e.link_target.is_some() || e.identity.uid!=uid || e.identity.mode&0o7022!=0{return false}
  if e.name=="__pycache__"{
    return e.identity.mode==(libc::S_IFDIR|0o700) && e.identity.nlink>=2
  }
  e.name.strip_prefix(V2_PREFIX).is_some_and(|v|!v.is_empty()&&v.len()<=100&&
      v.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))) &&
    e.identity.mode&libc::S_IFMT==libc::S_IFREG && e.identity.nlink==1
}
fn verify_inventory_delta(prior:&ProfileEvidence,new:&ProfileEvidence,p:&RuntimeProfile,version:u32)->Result<()>{
 if prior.profile_root!=new.profile_root||prior.document_sha256!=new.document_sha256||prior.prior_profile_digest!=new.prior_profile_digest||
  prior.prior_path!=new.prior_path||prior.tool_count!=new.tool_count||prior.reviewed_tools_sha256!=new.reviewed_tools_sha256||
  !(if version==2{same_local_bin_directory(&prior.candidate_path.identity,&new.candidate_path.identity)}
     else{same_except_timestamps(&prior.candidate_path.identity,&new.candidate_path.identity)}){return Err(Error::Changed)}
 let a:std::collections::BTreeMap<_,_>=prior.directory_inventory.iter().map(|v|(v.name.as_str(),v)).collect();
 let b:std::collections::BTreeMap<_,_>=new.directory_inventory.iter().map(|v|(v.name.as_str(),v)).collect();
 if a.len()!=prior.directory_inventory.len()||b.len()!=new.directory_inventory.len(){return Err(Error::Changed)}
 for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>(){
  let name=*key;
  if a.get(name)==b.get(name){continue}
  for e in [a.get(name),b.get(name)].into_iter().flatten(){
   if !(if version==2{acceptable_v2_entry(e,new.candidate_path.identity.uid)}
         else{acceptable_prefix(e,new.candidate_path.identity.uid)}){return Err(Error::Changed)}
  }
  // Even a permitted namespace cannot shadow any existing file in an
  // unchanged PATH directory or a reviewed alias/canonical basename.
  for (i,d) in p.path.iter().enumerate(){if i==INDEX{continue}
   match fs::symlink_metadata(d.path.join(name)){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),_=>return Err(Error::Changed)}
  }
  if p.tools.iter().any(|t|t.alias.as_str()==name||(version==2&&t.file.canonical.file_name().and_then(|v|v.to_str())==Some(name))||t.file.path.file_name().and_then(|v|v.to_str())==Some(name)){return Err(Error::Changed)}
 }
 Ok(())
}
fn standing_measure(review:&VerifiedCommittedReview,c:&str,g:&str,now:u64,version:u32)->Result<(ReviewBody,Vec<FirstHit>,Vec<FirstHit>)>{
 if !matches!(version,1|2){return Err(Error::Changed)}
 let prior=&review.0;
 let fresh=prepare_review_mode(&prior.anchor,c,&prior.chatgpt.prior_profile_digest,g,&prior.gemini.prior_profile_digest,now,version==2)?;
 let mut cp=get_profile(&fresh.chatgpt)?;let mut gp=get_profile(&fresh.gemini)?;
 verify_inventory_delta(&prior.chatgpt,&fresh.chatgpt,&cp,version)?;
 verify_inventory_delta(&prior.gemini,&fresh.gemini,&gp,version)?;
 let cf=first_hits(&cp)?;let gf=first_hits(&gp)?;
 // Independent path and tool checks above cannot authorize a change
 // racing the measurement. Reopen exact measured directory at end.
 cp.path[INDEX]=fresh.chatgpt.candidate_path.clone();gp.path[INDEX]=fresh.gemini.candidate_path.clone();
 cp.verify_identities()?;gp.verify_identities()?;
 if directory_inventory(&fresh.chatgpt.candidate_path)?!=fresh.chatgpt.directory_inventory{return Err(Error::Changed)}
 Ok((fresh,cf,gf))
}
pub(crate) fn prepare_standing(review:&VerifiedCommittedReview,c:&str,g:&str,issued:u64,expiry:u64)->Result<StandingBody>{
 if expiry<=issued||expiry>review.0.anchor.existing_expires_at{return Err(Error::Expired)}
 let (fresh,cf,gf)=standing_measure(review,c,g,issued,2)?;
 Ok(StandingBody{schema_version:2,anchor:review.0.anchor.clone(),committed_review_sha256:review_digest(&review.0)?,
 current_measurement_sha256:review_digest(&fresh)?,chatgpt_first_hits:cf,gemini_first_hits:gf,
 allowed_unrelated_prefix:V2_PREFIX.into(),issued_at:issued,expires_at:expiry})
}
pub(crate) fn standing_digest(body:&StandingBody)->Result<String>{Ok(sha(&typed(body)?))}
fn verify_standing_body(s:&SignedStanding,review:&VerifiedCommittedReview,now:u64)->Result<()>{
 let b=&s.body;
 let (domain,prefix)=match b.schema_version{1=>(LEGACY_STANDING_DOMAIN,PREFIX),2=>(STANDING_DOMAIN,V2_PREFIX),_=>return Err(Error::Changed)};
 if b.anchor!=review.0.anchor||b.committed_review_sha256!=review_digest(&review.0)?||
  !valid_hash(&b.current_measurement_sha256)||b.allowed_unrelated_prefix!=prefix||b.issued_at>now||
  b.expires_at<=now||b.expires_at<=b.issued_at||b.expires_at>b.anchor.existing_expires_at{return Err(Error::Changed)}
 validate_anchor(&b.anchor)?;
 let mut bytes=format!("{domain}\n").into_bytes();bytes.extend(typed(b)?);bytes.push(b'\n');
 UnparsedPublicKey::new(&ED25519,hex_bytes::<32>(&b.anchor.server_public_key)?)
  .verify(&bytes,&hex_bytes::<64>(&s.signature)?).map_err(|_|Error::GrantMismatch)
}
impl StandingRuntime{
 fn matches(&self,root:&Path,doc:&str,digest:&str)->bool{
  [&self.review.0.chatgpt,&self.review.0.gemini].iter().any(|e|e.profile_root==root&&e.document_sha256==sha(doc.as_bytes())&&e.prior_profile_digest==digest)
 }
 fn measure(&self,now:u64)->Result<ReviewBody>{
  self.pin.check()?;if now>=self.policy.expires_at{return Err(Error::Expired)}
  let (fresh,cf,gf)=standing_measure(&self.review,&self.chatgpt_doc,&self.gemini_doc,now,self.policy.schema_version)?;
  if cf!=self.policy.chatgpt_first_hits||gf!=self.policy.gemini_first_hits{return Err(Error::Changed)}
  self.pin.check()?;Ok(fresh)
 }
}
pub(crate) fn activate_standing(stage:&Path,review:&VerifiedCommittedReview,c:&str,g:&str,now:u64)->Result<bool>{
 clear_standing()?;
 let path=stage.join(STANDING_FILE);let revoked=stage.join(STANDING_REVOKED);
 if !matches!(fs::symlink_metadata(&revoked),Err(e)if e.kind()==std::io::ErrorKind::NotFound){return Ok(false)}
 match fs::symlink_metadata(&path){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(_)=>return Err(Error::UnsafePath),Ok(_)=>()}
 private_file(&path)?;
 if path.canonicalize().map_err(|_|Error::UnsafePath)?!=path{return Err(Error::UnsafePath)}
 let (pin,fd)=bound_pin(&ReviewedPath{path:path.clone(),canonical:path},false)?;
 let raw=read_private(&pin.path,128*1024)?;
 if hash_pinned(&fd,&pin.identity,128*1024)?!=sha(&raw){return Err(Error::Changed)}
 let signed:SignedStanding=serde_json::from_slice(&raw).map_err(|_|Error::InvalidProfile)?;
 if typed(&signed)?!=raw{return Err(Error::Changed)}
 verify_standing_body(&signed,review,now)?;
 let p=StandingRuntime{policy:signed.body,review:review.clone(),pin:StandingPin{file:pin,revoked},
 chatgpt_doc:c.into(),gemini_doc:g.into(),retry_after:Instant::now(),last_error:None};
 p.pin.check()?;
 *standing_state().lock().map_err(|_|Error::UnsafeState)?=Some(p);
 Ok(true)
}

#[cfg(test)]
mod standing_profile_tests{
 use super::*;
 fn fixture_identity()->Identity{Identity{dev:1,ino:2,len:4096,mode:libc::S_IFREG|0o700,uid:7,nlink:1,mtime:1,mtime_ns:0,ctime:1,ctime_ns:0}}
 #[test]fn mode7_namespace_only_regular_owner_executable(){
  let mut e=DirectoryEntry{name:"eclipse-mode7-rust".into(),identity:fixture_identity(),link_target:None};
  assert!(acceptable_prefix(&e,7));
  e.name="git".into();assert!(!acceptable_prefix(&e,7));
  e.name="eclipse-mode7-rust".into();e.identity.uid=8;assert!(!acceptable_prefix(&e,7));
  e.identity=fixture_identity();e.identity.mode|=0o020;assert!(!acceptable_prefix(&e,7));
  e.identity=fixture_identity();e.identity.nlink=2;assert!(!acceptable_prefix(&e,7));
  e.identity=fixture_identity();e.link_target=Some("other".into());assert!(!acceptable_prefix(&e,7));
 }
 #[test]fn v2_sidecar_cache_and_directory_metadata_are_narrowly_scoped(){
  let mut e=DirectoryEntry{name:"eclipse-conversation.next".into(),identity:fixture_identity(),link_target:None};
  e.identity.mode=libc::S_IFREG|0o600;assert!(acceptable_v2_entry(&e,7));assert!(!acceptable_prefix(&e,7));
  e.name="eclipse-chat.rollback-e110r2".into();assert!(acceptable_v2_entry(&e,7));
  e.name="git".into();assert!(!acceptable_v2_entry(&e,7));
  e.name="eclipse-chat".into();e.identity.mode|=0o020;assert!(!acceptable_v2_entry(&e,7));
  e.identity.mode=libc::S_IFDIR|0o700;e.name="__pycache__".into();e.identity.nlink=2;assert!(acceptable_v2_entry(&e,7));
  e.identity.mode|=0o055;assert!(!acceptable_v2_entry(&e,7));e.identity.mode=libc::S_IFDIR|0o700;
  let a=e.identity.clone();let mut b=a.clone();b.nlink=3;b.len+=4096;b.mtime+=1;assert!(same_local_bin_directory(&a,&b));assert!(!same_except_timestamps(&a,&b));
  b.ino+=1;assert!(!same_local_bin_directory(&a,&b));
  e.link_target=Some("elsewhere".into());assert!(!acceptable_v2_entry(&e,7));
 }
 #[test]fn timestamps_never_authorize_inode_mode_owner_size_or_links(){
  let a=fixture_identity();let mut b=a.clone();b.mtime+=1;b.ctime_ns+=2;assert!(same_except_timestamps(&a,&b));
  let mut changed=b.clone();changed.len+=1;assert!(!same_except_timestamps(&a,&changed));
  changed=b.clone();changed.ino+=1;assert!(!same_except_timestamps(&a,&changed));
  changed=b.clone();changed.mode|=0o020;assert!(!same_except_timestamps(&a,&changed));
  changed=b.clone();changed.uid+=1;assert!(!same_except_timestamps(&a,&changed));
  changed=b;changed.nlink+=1;assert!(!same_except_timestamps(&a,&changed));
 }
}
