//! Owner-local exact timestamp-only profile rebind review evidence.
//! Source staging only: neither preparation nor signature verification
//! modifies the active profile, grant ledger, generation, or V3 service.
//! A verified review is not an activation commit; future runtime integration
//! must verify the owner-authorized commit and current immutable anchor.
use super::*;
use ring::signature::{UnparsedPublicKey,ED25519};
use std::collections::BTreeSet;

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
    // This verifies the committed profile identity and existing profile DB
    // without returning an executable runner for the stale environment.
    if ProfileRunner::open_for_worker(root,doc,expected_digest)?.is_some(){return Err(Error::Changed)}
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
       !same_except_timestamps(&prior.identity,&candidate.identity){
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
    validate_anchor(anchor)?;
    let expiry=now.checked_add(REVIEW_SECONDS).ok_or(Error::Capacity)?.min(anchor.existing_expires_at);
    if now>=expiry{return Err(Error::Expired)}
    let chatgpt=prepare_exact_profile(&anchor.profile_parent.join("rust-runtime-chatgpt"),chatgpt_doc,chatgpt_digest)?;
    let gemini=prepare_exact_profile(&anchor.profile_parent.join("rust-runtime-gemini"),gemini_doc,gemini_digest)?;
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
