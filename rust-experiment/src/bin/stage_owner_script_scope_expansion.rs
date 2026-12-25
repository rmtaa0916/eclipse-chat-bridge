//! Stage exact same-rights owner renewal; never activate or sign authority.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::{production_controller::{self,WorkerPaths},production_review::{LocalReviewRoutes,RootPolicy},global_admission::{HistoryBinding,Scope},protocol::Protocol,installed_recipes::RegisteredRegistry,owner_capabilities::CapabilityPolicy,production_native_fs::NativeFsIssuer,https_ingress::Ingress,tunnel_discovery_state,approved_runner::unix_now};
use serde_json::{Value,json};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,Metadata},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};
type R<T>=Result<T,String>;
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(v:&str,n:usize)->bool{v.len()==n&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn safe_path(p:&Path)->bool{p.is_absolute()&&p.to_str().is_some_and(|s|s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/_.-".contains(&b)))&&p.components().all(|c|matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_)))}
fn same(a:&Metadata,b:&Metadata)->bool{(a.uid(),a.mode(),a.dev(),a.ino(),a.nlink(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec())==(b.uid(),b.mode(),b.dev(),b.ino(),b.nlink(),b.len(),b.mtime(),b.mtime_nsec(),b.ctime(),b.ctime_nsec())}
fn pinned(path:&Path,cap:u64,keep:bool)->R<(String,Vec<u8>)>{
 if !safe_path(path)||path.canonicalize().map_err(|_|"Artifact canonical path refused")?!=path{return Err("Artifact path refused".into())}
 let m=fs::symlink_metadata(path).map_err(|_|"Artifact metadata unavailable")?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700||m.nlink()!=1||m.len()==0||m.len()>cap{return Err("Artifact owner700 identity refused".into())}
 let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|"Artifact open refused")?;
 if !same(&m,&f.metadata().map_err(|_|"Artifact descriptor unavailable")?){return Err("Artifact descriptor differs".into())}
 let mut h=Sha256::new();let mut raw=Vec::new();let mut buf=[0u8;32768];let mut total=0u64;
 loop{let n=f.read(&mut buf).map_err(|_|"Artifact read refused")?;if n==0{break}total+=n as u64;if total>m.len(){return Err("Artifact changed length".into())}h.update(&buf[..n]);if keep{raw.extend_from_slice(&buf[..n]);}}
 if total!=m.len()||!same(&m,&f.metadata().map_err(|_|"Artifact descriptor unavailable")?)||!same(&m,&fs::symlink_metadata(path).map_err(|_|"Artifact path changed")?)||path.canonicalize().map_err(|_|"Artifact path changed")?!=path{return Err("Artifact changed during verification".into())}
 Ok((format!("{:x}",h.finalize()),raw))
}
fn private(path:&Path,cap:u64)->R<Vec<u8>>{tunnel_discovery_state::read_private(path,cap.try_into().map_err(|_|"Private bound refused")?).map_err(|_|format!("Private evidence unavailable: {}",path.file_name().and_then(|v|v.to_str()).unwrap_or("record")))}
fn canonical(path:&Path,cap:u64)->R<(Value,String,usize)>{
 let raw=private(path,cap)?;let name=path.file_name().and_then(|s|s.to_str()).unwrap_or("record");
 let v:Value=serde_json::from_slice(&raw).map_err(|_|format!("Evidence JSON invalid: {name}"))?;
 if serde_json::to_vec(&v).map_err(|_|"Evidence encoding refused")?!=raw{return Err(format!("Evidence not canonical: {name}"))}Ok((v,hash(&raw),raw.len()))
}
/// The generation manifest is serialized from its deny-unknown-fields Rust
/// type, not from a sorted JSON Value map. Enforce that original typed byte
/// encoding and retain the raw digest for the signed launcher/activation check.
fn typed_manifest(raw:&[u8])->R<production_controller::ScopeGenerationManifest>{
 let manifest:production_controller::ScopeGenerationManifest=serde_json::from_slice(raw).map_err(|_|"Generation manifest JSON invalid")?;
 if serde_json::to_vec(&manifest).map_err(|_|"Generation manifest encoding refused")?!=raw{return Err("Generation manifest not canonical".into())}
 Ok(manifest)
}
fn field<'a>(v:&'a Value,k:&str)->R<&'a str>{v[k].as_str().ok_or_else(||format!("Missing exact evidence field {k}"))}
fn path_field(v:&Value,k:&str)->R<PathBuf>{let p=PathBuf::from(field(v,k)?);if !safe_path(&p){return Err(format!("Evidence path refused: {k}"))}Ok(p)}
fn create(path:&Path,raw:&[u8],mode:u32)->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Existing artifact retained; no overwrite")?;f.write_all(raw).and_then(|_|f.sync_all()).map_err(|_|"Artifact write refused".into())
}
fn sync_dir(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(|_|"Directory sync refused".into())}
fn absent(p:&Path)->bool{matches!(fs::symlink_metadata(p),Err(e)if e.kind()==io::ErrorKind::NotFound)}
fn launcher_binary(raw:&[u8])->R<PathBuf>{
 let text=std::str::from_utf8(raw).map_err(|_|"Launcher invalid")?;let names=text.lines().filter_map(|l|l.strip_prefix("B=")).collect::<Vec<_>>();
 if names.len()!=1{return Err("Exact launcher B assignment required".into())}let p=PathBuf::from(names[0]);if !safe_path(&p)||p.file_name().and_then(|f|f.to_str())!=Some("production_bridge_visual"){return Err("Launcher binary path invalid".into())}Ok(p)
}
fn assignment(raw:&str,key:&str)->R<String>{
 let prefix=format!("{key}=");let vals=raw.lines().filter_map(|l|l.strip_prefix(&prefix)).collect::<Vec<_>>();if vals.len()!=1||!safe_path(Path::new(vals[0])){return Err("Exact launcher path assignment required".into())}Ok(vals[0].into())
}
/// Literal expansion of only the canonical signed launcher template; never shell evaluation.
fn review_args(raw:&[u8],history_sha:&str,fence_sha:&str)->R<Vec<String>>{
 let text=std::str::from_utf8(raw).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let w=assignment(text,"W")?;let h=assignment(text,"H")?;
 let run=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" resume-generation ")).collect::<Vec<_>>();
 let status=text.lines().filter_map(|l|l.strip_prefix(" exec \"$B\" status-watch-generation ")).collect::<Vec<_>>();
 if run.len()!=1||status.len()!=1{return Err("Exact signed launcher resume/status lines missing".into())}
 let parse=|s:&str|->R<Vec<String>>{let mut out=vec!["review-generation".into()];for token in s.split_ascii_whitespace(){let literal=if token.starts_with('"')&&token.ends_with('"')&&token.len()>2{&token[1..token.len()-1]}else{token};let v=match literal{"$W"=>w.clone(),"$H"=>h.clone(),"$HASH"=>history_sha.into(),"$M"=>fence_sha.into(),v if v.starts_with("$C/")=>format!("{c}/{}", &v[3..]),v=>v.into()};if v.contains('$')||v.contains('"')||v.bytes().any(|b|!b.is_ascii_alphanumeric()&&!b"/_.-".contains(&b)){return Err("Unexpected signed launcher argument".into())}out.push(v)}Ok(out)};
 let res=parse(run[0])?;let stat=parse(status[0])?;
 if stat.len()!=19||res.len()<19||res[..19]!=stat[..]{return Err("Signed launcher resume/status scope differs".into())}
 if res.len()>19&&(res.len()!=26||res[19]!="--native-fs"||res[23]!="--capability-policy"){return Err("Unexpected native capability flags".into())}
 Ok(stat)
}
fn run()->R<()>{
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if !(2..=3).contains(&a.len()){return Err("Usage: stage_owner_script_scope_expansion CURRENT_STAGE NEW_EMPTY_PRIVATE_STAGE [EXPLICIT_ADDITIONS_JSON]".into())}
 let current=Path::new(&a[0]);let stage=Path::new(&a[1]);
 if current==stage||!safe_path(current)||!safe_path(stage)||current.canonicalize().map_err(|_|"Current stage unavailable")?!=current||stage.canonicalize().map_err(|_|"Candidate stage unavailable")?!=stage{return Err("Exact separate owner-private stages required".into())}
 for p in [current,stage]{let m=fs::symlink_metadata(p).map_err(|_|"Stage unavailable")?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o7777!=0o700{return Err("Private stage required".into())}}
 if fs::read_dir(stage).map_err(|_|"Candidate stage unavailable")?.next().is_some(){return Err("Candidate stage must be empty; no overwrite".into())}
 let(review,rsha,_)=canonical(&current.join("activation-review.unapproved.json"),64*1024)?;let(approval,_,_)=canonical(&current.join("activation-review.approved.json"),8192)?;
 if approval["body"]["review_sha256"]!=rsha{return Err("Current review differs from signed approval".into())}
 let active=path_field(&review["generation_review"],"active_launcher")?;let(_,raw)=pinned(&active,32768,true)?;let text=std::str::from_utf8(&raw).map_err(|_|"Launcher invalid")?;
 let c=assignment(text,"C")?;let h=PathBuf::from(assignment(text,"H")?);
 let mf=current.join("generation-manifest.json");let manifest_raw=private(&mf,128*1024)?;let manifest=typed_manifest(&manifest_raw)?;let msha=hash(&manifest_raw);
 let hsha=manifest.preview.history_digest.as_str();let fsha=hash(&private(&Path::new(&c).join("fence-manifest.json"),128*1024)?);
 let mut args=review_args(&raw,hsha,&fsha)?;args[0]="resume-generation".into();
 if Path::new(&args[13])!=mf||args[14]!=msha||active!=Path::new(&c).join("bridge-launch.sh"){return Err("Active launcher points to different signed generation".into())}
 let paths=WorkerPaths::under(Path::new(&args[1])).map_err(|e|format!("Worker paths refused: {e:?}"))?;
 let routes=LocalReviewRoutes::load_private(Path::new(&args[2])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&args[3])).map_err(|e|format!("Root policy refused: {e:?}"))?;
 let history=HistoryBinding::new(&h,hsha).map_err(|e|format!("History refused: {e:?}"))?;
 let scope=Scope::new(&args[6],routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini)).map_err(|e|format!("Scope refused: {e:?}"))?;
 let selected=production_controller::generation_from_launch_args(&paths,&routes,&scope,&history,&roots,&args).map_err(|e|format!("Current signed generation refused: {e:?}"))?;
 let input=&review["generation_review"]["native_generation_input"];
 let old_native=field(input,"native_policy_sha256")?;let old_policy=path_field(input,"native_policy_path")?;let issuer_key=path_field(input,"native_issuer_key_path")?;
 let old_cap_path=path_field(input,"capability_policy_path")?;let old_cap_sha=field(input,"capability_policy_sha256")?;
 if !selected.capability_generation_authorized(old_cap_sha){return Err("Prior capability exact signed binding refused".into())}
 let old_cap=CapabilityPolicy::load(&old_cap_path,old_cap_sha,&routes,&roots).map_err(|_|"Prior capability scope unavailable")?;
 let old_issuer=NativeFsIssuer::load(&old_policy,old_native,&issuer_key).map_err(|_|"Prior native issuer unavailable")?;
 let expiry=old_cap.expires_at();let profiles=PathBuf::from(&args[10]);
 let explicit=if let Some(plan)=a.get(2){Some(serde_json::from_slice::<Vec<eclipse_bridge_rust_experiment::owner_capabilities::CapabilityRule>>(&private(Path::new(plan),64*1024)?).map_err(|_|"Explicit script additions JSON refused")?)}else{None};
 let old=RegisteredRegistry::load(Path::new(&args[17]),&routes,&roots).map_err(|_|"Prior registered scope unavailable")?;
 let issued=unix_now().map_err(|_|"Clock unavailable")?;if expiry<=issued||expiry-issued>7*86400{return Err("Owner renewal horizon must not exceed seven days".into())}
 let root_copy=stage.join("roots.candidate.json");let registry=stage.join("registered-recipes.unapproved-candidate.json");let cap_path=stage.join("owner-capabilities.unapproved-candidate.json");
 create(&root_copy,&private(Path::new(&args[3]),128*1024)?,0o600)?;
 create(&registry,&private(Path::new(&args[17]),128*1024)?,0o600)?;let reg_sha=old.digest().to_owned();
 let(cap_sha,additions)=if let Some(additions)=explicit{let digest=old_cap.stage_script_scope_expansion(&cap_path,&additions,&routes,&roots,&profiles).map_err(|e|format!("Explicit script scope staging refused: {e:?}"))?;(digest,additions)}else{old_cap.stage_default_script_scope_expansion(&cap_path,&routes,&roots,&profiles).map_err(|e|format!("No independently reviewed script interpreter/project pair: {e:?}"))?};
 let candidate=RegisteredRegistry::load(&registry,&routes,&roots).map_err(|_|"Staged registry unavailable")?;let new_cap=CapabilityPolicy::load(&cap_path,&cap_sha,&routes,&roots).map_err(|_|"Staged capability scope unavailable")?;
 let ingress=Ingress::open(Path::new(&args[12]),&routes,&roots).map_err(|_|"Current ingress unavailable")?;
 if candidate.digest()!=reg_sha{return Err("Exact registered scope copy differs".into())}let preview=ingress.preview_script_scope_expansion(&candidate,&old_cap,&new_cap,&old_issuer,&profiles).map_err(|e|format!("Exact script scope preview refused: {e:?}"))?;
 // Struct declaration order intentionally matches the existing canonical
 // native-generation-input parser (not arbitrary Value key sorting).
 #[derive(serde::Serialize)]struct Input<'a>{schema_version:u32,current_args:Vec<String>,native_policy_path:&'a Path,native_policy_sha256:&'a str,native_issuer_key_path:&'a Path,capability_policy_path:&'a Path,capability_policy_sha256:&'a str}
 let input=serde_json::to_vec(&Input{schema_version:1,current_args:args,native_policy_path:&old_policy,native_policy_sha256:old_native,native_issuer_key_path:&issuer_key,capability_policy_path:&cap_path,capability_policy_sha256:&cap_sha}).map_err(|_|"Renewal input encode refused")?;
 create(&stage.join("native-generation-input.json"),&input,0o600)?;
 let summary=json!({"schema_version":1,"candidate_only":true,"script_scope_expansion":true,"prior_stage":current,"issued_at":issued,"expires_at":expiry,"prior_registry_digest":old.digest(),"candidate_registry_digest":reg_sha,"prior_capability_policy_digest":old_cap.digest(),"candidate_capability_policy_digest":cap_sha,"prior_native_policy_digest":old_native,"candidate_native_policy_digest":old_native,"script_additions_count":additions.len(),"script_additions_digest":hash(&serde_json::to_vec(&additions).map_err(|_|"Script additions encode refused")?),"scope_preview_digest":hash(&serde_json::to_vec(&preview).map_err(|_|"Scope preview encoding refused")?),"old_grants_reused":false,"profile_refresh":null});
 create(&stage.join("candidate-review.json"),&serde_json::to_vec(&summary).map_err(|_|"Renewal review encode refused")?,0o600)?;sync_dir(stage)?;
 println!("SCRIPT_SCOPE_EXPANSION_STAGED\nRegistry/capability candidate digests: {reg_sha} {cap_sha}\nExpiry: {expiry}\nTrusted Rust and application scripts run with device owner access, no filesystem/network sandbox. No owner approval, no execution, no live changes.");Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}

#[cfg(test)]
mod renewal_manifest_tests{
 use super::*;
 use production_controller::{ScopeGenerationManifest,ScopeGenerationPreview};
 fn example()->ScopeGenerationManifest{
  let digest="a".repeat(64);
  ScopeGenerationManifest{schema_version:1,preview:ScopeGenerationPreview{
   schema_version:1,prior_policy_digest:digest.clone(),candidate_policy_digest:digest.clone(),
   prior_registry_digest:digest.clone(),candidate_registry_digest:digest.clone(),new_root_digest:digest.clone(),
   prior_queue_identity_digest:digest.clone(),prior_queue_inventory_digest:digest.clone(),
   expired_approvals:0,reserved_approvals:0,verified_terminal:1,verified_abandoned:0,
   route_digest:digest.clone(),epoch:"test".into(),history_digest:digest.clone(),owner_review_and_drain_required:true
  },preview_digest:digest.clone(),prior_review_root:"/tmp/prior".into(),active_review_root:"/tmp/active".into(),
  active_queue_identity_digest:digest.clone(),prior_inbox_inventory_digest:digest,retired_id_count:1}
 }
 #[test]fn manifest_original_typed_bytes_only(){
  let original=example();let bytes=serde_json::to_vec(&original).unwrap();
  assert_eq!(typed_manifest(&bytes).unwrap(),original);
  let sorted=serde_json::to_vec(&serde_json::from_slice::<Value>(&bytes).unwrap()).unwrap();
  assert_ne!(bytes,sorted);assert!(typed_manifest(&sorted).is_err());
  let mut extra=bytes.clone();extra.push(b'\n');assert!(typed_manifest(&extra).is_err());
  let mut changed=serde_json::from_slice::<Value>(&bytes).unwrap();changed["extra"]=json!(1);
  assert!(typed_manifest(&serde_json::to_vec(&changed).unwrap()).is_err());
 }
}
