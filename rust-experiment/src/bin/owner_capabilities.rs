//! Explicit local owner enrollment and read-only policy preflight.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{owner_capabilities::CapabilityPolicy,production_review::{LocalReviewRoutes,RootPolicy}};
 use std::path::Path;
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.first().map(String::as_str)==Some("issuer-prepare"){return issuer_prepare(&a)}
 if a.first().map(String::as_str)==Some("stage-initial"){return stage_initial(&a)}
 if a.first().map(String::as_str)==Some("fixture-location"){return fixture_location(&a)}
 if a.first().map(String::as_str)==Some("native-plan"){return scope_plans(&a,false)}
 if a.first().map(String::as_str)==Some("capability-plan"){return scope_plans(&a,true)}
 if a.as_slice()==["--help"]{println!("owner_capabilities enroll ROUTES ROOTS OWNER_PRIVATE_PLAN NEW_PRIVATE_POLICY\nowner_capabilities preflight ROUTES ROOTS POLICY SHA256\nowner_capabilities issuer-prepare ROUTES ROOTS PRIVATE_STAGE\nowner_capabilities stage-initial ROUTES ROOTS PRIVATE_STAGE NATIVE_POLICY NATIVE_SHA CAPABILITY_POLICY CAP_SHA");return Ok(())}
 if a.len()!=5{return Err("Use --help. Explicit private local paths required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|e|format!("Root policy refused: {e:?}"))?;
 match a[0].as_str(){
 "enroll"=>{let d=CapabilityPolicy::enroll_local(Path::new(&a[3]),Path::new(&a[4]),&routes,&roots).map_err(|e|format!("Owner capability enrollment stopped: {e:?}"))?;println!("CAPABILITY_POLICY_STAGED {d}\nExisting active registry, transport and grants unchanged. Separate signed scope release required.");}
 "preflight"=>{CapabilityPolicy::load(Path::new(&a[3]),&a[4],&routes,&roots).map_err(|e|format!("Capability policy refused: {e:?}"))?;println!("CAPABILITY_POLICY_VALID_NONACTIVE");}
 _=>return Err("Use --help".into())
 }Ok(())
}
#[cfg(target_os="linux")]
fn issuer_prepare(a:&[String])->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::{LocalReviewRoutes,RootPolicy},tunnel_discovery_state};
 use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
 use std::{fs::{self,File,OpenOptions},io::{self,Write},os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
 if a.len()!=4{return Err("Explicit candidate routes/roots and stage required".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Candidate routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let stage=Path::new(&a[3]);let m=fs::symlink_metadata(stage).map_err(|_|"Private stage unavailable")?;
 if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Private stage canonical path unavailable")?!=stage||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("Owner-only candidate stage required".into())}
 let key=stage.join("native-issuer-key.pkcs8");
 if matches!(fs::symlink_metadata(&key),Err(e) if e.kind()==io::ErrorKind::NotFound){
  let raw=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"Issuer key generation refused")?;
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&key).map_err(|_|"Issuer key creation refused")?;
  f.write_all(raw.as_ref()).and_then(|_|f.sync_all()).map_err(|_|"Issuer key write refused")?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Issuer stage sync refused")?;
 }
 let raw=tunnel_discovery_state::read_private(&key,8192).map_err(|_|"Exact local issuer key unavailable")?;
 let kp=Ed25519KeyPair::from_pkcs8(&raw).map_err(|_|"Existing issuer key is invalid")?;
 let pk=kp.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 println!("{}",serde_json::json!({"schema_version":1,"issuer_public_key":pk,"route_digest":routes.route_digest(),"bridge_root_policy_digest":roots.digest()}));
 Ok(())
}
#[cfg(target_os="linux")]
fn stage_initial(a:&[String])->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::{LocalReviewRoutes,RootPolicy},production_native_fs::NativeFsIssuer,owner_capabilities::CapabilityPolicy};
 use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
 if a.len()!=8{return Err("Explicit candidate policy and separately owner-reviewed native/capability scopes required".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Candidate routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let stage=Path::new(&a[3]);let m=fs::symlink_metadata(stage).map_err(|_|"Private stage unavailable")?;
 if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Private stage canonical path unavailable")?!=stage||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("Owner-only candidate stage required".into())}
 let key=stage.join("native-issuer-key.pkcs8");let _issuer=NativeFsIssuer::load(Path::new(&a[4]),&a[5],&key).map_err(|_|"Native issuer policy refused")?;
 CapabilityPolicy::load(Path::new(&a[6]),&a[7],&routes,&roots).map_err(|_|"Owner capability policy refused")?;
 #[derive(serde::Serialize)]struct Inputs<'a>{schema_version:u32,current_args:Vec<String>,native_policy_path:&'a str,native_policy_sha256:&'a str,native_issuer_key_path:&'a str,capability_policy_path:&'a str,capability_policy_sha256:&'a str}
 let body=serde_json::to_vec(&Inputs{schema_version:1,current_args:vec![],native_policy_path:&a[4],native_policy_sha256:&a[5],native_issuer_key_path:key.to_str().ok_or("Issuer key path refused")?,capability_policy_path:&a[6],capability_policy_sha256:&a[7]}).map_err(|_|"Native generation input encoding refused")?;
 let out=stage.join("native-generation-input.json");let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&out).map_err(|_|"Existing native generation input retained")?;
 f.write_all(&body).and_then(|_|f.sync_all()).map_err(|_|"Native generation input write refused")?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Native generation stage sync refused")?;
 println!("INITIAL_CAPABILITY_INPUT_STAGED; no active change");Ok(())
}
#[cfg(target_os="linux")]
fn scope_plans(a:&[String],with_capabilities:bool)->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::{LocalReviewRoutes,RootPolicy},tunnel_discovery_state};
 use ring::signature::{Ed25519KeyPair,KeyPair};
 use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf}};
 use serde_json::{json,Value};use sha2::{Digest,Sha256};
 let hash=|b:&[u8]|format!("{:x}",Sha256::digest(b));
 if a.len()!=if with_capabilities{9}else{7}{return Err("native-plan ROUTES ROOTS PRIVATE_STAGE BACKING_ROOT DURATION_HOURS CANDIDATE_REGISTRY; capability-plan SAME_ARGS NATIVE_POLICY NATIVE_SHA".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Candidate routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let stage=Path::new(&a[3]);let sm=fs::symlink_metadata(stage).map_err(|_|"Private stage unavailable")?;
 if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Private stage canonical path unavailable")?!=stage||!sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o777!=0o700{return Err("Owner-only candidate stage required".into())}
 let backing=Path::new(&a[4]);verify_debian_backing_root(backing)?;
 let duration=a[5].parse::<u64>().ok().filter(|x|(1..=168).contains(x)).ok_or("Scope duration refused")?;
 let registry_path=Path::new(&a[6]);if registry_path!=stage.join("registered-recipes.unapproved-candidate.json"){return Err("Exact staged registry required".into())}
 let registry_raw=tunnel_discovery_state::read_private(registry_path,128*1024).map_err(|_|"Candidate registry unavailable")?;
 let registry:Value=serde_json::from_slice(&registry_raw).map_err(|_|"Candidate registry malformed")?;
 let _verified=eclipse_bridge_rust_experiment::installed_recipes::RegisteredRegistry::load(registry_path,&routes,&roots).map_err(|_|"Candidate registry refused")?;
 let profile=registry["rules"].as_array().ok_or("Candidate rules missing")?.iter().find(|r|r["provider"]=="chatgpt"&&r["recipe_id"]=="registered-git-version").and_then(|r|r["profile_digest"].as_str()).ok_or("Existing Git profile unavailable")?;
 let raw_key=tunnel_discovery_state::read_private(&stage.join("native-issuer-key.pkcs8"),8192).map_err(|_|"Issuer key unavailable")?;
 let kp=Ed25519KeyPair::from_pkcs8(&raw_key).map_err(|_|"Issuer key refused")?;
 let issuer_public=kp.public_key().as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>();
 let aliases:[(&str,&[&str]);5]=[
 ("fixture-root",&["eclipse-native-fixture"]),
 ("eclipse-chat-bridge",&["rust-experiment/src","rust-experiment/tests","verification"]),
 ("tbhiv-hub",&["src","tests","test"]),
 ("coldwatch-capture",&["src","tests","coldwatch"]),
 ("coldwatch-spatial",&["webapp/coldwatch/spatial/src","webapp/coldwatch/spatial/tests","webapp/coldwatch/spatial/package.json","webapp/coldwatch/spatial/package-lock.json"])];
 let mut mappings=vec![];let mut plans=vec![];let mut tool_aliases=vec![];
 for (alias,prefixes) in aliases{
  let (logical,dev,ino,profiles)=roots.owner_scope_root_metadata(alias).map_err(|_|format!("Expected enrolled alias {alias} unavailable"))?;
  let physical=exact_backing_path(&logical,backing,dev,ino).map_err(|_|format!("Cross-ABI root identity mismatch for {alias}"))?;
  let mut selected=vec![];for prefix in prefixes{
   let local=logical.join(prefix);let translated=physical.join(prefix);
   if let(Ok(a),Ok(b))=(fs::symlink_metadata(&local),fs::symlink_metadata(&translated)){
    if (a.is_dir()||a.is_file())&&a.dev()==b.dev()&&a.ino()==b.ino()&&local.canonicalize().ok().as_deref()==Some(local.as_path())&&translated.canonicalize().ok().as_deref()==Some(translated.as_path()){selected.push(prefix.to_string())}
   }
  }
  if alias=="fixture-root"&&selected.is_empty(){return Err("Native fixture staging directory must first be prepared on the exact harmless fixture root".into())}
  if !selected.is_empty(){
   let ops=if alias=="fixture-root"{vec!["native_read","native_list","native_create_new"]}else{vec!["native_read","native_list"]};
   plans.push(json!({"alias":alias,"physical":physical,"providers":["chatgpt"],"operations":ops}));
   mappings.push(json!({"alias":alias,"physical":physical,"dev":dev,"ino":ino,"prefixes":selected,"operations":ops}));
  }
  if alias!="fixture-root"&&profiles.iter().any(|p|p==profile){tool_aliases.push(alias)}
 }
 let scope_draft=json!({"schema_version":1,"route_digest":routes.route_digest(),"bridge_root_policy_digest":roots.digest(),"candidate_registry_sha256":hash(&registry_raw),"duration_hours":duration,"issuer_public_key":issuer_public,"mappings":mappings,"tool_aliases":tool_aliases,"git_profile_digest":profile});
 let bytes=serde_json::to_vec(&scope_draft).map_err(|_|"Native draft encoding refused")?;
 let create=|path:&Path,b:&[u8]|->Result<(),String>{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Existing scope draft retained")?;f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"Scope draft write refused".into())};
 if !with_capabilities{
  let now=eclipse_bridge_rust_experiment::approved_runner::unix_now().map_err(|_|"Clock unavailable")?;
  let expires=now.checked_add(duration*3600).ok_or("Expiry overflow")?.min(registry["expires_at"].as_u64().ok_or("Registry expiry missing")?);
  if expires<=now{return Err("Prior registry expiry does not permit new scope".into())}
  let native_plan=json!({"schema_version":1,"issuer_public_key":issuer_public,"route_digest":routes.route_digest(),"bridge_root_policy_digest":roots.digest(),"expires_at":expires,"roots":plans});
  create(&stage.join("native-scope-draft.json"),&bytes)?;create(&stage.join("native-owner-plan.json"),&serde_json::to_vec(&native_plan).map_err(|_|"Native plan encoding refused")?)?;
  File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Native plan sync refused")?;
  println!("NATIVE_OWNER_PLAN_STAGED; exact local scope still requires owner enrollment");return Ok(())
 }
 let prior=tunnel_discovery_state::read_private(&stage.join("native-scope-draft.json"),128*1024).map_err(|_|"Original scope draft unavailable")?;
 if prior!=bytes{return Err("Native scope mapping changed after draft".into())}
 let np=tunnel_discovery_state::read_private(Path::new(&a[7]),128*1024).map_err(|_|"Enrolled native policy unavailable")?;
 if hash(&np)!=a[8]{return Err("Enrolled native policy hash differs".into())}
 let v:Value=serde_json::from_slice(&np).map_err(|_|"Enrolled native policy malformed")?;
 if v["issuer_public_key"]!=issuer_public||v["route_digest"]!=routes.route_digest()||v["bridge_root_policy_digest"]!=roots.digest(){return Err("Enrolled native scope differs from exact draft".into())}
 let native_rules=v["rules"].as_array().ok_or("Native rules missing")?;if native_rules.len()!=mappings.len(){return Err("Native policy rule count differs".into())}
 let mut rules=vec![];
 for m in &mappings{
  let alias=m["alias"].as_str().ok_or("Root alias missing")?;
  let r=native_rules.iter().find(|r|r["alias"]==alias).ok_or("Native rule alias missing")?;
  if r["pin"]["physical"]!=m["physical"]||r["pin"]["dev"]!=m["dev"]||r["pin"]["ino"]!=m["ino"]||r["providers"]!=json!(["chatgpt"])||r["operations"]!=m["operations"]{return Err("Native owner rule identity differs".into())}
  rules.push(json!({"capability_id":format!("{alias}-read"),"provider":"chatgpt","root_alias":alias,"class":{"class":"native_read","native_policy_sha256":a[8],"prefixes":m["prefixes"],"max_lines":200,"max_output_bytes":2048}}));
  rules.push(json!({"capability_id":format!("{alias}-list"),"provider":"chatgpt","root_alias":alias,"class":{"class":"native_list","native_policy_sha256":a[8],"prefixes":m["prefixes"],"max_output_bytes":2048}}));
  if alias=="fixture-root"{rules.push(json!({"capability_id":"fixture-create","provider":"chatgpt","root_alias":alias,"class":{"class":"native_create_new","native_policy_sha256":a[8],"prefixes":m["prefixes"],"extensions":["txt","json","md"],"max_text_bytes":2048}}));}
 }
 for alias in tool_aliases{let categories=if alias=="eclipse-chat-bridge"{json!(["git_history","git_stage","git_commit"])}else{json!(["git_history"])};
  rules.push(json!({"capability_id":format!("{alias}-git"),"provider":"chatgpt","root_alias":alias,"class":{"class":"reviewed_tool","scope":{"execution_boundary":"trusted_user_level","build_checkpoints":[],"root_alias":alias,"profile_digest":profile,"categories":categories,"git_destination":null,"clasp_destination":null,"build_tasks":[]},"credentials":{"github":null,"clasp":null}}}));
 }
 // Reuse the exact three staged spatial Node recipes and manifest; no new
 // script or arbitrary project build command becomes authorized.
 let ids=[("coldwatch-spatial-unit-tests","unit_tests"),("coldwatch-spatial-model-tests","model_tests"),("coldwatch-spatial-vite-bundle","vite_bundle")];
 let mut checked:Option<(PathBuf,String,PathBuf)>=None;
 for (id,task) in ids{
  let rule=registry["rules"].as_array().ok_or("Candidate registry rules missing")?.iter().find(|r|r["provider"]=="chatgpt"&&r["root_alias"]=="coldwatch-spatial"&&r["recipe_id"]==id&&r["profile_digest"]==profile).ok_or("Exact spatial build recipe missing")?;
  let p=Path::new(rule["recipe_file"].as_str().ok_or("Recipe path refused")?);
  let recipe=eclipse_bridge_rust_experiment::installed_recipes::OwnerRecipe::load_private(p).map_err(|_|"Exact reviewed spatial recipe refused")?;
  if rule["recipe_digest"]!=recipe.digest(){return Err("Spatial recipe digest changed".into())}
  let raw=tunnel_discovery_state::read_private(p,128*1024).map_err(|_|"Spatial recipe unavailable")?;
  let v:Value=serde_json::from_slice(&raw).map_err(|_|"Spatial recipe malformed")?;let cp=&v["checkpoint"];
  if cp["task"]!=task{return Err("Spatial task differs".into())}
  let manifest=PathBuf::from(cp["manifest_file"].as_str().ok_or("Checkpoint manifest missing")?);let digest=cp["manifest_sha256"].as_str().ok_or("Checkpoint digest missing")?.to_owned();let lock=PathBuf::from(cp["lock_file"].as_str().ok_or("Checkpoint lock missing")?);
  if manifest.parent()!=Some(stage)||lock.parent()!=Some(stage){return Err("Spatial checkpoint must share owner private stage".into())}
  let x=(manifest,digest,lock);if checked.as_ref().is_some_and(|old|old!=&x){return Err("Spatial tasks do not share an exact checkpoint".into())}checked=Some(x);
 }
 if let Some((checkpoint_file,checkpoint_sha256,lock_file))=checked{
  let cp=eclipse_bridge_rust_experiment::checkpoint_guard::CheckpointManifest::read_owner_manifest(&checkpoint_file,&checkpoint_sha256)?;
  if cp.profile_digest()!=profile{return Err("Spatial checkpoint profile differs".into())}
  let raw=cp.canonical_bytes()?;let value:Value=serde_json::from_slice(&raw).map_err(|_|"Spatial checkpoint malformed")?;
  let guard=value["reviewed_guard_artifact_sha256"].as_str().ok_or("Spatial guard artifact digest missing")?;
  rules.push(json!({"capability_id":"coldwatch-spatial-checkpoint-build","provider":"chatgpt","root_alias":"coldwatch-spatial","class":{"class":"reviewed_checkpoint_build","execution_boundary":"trusted_user_level","profile_digest":profile,"checkpoint_file":checkpoint_file,"checkpoint_sha256":checkpoint_sha256,"lock_file":lock_file,"guard_artifact_sha256":guard,"tasks":["unit_tests","model_tests","vite_bundle"],"timeout_seconds":55}}));
 }
 let plan=json!({"schema_version":1,"duration_hours":duration,"rules":rules});create(&stage.join("owner-capability-plan.json"),&serde_json::to_vec(&plan).map_err(|_|"Capability plan encoding refused")?)?;
 File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Capability plan sync refused")?;
 println!("OWNER_CAPABILITY_PLAN_STAGED; no grants or execution until owner review");Ok(())
}
#[cfg(target_os="linux")]
fn verify_debian_backing_root(backing:&std::path::Path)->Result<(),String>{
 use std::path::Path;
 const LEGACY:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/installed-rootfs/debian";
 const CURRENT:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs";
 verify_backing_layout(backing,Path::new("/"),[Path::new(LEGACY),Path::new(CURRENT)])
}
#[cfg(target_os="linux")]
fn verify_backing_layout(backing:&std::path::Path,logical_root:&std::path::Path,allowed:[&std::path::Path;2])->Result<(),String>{
 use std::{fs,io::ErrorKind,os::unix::fs::MetadataExt};
 if allowed[0]==allowed[1]||!allowed.contains(&backing){return Err("Exact known Debian backing layout required".into())}
 let root=fs::symlink_metadata(logical_root).map_err(|_|"Debian logical root unavailable")?;
 if !root.is_dir()||logical_root.canonicalize().ok().as_deref()!=Some(logical_root){return Err("Debian logical root identity refused".into())}
 let mut found=None;
 for p in allowed{
  match fs::symlink_metadata(p){
   Ok(m)=>{
    if !m.is_dir()||p.canonicalize().ok().as_deref()!=Some(p){return Err("Debian backing layout is not a canonical directory".into())}
    if found.is_some(){return Err("Ambiguous Debian backing layouts; refuse selection".into())}
    found=Some((p,m.dev(),m.ino()));
   },
   Err(e) if e.kind()==ErrorKind::NotFound=>{},
   Err(_)=>return Err("Debian backing layout cannot be independently checked".into())
  }
 }
 let (p,dev,ino)=found.ok_or("Existing Debian backing layout unavailable")?;
 if p!=backing||(dev,ino)!=(root.dev(),root.ino()){return Err("Backing root differs from exact Debian logical root identity".into())}
 let again=fs::symlink_metadata(backing).map_err(|_|"Debian backing root changed")?;
 let logical_again=fs::symlink_metadata(logical_root).map_err(|_|"Debian logical root changed")?;
 if !again.is_dir()||!logical_again.is_dir()||backing.canonicalize().ok().as_deref()!=Some(backing)||(again.dev(),again.ino())!=(dev,ino)||(logical_again.dev(),logical_again.ino())!=(dev,ino){return Err("Debian backing root identity changed".into())}
 Ok(())
}
#[cfg(target_os="linux")]
fn exact_backing_path(logical:&std::path::Path,backing:&std::path::Path,dev:u64,ino:u64)->Result<std::path::PathBuf,String>{
 use std::{fs,path::PathBuf,os::unix::fs::MetadataExt};
 // Default PRoot rootfs plus its established Termux /tmp bind only. No
 // directory scanning, fallback to arbitrary filesystem root or symlink.
 let mut candidates=vec![backing.join(logical.strip_prefix("/").map_err(|_|"Logical root refused")?)];
 if let Ok(suffix)=logical.strip_prefix("/tmp"){candidates.push(PathBuf::from("/data/data/com.termux/files/usr/tmp").join(suffix));}
 candidates.dedup();
 let mut found=None;
 for p in candidates{if let Ok(m)=fs::symlink_metadata(&p){if m.is_dir()&&m.dev()==dev&&m.ino()==ino&&p.canonicalize().ok().as_deref()==Some(p.as_path()){if found.is_some(){return Err("Ambiguous native backing path for enrolled root".into())}found=Some(p)}}}
 found.ok_or("No exact native backing path matches enrolled root identity".into())
}
#[cfg(target_os="linux")]
fn fixture_location(a:&[String])->Result<(),String>{
 use eclipse_bridge_rust_experiment::production_review::{LocalReviewRoutes,RootPolicy};
 use std::{fs,path::Path,os::unix::fs::MetadataExt};
 if a.len()!=4{return Err("fixture-location ROUTES CANDIDATE_ROOTS BACKING_ROOT".into())}
 let _routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Routes unavailable")?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Candidate roots unavailable")?;
 let backing=Path::new(&a[3]);verify_debian_backing_root(backing)?;
 let(path,dev,ino,_)=roots.owner_scope_root_metadata("fixture-root").map_err(|_|"Enrolled harmless fixture root unavailable")?;
 let physical=exact_backing_path(&path,backing,dev,ino).map_err(|_|"Native fixture identity differs")?;
 println!("{}",serde_json::json!({"alias":"fixture-root","physical":physical,"dev":dev,"ino":ino,"staging_dir":"eclipse-native-fixture"}));Ok(())
}
#[cfg(all(target_os="linux",test))]
mod backing_tests{
 use super::*;use std::{fs,os::unix::{fs::{DirBuilderExt,MetadataExt,symlink}},path::Path};
 #[test]fn exact_dual_debian_layout_rejects_ambiguity_and_wrong_identity(){
  let mut nonce=[0u8;12];getrandom::getrandom(&mut nonce).unwrap();let p=std::env::temp_dir().canonicalize().unwrap().join(format!("backing-layout-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()));
  fs::DirBuilder::new().mode(0o700).create(&p).unwrap();struct Clean(std::path::PathBuf);impl Drop for Clean{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _clean=Clean(p.clone());
  let legacy=p.join("installed-rootfs/debian");let current=p.join("containers/debian/rootfs");fs::create_dir_all(&current).unwrap();fs::create_dir_all(legacy.parent().unwrap()).unwrap();
  assert!(verify_backing_layout(&current,&current,[&legacy,&current]).is_ok());
  assert!(verify_backing_layout(&legacy,&current,[&legacy,&current]).is_err());
  assert!(verify_backing_layout(&p,&current,[&legacy,&current]).is_err());
  assert!(verify_backing_layout(&current,&p,[&legacy,&current]).is_err());
  fs::create_dir(&legacy).unwrap();assert!(verify_backing_layout(&current,&current,[&legacy,&current]).is_err());
  fs::remove_dir(&legacy).unwrap();symlink(&current,&legacy).unwrap();assert!(verify_backing_layout(&current,&current,[&legacy,&current]).is_err());
  fs::remove_file(&legacy).unwrap();fs::remove_dir(&current).unwrap();fs::create_dir(&legacy).unwrap();assert!(verify_backing_layout(&legacy,&legacy,[&legacy,&current]).is_ok());
 }
 #[test]fn exact_native_backing_requires_canonical_same_inode(){
  let mut nonce=[0u8;12];getrandom::getrandom(&mut nonce).unwrap();let p=std::env::temp_dir().canonicalize().unwrap().join(format!("backing-plan-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>()));
  fs::DirBuilder::new().mode(0o700).create(&p).unwrap();struct Clean(std::path::PathBuf);impl Drop for Clean{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _clean=Clean(p.clone());
  fs::create_dir_all(p.join("root/project")).unwrap();let target=p.join("root/project");let m=fs::metadata(&target).unwrap();
  assert_eq!(exact_backing_path(Path::new("/root/project"),&p,m.dev(),m.ino()).unwrap(),target);
  assert!(exact_backing_path(Path::new("/root/project"),&p,m.dev(),m.ino()+1).is_err());
  symlink(&target,p.join("root/other")).unwrap();assert!(exact_backing_path(Path::new("/root/other"),&p,m.dev(),m.ino()).is_err());
 }
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
