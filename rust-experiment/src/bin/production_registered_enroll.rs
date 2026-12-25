//! Owner-local registry enrollment and synthetic Git version template.
//! Does not run a recipe, read Docs, alter roots, or edit existing registry.
#[cfg(target_os="linux")]
fn coldwatch_recipes()->[(&'static str,Vec<&'static str>,u64);3]{[("coldwatch-git-head",vec!["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"],5u64),("coldwatch-git-status",vec!["--no-optional-locks","--no-pager","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"],10),("coldwatch-spatial-tracked-files",vec!["--no-optional-locks","--no-pager","ls-files","--","webapp/coldwatch/spatial"],5)]}
#[cfg(target_os="linux")]
fn remaining_candidate_hours(now:u64,expires:u64,old_rules:usize)->Option<u64>{
 let hours=expires.saturating_sub(now)/3600;
 if (1..=168).contains(&hours)&&old_rules<=13{Some(hours)}else{None}
}
#[cfg(all(target_os="linux",test))]
mod candidate_tests{
 use super::*;
 #[test]fn exact_metadata_recipes_only(){
  let recipes=coldwatch_recipes();
  assert_eq!(recipes[0],("coldwatch-git-head",vec!["--no-optional-locks","--no-pager","rev-parse","--verify","HEAD"],5));
  assert_eq!(recipes[1].0,"coldwatch-git-status");assert!(recipes[1].1.contains(&"--ignore-submodules=all"));assert!(recipes[1].1.contains(&"core.fsmonitor=false"));assert!(recipes[1].1.contains(&"--untracked-files=no"));
  assert_eq!(recipes[2],("coldwatch-spatial-tracked-files",vec!["--no-optional-locks","--no-pager","ls-files","--","webapp/coldwatch/spatial"],5));
 }
 #[test]fn old_expiry_and_capacity_are_not_extended(){
  assert_eq!(remaining_candidate_hours(1000,8500,2),Some(2));
  assert_eq!(remaining_candidate_hours(1000,4599,2),None);
  assert_eq!(remaining_candidate_hours(1000,8200,14),None);
  assert_eq!(remaining_candidate_hours(2000,1000,2),None);
 }
}
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{installed_recipes::{RegisteredRegistry,OwnerRecipe},production_review::{LocalReviewRoutes,RootPolicy},runtime_profile::ProfileRunner,protocol::Protocol};
 use std::{env,fs::{self,OpenOptions,File},io::{Write,IsTerminal},os::unix::fs::{DirBuilderExt,OpenOptionsExt,MetadataExt},path::Path,process::{Command,Stdio},time::{Instant,Duration}};
 use serde_json::json;
 fn write(path:&Path,v:&serde_json::Value)->Result<(),String>{
   let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"Private enrollment file unavailable")?;
   f.write_all(&serde_json::to_vec(v).map_err(|_|"Enrollment encoding")?).and_then(|_|f.sync_all()).map_err(|_|"Enrollment file write failed".into())
 }
 fn clipboard(text:&str){let helper=Path::new("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
   if helper.is_file(){if let Ok(mut child)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){
    if let Some(mut input)=child.stdin.take(){let _=input.write_all(text.as_bytes());}
    let deadline=Instant::now()+Duration::from_secs(2);loop{match child.try_wait(){Ok(Some(_))=>break,Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(40)),_=>{let _=child.kill();let _=child.wait();break}}}
   }}
 }

 // Prepare a candidate only; the active root policy, queue and registry remain
 // untouched. A separate reviewed queue-generation migration must activate it.
 // Nonactive successor draft from the two real tablet checkouts. Existing
 // enrolled runtime must already contain reviewed Git AND Node; no alias
 // addition or profile replacement is performed here.
 fn stage_coldwatch_successor(routes:&LocalReviewRoutes,old_policy:&RootPolicy,root_file:&Path,profile_parent:&Path,stage:&Path,commit:&str,guard_artifact:&Path,guard_hash:&str,refresh_profile:bool)->Result<(),String>{
  use eclipse_bridge_rust_experiment::{checkpoint_guard::{CheckpointManifest,FixedTask},installed_recipes::{COLDWATCH_SUCCESSOR_IDS,coldwatch_successor_recipe,RegisteredRule},tunnel_discovery_state};
  use serde_json::Value;use std::collections::BTreeSet;
  let read=|p:&Path|->Result<Value,String>{let raw=tunnel_discovery_state::read_private(p,128*1024).map_err(|_|"Private input unavailable")?;serde_json::from_slice(&raw).map_err(|_|"Private input JSON refused".into())};
  let mode=fs::symlink_metadata(stage).map_err(|_|"Independent owner-private empty stage required")?;
  if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Stage unavailable")?!=stage||!mode.is_dir()||mode.uid()!=unsafe{libc::geteuid()}||mode.mode()&0o777!=0o700||stage.starts_with(profile_parent)||profile_parent.starts_with(stage)||fs::read_dir(stage).map_err(|_|"Stage unavailable")?.next().is_some(){return Err("Successor requires independent empty owner-private stage".into())}
  let pairs=[("coldwatch-capture",Path::new("/root/projects/cw-vendor-action-diagnostics-20261223")),("coldwatch-spatial",Path::new("/root/projects/cw-stocked-spatial-source-20261224"))];
  for (_,root) in pairs{
   if stage.starts_with(root)||root.starts_with(stage){return Err("Stage must not overlap checkout".into())}
   let m=fs::symlink_metadata(root).map_err(|_|"Actual Coldwatch checkout unavailable")?;
   if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o022!=0||root.canonicalize().map_err(|_|"Checkout canonical identity refused")?!=root{return Err("Require canonical owner checkout".into())}
   let git=root.join(".git");let gm=fs::symlink_metadata(&git).map_err(|_|"Actual Git metadata unavailable")?;
   if root==pairs[0].1{
    if !gm.is_dir()||gm.uid()!=unsafe{libc::geteuid()}||gm.mode()&0o022!=0||git.canonicalize().map_err(|_|"Capture Git metadata refused")?!=git{return Err("Capture requires ordinary canonical owner Git checkout".into())}
    for p in [git.join("commondir"),git.join("objects/info/alternates")]{match fs::symlink_metadata(p){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),_=>return Err("External capture Git object storage refused".into())}}
   }else if !gm.is_file()||gm.uid()!=unsafe{libc::geteuid()}||gm.mode()&0o022!=0{return Err("Exact spatial linked Git pointer unavailable".into())}
   // The fixed linked spatial metadata root, pointer/backpointer, commit,
   // config/index and no alternates are independently captured below.
  }
  let prior_path=profile_parent.join("registered-recipes.json");
  let prior=RegisteredRegistry::load(&prior_path,routes,old_policy).map_err(|e|format!("Existing registry refused: {e:?}"))?;
  let previous=read(&prior_path)?;let mut rules=previous["rules"].as_array().ok_or("Prior rules unavailable")?.clone();
  let expires=previous["expires_at"].as_u64().ok_or("Prior expiry unavailable")?;
  let now=eclipse_bridge_rust_experiment::runtime_profile::unix_now().map_err(|_|"Local clock unavailable")?;
  if expires<=now.saturating_add(600)||rules.len()+COLDWATCH_SUCCESSOR_IDS.len()>16{return Err("Existing authority near expiry or registry capacity insufficient; no scope extension".into())}
  let mut mapping=std::collections::BTreeMap::<String,String>::new();
  let mut refresh_receipt=None;
  let fresh_parent=stage.join("rust-production-profiles-generation");
  let active_parent=if refresh_profile{
   use sha2::{Digest,Sha256};
   if !std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){return Err("Owner local terminal required for profile refresh".into())}
   let lanes=[("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)];
   let prepare=||->Result<Vec<_>,String>{
    let mut profiles=Vec::new();
    for (name,p) in lanes{
     let old=profile_parent.join(format!("rust-runtime-{name}"));
     let (profile,report)=eclipse_bridge_rust_experiment::runtime_profile::RuntimeProfile::prepare_exact_gemini_refresh(&old,routes.doc_for(p)).map_err(|e|format!("Exact {name} same-tool profile refresh refused: {e:?}"))?;
     profiles.push((name,p,profile,report));
    }
    Ok(profiles)
   };
   let profiles=prepare()?;
   let reports=profiles.iter().map(|(name,_,_,r)|json!({"provider":name,"review":r})).collect::<Vec<_>>();
   if reports.iter().all(|r|r["review"]["prior_profile_digest"]==r["review"]["candidate_profile_digest"]){return Err("No profile identity drift; use ordinary successor stage".into())}
   let report=json!({"schema_version":1,"prior_parent":profile_parent,"candidate_parent":fresh_parent,"profiles":reports,"prior_root_policy":old_policy.digest(),"prior_registry":prior.digest(),"expiry_unchanged":expires,"old_grants_reused":false,"candidate_only":true});
   let bytes=serde_json::to_vec(&report).map_err(|_|"Profile review encoding refused")?;
   let approval=format!("{:x}",Sha256::digest(&bytes));
   println!("Owner local profile refresh preview only. All original paths and tool aliases retained; only observed Gemini executable and first PATH timestamps may differ. Exact changed executable hash and identity below. Fresh empty profile journals; previous grants, receipts and original profiles retained. This review does not permit execution or expand scope.\n{}\nType exactly REFRESH PROFILE {approval}",serde_json::to_string_pretty(&report).map_err(|_|"Profile review display refused")?);
   std::io::stdout().flush().map_err(|_|"Profile review prompt refused")?;
   let mut input=String::new();std::io::stdin().read_line(&mut input).map_err(|_|"Profile review input refused")?;
   if input.trim_end_matches(['\r','\n'])!=format!("REFRESH PROFILE {approval}"){return Err("Owner profile refresh cancelled; no changes".into())}
   let profiles2=prepare()?;
   let reports2=profiles2.iter().map(|(name,_,_,r)|json!({"provider":name,"review":r})).collect::<Vec<_>>();
   if reports2!=reports{return Err("Exact profile review changed after owner consent".into())}
   // Old registry and policy remain immutable; stage fresh profiles under a distinct parent.
   fs::DirBuilder::new().mode(0o700).create(&fresh_parent).map_err(|_|"Fresh profile parent create refused")?;
   for (name,p,fresh,review) in profiles2{
    let old=review["prior_profile_digest"].as_str().ok_or("Old profile digest refused")?.to_owned();
    let new=review["candidate_profile_digest"].as_str().ok_or("New profile digest refused")?.to_owned();
    if mapping.insert(old.clone(),new.clone()).is_some_and(|v|v!=new){return Err("Inconsistent provider profile digest mapping".into())}
    let created=ProfileRunner::create(&fresh_parent.join(format!("rust-runtime-{name}")),routes.doc_for(p),fresh).map_err(|e|format!("Fresh {name} profile creation refused: {e:?}"))?;
    if created.profile_digest()!=new{return Err("Fresh profile digest readback mismatch".into())}
    created.verify_reviewed_tool_hash("git").map_err(|e|format!("Fresh Git pin refused: {e:?}"))?;
    if name=="chatgpt"{created.verify_reviewed_tool_hash("node").map_err(|e|format!("Fresh Node pin refused: {e:?}"))?;}
   }
   let receipt=json!({"review":report,"review_sha256":approval,"profile_digest_map":mapping});
   write(&stage.join("profile-refresh-review.json"),&receipt)?;
   refresh_receipt=Some(receipt);
   &fresh_parent
  }else{profile_parent};
  let runner=ProfileRunner::open_existing(&active_parent.join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt)).map_err(|e|format!("Existing profile refused: {e:?}"))?;
  runner.verify_reviewed_tool_hash("git").map_err(|e|format!("Reviewed existing Git unavailable: {e:?}"))?;
  runner.verify_reviewed_tool_hash("node").map_err(|e|format!("Reviewed existing Node unavailable: {e:?}; requires separate explicit owner profile generation, never replace old profile"))?;
  let digest=runner.profile_digest().to_owned();drop(runner);
  let manifest=CheckpointManifest::capture(pairs[1].1,commit,&digest,guard_artifact,guard_hash,BTreeSet::from([FixedTask::UnitTests,FixedTask::ModelTests,FixedTask::ViteBundle,FixedTask::GitHead,FixedTask::GitStatus,FixedTask::GitFiles]))?;
  let manifest_digest=manifest.digest()?;
  let manifest_file=stage.join("spatial-checkpoint.json");let lock_file=stage.join("spatial-checkpoint.lock");
  let mut roots_json=read(root_file)?;let roots=roots_json["roots"].as_array_mut().ok_or("Old roots unavailable")?;
  if refresh_profile{
   for root in roots.iter_mut(){
    let digests=root["profile_digests"].as_array_mut().ok_or("Old root profile mapping unavailable")?;
    for digest in digests.iter_mut(){if let Some(new)=mapping.get(digest.as_str().ok_or("Old root profile digest refused")?){*digest=json!(new)}}
    let unique=digests.iter().filter_map(Value::as_str).collect::<BTreeSet<_>>();
    if unique.len()!=digests.len(){return Err("Fresh root profile digests collide".into())}
   }
   for rule in rules.iter_mut(){
    let provider=rule["provider"].as_str().ok_or("Prior provider refused")?.to_owned();
    if !matches!(provider.as_str(),"chatgpt"|"gemini")||rule["recipe_id"]!="registered-git-version"{return Err("Profile refresh only maps exact prior registered Git-version rules".into())}
    let old=rule["profile_digest"].as_str().ok_or("Prior recipe profile refused")?;
    let new=mapping.get(old).ok_or("No reviewed fresh profile for legacy recipe")?;
    if old==new{continue}
    let prior_file=Path::new(rule["recipe_file"].as_str().ok_or("Prior recipe source refused")?);
    let original=OwnerRecipe::load_private(prior_file).map_err(|_|"Original recipe pin refused")?;
    if rule["recipe_digest"]!=original.digest(){return Err("Original recipe digest differs".into())}
    let mut recipe=read(prior_file)?;
    if recipe["schema_version"]!=1||recipe["recipe_id"]!="registered-git-version"||recipe["profile_digest"]!=old||recipe["tool"]!="git"||recipe["argv"]!=json!(["--version"])||recipe["cwd"]!="."||recipe["timeout_seconds"]!=5{return Err("Original retained Git-version shape differs".into())}
    recipe["profile_digest"]=json!(new);
    let path=stage.join(format!("retained-{provider}-git-version.json"));write(&path,&recipe)?;
    let exact=OwnerRecipe::load_private(&path).map_err(|_|"Fresh retained recipe refused")?;
    rule["profile_digest"]=json!(new);rule["recipe_digest"]=json!(exact.digest());rule["recipe_file"]=json!(path);
   }
  }
  for (alias,root) in pairs{if roots.iter().any(|r|r["alias"]==alias||r["path"]==root.to_str().unwrap_or("")){return Err("Candidate root conflicts with retained authority".into())}
   roots.push(json!({"alias":alias,"path":root,"virtual_root":root,"profile_digests":[digest]}));
  }
  for (p,b) in [(&manifest_file,manifest.canonical_bytes()?),(&lock_file,Vec::new())]{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Checkpoint private stage refused")?;f.write_all(&b).and_then(|_|f.sync_all()).map_err(|_|"Checkpoint write refused")?;}
  let root_candidate=stage.join("roots.candidate.json");write(&root_candidate,&roots_json)?;
  let candidate_policy=RootPolicy::load_private(&root_candidate).map_err(|e|format!("Candidate roots refused: {e:?}"))?;
  let mut added=Vec::new();
  for id in COLDWATCH_SUCCESSOR_IDS{
   if rules.iter().any(|r|r["provider"]=="chatgpt"&&r["recipe_id"]==id){return Err("Existing recipe ID conflict".into())}
   let (alias,tool,argv,cwd,timeout,task)=coldwatch_successor_recipe(id).ok_or("Unknown fixed recipe")?;
   let mut recipe=json!({"schema_version":if task.is_some(){2}else{1},"recipe_id":id,"profile_digest":digest,"tool":tool,"argv":argv,"cwd":cwd,"timeout_seconds":timeout});
   if let Some(t)=task{recipe["checkpoint"]=json!({"manifest_file":manifest_file,"manifest_sha256":manifest_digest,"lock_file":lock_file,"task":t});}
   let file=stage.join(format!("{id}.json"));write(&file,&recipe)?;
   let exact=OwnerRecipe::load_private(&file).map_err(|e|format!("Fixed recipe denied: {e:?}"))?;
   let rule=json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":exact.digest(),"recipe_file":file,"root_alias":alias,"profile_digest":digest,"standing":true});
   added.push(rule.clone());rules.push(rule);
  }
  #[derive(serde::Serialize)]struct Draft<'a>{schema_version:u32,route_digest:&'a str,root_policy_digest:&'a str,issued_at:u64,expires_at:u64,rules:Vec<RegisteredRule>}
  let registry_file=stage.join("registered-recipes.unapproved-candidate.json");
  let rules=rules.into_iter().map(serde_json::from_value).collect::<Result<Vec<RegisteredRule>,_>>().map_err(|_|"Candidate rules denied")?;
  let draft=Draft{schema_version:1,route_digest:routes.route_digest(),root_policy_digest:candidate_policy.digest(),issued_at:now,expires_at:expires,rules};
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&registry_file).map_err(|_|"Candidate registry creation denied")?;f.write_all(&serde_json::to_vec(&draft).map_err(|_|"Candidate registry encoding denied")?).and_then(|_|f.sync_all()).map_err(|_|"Candidate registry sync denied")?;
  let candidate=RegisteredRegistry::load(&registry_file,routes,&candidate_policy).map_err(|e|format!("Candidate registry denied: {e:?}"))?;
  if refresh_profile{prior.verify_coldwatch_successor_profile_refresh(&candidate,routes,old_policy,&candidate_policy).map_err(|e|format!("Exact profile-refresh fixed scope denied: {e:?}"))?;}else{prior.verify_coldwatch_successor(&candidate,routes,old_policy,&candidate_policy).map_err(|e|format!("Additive fixed scope denied: {e:?}"))?;}
  let summary=json!({"candidate_only":true,"prior_policy":old_policy.digest(),"candidate_policy":candidate_policy.digest(),"prior_registry":prior.digest(),"candidate_registry":candidate.digest(),"expiry_unchanged":expires,"added":added,"checkpoint":manifest.summary(),"checkpoint_digest":manifest_digest,"profile_refresh":refresh_receipt});
  write(&stage.join("candidate-review.json"),&summary)?;File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Stage sync denied")?;
  println!("COLDWATCH_SUCCESSOR_STAGED_ONLY\n{}",serde_json::to_string(&summary).map_err(|_|"Candidate report denied")?);
  Ok(())
 }
 fn prepare_coldwatch(routes:&LocalReviewRoutes,old_policy:&RootPolicy,root_file:&Path,profile_parent:&Path,stage:&Path,physical:&Path)->Result<(),String>{
  use serde_json::Value;use sha2::{Digest,Sha256};use eclipse_bridge_rust_experiment::tunnel_discovery_state;
  fn read(path:&Path,max:u64)->Result<Value,String>{let raw=tunnel_discovery_state::read_private(path,max).map_err(|_|"Private candidate input unavailable")?;serde_json::from_slice(&raw).map_err(|_|"Private candidate JSON refused".into())}
  let mode=fs::symlink_metadata(stage).map_err(|_|"Create an empty private staging directory first")?;
  if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Stage path unavailable")?!=stage||!mode.is_dir()||mode.uid()!=unsafe{libc::geteuid()}||mode.mode()&0o777!=0o700||stage.starts_with(profile_parent)||profile_parent.starts_with(stage)||fs::read_dir(stage).map_err(|_|"Stage unavailable")?.next().is_some(){return Err("Expected independent empty owner-private staging directory".into())}
  let root=fs::symlink_metadata(physical).map_err(|_|"Coldwatch clone unavailable")?;
  if physical!=Path::new("/root/projects/Freezer-Monitor")||physical.canonicalize().map_err(|_|"Coldwatch path unavailable")?!=physical||!root.is_dir()||root.uid()!=unsafe{libc::geteuid()}||root.mode()&0o022!=0||stage.starts_with(physical)||physical.starts_with(stage){return Err("Coldwatch must be the exact canonical owner-reviewed clone; no aliases or broader path".into())}
  let git=physical.join(".git");let gm=fs::symlink_metadata(&git).map_err(|_|"Coldwatch Git repository unavailable")?;
  if !gm.is_dir()||gm.uid()!=unsafe{libc::geteuid()}||gm.mode()&0o022!=0||git.canonicalize().map_err(|_|"Git metadata unavailable")?!=git{return Err("Require ordinary canonical owner Git metadata; linked worktrees are not enrolled by this helper".into())}
  for p in [git.join("commondir"),git.join("objects/info/alternates")]{match fs::symlink_metadata(p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>return Err("External Git object/worktree storage needs separate owner review".into())}}
  let current=profile_parent.join("registered-recipes.json");
  let registry=RegisteredRegistry::load(&current,routes,old_policy).map_err(|e|format!("Existing registry refused: {e:?}"))?;
  let previous=read(&current,128*1024)?;
  let mut rules=previous["rules"].as_array().ok_or("Existing rules missing")?.clone();
  let expires=previous["expires_at"].as_u64().ok_or("Existing expiry missing")?;
  let now=eclipse_bridge_rust_experiment::runtime_profile::unix_now().map_err(|_|"Local clock unavailable")?;
  // Preserve the old expiration horizon: no implicit extension of old rights.
  let hours=remaining_candidate_hours(now,expires,rules.len()).ok_or("Existing authorization near expiry or insufficient capacity; separate owner review needed")?;
  let runner=ProfileRunner::open_existing(&profile_parent.join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt)).map_err(|e|format!("Existing ChatGPT profile refused: {e:?}"))?;
  runner.verify_reviewed_tool_hash("git").map_err(|e|format!("Reviewed Git unavailable: {e:?}"))?;
  let digest=runner.profile_digest().to_owned();
  let mut root_input=read(root_file,128*1024)?;
  let roots=root_input.get_mut("roots").and_then(Value::as_array_mut).ok_or("Existing root input missing")?;
  if roots.iter().any(|v|v["alias"]=="coldwatch"||v["path"]==physical.to_str().unwrap_or("")){return Err("Coldwatch is already enrolled or conflicts; no changes".into())}
  roots.push(json!({"alias":"coldwatch","path":physical,"virtual_root":"/root/projects/Freezer-Monitor","profile_digests":[digest.clone()]}));
  let proposed=stage.join("roots.candidate.json");write(&proposed,&root_input)?;
  let policy=RootPolicy::load_private(&proposed).map_err(|e|format!("Additive candidate policy refused: {e:?}"))?;
  let old_roots=old_policy.direct_transport_roots().map_err(|e|format!("Old root verification refused: {e:?}"))?;
  let new_roots=policy.direct_transport_roots().map_err(|e|format!("Candidate root verification refused: {e:?}"))?;
  if new_roots.len()!=old_roots.len()+1||!old_roots.iter().all(|x|new_roots.contains(x))||!new_roots.contains(&("coldwatch".into(),vec![digest.clone()])){return Err("Candidate is not additive".into())}
  let recipes=coldwatch_recipes();
  let mut added=Vec::new();
  for (id,argv,timeout) in recipes{
   if rules.iter().any(|r|r["provider"]=="chatgpt"&&r["recipe_id"]==id){return Err("Conflicting existing recipe ID".into())}
   let file=stage.join(format!("{id}.json"));
   write(&file,&json!({"schema_version":1,"recipe_id":id,"profile_digest":digest,"tool":"git","argv":argv,"cwd":".","timeout_seconds":timeout}))?;
   let recipe=OwnerRecipe::load_private(&file).map_err(|e|format!("Candidate recipe refused: {e:?}"))?;
   let rule=json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":recipe.digest(),"recipe_file":file,"root_alias":"coldwatch","profile_digest":digest,"standing":true});
   rules.push(rule.clone());added.push(rule);
  }
  let input=stage.join("registry.candidate-input.json");write(&input,&json!({"schema_version":1,"duration_hours":hours,"rules":rules}))?;
  // Content-addressed draft: not activation or consent.
  let summary=json!({"schema_version":1,"candidate_only":true,"previous_policy_digest":old_policy.digest(),"candidate_policy_digest":policy.digest(),"previous_registry_digest":registry.digest(),"previous_registry_expiry":expires,"registry_duration_hours_max_at_preparation":hours,"added_root":"coldwatch","added_recipes":added,"candidate_review_file":input,"candidate_root_file":proposed});
  write(&stage.join("candidate-review.json"),&summary)?;
  File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Candidate sync refused")?;
  let bytes=serde_json::to_vec(&summary).map_err(|_|"Candidate report encoding refused")?;
  println!("COLDWATCH_SCOPE_CANDIDATE_PREPARED {}\nOriginal worker, policy, registry and receipts untouched. Candidate is not enrolled or executable. Separate owner review and versioned approval-queue migration required.",format!("{:x}",Sha256::digest(&bytes)));
  Ok(())
 }

 // Owner review writes an enrolled-form candidate only to the independent
 // draft directory. The running worker continues using its original registry.
 fn review_coldwatch_candidate(routes:&LocalReviewRoutes,old_policy:&RootPolicy,root_file:&Path,profile_parent:&Path,stage:&Path,owner_review:bool)->Result<(),String>{
  use serde_json::Value;use eclipse_bridge_rust_experiment::tunnel_discovery_state;
  fn read(path:&Path,max:u64)->Result<Value,String>{let raw=tunnel_discovery_state::read_private(path,max).map_err(|_|"Private candidate input unavailable")?;serde_json::from_slice(&raw).map_err(|_|"Private candidate JSON refused".into())}
  if owner_review&&(!std::io::stdin().is_terminal()||!std::io::stdout().is_terminal()){return Err("Owner local terminal required".into())}
  let sm=fs::symlink_metadata(stage).map_err(|_|"Candidate directory missing")?;
  if !stage.is_absolute()||stage.canonicalize().map_err(|_|"Candidate directory unavailable")?!=stage||!sm.is_dir()||sm.uid()!=unsafe{libc::geteuid()}||sm.mode()&0o777!=0o700||stage.starts_with(profile_parent)||profile_parent.starts_with(stage){return Err("Candidate directory refused".into())}
  let physical=Path::new("/root/projects/Freezer-Monitor");
  if stage.starts_with(physical)||physical.starts_with(stage){return Err("Candidate stage must be outside project".into())}
  let git=physical.join(".git");let gm=fs::symlink_metadata(&git).map_err(|_|"Coldwatch Git repository unavailable")?;
  if !gm.is_dir()||gm.uid()!=unsafe{libc::geteuid()}||gm.mode()&0o022!=0||git.canonicalize().map_err(|_|"Git metadata unavailable")?!=git{return Err("Canonical Git metadata changed".into())}
  for p in [git.join("commondir"),git.join("objects/info/alternates")]{match fs::symlink_metadata(p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>return Err("External Git storage needs separate owner review".into())}}
  let prior_path=profile_parent.join("registered-recipes.json");let prior=RegisteredRegistry::load(&prior_path,routes,old_policy).map_err(|e|format!("Live registry verification refused: {e:?}"))?;
  let prior_json=read(&prior_path,128*1024)?;let expires=prior_json["expires_at"].as_u64().ok_or("Prior registry expiry missing")?;
  let draft=read(&stage.join("candidate-review.json"),128*1024)?;
  if draft["candidate_only"]!=true||draft["previous_policy_digest"]!=old_policy.digest()||draft["previous_registry_digest"]!=prior.digest()||draft["previous_registry_expiry"].as_u64()!=Some(expires){return Err("Draft no longer matches live authority; prepare again".into())}
  let runner=ProfileRunner::open_existing(&profile_parent.join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt)).map_err(|e|format!("Existing ChatGPT profile refused: {e:?}"))?;
  runner.verify_reviewed_tool_hash("git").map_err(|e|format!("Reviewed Git unavailable: {e:?}"))?;
  let digest=runner.profile_digest().to_owned();drop(runner);
  let new_policy_path=stage.join("roots.candidate.json");
  let mut expected_roots=read(root_file,128*1024)?;
  expected_roots["roots"].as_array_mut().ok_or("Prior root array unavailable")?.push(json!({"alias":"coldwatch","path":"/root/projects/Freezer-Monitor","virtual_root":"/root/projects/Freezer-Monitor","profile_digests":[digest.clone()]}));
  if read(&new_policy_path,128*1024)?!=expected_roots{return Err("Candidate roots do not match exact additive proposal".into())}
  let new_policy=RootPolicy::load_private(&new_policy_path).map_err(|e|format!("Candidate root policy refused: {e:?}"))?;
  if draft["candidate_policy_digest"]!=new_policy.digest(){return Err("Candidate root proof changed".into())}
  // Old and new roots must retain approved physical identity.
  let old_roots=old_policy.direct_transport_roots().map_err(|e|format!("Old root verification refused: {e:?}"))?;
  let new_roots=new_policy.direct_transport_roots().map_err(|e|format!("Candidate root verification refused: {e:?}"))?;
  if new_roots.len()!=old_roots.len()+1||!old_roots.iter().all(|x|new_roots.contains(x)){return Err("Root policy is not strictly additive".into())}
  let mut expected=prior_json["rules"].as_array().ok_or("Prior rules unavailable")?.clone();
  let prior_count=expected.len();
  for (id,argv,timeout) in coldwatch_recipes(){
   let file=stage.join(format!("{id}.json"));
   let want=json!({"schema_version":1,"recipe_id":id,"profile_digest":digest,"tool":"git","argv":argv,"cwd":".","timeout_seconds":timeout});
   if read(&file,128*1024)?!=want{return Err("Candidate recipe contents changed".into())}
   let recipe=OwnerRecipe::load_private(&file).map_err(|e|format!("Candidate recipe refused: {e:?}"))?;
   expected.push(json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":recipe.digest(),"recipe_file":file,"root_alias":"coldwatch","profile_digest":digest,"standing":true}));
  }
  let draft_input=read(&stage.join("registry.candidate-input.json"),128*1024)?;
  if draft_input["rules"]!=json!(expected){return Err("Candidate rule set changed".into())}
  let now=eclipse_bridge_rust_experiment::runtime_profile::unix_now().map_err(|_|"Local clock unavailable")?;

  if !owner_review{
   // A canonical, private draft is needed for exact migration preflight and
   // one final owner review. It is deliberately not at the active registry
   // path, no launcher/consent marker is written, and no action can execute.
   #[derive(serde::Serialize)]
   struct CanonicalDraft<'a>{schema_version:u32,route_digest:&'a str,root_policy_digest:&'a str,issued_at:u64,expires_at:u64,rules:Vec<eclipse_bridge_rust_experiment::installed_recipes::RegisteredRule>}
   if expires<=now.saturating_add(120)||expires.saturating_sub(now)>7*86400||expected.len()>16{return Err("Prior scope expiry/capacity unavailable".into())}
   let rules=expected.iter().cloned().map(serde_json::from_value).collect::<Result<Vec<_>,_>>().map_err(|_|"Candidate rule encoding refused")?;
   let wire=CanonicalDraft{schema_version:1,route_digest:routes.route_digest(),root_policy_digest:new_policy.digest(),issued_at:now,expires_at:expires,rules};
   let bytes=serde_json::to_vec(&wire).map_err(|_|"Canonical candidate encoding refused")?;
   let candidate=stage.join("registered-recipes.unapproved-candidate.json");
   let mut out=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&candidate).map_err(|_|"Prior candidate retained; no overwrite")?;
   out.write_all(&bytes).and_then(|_|out.sync_all()).map_err(|_|"Canonical candidate write refused")?;drop(out);
   let check=RegisteredRegistry::load(&candidate,routes,&new_policy).map_err(|e|format!("Canonical candidate readback refused: {e:?}"))?;
   if tunnel_discovery_state::read_private(&candidate,128*1024).map_err(|_|"Canonical draft reread refused")?!=bytes{return Err("Canonical candidate changed".into())}
   File::open(stage).and_then(|f|f.sync_all()).map_err(|_|"Canonical candidate sync refused")?;
   println!("COLDWATCH_SCOPE_UNAPPROVED_PREVIEW {}\nStaged only, exact previous expiry preserved. Owner activation approval still required.",check.digest());return Ok(())
  }
  // Hold an extra 120s margin for local validation before the enrollment
  // function takes its trusted issuance timestamp; never extend old grants.
  let hours=remaining_candidate_hours(now.saturating_add(120),expires,prior_count).ok_or("Remaining prior authorization too short")?;
  let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"Local nonce unavailable")?;
  let name=nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
  let review_input=stage.join(format!("registry.review-input-{name}.json"));
  let candidate=stage.join("registered-recipes.candidate.json");
  if fs::symlink_metadata(&candidate).is_ok(){return Err("Staged registry exists; do not overwrite a prior owner review".into())}
  write(&review_input,&json!({"schema_version":1,"duration_hours":hours,"rules":expected}))?;
  println!("This is a private staged registry only. Approval below does not enable jobs or change the live worker. Git commands inspect a trusted repository; this is not filesystem sandboxing.");
  RegisteredRegistry::enroll(&review_input,&candidate,routes,&new_policy,profile_parent).map_err(|e|format!("Staged registry review refused: {e:?}"))?;
  let enrolled=RegisteredRegistry::load(&candidate,routes,&new_policy).map_err(|e|format!("Staged registry readback refused: {e:?}"))?;
  let enrolled_json=read(&candidate,128*1024)?;
  if enrolled_json["expires_at"].as_u64().is_none_or(|t|t>expires)||enrolled_json["rules"]!=json!(expected){return Err("Candidate expiry or rules differ; do not activate".into())}
  let report=format!("COLDWATCH_SCOPE_CANDIDATE_REVIEWED {}\nStaged only. Original worker, root policy, registry and receipts unchanged. Queue migration and live validation still required.",enrolled.digest());
  println!("{report}");clipboard(&report);Ok(())
 }
 let a:Vec<String>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_enroll enroll ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_INPUT\nproduction_registered_enroll git-version ROUTES ROOT_POLICY PROFILE_PARENT APPROVED_ROOT_ALIAS\nproduction_registered_enroll preflight ROUTES ROOT_POLICY PROFILE_PARENT\nproduction_registered_enroll prepare-coldwatch ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_EMPTY_STAGE /root/projects/Freezer-Monitor\nproduction_registered_enroll review-coldwatch-candidate ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_STAGE\nproduction_registered_enroll stage-coldwatch-canonical ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_STAGE\nproduction_registered_enroll stage-coldwatch-successor ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_EMPTY_STAGE DECLARED_FULL_COMMIT GUARD_BINARY GUARD_SHA256\nproduction_registered_enroll stage-coldwatch-successor-profile-refresh SAME_ARGS (explicit owner-reviewed same-tool refresh, stale profile retained)\nNo existing registry or root policy is modified.");return Ok(())}
 let refresh_profile=a.first().map(String::as_str)==Some("stage-coldwatch-successor-profile-refresh");
 let successor=refresh_profile||a.first().map(String::as_str)==Some("stage-coldwatch-successor");
 let preflight=a.first().map(String::as_str)==Some("preflight");
 let prepare=a.first().map(String::as_str)==Some("prepare-coldwatch");
 let review_candidate=a.first().map(String::as_str)==Some("review-coldwatch-candidate");
 let stage_canonical=a.first().map(String::as_str)==Some("stage-coldwatch-canonical");
 if !((successor&&a.len()==8)||(preflight&&a.len()==4)||(prepare&&a.len()==6)||((review_candidate||stage_canonical)&&a.len()==5)||(!preflight&&!prepare&&!review_candidate&&!stage_canonical&&a.len()==5&&matches!(a[0].as_str(),"enroll"|"git-version"))){return Err("Use --help. Explicit local config required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Production routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[2])).map_err(|e|format!("Production roots refused: {e:?}"))?;
 let parent=Path::new(&a[3]);let m=fs::symlink_metadata(parent).map_err(|_|"Private profile parent missing")?;
 if !parent.is_absolute()||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700||parent.canonicalize().map_err(|_|"Private profile path refused")?!=parent{return Err("Private profile parent refused".into())}
 if successor{return stage_coldwatch_successor(&routes,&policy,Path::new(&a[2]),parent,Path::new(&a[4]),&a[5],Path::new(&a[6]),&a[7],refresh_profile)}
 if prepare{return prepare_coldwatch(&routes,&policy,Path::new(&a[2]),parent,Path::new(&a[4]),Path::new(&a[5]))}
 if review_candidate||stage_canonical{return review_coldwatch_candidate(&routes,&policy,Path::new(&a[2]),parent,Path::new(&a[4]),review_candidate)}
 let lanes=[("chatgpt",Protocol::Chatgpt),("gemini",Protocol::Gemini)];
 let mut profiles=Vec::new();
 for (name,p) in lanes{
   let runner=ProfileRunner::open_existing(&parent.join(format!("rust-runtime-{name}")),routes.doc_for(p)).map_err(|e|format!("Existing {name} profile refused: {e:?}"))?;
   let digest=runner.profile_digest().to_owned();
   let git=runner.verify_reviewed_tool_hash("git").is_ok();
   let roots=policy.recipe_profile_roots(&digest);
   profiles.push((name,digest,git,roots));
 }
 if preflight{
  for (name,_,git,roots) in profiles{println!("{name}: existing profile verified; reviewed Git = {git}; enrolled root aliases = {}",roots.join(", "));}
  println!("Production profile preflight passed. No execution or state change.");return Ok(())
 }
 if !std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){return Err("Owner local terminal required.".into())}
 let destination=parent.join("registered-recipes.json");
 if fs::symlink_metadata(&destination).is_ok(){
  if a[0]!="git-version"{return Err("Existing registered registry retained. Owner must explicitly revoke it before another enrollment.".into())}
  let registry=RegisteredRegistry::load(&destination,&routes,&policy).map_err(|e|format!("Existing registry retained but refused: {e:?}"))?;
  let templates=registry.existing_git_version_templates(&routes,&policy,parent,&a[4]).map_err(|e|format!("Existing registry retained; exact previous Git-version scope not verified: {e:?}"))?;
  let report=format!("REGISTERED_PRODUCTION_ENROLLED\n{}\n",serde_json::to_string(&templates).map_err(|_|"Report encoding")?);
  print!("{report}");clipboard(&report);return Ok(())
 }
 if a[0]=="enroll"{RegisteredRegistry::enroll(Path::new(&a[4]),&destination,&routes,&policy,parent).map_err(|e|format!("Enrollment refused: {e:?}"))?;return Ok(())}
 let root_alias=&a[4];
 if profiles.iter().any(|(_,_,git,roots)|!*git||!roots.contains(root_alias)){return Err("Git or exact chosen root is not enrolled for both providers. No authorization changed. Use preflight to see available root aliases.".into())}
 let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"Local nonce unavailable")?;
 let nonce=nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
 let dir=parent.join(format!("registered-git-enrollment-{nonce}"));
 fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|_|"Private recipe directory refused")?;
 let mut rules=Vec::new();let mut templates=Vec::new();
 for (name,digest,_,_) in profiles {
   let path=dir.join(format!("{name}-git-version.json"));
   write(&path,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}))?;
   let recipe=OwnerRecipe::load_private(&path).map_err(|e|format!("Prepared recipe refused: {e:?}"))?;
   rules.push(json!({"provider":name,"recipe_id":"registered-git-version","recipe_digest":recipe.digest(),"recipe_file":path,"root_alias":root_alias,"profile_digest":digest,"standing":true}));
   templates.push(json!({"provider":name,"request":{"id":format!("auto-registered-git-{name}-{}", &nonce[..12]),"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe.digest(),"device_requirement":"background"}}));
 }
 let input=dir.join("owner-input.json");write(&input,&json!({"schema_version":1,"duration_hours":24,"rules":rules}))?;
 File::open(&dir).and_then(|f|f.sync_all()).map_err(|_|"Private recipe directory sync")?;
 RegisteredRegistry::enroll(&input,&destination,&routes,&policy,parent).map_err(|e|format!("Enrollment refused: {e:?}"))?;
 let report=format!("REGISTERED_PRODUCTION_ENROLLED\n{}\n",serde_json::to_string(&templates).map_err(|_|"Report encoding")?);
 print!("{report}");clipboard(&report);
 Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
