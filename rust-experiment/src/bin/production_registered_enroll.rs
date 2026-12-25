//! Owner-local registry enrollment and synthetic Git version template.
//! Does not run a recipe, read Docs, alter roots, or edit existing registry.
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
 let a:Vec<String>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("production_registered_enroll enroll ROUTES ROOT_POLICY PROFILE_PARENT PRIVATE_INPUT\nproduction_registered_enroll git-version ROUTES ROOT_POLICY PROFILE_PARENT APPROVED_ROOT_ALIAS\nproduction_registered_enroll preflight ROUTES ROOT_POLICY PROFILE_PARENT\nNo existing registry or root policy is modified.");return Ok(())}
 let preflight=a.first().map(String::as_str)==Some("preflight");
 if (preflight&&a.len()!=4)||(!preflight&&(a.len()!=5||!matches!(a[0].as_str(),"enroll"|"git-version"))){return Err("Use --help. Explicit local config required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Production routes refused: {e:?}"))?;
 let policy=RootPolicy::load_private(Path::new(&a[2])).map_err(|e|format!("Production roots refused: {e:?}"))?;
 let parent=Path::new(&a[3]);let m=fs::symlink_metadata(parent).map_err(|_|"Private profile parent missing")?;
 if !parent.is_absolute()||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700||parent.canonicalize().map_err(|_|"Private profile path refused")?!=parent{return Err("Private profile parent refused".into())}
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
