//! Prepare one exact profile from owner-reviewed existing paths; no installation,
//! no credential collection, no execution. Both lanes reuse the same files.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{production_review::LocalReviewRoutes,runtime_profile::{RuntimeProfile,ProfileRunner,ReviewedPath,ReviewedTool},protocol::Protocol};
 use serde::Deserialize;use std::{env,fs::{self,OpenOptions},io::Read,os::unix::fs::{MetadataExt,OpenOptionsExt,DirBuilderExt},path::{Path,PathBuf}};
 #[derive(Deserialize)]#[serde(deny_unknown_fields)]
 struct Input{schema_version:u32,id:String,paths:Vec<InputPath>,pythonpath:Vec<InputPath>,tools:Vec<InputTool>}
 #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct InputPath{path:PathBuf,canonical:PathBuf}
 #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct InputTool{alias:String,executable:InputPath}
 fn path(p:&InputPath)->ReviewedPath{ReviewedPath{path:p.path.clone(),canonical:p.canonical.clone()}}
 let a:Vec<_>=env::args().skip(1).collect();if a.as_slice()==["--help"]{println!("production_profile_prepare ROUTE_FILE REVIEWED_TOOL_CONFIG NEW_PROFILE_PARENT");return Ok(())}
 if a.len()!=3{return Err("Use --help.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[0])).map_err(|_|"Private routes denied")?;
 let f=Path::new(&a[1]);let m=fs::symlink_metadata(f).map_err(|_|"Reviewed config unavailable")?;
 if !f.is_absolute()||f.canonicalize().map_err(|_|"Config path")?!=f||!m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o600||m.nlink()!=1||m.len()>128*1024{return Err("Reviewed config denied".into())}
 let opened=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(f).map_err(|_|"Config read failed")?;
 let mm=opened.metadata().map_err(|_|"Config metadata")?;if (mm.dev(),mm.ino())!=(m.dev(),m.ino()){return Err("Reviewed config changed".into())}
 let mut raw=vec![];opened.take(128*1024+1).read_to_end(&mut raw).map_err(|_|"Config read failed")?;if raw.len()>128*1024{return Err("Config bound".into())}
 let input:Input=serde_json::from_slice(&raw).map_err(|_|"Reviewed config schema")?;if input.schema_version!=1{return Err("Reviewed config version".into())}
 let parent=PathBuf::from(&a[2]);if !parent.is_absolute()||!parent.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("rust-production-profiles-")){return Err("New private profile parent required".into())}
 let p=parent.parent().ok_or("Profile parent")?;if p.canonicalize().map_err(|_|"Profile parent")?!=p{return Err("Profile parent".into())}
 let paths:Vec<_>=input.paths.iter().map(path).collect();
 let py:Vec<_>=input.pythonpath.iter().map(path).collect();
 let tools:Vec<_>=input.tools.iter().map(|v|ReviewedTool{alias:v.alias.clone(),executable:path(&v.executable)}).collect();
 let profile=RuntimeProfile::review_local(&input.id,&paths,&py,None,&tools).map_err(|e|format!("Reviewed tools refused: {e:?}"))?;
 let digest=profile.digest().map_err(|_|"Profile digest")?;
 fs::DirBuilder::new().mode(0o700).create(&parent).map_err(|_|"New private profile parent required")?;
 ProfileRunner::create(&parent.join("rust-runtime-chatgpt"),routes.doc_for(Protocol::Chatgpt),profile.clone()).map_err(|_|"ChatGPT profile refused")?;
 ProfileRunner::create(&parent.join("rust-runtime-gemini"),routes.doc_for(Protocol::Gemini),profile).map_err(|_|"Gemini profile refused")?;
 println!("profile_digest={digest}\ntools={}",input.tools.len());Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
