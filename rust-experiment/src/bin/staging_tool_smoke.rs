//! Local fixed version/count rehearsal. No arbitrary argv or Docs/auth calls.
//! Only aggregate PASS/BLOCK/version/count JSON is printed.
#[cfg(target_os="linux")]
fn run()->Result<(),&'static str>{
    use eclipse_bridge_rust_experiment::tool_smoke::{self,SmokeManifest};
    use std::{env,fs::{self,OpenOptions},io::Read,os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
    let args:Vec<String>=env::args().skip(1).collect();
    if args.len()!=3||args[0]!="--approved-local-smoke"{
        return Err("usage: staging_tool_smoke --approved-local-smoke ABS_FRESH_ROOT ABS_OWNER_PRIVATE_REVIEW_MANIFEST")
    }
    let root=Path::new(&args[1]);let config=Path::new(&args[2]);
    if !config.is_absolute()||config.canonicalize().ok().as_deref()!=Some(config){return Err("manifest_path_refused")}
    let md=fs::symlink_metadata(config).map_err(|_|"manifest_unavailable")?;
    if !md.is_file()||md.uid()!=unsafe{libc::geteuid()}||md.mode()&0o777!=0o600||md.nlink()!=1||md.len()>32_000{return Err("manifest_must_be_private")}
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
        .open(config).map_err(|_|"manifest_unavailable")?;
    let current=file.metadata().map_err(|_|"manifest_unavailable")?;
    if !current.is_file()||current.uid()!=unsafe{libc::geteuid()}||current.mode()&0o777!=0o600||current.nlink()!=1||current.dev()!=md.dev()||current.ino()!=md.ino(){return Err("manifest_changed")}
    let mut bytes=Vec::new();file.take(32_001).read_to_end(&mut bytes).map_err(|_|"manifest_unavailable")?;
    if bytes.len()>32_000{return Err("manifest_too_large")}
    let manifest:SmokeManifest=serde_json::from_slice(&bytes).map_err(|_|"manifest_invalid")?;
    let report=tool_smoke::run(root,&manifest)?;
    println!("{}",serde_json::to_string(&report).map_err(|_|"report_unavailable")?);
    Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),&'static str>{Err("linux_only")}
fn main(){if let Err(message)=run(){eprintln!("staging_tool_smoke: {message}");std::process::exit(1)}}
