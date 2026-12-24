//! Local-only proof CLI; guard released on exit, never sufficient for runtime
//! admission. Actual service embeds the same guard for its full lifetime.
use eclipse_bridge_rust_experiment::production_drain::{self,DrainGuard};
use std::{env,fs::OpenOptions,io::Write,os::unix::fs::OpenOptionsExt,path::Path};
fn run()->Result<(),&'static str>{
 let a:Vec<_>=env::args().skip(1).collect();
 match a.first().map(String::as_str){
  Some("capture") if a.len()==4=>{
   let w=a[1].parse().map_err(|_|"CAPTURE_SCOPE")?;let s=a[2].parse().map_err(|_|"CAPTURE_SCOPE")?;
   let c=production_drain::capture_production(w,s).map_err(|e|e.code())?;
   let p=Path::new(&a[3]);let parent=p.parent().ok_or("CAPTURE_SCOPE")?;
   use std::os::unix::fs::{MetadataExt,PermissionsExt};
   let m=parent.metadata().map_err(|_|"CAPTURE_SCOPE")?;
   if !p.is_absolute()||parent.canonicalize().map_err(|_|"CAPTURE_SCOPE")?!=parent||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.permissions().mode()&0o777!=0o700{return Err("CAPTURE_SCOPE")}
   let b=serde_json::to_vec(&c).map_err(|_|"CAPTURE_STORAGE")?;
   let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"CAPTURE_STORAGE")?;
   f.write_all(&b).and_then(|_|f.sync_all()).map_err(|_|"CAPTURE_STORAGE")?;
   std::fs::File::open(parent).and_then(|f|f.sync_all()).map_err(|_|"CAPTURE_STORAGE")?;
   println!("capture_saved=true descendants={}",c.descendants.len());Ok(())
  }
  Some("check") if a.len()==3=>{
   let g=DrainGuard::acquire_production(Path::new(&a[1]),&a[2]).map_err(|e|e.code())?;
   let (o,c)=g.observe().map_err(|e|e.code())?;
   let binding=g.review_binding(o.observed_at,o.observed_at+300).map_err(|e|e.code())?;
   let binding_digest=binding.digest().map_err(|_|"BINDING_DIGEST")?;
   let report=serde_json::json!({"drain":o,"counts":c,"review_binding":binding,"review_binding_digest":binding_digest,"standalone_check_only":true,"guard_released_on_exit":true,"persistent_hold_not_removed":true});
   println!("{}",report);Ok(())
  }
  _=>Err("usage: production_drain_check capture WATCH_PID SUP_PID NEW_PRIVATE_CAPTURE | check PRIVATE_MANIFEST REVIEWED_SHA"),
 }
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
