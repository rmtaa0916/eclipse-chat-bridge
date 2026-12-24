//! Explicit owner-local diagnostics publication. Not a Docs action.
#[cfg(target_os="linux")]
fn main(){
 use eclipse_bridge_rust_experiment::production_review::{RootPolicy,diagnostics::{DiagnosticRegistration,enrollment_template,publish_known_rehearsal}};
 use std::{env,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 let result=(||->Result<(),String>{
  if a.len()!=3||!matches!(a[0].as_str(),"template"|"publish"){return Err("Usage: diagnostic_publish template ROOT_POLICY ALIAS | publish ROOT_POLICY PRIVATE_ENROLLMENT".into())}
  let policy=RootPolicy::load_private(Path::new(&a[1])).map_err(|_|"Owner-local root policy refused".to_owned())?;
  if a[0]=="template"{
   println!("{}",enrollment_template(&policy,&a[2]).map_err(|e|format!("Template refused: {e:?}"))?);
   return Ok(())
  }
  let reg=DiagnosticRegistration::load_private(Path::new(&a[2]),&policy).map_err(|e|format!("Diagnostic registration refused: {e:?}"))?;
  let receipt=publish_known_rehearsal(&reg,&policy).map_err(|e|format!("Diagnostic publication refused: {e:?}"))?;
  println!("{}",serde_json::to_string(&receipt).map_err(|_|"Report receipt serialization failed".to_owned())?);
  Ok(())
 })();
 if let Err(e)=result{eprintln!("{e}");std::process::exit(1)}
}
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("Linux only");std::process::exit(1)}
