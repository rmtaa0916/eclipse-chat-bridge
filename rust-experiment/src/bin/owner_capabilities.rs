//! Explicit local owner enrollment and read-only policy preflight.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{owner_capabilities::CapabilityPolicy,production_review::{LocalReviewRoutes,RootPolicy}};
 use std::path::Path;
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.as_slice()==["--help"]{println!("owner_capabilities enroll ROUTES ROOTS OWNER_PRIVATE_PLAN NEW_PRIVATE_POLICY\nowner_capabilities preflight ROUTES ROOTS POLICY SHA256");return Ok(())}
 if a.len()!=5{return Err("Use --help. Explicit private local paths required.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|e|format!("Routes refused: {e:?}"))?;
 let roots=RootPolicy::load_private(Path::new(&a[2])).map_err(|e|format!("Root policy refused: {e:?}"))?;
 match a[0].as_str(){
 "enroll"=>{let d=CapabilityPolicy::enroll_local(Path::new(&a[3]),Path::new(&a[4]),&routes,&roots).map_err(|e|format!("Owner capability enrollment stopped: {e:?}"))?;println!("CAPABILITY_POLICY_STAGED {d}\nExisting active registry, transport and grants unchanged. Separate signed scope release required.");}
 "preflight"=>{CapabilityPolicy::load(Path::new(&a[3]),&a[4],&routes,&roots).map_err(|e|format!("Capability policy refused: {e:?}"))?;println!("CAPABILITY_POLICY_VALID_NONACTIVE");}
 _=>return Err("Use --help".into())
 }Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
