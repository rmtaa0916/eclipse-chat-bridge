//! Exact current generation artifact installer. Preview unless --install is explicitly given.
#[cfg(target_os="linux")]
fn main(){if let Err(e)=eclipse_bridge_rust_experiment::core_artifact_install::run_cli(){eprintln!("{e}");std::process::exit(2)}}
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("Owner-local Linux runtime required");std::process::exit(2)}
