#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::staged_script_trial;
    use std::{env,path::Path};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=2 || env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing staging allowlist")?!=args[1] {
        return Err("usage: staging_script_prepare ABS_NEW_STAGE_ROOT TEST_DOC")
    }
    staged_script_trial::prepare(Path::new(&args[0]),&args[1])?;
    println!("Exact harmless local script grant prepared; expires in 600 seconds.");
    Ok(())
}
#[cfg(not(target_os="linux"))] fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("staging script setup stopped: {e}");std::process::exit(1)}}
