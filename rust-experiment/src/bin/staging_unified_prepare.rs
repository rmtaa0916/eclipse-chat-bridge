#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::unified_trial;
    use std::{env,path::Path};
    let a:Vec<_>=env::args().skip(1).collect();
    if a.len()!=2||env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing staging allowlist")?!=a[1]{return Err("usage: staging_unified_prepare ABS_NEW_ROOT TEST_DOC")}
    unified_trial::prepare(Path::new(&a[0]),&a[1])?;
    println!("Three exact harmless local grants prepared; expires in 600 seconds.");
    Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("unified preparation stopped: {e}");std::process::exit(1)}}
