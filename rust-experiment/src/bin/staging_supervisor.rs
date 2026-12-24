//! Runs a bounded persistent fixture-only staging supervisor; exits voluntarily.
//! No service installation, token arguments, or production configuration.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{
        staging_worker::{StageConfig,StagingWorker},
        supervisor::{supervise,LiveDriver,WallClock,Policy,Halt,Step},
    };
    use std::{env,path::Path,time::Duration};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.len()!=8 || !matches!(args[0].as_str(),"init"|"resume"){
        return Err("usage: staging_supervisor init|resume ABS_STATE TARGET_DOC WORKERS ABS_AUTH_DIR MAX_CYCLES MAX_SECONDS POLL_SECONDS");
    }
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing explicit staging allowlist")?;
    let target=&args[2];
    let workers=args[3].parse().map_err(|_|"invalid worker count")?;
    let config=StageConfig::new(&expected,target).and_then(|c|c.with_workers(workers)).map_err(|_|"staging configuration denied")?;
    let state=Path::new(&args[1]);let auth=Path::new(&args[4]);
    if !state.is_absolute() || !auth.is_absolute() || state.starts_with(auth) || auth.starts_with(state){
        return Err("separate absolute private staging and OAuth directories required");
    }
    let cycles=args[5].parse::<usize>().map_err(|_|"invalid cycle limit")?;
    let duration=args[6].parse::<u64>().map_err(|_|"invalid duration limit")?;
    let interval=args[7].parse::<u64>().map_err(|_|"invalid poll interval")?;
    let policy=Policy::new(Duration::from_secs(interval),Duration::from_secs(120),cycles,Duration::from_secs(duration),6).ok_or("invalid bounded supervisor policy")?;
    let worker=if args[0]=="init"{StagingWorker::create(state,config)}else{StagingWorker::reopen(state,config)}.map_err(|_|"staging state unavailable or exclusive worker lock denied")?;
    let mut driver=LiveDriver::open(worker,auth,&expected,target).map_err(|_|"staging OAuth configuration unavailable")?;
    let mut clock=WallClock::with_signal_handlers().map_err(|_|"could not install stop signal handlers")?;
    let halt=supervise(&mut driver,&mut clock,policy,|h|{
        match &h.step{
            Ok(Step::IdleRevisionSkipped)=>println!("staging heartbeat cycle={} elapsed_ms={} unchanged_revision=true consecutive_failures=0",h.cycle,h.elapsed.as_millis()),
            Ok(Step::Completed(r))=>println!("staging heartbeat cycle={} elapsed_ms={} admitted={} duplicates={} executed={} confirmed={} interrupted={} peak_active={}",h.cycle,h.elapsed.as_millis(),r.admitted,r.duplicates,r.executed,r.receipts_confirmed,r.interrupted,r.peak_active_fixtures),
            Err(e)=>println!("staging heartbeat cycle={} elapsed_ms={} failures={} issue={:?}",h.cycle,h.elapsed.as_millis(),h.consecutive_failures,e),
        };
        if let Some(wait)=h.next_wait{println!("staging next_poll_seconds={:.3}",wait.as_secs_f64());}
    });
    println!("staging supervisor stopped: {:?}",halt);
    match halt{Halt::Failure(_)|Halt::RetryLimit=>Err("staging supervisor stopped safely; inspect redacted heartbeat"),_=>Ok(())}
}
#[cfg(not(target_os="linux"))]
fn run()->Result<(), &'static str>{Err("staging supervisor requires Linux")}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1);}}
