//! Opt-in, bounded pool Docs staging. Never a production daemon.
//! A local exact script approval is not an OS sandbox; review before granting.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{
        approved_dispatch_pool::{ApprovedDispatchPool,Config},
        approved_runner::unix_now,
        auth::{AuthProvider,GoogleRefresh}, docs_http::GoogleDocsTransport,
        pool_docs_stage::{DocumentScope,cycle,Error}, pool_binding::Registry,
        protocol::Protocol,receipt_sync::Ledger,resource_metrics,
        staging_worker::{StageConfig,StagingWorker},
    };
    use std::{env,fs::{self,OpenOptions},io::{Read,Write},os::unix::fs::{OpenOptionsExt,MetadataExt,PermissionsExt},
        path::Path,sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant}};
    static STOP:AtomicBool=AtomicBool::new(false);
    extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Relaxed);}
    fn canonical(path:&Path)->Result<(), &'static str>{
        if !path.is_absolute()||path.canonicalize().map_err(|_|"staging path missing")?!=path{return Err("canonical private staging path required");}Ok(())
    }
    fn separate(paths:&[&Path])->Result<(), &'static str>{
        for (i,a) in paths.iter().enumerate(){for b in paths.iter().skip(i+1){if a.starts_with(b)||b.starts_with(a){return Err("separate dedicated staging roots required");}}}Ok(())
    }
    fn protocol(s:&str)->Result<Protocol,&'static str>{match s{"chatgpt"=>Ok(Protocol::Chatgpt),"gemini"=>Ok(Protocol::Gemini),_=>Err("provider must be chatgpt or gemini")}}
    fn route_bytes(id:&str,serial:&str,fixture:&Path,provider:Protocol)->Result<Vec<u8>,&'static str>{
        let fixture=fixture.to_str().ok_or("staging path must be UTF-8")?;
        serde_json::to_vec(&serde_json::json!({"version":1,"pool_document":id,"serial_document":serial,
            "fixture_state":fixture,"provider":match provider{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}})).map_err(|_|"route encode failed")
    }
    fn verify_route(path:&Path,expected:&[u8])->Result<(), &'static str>{
        let md=fs::symlink_metadata(path).map_err(|_|"existing pool route binding required")?;
        if !md.is_file()||md.nlink()!=1||md.uid()!=unsafe{libc::geteuid()}||md.permissions().mode()&0o777!=0o600||md.len()>8192{return Err("unsafe pool route binding");}
        let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|"route read failed")?;
        let opened=f.metadata().map_err(|_|"route read failed")?;
        if opened.dev()!=md.dev()||opened.ino()!=md.ino()||opened.nlink()!=1||opened.uid()!=md.uid()||opened.permissions().mode()&0o777!=0o600{return Err("pool route changed");}
        let mut actual=Vec::new();f.take(8193).read_to_end(&mut actual).map_err(|_|"route read failed")?;
        if actual!=expected{return Err("pool route binding does not match approved document, provider and canonical fixture root");}Ok(())
    }
    let args:Vec<_>=env::args().skip(1).collect();
    if !matches!((args.first().map(String::as_str),args.len()),(Some("prepare-test-state"),6)|(Some("run"),9)){
        return Err("usage: staging_pool_docs prepare-test-state TEST_DOC POOL_ROOT NEW_FIXTURE_STATE PROVIDER WORKERS | run TEST_DOC POOL_ROOT AUTH_DIR FIXTURE_STATE PROVIDER WORKERS MAX_CYCLES POLL_SECONDS");
    }
    let expected=env::var("ECLIPSE_RUST_POOL_DOC_ID").map_err(|_|"missing independent pool document allowlist")?;
    let serial=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"missing independent existing serial staging document ID")?;
    let registry_path=env::var("ECLIPSE_RUST_POOL_BINDINGS_ROOT").map_err(|_|"missing canonical shared host registry")?;
    let registry=Registry::open(Path::new(&registry_path)).map_err(|_|"unsafe or missing shared host registry")?;
    let id=&args[1];let root=Path::new(&args[2]);canonical(root)?;
    let prepare=args[0]=="prepare-test-state";
    let (provider,worker_arg,fixture)=if prepare {(protocol(&args[4])?,&args[5],Path::new(&args[3]))}
        else{(protocol(&args[5])?,&args[6],Path::new(&args[4]))};
    let scope=DocumentScope::new(&expected,id,&serial,provider).map_err(Error::code)?;
    let workers:usize=worker_arg.parse().map_err(|_|"invalid worker count")?;
    let cfg=Config::new(id,workers,workers,120).map_err(|_|"invalid bounded pool config")?;
    let mut pool=ApprovedDispatchPool::reopen(root,cfg).map_err(|_|"pool identity or local state denied")?;
    let ledger_path=root.join("docs-pool-receipts.sqlite");
    let route_path=root.join("docs-pool-route.json");
    let route=route_bytes(id,&serial,fixture,provider)?;
    let stage_cfg=StageConfig::new(&expected,id).map_err(|_|"fixture scope denied")?;
    if prepare{
        if !fixture.is_absolute()||fixture.parent().ok_or("invalid fixture path")?.canonicalize().map_err(|_|"missing fixture parent")?!=fixture.parent().unwrap(){return Err("fresh canonical fixture state required")}
        separate(&[root,fixture])?;
        if !pool.admitted_requests().map_err(|_|"pool state unreadable")?.is_empty(){return Err("fresh empty pool required for first ledger creation")}
        for p in [&ledger_path,&route_path]{
            match fs::symlink_metadata(p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>return Err("existing or inaccessible pool ledger/route may not be replaced")}
        }
        registry.bind_new(id,&serial,root,fixture,provider).map_err(|_|"document already bound or registry unsafe; no alternate root")?;
        let _fixture=StagingWorker::create(fixture,stage_cfg).map_err(|_|"dedicated fixture lock creation refused")?;
        Ledger::create(&ledger_path).map_err(|_|"new private ledger creation refused")?;
        let mut binding=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&route_path).map_err(|_|"private route creation refused")?;
        binding.write_all(&route).and_then(|_|binding.sync_all()).map_err(|_|"private route durability failed")?;
        std::fs::File::open(root).and_then(|f|f.sync_all()).map_err(|_|"ledger durability sync failed")?;
        println!("pool test state prepared; no Docs access or grants created");
        return Ok(());
    }
    let auth=Path::new(&args[3]);canonical(auth)?;canonical(fixture)?;separate(&[root,auth,fixture,Path::new(&registry_path)])?;verify_route(&route_path,&route)?;
    registry.verify(id,&serial,root,fixture,provider).map_err(|_|"canonical shared document/pool binding mismatch")?;
    let cycles:usize=args[7].parse().map_err(|_|"invalid cycle cap")?;
    let secs:u64=args[8].parse().map_err(|_|"invalid poll interval")?;
    if !(1..=60).contains(&cycles)||!(2..=60).contains(&secs){return Err("bounded loop policy required");}
    // Shared fixture lock excludes both existing serial consumers and a
    // second pool consumer using this same dedicated test state directory.
    let _fixture=StagingWorker::reopen(fixture,stage_cfg).map_err(|_|"existing staged consumer active or incompatible")?;
    let mut ledger=Ledger::reopen(&ledger_path).map_err(|_|"existing private pool ledger required; never recreate on resume")?;
    let handler=stop as *const () as libc::sighandler_t;
    if unsafe{libc::signal(libc::SIGINT,handler)}==libc::SIG_ERR||unsafe{libc::signal(libc::SIGTERM,handler)}==libc::SIG_ERR{return Err("stop signal setup failed")}
    let mut native_auth=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"native staging OAuth unavailable")?;
    let token=native_auth.access_token().map_err(|_|"staged access unavailable")?.to_owned();
    let mut docs=GoogleDocsTransport::new_receipt_mode(&expected,id,token,provider).map_err(|_|"typed receipt transport denied")?;
    let start=Instant::now();
    for n in 1..=cycles{
        if STOP.load(Ordering::SeqCst)||start.elapsed()>=Duration::from_secs(900){break}
        let token=native_auth.access_token().map_err(|_|"staging token refresh failed")?.to_owned();
        docs.replace_access_token(token).map_err(|_|"token refresh rejected")?;
        let now=i64::try_from(unix_now().map_err(|_|"clock invalid")?).map_err(|_|"clock invalid")?;
        let r=cycle(&mut pool,&mut ledger,&mut docs,&scope,&STOP,
            ||resource_metrics::measure_linux(262144).ok()?.fresh(Duration::from_secs(2)).ok(),
            now,start.elapsed().as_millis().min(u64::MAX as u128)as u64,n as u64).map_err(Error::code)?;
        println!("pool_docs cycle={n} claimed={} recovered={} admitted={} duplicates={} waiting={} published={} reconciled={} metrics_unavailable={}",
            r.claimed,r.recovered,r.admitted,r.duplicates,r.waiting,r.published,r.reconciled,r.metrics_unavailable);
        if n<cycles{
            let deadline=Instant::now()+Duration::from_secs(secs);
            while !STOP.load(Ordering::SeqCst){let left=deadline.saturating_duration_since(Instant::now());if left.is_zero(){break;}thread::sleep(left.min(Duration::from_millis(200)));}
        }
    }
    println!("pool Docs staging stopped at bounded cycle boundary");
    Ok(())
}
#[cfg(not(target_os="linux"))]
fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("pool Docs staging stopped: {e}");std::process::exit(1)}}
