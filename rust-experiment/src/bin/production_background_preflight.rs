//! Owner-started read-only preflight for the actual two configured Docs.
//! No dispatch, receipt writes, service lock acquisition or activation.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str> {
    use eclipse_bridge_rust_experiment::{
        auth::{AuthProvider,GoogleRefresh},
        production_review::LocalReviewRoutes,
        production_docs_read::{ProductionReadSession,ReadPolicy,ReadPoller,PollStep},
        protocol::Protocol,
    };
    use std::{env,path::Path,time::{Duration,Instant}};
    let a:Vec<_>=env::args().skip(1).collect();
    if a.as_slice()==["--help"] {
        println!("Usage: production_background_preflight ROUTE_CONFIG AUTH_ROOT LOCAL_READ_ONLY_PREFLIGHT");
        println!("Read both configured Docs without executing jobs or modifying the Bridge.");
        return Ok(());
    }
    if a.len()!=3||a[2]!="LOCAL_READ_ONLY_PREFLIGHT"{return Err("explicit local read-only preflight required")}
    let routes=LocalReviewRoutes::load_private(Path::new(&a[0])).map_err(|_|"Private local route configuration refused.")?;
    let mut auth=AuthProvider::open(Path::new(&a[1]),GoogleRefresh::default()).map_err(|_|"Existing OAuth configuration unavailable.")?;
    let token=auth.access_token().map_err(|_|"Authorization unavailable.")?.to_owned();
    let mut verified=0;
    for p in [Protocol::Chatgpt,Protocol::Gemini] {
        let lane=match p{Protocol::Chatgpt=>"ChatGPT",Protocol::Gemini=>"Gemini"};
        let policy=ReadPolicy::new(Duration::from_secs(3),Duration::from_secs(12),Duration::from_secs(45),5,3).map_err(|_|"Polling policy unavailable.")?;
        let mut poller=ReadPoller::new_local(&routes,p,policy);
        let mut session=ProductionReadSession::open_local(&routes,p,token.clone()).map_err(|_|"Route unavailable.")?;
        let start=Instant::now();
        loop {
            match poller.poll_native(&mut session,&mut auth,start.elapsed()) {
                PollStep::Wait(t)=>std::thread::sleep(t),
                PollStep::Unchanged=>{ println!("{lane}: Already inspected.");break; },
                PollStep::Snapshot(o)=>{
                    let s=o.summary();
                    poller.mark_processed(&o).map_err(|_|"Cannot confirm read evidence.")?;
                    println!("{lane}: Read {} request frames; {} compatible, {} unsupported. Latest response slot: {}.",
                        s.request_frames,s.compatible_frames,s.unsupported_frames+s.foreign_frames+s.unverified_fingerprints,if s.has_latest_slot{"present"}else{"missing"});
                    verified+=1;
                    break;
                },
                PollStep::Stopped(_)=>{println!("{lane}: Needs attention. No job was accepted or executed.");break;},
            }
        }
    }
    if verified==2{println!("Both Docs read successfully. This does not start the production worker.");Ok(())}
    else{Err("Preflight incomplete. Existing service remains unchanged.")}
}
#[cfg(not(target_os="linux"))]
fn run()->Result<(), &'static str>{Err("Linux preflight only.")}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
