//! Separate locally enrolled scoped policy worker. No execution or writes to Docs.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},production_docs_read::ProductionReadSession,production_review::{ApprovalQueue,LocalReviewRoutes,RootPolicy,StandingAuthorization},protocol::Protocol};
 use std::{env,path::Path,time::Duration};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("enroll ROUTES ROOT_POLICY INPUT_POLICY OUTPUT_POLICY | watch QUEUE ROUTES ROOT_POLICY AUTH_ROOT ENROLLED_POLICY");return Ok(())}
 match a.first().map(String::as_str){
 Some("enroll") if a.len()==5=>{
  let r=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Routes refused")?;
  let p=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Root policy refused")?;
  StandingAuthorization::enroll(Path::new(&a[3]),Path::new(&a[4]),&r,&p).map_err(|e|format!("Enrollment refused: {e:?}"))?;
  println!("Standing authorization enrolled.");Ok(())
 }
 Some("watch") if a.len()==6=>{
  let r=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let p=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let policy_path=Path::new(&a[5]);let policy=StandingAuthorization::load(policy_path,&r,&p).map_err(|_|"No active enrolled policy")?;
  let mut auth=AuthProvider::open(Path::new(&a[4]),GoogleRefresh::default()).map_err(|_|"OAuth unavailable")?;
  let mut previous=[None,None];let mut failures=0u8;
  println!("Standing authorization running. Only exact enrolled commands and reads are authorized.");
  loop {
   StandingAuthorization::load(policy_path,&r,&p).map_err(|_|"Policy ended or revoked")?;
   let token=auth.access_token().map_err(|_|"OAuth unavailable")?.to_owned();let mut failed=false;
   for (i,provider) in [Protocol::Chatgpt,Protocol::Gemini].into_iter().enumerate(){
    let mut session=ProductionReadSession::open_local(&r,provider,token.clone()).map_err(|_|"Route unavailable")?;
    let revision=match session.metadata_revision(){Ok(v)=>v,Err(_)=>{failed=true;continue}};
    if previous[i].as_ref()==Some(&revision){continue}
    let requests=match session.standing_candidates(){Ok(v)=>v,Err(_)=>{failed=true;continue}};
    // Short lock scope; the production worker keeps exclusive dispatch.
    let mut queue=match ApprovalQueue::open(Path::new(&a[1]),&r,&p){Ok(q)=>q,Err(_)=>{failed=true;continue}};
    let mut count=0;for request in requests {if queue.approve_standing(&policy,&request).map_err(|e|format!("Standing review refused: {e:?}"))?{count+=1;}}
    if count>0{println!("Locally authorized {count} exact enrolled requests.");}
    previous[i]=Some(revision);
   }
   if failed{failures=failures.saturating_add(1);if failures>=4{return Err("Policy worker paused after repeated read failures.".into())}}else{failures=0;}
   std::thread::sleep(Duration::from_secs(if failed{20}else{10}));
  }
 }
 _=>Err("Use --help. No action was authorized.".into()),
 }
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
