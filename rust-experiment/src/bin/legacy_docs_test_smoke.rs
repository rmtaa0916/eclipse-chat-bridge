//! Opt-in NEW private legacy-layout Docs rehearsal only. No arbitrary scripts,
//! provider/device actions, production routes, or generic patches.
#[cfg(target_os="linux")]
fn run()->Result<(), &'static str>{
    use eclipse_bridge_rust_experiment::{
        auth::{AuthProvider,GoogleRefresh},legacy_docs_transport::{self as legacy,LegacyTestGate,IntentJournal,NativeLegacySession},
        legacy_docs_compat::QueueCounts,protocol::Protocol
    };
    use std::{env,path::Path};
    let args:Vec<_>=env::args().skip(1).collect();
    if args.as_slice()==["mock"]{legacy::mock_smoke().map_err(|_|"synthetic mock rehearsal failed")?;println!("Legacy ChatGPT and Gemini typed mock rehearsal passed");return Ok(());}
    if args.len()!=5||!matches!(args[0].as_str(),"prepare-journal"|"inspect"|"reconcile"|"smoke-latest"|"smoke-status"|"smoke-recovery"){
        return Err("usage: legacy_docs_test_smoke mock | prepare-journal|inspect|reconcile|smoke-latest|smoke-status|smoke-recovery PROVIDER TEST_DOC AUTH_DIR JOURNAL_ROOT");
    }
    let p=match args[1].as_str(){"chatgpt"=>Protocol::Chatgpt,"gemini"=>Protocol::Gemini,_=>return Err("invalid provider")};
    let c=env::var("ECLIPSE_RUST_LEGACY_CHAT_TEST_DOC_ID").ok();
    let g=env::var("ECLIPSE_RUST_LEGACY_GEMINI_TEST_DOC_ID").ok();
    let old_c=env::var("ECLIPSE_DOC_ID").map_err(|_|"existing live ChatGPT deny-list ID required")?;
    let old_g=env::var("ECLIPSE_GEMINI_DOC_ID").map_err(|_|"existing live Gemini deny-list ID required")?;
    let gate=LegacyTestGate::new(c.as_deref(),g.as_deref(),&old_c,&old_g,&args[2],p).map_err(|_|"private test route denied")?;
    let auth=Path::new(&args[3]);let journal=Path::new(&args[4]);
    if !auth.is_absolute()||!journal.is_absolute()||auth.starts_with(journal)||journal.starts_with(auth){return Err("separate dedicated absolute auth and journal paths required");}
    if args[0]=="prepare-journal"{IntentJournal::create(journal).map_err(|_|"private journal preparation failed")?;println!("Intent journal prepared; no OAuth or Docs access");return Ok(());}
    let j=IntentJournal::reopen(journal).map_err(|_|"existing private intent journal required")?;
    let receipt=legacy::fixture_receipt(&gate).map_err(|_|"synthetic receipt construction failed")?;
    let previous=legacy::fixture_previous(p);
    // Authentication occurs only after explicit private route and durable
    // journal gates. The mock path above never invokes OAuth.
    let mut a=AuthProvider::open(auth,GoogleRefresh::default()).map_err(|_|"native staged OAuth unavailable")?;
    let token=a.access_token().map_err(|_|"staged access token unavailable")?.to_owned();
    let mut session=NativeLegacySession::open(gate,j,token).map_err(|_|"native private test session unavailable")?;
    let outcome=match args[0].as_str(){
        "inspect"=>{let i=session.inspect().map_err(|_|"private test layout rejected")?;
            println!("Legacy test layout compatible; requests={} historical_responses={} recovery_receipts={} latest_present={}",i.requests.len(),i.historical_response_count,i.recovery_ids.len(),i.has_latest_slot);return Ok(());},
        "reconcile"=>session.reconcile(),
        "smoke-latest"=>session.latest(&receipt,previous.as_ref()),
        "smoke-status"=>session.status(&QueueCounts::default(),&[],0),
        "smoke-recovery" if p==Protocol::Chatgpt=>session.recovery(&receipt,&[]),
        _=>return Err("unsupported test operation"),
    }.map_err(|_|"legacy test operation stopped; reconcile exact readback, never repeat an unknown write")?;
    println!("Legacy private test outcome: {outcome:?}");Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(), &'static str>{Err("Linux required")}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(1)}}
