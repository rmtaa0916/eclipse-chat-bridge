//! Interactive trusted-local review only. No automatic approval, remote intake,
//! token input, script execution, document access, or receipt content display.
#[cfg(target_os="linux")]
fn run()->Result<(),&'static str>{
    use eclipse_bridge_rust_experiment::{action_dispatch::Dispatcher,approved_runner::unix_now,
        protocol::{Protocol,extended::{parse_extended_request,DeviceRequirement}}};
    use std::{env,fs::{self,OpenOptions},io::{self,IsTerminal,Read,Write},
        os::unix::fs::{OpenOptionsExt,MetadataExt},path::Path};
    if !io::stdin().is_terminal()||!io::stdout().is_terminal()||!io::stderr().is_terminal(){
        return Err("interactive local terminal required")
    }
    let args:Vec<String>=env::args().skip(1).collect();
    let expected=env::var("ECLIPSE_RUST_TEST_DOC_ID").map_err(|_|"independent configured staging document allowlist required")?;
    if args.len()!=3&&args.len()!=7{return Err("usage: staging_review init ABS_ROOT TARGET_DOC | approve ABS_ROOT TARGET_DOC GRANT_ID chatgpt|gemini ABS_LOCAL_JSON TTL_SECONDS")}
    let root=Path::new(&args[1]);let target=&args[2];
    if target!=&expected{return Err("target does not match staging document allowlist")}
    if args[0]=="init"&&args.len()==3{
        println!("Create a NEW staging root only. Type CREATE STAGING to continue.");
        io::stdout().flush().map_err(|_|"terminal output failed")?;
        let mut answer=String::new();io::stdin().read_line(&mut answer).map_err(|_|"terminal input failed")?;
        if answer.trim()!="CREATE STAGING"{return Err("not approved")}
        let _=Dispatcher::create(root,target).map_err(|_|"staging initialization refused")?;
        println!("New staging state created. No requests approved or executed.");
        return Ok(())
    }
    if args[0]!="approve"||args.len()!=7{return Err("invalid review command")}
    let provider=match args[4].as_str(){"chatgpt"=>Protocol::Chatgpt,"gemini"=>Protocol::Gemini,_=>return Err("invalid provider")};
    let file_path=Path::new(&args[5]);
    if !file_path.is_absolute()||file_path.canonicalize().map_err(|_|"review input unavailable")?!=file_path {
        return Err("review input must be a canonical local absolute file")
    }
    let md=fs::symlink_metadata(file_path).map_err(|_|"review input unavailable")?;
    if !md.is_file()||md.nlink()!=1||md.uid()!=unsafe{libc::geteuid()}||md.mode()&0o777!=0o600||md.len()>32_000{
        return Err("review input must be owner-only regular file, max 32000 bytes")
    }
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
        .open(file_path).map_err(|_|"review input unavailable")?;
    let opened=file.metadata().map_err(|_|"review input unavailable")?;
    if opened.ino()!=md.ino()||opened.dev()!=md.dev()||!opened.is_file()||opened.nlink()!=1{return Err("review input changed")}
    let mut content=String::new();
    file.take(32_001).read_to_string(&mut content).map_err(|_|"review input is not bounded UTF-8")?;
    if content.len()>32_000{return Err("review input too large")}
    let req=parse_extended_request(provider,&content).map_err(|_|"request invalid")?;
    if req.device_requirement!=DeviceRequirement::Background{return Err("non-background action refused")}
    let visible=serde_json::to_string_pretty(&req.payload).map_err(|_|"request preview unavailable")?;
    // Refuse invisible/bidi/non-ASCII content, terminal control characters and
    // known credential-like material rather than rendering it or approving it.
    let lower=visible.to_ascii_lowercase();
    if visible.chars().any(|c|!c.is_ascii()||(!matches!(c,'\n'|'\r'|'\t')&&c.is_control()))
        ||["refresh_token","access_token","client_secret","api_key","authorization","private key","password","credential","ghp_","github_pat_","ya29."]
            .iter().any(|s|lower.contains(s)){return Err("review input contains hidden or credential-like content")}
    let ttl:u64=args[6].parse().map_err(|_|"invalid approval lifetime")?;
    if !(1..=900).contains(&ttl){return Err("approval lifetime must be 1–900 seconds")}
    // Entire parsed payload, including all script bytes (JSON escapes visible),
    // displayed before approval. No opaque/hash-only approvals.
    println!("Review this entire local request. This does not execute it.\n{visible}\nFingerprint: {}\nApproval expires in {ttl}s. Type APPROVE {} exactly to authorize.",req.fingerprint,req.fingerprint);
    io::stdout().flush().map_err(|_|"terminal output failed")?;
    let mut answer=String::new();
    io::stdin().read_line(&mut answer).map_err(|_|"terminal input failed")?;
    if answer.trim()!=format!("APPROVE {}",req.fingerprint){return Err("not approved")}
    let mut dispatcher=Dispatcher::open(root,target).map_err(|_|"private stage unavailable")?;
    dispatcher.approve_local(&args[3],&req,unix_now().map_err(|_|"clock unavailable")?+ttl)
        .map_err(|_|"exact local approval refused")?;
    println!("Local exact approval stored. No request executed.");
    Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),&'static str>{Err("Linux staging only")}
fn main(){if let Err(message)=run(){eprintln!("staging review stopped: {message}");std::process::exit(1)}}
