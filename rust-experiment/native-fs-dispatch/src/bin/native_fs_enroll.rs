//! Owner-local enrollment only. Creates a new private deployment directory;
//! never changes an existing policy, process, queue or action grant. The
//! caller must provide the existing shared-gate issuer public key and exact
//! route/root-policy digests; review requires local TTY confirmation.
use eclipse_native_fs_dispatch::{Adapter,OwnerPolicy,Pin,Rule,wire::{self,Operation,Provider}};
use eclipse_native_posix_fixture::{NativeRoot,RootIdentity};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
use serde::{Serialize,Deserialize};
use std::{fs::{self,DirBuilder,OpenOptions},io::{self,IsTerminal,Read,Write},os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{SystemTime,UNIX_EPOCH}};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootPlan{alias:String,physical:PathBuf,providers:Vec<Provider>,operations:Vec<Operation>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan{schema_version:u32,issuer_public_key:String,route_digest:String,bridge_root_policy_digest:String,expires_at:u64,roots:Vec<RootPlan>}
#[derive(Serialize)]
struct Review<'a>{destination:&'a Path,issuer_public_key:&'a str,receipt_public_key:&'a str,route_digest:&'a str,bridge_root_policy_digest:&'a str,expires_at:u64,roots:&'a [Rule]}
fn now()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|"clock unavailable".into())}
fn physical_pin(p:&Path)->Result<Pin,String>{
    let physical=fs::canonicalize(p).map_err(|_|"owner-local path unavailable")?;
    let m=fs::symlink_metadata(&physical).map_err(|_|"owner-local root metadata unavailable")?;
    let pin=Pin{physical,dev:m.dev(),ino:m.ino(),uid:m.uid()};
    NativeRoot::open(&pin.physical,RootIdentity{device:pin.dev,inode:pin.ino,uid:pin.uid}).map_err(|_|"owner-local root native identity refused")?;
    Ok(pin)
}
fn private_new_dir(path:&Path)->Result<(),String>{DirBuilder::new().mode(0o700).create(path).map_err(|_|"private enrollment destination unavailable or already exists".into())}
fn write_new(path:&Path,bytes:&[u8])->Result<(),String>{
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"owner enrollment file already exists or unavailable")?;
    f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|"owner enrollment durability failed".into())
}
fn stage_renewal(args:&[std::ffi::OsString])->Result<(),String>{
    if !cfg!(target_os="android")||args.len()!=6{return Err("usage: native_fs_enroll --stage-renewal PRIOR_POLICY PRIOR_SHA RECEIPT_KEY NEW_POLICY NEW_EXPIRY".into())}
    let old=Path::new(&args[1]);let sha=args[2].to_str().ok_or("invalid prior policy digest")?;
    let key=Path::new(&args[3]);let destination=Path::new(&args[4]);
    let expiry=args[5].to_str().ok_or("invalid successor expiry")?.parse::<u64>().map_err(|_|"invalid successor expiry")?;
    let adapter=Adapter::load(old,sha,key).map_err(|_|"exact prior native policy refused")?;
    let mut policy=adapter.renewal_policy(expiry).map_err(|_|"same-rights native renewal refused")?;
    let parent=old.parent().ok_or("prior owner policy parent missing")?;
    if destination.parent()!=Some(parent)||destination.file_name().and_then(|v|v.to_str())!=Some(format!("owner-policy-renewal-{expiry}.json").as_str())
        ||parent.canonicalize().map_err(|_|"policy parent unavailable")?!=parent{return Err("successor policy must be exact new sibling".into())}
    let pm=fs::symlink_metadata(parent).map_err(|_|"policy parent unavailable")?;
    if !pm.is_dir()||pm.uid()!=unsafe{libc::geteuid()}||pm.mode()&0o777!=0o700{return Err("private owner policy parent required".into())}
    let ipc_parent=policy.ipc.physical.parent().ok_or("prior IPC parent missing")?.to_owned();
    if ipc_parent!=parent{return Err("prior IPC and policy parents differ".into())}
    let ipc=ipc_parent.join(format!("ipc-renewal-{expiry}"));
    if fs::symlink_metadata(destination).is_ok()||fs::symlink_metadata(&ipc).is_ok(){return Err("successor candidate already exists; no overwrite".into())}
    private_new_dir(&ipc)?;
    let pin=physical_pin(&ipc)?;
    if pin.uid!=policy.ipc.uid||pin.dev!=policy.ipc.dev||pin.ino==policy.ipc.ino{return Err("successor IPC identity refused".into())}
    policy.ipc=pin;
    let raw=serde_json::to_vec(&policy).map_err(|_|"successor policy encoding failed")?;
    let digest=wire::hash(&raw);
    write_new(destination,&raw)?;
    for p in [ipc.as_path(),parent]{fs::File::open(p).and_then(|f|f.sync_all()).map_err(|_|"staged successor durability failed")?}
    Adapter::load(destination,&digest,key).map_err(|_|"exact staged native policy refused")?;
    println!("NATIVE_SAME_RIGHTS_RENEWAL_STAGED");
    println!("policy_sha256={digest}");println!("policy_path={}",destination.display());println!("ipc_root={}",ipc.display());
    println!("expires_at={expiry}");println!("Inactive successor only. Prior policy, IPC and journal preserved; exact combined local owner review and activation required.");
    Ok(())
}
fn run()->Result<(),String>{
    let arguments=std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.first().is_some_and(|a|a=="--stage-renewal"){return stage_renewal(&arguments)}

    if !cfg!(target_os="android")||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("native Android local TTY required".into())}
    let args=std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len()!=2{return Err("usage: native_fs_enroll <local owner plan.json> <new private directory>".into())}
    let plan_path=fs::canonicalize(Path::new(&args[0])).map_err(|_|"local plan unavailable")?;
    let meta=fs::symlink_metadata(&plan_path).map_err(|_|"local plan metadata unavailable")?;
    if !meta.is_file()||meta.nlink()!=1||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o077!=0||meta.len()>65536{return Err("local plan must be private mode-0600".into())}
    let mut raw=Vec::new();OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&plan_path).map_err(|_|"local plan unavailable")?.take(65537).read_to_end(&mut raw).map_err(|_|"local plan unavailable")?;
    if raw.len()>65536{return Err("local plan too large".into())}
    let plan:Plan=serde_json::from_slice(&raw).map_err(|_|"invalid owner-local plan")?;
    let t=now()?;
    if plan.schema_version!=1||!wire::hex_valid(&plan.issuer_public_key,32)||!wire::hex_valid(&plan.route_digest,32)||!wire::hex_valid(&plan.bridge_root_policy_digest,32)||plan.expires_at<=t||plan.expires_at-t>90*24*3600||plan.roots.is_empty()||plan.roots.len()>16{return Err("owner-local plan scope invalid".into())}
    let requested=Path::new(&args[1]);let name=requested.file_name().ok_or("destination name missing")?;
    if name=="."||name==".."{return Err("destination name invalid".into())}
    let parent=fs::canonicalize(requested.parent().ok_or("destination parent missing")?).map_err(|_|"destination parent unavailable")?;
    let pm=fs::symlink_metadata(&parent).map_err(|_|"destination parent metadata unavailable")?;
    if !pm.is_dir()||pm.uid()!=unsafe{libc::geteuid()}||pm.mode()&0o022!=0{return Err("destination parent must be owner controlled".into())}
    let destination=parent.join(name);if fs::symlink_metadata(&destination).is_ok(){return Err("destination exists; no overwrite".into())}
    let mut rules:Vec<Rule>=Vec::new();
    for r in plan.roots{
        if !wire::valid_id(&r.alias,64)||r.providers.is_empty()||r.operations.is_empty()||rules.iter().any(|x|x.alias==r.alias){return Err("duplicate or invalid root rule".into())}
        let pin=physical_pin(&r.physical)?;
        if destination.starts_with(&pin.physical)||pin.physical.starts_with(&destination)||plan_path.starts_with(&pin.physical){return Err("root overlaps enrollment/key/IPC/journal or plan".into())}
        rules.push(Rule{alias:r.alias,pin,providers:r.providers,operations:r.operations});
    }
    let rng=SystemRandom::new();
    let pkcs8=Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_|"native signing key generation failed")?;
    let pair=Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_|"native signing key generation failed")?;
    let receipt_public_key=wire::hex(pair.public_key().as_ref());
    let review=Review{destination:&destination,issuer_public_key:&plan.issuer_public_key,receipt_public_key:&receipt_public_key,route_digest:&plan.route_digest,bridge_root_policy_digest:&plan.bridge_root_policy_digest,expires_at:plan.expires_at,roots:&rules};
    let review_raw=serde_json::to_vec(&review).map_err(|_|"review encoding failed")?;
    let digest=wire::hash(&review_raw);
    println!("{}",serde_json::to_string_pretty(&review).map_err(|_|"review encoding failed")?);
    println!("Creates only new restricted native filesystem enrollment; no execution, no existing policy changes. Type ENABLE {digest} to approve.");
    let mut input=String::new();io::stdin().read_line(&mut input).map_err(|_|"local confirmation unavailable")?;
    if input.trim_end()!=format!("ENABLE {digest}"){return Err("owner enrollment cancelled".into())}
    if now()?>=plan.expires_at{return Err("owner enrollment expired".into())}
    for r in &rules{NativeRoot::open(&r.pin.physical,RootIdentity{device:r.pin.dev,inode:r.pin.ino,uid:r.pin.uid}).map_err(|_|"root changed after owner review")?;}
    private_new_dir(&destination)?;
    let journal=destination.join("journal");let ipc=destination.join("ipc");
    private_new_dir(&journal)?;private_new_dir(&ipc)?;
    let policy=OwnerPolicy{schema_version:1,issuer_public_key:plan.issuer_public_key,receipt_public_key:receipt_public_key.clone(),route_digest:plan.route_digest,bridge_root_policy_digest:plan.bridge_root_policy_digest,expires_at:plan.expires_at,journal:physical_pin(&journal)?,ipc:physical_pin(&ipc)?,rules};
    let bytes=serde_json::to_vec(&policy).map_err(|_|"policy encoding failed")?;let policy_digest=wire::hash(&bytes);
    let key=destination.join("receipt-key.pkcs8");let policy_path=destination.join("owner-policy.json");
    write_new(&key,pkcs8.as_ref())?;write_new(&policy_path,&bytes)?;
    for p in [&ipc,&journal,&destination,&parent]{fs::File::open(p).and_then(|f|f.sync_all()).map_err(|_|"owner enrollment directory durability failed")?}
    Adapter::load(&policy_path,&policy_digest,&key).map_err(|_|"exact native policy verification failed")?;
    println!("NATIVE_FS_ENROLLMENT_READY");
    println!("policy_sha256={policy_digest}");
    println!("receipt_public_key={receipt_public_key}");
    println!("ipc_root={}",ipc.display());
    println!("No request or production change executed.");
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
