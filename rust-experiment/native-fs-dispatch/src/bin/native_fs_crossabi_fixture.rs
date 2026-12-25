//! Synthetic cross-ABI fixture only. Debian issues a fixture-only signed
//! envelope over an owner-private bind-mounted directory; native Android
//! dispatches and signs a receipt, Debian verifies and acknowledges, native
//! checks compaction and rejection of replay. No live proof, key or service.
use eclipse_native_fs_dispatch::{Adapter,Error,OwnerPolicy,Pin,Rule,wire::{self,Action,Grant,Operation,Provider,SignedGrant,SignedReceipt,SignedAck,Status}};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
use std::{fs::{self,DirBuilder,File,OpenOptions},io::{Read,Write},os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{Instant,SystemTime,UNIX_EPOCH}};
const MARKER:&[u8]=b"ECLIPSE_CROSS_ABI_SYNTHETIC_V1_NO_PRODUCTION\n";
const CONTENT:&str="Native Android cross-ABI filesystem fixture";
type R<T>=Result<T,String>;
fn now()->R<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|t|t.as_secs()).map_err(|_|"clock unavailable".into())}
fn dir(p:&Path)->R<()>{DirBuilder::new().mode(0o700).create(p).map_err(|_|"fixture directory exists or unavailable".into())}
fn put(p:&Path,b:&[u8])->R<()>{
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"fixture record already exists or unavailable")?;
    f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"fixture write failed")?;
    File::open(p.parent().ok_or("fixture parent absent")?).and_then(|d|d.sync_all()).map_err(|_|"fixture sync failed".into())
}
fn read(p:&Path,max:usize)->R<Vec<u8>>{
    let m=fs::symlink_metadata(p).map_err(|_|"fixture record absent")?;
    if !m.is_file()||m.nlink()!=1||m.mode()&0o077!=0||m.len()>max as u64{return Err("fixture record unsafe".into())}
    let mut b=Vec::new();OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|"fixture record unavailable")?.take((max+1) as u64).read_to_end(&mut b).map_err(|_|"fixture read failed")?;
    if b.len()>max||b.len() as u64!=m.len(){return Err("fixture record changed".into())} Ok(b)
}
fn pin(p:&Path)->R<Pin>{
    let physical=fs::canonicalize(p).map_err(|_|"fixture native path unavailable")?;
    let m=fs::symlink_metadata(&physical).map_err(|_|"fixture native pin unavailable")?;
    Ok(Pin{physical,dev:m.dev(),ino:m.ino(),uid:m.uid()})
}
fn policy(p:&Path)->R<(OwnerPolicy,String)>{
    if read(&p.join("control/marker"),128)?!=MARKER{return Err("not an exact synthetic fixture".into())}
    let raw=read(&p.join("control/policy.json"),65536)?;
    let pol:OwnerPolicy=serde_json::from_slice(&raw).map_err(|_|"fixture policy invalid")?;
    if pol.schema_version!=1||pol.rules.len()!=1||pol.rules[0].alias!="fixture"||pol.route_digest!="a".repeat(64)||pol.bridge_root_policy_digest!="b".repeat(64){return Err("not the synthetic fixture policy".into())}
    // Native policy paths are physical Android paths. Debian's bind mount
    // can have different lexical path and virtual uid; actual dev/ino must
    // match the native IPC directory. No target root access during issuance.
    let m=fs::symlink_metadata(p.join("ipc")).map_err(|_|"fixture IPC directory unavailable")?;
    if !m.is_dir()||m.mode()&0o777!=0o700||(m.dev(),m.ino())!=(pol.ipc.dev,pol.ipc.ino){return Err("fixture native IPC identity mismatch".into())}
    Ok((pol,wire::hash(&raw)))
}
fn prepare(p:&Path)->R<()>{
    if !cfg!(target_os="android"){return Err("prepare fixture on native Android only".into())}
    dir(p)?;let p=fs::canonicalize(p).map_err(|_|"fixture path unavailable")?;
    for n in ["control","target","journal","ipc"]{dir(&p.join(n))?}
    let rng=SystemRandom::new();
    let issuer=Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_|"fixture issuer key generation failed")?;
    let receipt=Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_|"fixture receipt key generation failed")?;
    let key=|b:&[u8]|->R<String>{Ok(wire::hex(Ed25519KeyPair::from_pkcs8(b).map_err(|_|"fixture key invalid")?.public_key().as_ref()))};
    let t=now()?;
    let pol=OwnerPolicy{schema_version:1,issuer_public_key:key(issuer.as_ref())?,receipt_public_key:key(receipt.as_ref())?,
        route_digest:"a".repeat(64),bridge_root_policy_digest:"b".repeat(64),expires_at:t+300,
        journal:pin(&p.join("journal"))?,ipc:pin(&p.join("ipc"))?,rules:vec![Rule{alias:"fixture".into(),pin:pin(&p.join("target"))?,providers:vec![Provider::Chatgpt],operations:vec![Operation::NativeCreateNew]}]};
    let raw=serde_json::to_vec(&pol).map_err(|_|"fixture policy encoding failed")?;
    put(&p.join("control/issuer.pkcs8"),issuer.as_ref())?;
    put(&p.join("control/receipt.pkcs8"),receipt.as_ref())?;
    put(&p.join("control/policy.json"),&raw)?;
    put(&p.join("control/marker"),MARKER)?;
    Adapter::load(&p.join("control/policy.json"),&wire::hash(&raw),&p.join("control/receipt.pkcs8")).map_err(|_|"native fixture policy verification failed")?;
    println!("NATIVE_CROSS_ABI_PREPARED");
    Ok(())
}
fn issuer(p:&Path,pol:&OwnerPolicy)->R<Ed25519KeyPair>{
    let k=Ed25519KeyPair::from_pkcs8(&read(&p.join("control/issuer.pkcs8"),2048)?).map_err(|_|"fixture issuer key invalid")?;
    if wire::hex(k.public_key().as_ref())!=pol.issuer_public_key{return Err("fixture issuer key mismatch".into())}Ok(k)
}
fn issue(p:&Path)->R<()>{
    if !cfg!(target_os="linux"){return Err("issue fixture from Linux/Debian only".into())}
    let (pol,policy_digest)=policy(p)?;
    let t=now()?;if t+10>=pol.expires_at{return Err("fixture expired".into())}
    let g=Grant{schema_version:1,provider:Provider::Chatgpt,request_id:"synthetic-cross-abi".into(),grant_id:format!("synthetic-{}",&policy_digest[..20]),request_fingerprint:"c".repeat(64),proof_digest:"d".repeat(64),global_gate_digest:"e".repeat(64),route_digest:pol.route_digest.clone(),bridge_root_policy_digest:pol.bridge_root_policy_digest.clone(),native_policy_digest:policy_digest,root_alias:"fixture".into(),issued_at:t,expires_at:(t+120).min(pol.expires_at),
        action:Action::NativeCreateNew{relative:"cross.txt".into(),text:CONTENT.into(),content_sha256:wire::hash(CONTENT.as_bytes())}};
    let signed=SignedGrant::sign_after_gate(g,&issuer(p,&pol)?).ok_or("synthetic grant creation failed")?;
    let raw=serde_json::to_vec(&signed).map_err(|_|"synthetic grant encoding failed")?;
    put(&p.join("control/envelope.json"),&raw)?;
    put(&p.join("ipc").join(format!("request-{}.json",wire::hash(&raw))),&raw)?;
    println!("DEBIAN_SYNTHETIC_GRANT_POSTED");Ok(())
}
fn drain(p:&Path)->R<()>{
    if !cfg!(target_os="android"){return Err("drain fixture on native Android only".into())}
    let (_,hash)=policy(p)?;
    let a=Adapter::load(&p.join("control/policy.json"),&hash,&p.join("control/receipt.pkcs8")).map_err(|e|format!("fixture adapter refused {e:?}"))?;
    let report=a.drain_once().map_err(|e|format!("fixture drain refused {e:?}"))?;
    if report.held!=0||report.refused!=0||report.ack_held!=0{return Err(format!("fixture drain hold {report:?}"))}
    println!("{}",serde_json::to_string(&report).map_err(|_|"fixture report failed")?);Ok(())
}
fn verified(p:&Path,pol:&OwnerPolicy)->R<(SignedGrant,Vec<u8>,Vec<u8>)>{
    let raw=read(&p.join("control/envelope.json"),wire::MAX_ENVELOPE)?;
    let g:SignedGrant=serde_json::from_slice(&raw).map_err(|_|"fixture envelope invalid")?;
    if !g.verify(&pol.issuer_public_key){return Err("fixture envelope signature invalid".into())}
    let resp=read(&p.join("ipc").join(format!("response-{}.json",wire::hash(&raw))),wire::MAX_RECEIPT)?;
    let r:SignedReceipt=serde_json::from_slice(&resp).map_err(|_|"fixture receipt invalid")?;
    if !r.verify_for(&pol.receipt_public_key,&g.grant)||r.receipt.status!=Status::Completed||
      r.receipt.result["content_sha256"]!=wire::hash(CONTENT.as_bytes()){return Err("fixture receipt identity or result mismatch".into())}
    Ok((g,raw,resp))
}
fn ack(p:&Path)->R<()>{
    if !cfg!(target_os="linux"){return Err("ack fixture from Linux/Debian only".into())}
    let (pol,_)=policy(p)?;let (g,raw,receipt)=verified(p,&pol)?;
    // This is solely a synthetic publication witness; no production gate
    // state or receipt delivery is claimed.
    put(&p.join("control/verified-receipt.json"),&receipt)?;
    let pub_digest=wire::hash(&[b"SYNTHETIC_FIXTURE_CONFIRMED\0".as_slice(),receipt.as_slice()].concat());
    let a=wire::Ack::for_verified_publication(&g.grant,&raw,&receipt,&pol.receipt_public_key,&pub_digest,now()?).ok_or("fixture ACK invalid")?;
    let signed=SignedAck::sign_after_publication(a,&issuer(p,&pol)?).ok_or("fixture ACK signing failed")?;
    put(&p.join("ipc").join(format!("ack-{}.json",wire::hash(&raw))),&serde_json::to_vec(&signed).map_err(|_|"fixture ACK encoding failed")?)?;
    println!("DEBIAN_SYNTHETIC_RECEIPT_VERIFIED_ACK_POSTED");Ok(())
}
fn finish(p:&Path)->R<()>{
    if !cfg!(target_os="android"){return Err("finish on native Android only".into())}
    let (pol,hash)=policy(p)?;
    let raw=read(&p.join("control/envelope.json"),wire::MAX_ENVELOPE)?;
    let g:SignedGrant=serde_json::from_slice(&raw).map_err(|_|"fixture grant invalid")?;
    let b=read(&p.join("control/verified-receipt.json"),wire::MAX_RECEIPT)?;
    let r:SignedReceipt=serde_json::from_slice(&b).map_err(|_|"fixture receipt invalid")?;
    if !r.verify_for(&pol.receipt_public_key,&g.grant)||r.receipt.status!=Status::Completed{return Err("fixture durable receipt mismatch".into())}
    if read(&p.join("target/cross.txt"),4096)?!=CONTENT.as_bytes(){return Err("fixture file mismatch".into())}
    if fs::read_dir(p.join("ipc")).map_err(|_|"fixture IPC unavailable")?.next().is_some(){return Err("fixture IPC records not compacted".into())}
    let a=Adapter::load(&p.join("control/policy.json"),&hash,&p.join("control/receipt.pkcs8")).map_err(|_|"fixture adapter reload failed")?;
    if !matches!(a.dispatch(&raw),Err(Error::Held|Error::Expired)){return Err("fixture replay not refused".into())}
    if read(&p.join("target/cross.txt"),4096)?!=CONTENT.as_bytes(){return Err("fixture changed after replay check".into())}
    println!("NATIVE_CROSS_ABI_FIXTURE_PASS");println!("synthetic signed receipt and ACK verified; replay refused; no production state changed");Ok(())
}
fn run()->R<()>{
    let args=std::env::args_os().skip(1).collect::<Vec<_>>();if args.len()!=2{return Err("usage: native_fs_crossabi_fixture <prepare|issue|drain|ack|finish> <fixture-dir>".into())}
    let p=PathBuf::from(&args[1]);let start=Instant::now();
    match args[0].to_str(){Some("prepare")=>prepare(&p),Some("issue")=>issue(&p),Some("drain")=>drain(&p),Some("ack")=>ack(&p),Some("finish")=>finish(&p),_=>Err("invalid fixture stage".into())}?;
    println!("stage_ms={}",start.elapsed().as_millis());Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("SYNTHETIC_CROSS_ABI_STOPPED: {e}");std::process::exit(2)}}
