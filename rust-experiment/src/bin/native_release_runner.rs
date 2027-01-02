//! Native, owner-enrolled maintenance only. Never a shell or Bridge restart route.
use base64::{engine::general_purpose::STANDARD,Engine};
use eclipse_bridge_rust_experiment::protocol::valid_id;
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior,OpenFlags};
use serde::{Deserialize,Serialize};
use sha2::{Sha256,Digest};
use std::{fs::{self,File,OpenOptions,DirBuilder},io::{self,Read,Write,IsTerminal},os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt,DirBuilderExt,PermissionsExt},process::CommandExt}},path::{Path,PathBuf},process::{Command,Stdio},time::{Instant,Duration}};
type R<T>=Result<T,String>;
const HOME:&str="/data/data/com.termux/files/home";
const PREFIX:&str="/data/data/com.termux/files/usr";
const ROOT:&str="/data/data/com.termux/files/home/.local/state/eclipse-native-release-runner";
const ELROOT:&str="/data/data/com.termux/files/home/.local/share/eclipse-local";
const LIMIT:u64=65536;
fn e(x:impl std::fmt::Display)->String{x.to_string()}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn now()->R<u64>{std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x|x.as_secs()).map_err(|_|"clock unavailable".into())}
fn native()->bool{(unsafe{libc::geteuid()})!=0&&std::env::var("HOME").ok().as_deref()==Some(HOME)&&std::env::var("PREFIX").ok().as_deref()==Some(PREFIX)&&Path::new(HOME).canonicalize().ok().as_deref()==Some(Path::new(HOME))}
fn private_dir(p:&Path)->R<()>{
 let m=fs::symlink_metadata(p).map_err(e)?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||p.canonicalize().map_err(e)?!=p{return Err("unsafe private directory".into())}Ok(())
}
fn mkdir(p:&Path)->R<()>{DirBuilder::new().mode(0o700).create(p).map_err(e)?;private_dir(p)}
fn read(p:&Path,max:u64,private:bool)->R<Vec<u8>>{
 let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(p).map_err(|err| format!("open {}: {}",p.display(),err))?;
 let m=f.metadata().map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&(if private{0o077}else{0o022})!=0||m.nlink()!=1||m.len()>max{return Err("unsafe input file".into())}
 let mut b=vec![];f.take(max+1).read_to_end(&mut b).map_err(e)?;if b.len() as u64>max{return Err("input too large".into())}Ok(b)
}
fn put(p:&Path,b:&[u8])->R<()>{
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|err| format!("open {}: {}",p.display(),err))?;
 f.write_all(b).and_then(|_|f.sync_all()).map_err(e)
}
fn sync(p:&Path)->R<()>{File::open(p).and_then(|f|f.sync_all()).map_err(e)}
fn lock(root:&Path)->R<File>{
 private_dir(root)?;
 let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(root.join("runner.lock")).map_err(|err| format!("open runner.lock: {}",err))?;
 let m=f.metadata().map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe lock".into())}
 if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err("maintenance busy; status only".into())}Ok(f)
}
fn tty()->R<File>{
 if !native()||!io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("native owner foreground terminal required".into())}
 let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open("/dev/tty").map_err(|err| format!("open /dev/tty: {}",err))?;
 if !f.is_terminal()||unsafe{libc::tcgetpgrp(f.as_raw_fd())}!=unsafe{libc::getpgrp()}{return Err("owner foreground terminal required".into())}Ok(f)
}
fn confirm(description:&str)->R<()>{
 let mut f=tty()?;let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"entropy unavailable")?;
 let challenge=hash(&[description.as_bytes(),&nonce].concat());
 if unsafe{libc::tcflush(f.as_raw_fd(),libc::TCIFLUSH)}!=0{return Err("terminal input flush failed".into())}
 let phrase=format!("APPROVE NATIVE {}",&challenge[..24]);
 writeln!(f,"{description}\nReview: {challenge}\nType exactly {phrase} (120 seconds; Enter cancels).").and_then(|_|f.flush()).map_err(e)?;
 let mut p=libc::pollfd{fd:f.as_raw_fd(),events:libc::POLLIN,revents:0};
 if unsafe{libc::poll(&mut p,1,120_000)}!=1{return Err("owner review cancelled".into())}
 let mut buf=[0;128];let n=f.read(&mut buf).map_err(e)?;
 if n==0||n==buf.len()||buf[..n]!=format!("{phrase}\n").as_bytes()[..]||unsafe{libc::poll(&mut p,1,120)}>0{return Err("owner review cancelled".into())}Ok(())
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Package{ name:String, version:String }
fn valid_package(p:&Package)->bool{
 matches!(p.name.as_str(),"sqlite"|"libsqlite")&&!p.version.is_empty()&&p.version.len()<=64&&p.version.bytes().all(|b|b.is_ascii_alphanumeric()||b".:+~_-".contains(&b))&&p.version.as_bytes()[0].is_ascii_digit()
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant{version:u32, public_key_pem:String, issued_at:u64,expires_at:u64,max_requests:u32,packages:Vec<Package>,el30_release:bool,#[serde(default)] hybrid_wake_release:bool,#[serde(default)] fastpath_v3_release:bool,apt_sha256:String,dpkg_sha256:String,dpkg_install_sha256:String,dpkg_deb_sha256:String,openssl_sha256:String}
fn public_key(pem:&str)->R<Vec<u8>>{
 let lines:Vec<&str>=pem.lines().collect();if lines.len()!=3||lines[0]!="-----BEGIN PUBLIC KEY-----"||lines[2]!="-----END PUBLIC KEY-----"{return Err("exact Ed25519 PEM required".into())}
 let b=STANDARD.decode(lines[1]).map_err(e)?;
 if b.len()!=44||b[..12]!=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]{return Err("Ed25519 public key required".into())}Ok(b)
}
fn grant_check(g:&Grant,t:u64)->R<()>{
 if g.version!=1||g.issued_at>t||t>=g.expires_at||g.expires_at-g.issued_at>30*86400||!(1..=32).contains(&g.max_requests)||g.packages.len()>2||(!g.el30_release&&!g.hybrid_wake_release&&!g.fastpath_v3_release&&g.packages.is_empty())||!hex(&g.apt_sha256,64)||!hex(&g.dpkg_sha256,64)||!hex(&g.dpkg_install_sha256,64)||!hex(&g.dpkg_deb_sha256,64)||!hex(&g.openssl_sha256,64){return Err("invalid or expired exact grant".into())}
 public_key(&g.public_key_pem)?;
 for (i,p) in g.packages.iter().enumerate(){if !valid_package(p)||g.packages[..i].iter().any(|x|x.name==p.name){return Err("invalid package grant".into())}}Ok(())
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{version:u32,id:String,grant_sha256:String,issued_at:u64,expires_at:u64,action:Action,#[serde(default,skip_serializing_if="Option::is_none")] standing_release:Option<StandingEvidence>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(tag="type",rename_all="snake_case",deny_unknown_fields)]
enum Action{InstallDependencies{packages:Vec<Package>},El30Release{revision:String,manifest_sha256:String,helper_sha256:String},HybridWakeRelease{revision:String,manifest_sha256:String,helper_sha256:String,predecessor_sha256:String},FastpathV3Release{revision:String,manifest_sha256:String,predecessor_sha256:String},Vu3Release{revision:String,manifest_sha256:String,predecessor_sha256:String},DualTvGatewayRelease{revision:String,manifest_sha256:String,predecessor_sha256:String},EnrollUnifiedProject{evidence:EnrollmentEvidence}}
fn request_check(r:&Request,g:&Grant,digest:&str,t:u64)->R<()>{
 if r.version!=1||!valid_id(&r.id)||r.grant_sha256!=digest||r.issued_at<g.issued_at||r.issued_at>t||t>=r.expires_at||r.expires_at>g.expires_at||r.expires_at-r.issued_at>300{return Err("invalid, expired or out-of-scope request".into())}
 match &r.action{
  Action::InstallDependencies{packages}=>{if packages.is_empty()||packages.len()>2||packages.iter().enumerate().any(|(i,p)|!valid_package(p)||!g.packages.contains(p)||packages[..i].iter().any(|x|x.name==p.name)){return Err("dependency outside exact standing scope".into())}},
  Action::El30Release{revision,manifest_sha256,helper_sha256}=>if !g.el30_release||!hex(revision,40)||!hex(manifest_sha256,64)||!hex(helper_sha256,64){return Err("release outside scope".into())},
  Action::HybridWakeRelease{revision,manifest_sha256,helper_sha256,predecessor_sha256}=>if !g.hybrid_wake_release||!hex(predecessor_sha256,64)||!hex(revision,40)||!hex(manifest_sha256,64)||!hex(helper_sha256,64){return Err("hybrid wake release outside scope".into())},
  Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256}=>if !g.fastpath_v3_release||!hex(revision,40)||!hex(manifest_sha256,64)||!hex(predecessor_sha256,64){return Err("FASTPATH release outside exact scope".into())},
  Action::Vu3Release{revision,manifest_sha256,predecessor_sha256}=>if r.standing_release.is_none()||!hex(revision,40)||!hex(manifest_sha256,64)||!hex(predecessor_sha256,64){return Err("VU3 requires its own enrolled standing release scope".into())},
  Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256}=>if r.standing_release.is_none()||!hex(revision,40)||!unified_digest(manifest_sha256)||!unified_digest(predecessor_sha256){return Err("dual-TV Gateway requires exact enrolled standing release scope".into())},
  Action::EnrollUnifiedProject{evidence}=>if r.standing_release.is_some()||evidence.body.request_id!=r.id||evidence.body.policy.grant_sha256!=digest||evidence.body.issued_at>t||t>=evidence.body.expires_at||evidence.body.expires_at-evidence.body.issued_at>300||evidence.body.expires_at>r.expires_at{return Err("delegated enrollment request binding refused".into())}
 }Ok(())
}

// Shared, project-scoped standing release controller. No policy is enrolled by
// installing this binary. The existing remote grant is necessary, but never
// sufficient to authorize unattended releases. A distinct enrolled CI attestor
// signs the exact domain-separated release intent; no generic shell adapter.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum ReleaseAdapter{FastpathV3Original,Vu3Controller,DualTvGateway,EclipseLocal,BridgeCore,Coldwatch,Sculta,AppsScript,Render}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct UnifiedPolicy{
 version:u32,project:String,adapter:ReleaseAdapter,repository:String,source_ref:String,
 workflow_path:String,workflow_sha256:String,attestor_public_key_pem:String,
 grant_sha256:String,initial_predecessor_sha256:String,issued_at:u64,expires_at:u64,max_releases:u32,
 #[serde(default,skip_serializing_if="Option::is_none")] target_identity_sha256:Option<String>
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingBody{
 version:u32,policy_sha256:String,project:String,sequence:u32,request_id:String,grant_sha256:String,
 adapter:ReleaseAdapter,repository:String,source_ref:String,source_sha:String,workflow_path:String,
 workflow_sha256:String,run_id:u64,run_attempt:u32,conclusion:String,ci_receipt_sha256:String,
 manifest_sha256:String,predecessor_sha256:String,issued_at:u64,expires_at:u64
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct StandingEvidence{body:StandingBody,signature_base64:String}
const UNIFIED_DOMAIN:&str="ECLIPSE_UNIFIED_GITHUB_RELEASE_V1";
const UNIFIED_SCHEMA:&str="CREATE TABLE IF NOT EXISTS unified_release_policies(project TEXT PRIMARY KEY,sha TEXT NOT NULL,body TEXT NOT NULL,next_sequence INTEGER NOT NULL,head TEXT NOT NULL,pending_id TEXT,revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE IF NOT EXISTS unified_release_claims(id TEXT PRIMARY KEY,project TEXT NOT NULL,policy_sha TEXT NOT NULL,sequence INTEGER NOT NULL,manifest TEXT NOT NULL,predecessor TEXT NOT NULL,state TEXT NOT NULL,UNIQUE(project,policy_sha,sequence)); CREATE TABLE IF NOT EXISTS unified_release_policy_history(sha TEXT PRIMARY KEY,project TEXT NOT NULL,body TEXT NOT NULL,head TEXT NOT NULL,next_sequence INTEGER NOT NULL,revoked INTEGER NOT NULL,replaced_at INTEGER NOT NULL);";
fn unified_component(s:&str)->bool{!s.is_empty()&&s!="."&&s!=".."&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.-".contains(&b))}
fn unified_repo(s:&str)->bool{s.len()<=240&&s.split_once('/').is_some_and(|(a,b)|unified_component(a)&&unified_component(b))}
fn unified_ref(s:&str)->bool{s.len()<=240&&s.strip_prefix("refs/heads/").is_some_and(|r|!r.contains("..")&&r.split('/').all(unified_component))}
fn unified_workflow(s:&str)->bool{s.strip_prefix(".github/workflows/").is_some_and(|p|unified_component(p)&&(p.ends_with(".yml")||p.ends_with(".yaml")))}
fn unified_digest(s:&str)->bool{hex(s,64)&&s.bytes().any(|b|b!=b'0')}
fn unified_policy_check(p:&UnifiedPolicy,g:&Grant,grant:&str,t:u64)->R<()>{
 if p.version!=1||!unified_component(&p.project)||!unified_repo(&p.repository)||!unified_ref(&p.source_ref)||!unified_workflow(&p.workflow_path)||!unified_digest(&p.workflow_sha256)||p.grant_sha256!=grant||!unified_digest(&p.initial_predecessor_sha256)||p.issued_at<g.issued_at||p.issued_at>t||t>=p.expires_at||p.expires_at>g.expires_at||!(1..=8).contains(&p.max_releases){return Err("unified policy exact project/repository/workflow/expiry refused".into())}
 if public_key(&p.attestor_public_key_pem)?==public_key(&g.public_key_pem)?{return Err("release attestor must be distinct from transport signer".into())}
 // Explicit adapters only. Additional projects require reviewed implementation
 // and owner enrollment, not caller-selected executables or shell.
 match p.adapter{
  ReleaseAdapter::FastpathV3Original if g.fastpath_v3_release&&p.target_identity_sha256.is_none()=>(),
  // The VU3 capability is granted only by its separate native owner-enrolled
  // project policy; the transport grant supplies transport identity, not BF1 authority.
  ReleaseAdapter::Vu3Controller if p.project=="vu3-new"&&p.target_identity_sha256.as_deref().is_some_and(unified_digest)=>(),
  ReleaseAdapter::DualTvGateway if p.project=="dual-tv-gateway"&&p.repository=="rmtaa0916/eclipse-transport"&&p.source_ref=="refs/heads/development/realtime-vu3-browser"&&((p.max_releases==1&&p.initial_predecessor_sha256==DUAL_TV_ORIGINAL_SHA)||(p.max_releases==2&&p.initial_predecessor_sha256==DUAL_TV_LISTENER_SHA))&&p.target_identity_sha256.as_deref().is_some_and(unified_digest)=>(),
  _=>return Err("project adapter not qualified for unattended native release".into())
 }
 Ok(())
}
fn unified_body_check(b:&StandingBody,p:&UnifiedPolicy,ph:&str,r:&Request,t:u64)->R<()>{
 if b.version!=1||b.policy_sha256!=ph||b.project!=p.project||b.adapter!=p.adapter||b.request_id!=r.id||b.grant_sha256!=r.grant_sha256||b.repository!=p.repository||b.source_ref!=p.source_ref||b.workflow_path!=p.workflow_path||b.workflow_sha256!=p.workflow_sha256||!hex(&b.source_sha,40)||b.run_id==0||b.run_attempt==0||b.conclusion!="success"||!unified_digest(&b.ci_receipt_sha256)||b.issued_at<p.issued_at||b.issued_at>t||t>=b.expires_at||b.expires_at>p.expires_at||b.expires_at-b.issued_at>300||b.expires_at>r.expires_at||!(1..=p.max_releases).contains(&b.sequence){return Err("unified signed CI/provenance mismatch".into())}
 if dual_tv_combined_policy(p){if b.sequence!=2||b.source_sha!=DUAL_TV_COMBINED_SOURCE||b.manifest_sha256!=DUAL_TV_COMBINED_MANIFEST||b.predecessor_sha256!=DUAL_TV_LISTENER_SHA||b.run_id!=53321931789||b.run_attempt!=1{return Err("combined transition exact signed release tuple refused".into())}}else if b.source_sha==DUAL_TV_COMBINED_SOURCE&&p.adapter==ReleaseAdapter::DualTvGateway{return Err("combined transition requires exact owner reviewed policy".into())}
 match &r.action{Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256} if p.adapter==ReleaseAdapter::FastpathV3Original&&revision==&b.source_sha&&manifest_sha256==&b.manifest_sha256&&predecessor_sha256==&b.predecessor_sha256=>Ok(()),Action::Vu3Release{revision,manifest_sha256,predecessor_sha256} if p.adapter==ReleaseAdapter::Vu3Controller&&revision==&b.source_sha&&manifest_sha256==&b.manifest_sha256&&predecessor_sha256==&b.predecessor_sha256=>Ok(()),Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256} if p.adapter==ReleaseAdapter::DualTvGateway&&revision==&b.source_sha&&manifest_sha256==&b.manifest_sha256&&predecessor_sha256==&b.predecessor_sha256=>Ok(()),_=>Err("unified intent and native adapter action differ".into())}
}
fn unified_signed_bytes(b:&StandingBody)->R<Vec<u8>>{let mut v=UNIFIED_DOMAIN.as_bytes().to_vec();v.push(b'\n');v.extend(serde_json::to_vec(b).map_err(e)?);v.push(b'\n');Ok(v)}
fn unified_policy_row(c:&Connection,project:&str)->R<(UnifiedPolicy,String,u32,String,Option<String>,u32)>{
 let (body,ph,seq,head,pending,revoked):(String,String,u32,String,Option<String>,u32)=c.query_row("SELECT body,sha,next_sequence,head,pending_id,revoked FROM unified_release_policies WHERE project=?1",[project],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?))).map_err(|_|"unified project policy not enrolled")?;
 if hash(body.as_bytes())!=ph{return Err("unified policy digest mismatch".into())}
 Ok((serde_json::from_str(&body).map_err(e)?,ph,seq,head,pending,revoked))
}
fn unified_policy_for_request(c:&Connection,g:&Grant,r:&Request,t:u64)->R<UnifiedPolicy>{
 let b=&r.standing_release.as_ref().ok_or("unified release evidence missing")?.body;
 let (p,ph,seq,head,pending,revoked)=unified_policy_row(c,&b.project)?;
 unified_policy_check(&p,g,&r.grant_sha256,t)?;unified_body_check(b,&p,&ph,r,t)?;
 if revoked!=0||pending.is_some()||seq!=b.sequence||head!=b.predecessor_sha256{return Err("unified policy revoked, busy, exhausted or predecessor changed".into())}
 Ok(p)
}
fn unified_verify(root:&Path,c:&Connection,g:&Grant,r:&Request,t:u64)->R<()>{
 let p=unified_policy_for_request(c,g,r,t)?;
 let ev=r.standing_release.as_ref().ok_or("unified evidence missing")?;
 let sig=STANDARD.decode(&ev.signature_base64).map_err(e)?;
 let mut attestor=g.clone();attestor.public_key_pem=p.attestor_public_key_pem;
 verify_with_exe(root,&tool("openssl",&g.openssl_sha256)?,&attestor,&unified_signed_bytes(&ev.body)?,&sig)
}
fn unified_check_claimed(c:&Connection,g:&Grant,r:&Request,t:u64)->R<()>{
 let b=&r.standing_release.as_ref().ok_or("unified evidence missing")?.body;
 let(p,ph,seq,head,pending,revoked)=unified_policy_row(c,&b.project)?;
 unified_policy_check(&p,g,&r.grant_sha256,t)?;unified_body_check(b,&p,&ph,r,t)?;
 if revoked!=0||pending.as_deref()!=Some(r.id.as_str())||seq!=b.sequence||head!=b.predecessor_sha256{return Err("claimed unified authority changed".into())}
 let cstate:String=c.query_row("SELECT state FROM unified_release_claims WHERE id=?1 AND project=?2 AND policy_sha=?3 AND sequence=?4",params![r.id,b.project,b.policy_sha256,b.sequence],|x|x.get(0)).map_err(e)?;
 if cstate!="RUNNING"{return Err("unified release not durably claimed".into())}Ok(())
}
fn unified_claim(c:&Connection,g:&Grant,r:&Request,t:u64)->R<()>{
 let p=unified_policy_for_request(c,g,r,t)?;let b=&r.standing_release.as_ref().ok_or("unified evidence missing")?.body;
 if c.execute("UPDATE unified_release_policies SET pending_id=?1 WHERE project=?2 AND sha=?3 AND next_sequence=?4 AND head=?5 AND pending_id IS NULL AND revoked=0",params![r.id,p.project,b.policy_sha256,b.sequence,b.predecessor_sha256]).map_err(e)?!=1{return Err("unified atomic policy admission refused".into())}
 c.execute("INSERT INTO unified_release_claims VALUES(?1,?2,?3,?4,?5,?6,'RUNNING')",params![r.id,p.project,b.policy_sha256,b.sequence,b.manifest_sha256,b.predecessor_sha256]).map_err(e)?;Ok(())
}
fn unified_terminal(c:&Connection,id:&str,v:&serde_json::Value)->R<()>{
 // Manual releases and legacy databases must not require standing tables.
 let exists:i64=c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='unified_release_claims'",[],|x|x.get(0)).map_err(e)?;
 if exists==0{return Ok(())}
 let row:Option<(String,String,u32,String,String)>=c.query_row("SELECT project,policy_sha,sequence,manifest,predecessor FROM unified_release_claims WHERE id=?1 AND state='RUNNING'",[id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).optional().map_err(e)?;
 let Some((project,ph,sequence,manifest,predecessor))=row else{return Ok(())};
 let state=v["state"].as_str().ok_or("missing unified terminal status")?;
 if state=="VERIFIED"{
  let result=&v["result"];let head=result["host_sha256"].as_str().filter(|s|unified_digest(s)).ok_or("verified successor head missing")?;
  if result["verified"]!="signed_standing_native_entrypoint_installed"||result["standing_policy_sha256"]!=ph||result["standing_sequence"]!=sequence||result["manifest_sha256"]!=manifest||result["predecessor_sha256"]!=predecessor{return Err("unified terminal artifact identity mismatch".into())}
  if manifest==DUAL_TV_COMBINED_MANIFEST&&(project!="dual-tv-gateway"||head!=DUAL_TV_COMBINED_LISTENER||result["vu3_controller_sha256"]!=DUAL_TV_COMBINED_VU3||result["vu3_predecessor_sha256"]!=DUAL_TV_VU3_SHA||result["bf1_controller_sha256"]!=DUAL_TV_BF1_SHA){return Err("combined terminal pair identity mismatch".into())}
  if c.execute("UPDATE unified_release_policies SET head=?1,next_sequence=next_sequence+1,pending_id=NULL WHERE project=?2 AND sha=?3 AND pending_id=?4 AND next_sequence=?5 AND head=?6",params![head,project,ph,id,sequence,predecessor]).map_err(e)?!=1{return Err("unified terminal chain commit refused".into())}
 }else if state!="UNCERTAIN"{return Err("unified terminal state refused".into())}
 // UNCERTAIN retains pending_id to block automatic successors until exact
 // owner recovery. Neither retries nor permission renewal erase history.
 if c.execute("UPDATE unified_release_claims SET state=?1 WHERE id=?2 AND state='RUNNING'",params![state,id]).map_err(e)?!=1{return Err("unified receipt commit refused".into())}Ok(())
}
fn unified_enroll(root:&Path,c:&Connection,input:&Path)->R<()>{
 let _tty=tty()?;let raw=read(input,LIMIT,true)?;let p:UnifiedPolicy=serde_json::from_slice(&raw).map_err(e)?;
 let graw=read(&root.join("grant.json"),LIMIT,true)?;let gd=hash(&graw);let g:Grant=serde_json::from_slice(&graw).map_err(e)?;
 grant_check(&g,now()?)?;unified_policy_check(&p,&g,&gd,now()?)?;
 if unified_actual_head(&p)?!=p.initial_predecessor_sha256{return Err("unified enrollment predecessor does not match actual host".into())}
 let (active,revoked):(String,u32)=c.query_row("SELECT grant,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 if active!=gd||revoked!=0{return Err("native grant revoked or changed".into())}
 let second=p.adapter==ReleaseAdapter::DualTvGateway&&p.max_releases==2;
 let combined=dual_tv_combined_policy(&p);
 let probe_frontend=if second{
  let(old,old_sha,seq,head,pending,revoked)=unified_policy_row(c,&p.project)?;
  let approved_relation=if combined{dual_tv_combined_reviewer(&old,&p,&old_sha,&head,seq,pending.is_some(),revoked,now()?)}else{dual_tv_second_policy(&old,&p,&head,seq,pending.is_some(),revoked,now()?)};
  if !approved_relation{return Err("exact exhausted dual-TV predecessor policy required".into())}
  Some(if combined{dual_tv_combined_native_probe()?}else{dual_tv_second_native_probe()?})
 }else{None};
 let body=serde_json::to_vec(&p).map_err(e)?;let ph=hash(&body);
 let description=if combined{let frontend=probe_frontend.as_ref().ok_or("dual-TV combined PRoot probe missing")?;format!("Approve ONE exact combined dual-TV pair transition. Existing signer, expiry and history preserved; BF1 unchanged. VU3 Rust browser {DUAL_TV_VU3_SHA} -> {DUAL_TV_COMBINED_VU3}; listener {DUAL_TV_LISTENER_SHA} -> {DUAL_TV_COMBINED_LISTENER}; exact source {DUAL_TV_COMBINED_SOURCE}; manifest {DUAL_TV_COMBINED_MANIFEST}; both PRoot no-frame proofs verified, frontend {frontend}. Only while exact VU3 worker and listener quiesced, preserve rollback and no Bridge or BF1 worker restart. No automatic lifecycle action or new signer. Policy SHA256: {ph}\n{}",String::from_utf8_lossy(&body))}else if let Some(frontend)=probe_frontend{format!("Approve EXACT BF1 relative-socket listener successor only. Native PRoot absolute ENOENT / relative no-frame PASS verified; frontend SHA {frontend}. Original policy history, scope, expiry, VU3, registries and other projects unchanged. Source {DUAL_TV_SECOND_SOURCE}\nCurrent listener {DUAL_TV_LISTENER_SHA}\nCandidate {DUAL_TV_SECOND_SHA}\nStage manifest {DUAL_TV_SECOND_STAGE_MANIFEST}\nPolicy SHA256: {ph}\n{}",String::from_utf8_lossy(&body))}else{format!("Enroll standing GitHub release policy for routine exact successors ONLY. No automatic service or Bridge restart. Missing or failed evidence blocks.\nPolicy SHA256: {ph}\n{}",String::from_utf8_lossy(&body))};
 confirm(&description)?;
 let t=now()?;grant_check(&g,t)?;unified_policy_check(&p,&g,&gd,t)?;
 if read(input,LIMIT,true)?!=raw||read(&root.join("grant.json"),LIMIT,true)?!=graw||unified_actual_head(&p)?!=p.initial_predecessor_sha256{return Err("reviewed unified policy changed".into())}
 c.execute_batch(UNIFIED_SCHEMA).map_err(e)?;
 // A replacement requires a fresh genuine review, no unresolved claim, and
 // expired/revoked old authority. Archive prior policy and sequence atomically.
 let tx=c.unchecked_transaction().map_err(e)?;
 let existing:Option<(String,String,String,u32,Option<String>,u32)>=tx.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[&p.project],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?))).optional().map_err(e)?;
 let mut next=1u32;
 if let Some((old_sha,old_body,old_head,old_seq,pending,revoked))=existing{
  let old:UnifiedPolicy=serde_json::from_str(&old_body).map_err(e)?;
  if hash(old_body.as_bytes())!=old_sha||pending.is_some(){return Err("existing unified policy unresolved".into())}
  if second{
   let approved_relation=if combined{dual_tv_combined_reviewer(&old,&p,&old_sha,&old_head,old_seq,false,revoked,t)}else{dual_tv_second_policy(&old,&p,&old_head,old_seq,false,revoked,t)};
   if !approved_relation{return Err("reviewed exact exhausted dual-TV successor changed".into())}
   next=2;
  }else if revoked==0&&t<old.expires_at{return Err("existing unified policy still active; revoke first".into())}
  tx.execute("INSERT INTO unified_release_policy_history VALUES(?1,?2,?3,?4,?5,?6,?7)",params![old_sha,p.project,old_body,old_head,old_seq,revoked,t]).map_err(e)?;
  tx.execute("DELETE FROM unified_release_policies WHERE project=?1 AND sha=?2",params![p.project,old_sha]).map_err(e)?;
 }else if second{return Err("original dual-TV policy history required".into())}
 tx.execute("INSERT INTO unified_release_policies VALUES(?1,?2,?3,?5,?4,NULL,0)",params![p.project,ph,String::from_utf8(body).map_err(e)?,p.initial_predecessor_sha256,next]).map_err(e)?;tx.commit().map_err(e)?;
 println!("{}",serde_json::json!({"state":"UNIFIED_STANDING_POLICY_ENROLLED","project":p.project,"policy_sha256":ph,"next_sequence":next,"expires_at":p.expires_at}));Ok(())
}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentDelegation{
 version:u32,grant_sha256:String,repository_owner:String,adapters:Vec<ReleaseAdapter>,
 registry_attestor_public_key_pem:String,issued_at:u64,expires_at:u64,max_registrations:u32,max_releases_per_project:u32
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentBody{
 version:u32,delegation_sha256:String,request_id:String,policy:UnifiedPolicy,
 source_sha:String,run_id:u64,run_attempt:u32,conclusion:String,ci_receipt_sha256:String,issued_at:u64,expires_at:u64
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentEvidence{body:EnrollmentBody,signature_base64:String}
const ENROLL_DOMAIN:&str="ECLIPSE_UNIFIED_PROJECT_ENROLLMENT_V1";
const ENROLL_SCHEMA:&str="CREATE TABLE IF NOT EXISTS enrollment_delegation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sha TEXT NOT NULL,body TEXT NOT NULL,used INTEGER NOT NULL,revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE IF NOT EXISTS enrollment_delegation_history(sha TEXT PRIMARY KEY,body TEXT NOT NULL,used INTEGER NOT NULL,revoked INTEGER NOT NULL,replaced_at INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS enrollment_receipts(id TEXT PRIMARY KEY,delegation_sha TEXT NOT NULL,project TEXT NOT NULL,policy_sha TEXT NOT NULL);";
fn enrollment_delegation_check(d:&EnrollmentDelegation,g:&Grant,gd:&str,t:u64)->R<()>{
 if d.version!=1||d.grant_sha256!=gd||!unified_component(&d.repository_owner)||d.issued_at<g.issued_at||d.issued_at>t||t>=d.expires_at||d.expires_at>g.expires_at||!(1..=32).contains(&d.max_registrations)||!(1..=8).contains(&d.max_releases_per_project)||d.adapters.is_empty()||d.adapters.len()>2||d.adapters.iter().enumerate().any(|(i,a)|!matches!(a,ReleaseAdapter::FastpathV3Original|ReleaseAdapter::Vu3Controller)||d.adapters[..i].contains(a)){return Err("delegated enrollment scope invalid or expired".into())}
 if public_key(&d.registry_attestor_public_key_pem)?==public_key(&g.public_key_pem)?{return Err("registry attestor must differ from transport signer".into())}Ok(())
}
fn enrollment_signed_bytes(b:&EnrollmentBody)->R<Vec<u8>>{let mut out=ENROLL_DOMAIN.as_bytes().to_vec();out.push(b'\n');out.extend(serde_json::to_vec(b).map_err(e)?);out.push(b'\n');Ok(out)}
fn enrollment_row(c:&Connection)->R<(EnrollmentDelegation,String,u32,u32)>{
 let(sha,body,used,revoked):(String,String,u32,u32)=c.query_row("SELECT sha,body,used,revoked FROM enrollment_delegation WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(e)?;
 if hash(body.as_bytes())!=sha{return Err("delegation ledger integrity mismatch".into())}Ok((serde_json::from_str(&body).map_err(e)?,sha,used,revoked))
}
fn enrollment_body_check(b:&EnrollmentBody,d:&EnrollmentDelegation,dh:&str,g:&Grant,gd:&str,r:&Request,t:u64)->R<()>{
 let p=&b.policy;
 enrollment_delegation_check(d,g,gd,t)?;unified_policy_check(p,g,gd,t)?;
 if b.version!=1||b.delegation_sha256!=dh||b.request_id!=r.id||!hex(&b.source_sha,40)||b.run_id==0||b.run_attempt==0||b.conclusion!="success"||!unified_digest(&b.ci_receipt_sha256)||b.issued_at<d.issued_at||b.issued_at>t||t>=b.expires_at||b.expires_at>d.expires_at||b.expires_at>r.expires_at||b.expires_at-b.issued_at>300||p.expires_at>d.expires_at||p.max_releases>d.max_releases_per_project||p.issued_at<d.issued_at||p.repository.split_once('/').map(|x|x.0)!=Some(d.repository_owner.as_str())||!d.adapters.contains(&p.adapter){return Err("delegated project scope refused".into())}
 if public_key(&p.attestor_public_key_pem)?==public_key(&d.registry_attestor_public_key_pem)?{return Err("separate project and registry attestors required".into())}
 // A delegated registration cannot create multiple policies targeting the
 // same protected entrypoint. Ordinary projects need no native grant at all.
 match p.adapter{ReleaseAdapter::FastpathV3Original if p.project=="fastpath-original"=>(),ReleaseAdapter::Vu3Controller if p.project=="vu3-new"=>(),_=>return Err("unregistered protected target".into())}
 Ok(())
}
fn enrollment_delegate(root:&Path,c:&Connection,input:&Path)->R<()>{
 let _tty=tty()?;let raw=read(input,LIMIT,true)?;let d:EnrollmentDelegation=serde_json::from_slice(&raw).map_err(e)?;
 let graw=read(&root.join("grant.json"),LIMIT,true)?;let gd=hash(&graw);let g:Grant=serde_json::from_slice(&graw).map_err(e)?;
 let t=now()?;grant_check(&g,t)?;enrollment_delegation_check(&d,&g,&gd,t)?;
 let (stored,revoked):(String,u32)=c.query_row("SELECT grant,revoked FROM policy",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(e)?;
 if stored!=gd||revoked!=0{return Err("transport authority unavailable".into())}
 let body=serde_json::to_vec(&d).map_err(e)?;let dh=hash(&body);
 confirm(&format!("One-time standing project registration delegation. Future eligible registrations need no foreground command. No arbitrary paths, commands, service restart or scope expansion.\nDelegation SHA256 {dh}\n{}",String::from_utf8_lossy(&body)))?;
 let t=now()?;grant_check(&g,t)?;enrollment_delegation_check(&d,&g,&gd,t)?;
 if read(input,LIMIT,true)?!=raw||read(&root.join("grant.json"),LIMIT,true)?!=graw{return Err("reviewed delegation changed".into())}
 c.execute_batch(ENROLL_SCHEMA).map_err(e)?;
 let tx=c.unchecked_transaction().map_err(e)?;
 let old:Option<(String,String,u32,u32)>=tx.query_row("SELECT sha,body,used,revoked FROM enrollment_delegation WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(e)?;
 if let Some((sha,text,used,revoked))=old{
  let previous:EnrollmentDelegation=serde_json::from_str(&text).map_err(e)?;
  if hash(text.as_bytes())!=sha||(revoked==0&&t<previous.expires_at){return Err("existing delegation active; do not replace silently".into())}
  tx.execute("INSERT INTO enrollment_delegation_history VALUES(?1,?2,?3,?4,?5)",params![sha,text,used,revoked,t]).map_err(e)?;
  tx.execute("DELETE FROM enrollment_delegation WHERE singleton=1",[]).map_err(e)?;
 }
 tx.execute("INSERT INTO enrollment_delegation VALUES(1,?1,?2,0,0)",params![dh,String::from_utf8(body).map_err(e)?]).map_err(e)?;tx.commit().map_err(e)?;
 println!("{}",serde_json::json!({"state":"UNIFIED_ENROLLMENT_DELEGATED","delegation_sha256":dh,"repository_owner":d.repository_owner,"max_registrations":d.max_registrations,"expires_at":d.expires_at}));Ok(())
}
fn enrollment_status(c:&Connection)->R<()>{
 let(d,sha,used,revoked)=enrollment_row(c)?;
 println!("{}",serde_json::json!({"delegation_sha256":sha,"repository_owner":d.repository_owner,"adapters":d.adapters,"used":used,"max_registrations":d.max_registrations,"max_releases_per_project":d.max_releases_per_project,"expires_at":d.expires_at,"revoked":revoked!=0}));Ok(())
}
fn enrollment_revoke(c:&Connection)->R<()>{
 let _tty=tty()?;let(_,sha,_,_)=enrollment_row(c)?;
 confirm(&format!("Revoke new-project registration delegation {sha}. Existing separately enrolled projects and receipts retained."))?;
 if c.execute("UPDATE enrollment_delegation SET revoked=1 WHERE singleton=1 AND sha=?1",[sha]).map_err(e)?!=1{return Err("delegation revoke refused".into())}
 println!("UNIFIED_ENROLLMENT_DELEGATION_REVOKED");Ok(())
}
fn delegated_project_enroll(root:&Path,c:&mut Connection,g:&Grant,gd:&str,r:&Request,raw:&[u8],ev:&EnrollmentEvidence)->R<serde_json::Value>{
 let t=now()?;let(d,dh,used,revoked)=enrollment_row(c)?;
 enrollment_body_check(&ev.body,&d,&dh,g,gd,r,t)?;
 if revoked!=0||used>=d.max_registrations{return Err("delegated registration revoked or exhausted".into())}
 let mut registry=g.clone();registry.public_key_pem=d.registry_attestor_public_key_pem.clone();
 verify_with_exe(root,&tool("openssl",&g.openssl_sha256)?,&registry,&enrollment_signed_bytes(&ev.body)?,&STANDARD.decode(&ev.signature_base64).map_err(e)?)?;
 let p=&ev.body.policy;
 if unified_actual_head(p)?!=p.initial_predecessor_sha256{return Err("delegated registration predecessor changed".into())}
 c.execute_batch(UNIFIED_SCHEMA).map_err(e)?;
 let t=now()?;grant_check(g,t)?;enrollment_body_check(&ev.body,&d,&dh,g,gd,r,t)?;
 let body=serde_json::to_vec(p).map_err(e)?;let ph=hash(&body);
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
 let(active,floor,global_revoked):(String,u64,u32)=tx.query_row("SELECT grant,floor,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(e)?;
 if active!=gd||global_revoked!=0||t<floor||hash(&read(&root.join("grant.json"),LIMIT,true)?)!=gd||unified_actual_head(p)?!=p.initial_predecessor_sha256{return Err("delegated enrollment state changed".into())}
 let(_,d2,used2,revoked2)=enrollment_row(&tx)?;
 if dh!=d2||used2!=used||revoked2!=0{return Err("delegation changed".into())}
 if let Some(v)=recover_exact(&tx,r,raw)?{return Ok(v)}
 let n:u32=tx.query_row("SELECT count(*) FROM requests WHERE grant=?1",[gd],|x|x.get(0)).map_err(e)?;
 if n>=g.max_requests{return Err("standing grant request capacity reached".into())}
 let existing:Option<(String,String,String,u32,Option<String>,u32)>=tx.query_row("SELECT sha,body,head,next_sequence,pending_id,revoked FROM unified_release_policies WHERE project=?1",[&p.project],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?))).optional().map_err(e)?;
 if let Some((old_sha,old_body,old_head,old_seq,pending,revoked))=existing{
  let old:UnifiedPolicy=serde_json::from_str(&old_body).map_err(e)?;
  // Same-scope renewal after expiry or sequence exhaustion only; cannot
  // re-enable an expressly revoked or unresolved project.
  if hash(old_body.as_bytes())!=old_sha||pending.is_some()||revoked!=0||(t<old.expires_at&&old_seq<=old.max_releases)||old_head!=p.initial_predecessor_sha256||old.adapter!=p.adapter||old.repository!=p.repository||old.source_ref!=p.source_ref||old.workflow_path!=p.workflow_path||old.workflow_sha256!=p.workflow_sha256||old.attestor_public_key_pem!=p.attestor_public_key_pem||old.target_identity_sha256!=p.target_identity_sha256{return Err("active, changed, revoked or unresolved project policy refused".into())}
  tx.execute("INSERT INTO unified_release_policy_history VALUES(?1,?2,?3,?4,?5,?6,?7)",params![old_sha,p.project,old_body,old_head,old_seq,revoked,t]).map_err(e)?;
  tx.execute("DELETE FROM unified_release_policies WHERE project=?1 AND sha=?2",params![p.project,old_sha]).map_err(e)?;
 }
 tx.execute("INSERT INTO unified_release_policies VALUES(?1,?2,?3,1,?4,NULL,0)",params![p.project,ph,String::from_utf8(body).map_err(e)?,p.initial_predecessor_sha256]).map_err(e)?;
 if tx.execute("UPDATE enrollment_delegation SET used=used+1 WHERE singleton=1 AND sha=?1 AND used=?2 AND revoked=0",params![dh,used]).map_err(e)?!=1{return Err("delegation consumption refused".into())}
 let receipt=serde_json::json!({"id":r.id,"state":"VERIFIED","request_sha256":hash(raw),"grant_sha256":gd,"result":{"verified":"signed_delegated_project_enrollment","project":p.project,"policy_sha256":ph,"delegation_sha256":dh,"next_sequence":1,"expires_at":p.expires_at,"bridge_restart":false,"activation_performed":false},"replayed":false});
 tx.execute("UPDATE policy SET floor=?1",[t]).map_err(e)?;
 tx.execute("INSERT INTO requests VALUES(?1,?2,?3,'VERIFIED',?4)",params![r.id,hash(raw),gd,receipt.to_string()]).map_err(e)?;
 tx.execute("INSERT INTO enrollment_receipts VALUES(?1,?2,?3,?4)",params![r.id,dh,p.project,ph]).map_err(e)?;
 tx.commit().map_err(e)?;Ok(receipt)
}
fn unified_status(c:&Connection,project:&str)->R<()>{
 if !unified_component(project){return Err("exact project name required".into())}
 let(p,ph,seq,head,pending,revoked)=unified_policy_row(c,project)?;
 println!("{}",serde_json::json!({"project":p.project,"policy_sha256":ph,"adapter":p.adapter,"repository":p.repository,"source_ref":p.source_ref,"workflow_path":p.workflow_path,"workflow_sha256":p.workflow_sha256,"next_sequence":seq,"predecessor_sha256":head,"pending":pending.is_some(),"revoked":revoked!=0,"expires_at":p.expires_at}));Ok(())
}
fn unified_revoke(c:&Connection,project:&str)->R<()>{
 let _tty=tty()?;let(_,ph,_,_,_,_)=unified_policy_row(c,project)?;
 confirm(&format!("Revoke exact unattended project policy {project} {ph}. Historical releases and receipts retained."))?;
 if c.execute("UPDATE unified_release_policies SET revoked=1 WHERE project=?1 AND sha=?2",params![project,ph]).map_err(e)?!=1{return Err("unified revoke refused".into())}
 println!("UNIFIED_POLICY_REVOKED");Ok(())
}

fn tool(name:&str,expected:&str)->R<PathBuf>{
 let p=Path::new(PREFIX).join("bin").join(name);if p.canonicalize().map_err(e)?!=p{return Err("native tool path must be canonical".into())}
 let b=read(&p,64*1024*1024,false)?;if hash(&b)!=expected||fs::metadata(&p).map_err(e)?.mode()&0o100==0{return Err("reviewed native tool changed".into())}Ok(p)
}
fn command(path:&Path)->Command{let mut c=Command::new(path);c.env_clear().env("HOME",HOME).env("PREFIX",PREFIX).env("PATH",format!("{PREFIX}/bin")).env("TMPDIR",format!("{PREFIX}/tmp")).env("LD_LIBRARY_PATH",format!("{PREFIX}/lib")).env("LC_ALL","C").env("DEBIAN_FRONTEND","noninteractive");c}
fn bounded(mut c:Command,seconds:u64,capture:bool)->R<(i32,Vec<u8>)>{
 c.stdin(Stdio::null()).stdout(if capture{Stdio::piped()}else{Stdio::null()}).stderr(Stdio::null()).process_group(0);
 let mut ch=c.spawn().map_err(e)?;let mut pipe=ch.stdout.take();let mut out=vec![];
 if let Some(p)=&pipe{let fd=p.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{let _=ch.kill();let _=ch.wait();return Err("capture setup failed".into())}}
 let deadline=Instant::now()+Duration::from_secs(seconds);let mut status=None;let mut drain_deadline=None;
 loop{
  let mut eof=pipe.is_none();
  if let Some(p)=&mut pipe{
   let mut buf=[0u8;4096];
   loop{match p.read(&mut buf){
    Ok(0)=>{eof=true;break},Ok(n)=>{out.extend_from_slice(&buf[..n]);if out.len() as u64>LIMIT{break}},
    Err(x) if x.kind()==io::ErrorKind::WouldBlock=>break,
    Err(x) if x.kind()==io::ErrorKind::Interrupted=>continue,
    Err(_)=>{out.resize(LIMIT as usize+1,0);break}
   }}
  }
  if eof{pipe.take();}
  // Do not signal a process group after its leader is reaped. A descendant
  // holding the pipe open after normal exit returns uncertain without a kill.
  if status.is_none(){match ch.try_wait(){Ok(Some(s))=>{status=Some(s);drain_deadline=Some(Instant::now()+Duration::from_millis(200));},Ok(None)=>(),Err(_)=>return Err("native process state unavailable".into())}}
  if out.len() as u64>LIMIT||Instant::now()>=deadline{
   if status.is_none(){unsafe{libc::kill(-(ch.id() as i32),libc::SIGKILL)};let _=ch.wait();}
   return Err("native command exceeded time or output bound; reconcile without replay".into())
  }
  if let Some(s)=status{
   if pipe.is_none(){return Ok((s.code().unwrap_or(-1),out))}
   if drain_deadline.is_some_and(|t|Instant::now()>=t){return Err("descendant capture still open; no replay".into())}
  }
  std::thread::sleep(Duration::from_millis(25));
 }
}
struct Scratch(PathBuf);
impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn scratch(root:&Path)->R<Scratch>{let mut n=[0u8;16];getrandom::getrandom(&mut n).map_err(|_|"entropy unavailable")?;let p=root.join(format!(".verify-{}",hash(&n)));mkdir(&p)?;Ok(Scratch(p))}
fn verify_signature(root:&Path,g:&Grant,raw:&[u8],sig:&[u8])->R<()>{
 let exe=tool("openssl",&g.openssl_sha256)?;verify_with_exe(root,&exe,g,raw,sig)
}
fn verify_with_exe(root:&Path,exe:&Path,g:&Grant,raw:&[u8],sig:&[u8])->R<()>{
 if sig.len()!=64{return Err("exact Ed25519 signature required".into())}
 public_key(&g.public_key_pem)?;let t=scratch(root)?;
 put(&t.0.join("key.pem"),g.public_key_pem.as_bytes())?;put(&t.0.join("request.json"),raw)?;put(&t.0.join("signature"),sig)?;
 let mut c=command(exe);
 #[cfg(test)]
 if exe==Path::new("/usr/bin/openssl"){c.env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C");}
 c.args(["pkeyutl","-verify","-pubin","-rawin","-inkey"]).arg(t.0.join("key.pem")).arg("-in").arg(t.0.join("request.json")).arg("-sigfile").arg(t.0.join("signature"));
 if bounded(c,10,false)?.0!=0{return Err("request signature refused".into())}Ok(())
}
fn database(root:&Path,create:bool)->R<Connection>{
 let p=root.join("journal.sqlite");if create{put(&p,b"")?;}else{let m=fs::symlink_metadata(&p).map_err(e)?;if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal".into())}}
 for n in ["journal.sqlite-journal","journal.sqlite-wal","journal.sqlite-shm"]{if let Ok(m)=fs::symlink_metadata(root.join(n)){if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal sidecar".into())}}}
 let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(|err| format!("open journal.sqlite: {}",err))?;
 c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=1000;").map_err(e)?;
 if create{c.execute_batch("CREATE TABLE policy(grant TEXT PRIMARY KEY, floor INTEGER NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE grant_history(grant TEXT PRIMARY KEY, body TEXT NOT NULL, replaced INTEGER NOT NULL); CREATE TABLE requests(id TEXT PRIMARY KEY, sha TEXT NOT NULL, grant TEXT NOT NULL, state TEXT NOT NULL, receipt TEXT);").map_err(e)?;}Ok(c)
}
fn status_db(root:&Path)->R<Connection>{
 private_dir(root)?;let p=root.join("journal.sqlite");let m=fs::symlink_metadata(&p).map_err(e)?;
 if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal".into())}
 for n in ["journal.sqlite-journal","journal.sqlite-wal","journal.sqlite-shm"]{if let Ok(m)=fs::symlink_metadata(root.join(n)){if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.nlink()!=1{return Err("unsafe journal sidecar".into())}}}
 Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(e)
}
fn claim(c:&mut Connection,g:&Grant,grant:&str,r:&Request,raw:&[u8],t:u64)->R<Option<serde_json::Value>>{
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
 let (stored,floor,revoked):(String,u64,u32)=tx.query_row("SELECT grant,floor,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(e)?;
 if stored!=grant||revoked!=0||t<floor{return Err("revoked, changed or clock rollback".into())}
 let digest=hash(raw);
 let prior:Option<(String,String,Option<String>)>=tx.query_row("SELECT sha,state,receipt FROM requests WHERE id=?1",[&r.id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(e)?;
 if let Some((d,state,receipt))=prior{if d!=digest{return Err("changed request ID refused".into())}return Ok(Some(match receipt{Some(s)=>serde_json::from_str(&s).map_err(e)?,None=>serde_json::json!({"id":r.id,"state":if state=="RUNNING"{"UNCERTAIN"}else{&state},"replayed":false})}))}
 let n:u32=tx.query_row("SELECT count(*) FROM requests WHERE grant=?1",[grant],|x|x.get(0)).map_err(e)?;
 if n>=g.max_requests{return Err("standing grant request capacity reached".into())}
 if r.standing_release.is_some(){unified_claim(&tx,g,r,t)?;}
 tx.execute("UPDATE policy SET floor=?1",[t]).map_err(e)?;
 tx.execute("INSERT INTO requests VALUES(?1,?2,?3,'RUNNING',NULL)",params![r.id,digest,grant]).map_err(e)?;tx.commit().map_err(e)?;Ok(None)
}
fn terminal(c:&Connection,id:&str,v:&serde_json::Value)->R<()>{
 let state=v["state"].as_str().ok_or("missing outcome")?;
 let tx=c.unchecked_transaction().map_err(e)?;
 if tx.execute("UPDATE requests SET state=?1,receipt=?2 WHERE id=?3 AND state='RUNNING'",params![state,v.to_string(),id]).map_err(e)?!=1{return Err("terminal receipt commit refused".into())}
 unified_terminal(&tx,id,v)?;tx.commit().map_err(e)?;Ok(())
}
fn simulation(raw:&[u8],packages:&[Package])->R<()>{
 let t=std::str::from_utf8(raw).map_err(e)?;
 for line in t.lines(){
  if line.starts_with("Remv ")||line.starts_with("Purg "){return Err("package removal refused".into())}
  if let Some(rest)=line.strip_prefix("Inst "){
   let (name,version)=rest.split_once(" (").ok_or("unexpected apt install record")?;
   // Existing-version brackets denote an upgrade. Never permit one implicitly.
   if name.contains(' ')||!packages.iter().any(|p|p.name==name&&version.split_whitespace().next().map(|x|x.trim_end_matches(')'))==Some(p.version.as_str())){return Err("unreviewed package/version mutation refused".into())}
  }
  if let Some(rest)=line.strip_prefix("Conf "){let name=rest.split_whitespace().next().unwrap_or("");if !packages.iter().any(|p|p.name==name){return Err("unreviewed package configure refused".into())}}
 }
 if !t.lines().any(|l|l.contains(" upgraded, ")&&l.contains(" newly installed, ")&&l.contains(" to remove")&&l.starts_with("0 upgraded,")){return Err("apt simulation did not establish zero upgrades".into())}
 Ok(())
}
fn package_args(c:&mut Command,packages:&[Package],simulate:bool){
 if simulate{c.arg("-s");}
 c.args(["--assume-yes","--no-install-recommends","--no-upgrade","--no-remove","install"]);
 for p in packages{c.arg(format!("{}={}",p.name,p.version));}
}
fn installed(dpkg:&Path,p:&Package)->R<bool>{
 let mut q=command(dpkg);q.args(["-W","-f=${Status}\t${Version}\n",&p.name]);
 let(code,out)=bounded(q,10,true)?;
 Ok(code==0&&std::str::from_utf8(&out).map_err(e)?.trim_end()==format!("install ok installed\t{}",p.version))
}
fn installed_version(dpkg:&Path,p:&Package)->R<Option<String>>{
 let mut q=command(dpkg);q.args(["-W","-f=${Status}\t${Version}\n",&p.name]);
 let(code,out)=bounded(q,10,true)?;
 if code!=0{return Ok(None)}
 let txt=std::str::from_utf8(&out).map_err(e)?.trim_end();
 let (status,version)=txt.split_once('\t').ok_or("unexpected dpkg query")?;
 if status=="install ok installed"{return Ok(Some(version.into()))}
 Err("package already in unproven partial state".into())
}
fn package_execute(root:&Path,g:&Grant,packages:&[Package])->R<serde_json::Value>{
 let apt=tool("apt-get",&g.apt_sha256)?;let dpkg=tool("dpkg-query",&g.dpkg_sha256)?;
 let mut missing=vec![];
 for p in packages{match installed_version(&dpkg,p)?{Some(v) if v==p.version=>(),Some(_)=>return Err("existing package upgrade refused".into()),None=>missing.push(p.clone())}}
 if missing.is_empty(){return Ok(serde_json::json!({"packages":packages,"exit_code":0,"verified":"dpkg_exact_status","no_install_needed":true}))}
 let mut sim=command(&apt);package_args(&mut sim,&missing,true);let(code,out)=bounded(sim,30,true)?;
 if code!=0{return Err("native apt simulation failed; no install".into())}simulation(&out,&missing)?;
 // Apt authenticates repository data and archives, but only downloads into
 // a private scratch cache. It cannot install a changed dependency plan.
 let t=scratch(root)?;let cache=t.0.join("archives");mkdir(&cache)?;mkdir(&cache.join("partial"))?;
 let mut a=command(&tool("apt-get",&g.apt_sha256)?);
 a.arg("--download-only").arg("-o").arg(format!("Dir::Cache::archives={}/",cache.display()));
 package_args(&mut a,&missing,false);
 if bounded(a,180,false)?.0!=0{return Err("signed apt archive download failed; no install".into())}
 let deb=tool("dpkg-deb",&g.dpkg_deb_sha256)?;let mut archives=std::collections::BTreeMap::new();
 for f in fs::read_dir(&cache).map_err(e)?{
  let f=f.map_err(e)?;let p=f.path();if p.extension().and_then(|v|v.to_str())!=Some("deb"){continue}
  if archives.len()>=missing.len(){return Err("unexpected extra dependency archive".into())}
  let data=read(&p,64*1024*1024,false)?;
  let mut q=command(&deb);q.arg("-f").arg(&p).args(["Package","Version"]);let(code,fields)=bounded(q,10,true)?;
  if code!=0{return Err("archive metadata unavailable".into())}
  let fields=std::str::from_utf8(&fields).map_err(e)?;
  let name=fields.lines().find_map(|l|l.strip_prefix("Package: ")).ok_or("archive package absent")?;
  let version=fields.lines().find_map(|l|l.strip_prefix("Version: ")).ok_or("archive version absent")?;
  if !missing.iter().any(|x|x.name==name&&x.version==version)||archives.insert(name.to_string(),(p,hash(&data))).is_some(){return Err("unexpected archive package/version or duplicate".into())}
 }
 if archives.len()!=missing.len(){return Err("exact signed archives unavailable; no install".into())}
 // dpkg receives only exact, reviewed archives. No resolver or implicit
 // additional apt installation runs after the validated download.
 for p in &missing{if installed_version(&dpkg,p)?.is_some(){return Err("package state changed after download; no install".into())}}
 let exe=tool("dpkg",&g.dpkg_install_sha256)?;
 let mut command=command(&exe);command.arg("--install");
 // libsqlite before sqlite, using deterministic ordered names.
 for name in ["libsqlite","sqlite"]{if let Some((path,digest))=archives.get(name){if hash(&read(path,64*1024*1024,false)?)!=*digest{return Err("archive changed before installation".into())}command.arg(path);}}
 if bounded(command,300,false)?.0!=0{return Err("native package operation uncertain; status-only".into())}
 for p in packages{if !installed(&dpkg,p)?{return Err("native package exact version not verified".into())}}
 let hashes:std::collections::BTreeMap<_,_>=archives.iter().map(|(k,(_,h))|(k,h)).collect();
 Ok(serde_json::json!({"packages":packages,"archive_sha256":hashes,"apt_simulation_sha256":hash(&out),"exit_code":0,"verified":"dpkg_exact_status"}))
}
fn release_execute(rev:&str,manifest:&str,helper:&str)->R<serde_json::Value>{
 let _tty=tty()?;let base=Path::new(ELROOT);private_dir(base)?;
 let incoming=base.join("el30-incoming");private_dir(&incoming)?;let bin=incoming.join("bin");private_dir(&bin)?;
 let p=bin.join(format!("el30-release-{rev}"));
 if p.canonicalize().map_err(e)?!=p||hash(&read(&p,64*1024*1024,false)?)!=helper{return Err("exact owner installer helper mismatch".into())}
 let mut child=command(&p).args(["install",rev,manifest,helper]).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).spawn().map_err(e)?;
 let deadline=Instant::now()+Duration::from_secs(180);
 loop{match child.try_wait(){Ok(Some(s)) if s.success()=>break,Ok(Some(_))=>return Err("owner installer refused or failed".into()),Ok(None) if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(80)),_=>return Err("owner installer still uncertain; no replay or signal".into())}}
 let root=base.join("el30");private_dir(&root)?;
 if fs::read_link(root.join("current")).map_err(e)?!=Path::new(&format!("releases/{rev}")){return Err("installed pointer mismatch".into())}
 let actual=read(&root.join("releases").join(rev).join("release.env"),LIMIT,false)?;
 let review:serde_json::Value=serde_json::from_slice(&read(&root.join("active-review.json"),8192,true)?).map_err(e)?;
 if hash(&actual)!=manifest||review["revision"]!=rev||review["manifest_sha256"]!=manifest||review["remote_dispatch"]!="DISABLED"||!review["owner_review_sha256"].as_str().is_some_and(|x|hex(x,64)){return Err("installed owner release not verified".into())}
 Ok(serde_json::json!({"revision":rev,"manifest_sha256":manifest,"helper_sha256":helper,"owner_review_sha256":review["owner_review_sha256"],"remote_dispatch":false,"verified":"owner_installer_and_active_marker"}))
}
// FASTPATH uses the actual original TV host in Debian's native-visible rootfs.
// Do not replace its directory: it contains unrelated pairing, token, venv and
// historical artifacts. Only the reviewed entrypoint is atomically exchanged.
const FASTPATH_HOST:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root/.local/opt/eclipse-tv-v1";
const FASTPATH_FILES:&[&str]=&["tv_mcp.py","native_wake_adapter.py","remote_wake.py","wake_providers.py","mcp_adapter.py","play_native.py","smarttube_native.py","checkpoint.py","tv_ready.py","observe_native.py","verification.py","identity.py","parallel_ready.py","catalog.py","cache.py","player_route.py","series_index.py","transactional_install.py"];
const FASTPATH_FILE_LIMIT:u64=2*1024*1024;
struct FastpathPlan {
 manifest:Vec<u8>,
 files:std::collections::BTreeMap<String,Vec<u8>>,
 old_host:Vec<u8>,
}
fn fastpath_plan(candidate:&Path,live:&Path,rev:&str,manifest:&str,predecessor:&str)->R<FastpathPlan>{
 private_dir(candidate)?;private_dir(live)?;
 if !hex(rev,40)||!hex(manifest,64)||!hex(predecessor,64){return Err("exact FASTPATH release bindings required".into())}
 let raw=read(&candidate.join("manifest.json"),LIMIT,false)?;
 if hash(&raw)!=manifest{return Err("FASTPATH manifest digest mismatch".into())}
 let doc:serde_json::Value=serde_json::from_slice(&raw).map_err(e)?;
 if doc["format"]!="ECLIPSE_FASTPATH_V3_CANDIDATE"||doc["activation"]!="OWNER_APPROVAL_REQUIRED"||doc["source_host_sha256"]!=predecessor||doc["source_commit"]!=rev||doc["runtime_exposure"]!="LOOPBACK_BEARER_ONLY"{return Err("FASTPATH candidate binding mismatch".into())}
 let files=doc["files"].as_object().ok_or("FASTPATH file list missing")?;
 if files.len()!=FASTPATH_FILES.len()||FASTPATH_FILES.iter().any(|n|!files.contains_key(*n)){return Err("FASTPATH exact file inventory mismatch".into())}
 let mut verified=std::collections::BTreeMap::new();
 for name in FASTPATH_FILES{
  let expected=files[*name].as_str().filter(|s|hex(s,64)).ok_or("invalid FASTPATH artifact digest")?;
  let bytes=read(&candidate.join(name),FASTPATH_FILE_LIMIT,false)?;
  if hash(&bytes)!=expected{return Err("FASTPATH artifact digest mismatch".into())}
  verified.insert(name.to_string(),bytes);
 }
 let old_host=read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?;
 if hash(&old_host)!=predecessor{return Err("FASTPATH live predecessor mismatch".into())}
 Ok(FastpathPlan{manifest:raw,files:verified,old_host})
}
fn fastpath_plan_equal(a:&FastpathPlan,b:&FastpathPlan)->bool{
 a.manifest==b.manifest&&a.files==b.files&&a.old_host==b.old_host
}
fn fastpath_release_dir(live:&Path,rev:&str)->R<PathBuf>{
 if !hex(rev,40){return Err("invalid release revision".into())}
 let parent=live.join("fastpath-v3-releases");
 if !parent.exists(){mkdir(&parent)?;sync(live)?;}else{private_dir(&parent)?;}
 Ok(parent.join(rev))
}
fn fastpath_publish(live:&Path,rev:&str,r:&Request,raw:&[u8],sig:&[u8],plan:FastpathPlan)->R<serde_json::Value>{
 let Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256}= &r.action else{return Err("wrong release action".into())};
 if revision!=rev||hash(&plan.manifest)!=*manifest_sha256||hash(&plan.old_host)!=*predecessor_sha256||sig.len()!=64{return Err("FASTPATH reviewed release changed".into())}
 let candidate_host=plan.files.get("tv_mcp.py").ok_or("missing host artifact")?;
 let host_hash=hash(candidate_host);
 let release=fastpath_release_dir(live,rev)?;
 if fs::symlink_metadata(&release).is_ok(){return Err("FASTPATH exact release already exists; recover, never replay".into())}
 let releases=release.parent().ok_or("release parent missing")?;
 let staged=scratch(releases)?;
 for (name,bytes) in &plan.files{put(&staged.0.join(name),bytes)?;}
 put(&staged.0.join("manifest.json"),&plan.manifest)?;
 put(&staged.0.join("predecessor.py"),&plan.old_host)?;
 put(&staged.0.join("request.json"),raw)?;
 put(&staged.0.join("request.sig"),sig)?;
 let record=serde_json::json!({"format":"ECLIPSE_FASTPATH_V3_NATIVE_TRANSACTION","revision":rev,"id":r.id,"request_sha256":hash(raw),"grant_sha256":r.grant_sha256,"manifest_sha256":manifest_sha256,"predecessor_sha256":predecessor_sha256,"host_sha256":host_hash});
 // Write durable transaction evidence before changing one live entrypoint.
 // The runtime requires the separately committed native terminal receipt, not
 // this record alone. Unrelated host data and running processes are untouched.
 put(&staged.0.join("transaction.json"),&serde_json::to_vec(&record).map_err(e)?)?;
 sync(&staged.0)?;
 rename_noreplace(&staged.0,&release)?;sync(releases)?;
 let temporary=scratch(live)?;let entry=temporary.0.join("tv_mcp.py");
 put(&entry,candidate_host)?;
 if hash(&read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?)!=*predecessor_sha256{return Err("FASTPATH predecessor changed; recover without replay".into())}
 fs::rename(&entry,live.join("tv_mcp.py")).map_err(e)?;sync(live)?;
 if hash(&read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?)!=host_hash{return Err("FASTPATH active host hash mismatch".into())}
 let mut result=serde_json::json!({"revision":rev,"manifest_sha256":manifest_sha256,"predecessor_sha256":predecessor_sha256,"host_sha256":host_hash,"verified":"signed_foreground_native_entrypoint_installed","bridge_restart":false,"service_restart":false,"live_playback":"NOT_RUN","service_activation":"PENDING_RELOAD","rollback_retained":true});
 if let Some(ev)=&r.standing_release{result["verified"]="signed_standing_native_entrypoint_installed".into();result["standing_policy_sha256"]=ev.body.policy_sha256.clone().into();result["standing_sequence"]=ev.body.sequence.into();}Ok(result)
}
fn fastpath_execute(root:&Path,db:&Connection,g:&Grant,r:&Request,raw:&[u8],sig:&[u8],rev:&str,manifest:&str,predecessor:&str)->R<serde_json::Value>{
 if r.standing_release.is_none(){tty()?;}
 let base=Path::new(ELROOT).join("fastpath-v3");private_dir(&base)?;
 let incoming=base.join("incoming");private_dir(&incoming)?;
 let candidate=incoming.join(rev);
 let live=Path::new(FASTPATH_HOST);
 let before=fastpath_plan(&candidate,live,rev,manifest,predecessor)?;
 if r.standing_release.is_none(){confirm(&format!("FASTPATH V3 original TV native release\nRevision: {rev}\nManifest SHA256: {manifest}\nCurrent host SHA256: {predecessor}\nArtifact count: {}\nAction: replace original TV entrypoint only; preserve pairing, credentials, services and rollback. No automatic service or Bridge restart.",before.files.len()))?;}else{unified_fastpath_contract(&before)?;}
 let after=fastpath_plan(&candidate,live,rev,manifest,predecessor)?;
 if !fastpath_plan_equal(&before,&after){return Err("FASTPATH candidate changed during review".into())}
 // Recheck exact signed grant/request time after the foreground review, before
 // any mutation. No caller-controlled descriptor or Python install entrypoint.
 let t=now()?;grant_check(g,t)?;request_check(r,g,&r.grant_sha256,t)?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=r.grant_sha256{return Err("FASTPATH grant changed during review".into())}
 verify_signature(root,g,raw,sig)?;
 if r.standing_release.is_some(){unified_check_claimed(db,g,r,now()?)?;}
 fastpath_publish(live,rev,r,raw,sig,after)
}
fn unified_fastpath_contract(p:&FastpathPlan)->R<()>{let m:serde_json::Value=serde_json::from_slice(&p.manifest).map_err(e)?;if m["standing_release_contract"]!="ECLIPSE_UNIFIED_RELEASE_V1"{return Err("candidate adapter does not support standing lifecycle; use foreground review".into())}Ok(())}

const VU3_HOST:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root/.local/opt/eclipse-tv-vu3";
const VU3_ACTIVE:&str="tvctl-release.py";
const VU3_FORMAT:&str="ECLIPSE_VU3_VERSIONED_CONTROLLER_V1";
fn vu3_identity(live:&Path,original:&Path)->R<String>{
 private_dir(live)?;private_dir(original)?;
 let mut material=Vec::new();
 for (name,limit) in [("client.pem",8192u64),("pair.state",128),("python.path",512)]{
  let b=read(&live.join(name),limit,true)?;
  if name=="pair.state"&&std::str::from_utf8(&b).map_err(e)?.trim()!="CONNECTED"{return Err("VU3 pairing not reviewed".into())}
  if name=="client.pem"{
   let x=fs::symlink_metadata(live.join(name)).map_err(e)?;let y=fs::symlink_metadata(original.join(name)).map_err(e)?;
   if x.dev()==y.dev()&&x.ino()==y.ino(){return Err("VU3 certificate aliases original TV".into())}
   if hash(&b)==hash(&read(&original.join(name),8192,true)?){return Err("VU3 certificate identical to original TV".into())}
  }
  material.extend_from_slice(format!("{name}:{}\n",hash(&b)).as_bytes());
 }
 let k=fs::symlink_metadata(live.join("client.key")).map_err(e)?;let old=fs::symlink_metadata(original.join("client.key")).map_err(e)?;
 if !k.is_file()||k.uid()!=unsafe{libc::geteuid()}||k.mode()&0o077!=0||k.nlink()!=1||(k.dev()==old.dev()&&k.ino()==old.ino()){return Err("unsafe or shared VU3 key identity".into())}
 Ok(hash(&material))
}
fn vu3_current(live:&Path)->R<(Vec<u8>,bool)>{
 private_dir(live)?;
 match fs::symlink_metadata(live.join(VU3_ACTIVE)){
  Ok(_)=>Ok((read(&live.join(VU3_ACTIVE),LIMIT,true)?,true)),
  Err(x) if x.kind()==io::ErrorKind::NotFound=>Ok((read(&live.join("tvctl.py"),LIMIT,true)?,false)),
  Err(x)=>Err(e(x))
 }
}
// Fixed-target dual-TV signed Gateway listener. These are native Termux paths to
// the existing Debian PRoot filesystem; no caller-controlled path or command.
const DUAL_TV_ROOT:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root";
const DUAL_TV_LISTENER:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root/.local/state/eclipse-https-reconnect-v1/status-admission-20261230";
const DUAL_TV_INCOMING:&str="/data/data/com.termux/files/usr/var/lib/proot-distro/containers/debian/rootfs/root/.local/share/eclipse-local/dual-tv-gateway/incoming";
const DUAL_TV_BF1_SHA:&str="2e60c9313bbd86e8163fb55b09ee35460ed7437e327c0be66381db8707af4dd8";
const DUAL_TV_VU3_SHA:&str="3832d5be89bf01b8d214a1d6ab4414ab482eb1427b0235bb956c7c28d836f21c";
const DUAL_TV_LISTENER_SHA:&str="7fd045e6d3f7e3d6b48b9bb5b0b7560db15c1aff406f007c03d5569f80989506";
const DUAL_TV_REGISTRY_SHA:&str="d2b510322b7b79bde558f42a731cbf204ae731d16b8239725274c45ce7d65e70";
const DUAL_TV_ORIGINAL_SHA:&str="06421c8f398d7d271d821de16ca0fb519f7f9fcf4f0e4f1719b305b5de3c7091";
const DUAL_TV_FORMAT:&str="ECLIPSE_DUAL_TV_MCP_RELEASE_CANDIDATE_V1";
const DUAL_TV_SECOND_SOURCE:&str="d70a114e9efe51477e08e26a62cf9dddc8cd361f";
const DUAL_TV_SECOND_SHA:&str="fda5cdde803150ee434483e0ff61be317127e2eca3dca18d4fb557fc61eea2e8";
const DUAL_TV_SECOND_STAGE_MANIFEST:&str="678789bcfdcdbda748f798db867ce49954a86a96ed06da1e5e645756d60ee590";
const DUAL_TV_COMBINED_SOURCE:&str="57703fa6af5f235965616771e1a313d47839ce79";
const DUAL_TV_COMBINED_MANIFEST:&str="b0f01fe023ee807c38c50c5f5a29104866383dafd7013d69de6b902c2a99d02a";
const DUAL_TV_COMBINED_LISTENER:&str="d4e406e194fb5f1d7d853de8d8d48bc0cc81c7c56de756e569ee3ed221b1462f";
const DUAL_TV_COMBINED_VU3:&str="ba4fd5e3e90252676d67d533bb2720284aade491ebbedba381d04ce069223f27";
const DUAL_TV_COMBINED_SCULTA:&str="2d506a0ed478a2ec20a57e730b20cea73a9702f8c8d179e0cf5fcf6c8acfbc70";
const DUAL_TV_COMBINED_OLD_POLICY:&str="82966653db193e3e2178a5e52c661a5e0bd29afbd6ef5b65821119dabac5acc9";
fn dual_tv_combined_identity()->String{
 hash(format!("ECLIPSE_DUAL_TV_EXACT_PAIR_TRANSITION_V1\n{DUAL_TV_COMBINED_SOURCE}\n{DUAL_TV_COMBINED_MANIFEST}\nBF1={DUAL_TV_BF1_SHA}\nVU3={DUAL_TV_VU3_SHA}->{DUAL_TV_COMBINED_VU3}\nLISTENER={DUAL_TV_LISTENER_SHA}->{DUAL_TV_COMBINED_LISTENER}\n").as_bytes())
}
fn dual_tv_combined_policy(p:&UnifiedPolicy)->bool{
 p.adapter==ReleaseAdapter::DualTvGateway&&p.project=="dual-tv-gateway"&&p.max_releases==2&&p.initial_predecessor_sha256==DUAL_TV_LISTENER_SHA&&p.target_identity_sha256.as_deref()==Some(dual_tv_combined_identity().as_str())
}
fn dual_tv_combined_reviewer(old:&UnifiedPolicy,p:&UnifiedPolicy,ph:&str,head:&str,seq:u32,pending:bool,revoked:u32,t:u64)->bool{
 if ph!=DUAL_TV_COMBINED_OLD_POLICY||!dual_tv_combined_policy(p)||p.expires_at!=old.expires_at{return false}
 let mut prior=p.clone();prior.target_identity_sha256=old.target_identity_sha256.clone();
 dual_tv_second_policy(old,&prior,head,seq,pending,revoked,t)
}
fn dual_tv_combined_manifest(m:&serde_json::Value)->bool{
 m["kind"]=="DUAL_TV_CANDIDATE_ONLY_UNSIGNED"&&m["revision"]==DUAL_TV_COMBINED_SOURCE&&m["listener_sha256"]==DUAL_TV_COMBINED_LISTENER&&m["listener_predecessor_sha256"]==DUAL_TV_LISTENER_SHA&&
 m["prior_bf1_candidate_sha256"]==DUAL_TV_SECOND_SHA&&m["prior_bf1_candidate_manifest_sha256"]==DUAL_TV_SECOND_STAGE_MANIFEST&&m["bf1_controller_unchanged_sha256"]==DUAL_TV_BF1_SHA&&
 m["vu3_controller_predecessor_sha256"]==DUAL_TV_VU3_SHA&&m["vu3_controller_candidate_sha256"]==DUAL_TV_COMBINED_VU3&&m["tv_registry_sha256"]==DUAL_TV_REGISTRY_SHA&&m["sculta_registry_sha256"]==DUAL_TV_COMBINED_SCULTA&&m["activation"]=="NOT_AUTHORIZED"&&m["live_qualification"]=="PENDING_NATIVE_PROOT_AND_VU3_FOREGROUND"
}
fn dual_tv_worker_root()->PathBuf{Path::new(DUAL_TV_ROOT).join("projects/eclipse-bf1-browser-v1-source/gemini-stage-observer/target/release")}
fn dual_tv_combined_actual()->R<(String,String,String)>{
 let root=dual_tv_worker_root();let listener=Path::new(DUAL_TV_LISTENER).join("owner_run");
 Ok((hash(&read(&listener,32*1024*1024,false)?),hash(&read(&root.join("bf1-browser"),32*1024*1024,false)?),hash(&read(&root.join("vu3-browser"),32*1024*1024,false)?)))
}
fn dual_tv_combined_head()->R<String>{
 let(l,b,v)=dual_tv_combined_actual()?;
 if b!=DUAL_TV_BF1_SHA{return Err("combined transition BF1 immutable identity changed".into())}
 if (l==DUAL_TV_LISTENER_SHA&&v==DUAL_TV_VU3_SHA)||(l==DUAL_TV_COMBINED_LISTENER&&v==DUAL_TV_COMBINED_VU3){return Ok(l)}
 Err("combined transition partial or unrelated artifact pair; exact recovery only".into())
}

fn dual_tv_release_sha(rev:&str,predecessor:&str)->R<&'static str>{
 if predecessor==DUAL_TV_ORIGINAL_SHA&&hex(rev,40){Ok(DUAL_TV_LISTENER_SHA)}
 else if predecessor==DUAL_TV_LISTENER_SHA&&rev==DUAL_TV_SECOND_SOURCE{Ok(DUAL_TV_SECOND_SHA)}
 else{Err("dual-TV exact owner-reviewed successor relation refused".into())}
}
fn dual_tv_second_policy(old:&UnifiedPolicy,p:&UnifiedPolicy,head:&str,seq:u32,pending:bool,revoked:u32,t:u64)->bool{
 old.adapter==ReleaseAdapter::DualTvGateway&&p.adapter==old.adapter&&old.project=="dual-tv-gateway"&&p.project==old.project&&old.max_releases==1&&p.max_releases==2&&
 old.initial_predecessor_sha256==DUAL_TV_ORIGINAL_SHA&&head==DUAL_TV_LISTENER_SHA&&p.initial_predecessor_sha256==head&&seq==2&&!pending&&revoked==0&&t<old.expires_at&&
 p.repository==old.repository&&p.source_ref==old.source_ref&&p.workflow_path==old.workflow_path&&p.workflow_sha256==old.workflow_sha256&&
 p.grant_sha256==old.grant_sha256&&p.attestor_public_key_pem==old.attestor_public_key_pem&&p.target_identity_sha256==old.target_identity_sha256&&
 p.issued_at>=old.issued_at&&p.expires_at<=old.expires_at
}
const DUAL_TV_PROBE:&str=r#"import os,socket
r='/root/.local/state/eclipse-bf1-browser-v3'
def p(x):
 s=socket.socket(socket.AF_UNIX);s.settimeout(.5)
 try:s.connect(x);return 'PASS_NO_FRAMES'
 except OSError as e:return 'ERROR_'+str(e.errno)
 finally:s.close()
print('ABSOLUTE='+p(r+'/control.sock'))
os.chdir(r);print('RELATIVE='+p('control.sock'))
print('NO_TV_CONTROL_SENT')"#;
fn dual_tv_second_native_probe()->R<String>{
 let _tty=tty()?;let p=Path::new(PREFIX).join("bin/proot-distro");
 if p.canonicalize().map_err(e)?!=p{return Err("native PRoot frontend identity refused".into())}
 let bytes=read(&p,512*1024,false)?;
 if fs::metadata(&p).map_err(e)?.mode()&0o100==0{return Err("native PRoot frontend not executable".into())}
 let mut c=command(&p);c.args(["login","debian","--","/usr/bin/python3","-c",DUAL_TV_PROBE]);
 let(rc,out)=bounded(c,15,true)?;
 if rc!=0||out!=b"ABSOLUTE=ERROR_2\nRELATIVE=PASS_NO_FRAMES\nNO_TV_CONTROL_SENT\n"{return Err("actual native PRoot absolute ENOENT / relative no-frame PASS not verified; successor approval refused".into())}
 if read(&p,512*1024,false)?!=bytes{return Err("native PRoot frontend changed during probe".into())}
 Ok(hash(&bytes))
}


fn dual_tv_combined_native_probe()->R<String>{
 let _tty=tty()?;let pin=dual_tv_second_native_probe()?;
 let p=Path::new(PREFIX).join("bin/proot-distro");
 let probe=DUAL_TV_PROBE.replace("eclipse-bf1-browser-v3","eclipse-vu3-browser-v1");
 let mut c=command(&p);c.args(["login","debian","--","/usr/bin/python3","-c",&probe]);
 let(rc,out)=bounded(c,15,true)?;
 if rc!=0||out!=b"ABSOLUTE=ERROR_2\nRELATIVE=PASS_NO_FRAMES\nNO_TV_CONTROL_SENT\n"||hash(&read(&p,512*1024,false)?)!=pin{return Err("VU3 exact native PRoot relative no-frame proof required".into())}
 Ok(pin)
}
// Lifecycle is deliberately an external, explicitly authorized quiesce/resume
// of the existing listener and exact VU3 socket worker. No signals or starts
// are issued by this signed artifact installer.
fn dual_tv_pair_quiesced()->R<()>{
 let status=read(&Path::new(PREFIX).join("var/service/eclipse-https-reconnect/supervise/status"),20,false)?;
 if status.len()!=20||status[12..16]!=[0;4]||status[17]!=b'd'{return Err("exact HTTPS listener not verifiably down; no combined install".into())}
 let root=Path::new(DUAL_TV_ROOT).join(".local/state/eclipse-vu3-browser-v1");private_dir(&root)?;
 match fs::symlink_metadata(root.join("control.sock")){Err(x) if x.kind()==io::ErrorKind::NotFound=>(),_=>return Err("VU3 socket worker not quiesced".into())}
 let mut n=0;
 for entry in fs::read_dir(&root).map_err(e)?{let entry=entry.map_err(e)?;n+=1;if n>4096{return Err("VU3 receipt lookup bound exceeded".into())}
  let path=entry.path();let name=entry.file_name();let name=name.to_str().ok_or("invalid VU3 receipt filename")?;
  if name.ends_with(".terminal"){return Err("VU3 unfinished terminal record; status only".into())}
  if name.ends_with(".json"){let v:serde_json::Value=serde_json::from_slice(&read(&path,262144,true)?).map_err(e)?;
   if !matches!(v["state"].as_str(),Some("COMPLETE"|"FAILED_NO_REPLAY")){return Err("VU3 unresolved receipt; no worker replacement".into())}
  }
 }
 // Same-UID process identity is checked using only exact VU3 worker tokens.
 // Unsupported process visibility fails closed, not an assumption of absence.
 let mut count=0;
 for entry in fs::read_dir("/proc").map_err(e)?{let entry=entry.map_err(e)?;let name=entry.file_name();let Some(name)=name.to_str() else{continue};if !name.bytes().all(|b|b.is_ascii_digit()){continue}
  count+=1;if count>32768{return Err("process visibility bound exceeded".into())}
  let p=entry.path();let meta=match fs::metadata(&p){Ok(m)=>m,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(format!("process visibility unavailable: {}",e.kind()).into())};
  if meta.uid()!=unsafe{libc::geteuid()}{continue}
  let mut raw=Vec::new();match File::open(p.join("cmdline")){Ok(f)=>{f.take(16385).read_to_end(&mut raw).map_err(e)?;},Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(_)=>return Err("same UID process visibility unavailable".into())}
  if raw.len()>16384{return Err("same UID process identity exceeded bound".into())}
  let mut worker=false;let mut service=false;
  for v in raw.split(|b|*b==0){if v.ends_with(b"/vu3-browser")||v.ends_with(b"/eclipse-vu3-browser-v1")||v==b"vu3-browser"||v.ends_with(b"/.local/state/eclipse-vu3-browser-v1"){worker=true}if v==b"serve-socket"{service=true}}
  if worker&&service{return Err("exact VU3 worker still present; no combined install".into())}
 }
 Ok(())
}
#[derive(PartialEq,Eq)]
struct DualTvCombinedPlan{manifest:Vec<u8>,listener:Vec<u8>,vu3:Vec<u8>,tv:Vec<u8>,sculta:Vec<u8>,old_listener:Vec<u8>,old_vu3:Vec<u8>}
fn dual_tv_combined_plan(candidate:&Path)->R<DualTvCombinedPlan>{
 private_dir(candidate)?;private_dir(&candidate.join("tv"))?;private_dir(&candidate.join("sculta"))?;
 if dual_tv_combined_head()?!=DUAL_TV_LISTENER_SHA{return Err("exact combined predecessor pair required".into())}
 let manifest=read(&candidate.join("manifest.json"),LIMIT,true)?;
 if hash(&manifest)!=DUAL_TV_COMBINED_MANIFEST||!dual_tv_combined_manifest(&serde_json::from_slice(&manifest).map_err(e)?){return Err("combined exact candidate manifest refused".into())}
 let listener=read(&candidate.join("owner_run"),32*1024*1024,true)?;let vu3=read(&candidate.join("vu3-browser"),32*1024*1024,true)?;
 let tv=read(&candidate.join("tv/tools.json"),LIMIT,true)?;let sculta=read(&candidate.join("sculta/tools.json"),LIMIT,true)?;
 let valid_elf=|b:&[u8]|b.len()>=20&&b[..4]==[0x7f,b'E',b'L',b'F']&&b[4]==2&&b[5]==1&&b[18]==0xb7&&b[19]==0;
 if hash(&listener)!=DUAL_TV_COMBINED_LISTENER||hash(&vu3)!=DUAL_TV_COMBINED_VU3||!valid_elf(&listener)||!valid_elf(&vu3)||hash(&tv)!=DUAL_TV_REGISTRY_SHA||hash(&sculta)!=DUAL_TV_COMBINED_SCULTA{return Err("combined exact ARM64 artifacts/registry refused".into())}
 let old_listener=read(&Path::new(DUAL_TV_LISTENER).join("owner_run"),32*1024*1024,false)?;
 let old_vu3=read(&dual_tv_worker_root().join("vu3-browser"),32*1024*1024,false)?;
 if hash(&old_listener)!=DUAL_TV_LISTENER_SHA||hash(&old_vu3)!=DUAL_TV_VU3_SHA{return Err("combined predecessor changed".into())}
 Ok(DualTvCombinedPlan{manifest,listener,vu3,tv,sculta,old_listener,old_vu3})
}
// Exact same-filesystem publication of one file; compare immediately before
// switching. The pair journal is persisted before either call. No automatic
// second attempt or guessed repair after partial publication.
fn dual_tv_replace_exact(path:&Path,prior:&[u8],next:&[u8])->R<()>{
 let dir=path.parent().ok_or("artifact parent missing")?;let meta=fs::symlink_metadata(dir).map_err(e)?;
 if !meta.is_dir()||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o022!=0||dir.canonicalize().map_err(e)?!=dir{return Err("unsafe combined artifact parent".into())}
 let tmp=scratch(dir)?;let dst=tmp.0.join("next");put(&dst,next)?;fs::set_permissions(&dst,fs::Permissions::from_mode(0o700)).map_err(e)?;File::open(&dst).and_then(|f|f.sync_all()).map_err(e)?;
 if read(path,32*1024*1024,false)?!=prior{return Err("combined artifact predecessor changed; status only".into())}
 fs::rename(&dst,path).map_err(e)?;sync(dir)?;
 if read(path,32*1024*1024,false)?!=next{return Err("combined artifact readback failed; status only".into())}Ok(())
}
fn dual_tv_combined_execute(root:&Path,db:&Connection,g:&Grant,r:&Request,raw:&[u8],sig:&[u8],p:&UnifiedPolicy)->R<serde_json::Value>{
 let ev=r.standing_release.as_ref().ok_or("combined standing release required")?;
 if !dual_tv_combined_policy(p)||ev.body.source_sha!=DUAL_TV_COMBINED_SOURCE||ev.body.manifest_sha256!=DUAL_TV_COMBINED_MANIFEST{return Err("combined exact owner scope required".into())}
 unified_check_claimed(db,g,r,now()?)?;dual_tv_pair_quiesced()?;
 let candidate=Path::new(DUAL_TV_INCOMING).join(DUAL_TV_COMBINED_SOURCE);
 let plan=dual_tv_combined_plan(&candidate)?;
 let live=Path::new(DUAL_TV_LISTENER);private_dir(live)?;
 let releases=live.join("dual-tv-gateway-releases");if !releases.exists(){mkdir(&releases)?;sync(live)?}else{private_dir(&releases)?}
 let release=releases.join(DUAL_TV_COMBINED_SOURCE);if fs::symlink_metadata(&release).is_ok(){return Err("combined transaction already journaled; exact recovery only".into())}
 let staged=scratch(&releases)?;
 for (name,b) in [("owner_run",plan.listener.as_slice()),("vu3-browser",plan.vu3.as_slice()),("predecessor",plan.old_listener.as_slice()),("vu3-predecessor",plan.old_vu3.as_slice()),("manifest.json",plan.manifest.as_slice()),("tools.json",plan.tv.as_slice()),("sculta-tools.json",plan.sculta.as_slice()),("request.json",raw),("request.sig",sig)]{put(&staged.0.join(name),b)?;}
 let tx=serde_json::json!({"format":"ECLIPSE_DUAL_TV_EXACT_PAIR_TRANSITION_V1","revision":DUAL_TV_COMBINED_SOURCE,"id":r.id,"manifest_sha256":DUAL_TV_COMBINED_MANIFEST,"request_sha256":hash(raw),"listener_predecessor":DUAL_TV_LISTENER_SHA,"listener_successor":DUAL_TV_COMBINED_LISTENER,"vu3_predecessor":DUAL_TV_VU3_SHA,"vu3_successor":DUAL_TV_COMBINED_VU3,"bf1_unchanged":DUAL_TV_BF1_SHA,"state":"PREPARED_NO_REPLAY"});
 put(&staged.0.join("transaction.json"),&serde_json::to_vec(&tx).map_err(e)?)?;sync(&staged.0)?;rename_noreplace(&staged.0,&release)?;sync(&releases)?;
 let t=now()?;grant_check(g,t)?;request_check(r,g,&r.grant_sha256,t)?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=r.grant_sha256||dual_tv_combined_plan(&candidate)?!=plan{return Err("combined reviewed inputs changed".into())}
 unified_check_claimed(db,g,r,t)?;dual_tv_pair_quiesced()?;
 dual_tv_replace_exact(&dual_tv_worker_root().join("vu3-browser"),&plan.old_vu3,&plan.vu3)?;
 // If interrupted here, journal and retained exact predecessors suffice for
 // owner recovery. The claim remains UNCERTAIN, not a retry authorization.
 dual_tv_pair_quiesced()?;unified_check_claimed(db,g,r,now()?)?;
 dual_tv_replace_exact(&live.join("owner_run"),&plan.old_listener,&plan.listener)?;
 if dual_tv_combined_head()?!=DUAL_TV_COMBINED_LISTENER{return Err("combined pair readback refused; exact recovery only".into())}
 dual_tv_pair_quiesced()?;
 put(&release.join("pair-installed.json"),b"{\"state\":\"PAIR_INSTALLED_NOT_ACTIVATED\"}\n")?;sync(&release)?;
 Ok(serde_json::json!({"revision":DUAL_TV_COMBINED_SOURCE,"target":"DUAL_TV_GATEWAY","manifest_sha256":DUAL_TV_COMBINED_MANIFEST,"predecessor_sha256":DUAL_TV_LISTENER_SHA,"host_sha256":DUAL_TV_COMBINED_LISTENER,"vu3_predecessor_sha256":DUAL_TV_VU3_SHA,"vu3_controller_sha256":DUAL_TV_COMBINED_VU3,"bf1_controller_sha256":DUAL_TV_BF1_SHA,"registry_sha256":DUAL_TV_REGISTRY_SHA,"verified":"signed_standing_native_entrypoint_installed","standing_policy_sha256":ev.body.policy_sha256,"standing_sequence":ev.body.sequence,"rollback_retained":true,"bridge_restart":false,"listener_restart":false,"worker_restart":false,"service_activation":"PENDING_EXACT_VU3_WORKER_AND_LISTENER_RESUME"}))
}
fn dual_tv_identity()->R<String>{
 let p=Path::new(DUAL_TV_ROOT).join("projects/eclipse-bf1-browser-v1-source/gemini-stage-observer/target/release");
 let b=read(&p.join("bf1-browser"),32*1024*1024,false)?;
 let v=read(&p.join("vu3-browser"),32*1024*1024,false)?;
 if hash(&b)!=DUAL_TV_BF1_SHA||hash(&v)!=DUAL_TV_VU3_SHA{return Err("dual-TV pinned controller identity changed".into())}
 Ok(hash(format!("ECLIPSE_DUAL_TV_GATEWAY_V1\nBF1=192.168.68.108:5555\nVU3=192.168.68.105:5555\nBF1_SHA256={DUAL_TV_BF1_SHA}\nVU3_SHA256={DUAL_TV_VU3_SHA}\n").as_bytes()))
}
#[derive(PartialEq,Eq)]
struct DualTvPlan{manifest:Vec<u8>,listener:Vec<u8>,registry:Vec<u8>,predecessor:Vec<u8>}
fn dual_tv_plan(candidate:&Path,live:&Path,rev:&str,manifest:&str,predecessor:&str)->R<DualTvPlan>{
 private_dir(candidate)?;private_dir(&candidate.join("tv"))?;private_dir(live)?;
 if !hex(rev,40)||!unified_digest(manifest){return Err("dual-TV exact release bindings refused".into())}
 let expected=dual_tv_release_sha(rev,predecessor)?;
 let raw=read(&candidate.join("manifest.json"),LIMIT,true)?;
 if hash(&raw)!=manifest{return Err("dual-TV manifest changed".into())}
 let m:serde_json::Value=serde_json::from_slice(&raw).map_err(e)?;
 if m["format"]!=DUAL_TV_FORMAT||m["source_commit"]!=rev||m["activation"]!="NOT_PERFORMED"||
    m["owner_grant"]!="REQUIRED"||m["rollback"]!="EXACT_ACTIVE_PREDECESSOR"||
    m["site_publish"]!="NOT_PERFORMED"||m["active_predecessor_sha256"]!=predecessor||
    m["candidate_listener_sha256"]!=expected||
    m["candidate_registry_sha256"]!=DUAL_TV_REGISTRY_SHA||
    m["standing_release_contract"]!="ECLIPSE_UNIFIED_RELEASE_V1"||
    m["target"]["bf1"]!="192.168.68.108:5555"||
    m["target"]["vu3"]!="192.168.68.105:5555"||
    m["controller_sha256"]["bf1"]!=DUAL_TV_BF1_SHA||
    m["controller_sha256"]["vu3"]!=DUAL_TV_VU3_SHA{return Err("dual-TV fixed manifest and two target identities refused".into())}
 if expected==DUAL_TV_SECOND_SHA&&(m["source_candidate_manifest_sha256"]!=DUAL_TV_SECOND_STAGE_MANIFEST||m["native_proot_probe"]!="OWNER_POLICY_VERIFIED_REQUIRED"){return Err("exact BF1 staged successor evidence refused".into())}
 let listener=read(&candidate.join("owner_run"),32*1024*1024,true)?;
 let registry=read(&candidate.join("tv").join("tools.json"),LIMIT,true)?;
 if hash(&listener)!=expected||hash(&registry)!=DUAL_TV_REGISTRY_SHA||
    listener.len()<20||listener[..4]!=[0x7f,b'E',b'L',b'F']||listener[4]!=2||
    listener[18]!=0xb7||listener[19]!=0{return Err("dual-TV candidate ARM64 ELF and registry digest refused".into())}
 let current=read(&live.join("owner_run"),32*1024*1024,false)?;
 if hash(&current)!=predecessor{return Err("dual-TV live signed predecessor mismatch".into())}
 Ok(DualTvPlan{manifest:raw,listener,registry,predecessor:current})
}
fn dual_tv_execute(root:&Path,db:&Connection,g:&Grant,r:&Request,raw:&[u8],sig:&[u8],rev:&str,manifest:&str,predecessor:&str)->R<serde_json::Value>{
 let ev=r.standing_release.as_ref().ok_or("dual-TV enrolled standing policy required")?;
 let(p,_,_,_,_,_)=unified_policy_row(db,&ev.body.project)?;
 if dual_tv_combined_policy(&p){return dual_tv_combined_execute(root,db,g,r,raw,sig,&p)}
 let expected=dual_tv_release_sha(rev,predecessor)?;
 if p.adapter!=ReleaseAdapter::DualTvGateway||(predecessor==DUAL_TV_ORIGINAL_SHA&&p.max_releases!=1)||(predecessor==DUAL_TV_LISTENER_SHA&&(p.max_releases!=2||ev.body.sequence!=2))||p.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV owner-bound target policy mismatch".into())}
 unified_check_claimed(db,g,r,now()?)?;
 let incoming=Path::new(DUAL_TV_INCOMING);private_dir(incoming)?;
 let candidate=incoming.join(rev);let live=Path::new(DUAL_TV_LISTENER);
 let first=dual_tv_plan(&candidate,live,rev,manifest,predecessor)?;
 let releases=live.join("dual-tv-gateway-releases");
 if !releases.exists(){mkdir(&releases)?;sync(live)?}else{private_dir(&releases)?;}
 let release=releases.join(rev);if fs::symlink_metadata(&release).is_ok(){return Err("dual-TV exact native release already staged; status only".into())}
 let staged=scratch(&releases)?;
 for (name,b) in [("owner_run",first.listener.as_slice()),("manifest.json",first.manifest.as_slice()),("predecessor",first.predecessor.as_slice()),("tools.json",first.registry.as_slice()),("request.json",raw),("request.sig",sig)]{
  put(&staged.0.join(name),b)?;
 }
 let txn=serde_json::json!({"format":DUAL_TV_FORMAT,"revision":rev,"id":r.id,"manifest_sha256":manifest,"predecessor_sha256":predecessor,"host_sha256":expected,"registry_sha256":DUAL_TV_REGISTRY_SHA,"request_sha256":hash(raw),"activation":"ENTRYPOINT_ONLY"});
 put(&staged.0.join("transaction.json"),&serde_json::to_vec(&txn).map_err(e)?)?;
 sync(&staged.0)?;rename_noreplace(&staged.0,&release)?;sync(&releases)?;
 // The signed runtime is one ELF. The separate tools.json is only a Site
 // publication contract and is never installed into the live listener.
 if dual_tv_plan(&candidate,live,rev,manifest,predecessor)?!=first{return Err("dual-TV release inputs changed before activation".into())}
 let t=now()?;grant_check(g,t)?;request_check(r,g,&r.grant_sha256,t)?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=r.grant_sha256{return Err("dual-TV grant changed before activation".into())}
 unified_check_claimed(db,g,r,t)?;
 let tmp=scratch(live)?;let file=tmp.0.join("owner_run");put(&file,&first.listener)?;
 use std::os::unix::fs::PermissionsExt;
 fs::set_permissions(&file,fs::Permissions::from_mode(0o700)).map_err(e)?;
 // Rename is a single-file, same-filesystem atomic switch. Current running
 // signed listeners are not signalled or restarted. Prior ELF is retained.
 fs::rename(file,live.join("owner_run")).map_err(e)?;sync(live)?;
 if hash(&read(&live.join("owner_run"),32*1024*1024,false)?)!=expected||
    p.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV atomic entrypoint readback or target mismatch".into())}
 Ok(serde_json::json!({"revision":rev,"target":"DUAL_TV_GATEWAY","manifest_sha256":manifest,"predecessor_sha256":predecessor,"host_sha256":expected,"registry_sha256":DUAL_TV_REGISTRY_SHA,"verified":"signed_standing_native_entrypoint_installed","standing_policy_sha256":ev.body.policy_sha256,"standing_sequence":ev.body.sequence,"rollback_retained":true,"bridge_restart":false,"listener_restart":false,"service_activation":"PENDING_LISTENER_RELOAD","site_publication":"PENDING"}))
}

fn dual_tv_combined_restore(root:&Path,db:&Connection,id:&str)->R<()>{
 let _tty=tty()?;if !valid_id(id){return Err("exact original combined release ID required".into())}
 let live=Path::new(DUAL_TV_LISTENER);private_dir(live)?;
 let release=live.join("dual-tv-gateway-releases").join(DUAL_TV_COMBINED_SOURCE);private_dir(&release)?;
 let raw=read(&release.join("request.json"),LIMIT,true)?;let sig=read(&release.join("request.sig"),64,true)?;
 let req:Request=serde_json::from_slice(&raw).map_err(e)?;
 let Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256}=&req.action else{return Err("combined rollback signed action missing".into())};
 if revision!=DUAL_TV_COMBINED_SOURCE||manifest_sha256!=DUAL_TV_COMBINED_MANIFEST||predecessor_sha256!=DUAL_TV_LISTENER_SHA||req.id!=id{return Err("combined signed rollback identity refused".into())}
 let ev=req.standing_release.as_ref().ok_or("combined standing evidence missing")?;
 let(p,ph,seq,head,pending,revoked)=unified_policy_row(db,&ev.body.project)?;
 if !dual_tv_combined_policy(&p)||ev.body.policy_sha256!=ph||ev.body.sequence!=2||ev.body.manifest_sha256!=DUAL_TV_COMBINED_MANIFEST{return Err("combined rollback policy changed".into())}
 let (rs,rg,state,_)=ledger_record(db,id)?.ok_or("combined release ledger missing")?;
 if rs!=hash(&raw)||rg!=req.grant_sha256||!matches!(state.as_str(),"VERIFIED"|"UNCERTAIN"){return Err("combined exact release receipt required".into())}
 let claim:String=db.query_row("SELECT state FROM unified_release_claims WHERE id=?1 AND project=?2 AND policy_sha=?3 AND sequence=2 AND manifest=?4 AND predecessor=?5",params![id,p.project,ph,DUAL_TV_COMBINED_MANIFEST,DUAL_TV_LISTENER_SHA],|x|x.get(0)).map_err(e)?;
 if claim!=state||(state=="VERIFIED"&&(seq!=3||head!=DUAL_TV_COMBINED_LISTENER||pending.is_some()))||(state=="UNCERTAIN"&&(seq!=2||head!=DUAL_TV_LISTENER_SHA||pending.as_deref()!=Some(id))){return Err("combined durable claim/chain changed".into())}
 let grant_raw=read(&root.join("grant.json"),LIMIT,true)?;let gd=hash(&grant_raw);let current_g:Grant=serde_json::from_slice(&grant_raw).map_err(e)?;grant_check(&current_g,now()?)?;
 let(active,global_revoked):(String,u32)=db.query_row("SELECT grant,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 if active!=gd||global_revoked!=0{return Err("current owner grant unavailable".into())}
 let historic=if gd==req.grant_sha256{grant_raw.clone()}else{let b:String=db.query_row("SELECT body FROM grant_history WHERE grant=?1",[&req.grant_sha256],|x|x.get(0)).map_err(e)?;b.into_bytes()};
 if hash(&historic)!=req.grant_sha256{return Err("combined historical grant changed".into())}
 let oldg:Grant=serde_json::from_slice(&historic).map_err(e)?;grant_check(&oldg,req.issued_at)?;request_check(&req,&oldg,&req.grant_sha256,req.issued_at)?;
 let exe=tool("openssl",&current_g.openssl_sha256)?;verify_with_exe(root,&exe,&oldg,&raw,&sig)?;
 let mut attestor=oldg.clone();attestor.public_key_pem=p.attestor_public_key_pem.clone();
 verify_with_exe(root,&exe,&attestor,&unified_signed_bytes(&ev.body)?,&STANDARD.decode(&ev.signature_base64).map_err(e)?)?;
 let old=read(&release.join("predecessor"),32*1024*1024,true)?;let new=read(&release.join("owner_run"),32*1024*1024,true)?;
 let old_v=read(&release.join("vu3-predecessor"),32*1024*1024,true)?;let new_v=read(&release.join("vu3-browser"),32*1024*1024,true)?;
 let manifest=read(&release.join("manifest.json"),LIMIT,true)?;
 let tx:serde_json::Value=serde_json::from_slice(&read(&release.join("transaction.json"),LIMIT,true)?).map_err(e)?;
 if hash(&old)!=DUAL_TV_LISTENER_SHA||hash(&new)!=DUAL_TV_COMBINED_LISTENER||hash(&old_v)!=DUAL_TV_VU3_SHA||hash(&new_v)!=DUAL_TV_COMBINED_VU3||hash(&manifest)!=DUAL_TV_COMBINED_MANIFEST||tx["id"]!=id||tx["request_sha256"]!=hash(&raw){return Err("combined rollback artifacts or intent changed".into())}
 let listener=live.join("owner_run");let worker=dual_tv_worker_root().join("vu3-browser");
 let current=read(&listener,32*1024*1024,false)?;let current_v=read(&worker,32*1024*1024,false)?;
 if (current!=old&&current!=new)||(current_v!=old_v&&current_v!=new_v)||dual_tv_combined_actual()?.1!=DUAL_TV_BF1_SHA{return Err("unrelated pair identity; rollback refused".into())}
 dual_tv_pair_quiesced()?;
 confirm(&format!("Restore only exact combined dual-TV listener and VU3 browser predecessors. Original signed receipt {id}, listener {DUAL_TV_LISTENER_SHA}, VU3 {DUAL_TV_VU3_SHA}; revoke combined policy, retain history, BF1 and Bridge unchanged. No automatic restart."))?;
 dual_tv_pair_quiesced()?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=gd||read(&listener,32*1024*1024,false)?!=current||read(&worker,32*1024*1024,false)?!=current_v{return Err("combined rollback reviewed state changed".into())}
 if revoked==0{if db.execute("UPDATE unified_release_policies SET revoked=1 WHERE project=?1 AND sha=?2 AND head=?3 AND next_sequence=?4 AND pending_id IS ?5 AND revoked=0",params![p.project,ph,head,seq,pending]).map_err(e)?!=1{return Err("combined rollback revocation refused".into())}}
 else if revoked!=1{return Err("combined rollback revocation state invalid".into())}
 // A prior partial restore can be reconciled with another genuine review;
 // only files matching the signed candidate are replaced, no execution replay.
 if current==new{dual_tv_replace_exact(&listener,&new,&old)?;}
 dual_tv_pair_quiesced()?;
 if current_v==new_v{dual_tv_replace_exact(&worker,&new_v,&old_v)?;}
 if dual_tv_combined_head()?!=DUAL_TV_LISTENER_SHA{return Err("combined rollback readback refused; policy remains revoked".into())}
 let marker=release.join("pair-restored.json");let data=b"{\"state\":\"PAIR_ROLLBACK_VERIFIED_NOT_RESTARTED\"}\n";
 if marker.exists(){if read(&marker,LIMIT,true)?!=data{return Err("combined recovery marker mismatch".into())}}else{put(&marker,data)?;sync(&release)?}
 println!("DUAL_TV_COMBINED_ROLLBACK_VERIFIED; listener/VU3 worker resume separately authorized; no Bridge restart");Ok(())
}
fn dual_tv_restore(root:&Path,db:&Connection,rev:&str,id:&str)->R<()>{
 if rev==DUAL_TV_COMBINED_SOURCE{return dual_tv_combined_restore(root,db,id)}
 use std::os::unix::fs::PermissionsExt;
 let _tty=tty()?;
 if !hex(rev,40)||!valid_id(id){return Err("dual-TV rollback exact revision/request required".into())}
 let live=Path::new(DUAL_TV_LISTENER);private_dir(live)?;
 let release=live.join("dual-tv-gateway-releases").join(rev);private_dir(&release)?;
 let raw=read(&release.join("request.json"),LIMIT,true)?;
 let sig=read(&release.join("request.sig"),64,true)?;
 let req:Request=serde_json::from_slice(&raw).map_err(e)?;
 let Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256}=&req.action else{return Err("dual-TV rollback must match signed action".into())};
 let expected=dual_tv_release_sha(rev,predecessor_sha256)?;
 if revision!=rev||req.id!=id{return Err("dual-TV rollback identity mismatch".into())}
 let ev=req.standing_release.as_ref().ok_or("dual-TV rollback signed standing evidence absent")?;
 let (p,ph,_,head,pending,revoked)=unified_policy_row(db,&ev.body.project)?;
 if p.adapter!=ReleaseAdapter::DualTvGateway||revoked!=0||pending.is_some()||head!=expected||
   p.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV rollback policy changed".into())}
 let (record_sha,record_grant,state,_)=ledger_record(db,id)?.ok_or("dual-TV release ledger missing")?;
 if record_sha!=hash(&raw)||record_grant!=req.grant_sha256||state!="VERIFIED"{return Err("dual-TV rollback release not verified".into())}
 let grant_raw=read(&root.join("grant.json"),LIMIT,true)?;
 let gd=hash(&grant_raw);let g:Grant=serde_json::from_slice(&grant_raw).map_err(e)?;grant_check(&g,now()?)?;
 let (active,global_revoked):(String,u32)=db.query_row("SELECT grant,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 if active!=gd||global_revoked!=0{return Err("dual-TV rollback current owner grant missing".into())}
 let historic=if gd==req.grant_sha256{grant_raw.clone()}else{
  let body:String=db.query_row("SELECT body FROM grant_history WHERE grant=?1",[&req.grant_sha256],|x|x.get(0)).map_err(e)?;
  body.into_bytes()
 };
 if hash(&historic)!=req.grant_sha256{return Err("dual-TV historical signed grant changed".into())}
 let oldg:Grant=serde_json::from_slice(&historic).map_err(e)?;
 grant_check(&oldg,req.issued_at)?;request_check(&req,&oldg,&req.grant_sha256,req.issued_at)?;
 verify_with_exe(root,&tool("openssl",&g.openssl_sha256)?,&oldg,&raw,&sig)?;
 let old=read(&release.join("predecessor"),32*1024*1024,true)?;
 let new=read(&release.join("owner_run"),32*1024*1024,true)?;
 let manifest=read(&release.join("manifest.json"),LIMIT,true)?;
 let registry=read(&release.join("tools.json"),LIMIT,true)?;
 if hash(&old)!=*predecessor_sha256||hash(&new)!=head||hash(&manifest)!=*manifest_sha256||
   hash(&registry)!=DUAL_TV_REGISTRY_SHA{return Err("dual-TV rollback release artifact changed".into())}
 let current=read(&live.join("owner_run"),32*1024*1024,false)?;
 if current==old{println!("DUAL_TV_ALREADY_RESTORED");return Ok(())}
 if current!=new{return Err("dual-TV unrelated active ELF; rollback refused".into())}
 confirm(&format!("Restore ONLY the dual-TV signed MCP listener entrypoint.\nRelease {rev}\nOriginal receipt {id}\nRestore SHA256 {predecessor_sha256}\nRevoke dual-TV standing policy; preserve BF1, VU3 and Bridge.\nNo automatic listener restart."))?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=gd||
   read(&live.join("owner_run"),32*1024*1024,false)?!=current||
   p.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV rollback reviewed state changed".into())}
 if db.execute("UPDATE unified_release_policies SET revoked=1 WHERE project=?1 AND sha=?2 AND head=?3 AND pending_id IS NULL AND revoked=0",params![p.project,ph,head]).map_err(e)?!=1{return Err("dual-TV rollback revocation refused".into())}
 let tmp=scratch(live)?;let file=tmp.0.join("owner_run");put(&file,&old)?;
 fs::set_permissions(&file,fs::Permissions::from_mode(0o700)).map_err(e)?;
 fs::rename(file,live.join("owner_run")).map_err(e)?;sync(live)?;
 if hash(&read(&live.join("owner_run"),32*1024*1024,false)?)!=*predecessor_sha256{return Err("dual-TV rollback readback mismatch; policy remains revoked".into())}
 println!("DUAL_TV_SIGNED_ENTRYPOINT_ROLLBACK_VERIFIED; listener restart not performed");
 Ok(())
}
fn unified_actual_head(p:&UnifiedPolicy)->R<String>{
 match p.adapter{
  ReleaseAdapter::FastpathV3Original=>{let live=Path::new(FASTPATH_HOST);private_dir(live)?;Ok(hash(&read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?))},
  ReleaseAdapter::Vu3Controller=>{let live=Path::new(VU3_HOST);if p.target_identity_sha256.as_deref()!=Some(vu3_identity(live,Path::new(FASTPATH_HOST))?.as_str()){return Err("VU3 paired target identity changed".into())}Ok(hash(&vu3_current(live)?.0))},
  ReleaseAdapter::DualTvGateway=>{if dual_tv_combined_policy(p){return dual_tv_combined_head()}if p.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV exact owner target changed".into())}let live=Path::new(DUAL_TV_LISTENER);private_dir(live)?;Ok(hash(&read(&live.join("owner_run"),32*1024*1024,false)?))},
  _=>Err("adapter unavailable".into())
 }
}
#[derive(PartialEq,Eq)]
struct Vu3Plan{manifest:Vec<u8>,source:Vec<u8>,predecessor:Vec<u8>,had_active:bool,target:String}
fn vu3_plan(candidate:&Path,live:&Path,original:&Path,rev:&str,manifest:&str,predecessor:&str,p:&UnifiedPolicy)->R<Vu3Plan>{
 private_dir(candidate)?;private_dir(live)?;
 if p.adapter!=ReleaseAdapter::Vu3Controller||!hex(rev,40)||!unified_digest(manifest)||!unified_digest(predecessor){return Err("VU3 exact release bindings required".into())}
 let target=vu3_identity(live,original)?;
 if p.target_identity_sha256.as_deref()!=Some(target.as_str()){return Err("VU3 owner-pinned target mismatch".into())}
 let raw=read(&candidate.join("manifest.json"),LIMIT,true)?;
 let doc:serde_json::Value=serde_json::from_slice(&raw).map_err(e)?;
 let files=doc["files"].as_object().ok_or("VU3 manifest inventory missing")?;
 if hash(&raw)!=manifest||doc["format"]!=VU3_FORMAT||doc["target"]!="VU3"||doc["target_identity_sha256"]!=target||doc["source_commit"]!=rev||doc["predecessor_sha256"]!=predecessor||doc["activation"]!="VERSIONED_CONTROLLER_ONLY"||files.len()!=1{return Err("VU3 manifest binding mismatch".into())}
 let source=read(&candidate.join("tvctl.py"),LIMIT,true)?;
 if files.get("tvctl.py").and_then(|v|v.as_str())!=Some(hash(&source).as_str()){return Err("VU3 candidate source digest mismatch".into())}
 let (old,had_active)=vu3_current(live)?;
 if hash(&old)!=predecessor{return Err("VU3 predecessor mismatch".into())}
 // VU3 is the only allowed device endpoint; the versioned entrypoint must retain
 // the exact baseline source target lines, not change the configured address.
 for prefix in ["HOST=","TV_SERIAL="]{
  let line=|b:&[u8]|->R<String>{let t=std::str::from_utf8(b).map_err(e)?;let l:Vec<_>=t.lines().filter(|x|x.starts_with(prefix)).collect();if l.len()!=1{return Err("VU3 endpoint binding missing".into())}Ok(l[0].into())};
  let baseline=read(&live.join("tvctl.py"),LIMIT,true)?;
  if line(&source)?!=line(&baseline)?||line(&source)?!=line(&old)?{return Err("VU3 endpoint change refused".into())}
 }
 Ok(Vu3Plan{manifest:raw,source,predecessor:old,had_active,target})
}
fn vu3_execute(db:&Connection,g:&Grant,r:&Request,raw:&[u8],sig:&[u8],rev:&str,manifest:&str,predecessor:&str)->R<serde_json::Value>{
 let ev=r.standing_release.as_ref().ok_or("VU3 standing authority required")?;
 let(p,_,_,_,_,_)=unified_policy_row(db,&ev.body.project)?;
 unified_check_claimed(db,g,r,now()?)?;
 let base=Path::new(ELROOT).join("vu3-controller");private_dir(&base)?;
 let incoming=base.join("incoming");private_dir(&incoming)?;
 let candidate=incoming.join(rev);let live=Path::new(VU3_HOST);let orig=Path::new(FASTPATH_HOST);
 let plan=vu3_plan(&candidate,live,orig,rev,manifest,predecessor,&p)?;
 let releases=live.join("vu3-controller-releases");if !releases.exists(){mkdir(&releases)?;sync(live)?}else{private_dir(&releases)?}
 let release=releases.join(rev);if fs::symlink_metadata(&release).is_ok(){return Err("VU3 exact release already exists; recover without replay".into())}
 let staged=scratch(&releases)?;
 let head=hash(&plan.source);
 for (name,b) in [("tvctl.py",plan.source.as_slice()),("manifest.json",plan.manifest.as_slice()),("predecessor.py",plan.predecessor.as_slice()),("request.json",raw),("request.sig",sig)]{put(&staged.0.join(name),b)?}
 let transaction=serde_json::json!({"format":VU3_FORMAT,"revision":rev,"id":r.id,"request_sha256":hash(raw),"manifest_sha256":manifest,"predecessor_sha256":predecessor,"host_sha256":head,"target_identity_sha256":plan.target,"had_active":plan.had_active});
 put(&staged.0.join("transaction.json"),&serde_json::to_vec(&transaction).map_err(e)?)?;sync(&staged.0)?;
 rename_noreplace(&staged.0,&release)?;sync(&releases)?;
 let tmp=scratch(live)?;let entry=tmp.0.join("entry.py");put(&entry,&plan.source)?;
 if vu3_plan(&candidate,live,orig,rev,manifest,predecessor,&p)?!=plan{return Err("VU3 candidate changed; reconcile without replay".into())}
 unified_check_claimed(db,g,r,now()?)?;
 if plan.had_active{fs::rename(entry,live.join(VU3_ACTIVE)).map_err(e)?;}else{rename_noreplace(&entry,&live.join(VU3_ACTIVE))?;}
 sync(live)?;
 if hash(&read(&live.join(VU3_ACTIVE),LIMIT,true)?)!=head||vu3_identity(live,orig)?!=plan.target{return Err("VU3 versioned entrypoint not verified".into())}
 Ok(serde_json::json!({"revision":rev,"target":"VU3","target_identity_sha256":plan.target,"manifest_sha256":manifest,"predecessor_sha256":predecessor,"host_sha256":head,"verified":"signed_standing_native_entrypoint_installed","standing_policy_sha256":ev.body.policy_sha256,"standing_sequence":ev.body.sequence,"bridge_restart":false,"service_restart":false,"service_activation":"VERSIONED_ENTRYPOINT_ONLY","legacy_controller_preserved":true,"rollback_retained":true,"live_playback":"NOT_RUN"}))
}

fn vu3_restore(root:&Path,db:&Connection,rev:&str,id:&str)->R<()>{
 let _tty=tty()?;
 if !hex(rev,40)||!valid_id(id){return Err("exact VU3 rollback bindings required".into())}
 let live=Path::new(VU3_HOST);let orig=Path::new(FASTPATH_HOST);private_dir(live)?;
 let release=live.join("vu3-controller-releases").join(rev);private_dir(&release)?;
 let raw=read(&release.join("request.json"),LIMIT,true)?;let sig=read(&release.join("request.sig"),64,true)?;
 let req:Request=serde_json::from_slice(&raw).map_err(e)?;
 let Action::Vu3Release{revision,manifest_sha256,predecessor_sha256}=&req.action else{return Err("wrong VU3 rollback action".into())};
 if revision!=rev||req.id!=id{return Err("VU3 rollback identity differs".into())}
 let ev=req.standing_release.as_ref().ok_or("VU3 past standing evidence missing")?;
 let(p,ph,_,head,pending,revoked)=unified_policy_row(db,&ev.body.project)?;
 let grant_raw=read(&root.join("grant.json"),LIMIT,true)?;let g:Grant=serde_json::from_slice(&grant_raw).map_err(e)?;let gd=hash(&grant_raw);let t=now()?;
 grant_check(&g,t)?;unified_policy_check(&p,&g,&gd,t)?;
 let (active,global_revoked):(String,u32)=db.query_row("SELECT grant,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 let (request_sha,request_grant,state,_)=ledger_record(db,id)?.ok_or("VU3 original request missing")?;
 if active!=gd||global_revoked!=0||p.adapter!=ReleaseAdapter::Vu3Controller||ph!=ev.body.policy_sha256||request_sha!=hash(&raw)||request_grant!=gd||req.grant_sha256!=gd||state!="VERIFIED"||pending.is_some()||revoked!=0{return Err("VU3 rollback requires verified current enrolled release".into())}
 verify_signature(root,&g,&raw,&sig)?;
 let mut attestor=g.clone();attestor.public_key_pem=p.attestor_public_key_pem.clone();
 verify_with_exe(root,&tool("openssl",&g.openssl_sha256)?,&attestor,&unified_signed_bytes(&ev.body)?,&STANDARD.decode(&ev.signature_base64).map_err(e)?)?;
 let manifest=read(&release.join("manifest.json"),LIMIT,true)?;let prior=read(&release.join("predecessor.py"),LIMIT,true)?;let source=read(&release.join("tvctl.py"),LIMIT,true)?;
 let target=vu3_identity(live,orig)?;
 if hash(&manifest)!=*manifest_sha256||hash(&prior)!=*predecessor_sha256||head!=hash(&source)||hash(&read(&live.join(VU3_ACTIVE),LIMIT,true)?)!=head||p.target_identity_sha256.as_deref()!=Some(target.as_str()){return Err("VU3 rollback bytes or target mismatch".into())}
 confirm(&format!("Restore VU3 versioned controller ONLY; legacy controller and pairing retained. Revoke this standing policy before restoration.\nCurrent {head}\nPrior {predecessor_sha256}\nPolicy {ph}"))?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=gd||vu3_identity(live,orig)?!=target||hash(&read(&live.join(VU3_ACTIVE),LIMIT,true)?)!=head||read(&release.join("predecessor.py"),LIMIT,true)?!=prior{return Err("VU3 reviewed rollback changed".into())}
 // A crash leaves the project revoked before any byte changes; no successor can
 // be admitted using a stale head. Historical release records are retained.
 if db.execute("UPDATE unified_release_policies SET revoked=1 WHERE project=?1 AND sha=?2 AND head=?3 AND pending_id IS NULL AND revoked=0",params![p.project,ph,head]).map_err(e)?!=1{return Err("VU3 rollback revocation refused".into())}
 let tmp=scratch(live)?;let stage=tmp.0.join("prior.py");put(&stage,&prior)?;fs::rename(stage,live.join(VU3_ACTIVE)).map_err(e)?;sync(live)?;
 if hash(&read(&live.join(VU3_ACTIVE),LIMIT,true)?)!=*predecessor_sha256{return Err("VU3 rollback readback mismatch; project remains revoked".into())}
 println!("{}",serde_json::json!({"state":"VU3_ROLLBACK_VERIFIED","project":p.project,"restored_sha256":predecessor_sha256,"policy_revoked":true,"bridge_restart":false,"legacy_controller_preserved":true}));Ok(())
}
fn unified_preflight(db:&Connection,g:&Grant,r:&Request,t:u64)->R<()>{
 let policy=unified_policy_for_request(db,g,r,t)?;
 match &r.action{
  Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256}=>{let base=Path::new(ELROOT).join("fastpath-v3");private_dir(&base)?;let incoming=base.join("incoming");private_dir(&incoming)?;let p=fastpath_plan(&incoming.join(revision),Path::new(FASTPATH_HOST),revision,manifest_sha256,predecessor_sha256)?;unified_fastpath_contract(&p)},
  Action::Vu3Release{revision,manifest_sha256,predecessor_sha256}=>{let base=Path::new(ELROOT).join("vu3-controller");private_dir(&base)?;let incoming=base.join("incoming");private_dir(&incoming)?;vu3_plan(&incoming.join(revision),Path::new(VU3_HOST),Path::new(FASTPATH_HOST),revision,manifest_sha256,predecessor_sha256,&policy)?;Ok(())},
  Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256}=>{if dual_tv_combined_policy(&policy){dual_tv_combined_plan(&Path::new(DUAL_TV_INCOMING).join(revision))?;dual_tv_pair_quiesced()?;return Ok(())}if policy.adapter!=ReleaseAdapter::DualTvGateway||policy.target_identity_sha256.as_deref()!=Some(dual_tv_identity()?.as_str()){return Err("dual-TV policy identity refused".into())}dual_tv_plan(&Path::new(DUAL_TV_INCOMING).join(revision),Path::new(DUAL_TV_LISTENER),revision,manifest_sha256,predecessor_sha256)?;Ok(())},
  _=>Err("unified adapter unavailable".into())
 }
}
fn fastpath_restore(root:&Path,db:&Connection,rev:&str,id:&str)->R<()>{
 let _tty=tty()?;if !hex(rev,40)||!valid_id(id){return Err("exact rollback bindings required".into())}
 let live=Path::new(FASTPATH_HOST);private_dir(live)?;
 let release=live.join("fastpath-v3-releases").join(rev);private_dir(&release)?;
 let raw=read(&release.join("request.json"),LIMIT,true)?;
 let sig=read(&release.join("request.sig"),64,true)?;
 let r:Request=serde_json::from_slice(&raw).map_err(e)?;
 let Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256}= &r.action else{return Err("wrong rollback action".into())};
 if revision!=rev||r.id!=id{return Err("rollback request identity mismatch".into())}
 let (request_sha,grant_sha,state,_)=ledger_record(db,id)?.ok_or("original admitted release absent")?;
 if request_sha!=hash(&raw)||grant_sha!=r.grant_sha256||!matches!(state.as_str(),"RUNNING"|"UNCERTAIN"|"VERIFIED"){return Err("rollback ledger mismatch".into())}
 // A current valid FASTPATH scope authorizes this separate foreground
 // rollback. Recover the original signed release's exact historical grant
 // when it was renewed, without treating expiry as new execution authority.
 let grant_raw=read(&root.join("grant.json"),LIMIT,true)?;
 let g:Grant=serde_json::from_slice(&grant_raw).map_err(e)?;
 grant_check(&g,now()?)?;
 let current_grant=hash(&grant_raw);
 if !g.fastpath_v3_release{return Err("current FASTPATH rollback grant required".into())}
 let (policy,revoked):(String,u32)=db.query_row("SELECT grant,revoked FROM policy",[],|x|Ok((x.get(0)?,x.get(1)?))).map_err(e)?;
 if policy!=current_grant||revoked!=0{return Err("rollback scope revoked or changed".into())}
 let historic=if current_grant==grant_sha{grant_raw.clone()}else{
  let body:String=db.query_row("SELECT body FROM grant_history WHERE grant=?1",[&grant_sha],|x|x.get(0)).map_err(e)?;
  body.into_bytes()
 };
 if hash(&historic)!=grant_sha{return Err("historical FASTPATH grant digest mismatch".into())}
 let original_grant:Grant=serde_json::from_slice(&historic).map_err(e)?;
 grant_check(&original_grant,r.issued_at)?;request_check(&r,&original_grant,&grant_sha,r.issued_at)?;
 verify_with_exe(root,&tool("openssl",&g.openssl_sha256)?,&original_grant,&raw,&sig)?;
 let prior=read(&release.join("predecessor.py"),FASTPATH_FILE_LIMIT,true)?;
 let candidate=read(&release.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,true)?;
 let manifest=read(&release.join("manifest.json"),LIMIT,true)?;
 if hash(&prior)!=*predecessor_sha256||hash(&manifest)!=*manifest_sha256{return Err("rollback evidence mismatch".into())}
 let doc:serde_json::Value=serde_json::from_slice(&manifest).map_err(e)?;
 if doc["files"]["tv_mcp.py"]!=hash(&candidate){return Err("rollback candidate digest mismatch".into())}
 let current=read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?;
 if current==prior{println!("FASTPATH_ROLLBACK_ALREADY_RESTORED");return Ok(())}
 if current!=candidate{return Err("unrelated active host change; rollback refused".into())}
 confirm(&format!("Restore original TV host only\nRevision: {rev}\nOriginal release: {id}\nRestore SHA256: {predecessor_sha256}\nNo Bridge or service restart."))?;
 grant_check(&g,now()?)?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=current_grant||read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?!=current{return Err("grant or active host changed during rollback approval".into())}
 let temp=scratch(live)?;let entry=temp.0.join("tv_mcp.py");put(&entry,&prior)?;
 fs::rename(&entry,live.join("tv_mcp.py")).map_err(e)?;sync(live)?;
 if read(&live.join("tv_mcp.py"),FASTPATH_FILE_LIMIT,false)?!=prior{return Err("rollback host verification failed".into())}
 println!("FASTPATH_ROLLBACK_ENTRYPOINT_VERIFIED; service reload not performed");Ok(())
}
const RUNNER:&str="/data/data/com.termux/files/usr/bin/native_release_runner";
const SERVICE:&str="/data/data/com.termux/files/usr/var/service/eclipse-native-release";
const SPOOL_LIMIT:usize=1;
const SPOOL_SCAN_LIMIT:usize=128;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope{transport:String,transport_request_id:String,request_json:String,signature_base64:String}
fn spool_dirs(root:&Path)->R<()>{
 for n in ["inbox","outbox"]{private_dir(&root.join(n))?;}Ok(())
}
fn service_script()->String{format!("#!{PREFIX}/bin/sh\nexport HOME={HOME}\nexport PREFIX={PREFIX}\nexport PATH={PREFIX}/bin\nexport TMPDIR={PREFIX}/tmp\nexport LD_LIBRARY_PATH={PREFIX}/lib\nexec {RUNNER} serve\n")}
fn stage_service(root:&Path,runner_sha:&str)->R<()>{
 let runner=Path::new(RUNNER);
 if hash(&read(runner,64*1024*1024,false)?)!=runner_sha||runner.canonicalize().map_err(e)?!=runner{return Err("reviewed native runner changed".into())}
 let svc=Path::new(SERVICE);if fs::symlink_metadata(svc).is_ok(){return Err("existing native service retained".into())}
 let parent=svc.parent().ok_or("service parent missing")?;
 let m=fs::symlink_metadata(parent).map_err(e)?;if !m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o022!=0||parent.canonicalize().map_err(e)?!=parent{return Err("unsafe service parent".into())}
 let temp=parent.join(format!(".eclipse-native-release-{}",std::process::id()));mkdir(&temp)?;
 let guard=Scratch(temp.clone());let mut f=OpenOptions::new().write(true).create_new(true).mode(0o700).open(temp.join("run")).map_err(e)?;f.write_all(service_script().as_bytes()).and_then(|_|f.sync_all()).map_err(e)?;
 put(&temp.join("down"),b"")?;sync(&temp)?;fs::rename(&temp,svc).map_err(e)?;sync(parent)?;drop(guard);
 // Service remains DOWN until the owner explicitly enables this new service.
 println!("NATIVE_SERVICE_STAGED={} (down; start only this service with sv up)",svc.display());
 sync(root)
}
// An exact admitted ID is authoritative even after signature/grant expiry.
// Recovery never reaches package or release execution.
fn ledger_record(db:&Connection,id:&str)->R<Option<(String,String,String,Option<String>)>>{
 if !valid_id(id){return Err("invalid ID".into())}
 db.query_row("SELECT sha,grant,state,receipt FROM requests WHERE id=?1",[id],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).optional().map_err(e)
}
fn decode_terminal(id:&str,sha:&str,grant:&str,state:&str,receipt:&str)->R<serde_json::Value>{
 if !valid_id(id)||!hex(sha,64)||!hex(grant,64)||!matches!(state,"VERIFIED"|"UNCERTAIN"){return Err("invalid admitted receipt identity".into())}
 let v:serde_json::Value=serde_json::from_str(receipt).map_err(e)?;
 if v["id"]!=id||v["request_sha256"]!=sha||v["grant_sha256"]!=grant||v["state"]!=state||v["replayed"]!=false{return Err("durable receipt identity mismatch".into())}
 Ok(v)
}
fn recover_exact(db:&Connection,r:&Request,raw:&[u8])->R<Option<serde_json::Value>>{
 let Some((sha,grant,state,receipt))=ledger_record(db,&r.id)? else{return Ok(None)};
 if sha!=hash(raw)||grant!=r.grant_sha256{return Err("changed admitted ID refused".into())}
 if let Some(raw)=receipt{return decode_terminal(&r.id,&sha,&grant,&state,&raw).map(Some)}
 if state!="RUNNING"{return Err("missing durable terminal receipt".into())}
 Ok(Some(serde_json::json!({"id":r.id,"state":"UNCERTAIN","request_sha256":sha,"grant_sha256":grant,"replayed":false})))
}
fn delivery_schema(db:&Connection)->R<()>{
 db.execute_batch("CREATE TABLE IF NOT EXISTS receipt_delivery(id TEXT PRIMARY KEY, receipt_sha TEXT NOT NULL, delivered_at INTEGER NOT NULL);").map_err(e)
}
fn delivery_mark(db:&Connection,id:&str,v:&serde_json::Value)->R<()>{
 let receipt=serde_json::to_vec(v).map_err(e)?;let sha=hash(&receipt);
 let existing:Option<String>=db.query_row("SELECT receipt_sha FROM receipt_delivery WHERE id=?1",[id],|r|r.get(0)).optional().map_err(e)?;
 if let Some(old)=existing{if old!=sha{return Err("receipt delivery identity conflict".into())}return Ok(())}
 db.execute("INSERT INTO receipt_delivery VALUES(?1,?2,?3)",params![id,sha,now()?]).map_err(e)?;Ok(())
}
fn rename_noreplace(source:&Path,dest:&Path)->R<()>{
 use std::{ffi::CString,os::unix::ffi::OsStrExt};
 let source=CString::new(source.as_os_str().as_bytes()).map_err(e)?;
 let dest=CString::new(dest.as_os_str().as_bytes()).map_err(e)?;
 // Same-directory atomic rename; no hard link and no overwrite fallback.
 // Android/Linux kernels support renameat2 RENAME_NOREPLACE on native filesystems.
 const RENAME_NOREPLACE:u32=1;
 let rc=unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,source.as_ptr(),libc::AT_FDCWD,dest.as_ptr(),RENAME_NOREPLACE)};
 if rc!=0{return Err(format!("receipt rename_noreplace failed: {}",io::Error::last_os_error()))}Ok(())
}
fn publish_receipt(outbox:&Path,id:&str,v:&serde_json::Value,terminal:bool)->R<()>{
 private_dir(outbox)?;
 if !valid_id(id)||v["id"]!=id{return Err("receipt publication identity mismatch".into())}
 let buf=serde_json::to_vec(v).map_err(e)?;
 if buf.len() as u64>LIMIT{return Err("receipt publication size limit".into())}
 let dest=outbox.join(format!("{id}.json"));
 let prior=match fs::symlink_metadata(&dest){
  Ok(_)=>{let old:serde_json::Value=serde_json::from_slice(&read(&dest,LIMIT,true)?).map_err(e)?;
   if old==*v{sync(outbox)?;return Ok(())}
   if !terminal||!matches!(old["state"].as_str(),Some("OWNER_NATIVE_RELEASE_REVIEW_REQUIRED"|"UNCERTAIN"))||old["id"]!=v["id"]||old["request_sha256"]!=v["request_sha256"]||old["grant_sha256"]!=v["grant_sha256"]{return Err("existing receipt differs; no overwrite".into())}
   Some(old)
  },Err(x) if x.kind()==io::ErrorKind::NotFound=>None,Err(x)=>return Err(e(x))
 };
 let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"entropy unavailable")?;
 let staged=outbox.join(format!(".receipt-{}",hash(&nonce)));put(&staged,&buf)?;
 let result=(||->R<()>{
  if let Some(expected)=prior{
   let actual:serde_json::Value=serde_json::from_slice(&read(&dest,LIMIT,true)?).map_err(e)?;
   if actual!=expected{return Err("pending receipt changed; no overwrite".into())}
   // Sole explicit replacement: exact earlier pending status -> proved terminal.
   fs::rename(&staged,&dest).map_err(e)?;
  }else{rename_noreplace(&staged,&dest)?;}
  sync(outbox)
 })();
 if result.is_err(){let _=fs::remove_file(&staged);}result
}
type Deferred=std::collections::BTreeMap<String,(Instant,u32)>;
fn defer(deferred:&mut Deferred,id:&str,reason:&str){
 let n=deferred.get(id).map_or(1,|x|x.1.saturating_add(1));
 if deferred.len()>=SPOOL_SCAN_LIMIT&&!deferred.contains_key(id){deferred.pop_first();}
 let wait=2u64.saturating_mul(1u64<<n.min(5)).min(60);
 deferred.insert(id.into(),(Instant::now()+Duration::from_secs(wait),n));
 // Only bounded stage/errno and the already public signed operation ID.
 eprintln!("NATIVE_RECEIPT_RECOVERY_DEFERRED id={id} retry_seconds={wait} reason={}",reason.chars().take(180).collect::<String>());
}
fn ready(deferred:&Deferred,id:&str)->bool{deferred.get(id).map_or(true,|x|Instant::now()>=x.0)}
fn recover_delivery(root:&Path,db:&Connection,deferred:&mut Deferred)->R<usize>{
 delivery_schema(db)?;
 let mut q=db.prepare("SELECT r.id,r.sha,r.grant,r.state,r.receipt FROM requests r LEFT JOIN receipt_delivery d ON d.id=r.id WHERE r.receipt IS NOT NULL AND d.id IS NULL ORDER BY r.rowid LIMIT ?1").map_err(e)?;
 let rows=q.query_map([SPOOL_SCAN_LIMIT as u32],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).map_err(e)?.collect::<rusqlite::Result<Vec<_>>>().map_err(e)?;
 drop(q);
 for (id,sha,grant,state,receipt) in rows{
  if !ready(deferred,&id){continue}
  let result=(||->R<()>{
   let v=decode_terminal(&id,&sha,&grant,&state,&receipt)?;
   publish_receipt(&root.join("outbox"),&id,&v,true)?;
   delivery_mark(db,&id,&v)?;
   // If an old inbox survives, discard only the exact previously admitted
   // request. Missing or expired input is irrelevant to a durable receipt.
   let path=root.join("inbox").join(format!("{id}.json"));
   if let Ok(raw)=read(&path,LIMIT,true){
    if let Ok((env,_))=transport_envelope(&raw,&id){
     if hash(env.request_json.as_bytes())==sha{fs::remove_file(&path).map_err(e)?;sync(&root.join("inbox"))?;}
    }
   }
   Ok(())
  })();
  match result{Ok(())=>{deferred.remove(&id);return Ok(1)},Err(reason)=>defer(deferred,&id,&reason)}
 }
 Ok(0)
}
fn status_receipt(db:&Connection,id:&str)->R<serde_json::Value>{
 if !valid_id(id){return Err("invalid ID".into())}
 let row:Option<(String,Option<String>)>=db.query_row("SELECT state,receipt FROM requests WHERE id=?1",[id],|x|Ok((x.get(0)?,x.get(1)?))).optional().map_err(e)?;
 Ok(match row{None=>serde_json::json!({"id":id,"state":"NOT_OBSERVED"}),Some((_,Some(s)))=>serde_json::from_str(&s).map_err(e)?,Some((_state,None))=>serde_json::json!({"id":id,"state":"UNCERTAIN","replayed":false})})
}
fn perform(root:&Path,db:&mut Connection,raw:&[u8],sig:&[u8],daemon:bool)->R<serde_json::Value>{
 let r:Request=serde_json::from_slice(raw).map_err(e)?;
 if let Some(v)=recover_exact(db,&r,raw)?{return Ok(v)}
 let grant=read(&root.join("grant.json"),LIMIT,true)?;let gd=hash(&grant);let g:Grant=serde_json::from_slice(&grant).map_err(e)?;
 let t=now()?;grant_check(&g,t)?;
 request_check(&r,&g,&gd,t)?;
 verify_signature(root,&g,raw,sig)?;
 let t=now()?;grant_check(&g,t)?;request_check(&r,&g,&gd,t)?;
 if let Action::EnrollUnifiedProject{evidence}=&r.action{return delegated_project_enroll(root,db,&g,&gd,&r,raw,evidence)}
 if r.standing_release.is_some(){unified_verify(root,db,&g,&r,t)?;unified_preflight(db,&g,&r,t)?;}
 else if matches!(r.action,Action::El30Release{..}|Action::HybridWakeRelease{..}|Action::FastpathV3Release{..}){
   if daemon{return Ok(serde_json::json!({"id":r.id,"state":"OWNER_NATIVE_RELEASE_REVIEW_REQUIRED","request_sha256":hash(raw),"grant_sha256":gd,"replayed":false}))}
   tty()?;
 }
 if matches!(r.action,Action::HybridWakeRelease{..}){return Err("hybrid wake installer not enrolled".into())}
 if let Some(v)=claim(db,&g,&gd,&r,raw,t)?{return Ok(v)}
 let result=match &r.action{Action::InstallDependencies{packages}=>package_execute(root,&g,packages),Action::El30Release{revision,manifest_sha256,helper_sha256}=>release_execute(revision,manifest_sha256,helper_sha256),Action::HybridWakeRelease{..}=>Err("hybrid wake installer not enrolled".into()),Action::FastpathV3Release{revision,manifest_sha256,predecessor_sha256}=>fastpath_execute(root,db,&g,&r,raw,sig,revision,manifest_sha256,predecessor_sha256),Action::Vu3Release{revision,manifest_sha256,predecessor_sha256}=>vu3_execute(db,&g,&r,raw,sig,revision,manifest_sha256,predecessor_sha256),Action::DualTvGatewayRelease{revision,manifest_sha256,predecessor_sha256}=>dual_tv_execute(root,db,&g,&r,raw,sig,revision,manifest_sha256,predecessor_sha256),Action::EnrollUnifiedProject{..}=>Err("delegated registration admission unavailable".into())};
 let v=match result{Ok(v)=>serde_json::json!({"id":r.id,"state":"VERIFIED","request_sha256":hash(raw),"grant_sha256":gd,"result":v,"replayed":false}),Err(_)=>serde_json::json!({"id":r.id,"state":"UNCERTAIN","request_sha256":hash(raw),"grant_sha256":gd,"reason":"native operation not authoritatively verified; reconcile status only","replayed":false})};
 terminal(db,&r.id,&v)?;Ok(v)
}
fn transport_envelope(raw:&[u8],id:&str)->R<(Envelope,Vec<u8>)>{
 let env:Envelope=serde_json::from_slice(raw).map_err(e)?;
 let r:Request=serde_json::from_str(&env.request_json).map_err(e)?;
 if !matches!(env.transport.as_str(),"http"|"v3")||env.transport_request_id!=id||r.id!=id||!valid_id(id){return Err("transport identity mismatch".into())}
 let sig=STANDARD.decode(&env.signature_base64).map_err(e)?;if sig.len()!=64{return Err("invalid signature size".into())}Ok((env,sig))
}
fn serve_once(root:&Path,db:&mut Connection,deferred:&mut Deferred)->R<usize>{
 spool_dirs(root)?;
 if recover_delivery(root,db,deferred)?>0{return Ok(1)}
 let inbox=root.join("inbox");let outbox=root.join("outbox");
 let mut n=0;let mut scanned=0;
 for file in fs::read_dir(&inbox).map_err(e)?{
  scanned+=1;if scanned>SPOOL_SCAN_LIMIT||n>=SPOOL_LIMIT{break;}
  let f=file.map_err(e)?;let name=f.file_name();let Some(id)=name.to_str().and_then(|n|n.strip_suffix(".json")).filter(|id|valid_id(id)) else{continue};
  if !ready(deferred,id){continue}
  let result=(||->R<bool>{
   let raw=read(&f.path(),LIMIT,true)?;let (env,sig)=transport_envelope(&raw,id)?;
   let r:Request=serde_json::from_str(&env.request_json).map_err(e)?;
   let prior=recover_exact(db,&r,env.request_json.as_bytes())?;
   if prior.is_none()&&fs::symlink_metadata(outbox.join(format!("{id}.json"))).is_ok(){return Ok(false)}
   // Only a previously admitted exact identity bypasses expiry for status delivery.
   // An unobserved request still goes through the original full signature/scope gate.
   let v=match prior{
    Some(v)=>v,
    None=>match perform(root,db,env.request_json.as_bytes(),&sig,true){
      Ok(v)=>v,Err(reason)=>{
       if ledger_record(db,id)?.is_some(){return Err(reason)}
       fs::remove_file(f.path()).map_err(e)?;sync(&inbox)?;return Ok(true)
      }
    }
   };
   let terminal=ledger_record(db,id)?.is_some_and(|x|x.3.is_some());
   publish_receipt(&outbox,id,&v,terminal)?;
   if terminal{delivery_mark(db,id,&v)?;}
   if v["state"]!="OWNER_NATIVE_RELEASE_REVIEW_REQUIRED"{fs::remove_file(f.path()).map_err(e)?;sync(&inbox)?;}
   Ok(true)
  })();
  match result{Ok(processed)=>{deferred.remove(id);if processed{n+=1}},Err(reason)=>defer(deferred,id,&reason)}
 }
 Ok(n)
}
fn review_pending(root:&Path,db:&mut Connection,id:&str)->R<serde_json::Value>{
 let _tty=tty()?;if !valid_id(id){return Err("invalid ID".into())}
 spool_dirs(root)?;
 let pending=root.join("inbox").join(format!("{id}.json"));let out=root.join("outbox").join(format!("{id}.json"));
 let raw=read(&pending,LIMIT,true)?;let (env,sig)=transport_envelope(&raw,id)?;
 let old:serde_json::Value=serde_json::from_slice(&read(&out,LIMIT,true)?).map_err(e)?;
 if old["state"]!="OWNER_NATIVE_RELEASE_REVIEW_REQUIRED"||old["request_sha256"]!=hash(env.request_json.as_bytes()){return Err("owner review pending identity not established".into())}
 let v=perform(root,db,env.request_json.as_bytes(),&sig,false)?;
 if !ledger_record(db,id)?.is_some_and(|x|x.3.is_some()){return Ok(v)}
 delivery_schema(db)?;publish_receipt(&root.join("outbox"),id,&v,true)?;delivery_mark(db,id,&v)?;
 fs::remove_file(&pending).map_err(e)?;sync(&root.join("inbox"))?;Ok(v)
}
fn serve(root:&Path)->R<()>{
 let mut deferred=Deferred::new();
 loop{
  // Release the runner lock between bounded polling cycles; owner-local revoke
  // and status remain possible. One worker holds the lock across every mutation.
  if let Ok(_l)=lock(root){
    let mut db=database(root,false)?;if let Err(reason)=serve_once(root,&mut db,&mut deferred){eprintln!("NATIVE_SPOOL_CHECK_DEFERRED: {}",reason.chars().take(180).collect::<String>());std::thread::sleep(Duration::from_secs(30));}
  }
  std::thread::sleep(Duration::from_secs(2));
 }
}
fn enroll(root:&Path,input:&Path)->R<()>{
 let raw=read(input,LIMIT,true)?;let g:Grant=serde_json::from_slice(&raw).map_err(e)?;grant_check(&g,now()?)?;
 let canonical=serde_json::to_vec(&g).map_err(e)?;let d=hash(&canonical);
 let runner=std::env::current_exe().map_err(e)?;if runner!=Path::new(RUNNER){return Err("install exact native runner at fixed executable path first".into())}let runner_sha=hash(&read(&runner,64*1024*1024,false)?);
 tool("apt-get",&g.apt_sha256)?;tool("dpkg-query",&g.dpkg_sha256)?;tool("dpkg",&g.dpkg_install_sha256)?;tool("dpkg-deb",&g.dpkg_deb_sha256)?;tool("openssl",&g.openssl_sha256)?;
 confirm(&format!("Exact native standing scope (not arbitrary shell):\n{}\nGrant SHA256 {d}\nNative service runner hash {runner_sha}\nEL30 still requires native installer approval.",String::from_utf8_lossy(&canonical)))?;
 grant_check(&g,now()?)?;if read(input,LIMIT,true)?!=raw{return Err("reviewed grant changed".into())}
 // No overwrite or silent reenrollment. A revoked/expired history is retained.
 mkdir(root)?;let _l=lock(root)?;put(&root.join("grant.json"),&canonical)?;mkdir(&root.join("inbox"))?;mkdir(&root.join("outbox"))?;
 let c=database(root,true)?;c.execute("INSERT INTO policy VALUES(?1,?2,0)",params![d,now()?]).map_err(e)?;sync(root)?;stage_service(root,&runner_sha)?;
 println!("{}",serde_json::json!({"state":"NATIVE_GRANT_ENROLLED","grant_sha256":d,"expires_at":g.expires_at}));Ok(())
}
fn renew(root:&Path,db:&mut Connection,input:&Path)->R<()>{
 let old=read(&root.join("grant.json"),LIMIT,true)?;let old_hash=hash(&old);let raw=read(input,LIMIT,true)?;
 let g:Grant=serde_json::from_slice(&raw).map_err(e)?;grant_check(&g,now()?)?;
 let bytes=serde_json::to_vec(&g).map_err(e)?;let d=hash(&bytes);
 if d==old_hash{return Err("fresh exact grant required".into())}
 tool("apt-get",&g.apt_sha256)?;tool("dpkg-query",&g.dpkg_sha256)?;tool("dpkg",&g.dpkg_install_sha256)?;tool("dpkg-deb",&g.dpkg_deb_sha256)?;tool("openssl",&g.openssl_sha256)?;
 confirm(&format!("Replace exact native standing grant {old_hash} with {d}. Historical request IDs remain reserved.\n{}",String::from_utf8_lossy(&bytes)))?;
 let t=now()?;grant_check(&g,t)?;
 if read(input,LIMIT,true)?!=raw||read(&root.join("grant.json"),LIMIT,true)?!=old{return Err("reviewed grant changed".into())}
 let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(e)?;
 let (stored,floor):(String,u64)=tx.query_row("SELECT grant,floor FROM policy",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(e)?;
 if stored!=old_hash||floor>t{return Err("grant identity or clock mismatch".into())}
 tx.execute("INSERT INTO grant_history VALUES(?1,?2,?3)",params![old_hash,String::from_utf8(old).map_err(e)?,t]).map_err(e)?;
 tx.execute("UPDATE policy SET grant=?1,floor=?2,revoked=0",params![d,t]).map_err(e)?;
 let temp=scratch(root)?;let next=temp.0.join("grant.json");put(&next,&bytes)?;
 fs::rename(next,root.join("grant.json")).map_err(e)?;sync(root)?;
 // Abrupt termination between replacement and SQLite commit is fail-closed:
 // policy digest and grant.json disagree, no request may be admitted.
 tx.commit().map_err(e)?;
 println!("{}",serde_json::json!({"state":"NATIVE_GRANT_RENEWED","grant_sha256":d,"expires_at":g.expires_at}));Ok(())
}
fn replace_runner_file(current:&Path,backup_dir:&Path,old_sha:&str,new_bytes:&[u8],new_sha:&str)->R<()>{
 if !hex(old_sha,64)||!hex(new_sha,64)||hash(new_bytes)!=new_sha{return Err("invalid successor digest".into())}
 private_dir(backup_dir)?;
 let old=read(current,64*1024*1024,false)?;
 if hash(&old)!=old_sha{return Err("existing runner identity changed".into())}
 let backup=backup_dir.join(old_sha);
 if fs::symlink_metadata(&backup).is_ok(){if read(&backup,64*1024*1024,true)?!=old{return Err("retained runner backup differs".into())}}
 else{put(&backup,&old)?;sync(backup_dir)?;}
 let parent=current.parent().ok_or("runner directory missing")?;
 let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|"entropy unavailable")?;
 let temp=parent.join(format!(".native-release-successor-{}",hash(&nonce)));
 let result=(||->R<()>{
   let mut file=OpenOptions::new().create_new(true).write(true).mode(0o700).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&temp).map_err(e)?;
   file.write_all(new_bytes).and_then(|_|file.sync_all()).map_err(e)?;
   if hash(&read(&temp,64*1024*1024,false)?)!=new_sha||hash(&read(current,64*1024*1024,false)?)!=old_sha{return Err("reviewed runner changed during staging".into())}
   fs::rename(&temp,current).map_err(e)?;sync(parent)?;
   if hash(&read(current,64*1024*1024,false)?)!=new_sha{return Err("successor hash verification failed".into())}
   Ok(())
 })();
 if result.is_err(){let _=fs::remove_file(&temp);}result
}
fn upgrade_self(root:&Path,old_sha:&str,new_sha:&str,grant_sha:&str)->R<()>{
 let _tty=tty()?;if !hex(old_sha,64)||!hex(new_sha,64)||!hex(grant_sha,64){return Err("exact runner and grant hashes required".into())}
 let _lock=lock(root)?;
 let current=Path::new(RUNNER);let staged=std::env::current_exe().map_err(e)?;
 if staged==current||staged.canonicalize().map_err(e)?!=staged{return Err("private staged successor executable required".into())}
 private_dir(staged.parent().ok_or("staging parent missing")?)?;
 let bytes=read(&staged,64*1024*1024,true)?;
 if hash(&bytes)!=new_sha||hash(&read(current,64*1024*1024,false)?)!=old_sha||hash(&read(&root.join("grant.json"),LIMIT,true)?)!=grant_sha{return Err("reviewed successor, prior binary or grant mismatch".into())}
 let svc=Path::new(SERVICE);private_dir(svc)?;
 if read(&svc.join("run"),8192,false)?!=service_script().as_bytes(){return Err("native service entrypoint changed; no install".into())}
 let db=database(root,false)?;let active:u64=db.query_row("SELECT count(*) FROM requests WHERE state='RUNNING'",[],|r|r.get(0)).map_err(e)?;
 if active!=0{return Err("native operation uncertain; reconcile before successor".into())}
 confirm(&format!("Native runner successor ONLY. No Bridge restart or grant change.\nCurrent SHA256 {old_sha}\nSuccessor SHA256 {new_sha}\nGrant SHA256 {grant_sha}\nService {SERVICE}\nOld executable retained for owner-reviewed rollback."))?;
 if hash(&read(&root.join("grant.json"),LIMIT,true)?)!=grant_sha||read(&staged,64*1024*1024,true)?!=bytes||read(&svc.join("run"),8192,false)?!=service_script().as_bytes(){return Err("reviewed state changed".into())}
 let backup=root.join("runner-backups");if fs::symlink_metadata(&backup).is_ok(){private_dir(&backup)?;}else{mkdir(&backup)?;}
 replace_runner_file(current,&backup,old_sha,&bytes,new_sha)?;
 println!("{}",serde_json::json!({"state":"SUCCESSOR_INSTALLED","old_sha256":old_sha,"new_sha256":new_sha,"grant_sha256":grant_sha,"service_restart":"owner must explicitly restart only native release service","bridge_restart":false}));Ok(())
}
fn rollback_self(root:&Path,current_sha:&str,backup_sha:&str,grant_sha:&str)->R<()>{
 let _tty=tty()?;
 if !hex(current_sha,64)||!hex(backup_sha,64)||!hex(grant_sha,64)||current_sha==backup_sha{return Err("exact distinct current, backup and grant hashes required".into())}
 let _lock=lock(root)?;let current=Path::new(RUNNER);
 let backups=root.join("runner-backups");private_dir(&backups)?;
 let backup=backups.join(backup_sha);let bytes=read(&backup,64*1024*1024,true)?;
 if hash(&bytes)!=backup_sha||hash(&read(current,64*1024*1024,false)?)!=current_sha||hash(&read(&root.join("grant.json"),LIMIT,true)?)!=grant_sha{return Err("reviewed rollback identity mismatch".into())}
 let svc=Path::new(SERVICE);private_dir(svc)?;
 if read(&svc.join("run"),8192,false)?!=service_script().as_bytes(){return Err("native service entrypoint changed".into())}
 let db=database(root,false)?;let active:u64=db.query_row("SELECT count(*) FROM requests WHERE state='RUNNING'",[],|r|r.get(0)).map_err(e)?;
 if active!=0{return Err("native operation uncertain; reconcile before rollback".into())}
 confirm(&format!("Restore exact prior native runner ONLY. Current SHA256 {current_sha}\nBackup SHA256 {backup_sha}\nGrant SHA256 {grant_sha}\nService {SERVICE}\nNo Bridge restart. A prior binary may lack receipt recovery improvements."))?;
 if read(&backup,64*1024*1024,true)?!=bytes||hash(&read(&root.join("grant.json"),LIMIT,true)?)!=grant_sha||read(&svc.join("run"),8192,false)?!=service_script().as_bytes(){return Err("reviewed rollback state changed".into())}
 replace_runner_file(current,&backups,current_sha,&bytes,backup_sha)?;
 println!("{}",serde_json::json!({"state":"RUNNER_ROLLED_BACK","old_sha256":current_sha,"new_sha256":backup_sha,"grant_sha256":grant_sha,"service_restart":"owner must explicitly restart only native release service","bridge_restart":false}));Ok(())
}
fn run()->R<()>{
 let a:Vec<String>=std::env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("native_release_runner enroll PRIVATE_GRANT | run SIGNED_JSON SIGNATURE | status ID | review ID | fastpath-rollback REV ID | vu3-rollback REV ID | dual-tv-rollback REV ID | enrollment-delegate PRIVATE_POLICY | enrollment-status | enrollment-revoke | unified-enroll PRIVATE_POLICY | unified-status PROJECT | unified-revoke PROJECT | renew PRIVATE_GRANT | revoke | serve | upgrade-self OLD_SHA NEW_SHA GRANT_SHA | rollback-self CURRENT_SHA BACKUP_SHA GRANT_SHA. Exact version-pinned maintenance and scoped owner-reviewed releases only. Native Termux; no Bridge restart.");return Ok(())}
 if !native(){return Err("native Termux UID and environment required; PRoot not accepted".into())}
 let root=Path::new(ROOT);
 if let [op,old,new,grant]=a.as_slice(){if op=="upgrade-self"{return upgrade_self(root,old,new,grant)}if op=="rollback-self"{return rollback_self(root,old,new,grant)}}
 if let [op,input]=a.as_slice(){if op=="enroll"{return enroll(root,Path::new(input))}}
 if a.as_slice()==["serve"]{return serve(root)}
 if a.as_slice()==["enrollment-status"]{return enrollment_status(&status_db(root)?)}
 if let [op,id]=a.as_slice(){if op=="status"{println!("{}",status_receipt(&status_db(root)?,id)?);return Ok(())}if op=="unified-status"{return unified_status(&status_db(root)?,id)}}
 let _l=lock(root)?;let mut db=database(root,false)?;
 if a.as_slice()==["enrollment-revoke"]{return enrollment_revoke(&db)}
 if let [op,input]=a.as_slice(){if op=="enrollment-delegate"{return enrollment_delegate(root,&db,Path::new(input))}if op=="unified-enroll"{return unified_enroll(root,&db,Path::new(input))}if op=="unified-revoke"{return unified_revoke(&db,input)}}
 if let [op,rev,id]=a.as_slice(){if op=="fastpath-rollback"{return fastpath_restore(root,&db,rev,id)}if op=="vu3-rollback"{return vu3_restore(root,&db,rev,id)}if op=="dual-tv-rollback"{return dual_tv_restore(root,&db,rev,id)}}
 if let [op,path]=a.as_slice(){if op=="renew"{return renew(root,&mut db,Path::new(path))}}
 if let [op,id]=a.as_slice(){if op=="review"{let v=review_pending(root,&mut db,id)?;println!("{v}");if v["state"]!="VERIFIED"{return Err("native result not verified".into())}return Ok(())}}

 if a.as_slice()==["revoke"]{confirm("Revoke this exact native grant permanently; history retained.")?;db.execute("UPDATE policy SET revoked=1",[]).map_err(e)?;println!("NATIVE_GRANT_REVOKED");return Ok(())}
 let [op,request,signature]=a.as_slice() else{return Err("use --help".into())};if op!="run"{return Err("use --help".into())}
 let v=perform(root,&mut db,&read(Path::new(request),LIMIT,false)?,&read(Path::new(signature),64,false)?,false)?;println!("{v}");if v["state"]!="VERIFIED"{return Err("native result not verified".into())}Ok(())
}
#[cfg(test)]
mod tests{
 use super::*;
 fn key()->String{let mut d=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];d.extend([7u8;32]);format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(d))}
 fn g()->Grant{Grant{version:1,public_key_pem:key(),issued_at:100,expires_at:200,max_requests:3,packages:vec![Package{name:"sqlite".into(),version:"3.51.0".into()}],el30_release:true,hybrid_wake_release:false,fastpath_v3_release:false,apt_sha256:"a".repeat(64),dpkg_sha256:"b".repeat(64),dpkg_install_sha256:"d".repeat(64),dpkg_deb_sha256:"e".repeat(64),openssl_sha256:"c".repeat(64)}}
 fn r()->Request{Request{version:1,id:"native-unit-01".into(),grant_sha256:"d".repeat(64),issued_at:101,expires_at:150,action:Action::InstallDependencies{packages:g().packages},standing_release:None}}
 fn temp()->Scratch{let mut n=[0;16];getrandom::getrandom(&mut n).unwrap();let p=std::env::temp_dir().join(format!("el-native-{}",hash(&n)));mkdir(&p).unwrap();Scratch(p)}
 #[test] fn dual_tv_requires_real_signed_standing_scope(){let mut req=r();req.action=Action::DualTvGatewayRelease{revision:"a".repeat(40),manifest_sha256:"b".repeat(64),predecessor_sha256:DUAL_TV_ORIGINAL_SHA.into()};assert!(request_check(&req,&g(),&"d".repeat(64),120).is_err());assert_eq!(DUAL_TV_FORMAT,"ECLIPSE_DUAL_TV_MCP_RELEASE_CANDIDATE_V1");assert_ne!(DUAL_TV_LISTENER_SHA,DUAL_TV_ORIGINAL_SHA);}
 #[test] fn exact_scope_and_expiry(){assert!(grant_check(&g(),120).is_ok());assert!(request_check(&r(),&g(),&"d".repeat(64),120).is_ok());assert!(request_check(&r(),&g(),&"d".repeat(64),151).is_err());let mut p=r();p.action=Action::InstallDependencies{packages:vec![Package{name:"curl".into(),version:"1".into()}]};assert!(request_check(&p,&g(),&"d".repeat(64),120).is_err());}
 #[test] fn reject_apt_other_package_upgrade_remove(){let p=g().packages;let good=b"0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst sqlite (3.51.0 stable [aarch64])\nConf sqlite (3.51.0 stable [aarch64])\n";assert!(simulation(good,&p).is_ok());for x in ["Inst curl (3.51.0 stable)","Inst sqlite [3.50] (3.51.0 stable)","Inst sqlite (3.52 stable)","Remv sqlite","Conf curl"]{assert!(simulation(&[good,x.as_bytes()].concat(),&p).is_err());}}
 #[test] fn durable_claim_no_replay_and_revocation(){let t=temp();let mut c=database(&t.0,true).unwrap();let d="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,100,0)",[&d]).unwrap();let r=r();let raw=serde_json::to_vec(&r).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,120).unwrap().is_none());assert_eq!(claim(&mut c,&g(),&d,&r,&raw,121).unwrap().unwrap()["state"],"UNCERTAIN");assert!(claim(&mut c,&g(),&d,&r,b"changed",121).is_err());let v=serde_json::json!({"id":r.id,"state":"VERIFIED","result":{"exit_code":0}});terminal(&c,&r.id,&v).unwrap();assert_eq!(status_receipt(&c,&r.id).unwrap(),v);let _held=lock(&t.0).unwrap();assert_eq!(status_receipt(&status_db(&t.0).unwrap(),&r.id).unwrap(),v);drop(_held);drop(c);let mut c=database(&t.0,false).unwrap();assert_eq!(claim(&mut c,&g(),&d,&r,&raw,122).unwrap(),Some(v));c.execute("UPDATE policy SET revoked=1",[]).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,123).is_err());}
 #[test] fn signed_request_envelope_identity_is_bound(){let r=r();let raw=serde_json::to_string(&r).unwrap();let env=serde_json::json!({"transport":"v3","transport_request_id":r.id,"request_json":raw,"signature_base64":STANDARD.encode([0u8;64])});assert!(transport_envelope(&serde_json::to_vec(&env).unwrap(),&r.id).is_ok());assert!(transport_envelope(&serde_json::to_vec(&env).unwrap(),"different-id").is_err());}
 #[test] fn fastpath_transaction_preserves_real_host_siblings_and_refuses_replay(){
  let tmp=temp();let c=tmp.0.join("candidate");let live=tmp.0.join("live");mkdir(&c).unwrap();mkdir(&live).unwrap();
  put(&live.join("tv_mcp.py"),b"old host").unwrap();put(&live.join("http.token"),b"test-only-token").unwrap();mkdir(&live.join("venv")).unwrap();
  let mut files=serde_json::Map::new();
  for name in FASTPATH_FILES{let bytes=name.as_bytes();put(&c.join(name),bytes).unwrap();files.insert(name.to_string(),serde_json::Value::String(hash(bytes)));}
  let rev="b".repeat(40);let predecessor=hash(b"old host");
  let raw_manifest=serde_json::to_vec(&serde_json::json!({"format":"ECLIPSE_FASTPATH_V3_CANDIDATE","activation":"OWNER_APPROVAL_REQUIRED","runtime_exposure":"LOOPBACK_BEARER_ONLY","source_commit":rev,"source_host_sha256":predecessor,"files":files})).unwrap();
  put(&c.join("manifest.json"),&raw_manifest).unwrap();let manifest=hash(&raw_manifest);
  let mut req=r();req.action=Action::FastpathV3Release{revision:rev.clone(),manifest_sha256:manifest.clone(),predecessor_sha256:predecessor.clone()};
  let raw=serde_json::to_vec(&req).unwrap();
  let before=fastpath_plan(&c,&live,&rev,&manifest,&predecessor).unwrap();
  let second=fastpath_plan(&c,&live,&rev,&manifest,&predecessor).unwrap();assert!(fastpath_plan_equal(&before,&second));
  let v=fastpath_publish(&live,&rev,&req,&raw,&[7u8;64],before).unwrap();
  assert_eq!(v["service_activation"],"PENDING_RELOAD");
  assert_eq!(read(&live.join("tv_mcp.py"),100,true).unwrap(),b"tv_mcp.py");
  assert_eq!(read(&live.join("http.token"),100,true).unwrap(),b"test-only-token");
  assert!(live.join("venv").is_dir());
  assert_eq!(read(&live.join("fastpath-v3-releases").join(&rev).join("predecessor.py"),100,true).unwrap(),b"old host");
  assert!(fastpath_publish(&live,&rev,&req,&raw,&[7u8;64],second).is_err());
 }
 #[test] fn fastpath_full_candidate_digest_verified_before_review(){
  let tmp=temp();let c=tmp.0.join("candidate");let live=tmp.0.join("live");mkdir(&c).unwrap();mkdir(&live).unwrap();
  let predecessor=hash(b"old");put(&live.join("tv_mcp.py"),b"old").unwrap();
  let rev="b".repeat(40);let mut files=serde_json::Map::new();
  for name in FASTPATH_FILES{put(&c.join(name),name.as_bytes()).unwrap();files.insert(name.to_string(),serde_json::Value::String(hash(name.as_bytes())));}
  let m=serde_json::to_vec(&serde_json::json!({"format":"ECLIPSE_FASTPATH_V3_CANDIDATE","activation":"OWNER_APPROVAL_REQUIRED","runtime_exposure":"LOOPBACK_BEARER_ONLY","source_commit":rev,"source_host_sha256":predecessor,"files":files})).unwrap();
  put(&c.join("manifest.json"),&m).unwrap();assert!(fastpath_plan(&c,&live,&rev,&hash(&m),&predecessor).is_ok());
  fs::write(c.join("catalog.py"),b"changed").unwrap();
  assert!(fastpath_plan(&c,&live,&rev,&hash(&m),&predecessor).is_err());
  assert_eq!(read(&live.join("tv_mcp.py"),100,true).unwrap(),b"old");
 }
 #[test] fn fastpath_scope_requires_specific_grant_and_exact_hashes(){
  let mut r=r();r.action=Action::FastpathV3Release{revision:"a".repeat(40),manifest_sha256:"b".repeat(64),predecessor_sha256:"c".repeat(64)};
  assert!(request_check(&r,&g(),&"d".repeat(64),120).is_err());
  let mut g=g();g.fastpath_v3_release=true;
  assert!(request_check(&r,&g,&"d".repeat(64),120).is_ok());
  r.action=Action::FastpathV3Release{revision:"a".repeat(40),manifest_sha256:"b".repeat(64),predecessor_sha256:"short".into()};
  assert!(request_check(&r,&g,&"d".repeat(64),120).is_err());
  assert!(serde_json::from_str::<Action>(r#"{"type":"fastpath_v3_release","revision":"bad"}"#).is_err());
 }
 #[test] fn native_release_scope_and_shell_denied(){let mut r=r();r.action=Action::El30Release{revision:"a".repeat(40),manifest_sha256:"b".repeat(64),helper_sha256:"c".repeat(64)};assert!(request_check(&r,&g(),&"d".repeat(64),120).is_ok());let mut g=g();g.el30_release=false;assert!(request_check(&r,&g,&"d".repeat(64),120).is_err());assert!(serde_json::from_str::<Action>(r#"{"type":"shell","command":"id"}"#).is_err());}
 #[test] fn receipt_rename_is_no_clobber_and_terminal_recovery_is_exact(){
   let t=temp();let out=t.0.join("outbox");mkdir(&out).unwrap();
   let src=out.join(".first");let dest=out.join("fixed");put(&src,b"first").unwrap();put(&dest,b"existing").unwrap();
   assert!(rename_noreplace(&src,&dest).is_err());assert_eq!(fs::read(&dest).unwrap(),b"existing");assert_eq!(fs::read(&src).unwrap(),b"first");
   let id="native-unit-01";let sha="a".repeat(64);let grant="b".repeat(64);
   let v=serde_json::json!({"id":id,"state":"VERIFIED","request_sha256":sha,"grant_sha256":grant,"replayed":false});
   publish_receipt(&out,id,&v,true).unwrap();publish_receipt(&out,id,&v,true).unwrap();
   let mut changed=v.clone();changed["request_sha256"]=serde_json::json!("c".repeat(64));assert!(publish_receipt(&out,id,&changed,true).is_err());
   assert_eq!(serde_json::from_slice::<serde_json::Value>(&fs::read(out.join(format!("{id}.json"))).unwrap()).unwrap(),v);
 }
 #[test] fn expired_or_missing_inbox_receipt_recovers_from_durable_row_without_replay(){
   let t=temp();mkdir(&t.0.join("inbox")).unwrap();mkdir(&t.0.join("outbox")).unwrap();
   let mut c=database(&t.0,true).unwrap();let grant="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,100,0)",[&grant]).unwrap();
   let r=r();let raw=serde_json::to_vec(&r).unwrap();assert!(claim(&mut c,&g(),&grant,&r,&raw,120).unwrap().is_none());
   let v=serde_json::json!({"id":r.id,"state":"VERIFIED","request_sha256":hash(&raw),"grant_sha256":grant,"result":{"no_install_needed":true},"replayed":false});
   terminal(&c,&r.id,&v).unwrap();assert_eq!(recover_exact(&c,&r,&raw).unwrap(),Some(v.clone()));
   assert!(recover_exact(&c,&r,b"changed").is_err());
   let mut d=Deferred::new();assert_eq!(recover_delivery(&t.0,&c,&mut d).unwrap(),1);
   let p=t.0.join("outbox").join(format!("{}.json",r.id));assert_eq!(serde_json::from_slice::<serde_json::Value>(&fs::read(&p).unwrap()).unwrap(),v);
   assert_eq!(recover_delivery(&t.0,&c,&mut d).unwrap(),0);fs::remove_file(p).unwrap();assert_eq!(recover_delivery(&t.0,&c,&mut d).unwrap(),0);
   assert_eq!(status_receipt(&c,&r.id).unwrap(),v);
 }
 #[test] fn pending_owner_receipt_only_replaced_by_exact_terminal_proof(){
   let t=temp();let out=t.0.join("outbox");mkdir(&out).unwrap();let id="native-unit-01";
   let mut v=serde_json::json!({"id":id,"state":"OWNER_NATIVE_RELEASE_REVIEW_REQUIRED","request_sha256":"a".repeat(64),"grant_sha256":"b".repeat(64),"replayed":false});
   publish_receipt(&out,id,&v,false).unwrap();v["state"]=serde_json::json!("VERIFIED");assert!(publish_receipt(&out,id,&v,false).is_err());
   publish_receipt(&out,id,&v,true).unwrap();assert_eq!(serde_json::from_slice::<serde_json::Value>(&fs::read(out.join(format!("{id}.json"))).unwrap()).unwrap(),v);
 }
 #[test] fn recovery_publication_failure_retains_row_and_defers_instead_of_crashing(){
   let t=temp();mkdir(&t.0.join("inbox")).unwrap();mkdir(&t.0.join("outbox")).unwrap();
   let mut c=database(&t.0,true).unwrap();let grant="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,100,0)",[&grant]).unwrap();let r=r();let raw=serde_json::to_vec(&r).unwrap();
   claim(&mut c,&g(),&grant,&r,&raw,120).unwrap();let v=serde_json::json!({"id":r.id,"state":"VERIFIED","request_sha256":hash(&raw),"grant_sha256":grant,"replayed":false});
   terminal(&c,&r.id,&v).unwrap();let path=t.0.join("outbox").join(format!("{}.json",r.id));put(&path,b"invalid conflict").unwrap();
   let mut d=Deferred::new();assert_eq!(recover_delivery(&t.0,&c,&mut d).unwrap(),0);assert!(d.contains_key(&r.id));assert_eq!(status_receipt(&c,&r.id).unwrap(),v);assert_eq!(fs::read(&path).unwrap(),b"invalid conflict");
   fs::remove_file(&path).unwrap();d.clear();assert_eq!(recover_delivery(&t.0,&c,&mut d).unwrap(),1);
 }
 #[test] fn runner_successor_preserves_exact_backup_and_denies_wrong_hash(){
   let t=temp();let current=t.0.join("runner");put(&current,b"old").unwrap();let backups=t.0.join("backups");mkdir(&backups).unwrap();
   assert!(replace_runner_file(&current,&backups,&hash(b"wrong"),b"new",&hash(b"new")).is_err());
   replace_runner_file(&current,&backups,&hash(b"old"),b"new",&hash(b"new")).unwrap();
   assert_eq!(fs::read(&current).unwrap(),b"new");assert_eq!(fs::read(backups.join(hash(b"old"))).unwrap(),b"old");
   replace_runner_file(&current,&backups,&hash(b"new"),b"old",&hash(b"old")).unwrap();assert_eq!(fs::read(&current).unwrap(),b"old");assert_eq!(fs::read(backups.join(hash(b"new"))).unwrap(),b"new");
 }

 #[test] fn unified_project_policy_requires_distinct_attestor_and_exact_scope(){
  let mut g=g();g.fastpath_v3_release=true;
  let mut der=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];der.extend([8u8;32]);
  let pin=format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(der));
  let mut p=UnifiedPolicy{version:1,project:"fixture-tv".into(),adapter:ReleaseAdapter::FastpathV3Original,repository:"fixture/example".into(),source_ref:"refs/heads/release".into(),workflow_path:".github/workflows/test.yml".into(),workflow_sha256:"a".repeat(64),attestor_public_key_pem:pin,grant_sha256:"d".repeat(64),initial_predecessor_sha256:"c".repeat(64),issued_at:100,expires_at:190,max_releases:2,target_identity_sha256:None};
  assert!(unified_policy_check(&p,&g,&"d".repeat(64),120).is_ok());
  p.attestor_public_key_pem=g.public_key_pem.clone();assert!(unified_policy_check(&p,&g,&"d".repeat(64),120).is_err());
  p.adapter=ReleaseAdapter::AppsScript;assert!(unified_policy_check(&p,&g,&"d".repeat(64),120).is_err());
 }
 fn fixture_unified(g:&Grant)->(UnifiedPolicy,Request){
  let mut der=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];der.extend([8u8;32]);
  let pin=format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(der));
  let p=UnifiedPolicy{version:1,project:"fixture-tv".into(),adapter:ReleaseAdapter::FastpathV3Original,repository:"fixture/example".into(),source_ref:"refs/heads/release".into(),workflow_path:".github/workflows/test.yml".into(),workflow_sha256:"a".repeat(64),attestor_public_key_pem:pin,grant_sha256:"d".repeat(64),initial_predecessor_sha256:"c".repeat(64),issued_at:100,expires_at:190,max_releases:2,target_identity_sha256:None};
  assert!(unified_policy_check(&p,g,&"d".repeat(64),120).is_ok());
  let mut req=r();req.action=Action::FastpathV3Release{revision:"b".repeat(40),manifest_sha256:"e".repeat(64),predecessor_sha256:"c".repeat(64)};
  let body=StandingBody{version:1,policy_sha256:hash(&serde_json::to_vec(&p).unwrap()),project:p.project.clone(),sequence:1,request_id:req.id.clone(),grant_sha256:req.grant_sha256.clone(),adapter:p.adapter.clone(),repository:p.repository.clone(),source_ref:p.source_ref.clone(),source_sha:"b".repeat(40),workflow_path:p.workflow_path.clone(),workflow_sha256:p.workflow_sha256.clone(),run_id:11,run_attempt:1,conclusion:"success".into(),ci_receipt_sha256:"f".repeat(64),manifest_sha256:"e".repeat(64),predecessor_sha256:"c".repeat(64),issued_at:110,expires_at:140};
  req.standing_release=Some(StandingEvidence{body,signature_base64:STANDARD.encode([1u8;64])});(p,req)
 }
 fn install_fixture_policy(c:&Connection,p:&UnifiedPolicy){c.execute_batch(UNIFIED_SCHEMA).unwrap();let body=serde_json::to_vec(p).unwrap();c.execute("INSERT INTO unified_release_policies VALUES(?1,?2,?3,1,?4,NULL,0)",params![p.project,hash(&body),String::from_utf8(body).unwrap(),p.initial_predecessor_sha256]).unwrap();}
 #[test] fn unified_exact_provenance_and_no_enrollment_fail_closed(){
  let t=temp();let mut c=database(&t.0,true).unwrap();let mut g=g();g.fastpath_v3_release=true;
  c.execute("INSERT INTO policy VALUES(?1,100,0)",["d".repeat(64)]).unwrap();let(p,mut req)=fixture_unified(&g);
  assert!(unified_policy_for_request(&c,&g,&req,120).is_err());
  install_fixture_policy(&c,&p);assert!(unified_policy_for_request(&c,&g,&req,120).is_ok());
  req.standing_release.as_mut().unwrap().body.repository="other/repo".into();
  let raw=serde_json::to_vec(&req).unwrap();assert!(claim(&mut c,&g,&req.grant_sha256,&req,&raw,120).is_err());
  assert_eq!(c.query_row("SELECT count(*) FROM requests",[],|x|x.get::<_,u32>(0)).unwrap(),0);
 }
 #[test] fn unified_atomic_sequence_verified_head_and_uncertain_fail_closed(){
  let t=temp();let mut c=database(&t.0,true).unwrap();let mut g=g();g.fastpath_v3_release=true;
  c.execute("INSERT INTO policy VALUES(?1,100,0)",["d".repeat(64)]).unwrap();let(p,req)=fixture_unified(&g);install_fixture_policy(&c,&p);
  let raw=serde_json::to_vec(&req).unwrap();assert!(claim(&mut c,&g,&req.grant_sha256,&req,&raw,120).unwrap().is_none());
  let ph=req.standing_release.as_ref().unwrap().body.policy_sha256.clone();
  // Fixture exercises only atomic durable state; no native activation or owner proof.
  assert!(unified_policy_for_request(&c,&g,&req,120).is_err());
  let wrong=serde_json::json!({"state":"VERIFIED","result":{"verified":"signed_standing_native_entrypoint_installed","standing_policy_sha256":ph,"standing_sequence":1,"manifest_sha256":"e".repeat(64),"predecessor_sha256":"c".repeat(64),"host_sha256":"bad"}});
  assert!(terminal(&c,&req.id,&wrong).is_err());assert_eq!(ledger_record(&c,&req.id).unwrap().unwrap().2,"RUNNING");
  let ok=serde_json::json!({"state":"VERIFIED","result":{"verified":"signed_standing_native_entrypoint_installed","standing_policy_sha256":ph,"standing_sequence":1,"manifest_sha256":"e".repeat(64),"predecessor_sha256":"c".repeat(64),"host_sha256":"9".repeat(64)}});
  terminal(&c,&req.id,&ok).unwrap();
  let(_,_,seq,head,pending,_)=unified_policy_row(&c,&p.project).unwrap();assert_eq!(seq,2);assert_eq!(head,"9".repeat(64));assert!(pending.is_none());
  let mut next=req.clone();next.id="native-unit-02".into();next.action=Action::FastpathV3Release{revision:"6".repeat(40),manifest_sha256:"7".repeat(64),predecessor_sha256:head.clone()};
  let body=&mut next.standing_release.as_mut().unwrap().body;body.request_id=next.id.clone();body.sequence=2;body.source_sha="6".repeat(40);body.manifest_sha256="7".repeat(64);body.predecessor_sha256=head;
  let raw=serde_json::to_vec(&next).unwrap();assert!(claim(&mut c,&g,&next.grant_sha256,&next,&raw,121).unwrap().is_none());
  terminal(&c,&next.id,&serde_json::json!({"state":"UNCERTAIN"})).unwrap();assert!(unified_policy_row(&c,&p.project).unwrap().4.is_some());
  assert!(unified_policy_for_request(&c,&g,&next,122).is_err());
 }
 #[test] fn unified_domain_separated_real_attestor_signature(){
  let t=temp();let openssl=Path::new("/usr/bin/openssl");let key=t.0.join("key.pem");let pubkey=t.0.join("pub.pem");let msg=t.0.join("msg");let sig=t.0.join("sig");let mut g=g();g.fastpath_v3_release=true;
  let (mut p,mut r)=fixture_unified(&g);
  assert!(Command::new(openssl).args(["genpkey","-algorithm","ED25519","-out"]).arg(&key).status().unwrap().success());
  assert!(Command::new(openssl).args(["pkey","-in"]).arg(&key).args(["-pubout","-out"]).arg(&pubkey).status().unwrap().success());
  p.attestor_public_key_pem=fs::read_to_string(&pubkey).unwrap();assert!(unified_policy_check(&p,&g,&r.grant_sha256,120).is_ok());
  r.standing_release.as_mut().unwrap().body.policy_sha256=hash(&serde_json::to_vec(&p).unwrap());
  let b=&r.standing_release.as_ref().unwrap().body;let exact=unified_signed_bytes(b).unwrap();put(&msg,&exact).unwrap();
  assert!(Command::new(openssl).args(["pkeyutl","-sign","-rawin","-inkey"]).arg(&key).arg("-in").arg(&msg).arg("-out").arg(&sig).status().unwrap().success());
  let signature=fs::read(sig).unwrap();let mut attestor=g.clone();attestor.public_key_pem=p.attestor_public_key_pem;
  assert!(verify_with_exe(&t.0,openssl,&attestor,&exact,&signature).is_ok());
  let mut tampered=b.clone();tampered.run_id+=1;assert!(verify_with_exe(&t.0,openssl,&attestor,&unified_signed_bytes(&tampered).unwrap(),&signature).is_err());
 }
 #[test] fn actual_ed25519_signature_and_tamper_refusal(){
   let t=temp();let openssl=Path::new("/usr/bin/openssl");let private=t.0.join("private.pem");let public=t.0.join("public.pem");let msg=t.0.join("message");let sig=t.0.join("signature");
   assert!(Command::new(openssl).args(["genpkey","-algorithm","ED25519","-out"]).arg(&private).status().unwrap().success());
   assert!(Command::new(openssl).args(["pkey","-in"]).arg(&private).args(["-pubout","-out"]).arg(&public).status().unwrap().success());
   put(&msg,b"exact signed request").unwrap();assert!(Command::new(openssl).args(["pkeyutl","-sign","-rawin","-inkey"]).arg(&private).arg("-in").arg(&msg).arg("-out").arg(&sig).status().unwrap().success());
   let mut g=g();g.public_key_pem=fs::read_to_string(public).unwrap();let signature=fs::read(sig).unwrap();
   verify_with_exe(&t.0,openssl,&g,b"exact signed request",&signature).expect("valid Ed25519 signature");
   assert!(verify_with_exe(&t.0,openssl,&g,b"changed signed request",&signature).is_err());
 }
 #[test] fn revoked_clock_and_capacity_fail_closed(){let t=temp();let mut c=database(&t.0,true).unwrap();let d="d".repeat(64);c.execute("INSERT INTO policy VALUES(?1,125,0)",[&d]).unwrap();let r=r();let raw=serde_json::to_vec(&r).unwrap();assert!(claim(&mut c,&g(),&d,&r,&raw,120).is_err());}
 #[test] fn vu3_separate_scope_exact_target_and_no_legacy_overwrite(){
  let t=temp();let live=t.0.join("new");let original=t.0.join("old");let candidate=t.0.join("candidate");mkdir(&live).unwrap();mkdir(&original).unwrap();mkdir(&candidate).unwrap();
  for (name,b) in [("client.pem",b"new-cert".as_slice()),("client.key",b"new-key".as_slice()),("pair.state",b"CONNECTED".as_slice()),("python.path",b"/reviewed/python".as_slice()),("tvctl.py",b"HOST='new'\nTV_SERIAL='new:5555'\n".as_slice())]{put(&live.join(name),b).unwrap();}
  put(&original.join("client.pem"),b"old-cert").unwrap();put(&original.join("client.key"),b"old-key").unwrap();
  let target=vu3_identity(&live,&original).unwrap();let old=read(&live.join("tvctl.py"),LIMIT,true).unwrap();let pred=hash(&old);
  let source=b"HOST='new'\nTV_SERIAL='new:5555'\n# candidate\n";put(&candidate.join("tvctl.py"),source).unwrap();
  let rev="a".repeat(40);let raw=serde_json::to_vec(&serde_json::json!({"format":VU3_FORMAT,"target":"VU3","target_identity_sha256":target,"source_commit":rev,"predecessor_sha256":pred,"activation":"VERSIONED_CONTROLLER_ONLY","files":{"tvctl.py":hash(source)}})).unwrap();put(&candidate.join("manifest.json"),&raw).unwrap();
  let p=UnifiedPolicy{version:1,project:"vu3-new".into(),adapter:ReleaseAdapter::Vu3Controller,repository:"fixture/private".into(),source_ref:"refs/heads/release".into(),workflow_path:".github/workflows/test.yml".into(),workflow_sha256:"a".repeat(64),attestor_public_key_pem:key(),grant_sha256:"d".repeat(64),initial_predecessor_sha256:pred.clone(),issued_at:100,expires_at:190,max_releases:2,target_identity_sha256:Some(target)};
  let plan=vu3_plan(&candidate,&live,&original,&rev,&hash(&raw),&pred,&p).unwrap();
  assert!(!plan.had_active);assert_eq!(plan.predecessor,old);assert!(!live.join(VU3_ACTIVE).exists());assert_eq!(read(&live.join("tvctl.py"),LIMIT,true).unwrap(),old);
  let mut wrong=p.clone();wrong.target_identity_sha256=Some("f".repeat(64));assert!(vu3_plan(&candidate,&live,&original,&rev,&hash(&raw),&pred,&wrong).is_err());
  let mut naked=r();naked.action=Action::Vu3Release{revision:rev,manifest_sha256:hash(&raw),predecessor_sha256:pred};assert!(request_check(&naked,&g(),&"d".repeat(64),120).is_err());
 }

 #[test] fn delegated_enrollment_exact_owner_scope_and_distinct_attestors(){
  fn k(n:u8)->String{let mut d=vec![0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];d.extend([n;32]);format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",STANDARD.encode(d))}
  let g=g();let digest="d".repeat(64);let d=EnrollmentDelegation{version:1,grant_sha256:digest.clone(),repository_owner:"fixture".into(),adapters:vec![ReleaseAdapter::Vu3Controller],registry_attestor_public_key_pem:k(8),issued_at:100,expires_at:190,max_registrations:4,max_releases_per_project:2};
  let p=UnifiedPolicy{version:1,project:"vu3-new".into(),adapter:ReleaseAdapter::Vu3Controller,repository:"fixture/owned".into(),source_ref:"refs/heads/release".into(),workflow_path:".github/workflows/test.yml".into(),workflow_sha256:"a".repeat(64),attestor_public_key_pem:k(9),grant_sha256:digest.clone(),initial_predecessor_sha256:"c".repeat(64),issued_at:110,expires_at:180,max_releases:2,target_identity_sha256:Some("f".repeat(64))};
  let r=r();let dh=hash(&serde_json::to_vec(&d).unwrap());
  let b=EnrollmentBody{version:1,delegation_sha256:dh.clone(),request_id:r.id.clone(),policy:p,source_sha:"a".repeat(40),run_id:1,run_attempt:1,conclusion:"success".into(),ci_receipt_sha256:"b".repeat(64),issued_at:110,expires_at:130};
  assert!(enrollment_body_check(&b,&d,&dh,&g,&digest,&r,120).is_ok());
  for altered in [ {let mut x=b.clone();x.policy.repository="another/owned".into();x}, {let mut x=b.clone();x.policy.attestor_public_key_pem=k(8);x}, {let mut x=b.clone();x.policy.project="other".into();x}, {let mut x=b.clone();x.policy.max_releases=3;x}, {let mut x=b.clone();x.conclusion="failure".into();x}]{
   assert!(enrollment_body_check(&altered,&d,&dh,&g,&digest,&r,120).is_err());
  }
  assert!(enrollment_body_check(&b,&d,&dh,&g,&digest,&r,131).is_err());
 }

 #[test]fn dual_tv_second_exact_relation_only(){
  assert_eq!(dual_tv_release_sha(&"a".repeat(40),DUAL_TV_ORIGINAL_SHA).unwrap(),DUAL_TV_LISTENER_SHA);
  assert_eq!(dual_tv_release_sha(DUAL_TV_SECOND_SOURCE,DUAL_TV_LISTENER_SHA).unwrap(),DUAL_TV_SECOND_SHA);
  assert!(dual_tv_release_sha(&"a".repeat(40),DUAL_TV_LISTENER_SHA).is_err());
  assert!(dual_tv_release_sha(DUAL_TV_SECOND_SOURCE,DUAL_TV_SECOND_SHA).is_err());
 }
 #[test]fn dual_tv_second_review_preserves_exact_exhausted_policy(){
  let old=UnifiedPolicy{version:1,project:"dual-tv-gateway".into(),adapter:ReleaseAdapter::DualTvGateway,repository:"rmtaa0916/eclipse-transport".into(),source_ref:"refs/heads/development/realtime-vu3-browser".into(),workflow_path:".github/workflows/vu3-browser-targeted.yml".into(),workflow_sha256:"a".repeat(64),attestor_public_key_pem:"fixture-public".into(),grant_sha256:"d".repeat(64),initial_predecessor_sha256:DUAL_TV_ORIGINAL_SHA.into(),issued_at:100,expires_at:190,max_releases:1,target_identity_sha256:Some("f".repeat(64))};
  let mut p=old.clone();p.initial_predecessor_sha256=DUAL_TV_LISTENER_SHA.into();p.max_releases=2;p.issued_at=120;
  assert!(dual_tv_second_policy(&old,&p,DUAL_TV_LISTENER_SHA,2,false,0,120));
  assert!(!dual_tv_second_policy(&old,&p,DUAL_TV_LISTENER_SHA,1,false,0,120));
  assert!(!dual_tv_second_policy(&old,&p,DUAL_TV_LISTENER_SHA,2,true,0,120));
  assert!(!dual_tv_second_policy(&old,&p,DUAL_TV_LISTENER_SHA,2,false,1,120));
  for f in 0..7{let mut x=p.clone();match f{0=>x.expires_at=191,1=>x.grant_sha256="e".repeat(64),2=>x.attestor_public_key_pem="other".into(),3=>x.target_identity_sha256=None,4=>x.workflow_sha256="b".repeat(64),5=>x.source_ref="refs/heads/main".into(),_=>x.max_releases=3}
   assert!(!dual_tv_second_policy(&old,&x,DUAL_TV_LISTENER_SHA,2,false,0,120));}
 }

 #[test] fn combined_exact_replace_and_partial_recovery_fixture(){
  let t=temp();let listener=t.0.join("listener");let vu3=t.0.join("vu3");let bf1=t.0.join("bf1");
  put(&listener,b"old listener").unwrap();put(&vu3,b"old vu3").unwrap();put(&bf1,b"bf1 unchanged").unwrap();
  dual_tv_replace_exact(&vu3,b"old vu3",b"new vu3").unwrap();
  assert!(dual_tv_replace_exact(&listener,b"unexpected",b"new listener").is_err());
  assert_eq!(read(&listener,LIMIT,false).unwrap(),b"old listener");
  assert_eq!(read(&vu3,LIMIT,false).unwrap(),b"new vu3");
  assert!(dual_tv_replace_exact(&vu3,b"old vu3",b"new vu3").is_err());
  dual_tv_replace_exact(&vu3,b"new vu3",b"old vu3").unwrap();
  assert_eq!(read(&vu3,LIMIT,false).unwrap(),b"old vu3");
  dual_tv_replace_exact(&vu3,b"old vu3",b"new vu3").unwrap();
  dual_tv_replace_exact(&listener,b"old listener",b"new listener").unwrap();
  dual_tv_replace_exact(&listener,b"new listener",b"old listener").unwrap();
  dual_tv_replace_exact(&vu3,b"new vu3",b"old vu3").unwrap();
  assert_eq!(read(&bf1,LIMIT,false).unwrap(),b"bf1 unchanged");
 }
 #[test] fn combined_policy_identity_is_artifact_bound(){
  let mut grant=g();grant.fastpath_v3_release=true;let(p,_)=fixture_unified(&grant);assert!(!dual_tv_combined_policy(&p));
  let mut p=p;p.adapter=ReleaseAdapter::DualTvGateway;p.project="dual-tv-gateway".into();p.max_releases=2;p.initial_predecessor_sha256=DUAL_TV_LISTENER_SHA.into();p.target_identity_sha256=Some(dual_tv_combined_identity());
  assert!(dual_tv_combined_policy(&p));p.target_identity_sha256=Some("a".repeat(64));assert!(!dual_tv_combined_policy(&p));
 }

}
fn main(){if let Err(err)=run(){eprintln!("NATIVE_RELEASE_STOPPED: {err}");std::process::exit(1)}}

#[cfg(test)]
mod hybrid_scope_tests { use super::*; #[test] fn action_is_distinct(){let a:Action=serde_json::from_str(r#"{"type":"hybrid_wake_release","revision":"a","manifest_sha256":"b","helper_sha256":"c","predecessor_sha256":"d"}"#).unwrap();assert!(matches!(a,Action::HybridWakeRelease{..}));}
}

