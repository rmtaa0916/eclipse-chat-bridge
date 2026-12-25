//! Owner-local encrypted transport enrollment and exact manual review only.
//! Never executes, writes Docs, or changes existing root/standing/recipe rights.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{https_ingress::{self,Ingress},production_review::{ApprovalQueue,LocalReviewRoutes,RootPolicy,confirm_local_tty_batch},installed_recipes::RegisteredRegistry,protocol::{self,Protocol},tunnel_discovery_state};
 use std::{io::{self,IsTerminal,Write},path::{Path,PathBuf},fs::OpenOptions,os::unix::fs::OpenOptionsExt};
 let a:Vec<String>=std::env::args().skip(1).collect();
 if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err("Owner local terminal required. No action approved.".into())}
 if a.first().is_some_and(|s|s=="enroll"){
  if !(a.len()==9||a.len()==11){return Err("enroll INGRESS_ROOT ROUTES ROOT_POLICY PRIOR_PUBLIC_SETUP NEW_PUBLIC_SETUP DURATION_HOURS PROVIDER CLIENT_PUBLIC_HEX [PROVIDER CLIENT_PUBLIC_HEX]".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress refused")?;
  let prior:serde_json::Value=serde_json::from_slice(&tunnel_discovery_state::read_private(Path::new(&a[4]),32*1024).map_err(|_|"Existing public setup refused")?).map_err(|_|"Existing setup invalid")?;
  let server=https_ingress::public_key(&ingress.server_key().map_err(|_|"Local server pin refused")?);
  let owner=prior["discovery_owner_public_key"].as_str().ok_or("Existing discovery pin missing")?;
  eclipse_bridge_rust_experiment::tunnel_discovery::bytes::<32>(owner).map_err(|_|"Existing discovery pin refused")?;
  if prior["server_public_key"].as_str()!=Some(server.as_str()){return Err("Existing public descriptor belongs to a different ingress".into())}
  let output=Path::new(&a[5]);tunnel_discovery_state::private_dir(output.parent().ok_or("Private output parent missing")?).map_err(|_|"Private output parent refused")?;
  if output.exists(){return Err("Output already exists; choose a new private filename".into())}
  let duration=a[6].parse::<u64>().map_err(|_|"Owner transport duration refused")?;
  let clients=a[7..].chunks_exact(2).map(|v|(v[0].clone(),v[1].clone())).collect::<Vec<_>>();
  let mut setup=ingress.enroll_parity(&clients,duration).map_err(|e|format!("Encrypted transport enrollment refused: {e:?}"))?;
  setup["discovery_owner_public_key"]=serde_json::json!(owner);
  let raw=serde_json::to_vec(&setup).map_err(|_|"Public transport setup encoding refused")?;
  let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(output).map_err(|_|"Public setup output refused")?;
  f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|"Public setup output refused")?;
  // Public pins and scope only. Never copy private keys, requests or receipts.
  let report=format!("HTTPS_ENCRYPTED_SCOPE_ENROLLED\n{}\nNo request approved or executed.\n",String::from_utf8(raw).map_err(|_|"Public output refused")?);
  print!("{report}");
  let helper=PathBuf::from("/data/data/com.termux/files/usr/bin/termux-clipboard-set");
  if helper.is_file(){use std::{process::{Command,Stdio},time::{Instant,Duration}};if let Ok(mut c)=Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn(){if let Some(mut p)=c.stdin.take(){let _=p.write_all(report.as_bytes());}let deadline=Instant::now()+Duration::from_secs(2);loop{match c.try_wait(){Ok(Some(_))=>break,Ok(None)if Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(30)),_=>{let _=c.kill();let _=c.wait();break}}}}}
  return Ok(())
 }
 if a.first().is_some_and(|s|s=="review"){
  if !(8..=15).contains(&a.len()){return Err("review INGRESS_ROOT ROUTES ROOT_POLICY REVIEW_QUEUE PROFILE_PARENT PROVIDER REQUEST_ID... (1–8)".into())}
  // Provider and ID are selected locally. All root/profile scope originates
  // from a freshly authenticated exact proposal and is shown for owner review.
  if a.len()<8{return Err("At least one exact request ID required".into())}
  let provider=match a[6].as_str(){"chatgpt"=>Protocol::Chatgpt,"gemini"=>Protocol::Gemini,_=>return Err("Unknown provider".into())};
  let ids=&a[7..];if ids.len()>8||ids.iter().any(|v|!protocol::valid_id(v))||ids.iter().collect::<std::collections::BTreeSet<_>>().len()!=ids.len(){return Err("Choose 1–8 unique exact IDs".into())}
  let routes=LocalReviewRoutes::load_private(Path::new(&a[2])).map_err(|_|"Routes refused")?;
  let policy=RootPolicy::load_private(Path::new(&a[3])).map_err(|_|"Root policy refused")?;
  let ingress=Ingress::open(Path::new(&a[1]),&routes,&policy).map_err(|_|"Ingress refused")?;
  let registry_path=Path::new(&a[5]).join("registered-recipes.json");
  let registry=RegisteredRegistry::load(&registry_path,&routes,&policy).ok();
  let mut proposals=vec![];for id in ids{proposals.push(ingress.parity_lookup(registry.as_ref(),provider,id).map_err(|_|"Signed proposal missing, expired or refused; request same-ID refresh before review")?);}
  let q=ApprovalQueue::open(Path::new(&a[4]),&routes,&policy).map_err(|_|"Review queue temporarily unavailable")?;
  let mut batches=vec![];let mut candidates=vec![];
  for p in &proposals{
   let root=p.root_alias().map_err(|_|"Root scope refused")?;let profile=p.profile_digest().map_err(|_|"Profile scope refused")?;
   let batch=q.prepare_direct_review(p.request(),&root,profile.as_deref(),registry.as_ref()).map_err(|_|"Exact existing root/profile/recipe review refused")?;
   candidates.extend_from_slice(batch.candidates());batches.push(batch);
  }
  drop(q);
  let confirmations=confirm_local_tty_batch(&candidates).map_err(|_|"Owner cancelled or review expired. No approvals saved.")?;
  let registry=RegisteredRegistry::load(&registry_path,&routes,&policy).ok();
  for p in &proposals{
   let latest=ingress.parity_lookup(registry.as_ref(),provider,&p.request().id).map_err(|_|"Proposal expired or revoked; refresh the SAME ID and review again. No approvals saved.")?;
   if latest.binding()!=p.binding()||latest.request()!=p.request(){return Err("Exact proposal scope changed. No approvals saved.".into())}
  }
  let mut queue=ApprovalQueue::open(Path::new(&a[4]),&routes,&policy).map_err(|_|"Queue unavailable; no approval saved")?;
  let mut count=0;
  for(c,approval)in candidates.iter().zip(confirmations){queue.approve_local(c,approval).map_err(|e|format!("{count} exact approvals saved; remaining refused: {e:?}"))?;count+=1;}
  drop(batches);println!("{count} exact local approvals saved. No action executed by this command.");return Ok(())
 }
 Err("enroll or review; owner-local only".into())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux owner-local terminal only".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
