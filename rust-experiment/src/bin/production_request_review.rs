//! Owner-operated exact remote request selection and local review only.
//! Read-only GET from one configured provider, no Docs writes or execution.
#[cfg(target_os="linux")]
fn run()->Result<(),String>{
 use eclipse_bridge_rust_experiment::{auth::{AuthProvider,GoogleRefresh},production_docs_read::ProductionReadSession,production_review::{ApprovalQueue,LocalReviewRoutes,RootPolicy,confirm_local_tty_batch},protocol::{self,Protocol}};
 use std::{env,io::IsTerminal,path::Path};
 let a:Vec<_>=env::args().skip(1).collect();
 if a.as_slice()==["--help"]{println!("Usage: production_request_review QUEUE ROUTES ROOT_POLICY AUTH_ROOT chatgpt|gemini ROOT_ALIAS PROFILE_DIGEST|- REQUEST_ID...\nSelect 1–8 exact pending request IDs; use '-' for read/list only. For scripts specify an already reviewed profile. The local terminal will show everything for one batch approval. No execution or document writes.");return Ok(())}
 if !(8..=15).contains(&a.len()){return Err("Use --help. Explicit private configuration and exact request IDs required.".into())}
 if !std::io::stdin().is_terminal()||!std::io::stdout().is_terminal(){return Err("Run in the owner's local terminal. Nothing was approved.".into())}
 let p=match a[4].as_str(){"chatgpt"=>Protocol::Chatgpt,"gemini"=>Protocol::Gemini,_=>return Err("Choose chatgpt or gemini.".into())};
 let ids=&a[7..];let unique:std::collections::BTreeSet<_>=ids.iter().collect();if unique.len()!=ids.len()||ids.iter().any(|v|!protocol::valid_id(v)){return Err("Request IDs must be valid and unique.".into())}
 let profile=if a[6]=="-"{None}else{Some(a[6].as_str())};if profile.is_some_and(|d|d.len()!=64||!d.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))){return Err("Profile must be an existing reviewed SHA-256 or '-'.".into())}
 let routes=LocalReviewRoutes::load_private(Path::new(&a[1])).map_err(|_|"Private route config refused.")?;
 let policy=RootPolicy::load_private(Path::new(&a[2])).map_err(|_|"Private root policy refused.")?;
 let queue_root=Path::new(&a[0]);
 // Validate the local queue before any connection, then release its lock.
 let queue=ApprovalQueue::open(queue_root,&routes,&policy).map_err(|_|"Local review queue unavailable; try again in a moment.")?;drop(queue);
 let mut auth=AuthProvider::open(Path::new(&a[3]),GoogleRefresh::default()).map_err(|_|"Existing authorization unavailable.")?;
 let token=auth.access_token().map_err(|_|"Authorization unavailable.")?.to_owned();
 let mut session=ProductionReadSession::open_local(&routes,p,token).map_err(|_|"Configured provider route unavailable.")?;
 let requests=session.select_pending_review(ids).map_err(|_|"Selected request is missing, unsupported, changed, duplicated, or already has a receipt. No approvals prepared.")?;
 drop(session);drop(auth);
 let queue=ApprovalQueue::open(queue_root,&routes,&policy).map_err(|_|"Local review queue unavailable; try again in a moment.")?;
 let batch=queue.prepare_remote_review_batch(p,&a[5],profile,&requests).map_err(|e|format!("Selected request/root/profile refused: {e:?}"))?;
 drop(queue);
 // Real TTY prompt is the only approval constructor. The queue is not held
 // while the operator decides. No automatic/piped confirmation route.
 let confirmations=confirm_local_tty_batch(batch.candidates()).map_err(|_|"Review cancelled or expired. Nothing approved.")?;
 let mut queue=ApprovalQueue::open(queue_root,&routes,&policy).map_err(|_|"Queue unavailable after confirmation. No approval saved; review again.")?;
 let mut saved=0;
 for(c,approval) in batch.candidates().iter().zip(confirmations){queue.approve_local(c,approval).map_err(|e|format!("{saved} exact approvals saved; remaining request refused: {e:?}"))?;saved+=1;}
 println!("{saved} exact background requests approved locally. No action was executed by this command.");Ok(())
}
#[cfg(not(target_os="linux"))]fn run()->Result<(),String>{Err("Linux local terminal only.".into())}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
