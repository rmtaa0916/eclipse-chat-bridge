//! Experimental durable ownership fence for the globally unique Bridge ID namespace.
//! Not activated in ingress/dispatch yet. The caller must validate authenticated
//! handshake + inner signature and obtain authoritative global ID admission evidence.
//! Mutations must share the proposal transaction; status/ACK must never create bindings.
//! This table does not grant execution authority, allocate request IDs or approve actions.
#![cfg(target_os="linux")]
use rusqlite::{params,Connection,OptionalExtension,Transaction};

const MAX_OWNERS:u64=4096; // provisional; fail closed rather than delete replay evidence
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Malformed,Unknown,Conflict,Capacity,Storage}
type Result<T>=std::result::Result<T,Error>;
fn storage(_:rusqlite::Error)->Error{Error::Storage}
fn valid_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}

#[derive(Clone,Copy)]
pub struct Claim<'a>{pub id:&'a str,pub provider:&'a str,pub pin:&'a str,pub fingerprint:&'a str}
impl Claim<'_>{
 fn check(&self)->Result<()>{
  if !crate::protocol::valid_id(self.id)||!matches!(self.provider,"chatgpt"|"gemini")||
   !valid_digest(self.pin)||self.pin.bytes().all(|b|b==b'0')||!valid_digest(self.fingerprint){return Err(Error::Malformed)}Ok(())
 }
}

#[derive(Clone,Copy,Eq,PartialEq)]
pub enum Admission{FreshGlobalId,PreviouslyKnown}
type Row=(String,String,String,Option<String>,bool);

/// Explicit schema installation inside a reviewed migration/transaction.
/// Do not silently initialize on status or ACK.
pub fn install(tx:&Transaction<'_>)->Result<()>{
 tx.execute_batch("CREATE TABLE IF NOT EXISTS https_client_ownership(
 id TEXT PRIMARY KEY NOT NULL, provider TEXT NOT NULL, pin TEXT NOT NULL,
 fingerprint TEXT NOT NULL, receipt TEXT, acknowledged INTEGER NOT NULL DEFAULT 0
 CHECK(acknowledged IN(0,1)), CHECK(acknowledged=0 OR receipt IS NOT NULL));").map_err(storage)
}
fn row(c:&Connection,id:&str)->Result<Option<Row>>{
 c.query_row("SELECT provider,pin,fingerprint,receipt,acknowledged FROM https_client_ownership WHERE id=?1",[id],
 |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(storage)
}
fn matches(existing:&Row,claim:Claim<'_>)->bool{
 existing.0==claim.provider&&existing.1==claim.pin&&existing.2==claim.fingerprint
}
/// A retry with the same owner and fingerprint is idempotent. Unknown existing
/// legacy/Docs/global requests cannot be claimed with PreviouslyKnown.
/// FreshGlobalId is trusted caller evidence, not a client-supplied field.
pub fn bind(tx:&Transaction<'_>,claim:Claim<'_>,admission:Admission)->Result<()>{
 claim.check()?;
 if let Some(existing)=row(tx,claim.id)?{
  return if matches(&existing,claim){Ok(())}else{Err(Error::Conflict)}
 }
 if admission!=Admission::FreshGlobalId{return Err(Error::Unknown)}
 let count:u64=tx.query_row("SELECT count(*) FROM https_client_ownership",[],|r|r.get(0)).map_err(storage)?;
 if count>=MAX_OWNERS{return Err(Error::Capacity)}
 tx.execute("INSERT INTO https_client_ownership(id,provider,pin,fingerprint) VALUES(?1,?2,?3,?4)",
 params![claim.id,claim.provider,claim.pin,claim.fingerprint]).map_err(storage)?;
 Ok(())
}
/// Experimental gate-only binding. Caller must provide an identity already
/// authenticated against the exact HTTPS proposal and owner-reviewed grant.
/// This function never creates a global request or treats absent history as
/// proof. It atomically checks the existing global row and binds its identity.
pub(crate) fn bind_existing_gate_row(tx:&Transaction<'_>,claim:Claim<'_>,doc:&str,approval_digest:&str)->Result<()>{
 claim.check()?;
 if !valid_digest(approval_digest){return Err(Error::Malformed)}
 let found:Option<(String,String,String,Option<String>,String)>=tx.query_row(
  "SELECT provider,doc,fingerprint,approval_digest,state FROM requests WHERE id=?1",[claim.id],
  |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(storage)?;
 let Some((provider,old_doc,fingerprint,approval,state))=found else{return Err(Error::Unknown)};
 if provider!=claim.provider||old_doc!=doc||fingerprint!=claim.fingerprint||approval.as_deref()!=Some(approval_digest)||
  !matches!(state.as_str(),"APPROVED"|"QUEUED"){return Err(Error::Conflict)}
 bind(tx,claim,Admission::FreshGlobalId)
}
/// No positive lookup for a missing owner. Never create or migrate on read.
pub fn require(c:&Connection,claim:Claim<'_>)->Result<()>{
 claim.check()?;
 match row(c,claim.id)?{Some(existing) if matches(&existing,claim)=>Ok(()),Some(_)=>Err(Error::Conflict),None=>Err(Error::Unknown)}
}
/// Only call after the existing receipt verifier confirms exact terminal proof.
pub fn record_terminal(tx:&Transaction<'_>,claim:Claim<'_>,receipt:&str)->Result<()>{
 require(tx,claim)?;
 if !valid_digest(receipt){return Err(Error::Malformed)}
 let existing=row(tx,claim.id)?.ok_or(Error::Unknown)?;
 match existing.3.as_deref(){
  Some(old) if old==receipt=>Ok(()),
  Some(_)=>Err(Error::Conflict),
  None=>{
   if tx.execute("UPDATE https_client_ownership SET receipt=?1 WHERE id=?2 AND receipt IS NULL",
   params![receipt,claim.id]).map_err(storage)?!=1{return Err(Error::Conflict)}
   Ok(())
  }
 }
}
/// Only call after validating the signed delivery ACK and matching terminal
/// proof through the existing ingress receipt checks.
pub fn acknowledge(tx:&Transaction<'_>,claim:Claim<'_>,receipt:&str)->Result<()>{
 require(tx,claim)?;
 if !valid_digest(receipt){return Err(Error::Malformed)}
 let existing=row(tx,claim.id)?.ok_or(Error::Unknown)?;
 match existing.3.as_deref(){Some(old) if old==receipt=>(),Some(_)=>return Err(Error::Conflict),None=>return Err(Error::Unknown)}
 if !existing.4&&tx.execute("UPDATE https_client_ownership SET acknowledged=1 WHERE id=?1 AND receipt=?2 AND acknowledged=0",
 params![claim.id,receipt]).map_err(storage)?!=1{return Err(Error::Conflict)}
 Ok(())
}
pub fn acknowledged(c:&Connection,claim:Claim<'_>,receipt:&str)->Result<bool>{
 require(c,claim)?;
 if !valid_digest(receipt){return Err(Error::Malformed)}
 let existing=row(c,claim.id)?.ok_or(Error::Unknown)?;
 match existing.3.as_deref(){Some(old) if old==receipt=>Ok(existing.4),Some(_)=>Err(Error::Conflict),None=>Err(Error::Unknown)}
}

#[cfg(test)]
mod tests{
 use super::*;
 use rusqlite::TransactionBehavior;
 const PIN_A:&str="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
 const PIN_B:&str="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
 const FP:&str="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
 const RECEIPT:&str="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
 const OTHER:&str="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
 fn a()->Claim<'static>{Claim{id:"auto-owner-fixture",provider:"chatgpt",pin:PIN_A,fingerprint:FP}}
 fn b()->Claim<'static>{Claim{pin:PIN_B,..a()}}
 fn fixture()->Connection{
  let mut c=Connection::open_in_memory().unwrap();
  let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();install(&t).unwrap();t.commit().unwrap();c
 }
 #[test]fn gate_binding_requires_exact_approved_global_row(){
  let mut c=fixture();c.execute_batch("CREATE TABLE requests(id TEXT PRIMARY KEY,provider TEXT NOT NULL,doc TEXT NOT NULL,fingerprint TEXT NOT NULL,approval_digest TEXT,state TEXT NOT NULL);").unwrap();
  let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
  assert_eq!(bind_existing_gate_row(&t,a(),"doc-a",OTHER),Err(Error::Unknown));
  t.execute("INSERT INTO requests VALUES(?1,'chatgpt','doc-a',?2,?3,'APPROVED')",params![a().id,FP,OTHER]).unwrap();
  assert_eq!(bind_existing_gate_row(&t,a(),"doc-b",OTHER),Err(Error::Conflict));
  assert_eq!(bind_existing_gate_row(&t,a(),"doc-a",RECEIPT),Err(Error::Conflict));
  bind_existing_gate_row(&t,a(),"doc-a",OTHER).unwrap();
  assert_eq!(bind_existing_gate_row(&t,b(),"doc-a",OTHER),Err(Error::Conflict));
  t.commit().unwrap();assert!(require(&c,a()).is_ok());
 }
 #[test]fn exact_retry_and_global_collision(){
  let mut c=fixture();let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
  bind(&t,a(),Admission::FreshGlobalId).unwrap();
  bind(&t,a(),Admission::PreviouslyKnown).unwrap();
  assert_eq!(bind(&t,b(),Admission::FreshGlobalId),Err(Error::Conflict));
  assert_eq!(bind(&t,Claim{fingerprint:OTHER,..a()},Admission::PreviouslyKnown),Err(Error::Conflict));
  assert_eq!(bind(&t,Claim{provider:"gemini",..a()},Admission::FreshGlobalId),Err(Error::Conflict));
  t.commit().unwrap();assert!(require(&c,a()).is_ok());assert_eq!(require(&c,b()),Err(Error::Conflict));
 }
 #[test]fn unknown_existing_id_and_status_never_claim(){
  let mut c=fixture();assert_eq!(require(&c,a()),Err(Error::Unknown));
  let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
  assert_eq!(bind(&t,a(),Admission::PreviouslyKnown),Err(Error::Unknown));
  assert_eq!(acknowledge(&t,a(),RECEIPT),Err(Error::Unknown));
  t.commit().unwrap();assert_eq!(require(&c,a()),Err(Error::Unknown));
 }
 #[test]fn rolled_back_proposal_rolls_back_binding(){
  let mut c=fixture();{let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();bind(&t,a(),Admission::FreshGlobalId).unwrap();}
  assert_eq!(require(&c,a()),Err(Error::Unknown));
 }
 #[test]fn receipt_and_ack_are_exact_and_never_transfer(){
  let mut c=fixture();let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
  bind(&t,a(),Admission::FreshGlobalId).unwrap();
  assert_eq!(acknowledge(&t,a(),RECEIPT),Err(Error::Unknown));
  assert_eq!(record_terminal(&t,b(),RECEIPT),Err(Error::Conflict));
  record_terminal(&t,a(),RECEIPT).unwrap();record_terminal(&t,a(),RECEIPT).unwrap();
  assert_eq!(record_terminal(&t,a(),OTHER),Err(Error::Conflict));
  assert_eq!(acknowledge(&t,b(),RECEIPT),Err(Error::Conflict));
  assert_eq!(acknowledge(&t,a(),OTHER),Err(Error::Conflict));
  assert_eq!(acknowledged(&t,a(),RECEIPT),Ok(false));
  acknowledge(&t,a(),RECEIPT).unwrap();acknowledge(&t,a(),RECEIPT).unwrap();
  t.commit().unwrap();assert_eq!(acknowledged(&c,a(),RECEIPT),Ok(true));
  assert_eq!(acknowledged(&c,b(),RECEIPT),Err(Error::Conflict));
 }
 #[test]fn malformed_claims_cannot_reserve(){
  let mut c=fixture();let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
  assert_eq!(bind(&t,Claim{pin:"invalid",..a()},Admission::FreshGlobalId),Err(Error::Malformed));
  assert_eq!(bind(&t,Claim{provider:"other",..a()},Admission::FreshGlobalId),Err(Error::Malformed));
  assert_eq!(require(&t,a()),Err(Error::Unknown));
 }
 #[test]fn durable_binding_survives_reopen_and_concurrent_id_race(){
  // Separate connections target the same global ID; BEGIN IMMEDIATE serializes.
  use std::sync::{Arc,Barrier};
  let random=ring::rand::generate::<[u8;16]>(&ring::rand::SystemRandom::new()).unwrap().expose();
  let name:String=random.iter().map(|v|format!("{v:02x}")).collect();
  let dir=std::env::temp_dir().join(format!("eclipse-owner-test-{name}"));
  std::fs::create_dir(&dir).unwrap();let path=dir.join("ownership.sqlite");
  let mut c=Connection::open(&path).unwrap();let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();install(&t).unwrap();t.commit().unwrap();drop(c);
  let gate=Arc::new(Barrier::new(2));
  let spawn=|claim:Claim<'static>|{let path=path.clone();let gate=gate.clone();std::thread::spawn(move||{
   let mut c=Connection::open(path).unwrap();c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();gate.wait();
   let t=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
   let result=bind(&t,claim,Admission::FreshGlobalId);
   if result.is_ok(){t.commit().unwrap()}result
  })};
  let first=spawn(a());let second=spawn(b());let x=first.join().unwrap();let y=second.join().unwrap();
  assert!(matches!((x,y),(Ok(()),Err(Error::Conflict))|(Err(Error::Conflict),Ok(()))));
  let c=Connection::open(&path).unwrap();assert_eq!(usize::from(require(&c,a()).is_ok())+usize::from(require(&c,b()).is_ok()),1);drop(c);
  std::fs::remove_dir_all(dir).unwrap();
 }
}
