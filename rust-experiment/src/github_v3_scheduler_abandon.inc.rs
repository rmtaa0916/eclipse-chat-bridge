// V3-only abandonment of an expired signed status handshake. Include in scheduler.rs.
// Not a command receipt reconciliation. The broker independently validates
// owner scope, exact signed request and prior publication before invoking.
impl Scheduler {
 pub(crate) fn abandon_expired_status_hello(&mut self,objective:&str,id:&str,expected_payload:&str,now:i64,receipt:&str)->Result<bool>{
  use serde_json::Value;
  if !time_valid(now)||receipt.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let r:Value=serde_json::from_str(expected_payload).map_err(|_|rusqlite::Error::InvalidQuery)?;
  // Independent narrow gate; neither submit nor an unknown operation can be cleared.
  if r["version"]!=3||r["session"].as_str()!=Some(objective)||r["id"].as_str()!=Some(id)
   ||r["action"]["kind"]!="registered_encrypted"||r["action"]["operation"]!="hello"
   ||r["action"]["message"]["operation"]!="status"
   ||r["expires_at"].as_i64().is_none_or(|x|x>now)
   ||r["action"]["message"]["expires_at"].as_i64().is_none_or(|x|x>now){return Ok(false)}
  let body:Value=serde_json::from_str(receipt.strip_prefix("ECLIPSE_V3_RECEIPT\n").ok_or(rusqlite::Error::InvalidQuery)?).map_err(|_|rusqlite::Error::InvalidQuery)?;
  if body["session"].as_str()!=Some(objective)||body["id"].as_str()!=Some(id)||body["status"]!="rejected"
   ||body["result"]["reason"]!="expired_status_handshake_abandoned"
   ||body["result"]["execution_confirmed"]!=false||body["result"]["hello_response_known"]!=false{return Ok(false)}
  let tx=self.tx()?;
  let eligible:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.attempt=1 AND t.attempts=1 AND t.max_attempts=1 AND t.payload=?3 AND r.state='HOLD' AND t.status='BLOCKED' AND t.retry=0 AND t.lane=0 AND r.lane=0 AND t.receipt='')",params![objective,id,expected_payload],|r|r.get(0))?;
  if !eligible{return Ok(false)}
  if tx.query_row("SELECT EXISTS(SELECT 1 FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=1)",params![objective,id],|r|r.get::<_,bool>(0))?{return Ok(false)}
  tx.execute("INSERT INTO checkpoints VALUES(?1,?2,1,'EXPIRED_STATUS_HELLO_ABANDONED',?3)",params![objective,id,receipt])?;
  if tx.execute("UPDATE tasks SET status='FAILED',receipt=?1 WHERE objective=?2 AND id=?3 AND status='BLOCKED' AND receipt=''",params![receipt,objective,id])?!=1{return Ok(false)}
  if tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2 AND attempt=1 AND state='HOLD'",params![objective,id])?!=1{return Ok(false)}
  Self::event(&tx,objective,id,1,"EXPIRED_STATUS_HELLO_ABANDONED",now)?;
  tx.commit()?;Ok(true)
 }
}

impl Scheduler {
 pub(crate) fn abandon_expired_status_envelope(&mut self,objective:&str,id:&str,expected_payload:&str,now:i64,receipt:&str)->Result<bool>{
  use serde_json::Value;
  if !time_valid(now)||receipt.len()>1_048_576{return Err(rusqlite::Error::InvalidQuery)}
  let r:Value=serde_json::from_str(expected_payload).map_err(|_|rusqlite::Error::InvalidQuery)?;
  // Independent narrow gate; neither submit nor an unknown operation can be cleared.
  if r["version"]!=3||r["session"].as_str()!=Some(objective)||r["id"].as_str()!=Some(id)
   ||r["action"]["kind"]!="registered_encrypted"||r["action"]["operation"]!="status"
   ||r["action"]["message"]["version"]!=2
   ||r["expires_at"].as_i64().is_none_or(|x|x>now)
   ||r["action"]["message"]["session_id"].as_str().is_none_or(|x|x.len()!=64||!x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))){return Ok(false)}
  let body:Value=serde_json::from_str(receipt.strip_prefix("ECLIPSE_V3_RECEIPT\n").ok_or(rusqlite::Error::InvalidQuery)?).map_err(|_|rusqlite::Error::InvalidQuery)?;
  if body["session"].as_str()!=Some(objective)||body["id"].as_str()!=Some(id)||body["status"]!="rejected"
   ||body["result"]["reason"]!="expired_status_envelope_abandoned"
   ||body["result"]["execution_confirmed"]!=false||body["result"]["status_response_known"]!=false{return Ok(false)}
  let tx=self.tx()?;
  let eligible:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.attempt=1 AND t.attempts=1 AND t.max_attempts=1 AND t.payload=?3 AND r.state='HOLD' AND t.status='BLOCKED' AND t.retry=0 AND t.lane=0 AND r.lane=0 AND t.receipt='')",params![objective,id,expected_payload],|r|r.get(0))?;
  if !eligible{return Ok(false)}
  if tx.query_row("SELECT EXISTS(SELECT 1 FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=1)",params![objective,id],|r|r.get::<_,bool>(0))?{return Ok(false)}
  tx.execute("INSERT INTO checkpoints VALUES(?1,?2,1,'EXPIRED_STATUS_ENVELOPE_ABANDONED',?3)",params![objective,id,receipt])?;
  if tx.execute("UPDATE tasks SET status='FAILED',receipt=?1 WHERE objective=?2 AND id=?3 AND status='BLOCKED' AND receipt=''",params![receipt,objective,id])?!=1{return Ok(false)}
  if tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2 AND attempt=1 AND state='HOLD'",params![objective,id])?!=1{return Ok(false)}
  Self::event(&tx,objective,id,1,"EXPIRED_STATUS_ENVELOPE_ABANDONED",now)?;
  tx.commit()?;Ok(true)
 }
}

impl Scheduler {
 /// Called only after exact signed core drain+live guard, owner review and
 /// V3 lock verification by the broker. This records unknown outer outcome,
 /// never a successful inner execution or permission to replay.
 pub(crate) fn retire_exact_unknown_outer_delivery(&mut self,objective:&str,id:&str,expected_payload:&str,now:i64,receipt:&str,checkpoint:&str)->Result<bool>{
  use serde_json::Value;
  use sha2::{Digest,Sha256};
  if !time_valid(now)||receipt.len()>65536||checkpoint.len()>65536{return Err(rusqlite::Error::InvalidQuery)}
  let r:Value=serde_json::from_str(expected_payload).map_err(|_|rusqlite::Error::InvalidQuery)?;
  let b:Value=serde_json::from_str(receipt.strip_prefix("ECLIPSE_V3_RECEIPT\n").ok_or(rusqlite::Error::InvalidQuery)?).map_err(|_|rusqlite::Error::InvalidQuery)?;
  let c:Value=serde_json::from_str(checkpoint).map_err(|_|rusqlite::Error::InvalidQuery)?;
  let fp=format!("{:x}",Sha256::digest(expected_payload.as_bytes()));let e=&c["evidence"];let result=&b["result"];
  if r["version"]!=3||r["session"]!=objective||r["id"]!=id||r["action"]["kind"]!="registered_encrypted"||r["action"]["operation"]!="submit"||r["expires_at"].as_i64().is_none_or(|x|x>now)
   ||b["session"]!=objective||b["id"]!=id||b["fingerprint"]!=fp||b["status"]!="retired_uncertain"||result["classification"]!="outer_transport_retired_unknown"||result["inner_plaintext_binding"]!="unverified"||result["outcome_unknown"]!=true||result["execution_confirmed"]!=false||result["transport_attempted"]!=true||result["replay_performed"]!=false
   ||c["schema_version"]!=1||c["classification"]!="outer_transport_retired_unknown"||c["receipt"]!=receipt||c["owner_review_sha256"]!=result["owner_review_sha256"]
   ||e["outer_id"]!=id||e["broker_session"]!=objective||e["fingerprint"]!=fp||e["outer_payload_sha256"]!=fp||e["server_session_id"]!=r["action"]["message"]["session_id"]||e["slot"]!=b["slot"]||e["generation"]!=b["generation"]||e["outer_issued_at"]!=r["issued_at"]||e["scheduler_attempt"]!=1||e["outer_response_known"]!=false||e["scheduler_state"]!="BLOCKED"||e["reservation_state"]!="HOLD"
   ||e["signed_session_expiry"].as_i64().zip(r["issued_at"].as_i64()).is_none_or(|(expiry,issued)|expiry>=issued)
   ||c["witness"]["body"]["evidence_sha256"]!=result["evidence_sha256"]||c["live_guard"]["body"]["evidence_sha256"]!=result["evidence_sha256"]||c["live_guard"]["body"]["witness_sha256"]!=result["signed_witness_sha256"]||c["live_guard"]["body"]["owner_review_sha256"]!=result["owner_review_sha256"]{return Ok(false)}
  let tx=self.tx()?;
  let eligible:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN tasks t ON t.objective=r.o AND t.id=r.id WHERE r.o=?1 AND r.id=?2 AND r.attempt=1 AND t.attempts=1 AND t.max_attempts=1 AND t.payload=?3 AND r.state='HOLD' AND t.status='BLOCKED' AND t.retry=0 AND t.lane=5 AND r.lane=5 AND t.receipt='')",params![objective,id,expected_payload],|r|r.get(0))?;
  if !eligible||tx.query_row("SELECT count(*) FROM reservations",[],|r|r.get::<_,i64>(0))?!=1||tx.query_row("SELECT count(*) FROM tasks WHERE status IN('BLOCKED','RUNNING','QUEUED')",[],|r|r.get::<_,i64>(0))?!=1{return Ok(false)}
  if tx.query_row("SELECT EXISTS(SELECT 1 FROM checkpoints WHERE o=?1 AND id=?2 AND attempt=1)",params![objective,id],|r|r.get::<_,bool>(0))?{return Ok(false)}
  tx.execute("INSERT INTO checkpoints VALUES(?1,?2,1,'OUTER_UNKNOWN_RETIRED',?3)",params![objective,id,checkpoint])?;
  if tx.execute("UPDATE tasks SET status='FAILED',receipt=?1 WHERE objective=?2 AND id=?3 AND status='BLOCKED' AND receipt=''",params![receipt,objective,id])?!=1{return Ok(false)}
  if tx.execute("DELETE FROM reservations WHERE o=?1 AND id=?2 AND attempt=1 AND state='HOLD'",params![objective,id])?!=1{return Ok(false)}
  Self::event(&tx,objective,id,1,"OUTER_UNKNOWN_RETIRED",now)?;
  tx.commit()?;Ok(true)
 }
}
