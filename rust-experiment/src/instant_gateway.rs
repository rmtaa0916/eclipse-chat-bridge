//! Direct Instant-chat gateway admission for a trusted, owner-private MCP Site.
//! This module does not expose a listener, enroll keys, or implement the V3
//! network client. The Site authenticates the real visitor; its backend signs
//! the canonical request with a separate protected service credential. Client
//! signing keys remain exclusively in the owner-controlled Rust V3 host.
//! Journal ownership is by enrolled owner + request ID, never by chat thread.
use ring::hmac;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_FRAME: usize = 4096;
const TTL: u64 = 120;
const DOMAIN: &[u8] = b"ECLIPSE_INSTANT_SITE_GATEWAY_V1\n";
const REPLY_DOMAIN: &[u8] = b"ECLIPSE_INSTANT_SITE_REPLY_V1\n";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { Denied, Malformed, Expired, Conflict, Held, Storage, Verification }
type R<T> = Result<T, Error>;
impl From<rusqlite::Error> for Error { fn from(_:rusqlite::Error)->Self { Self::Storage } }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
enum Method { NativeList, Status }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: u8,
    site_id: String,
    owner: String,
    method: Method,
    request_id: String,
    root_alias: Option<String>,
    relative: Option<String>,
    issued_at: u64,
    expires_at: u64,
    nonce: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope { body_json: String, mac: String }

/// Load this configuration from an owner-reviewed protected local record.
/// Neither tool arguments nor unverified Site headers establish enrollment.
pub struct Enrollment {
    pub site_id: String,
    pub owner: String,
    pub root_alias: String,
    pub relative_prefix: String,
    pub capability_id: String,
    pub scope_digest: String,
    pub signer_pin: String,
    pub server_pin: String,
    pub expires_at: u64,
    pub revoked: bool,
}
pub struct History { pub digest: String, pub retired_ids: Vec<String> }

/// Non-cloneable request capability bound to current authorized identity and
/// exact operation. Only the durable gateway constructs it.
pub struct BoundIntent {
    id: String, owner: String, root_alias: String, relative: String,
    capability_id: String, fingerprint: String, scope: String,
    signer: String, server: String, deadline: u64,
}
impl BoundIntent {
    pub fn id(&self)->&str { &self.id }
    pub fn owner(&self)->&str { &self.owner }
    pub fn root_alias(&self)->&str { &self.root_alias }
    pub fn relative(&self)->&str { &self.relative }
    pub fn capability_id(&self)->&str { &self.capability_id }
    pub fn fingerprint(&self)->&str { &self.fingerprint }
    pub fn scope_digest(&self)->&str { &self.scope }
    pub fn signer_pin(&self)->&str { &self.signer }
    pub fn server_pin(&self)->&str { &self.server }
    pub fn deadline(&self)->u64 { self.deadline }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Status { pub id: String, pub state: String, pub receipt_digest: Option<String>, pub receipt_json: Option<String> }

/// Report actual authenticated transport/admission evidence separately.
pub enum SubmitOutcome { TransportAccepted, AdmissionVerified, Uncertain, ExpiredUnadmitted }
pub enum StatusOutcome {
    Pending, AdmissionVerified, Uncertain, ExpiredUnadmitted,
    Terminal {
        success: bool,
        receipt_digest: String,
        receipt_json: String,
        ack_receipt_digest: String,
        hello_verified: bool,
        admission_verified: bool,
        terminal_signature_verified: bool,
        inner_ack_verified: bool,
        outer_ack_verified: bool,
    },
}

/// Implement only in the protected, owner-enrolled V3 host using existing
/// V3 HELLO/submit/status/receipt/ACK verification. No caller can supply an
/// outcome as tool input. Recheck exact policy, expiry, revocation and signer
/// immediately before signing. Unknown results are never resubmitted.
pub trait TrustedV3Client {
    fn verify_scope(&self, enrollment:&Enrollment, now:u64)->R<()>;
    fn verify_retained_history(&self, enrollment:&Enrollment, evidence:&[u8])->R<History>;
    fn submit_once(&mut self, intent:&BoundIntent, now:u64)->R<SubmitOutcome>;
    fn verify_status_only(&mut self, intent:&BoundIntent, now:u64)->R<StatusOutcome>;
}

fn digest(s:&str)->bool { s.len()==64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn id_ok(s:&str)->bool { (8..=64).contains(&s.len()) && s.as_bytes()[0].is_ascii_alphanumeric() &&
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-' || b==b'_') }
fn path_ok(s:&str)->bool { !s.is_empty() && s.len()<=240 && s.split('/').all(|p|
    !p.is_empty() && !p.starts_with('.') &&
    p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.')) &&
    !matches!(p.to_ascii_lowercase().as_str(),"credentials"|"secrets"|"keys"|"tokens"|"node_modules") &&
    ![".pem",".key",".der"].iter().any(|ext|p.to_ascii_lowercase().ends_with(*ext))) }
fn authorized_relative(s:&str,prefix:&str)->bool {
    path_ok(s) && path_ok(prefix) && (s==prefix || s.strip_prefix(prefix).is_some_and(|t| t.starts_with('/')))
}
fn hash(b:&[u8])->String { format!("{:x}",Sha256::digest(b)) }
fn enrollment_ok(e:&Enrollment,now:u64)->R<()> {
    if e.revoked || e.expires_at<=now { return Err(Error::Expired); }
    if e.site_id.is_empty() || e.owner.is_empty() || e.capability_id.is_empty() ||
       !path_ok(&e.relative_prefix) || !digest(&e.scope_digest) ||
       !digest(&e.signer_pin) || !digest(&e.server_pin) ||
       e.root_alias.is_empty() { return Err(Error::Denied); }
    Ok(())
}
fn verify_frame(raw:&[u8], secret:&[u8], enrollment:&Enrollment, now:u64)->R<Frame> {
    enrollment_ok(enrollment,now)?;
    if secret.len()!=32 || secret.iter().all(|b|*b==0) || raw.len()>MAX_FRAME { return Err(Error::Malformed); }
    let envelope:Envelope=serde_json::from_slice(raw).map_err(|_|Error::Malformed)?;
    let mut message=DOMAIN.to_vec();message.extend(envelope.body_json.as_bytes());
    let mac=crate::tunnel_discovery::bytes::<32>(&envelope.mac).map_err(|_|Error::Denied)?;
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256,secret),&message,&mac).map_err(|_|Error::Denied)?;
    let frame:Frame=serde_json::from_str(&envelope.body_json).map_err(|_|Error::Malformed)?;
    if serde_json::to_string(&frame).map_err(|_|Error::Malformed)?!=envelope.body_json ||
        frame.version!=1 || frame.owner!=enrollment.owner || frame.site_id!=enrollment.site_id ||
        !id_ok(&frame.request_id) || !digest(&frame.nonce) { return Err(Error::Denied); }
    if frame.issued_at>now.saturating_add(5) || frame.expires_at<=now ||
       frame.expires_at<=frame.issued_at || frame.expires_at-frame.issued_at>TTL ||
       frame.expires_at>enrollment.expires_at { return Err(Error::Expired); }
    match frame.method {
        Method::NativeList if frame.root_alias.as_deref()==Some(enrollment.root_alias.as_str()) &&
           frame.relative.as_deref().is_some_and(|s|authorized_relative(s,&enrollment.relative_prefix))=>(),
        Method::Status if frame.root_alias.is_none() && frame.relative.is_none()=>(),
        _=>return Err(Error::Denied),
    }
    Ok(frame)
}

pub struct Gateway { db: Connection }
impl Gateway {
    /// The host chooses a durable owner-private database. No ephemeral or
    /// visitor-provided storage path may be used in production.
    pub fn open(db:Connection)->R<Self>{
        db.execute_batch("
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS gateway_epoch(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
          owner TEXT NOT NULL,site_id TEXT NOT NULL,scope TEXT NOT NULL,signer TEXT NOT NULL,server TEXT NOT NULL,history TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS gateway_retired(id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS gateway_nonces(nonce TEXT PRIMARY KEY,id TEXT NOT NULL,method TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS gateway_intents(id TEXT PRIMARY KEY,owner TEXT NOT NULL,root_alias TEXT NOT NULL,
          relative TEXT NOT NULL,capability TEXT NOT NULL,fingerprint TEXT NOT NULL,scope TEXT NOT NULL,
          signer TEXT NOT NULL,server TEXT NOT NULL,deadline INTEGER NOT NULL,state TEXT NOT NULL,
          receipt TEXT,receipt_json TEXT);
        ")?;
        Ok(Self{db})
    }
    /// Only after verified complete migration evidence. No inferred empty
    /// history and no reuse of retired pilot IDs.
    pub fn initialize(&mut self, client:&impl TrustedV3Client, e:&Enrollment, evidence:&[u8], now:u64)->R<()>{
        enrollment_ok(e,now)?;
        client.verify_scope(e,now)?;
        let h=client.verify_retained_history(e,evidence)?;
        if !digest(&h.digest)||h.retired_ids.iter().any(|id|!id_ok(id)){return Err(Error::Verification);}
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.query_row("SELECT count(*) FROM gateway_epoch",[],|r|r.get::<_,i64>(0))?!=0{return Err(Error::Conflict);}
        for id in h.retired_ids { tx.execute("INSERT INTO gateway_retired VALUES(?1)",[id])?; }
        tx.execute("INSERT INTO gateway_epoch VALUES(1,?1,?2,?3,?4,?5,?6)",
            params![&e.owner,&e.site_id,&e.scope_digest,&e.signer_pin,&e.server_pin,&h.digest])?;
        tx.commit()?;Ok(())
    }
    fn ready(&self,e:&Enrollment)->R<()>{
        let n:i64=self.db.query_row("SELECT count(*) FROM gateway_epoch WHERE singleton=1 AND owner=?1 AND site_id=?2 AND scope=?3 AND signer=?4 AND server=?5",
            params![&e.owner,&e.site_id,&e.scope_digest,&e.signer_pin,&e.server_pin],|r|r.get(0))?;
        if n!=1 { return Err(Error::Held); } Ok(())
    }
    fn lookup(&self,id:&str,owner:&str)->R<(BoundIntent,Status)>{
        self.db.query_row("SELECT id,owner,root_alias,relative,capability,fingerprint,scope,signer,server,deadline,state,receipt,receipt_json FROM gateway_intents WHERE id=?1 AND owner=?2",
            params![id,owner],|r|Ok((BoundIntent{id:r.get(0)?,owner:r.get(1)?,root_alias:r.get(2)?,relative:r.get(3)?,capability_id:r.get(4)?,
                fingerprint:r.get(5)?,scope:r.get(6)?,signer:r.get(7)?,server:r.get(8)?,deadline:r.get(9)?},
                Status{id:r.get(0)?,state:r.get(10)?,receipt_digest:r.get(11)?,receipt_json:r.get(12)?})))
            .optional()?.ok_or(Error::Held)
    }
    fn observe_nonce(tx:&rusqlite::Transaction<'_>,f:&Frame)->R<()>{
        let method=match f.method{Method::NativeList=>"list",Method::Status=>"status"};
        let old:Option<(String,String)>=tx.query_row("SELECT id,method FROM gateway_nonces WHERE nonce=?1",[&f.nonce],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((id,op))=old {
            if id!=f.request_id||op!=method{return Err(Error::Conflict);}
        }else{
            tx.execute("INSERT INTO gateway_nonces VALUES(?1,?2,?3)",params![&f.nonce,&f.request_id,method])?;
        }
        Ok(())
    }
    /// Handles only authenticated Site requests. A duplicate exact intent,
    /// including one from another chat, can never obtain a second permit.
    pub fn handle(&mut self,client:&mut impl TrustedV3Client,e:&Enrollment,secret:&[u8],raw:&[u8],now:u64)->R<Status>{
        let f=verify_frame(raw,secret,e,now)?;
        self.handle_verified(client,e,f,now)
    }
    /// Response is authenticated independently of the HTTPS relay and bound
    /// to this exact Site nonce. The listener must return this envelope as
    /// private JSON and never send the service credential.
    pub fn handle_signed(&mut self,client:&mut impl TrustedV3Client,e:&Enrollment,secret:&[u8],raw:&[u8],now:u64)->R<Vec<u8>>{
        let f=verify_frame(raw,secret,e,now)?;
        let nonce=f.nonce.clone();
        let status=self.handle_verified(client,e,f,now)?;
        #[derive(Serialize)]struct Reply<'a>{version:u8,nonce:&'a str,status:&'a Status}
        let body_json=serde_json::to_string(&Reply{version:1,nonce:&nonce,status:&status}).map_err(|_|Error::Malformed)?;
        let mut message=REPLY_DOMAIN.to_vec();message.extend(body_json.as_bytes());
        let mac:String=hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256,secret),&message).as_ref().iter().map(|b|format!("{b:02x}")).collect();
        serde_json::to_vec(&serde_json::json!({"body_json":body_json,"mac":mac})).map_err(|_|Error::Malformed)
    }
    fn handle_verified(&mut self,client:&mut impl TrustedV3Client,e:&Enrollment,f:Frame,now:u64)->R<Status>{
        self.ready(e)?;
        client.verify_scope(e,now)?;
        if f.method==Method::Status {
            let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            Self::observe_nonce(&tx,&f)?;tx.commit()?;
            return self.status_only(client,e,&f.request_id,now);
        }
        let relative=f.relative.as_deref().ok_or(Error::Malformed)?;
        // ID/fingerprint intentionally excludes ephemeral thread, nonce and
        // timestamps, and includes the exact owner, root, capability and path.
        let identity=serde_json::to_vec(&(&f.owner,&f.request_id,&e.root_alias,&e.capability_id,relative)).map_err(|_|Error::Malformed)?;
        let fingerprint=hash(&identity);
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::observe_nonce(&tx,&f)?;
        if tx.query_row("SELECT count(*) FROM gateway_retired WHERE id=?1",[&f.request_id],|r|r.get::<_,i64>(0))?!=0{return Err(Error::Held);}
        let prior:Option<(String,String)>=tx.query_row("SELECT owner,fingerprint FROM gateway_intents WHERE id=?1",[&f.request_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((owner,fp))=prior {
            if owner!=f.owner||fp!=fingerprint{return Err(Error::Conflict);}
            tx.commit()?;
            return self.status_only(client,e,&f.request_id,now);
        }
        // Mark consumed before any client call; process loss is status-only.
        tx.execute("INSERT INTO gateway_intents VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'DISPATCHING',NULL,NULL)",
            params![&f.request_id,&f.owner,&e.root_alias,relative,&e.capability_id,&fingerprint,&e.scope_digest,&e.signer_pin,&e.server_pin,f.expires_at])?;
        tx.commit()?;
        let (intent,_)=self.lookup(&f.request_id,&f.owner)?;
        client.verify_scope(e,now)?;
        let state=match client.submit_once(&intent,now){
            Ok(SubmitOutcome::TransportAccepted)=>"SUBMITTED",
            Ok(SubmitOutcome::AdmissionVerified)=>"ADMITTED",
            Ok(SubmitOutcome::ExpiredUnadmitted)=>"EXPIRED_UNADMITTED",
            Ok(SubmitOutcome::Uncertain)|Err(_)=>"UNCERTAIN",
        };
        if self.db.execute("UPDATE gateway_intents SET state=?1 WHERE id=?2 AND state='DISPATCHING'",params![state,&f.request_id])?!=1{return Err(Error::Held);}
        Ok(Status{id:f.request_id,state:state.into(),receipt_digest:None,receipt_json:None})
    }
    fn status_only(&mut self,client:&mut impl TrustedV3Client,e:&Enrollment,id:&str,now:u64)->R<Status>{
        let (intent,old)=self.lookup(id,&e.owner)?;
        if intent.scope!=e.scope_digest||intent.signer!=e.signer_pin||intent.server!=e.server_pin{return Err(Error::Held);}
        if matches!(old.state.as_str(),"COMPLETE"|"FAILED"|"EXPIRED_UNADMITTED"){return Ok(old);}
        let (state,receipt,receipt_json)=match client.verify_status_only(&intent,now)?{
            StatusOutcome::Pending=>return Ok(old),
            StatusOutcome::AdmissionVerified=>("ADMITTED",None,None),
            StatusOutcome::Uncertain if old.state=="ADMITTED"=>return Ok(old),
            StatusOutcome::Uncertain=>("UNCERTAIN",None,None),
            StatusOutcome::ExpiredUnadmitted if old.state=="ADMITTED"=>return Err(Error::Verification),
            StatusOutcome::ExpiredUnadmitted=>("EXPIRED_UNADMITTED",None,None),
            StatusOutcome::Terminal{success,receipt_digest,receipt_json,ack_receipt_digest,hello_verified,admission_verified,terminal_signature_verified,inner_ack_verified,outer_ack_verified}=>{
                if !digest(&receipt_digest)||receipt_digest!=ack_receipt_digest||!hello_verified||!admission_verified||
                   !terminal_signature_verified||!inner_ack_verified||!outer_ack_verified{return Err(Error::Verification);}
                if receipt_json.len()>48*1024 || hash(receipt_json.as_bytes())!=receipt_digest{return Err(Error::Verification);}
                let receipt_value:serde_json::Value=serde_json::from_str(&receipt_json).map_err(|_|Error::Verification)?;
                if receipt_value["request_id"].as_str()!=Some(id)||receipt_value["status"].as_str()!=Some(if success{"completed"}else{"failed"}){
                    return Err(Error::Verification);
                }
                (if success{"COMPLETE"}else{"FAILED"},Some(receipt_digest),Some(receipt_json))
            }
        };
        if self.db.execute("UPDATE gateway_intents SET state=?1,receipt=?2,receipt_json=?3 WHERE id=?4 AND state=?5",params![state,&receipt,&receipt_json,id,&old.state])?!=1{return Err(Error::Conflict);}
        Ok(Status{id:id.into(),state:state.into(),receipt_digest:receipt,receipt_json})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture{calls:usize,ack:bool}
    impl TrustedV3Client for Fixture{
        fn verify_scope(&self,_:&Enrollment,_:u64)->R<()>{Ok(())}
        fn verify_retained_history(&self,_:&Enrollment,_:&[u8])->R<History>{Ok(History{digest:"a".repeat(64),retired_ids:vec!["retired_demo_01".into()]})}
        fn submit_once(&mut self,_:&BoundIntent,_:u64)->R<SubmitOutcome>{self.calls+=1;Ok(SubmitOutcome::TransportAccepted)}
        fn verify_status_only(&mut self,intent:&BoundIntent,_:u64)->R<StatusOutcome>{
            let receipt_json=serde_json::json!({"request_id":intent.id(),"status":"completed","result":{"entries":["fixture.txt"]}}).to_string();
            let receipt_digest=hash(receipt_json.as_bytes());
            Ok(StatusOutcome::Terminal{success:true,receipt_digest:receipt_digest.clone(),receipt_json,ack_receipt_digest:receipt_digest,
                hello_verified:true,admission_verified:true,terminal_signature_verified:true,inner_ack_verified:true,outer_ack_verified:self.ack})
        }
    }
    fn enrollment()->Enrollment{Enrollment{site_id:"fixture-site".into(),owner:"verified-owner".into(),root_alias:"fixture-root".into(),
        relative_prefix:"project/src".into(),capability_id:"fixture-list".into(),scope_digest:"a".repeat(64),signer_pin:"b".repeat(64),
        server_pin:"c".repeat(64),expires_at:1000,revoked:false}}
    fn frame(id:&str,method:Method,relative:Option<&str>,nonce:u8,secret:&[u8])->Vec<u8>{
        let root_alias=if method==Method::NativeList{Some("fixture-root".into())}else{None};
        let f=Frame{version:1,site_id:"fixture-site".into(),owner:"verified-owner".into(),method,request_id:id.into(),root_alias,
            relative:relative.map(str::to_owned),issued_at:100,expires_at:160,nonce:format!("{nonce:02x}").repeat(32)};
        let body=serde_json::to_string(&f).unwrap();let mut msg=DOMAIN.to_vec();msg.extend(body.as_bytes());
        let mac:String=hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256,secret),&msg).as_ref().iter().map(|b|format!("{b:02x}")).collect();
        serde_json::to_vec(&serde_json::json!({"body_json":body,"mac":mac})).unwrap()
    }
    #[test] fn fresh_chat_same_id_is_status_only_and_requires_verified_ack(){
        let e=enrollment();let secret=[1;32];let mut c=Fixture{calls:0,ack:false};let mut g=Gateway::open(Connection::open_in_memory().unwrap()).unwrap();
        g.initialize(&c,&e,b"fixture",100).unwrap();
        let first=frame("instant_demo_01",Method::NativeList,Some("project/src"),1,&secret);
        assert_eq!(g.handle(&mut c,&e,&secret,&first,100).unwrap().state,"SUBMITTED");
        let another=frame("instant_demo_01",Method::NativeList,Some("project/src"),2,&secret);
        assert_eq!(g.handle(&mut c,&e,&secret,&another,101).unwrap_err(),Error::Verification);
        assert_eq!(c.calls,1);c.ack=true;
        let status=frame("instant_demo_01",Method::Status,None,3,&secret);
        let result=g.handle(&mut c,&e,&secret,&status,102).unwrap();
        assert_eq!(result.state,"COMPLETE");
        assert_eq!(hash(result.receipt_json.as_deref().unwrap().as_bytes()),result.receipt_digest.unwrap());
        assert_eq!(c.calls,1);
    }
    #[test] fn wrong_service_secret_path_retired_id_and_conflicting_reuse_never_submit(){
        let e=enrollment();let secret=[1;32];let mut c=Fixture{calls:0,ack:true};let mut g=Gateway::open(Connection::open_in_memory().unwrap()).unwrap();
        g.initialize(&c,&e,b"fixture",100).unwrap();
        let wrong=frame("instant_demo_02",Method::NativeList,Some("project/src"),1,&[2;32]);
        assert_eq!(g.handle(&mut c,&e,&secret,&wrong,100).unwrap_err(),Error::Denied);
        let escape=frame("instant_demo_02",Method::NativeList,Some("project/src/../secret"),2,&secret);
        assert_eq!(g.handle(&mut c,&e,&secret,&escape,100).unwrap_err(),Error::Denied);
        let retired=frame("retired_demo_01",Method::NativeList,Some("project/src"),3,&secret);
        assert_eq!(g.handle(&mut c,&e,&secret,&retired,100).unwrap_err(),Error::Held);
        assert_eq!(c.calls,0);
        let first=frame("instant_demo_02",Method::NativeList,Some("project/src"),4,&secret);
        g.handle(&mut c,&e,&secret,&first,100).unwrap();
        let conflict=frame("instant_demo_02",Method::NativeList,Some("project/src/other"),5,&secret);
        assert_eq!(g.handle(&mut c,&e,&secret,&conflict,101).unwrap_err(),Error::Conflict);
        assert_eq!(c.calls,1);
    }
    #[test] fn persisted_journal_survives_gateway_restart_without_resubmission(){
        let e=enrollment();let secret=[1;32];let mut c=Fixture{calls:0,ack:true};
        let mut dir=std::env::temp_dir();
        dir.push(format!("eclipse-instant-journal-{}-{}",std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let path=dir.join("gateway.sqlite");
        {
            let mut g=Gateway::open(Connection::open(&path).unwrap()).unwrap();
            g.initialize(&c,&e,b"fixture",100).unwrap();
            let first=frame("instant_restart_01",Method::NativeList,Some("project/src"),1,&secret);
            assert_eq!(g.handle(&mut c,&e,&secret,&first,100).unwrap().state,"SUBMITTED");
        }
        {
            let mut g=Gateway::open(Connection::open(&path).unwrap()).unwrap();
            let another_thread=frame("instant_restart_01",Method::NativeList,Some("project/src"),2,&secret);
            assert_eq!(g.handle(&mut c,&e,&secret,&another_thread,101).unwrap().state,"COMPLETE");
            assert_eq!(c.calls,1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test] fn signed_site_reply_is_bound_to_authenticated_request_nonce(){
        let e=enrollment();let secret=[1;32];let mut c=Fixture{calls:0,ack:true};let mut g=Gateway::open(Connection::open_in_memory().unwrap()).unwrap();
        g.initialize(&c,&e,b"fixture",100).unwrap();
        let first=frame("instant_mac_01",Method::NativeList,Some("project/src"),9,&secret);
        let raw=g.handle_signed(&mut c,&e,&secret,&first,100).unwrap();
        let response:Envelope=serde_json::from_slice(&raw).unwrap();
        let mut bytes=REPLY_DOMAIN.to_vec();bytes.extend(response.body_json.as_bytes());
        let mac=crate::tunnel_discovery::bytes::<32>(&response.mac).unwrap();
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256,&secret),&bytes,&mac).unwrap();
        let body:serde_json::Value=serde_json::from_str(&response.body_json).unwrap();
        assert_eq!(body["nonce"],"09".repeat(32));assert_eq!(body["status"]["id"],"instant_mac_01");
        assert_eq!(body["status"]["state"],"SUBMITTED");
    }

}
