//! Shared HTTPS v2 wire handler; both the HTTPS tunnel and existing GitHub V3
//! carrier can use these exact endpoints. There is no network listener here.
//! Independently trusted admission backend is mandatory: transport authentication
//! at this boundary does not confer an execution grant or widen owner scope.
#![cfg(target_os = "linux")]
use crate::https_ingress_crypto::{ClientHello, EncryptedMessage, SecureOperation, ServerSessions};
use crate::tunnel_discovery::{self, bytes};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_INNER_RECEIPT: usize = 1024 * 1024 + 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload_json: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckEnvelope {
    envelope: Envelope,
    delivery_ack: Value,
}

/// Created only by the authenticated wire handler. Backend still must run
/// the existing owner-scope and current admission/ACK validation on raw().
pub struct TransportVerified<'a> {
    provider: &'a str,
    client_pin: &'a str,
    operation: SecureOperation,
    raw: &'a [u8],
    payload: Value,
}
impl<'a> TransportVerified<'a> {
    pub fn provider(&self) -> &str { self.provider }
    pub fn client_pin(&self) -> &str { self.client_pin }
    pub fn operation(&self) -> SecureOperation { self.operation }
    pub fn raw(&self) -> &[u8] { self.raw }
    pub fn payload(&self) -> &Value { &self.payload }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError { Refused, Unavailable }

/// Trusted, in-process interface. current_client_pin must return the current
/// owner-enrolled pin, not a pin supplied by the remote caller.
/// authorize_and_handle must independently authenticate the exact signed scope,
/// apply the existing admission/duplicate/receipt/ACK policy and return an
/// observation of the durable queue. No fallback or permissive implementation
/// is provided.
pub trait AdmissionBackend {
    fn current_client_pin(&self, provider: &str) -> Result<String, BackendError>;
    fn authorize_and_handle(
        &mut self,
        request: &TransportVerified<'_>,
        now: u64,
    ) -> Result<BackendReply, BackendError>;
}

pub struct BackendReply {
    pub http_code: u16,
    pub body: Value,
}

fn denied(code: u16, status: &str) -> (u16, Value) {
    (code, json!({"status": status}))
}
fn digest(v: Option<&str>) -> bool {
    v.is_some_and(|s| bytes::<32>(s).is_ok())
}
fn verify_envelope<'a>(
    provider: &'a str,
    client_pin: &'a str,
    operation: SecureOperation,
    raw: &'a [u8],
    now: u64,
) -> Result<TransportVerified<'a>, BackendError> {
    let env: Envelope = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(_) if operation == SecureOperation::Status => {
            let wrapper: AckEnvelope = serde_json::from_slice(raw).map_err(|_| BackendError::Refused)?;
            if !wrapper.delivery_ack.is_object() { return Err(BackendError::Refused); }
            // Raw wrapper is passed unchanged to existing independent ACK checks.
            wrapper.envelope
        }
        Err(_) => return Err(BackendError::Refused),
    };
    let payload: Value = serde_json::from_str(&env.payload_json).map_err(|_| BackendError::Refused)?;
    if serde_json::to_string(&payload).map_err(|_| BackendError::Refused)? != env.payload_json
        || payload["schema_version"].as_u64() != Some(2)
        || payload["provider"].as_str() != Some(provider)
        || !payload["request"].is_object()
        || payload["request"]["id"].as_str().is_none()
    {
        return Err(BackendError::Refused);
    }
    let issued = payload["issued_at"].as_u64().ok_or(BackendError::Refused)?;
    let expires = payload["expires_at"].as_u64().ok_or(BackendError::Refused)?;
    if issued > now.saturating_add(5) || now.saturating_sub(issued) > 60
        || expires <= now || expires <= issued || expires - issued > 60
    {
        return Err(BackendError::Refused);
    }
    let pin = bytes::<32>(client_pin).map_err(|_| BackendError::Refused)?;
    let sig = bytes::<64>(&env.signature).map_err(|_| BackendError::Refused)?;
    let message = format!("ECLIPSE_HTTPS_INGRESS_V2\n{}\n{}\n", operation.name(), env.payload_json);
    UnparsedPublicKey::new(&ED25519, pin).verify(message.as_bytes(), &sig)
        .map_err(|_| BackendError::Refused)?;
    Ok(TransportVerified { provider, client_pin, operation, raw, payload })
}

fn sign_backend_reply(
    key: &Ed25519KeyPair, request: &TransportVerified<'_>, reply: BackendReply,
) -> Result<(u16, Vec<u8>), BackendError> {
    let body = reply.body;
    let status = body["status"].as_str().ok_or(BackendError::Unavailable)?;
    if !matches!(status, "accepted" | "approved" | "queued" | "running" |
        "completed" | "failed" | "busy" | "hold" | "unknown" | "review_required")
        || body["id"].as_str() != request.payload["request"]["id"].as_str()
        || !digest(body["fingerprint"].as_str()) || !digest(body["scope_binding"].as_str())
    {
        return Err(BackendError::Unavailable);
    }
    let expected_code = match status { "busy" => 503, "review_required" => 409, _ => 200 };
    if reply.http_code != expected_code { return Err(BackendError::Unavailable); }
    let terminal = matches!(status, "completed" | "failed");
    if terminal {
        if !digest(body["receipt_digest"].as_str()) || !body["receipt"].is_object() {
            return Err(BackendError::Unavailable);
        }
    } else if body.get("receipt").is_some() || body.get("receipt_digest").is_some() {
        return Err(BackendError::Unavailable);
    }
    let raw = serde_json::to_string(&body).map_err(|_| BackendError::Unavailable)?;
    if raw.len() > MAX_INNER_RECEIPT { return Err(BackendError::Unavailable); }
    let message = format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V2\n{raw}\n");
    let signature: String = key.sign(message.as_bytes()).as_ref().iter()
        .map(|b| format!("{b:02x}")).collect();
    let signed = serde_json::to_vec(&json!({"receipt_json":raw,"signature":signature}))
        .map_err(|_| BackendError::Unavailable)?;
    Ok((reply.http_code, signed))
}

pub struct SharedIngress<B> {
    key: Ed25519KeyPair,
    sessions: ServerSessions,
    backend: B,
}
impl<B: AdmissionBackend> SharedIngress<B> {
    pub fn new(key: Ed25519KeyPair, backend: B) -> Self {
        Self { key, sessions: ServerSessions::new(), backend }
    }
    pub fn handle(&mut self, method: &str, path: &str, body: &[u8], now: u64) -> (u16, Value) {
        if method == "GET" && path == "/health" {
            return (200, json!({"status":"ok","service":"eclipse-https-ingress",
                "protocol":1,"server_public_key":tunnel_discovery::public_key(&self.key)}));
        }
        if method != "POST" { return denied(404, "not_found"); }
        if path == "/v2/hello" {
            let Ok(hello) = ClientHello::parse(body) else { return denied(400, "invalid_handshake") };
            let Ok(pin) = self.backend.current_client_pin(&hello.provider) else {
                return denied(403, "authorization_refused");
            };
            return match self.sessions.begin(&hello, &pin, &self.key, now) {
                Ok(v) => (200, serde_json::to_value(v).unwrap_or(Value::Null)),
                Err(_) => denied(403, "handshake_refused"),
            };
        }
        let op = match path {
            "/v2/submit" => SecureOperation::Submit,
            "/v2/status" => SecureOperation::Status,
            _ => return denied(404, "not_found"),
        };
        let Ok(frame) = EncryptedMessage::parse_request(body) else { return denied(400, "invalid_encrypted_request") };
        let Ok((provider, pin, plain, sealer)) = self.sessions.accept(&frame, op, now) else {
            return denied(403, "encrypted_request_refused");
        };
        // The enrolled pin must remain current between HELLO and dispatch.
        if self.backend.current_client_pin(&provider).ok().as_deref() != Some(pin.as_str()) {
            return denied(403, "authorization_refused");
        }
        let Ok(verified) = verify_envelope(&provider, &pin, op, &plain, now) else {
            return denied(403, "authorization_refused");
        };
        let reply = match self.backend.authorize_and_handle(&verified, now) {
            Ok(reply) => reply,
            Err(BackendError::Refused) => return denied(403, "authorization_refused"),
            Err(BackendError::Unavailable) => return denied(503, "admission_unavailable"),
        };
        let Ok((code, signed)) = sign_backend_reply(&self.key, &verified, reply) else {
            return denied(503, "receipt_unavailable");
        };
        match sealer.seal(&signed) {
            Ok(v) => (code, serde_json::to_value(v).unwrap_or(Value::Null)),
            Err(_) => denied(503, "receipt_unavailable"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https_ingress_crypto::{ClientPending, ResponseOpener, ServerHello};
    fn key(n: u8) -> Ed25519KeyPair { Ed25519KeyPair::from_seed_unchecked(&[n;32]).unwrap() }
    struct FixtureBackend { pin: String, calls: usize, allowed: bool }
    impl AdmissionBackend for FixtureBackend {
        fn current_client_pin(&self, provider: &str) -> Result<String, BackendError> {
            if provider == "chatgpt" { Ok(self.pin.clone()) } else { Err(BackendError::Refused) }
        }
        fn authorize_and_handle(&mut self, request: &TransportVerified<'_>, _: u64) -> Result<BackendReply, BackendError> {
            self.calls += 1;
            if !self.allowed || request.payload()["request"]["action"] != "list_files" {
                return Err(BackendError::Refused);
            }
            // Test-only observation; no execution, ACK or real receipt.
            Ok(BackendReply { http_code: 409, body: json!({
                "id":request.payload()["request"]["id"],"status":"review_required",
                "fingerprint":"a".repeat(64),"scope_binding":"b".repeat(64)
            }) })
        }
    }
    fn setup() -> SharedIngress<FixtureBackend> {
        SharedIngress::new(key(2), FixtureBackend { pin: tunnel_discovery::public_key(&key(1)), calls:0, allowed:true })
    }
    fn envelope(k: &Ed25519KeyPair, operation: SecureOperation, provider: &str) -> Vec<u8> {
        let raw = serde_json::to_string(&json!({"schema_version":2,"provider":provider,
            "issued_at":100,"expires_at":130,"request":{"id":"fixture_status_01","action":"list_files"}})).unwrap();
        let msg = format!("ECLIPSE_HTTPS_INGRESS_V2\n{}\n{}\n", operation.name(), raw);
        let sig: String = k.sign(msg.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        serde_json::to_vec(&json!({"payload_json":raw,"signature":sig})).unwrap()
    }
    fn frame(s: &mut SharedIngress<FixtureBackend>, op: SecureOperation, plaintext:&[u8]) -> (Vec<u8>, ResponseOpener) {
        let (h,p) = ClientPending::begin("chatgpt",op,&key(1),100).unwrap();
        let (code,reply) = s.handle("POST","/v2/hello",&serde_json::to_vec(&h).unwrap(),100);
        assert_eq!(code,200);
        let reply:ServerHello = serde_json::from_value(reply).unwrap();
        let (message,opener) = p.finish(&reply,&tunnel_discovery::public_key(&key(2)),100).unwrap().seal(plaintext,100).unwrap();
        (serde_json::to_vec(&message).unwrap(),opener)
    }
    #[test]
    fn original_wire_roundtrip_returns_signed_bound_observation_once() {
        let mut s=setup();
        let (wire,opener)=frame(&mut s,SecureOperation::Status,&envelope(&key(1),SecureOperation::Status,"chatgpt"));
        let (code,reply)=s.handle("POST","/v2/status",&wire,100);
        assert_eq!(code,409);
        let encrypted:EncryptedMessage=serde_json::from_value(reply).unwrap();
        let raw=opener.open(&encrypted).unwrap();
        let signed:Value=serde_json::from_slice(&raw).unwrap();
        let receipt=signed["receipt_json"].as_str().unwrap();
        let msg=format!("ECLIPSE_HTTPS_INGRESS_RECEIPT_V2\n{receipt}\n");
        let pin=bytes::<32>(&tunnel_discovery::public_key(&key(2))).unwrap();
        UnparsedPublicKey::new(&ED25519,pin).verify(msg.as_bytes(),&bytes::<64>(signed["signature"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(receipt).unwrap()["status"],"review_required");
        assert_eq!(s.handle("POST","/v2/status",&wire,100).0,403);
        assert_eq!(s.backend.calls,1);
    }
    #[test]
    fn signed_inner_provider_and_operation_and_key_cannot_be_substituted() {
        let mut s=setup();
        for raw in [
            envelope(&key(3),SecureOperation::Submit,"chatgpt"),
            envelope(&key(1),SecureOperation::Status,"chatgpt"),
            envelope(&key(1),SecureOperation::Submit,"gemini"),
        ] {
            let (wire,_)=frame(&mut s,SecureOperation::Submit,&raw);
            assert_eq!(s.handle("POST","/v2/submit",&wire,100).0,403);
        }
        assert_eq!(s.backend.calls,0);
    }
    #[test]
    fn pin_rotation_after_hello_and_missing_admission_fail_closed() {
        let mut s=setup();
        let raw=envelope(&key(1),SecureOperation::Submit,"chatgpt");
        let (wire,_)=frame(&mut s,SecureOperation::Submit,&raw);
        s.backend.pin=tunnel_discovery::public_key(&key(3));
        assert_eq!(s.handle("POST","/v2/submit",&wire,100).0,403);
        assert_eq!(s.backend.calls,0);
        s.backend.pin=tunnel_discovery::public_key(&key(1));
        s.backend.allowed=false;
        let (wire,_)=frame(&mut s,SecureOperation::Submit,&raw);
        assert_eq!(s.handle("POST","/v2/submit",&wire,100).0,403);
        assert_eq!(s.backend.calls,1);
    }
}
