//! Exact owner-enrolled request signing for an Instant native-list intent.
//! This is the local signer portion of the future TrustedV3Client; no network
//! operations, raw arbitrary commands, new grants, or key export. The calling
//! host must verify the actual active signed generation before supplying setup
//! and signer, and must retain the existing V3 receipt/ACK verification.
use auth_core::{
    https_ingress::{self, Envelope, Operation, DeliveryAckEnvelope},
    owner_capabilities::{CapabilityAction, CapabilityRequest},
    tunnel_discovery_state,
};
use recovery_core::{instant_gateway::BoundIntent, tunnel_discovery};
use ring::signature::Ed25519KeyPair;
use serde_json::{json,Value};
use std::{fs::{self,File,OpenOptions},io::Write,os::unix::fs::OpenOptionsExt,path::{Path,PathBuf},
    time::{SystemTime,UNIX_EPOCH}};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error { Refused, AlreadyReserved, Storage, Malformed, Expired, Verification }
type R<T>=Result<T,Error>;
fn now()->R<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|Error::Expired)}
fn field<'a>(v:&'a Value,k:&str)->R<&'a str>{v[k].as_str().ok_or(Error::Malformed)}
fn digest(s:&str)->R<()>{tunnel_discovery::bytes::<32>(s).map_err(|_|Error::Malformed)?;Ok(())}
fn id_ok(s:&str)->bool{(8..=64).contains(&s.len())&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}

pub struct Factory<'a>{setup:&'a Value,key:&'a Ed25519KeyPair,private_dir:PathBuf}
impl<'a> Factory<'a>{
    /// Host supplies the actual independently verified signed setup and the
    /// owner-controlled key object. Private request records survive sessions.
    pub fn new(setup:&'a Value,key:&'a Ed25519KeyPair,private_dir:&Path)->R<Self>{
        tunnel_discovery_state::private_dir(private_dir).map_err(|_|Error::Storage)?;
        if setup["scope"]["schema_version"].as_u64()!=Some(2)||
           !setup["scope"]["registered_only"].is_object(){return Err(Error::Refused)}
        Ok(Self{setup,key,private_dir:private_dir.into()})
    }
    fn binding(&self,intent:&BoundIntent)->R<(&str,&str)>{
        if !id_ok(intent.id())||field(self.setup,"server_public_key")?!=intent.server_pin()||
           field(self.setup,"transport_scope_digest")?!=intent.scope_digest()||
           tunnel_discovery::public_key(self.key)!=intent.signer_pin(){return Err(Error::Refused)}
        let registered=&self.setup["scope"]["registered_only"];
        let registry=field(registered,"registry_digest")?;
        let cap=&registered["capability_scope"];
        let policy=field(cap,"policy_digest")?;
        digest(registry)?;digest(policy)?;
        if !cap["bindings"].as_array().is_some_and(|values|values.iter().any(|b|
            b["provider"]=="chatgpt"&&b["root_alias"].as_str()==Some(intent.root_alias())&&
            b["capability_id"].as_str()==Some(intent.capability_id()))){return Err(Error::Refused)}
        Ok((registry,policy))
    }
    fn path(&self,intent:&BoundIntent)->R<PathBuf>{
        if !id_ok(intent.id()){return Err(Error::Malformed)}
        Ok(self.private_dir.join(format!("{}.signed-intent.json",intent.id())))
    }
    /// Reserve and persist exact original request BEFORE any transport call.
    /// Existing file always means status-only recovery, never sign a submit.
    pub fn sign_initial(&self,intent:&BoundIntent)->R<Envelope>{
        let (registry,policy)=self.binding(intent)?;
        let t=now()?;let expires=intent.deadline().min(t.saturating_add(90));
        if expires<=t.saturating_add(5){return Err(Error::Expired)}
        let path=self.path(intent)?;
        match fs::symlink_metadata(&path){
            Ok(_)=>return Err(Error::AlreadyReserved),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            Err(_)=>return Err(Error::Storage),
        }
        let cap=CapabilityRequest{schema_version:1,id:intent.id().into(),provider:"chatgpt".into(),
            root_alias:intent.root_alias().into(),policy_sha256:policy.into(),capability_id:intent.capability_id().into(),
            issued_at:t,expires_at:expires,action:CapabilityAction::NativeList{relative:intent.relative().into()}};
        let raw=serde_json::to_string(&cap).map_err(|_|Error::Malformed)?;
        let fingerprint=cap.fingerprint().map_err(|_|Error::Malformed)?;
        let request=json!({"id":intent.id(),"action":"run_capability","capability_json":raw,"device_requirement":"background"});
        let envelope=https_ingress::sign_parity(self.setup,self.key,"chatgpt",intent.root_alias(),None,Some(registry),
            &request,Operation::Submit).map_err(|_|Error::Refused)?;
        let record=json!({"schema_version":1,"intent_fingerprint":intent.fingerprint(),"capability_fingerprint":fingerprint,
            "scope_digest":intent.scope_digest(),"server_pin":intent.server_pin(),"signer_pin":intent.signer_pin(),
            "request":request,"submit_envelope":envelope});
        let bytes=serde_json::to_vec(&record).map_err(|_|Error::Malformed)?;
        write_new(&path,&bytes)?;
        serde_json::from_value(record["submit_envelope"].clone()).map_err(|_|Error::Malformed)
    }
    fn load(&self,intent:&BoundIntent)->R<(String,Value,Envelope)>{
        let (registry,_)=self.binding(intent)?;
        let raw=tunnel_discovery_state::read_private(&self.path(intent)?,64*1024).map_err(|_|Error::Storage)?;
        let record:Value=serde_json::from_slice(&raw).map_err(|_|Error::Malformed)?;
        if record["schema_version"].as_u64()!=Some(1)||field(&record,"intent_fingerprint")?!=intent.fingerprint()||
           field(&record,"scope_digest")?!=intent.scope_digest()||field(&record,"server_pin")?!=intent.server_pin()||
           field(&record,"signer_pin")?!=intent.signer_pin(){return Err(Error::Verification)}
        let request=record["request"].clone();
        if request["id"].as_str()!=Some(intent.id())||request["action"]!="run_capability"||
           request["device_requirement"]!="background"{return Err(Error::Verification)}
        let cap=CapabilityRequest::parse(field(&request,"capability_json")?.as_bytes()).map_err(|_|Error::Verification)?;
        if cap.schema_version!=1||cap.id!=intent.id()||cap.provider!="chatgpt"||
           cap.root_alias!=intent.root_alias()||cap.capability_id!=intent.capability_id()||
           cap.fingerprint().map_err(|_|Error::Verification)?!=field(&record,"capability_fingerprint")?||
           cap.action!=(CapabilityAction::NativeList{relative:intent.relative().into()}){return Err(Error::Verification)}
        let envelope:Envelope=serde_json::from_value(record["submit_envelope"].clone()).map_err(|_|Error::Verification)?;
        let signed:Value=serde_json::from_str(&envelope.payload_json).map_err(|_|Error::Verification)?;
        if signed["request"]!=request||signed["transport_scope_digest"].as_str()!=Some(intent.scope_digest())||
           signed["root_alias"].as_str()!=Some(intent.root_alias())||signed["provider"]!="chatgpt"{
            return Err(Error::Verification)
        }
        Ok((registry.to_owned(),request,envelope))
    }
    /// Exact original logical ID and capability payload, with a new signed
    /// STATUS envelope. Never reconstruct issuance or capability fingerprint.
    pub fn sign_status(&self,intent:&BoundIntent)->R<Envelope>{
        let (registry,request,_)=self.load(intent)?;
        https_ingress::sign_parity(self.setup,self.key,"chatgpt",intent.root_alias(),None,Some(&registry),
            &request,Operation::Status).map_err(|_|Error::Refused)
    }
    /// Actual terminal signature must pass the original verifier before
    /// generating a signed same-ID delivery acknowledgment.
    pub fn sign_delivery_ack(&self,intent:&BoundIntent,verified_response:&[u8])->R<DeliveryAckEnvelope>{
        let (_,_,original)=self.load(intent)?;
        https_ingress::sign_verified_delivery_ack(self.setup,self.key,&original,verified_response).map_err(|_|Error::Verification)
    }
}
fn write_new(path:&Path,bytes:&[u8])->R<()>{
    if bytes.len()>64*1024{return Err(Error::Malformed)}
    let parent=path.parent().ok_or(Error::Storage)?;
    tunnel_discovery_state::private_dir(parent).map_err(|_|Error::Storage)?;
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .map_err(|e|if e.kind()==std::io::ErrorKind::AlreadyExists{Error::AlreadyReserved}else{Error::Storage})?;
    // If write or fsync fails, retain partial immutable reservation; no replay.
    f.write_all(bytes).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;
    File::open(parent).and_then(|d|d.sync_all()).map_err(|_|Error::Storage)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn durable_original_input_is_never_overwritten(){
        let mut dir=std::env::temp_dir();
        dir.push(format!("eclipse-native-list-store-{}-{}",std::process::id(),
            std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&dir).unwrap();fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).unwrap();
        let dir=dir.canonicalize().unwrap();let p=dir.join("fixture.signed-intent.json");
        write_new(&p,b"original").unwrap();
        assert_eq!(write_new(&p,b"different").unwrap_err(),Error::AlreadyReserved);
        assert_eq!(tunnel_discovery_state::read_private(&p,1024).unwrap(),b"original");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn native_list_payload_uses_exact_existing_typed_capability_fingerprint(){
        let c=CapabilityRequest{schema_version:1,id:"fixture-list-01".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),
            policy_sha256:"a".repeat(64),capability_id:"fixture-list".into(),issued_at:100,expires_at:160,
            action:CapabilityAction::NativeList{relative:"project/src".into()}};
        let raw=serde_json::to_string(&c).unwrap();
        let parsed=CapabilityRequest::parse(raw.as_bytes()).unwrap();
        assert_eq!(parsed.fingerprint().unwrap(),c.fingerprint().unwrap());
        let mut changed=parsed;changed.issued_at+=1;
        assert_ne!(changed.fingerprint().unwrap(),c.fingerprint().unwrap());
    }
}
