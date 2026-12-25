//! Native filesystem dispatch wire. Same domain-separated format for the
//! existing shared gate issuer and the native supervisor. No root paths in
//! requests; exact request/grant/proof/route bindings must come from the
//! already consumed durable dispatcher permit, not a remote sender.
use ring::{digest,signature::{self,Ed25519KeyPair}};
use serde::{Serialize,Deserialize};

pub const MAX_ENVELOPE:usize=32_768;
pub const MAX_RECEIPT:usize=24_000;
pub const MAX_TEXT:usize=8_192;
const GRANT_DOMAIN:&[u8]=b"ECLIPSE-NATIVE-FS-GRANT-V1\0";
const RECEIPT_DOMAIN:&[u8]=b"ECLIPSE-NATIVE-FS-RECEIPT-V1\0";
const ACK_DOMAIN:&[u8]=b"ECLIPSE-NATIVE-FS-PUBLICATION-ACK-V1\0";

#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Provider{Chatgpt,Gemini}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Operation{NativeRead,NativeList,NativeCreateNew}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(tag="operation",rename_all="snake_case",deny_unknown_fields)]
pub enum Action{
    NativeRead{relative:String,start_line:u64,line_count:u64},
    NativeList{relative:String},
    NativeCreateNew{relative:String,text:String,content_sha256:String},
}
impl Action{
    pub fn operation(&self)->Operation{match self{Self::NativeRead{..}=>Operation::NativeRead,Self::NativeList{..}=>Operation::NativeList,Self::NativeCreateNew{..}=>Operation::NativeCreateNew}}
    pub fn relative(&self)->&str{match self{Self::NativeRead{relative,..}|Self::NativeList{relative}|Self::NativeCreateNew{relative,..}=>relative}}
    pub fn valid(&self)->bool{
        let p=self.relative();
        if p.len()>4096||p.starts_with('/')||p.starts_with('~')||p.contains('\\')||p.chars().any(char::is_control)||p.trim()!=p{return false}
        if p.is_empty(){return matches!(self,Self::NativeList{..})}
        if p.split('/').any(|s|s.is_empty()||s=="."||s==".."){return false}
        match self{
            Self::NativeRead{start_line,line_count,..}=>*start_line>0&&*start_line<=2_000_000&&*line_count>0&&*line_count<=2000,
            Self::NativeList{..}=>true,
            Self::NativeCreateNew{text,content_sha256,..}=>text.len()<=MAX_TEXT&&hex_valid(content_sha256,32)&&hash(text.as_bytes())==*content_sha256,
        }
    }
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant{
    pub schema_version:u32,pub provider:Provider,pub request_id:String,pub grant_id:String,
    pub request_fingerprint:String,pub proof_digest:String,pub global_gate_digest:String,
    pub route_digest:String,pub bridge_root_policy_digest:String,pub native_policy_digest:String,
    pub root_alias:String,pub issued_at:u64,pub expires_at:u64,pub action:Action,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGrant{pub grant:Grant,pub signature:String}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Status{Completed,Failed,Uncertain}
#[derive(Clone,Debug,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt{
    pub schema_version:u32,pub grant_digest:String,pub provider:Provider,
    pub request_id:String,pub grant_id:String,pub request_fingerprint:String,
    pub proof_digest:String,pub global_gate_digest:String,pub route_digest:String,
    pub bridge_root_policy_digest:String,pub native_policy_digest:String,pub root_alias:String,
    pub operation:Operation,pub status:Status,pub code:String,pub result:serde_json::Value,
}
#[derive(Clone,Debug,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt{pub receipt:Receipt,pub signature:String}

pub fn hash(bytes:&[u8])->String{hex(digest::digest(&digest::SHA256,bytes).as_ref())}
pub fn hex(bytes:&[u8])->String{bytes.iter().map(|n|format!("{n:02x}")).collect()}
pub fn hex_valid(s:&str,len:usize)->bool{s.len()==len*2&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
pub fn decode(s:&str,len:usize)->Option<Vec<u8>>{if !hex_valid(s,len){return None} (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).ok()).collect()}
pub fn valid_id(s:&str,max:usize)->bool{!s.is_empty()&&s.len()<=max&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'||b==b'.')}
fn bytes<T:Serialize>(prefix:&[u8],x:&T)->Option<Vec<u8>>{
    let b=serde_json::to_vec(x).ok()?;
    let mut out=Vec::with_capacity(prefix.len()+b.len());out.extend_from_slice(prefix);out.extend_from_slice(&b);Some(out)
}
fn verify<T:Serialize>(domain:&[u8],body:&T,sig:&str,key:&str)->bool{
    let (Some(sig),Some(key),Some(msg))=(decode(sig,64),decode(key,32),bytes(domain,body))else{return false};
    signature::UnparsedPublicKey::new(&signature::ED25519,key).verify(&msg,&sig).is_ok()
}
impl Grant{
    pub fn valid(&self)->bool{
        self.schema_version==1&&valid_id(&self.request_id,128)&&valid_id(&self.grant_id,128)&&valid_id(&self.root_alias,64)&&
        [&self.request_fingerprint,&self.proof_digest,&self.global_gate_digest,&self.route_digest,&self.bridge_root_policy_digest,&self.native_policy_digest].iter().all(|s|hex_valid(s,32))&&
        self.issued_at<self.expires_at&&self.expires_at-self.issued_at<=300&&self.action.valid()
    }
    pub fn fresh(&self,now:u64)->bool{self.issued_at<=now&&now<self.expires_at}
    pub fn digest(&self)->Option<String>{Some(hash(&bytes(GRANT_DOMAIN,self)?))}
}
impl SignedGrant{
    /// Sign only in the existing dispatcher after its exact global permit was
    /// consumed, local reservation and RUNNING transition succeeded.
    pub fn sign_after_gate(grant:Grant,key:&Ed25519KeyPair)->Option<Self>{
        if !grant.valid(){return None}
        let sig=hex(key.sign(&bytes(GRANT_DOMAIN,&grant)?).as_ref());Some(Self{grant,signature:sig})
    }
    pub fn verify(&self,key:&str)->bool{self.grant.valid()&&verify(GRANT_DOMAIN,&self.grant,&self.signature,key)}
}
impl Receipt{
    pub fn for_grant(g:&Grant,status:Status,code:&str,result:serde_json::Value)->Option<Self>{
        Some(Self{schema_version:1,grant_digest:g.digest()?,provider:g.provider,request_id:g.request_id.clone(),grant_id:g.grant_id.clone(),request_fingerprint:g.request_fingerprint.clone(),proof_digest:g.proof_digest.clone(),global_gate_digest:g.global_gate_digest.clone(),route_digest:g.route_digest.clone(),bridge_root_policy_digest:g.bridge_root_policy_digest.clone(),native_policy_digest:g.native_policy_digest.clone(),root_alias:g.root_alias.clone(),operation:g.action.operation(),status,code:code.into(),result})
    }
    pub fn matches(&self,g:&Grant)->bool{
        Self::for_grant(g,self.status,&self.code,self.result.clone()).as_ref()==Some(self)&&
        valid_id(&self.code,64)
    }
}
impl SignedReceipt{
    pub fn sign(receipt:Receipt,key:&Ed25519KeyPair)->Option<Self>{
        let signature=hex(key.sign(&bytes(RECEIPT_DOMAIN,&receipt)?).as_ref());
        let signed=Self{receipt,signature};
        if serde_json::to_vec(&signed).ok()?.len()>MAX_RECEIPT{return None}
        Some(signed)
    }
    /// Existing dispatcher must use this verification before its terminal row
    /// and publication; Uncertain is NEVER a terminal execution success.
    pub fn verify_for(&self,key:&str,g:&Grant)->bool{
        self.receipt.matches(g)&&verify(RECEIPT_DOMAIN,&self.receipt,&self.signature,key)
            &&serde_json::to_vec(self).is_ok_and(|b|b.len()<=MAX_RECEIPT)
    }
}

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack{
    pub schema_version:u32,pub provider:Provider,pub request_id:String,pub grant_id:String,
    pub grant_digest:String,pub envelope_sha256:String,pub signed_receipt_sha256:String,
    pub verified_publication_digest:String,pub route_digest:String,pub bridge_root_policy_digest:String,
    pub native_policy_digest:String,pub grant_expires_at:u64,pub acknowledged_at:u64,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAck{pub ack:Ack,pub signature:String}
impl Ack{
    pub fn valid(&self)->bool{
        self.schema_version==1&&valid_id(&self.request_id,128)&&valid_id(&self.grant_id,128)&&
        [&self.grant_digest,&self.envelope_sha256,&self.signed_receipt_sha256,&self.verified_publication_digest,
         &self.route_digest,&self.bridge_root_policy_digest,&self.native_policy_digest].iter().all(|s|hex_valid(s,32))
    }
    /// Only call from existing durable-terminal AND authenticated-publication
    /// confirmation path. A status poll, accepted request, or uncertain
    /// transport response is not permission to compact native records.
    pub fn for_verified_publication(g:&Grant,envelope:&[u8],signed_receipt:&[u8],receipt_key:&str,verified_publication_digest:&str,now:u64)->Option<Self>{
        let original:SignedGrant=serde_json::from_slice(envelope).ok()?;
        let r:SignedReceipt=serde_json::from_slice(signed_receipt).ok()?;
        if original.grant!=*g||!r.verify_for(receipt_key,g)||r.receipt.status==Status::Uncertain||now<g.issued_at{return None}
        let ack=Self{schema_version:1,provider:g.provider,request_id:g.request_id.clone(),grant_id:g.grant_id.clone(),
            grant_digest:g.digest()?,envelope_sha256:hash(envelope),signed_receipt_sha256:hash(signed_receipt),
            verified_publication_digest:verified_publication_digest.into(),route_digest:g.route_digest.clone(),
            bridge_root_policy_digest:g.bridge_root_policy_digest.clone(),native_policy_digest:g.native_policy_digest.clone(),
            grant_expires_at:g.expires_at,acknowledged_at:now};
        if !ack.valid(){return None}Some(ack)
    }
    pub fn matches(&self,g:&Grant,envelope:&[u8],receipt:&[u8],receipt_key:&str)->bool{
        Self::for_verified_publication(g,envelope,receipt,receipt_key,&self.verified_publication_digest,self.acknowledged_at).as_ref()==Some(self)
    }
}
impl SignedAck{
    pub fn sign_after_publication(ack:Ack,key:&Ed25519KeyPair)->Option<Self>{
        if !ack.valid(){return None}
        let signature=hex(key.sign(&bytes(ACK_DOMAIN,&ack)?).as_ref());Some(Self{ack,signature})
    }
    pub fn verify(&self,issuer_key:&str)->bool{self.ack.valid()&&verify(ACK_DOMAIN,&self.ack,&self.signature,issuer_key)}
}
