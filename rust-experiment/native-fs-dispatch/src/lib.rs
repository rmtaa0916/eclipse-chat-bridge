//! Native-side one-shot dispatcher. No independent remote approval,
//! no sockets, no shell or command execution. The enrolled issuer must be
//! the existing dispatcher after its one-use permit is durably consumed.
//! Journal and target roots are separately owner-selected native physical
//! paths. Native primitive's trusted same-UID topology assumptions apply.
pub mod wire;
use eclipse_native_posix_fixture::{NativeRoot,RootIdentity,Error as FsError};
use ring::signature::{Ed25519KeyPair,KeyPair};
use serde::{Serialize,Deserialize};
use std::{fs::{self,OpenOptions},io::Read,os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{SystemTime,UNIX_EPOCH,Instant,Duration}};
use wire::{Action,Operation,Provider,Grant,SignedGrant,Receipt,SignedReceipt,SignedAck,Ack,Status};

const MAX_POLICY:usize=65_536;
const MAX_ROOTS:usize=16;
const MAX_RESULT:usize=2048;
const MAX_FILE:usize=2_000_000;
// Pilot storage bound; authenticated retention/ack compaction must be wired
// with the production receipt publisher before continuous high-volume use.
const MAX_JOURNAL_FILES:usize=240;
const MAX_DRAIN:usize=4;
const DRAIN_BUDGET:Duration=Duration::from_secs(3);
const MAX_ACK_DRAIN:usize=16;
const MAX_ACK:usize=8192;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Policy,Signature,Scope,Expired,Held,Journal,Receipt,Key,Io}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin{pub physical:PathBuf,pub dev:u64,pub ino:u64,pub uid:u32}
impl Pin{
    fn open(&self)->Result<NativeRoot,Error>{
        NativeRoot::open(&self.physical,RootIdentity{device:self.dev,inode:self.ino,uid:self.uid}).map_err(|_|Error::Scope)
    }
    fn open_private(&self)->Result<NativeRoot,Error>{
        let m=fs::symlink_metadata(&self.physical).map_err(|_|Error::Policy)?;
        if !m.is_dir()||m.mode()&0o777!=0o700||(m.dev(),m.ino(),m.uid())!=(self.dev,self.ino,self.uid){return Err(Error::Policy)}
        self.open()
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule{pub alias:String,pub pin:Pin,pub providers:Vec<Provider>,pub operations:Vec<Operation>}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPolicy{
    pub schema_version:u32,
    pub issuer_public_key:String,pub receipt_public_key:String,
    pub route_digest:String,pub bridge_root_policy_digest:String,
    pub expires_at:u64,pub journal:Pin,pub ipc:Pin,pub rules:Vec<Rule>,
}
impl OwnerPolicy{
    fn valid(&self)->bool{
        !self.journal.physical.starts_with(&self.ipc.physical)&&!self.ipc.physical.starts_with(&self.journal.physical)&&
        self.schema_version==1&&wire::hex_valid(&self.issuer_public_key,32)&&wire::hex_valid(&self.receipt_public_key,32)&&
        self.issuer_public_key!=self.receipt_public_key&&wire::hex_valid(&self.route_digest,32)&&wire::hex_valid(&self.bridge_root_policy_digest,32)&&
        !self.rules.is_empty()&&self.rules.len()<=MAX_ROOTS&&self.rules.iter().enumerate().all(|(i,r)|{
            wire::valid_id(&r.alias,64)&&!r.providers.is_empty()&&!r.operations.is_empty()&&
            r.pin.physical.is_absolute()&&r.pin.uid==unsafe{libc::geteuid()}&&
            !self.rules[..i].iter().any(|p|p.alias==r.alias)&&
            // Never permit remotely accessing the private receipt journal.
            r.pin.physical!=self.journal.physical&&!self.journal.physical.starts_with(&r.pin.physical)&&!r.pin.physical.starts_with(&self.journal.physical)&&
            !self.ipc.physical.starts_with(&r.pin.physical)&&!r.pin.physical.starts_with(&self.ipc.physical)
        })
    }
    fn rule(&self,g:&Grant)->Option<&Rule>{
        self.rules.iter().find(|r|r.alias==g.root_alias&&r.providers.contains(&g.provider)&&r.operations.contains(&g.action.operation()))
    }
}
// These are explicit local owner-controlled configuration paths, not request
// fields. Require canonical physical, non-symlink paths and private regular file.
fn local_read(path:&Path,limit:usize)->Result<Vec<u8>,Error>{
    if !path.is_absolute()||fs::canonicalize(path).map_err(|_|Error::Io)?!=path{return Err(Error::Policy)}
    let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::Io)?;
    let m=f.metadata().map_err(|_|Error::Io)?;
    if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o077!=0||m.len()>limit as u64{return Err(Error::Policy)}
    let mut bytes=Vec::new();Read::by_ref(&mut f).take((limit+1) as u64).read_to_end(&mut bytes).map_err(|_|Error::Io)?;
    let after=f.metadata().map_err(|_|Error::Io)?;
    if bytes.len()>limit||bytes.len() as u64!=m.len()||
      (m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec(),m.mode(),m.nlink())!=
      (after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec(),after.mode(),after.nlink()){return Err(Error::Policy)}
    Ok(bytes)
}
fn now()->Result<u64,Error>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|Error::Io)}
fn name(prefix:&str,value:&str)->String{format!("{prefix}-{}.json",wire::hash(value.as_bytes()))}
fn request_key(provider:Provider,route:&str,id:&str)->String{format!("{provider:?}:{route}:{id}")}
fn claim_bytes(grant_digest:&str,request_id:&str,grant_id:&str)->Result<Vec<u8>,Error>{
    serde_json::to_vec(&serde_json::json!({"grant_digest":grant_digest,"request_id":request_id,"grant_id":grant_id})).map_err(|_|Error::Journal)
}
fn retire_hash(root:&NativeRoot,name:&str,expected_hash:&str)->Result<bool,Error>{
    if root.internal_record_absent(name).map_err(|_|Error::Held)?{return Ok(false)}
    let bytes=root.read_text(name,wire::MAX_ENVELOPE.max(wire::MAX_RECEIPT)).map_err(|_|Error::Held)?;
    if wire::hash(&bytes)!=expected_hash{return Err(Error::Held)}
    root.retire_internal_exact(name,&bytes).map_err(|_|Error::Held)
}
fn truncate_utf8(s:&mut String,limit:usize)->bool{if s.len()<=limit{return false}let mut n=limit;while !s.is_char_boundary(n){n-=1}s.truncate(n);true}
fn fs_code(e:FsError)->&'static str{match e{
    FsError::UnsafePath=>"UNSAFE_PATH",FsError::Root=>"ROOT_REFUSED",FsError::Changed=>"CHANGED",
    FsError::UnsupportedHost=>"UNSUPPORTED_HOST",FsError::Io=>"IO",FsError::TooLarge=>"TOO_LARGE",
    FsError::Sensitive=>"SENSITIVE",FsError::WriteUnavailable=>"WRITE_UNAVAILABLE",
    FsError::AlreadyExists=>"ALREADY_EXISTS",FsError::PublishedUncertain=>"PUBLISHED_UNCERTAIN"
}}
fn action(root:&NativeRoot,a:&Action)->Result<serde_json::Value,FsError>{
    match a{
        Action::NativeRead{relative,start_line,line_count}=>{
            let bytes=root.read_text(relative,MAX_FILE)?;
            let text=std::str::from_utf8(&bytes).map_err(|_|FsError::Sensitive)?;
            let mut part=text.lines().skip((*start_line-1) as usize).take(*line_count as usize).collect::<Vec<_>>().join("\n");
            let truncated=truncate_utf8(&mut part,MAX_RESULT);
            Ok(serde_json::json!({"relative":relative,"total_lines":text.lines().count(),"start_line":start_line,"content":part,"truncated":truncated}))
        },
        Action::NativeList{relative}=>{
            let (mut names,mut truncated)=root.list(relative)?;
            // Count JSON escaping as part of the output cap, not only UTF-8.
            let mut used=0;let keep=names.iter().take_while(|s|{used+=serde_json::to_vec(s).map_or(MAX_RESULT+1,|x|x.len()+1);used<=MAX_RESULT}).count();
            truncated|=keep<names.len();names.truncate(keep);
            Ok(serde_json::json!({"relative":relative,"entries":names,"truncated":truncated}))
        },
        Action::NativeCreateNew{relative,text,content_sha256}=>{
            root.create_text(relative,text.as_bytes())?;
            Ok(serde_json::json!({"relative":relative,"content_sha256":content_sha256,"bytes":text.len()}))
        },
    }
}
#[derive(Debug,Default,Serialize)]
pub struct DrainReport{pub scanned:usize,pub published:usize,pub existing:usize,pub refused:usize,pub held:usize,pub limit_reached:bool,pub acknowledged:usize,pub retired_records:usize,pub ack_held:usize}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub struct ExpiredReadReview{pub request_id:String,pub envelope_sha256:String,pub grant_digest:String,pub expires_at:u64,pub checked_at:u64,pub link:Option<ExpiredLinkWitness>}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub struct ExpiredLinkWitness{pub device:u64,pub inode:u64,pub uid:u32,pub mode:u32,pub links:u64,pub size:u64,pub mtime:i64,pub mtime_nsec:i64,pub ctime:i64,pub ctime_nsec:i64,pub link_target_sha256:String}
pub struct Adapter{policy:OwnerPolicy,policy_digest:String,journal:NativeRoot,ipc:NativeRoot,receipt_key:Ed25519KeyPair}
impl Adapter{
    pub fn load(policy_path:&Path,expected_policy_digest:&str,key_path:&Path)->Result<Self,Error>{
        let raw=local_read(policy_path,MAX_POLICY)?;
        if !wire::hex_valid(expected_policy_digest,32)||wire::hash(&raw)!=expected_policy_digest{return Err(Error::Policy)}
        let policy:OwnerPolicy=serde_json::from_slice(&raw).map_err(|_|Error::Policy)?;
        if !policy.valid(){return Err(Error::Policy)}
        let key=Ed25519KeyPair::from_pkcs8(&local_read(key_path,2048)?).map_err(|_|Error::Key)?;
        if wire::hex(key.public_key().as_ref())!=policy.receipt_public_key{return Err(Error::Key)}
        // A target root must also not contain the policy or receipt signing key.
        if policy.rules.iter().any(|r|policy_path.starts_with(&r.pin.physical)||key_path.starts_with(&r.pin.physical)){return Err(Error::Policy)}
        // Both private IPC and journal directories are native identity-pinned.
        // They may not contain the signing key or policy.
        if [policy_path,key_path].iter().any(|p|p.starts_with(&policy.journal.physical)||p.starts_with(&policy.ipc.physical)){return Err(Error::Policy)}
        let journal=policy.journal.open_private()?;
        let ipc=policy.ipc.open_private()?;
        Ok(Self{policy,policy_digest:expected_policy_digest.into(),journal,ipc,receipt_key:key})
    }
    fn existing(&self,g:&Grant,receipt_name:&str)->Result<SignedReceipt,Error>{
        let raw=self.journal.read_text(receipt_name,wire::MAX_RECEIPT).map_err(|_|Error::Held)?;
        let r:SignedReceipt=serde_json::from_slice(&raw).map_err(|_|Error::Held)?;
        if !r.verify_for(&self.policy.receipt_public_key,g){return Err(Error::Held)}
        Ok(r)
    }
    pub fn dispatch(&self,raw:&[u8])->Result<SignedReceipt,Error>{
        if raw.len()>wire::MAX_ENVELOPE{return Err(Error::Scope)}
        let signed:SignedGrant=serde_json::from_slice(raw).map_err(|_|Error::Scope)?;
        if !signed.verify(&self.policy.issuer_public_key){return Err(Error::Signature)}
        let g=&signed.grant;
        if g.native_policy_digest!=self.policy_digest||g.route_digest!=self.policy.route_digest||
            g.bridge_root_policy_digest!=self.policy.bridge_root_policy_digest||g.expires_at>self.policy.expires_at{return Err(Error::Scope)}
        let rule=self.policy.rule(g).ok_or(Error::Scope)?;
        // Global request namespace (provider is included). Claim both request
        // and grant, making either reuse fail closed after crashes/races.
        let request_key=request_key(g.provider,&g.route_digest,&g.request_id);
        let req=name("request",&request_key);let grant=name("grant",&g.grant_id);
        let receipt_name=name("receipt",&request_key);
        if let Ok(existing)=self.existing(g,&receipt_name){return Ok(existing)}
        if !g.fresh(now()?)||now()?>=self.policy.expires_at{return Err(Error::Expired)}
        let (files,truncated)=self.journal.list("").map_err(|_|Error::Held)?;
        if truncated||files.len()>=MAX_JOURNAL_FILES{return Err(Error::Journal)}
        let digest=g.digest().ok_or(Error::Scope)?;
        let claim=claim_bytes(&digest,&g.request_id,&g.grant_id)?;
        match self.journal.create_text(&req,&claim){
            Ok(())=>(),
            Err(FsError::AlreadyExists)=>return self.existing(g,&receipt_name),
            Err(_)=>return Err(Error::Held),
        }
        if self.journal.create_text(&grant,&claim).is_err(){return Err(Error::Held)}
        // Recheck expiry after the durable claims, immediately before action.
        let (status,code,result)=if !g.fresh(now()?)||now()?>=self.policy.expires_at{
            (Status::Failed,"EXPIRED_BEFORE_EXECUTION",serde_json::Value::Null)
        }else{
            match rule.pin.open().map_err(|_|FsError::Root).and_then(|root|action(&root,&g.action)){
                Ok(result)=>(Status::Completed,"OK",result),
                Err(e)=>(if e==FsError::PublishedUncertain{Status::Uncertain}else{Status::Failed},fs_code(e),serde_json::Value::Null),
            }
        };
        // No success is emitted without a durable signed native receipt.
        // After any I/O error here the already-claimed request stays held.
        let signed=SignedReceipt::sign(Receipt::for_grant(g,status,code,result).ok_or(Error::Held)?,&self.receipt_key).ok_or(Error::Held)?;
        let bytes=serde_json::to_vec(&signed).map_err(|_|Error::Held)?;
        if self.journal.create_text(&receipt_name,&bytes).is_err(){return Err(Error::Held)}
        let durable=self.existing(g,&receipt_name)?;
        if durable!=signed{return Err(Error::Held)}
        Ok(durable)
    }
    /// Read-only preview for the exact expired original NativeRead envelope.
    /// No action is issued. The caller is a separate owner-local maintenance
    /// executable holding the existing native-exclusive supervisor lock.
    fn expired_link_witness(&self,envelope_sha:&str)->Result<ExpiredLinkWitness,Error>{
        use std::os::unix::ffi::OsStrExt;
        if !wire::hex_valid(envelope_sha,32){return Err(Error::Scope)}
        self.policy.ipc.open_private()?;
        let p=self.policy.ipc.physical.join(format!("request-{envelope_sha}.json"));
        let a=fs::symlink_metadata(&p).map_err(|_|Error::Held)?;
        let fingerprint=|m:&fs::Metadata|(m.dev(),m.ino(),m.uid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
        if !a.file_type().is_symlink()||a.uid()!=self.policy.ipc.uid||a.dev()!=self.policy.ipc.dev||a.nlink()!=1||a.len()==0||a.len()>4096{return Err(Error::Held)}
        // readlink reads only the symlink payload. Never open or resolve its target.
        let t=fs::read_link(&p).map_err(|_|Error::Held)?;
        if t.as_os_str().as_bytes().len() as u64!=a.len()||fingerprint(&a)!=fingerprint(&fs::symlink_metadata(&p).map_err(|_|Error::Held)?){return Err(Error::Held)}
        self.policy.ipc.open_private()?;
        Ok(ExpiredLinkWitness{device:a.dev(),inode:a.ino(),uid:a.uid(),mode:a.mode(),links:a.nlink(),size:a.len(),mtime:a.mtime(),mtime_nsec:a.mtime_nsec(),ctime:a.ctime(),ctime_nsec:a.ctime_nsec(),link_target_sha256:wire::hash(t.as_os_str().as_bytes())})
    }
    fn expired_read_candidate(&self,id:&str,envelope_sha:&str,at:u64,linked_raw:Option<&[u8]>)->Result<(SignedGrant,String,String,String),Error>{
        if !wire::valid_id(id,128)||!wire::hex_valid(envelope_sha,32){return Err(Error::Scope)}
        let entry=format!("request-{envelope_sha}.json");
        let raw=match linked_raw{Some(raw)=>{self.expired_link_witness(envelope_sha)?;if raw.len()>wire::MAX_ENVELOPE{return Err(Error::Scope)}raw.to_vec()},None=>self.ipc.read_text(&entry,wire::MAX_ENVELOPE).map_err(|_|Error::Held)?};
        if wire::hash(&raw)!=envelope_sha{return Err(Error::Signature)}
        let signed:SignedGrant=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
        if serde_json::to_vec(&signed).map_err(|_|Error::Scope)?!=raw||!signed.verify(&self.policy.issuer_public_key){return Err(Error::Signature)}
        let g=&signed.grant;
        if g.request_id!=id||!matches!(&g.action,Action::NativeRead{..})||
          g.native_policy_digest!=self.policy_digest||g.route_digest!=self.policy.route_digest||
          g.bridge_root_policy_digest!=self.policy.bridge_root_policy_digest||g.expires_at>self.policy.expires_at||
          self.policy.rule(g).is_none(){return Err(Error::Scope)}
        if at<g.issued_at||at<g.expires_at||at>=self.policy.expires_at{return Err(Error::Expired)}
        let request_key=request_key(g.provider,&g.route_digest,&g.request_id);
        let req=name("request",&request_key);let grant=name("grant",&g.grant_id);let receipt=name("receipt",&request_key);let ack=name("ack",&request_key);
        for n in [&req,&grant,&receipt,&ack]{if !self.journal.internal_record_absent(n).map_err(|_|Error::Held)?{return Err(Error::Held)}}
        for n in [format!("response-{envelope_sha}.json"),format!("ack-{envelope_sha}.json")]{if !self.ipc.internal_record_absent(&n).map_err(|_|Error::Held)?{return Err(Error::Held)}}
        let (files,truncated)=self.journal.list("").map_err(|_|Error::Held)?;
        if truncated||files.len().saturating_add(3)>MAX_JOURNAL_FILES{return Err(Error::Journal)}
        Ok((signed,req,grant,receipt))
    }
    pub fn preview_expired_read(&self,id:&str,envelope_sha:&str)->Result<ExpiredReadReview,Error>{
        let at=now()?;let (signed,_,_,_)=self.expired_read_candidate(id,envelope_sha,at,None)?;
        Ok(ExpiredReadReview{request_id:id.into(),envelope_sha256:envelope_sha.into(),grant_digest:signed.grant.digest().ok_or(Error::Scope)?,expires_at:signed.grant.expires_at,checked_at:at,link:None})
    }
    /// A single owner-reviewed exact terminal non-execution receipt. Never
    /// calls dispatch(), target-root opening, or action(). Existing claims,
    /// receipts, response or ACK cause refusal; partial dual-claim writes
    /// remain held, never removed/replayed. Normal signed ACK retirement applies.
    pub fn retire_expired_read_without_execution(&self,review:&ExpiredReadReview)->Result<SignedReceipt,Error>{
        self.retire_reviewed_expired_read(review,None)
    }
    /// Only an exact authenticated original grant from the owner's durable
    /// dispatcher record, not symlink target bytes. No action and no link mutation.
    pub fn preview_expired_linked_read(&self,id:&str,envelope_sha:&str,raw:&[u8])->Result<ExpiredReadReview,Error>{
        let at=now()?;let link=self.expired_link_witness(envelope_sha)?;
        let (signed,_,_,_)=self.expired_read_candidate(id,envelope_sha,at,Some(raw))?;
        if self.expired_link_witness(envelope_sha)?!=link{return Err(Error::Held)}
        Ok(ExpiredReadReview{request_id:id.into(),envelope_sha256:envelope_sha.into(),grant_digest:signed.grant.digest().ok_or(Error::Scope)?,expires_at:signed.grant.expires_at,checked_at:at,link:Some(link)})
    }
    pub fn retire_expired_linked_read_without_execution(&self,review:&ExpiredReadReview,raw:&[u8])->Result<SignedReceipt,Error>{
        self.retire_reviewed_expired_read(review,Some(raw))
    }
    fn retire_reviewed_expired_read(&self,review:&ExpiredReadReview,raw:Option<&[u8]>)->Result<SignedReceipt,Error>{
        let at=now()?;if at<review.checked_at{return Err(Error::Expired)}
        match (raw,&review.link){(Some(_),Some(link)) if self.expired_link_witness(&review.envelope_sha256)?==*link=>{},(None,None)=>{},_=>return Err(Error::Held)}
        let (signed,req,grant,receipt_name)=self.expired_read_candidate(&review.request_id,&review.envelope_sha256,at,raw)?;
        if let Some(link)=&review.link{if self.expired_link_witness(&review.envelope_sha256)?!=*link{return Err(Error::Held)}}
        let g=&signed.grant;let digest=g.digest().ok_or(Error::Scope)?;
        if digest!=review.grant_digest||g.expires_at!=review.expires_at{return Err(Error::Held)}
        let claim=claim_bytes(&digest,&g.request_id,&g.grant_id)?;
        // Each native create is atomic no-replace. Never overwrite, remove
        // or recover through a partially consumed claim, even on failure.
        self.journal.create_text(&req,&claim).map_err(|_|Error::Held)?;
        self.journal.create_text(&grant,&claim).map_err(|_|Error::Held)?;
        if now()?<at{return Err(Error::Held)}
        let body=Receipt::for_grant(g,Status::Failed,"EXPIRED_BEFORE_EXECUTION",serde_json::Value::Null).ok_or(Error::Receipt)?;
        let receipt=SignedReceipt::sign(body,&self.receipt_key).ok_or(Error::Held)?;
        let bytes=serde_json::to_vec(&receipt).map_err(|_|Error::Held)?;
        self.journal.create_text(&receipt_name,&bytes).map_err(|_|Error::Held)?;
        if self.existing(g,&receipt_name)?!=receipt{return Err(Error::Held)}
        let response=format!("response-{}.json",review.envelope_sha256);
        self.ipc.create_text(&response,&bytes).map_err(|_|Error::Held)?;
        if self.ipc.read_text(&response,wire::MAX_RECEIPT).map_err(|_|Error::Held)?!=bytes{return Err(Error::Held)}
        Ok(receipt)
    }
    fn verify_ack(&self,signed:&SignedAck)->Result<(),Error>{
        let a=&signed.ack;
        if !signed.verify(&self.policy.issuer_public_key){return Err(Error::Signature)}
        if a.route_digest!=self.policy.route_digest||a.bridge_root_policy_digest!=self.policy.bridge_root_policy_digest||
          a.native_policy_digest!=self.policy_digest||a.grant_expires_at>self.policy.expires_at||a.acknowledged_at>now()?{return Err(Error::Scope)}
        Ok(())
    }
    fn ack_request_key(a:&Ack)->String{request_key(a.provider,&a.route_digest,&a.request_id)}
    /// Incoming ACK is not sufficient by itself: require the original exact
    /// authenticated grant, native terminal receipt and dual durable claims
    /// before writing the durable ACK authorization. No cleanup before that.
    fn record_ack(&self,entry:&str,raw:&[u8])->Result<(SignedAck,String),Error>{
        let signed:SignedAck=serde_json::from_slice(raw).map_err(|_|Error::Scope)?;
        self.verify_ack(&signed)?;
        let a=&signed.ack;
        if entry!=format!("ack-{}.json",a.envelope_sha256){return Err(Error::Scope)}
        let key=Self::ack_request_key(a);
        let durable_name=name("ack",&key);
        if !self.journal.internal_record_absent(&durable_name).map_err(|_|Error::Held)?{
            let old=self.journal.read_text(&durable_name,MAX_ACK).map_err(|_|Error::Held)?;
            if old!=raw{return Err(Error::Held)}
            return Ok((signed,durable_name))
        }
        let req_name=format!("request-{}.json",a.envelope_sha256);
        let envelope=self.ipc.read_text(&req_name,wire::MAX_ENVELOPE).map_err(|_|Error::Held)?;
        let g:SignedGrant=serde_json::from_slice(&envelope).map_err(|_|Error::Held)?;
        if !g.verify(&self.policy.issuer_public_key){return Err(Error::Held)}
        let receipt=self.journal.read_text(&name("receipt",&key),wire::MAX_RECEIPT).map_err(|_|Error::Held)?;
        if !a.matches(&g.grant,&envelope,&receipt,&self.policy.receipt_public_key){return Err(Error::Held)}
        let expected=claim_bytes(&a.grant_digest,&a.request_id,&a.grant_id)?;
        for n in [name("request",&key),name("grant",&a.grant_id)]{
            if self.journal.read_text(&n,wire::MAX_ENVELOPE).map_err(|_|Error::Held)?!=expected{return Err(Error::Held)}
        }
        match self.journal.create_text(&durable_name,raw){
            Ok(())=>(),
            Err(FsError::AlreadyExists)=>{
                if self.journal.read_text(&durable_name,MAX_ACK).map_err(|_|Error::Held)?!=raw{return Err(Error::Held)}
            },
            Err(_)=>return Err(Error::Held),
        }
        Ok((signed,durable_name))
    }
    /// Once the exact ACK is durable, only those exact records may retire.
    /// Keep both deduplication claims until the original signed grant expiry;
    /// after that the old envelope cannot execute. Global durable gate remains
    /// the authoritative request/grant identity history after local compaction.
    fn compact_ack(&self,signed:&SignedAck,raw:&[u8],durable_name:&str)->Result<usize,Error>{
        self.verify_ack(signed)?;
        let a=&signed.ack;let key=Self::ack_request_key(a);
        if durable_name!=name("ack",&key)||self.journal.read_text(durable_name,MAX_ACK).map_err(|_|Error::Held)?!=raw{return Err(Error::Held)}
        let mut retired=0;
        for (root,n,d) in [
            (&self.ipc,format!("request-{}.json",a.envelope_sha256),a.envelope_sha256.clone()),
            (&self.ipc,format!("response-{}.json",a.envelope_sha256),a.signed_receipt_sha256.clone()),
            (&self.journal,name("receipt",&key),a.signed_receipt_sha256.clone()),
            (&self.ipc,format!("ack-{}.json",a.envelope_sha256),wire::hash(raw)),
        ]{retired+=usize::from(retire_hash(root,&n,&d)?)}
        if now()?>=a.grant_expires_at{
            let claim=claim_bytes(&a.grant_digest,&a.request_id,&a.grant_id)?;
            let claim_hash=wire::hash(&claim);
            for n in [name("request",&key),name("grant",&a.grant_id)]{
                retired+=usize::from(retire_hash(&self.journal,&n,&claim_hash)?)
            }
            // Last operation: recovery can resume every earlier removal using
            // the durable ACK even if a previous unlink was interrupted.
            retired+=usize::from(retire_hash(&self.journal,durable_name,&wire::hash(raw))?);
        }
        Ok(retired)
    }
    fn drain_acks(&self,entries:&[String],report:&mut DrainReport,deadline:Instant)->Result<(),Error>{
        let mut work=0;
        for entry in entries.iter().filter(|s|s.starts_with("ack-")&&s.ends_with(".json")){
            if work>=MAX_ACK_DRAIN||Instant::now()>=deadline{report.limit_reached=true;break}
            let raw=match self.ipc.read_text(entry,MAX_ACK){Ok(v)=>v,Err(_)=>{report.ack_held+=1;continue}};
            work+=1;
            match self.record_ack(entry,&raw){
                Ok((signed,durable_name))=>{
                    report.acknowledged+=1;
                    match self.compact_ack(&signed,&raw,&durable_name){Ok(n)=>report.retired_records+=n,Err(_)=>report.ack_held+=1}
                },
                Err(_)=>report.ack_held+=1,
            }
        }
        // Resume interrupted cleanup and retire claims only after expiry.
        // Never treat an unverifiable/missing acknowledgement as authority.
        let (journal_entries,truncated)=self.journal.list("").map_err(|_|Error::Held)?;
        report.limit_reached|=truncated;
        let mut resumed=0;
        for entry in journal_entries.iter().filter(|s|s.starts_with("ack-")&&s.ends_with(".json")){
            if resumed>=MAX_ACK_DRAIN||Instant::now()>=deadline{report.limit_reached=true;break}
            let raw=match self.journal.read_text(entry,MAX_ACK){Ok(v)=>v,Err(_)=>{report.ack_held+=1;continue}};
            let signed:SignedAck=match serde_json::from_slice(&raw){Ok(v)=>v,Err(_)=>{report.ack_held+=1;continue}};
            // Unexpired ACKs with IPC ACK absent have already reached the
            // cleanup marker (last IPC removal). Claims must stay in place.
            if now()?<signed.ack.grant_expires_at && self.ipc.internal_record_absent(&format!("ack-{}.json",signed.ack.envelope_sha256)).unwrap_or(false){continue}
            resumed+=1;
            match self.compact_ack(&signed,&raw,entry){Ok(n)=>report.retired_records+=n,Err(_)=>report.ack_held+=1}
        }
        Ok(())
    }
    /// One bounded drain of the exact owner-pinned local spool. No listener,
    /// arbitrary path, network, polling service, or unsigned command. Issuer
    /// writes request-<SHA256(raw signed grant)>.json and only accepts a
    /// verified response-<same digest>.json through the shared receipt gate.
    pub fn drain_once(&self)->Result<DrainReport,Error>{
        let (entries,truncated)=self.ipc.list("").map_err(|_|Error::Scope)?;
        let mut report=DrainReport{limit_reached:truncated,..Default::default()};
        let deadline=Instant::now()+DRAIN_BUDGET;
        self.drain_acks(&entries,&mut report,deadline)?;
        // Re-list after ACK compaction; stale request names are not executed.
        let (entries,truncated)=self.ipc.list("").map_err(|_|Error::Scope)?;
        report.limit_reached|=truncated;
        let mut work=0;
        for entry in entries{
            let Some(digest)=entry.strip_prefix("request-").and_then(|s|s.strip_suffix(".json"))else{continue};
            if !wire::hex_valid(digest,32){continue}
            report.scanned+=1;
            let raw=match self.ipc.read_text(&entry,wire::MAX_ENVELOPE){Ok(v)=>v,Err(_)=>{report.refused+=1;continue}};
            if wire::hash(&raw)!=digest{report.refused+=1;continue}
            let g:SignedGrant=match serde_json::from_slice(&raw){Ok(v)=>v,Err(_)=>{report.refused+=1;continue}};
            if !g.verify(&self.policy.issuer_public_key){report.refused+=1;continue}
            let response=format!("response-{digest}.json");
            if let Ok(bytes)=self.ipc.read_text(&response,wire::MAX_RECEIPT){
                if serde_json::from_slice::<SignedReceipt>(&bytes).is_ok_and(|r|r.verify_for(&self.policy.receipt_public_key,&g.grant)){report.existing+=1}
                else{report.held+=1}
                continue
            }
            if work>=MAX_DRAIN||Instant::now()>=deadline{report.limit_reached=true;break}
            work+=1;
            match self.dispatch(&raw){
                Ok(receipt)=>{
                    let bytes=serde_json::to_vec(&receipt).map_err(|_|Error::Held)?;
                    match self.ipc.create_text(&response,&bytes){
                        Ok(())=>report.published+=1,
                        Err(FsError::AlreadyExists)=>{
                            let exact=self.ipc.read_text(&response,wire::MAX_RECEIPT).ok().is_some_and(|b|b==bytes);
                            if exact{report.existing+=1}else{report.held+=1}
                        },
                        Err(_)=>report.held+=1,
                    }
                },
                Err(Error::Held|Error::Journal)=>report.held+=1,
                Err(_)=>report.refused+=1,
            }
        }
        Ok(report)
    }
}

#[cfg(test)]mod expired_read_maintenance_tests{
 use super::*;use std::{fs::DirBuilder,io::Write,os::unix::fs::DirBuilderExt};
 struct Fixture(PathBuf);impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn put(p:&Path,raw:&[u8]){let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap();f.write_all(raw).unwrap();f.sync_all().unwrap();}
 fn pin(p:&Path)->Pin{let m=fs::symlink_metadata(p).unwrap();Pin{physical:p.into(),dev:m.dev(),ino:m.ino(),uid:m.uid()}}
 #[test]fn expired_original_read_retirement_never_executes_and_refuses_conflicts(){
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("native-expired-read-maintenance-{}-{}",std::process::id(),now().unwrap()));
  DirBuilder::new().mode(0o700).create(&root).unwrap();let _fixture=Fixture(root.clone());
  let journal=root.join("journal");let ipc=root.join("ipc");let target=root.join("target");for p in [&journal,&ipc,&target]{DirBuilder::new().mode(0o700).create(p).unwrap();}
  let rng=ring::rand::SystemRandom::new();let issuer=Ed25519KeyPair::generate_pkcs8(&rng).unwrap();let issuer=Ed25519KeyPair::from_pkcs8(issuer.as_ref()).unwrap();
  let receipt=Ed25519KeyPair::generate_pkcs8(&rng).unwrap();let receipt_file=root.join("receipt.pkcs8");put(&receipt_file,receipt.as_ref());let receipt=Ed25519KeyPair::from_pkcs8(receipt.as_ref()).unwrap();
  let t=now().unwrap();let policy=OwnerPolicy{schema_version:1,issuer_public_key:wire::hex(issuer.public_key().as_ref()),receipt_public_key:wire::hex(receipt.public_key().as_ref()),route_digest:"a".repeat(64),bridge_root_policy_digest:"b".repeat(64),expires_at:t+600,journal:pin(&journal),ipc:pin(&ipc),rules:vec![Rule{alias:"fixture".into(),pin:pin(&target),providers:vec![Provider::Chatgpt],operations:vec![Operation::NativeRead,Operation::NativeCreateNew]}]};
  let p=root.join("policy.json");let raw=serde_json::to_vec(&policy).unwrap();put(&p,&raw);let ph=wire::hash(&raw);let a=Adapter::load(&p,&ph,&receipt_file).unwrap();
  let make=|id:&str,action:Action,expired:bool|{
   let g=Grant{schema_version:1,provider:Provider::Chatgpt,request_id:id.into(),grant_id:format!("grant-{id}"),request_fingerprint:"c".repeat(64),proof_digest:"d".repeat(64),global_gate_digest:"e".repeat(64),route_digest:policy.route_digest.clone(),bridge_root_policy_digest:policy.bridge_root_policy_digest.clone(),native_policy_digest:ph.clone(),root_alias:"fixture".into(),issued_at:t-20,expires_at:if expired{t-1}else{t+60},action};
   SignedGrant::sign_after_gate(g,&issuer).unwrap()
  };
  let read=||Action::NativeRead{relative:"nonexistent-target.txt".into(),start_line:1,line_count:1};
  let post=|g:&SignedGrant|{let bytes=serde_json::to_vec(g).unwrap();let h=wire::hash(&bytes);put(&ipc.join(format!("request-{h}.json")),&bytes);h};
  let g=make("expired-read",read(),true);let h=post(&g);let review=a.preview_expired_read("expired-read",&h).unwrap();
  assert!(a.dispatch(&serde_json::to_vec(&g).unwrap()).is_err());assert_eq!(fs::read_dir(&journal).unwrap().count(),0);
  let terminal=a.retire_expired_read_without_execution(&review).unwrap();
  assert!(terminal.verify_for(&policy.receipt_public_key,&g.grant));assert_eq!(terminal.receipt.status,Status::Failed);assert_eq!(terminal.receipt.code,"EXPIRED_BEFORE_EXECUTION");assert_eq!(terminal.receipt.result,serde_json::Value::Null);
  assert_eq!(fs::read_dir(&journal).unwrap().count(),3);assert!(fs::read(ipc.join(format!("response-{h}.json"))).is_ok());assert_eq!(fs::read_dir(&target).unwrap().count(),0);
  assert!(a.retire_expired_read_without_execution(&review).is_err());
  let collision=make("expired-conflict",read(),true);let h2=post(&collision);let key=request_key(Provider::Chatgpt,&policy.route_digest,"expired-conflict");put(&journal.join(name("request",&key)),b"prior-claim");
  assert!(a.preview_expired_read("expired-conflict",&h2).is_err());assert!(!ipc.join(format!("response-{h2}.json")).exists());
  let mut bad=make("expired-tamper",read(),true);bad.signature="0".repeat(128);let h3=post(&bad);assert!(a.preview_expired_read("expired-tamper",&h3).is_err());
  let fresh=make("fresh-read",read(),false);let h4=post(&fresh);assert!(a.preview_expired_read("fresh-read",&h4).is_err());
  let content="no action";let write=make("expired-write",Action::NativeCreateNew{relative:"must-not-exist.txt".into(),text:content.into(),content_sha256:wire::hash(content.as_bytes())},true);let h5=post(&write);assert!(a.preview_expired_read("expired-write",&h5).is_err());
  assert_eq!(fs::read_dir(&target).unwrap().count(),0);
  let linked=make("expired-linked",read(),true);let raw=serde_json::to_vec(&linked).unwrap();let h=wire::hash(&raw);
  let path=ipc.join(format!("request-{h}.json"));
  std::os::unix::fs::symlink("/nonexistent-never-follow", &path).unwrap();
  assert!(a.preview_expired_read("expired-linked",&h).is_err());
  assert!(a.preview_expired_linked_read("expired-linked",&h,b"tamper").is_err());
  let review=a.preview_expired_linked_read("expired-linked",&h,&raw).unwrap();
  assert!(a.retire_expired_read_without_execution(&review).is_err());
  let result=a.retire_expired_linked_read_without_execution(&review,&raw).unwrap();
  assert!(result.verify_for(&policy.receipt_public_key,&linked.grant));assert_eq!(result.receipt.code,"EXPIRED_BEFORE_EXECUTION");
  assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());assert_eq!(fs::read_link(&path).unwrap(),PathBuf::from("/nonexistent-never-follow"));
  assert!(a.retire_expired_linked_read_without_execution(&review,&raw).is_err());
  let changed=make("expired-link-changed",read(),true);let raw=serde_json::to_vec(&changed).unwrap();let h=wire::hash(&raw);let path=ipc.join(format!("request-{h}.json"));
  std::os::unix::fs::symlink("/not-followed-a",&path).unwrap();let review=a.preview_expired_linked_read("expired-link-changed",&h,&raw).unwrap();
  fs::remove_file(&path).unwrap();std::os::unix::fs::symlink("/not-followed-b",&path).unwrap();
  assert!(a.retire_expired_linked_read_without_execution(&review,&raw).is_err());
 }
}
