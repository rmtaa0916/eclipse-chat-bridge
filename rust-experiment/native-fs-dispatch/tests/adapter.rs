use eclipse_native_fs_dispatch::{Adapter,Error,OwnerPolicy,Pin,Rule,wire::{self,Action,Grant,Operation,Provider,SignedGrant,Status}};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
use std::{fs,os::unix::fs::{MetadataExt,PermissionsExt},path::{Path,PathBuf},sync::atomic::{AtomicU64,Ordering},time::{SystemTime,UNIX_EPOCH}};
static ID:AtomicU64=AtomicU64::new(0);
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()}
fn pin(p:&Path)->Pin{let m=fs::metadata(p).unwrap();Pin{physical:p.to_owned(),dev:m.dev(),ino:m.ino(),uid:m.uid()}}
struct Fixture{base:PathBuf,target:PathBuf,journal:PathBuf,ipc:PathBuf,policy:PathBuf,key:PathBuf,policy_digest:String,issuer:Ed25519KeyPair,receipt_pub:String}
impl Fixture{
    fn new()->Self{
        let base=std::env::temp_dir().join(format!("native-dispatch-{}-{}",std::process::id(),ID.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir(&base).unwrap();fs::set_permissions(&base,fs::Permissions::from_mode(0o700)).unwrap();
        let base=base.canonicalize().unwrap();
        let target=base.join("target");let journal=base.join("journal");let ipc=base.join("ipc");
        for p in [&target,&journal,&ipc]{fs::create_dir(p).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap()}
        let rng=SystemRandom::new();
        let issuer=Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let receipt_raw=Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let receipt=Ed25519KeyPair::from_pkcs8(receipt_raw.as_ref()).unwrap();
        let receipt_pub=wire::hex(receipt.public_key().as_ref());
        let key=base.join("private-receipt-key");
        fs::write(&key,receipt_raw.as_ref()).unwrap();fs::set_permissions(&key,fs::Permissions::from_mode(0o600)).unwrap();
        let policy=base.join("owner-policy.json");
        let p=OwnerPolicy{schema_version:1,issuer_public_key:wire::hex(issuer.public_key().as_ref()),receipt_public_key:receipt_pub.clone(),route_digest:"a".repeat(64),bridge_root_policy_digest:"b".repeat(64),expires_at:now()+600,
            journal:pin(&journal),ipc:pin(&ipc),rules:vec![Rule{alias:"fixture".into(),pin:pin(&target),providers:vec![Provider::Chatgpt],operations:vec![Operation::NativeRead,Operation::NativeList,Operation::NativeCreateNew]}]};
        let raw=serde_json::to_vec(&p).unwrap();fs::write(&policy,&raw).unwrap();fs::set_permissions(&policy,fs::Permissions::from_mode(0o600)).unwrap();
        Self{base,target,journal,ipc,policy,key,policy_digest:wire::hash(&raw),issuer,receipt_pub}
    }
    fn adapter(&self)->Adapter{Adapter::load(&self.policy,&self.policy_digest,&self.key).unwrap()}
    fn grant(&self,id:&str,grant:&str,action:Action)->Grant{let t=now();Grant{schema_version:1,provider:Provider::Chatgpt,request_id:id.into(),grant_id:grant.into(),request_fingerprint:"c".repeat(64),proof_digest:"d".repeat(64),global_gate_digest:"e".repeat(64),route_digest:"a".repeat(64),bridge_root_policy_digest:"b".repeat(64),native_policy_digest:self.policy_digest.clone(),root_alias:"fixture".into(),issued_at:t,expires_at:t+60,action}}
    fn signed(&self,g:Grant)->Vec<u8>{serde_json::to_vec(&SignedGrant::sign_after_gate(g,&self.issuer).unwrap()).unwrap()}
}
impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.base);}}
fn create(name:&str,text:&str)->Action{Action::NativeCreateNew{relative:name.into(),text:text.into(),content_sha256:wire::hash(text.as_bytes())}}
#[test] fn exact_signed_read_list_create_and_durable_replay(){
    let f=Fixture::new();let a=f.adapter();
    let g=f.grant("create-1","grant-1",create("data.txt","fixture content"));
    let signed=f.signed(g.clone());
    let first=a.dispatch(&signed).unwrap();
    assert_eq!(first.receipt.status,Status::Completed);assert!(first.verify_for(&f.receipt_pub,&g));
    assert_eq!(fs::read(f.target.join("data.txt")).unwrap(),b"fixture content");
    // Restart opens exact owner policy and recovers the old signed receipt.
    let again=f.adapter().dispatch(&signed).unwrap();assert_eq!(first,again);
    let g2=f.grant("create-2","grant-2",create("data.txt","must not overwrite"));
    let r=a.dispatch(&f.signed(g2)).unwrap();assert_eq!(r.receipt.status,Status::Failed);
    assert_eq!(r.receipt.code,"ALREADY_EXISTS");assert_eq!(fs::read(f.target.join("data.txt")).unwrap(),b"fixture content");
    let read=f.grant("read-1","grant-3",Action::NativeRead{relative:"data.txt".into(),start_line:1,line_count:1});
    let read=a.dispatch(&f.signed(read)).unwrap();assert_eq!(read.receipt.result["content"],"fixture content");
    let list=f.grant("list-1","grant-4",Action::NativeList{relative:"".into()});
    let list=a.dispatch(&f.signed(list)).unwrap();assert_eq!(list.receipt.result["entries"],serde_json::json!(["data.txt"]));
}
#[test] fn refuses_unsigned_tampered_expired_and_out_of_scope(){
    let f=Fixture::new();let a=f.adapter();
    let g=f.grant("create-1","grant-1",create("data.txt","fixture"));
    let mut sig=SignedGrant::sign_after_gate(g.clone(),&f.issuer).unwrap();
    sig.grant.action=create("changed.txt","fixture");
    assert_eq!(a.dispatch(&serde_json::to_vec(&sig).unwrap()),Err(Error::Signature));
    let mut wrong=g.clone();wrong.root_alias="unknown".into();
    assert_eq!(a.dispatch(&f.signed(wrong)),Err(Error::Scope));
    let mut wrong_provider=g.clone();wrong_provider.provider=Provider::Gemini;
    assert_eq!(a.dispatch(&f.signed(wrong_provider)),Err(Error::Scope));
    let mut expired=g;expired.issued_at=now()-3;expired.expires_at=now()-1;
    assert_eq!(a.dispatch(&f.signed(expired)),Err(Error::Expired));
    assert_eq!(fs::read_dir(&f.target).unwrap().count(),0);
    assert_eq!(fs::read_dir(&f.journal).unwrap().count(),0);
}
#[test] fn reused_grant_and_interrupted_request_never_execute(){
    let f=Fixture::new();let a=f.adapter();
    let g=f.grant("create-1","grant-1",create("data.txt","first"));
    assert_eq!(a.dispatch(&f.signed(g)).unwrap().receipt.status,Status::Completed);
    let conflict=f.grant("create-2","grant-1",create("second.txt","second"));
    assert_eq!(a.dispatch(&f.signed(conflict)),Err(Error::Held));assert!(!f.target.join("second.txt").exists());
    let interrupted=f.grant("interrupted","grant-3",create("crash.txt","uncertain"));
    let req_key=format!("{:?}:{}:{}",interrupted.provider,interrupted.route_digest,interrupted.request_id);
    let journal_name=format!("request-{}.json",wire::hash(req_key.as_bytes()));
    fs::write(f.journal.join(journal_name),b"interrupted claim fixture").unwrap();
    assert_eq!(f.adapter().dispatch(&f.signed(interrupted)),Err(Error::Held));assert!(!f.target.join("crash.txt").exists());
}
#[test] fn rejects_symlink_escape_and_wrong_policy_identity(){
    let f=Fixture::new();let a=f.adapter();
    let outside=f.base.join("outside.txt");fs::write(&outside,b"untouched").unwrap();
    std::os::unix::fs::symlink(&outside,f.target.join("link.txt")).unwrap();
    let g=f.grant("read-1","grant-1",Action::NativeRead{relative:"link.txt".into(),start_line:1,line_count:1});
    assert_eq!(a.dispatch(&f.signed(g)).unwrap().receipt.status,Status::Failed);
    let g=f.grant("create-1","grant-2",create("link.txt","clobber"));
    assert_eq!(a.dispatch(&f.signed(g)).unwrap().receipt.status,Status::Failed);
    assert_eq!(fs::read(outside).unwrap(),b"untouched");
    assert!(Adapter::load(&f.policy,&"f".repeat(64),&f.key).is_err());
}

#[test] fn restricted_spool_returns_exact_receipt_and_restart_does_not_replay(){
    let f=Fixture::new();
    let g=f.grant("ipc-create","ipc-grant",create("ipc.txt","fixture"));
    let raw=f.signed(g.clone());let digest=wire::hash(&raw);
    fs::write(f.ipc.join(format!("request-{digest}.json")),&raw).unwrap();
    let first=f.adapter().drain_once().unwrap();
    assert_eq!(first.published,1);assert_eq!(first.held,0);
    let response=f.ipc.join(format!("response-{digest}.json"));
    let bytes=fs::read(&response).unwrap();
    let receipt:wire::SignedReceipt=serde_json::from_slice(&bytes).unwrap();
    assert!(receipt.verify_for(&f.receipt_pub,&g));
    let second=f.adapter().drain_once().unwrap();
    assert_eq!(second.existing,1);assert_eq!(second.published,0);
    assert_eq!(fs::read(&response).unwrap(),bytes);
    // A file with the wrong digest is never handed to the action dispatcher.
    let forged=f.grant("ipc-bad","ipc-bad-grant",create("forbidden.txt","no"));
    fs::write(f.ipc.join(format!("request-{}.json","0".repeat(64))),f.signed(forged)).unwrap();
    let x=f.adapter().drain_once().unwrap();assert_eq!(x.refused,1);
    assert!(!f.target.join("forbidden.txt").exists());
}

#[test] fn authenticated_ack_compacts_only_exact_records_and_retains_unexpired_claims(){
    let f=Fixture::new();let a=f.adapter();
    let g=f.grant("ack-create","ack-grant",create("ack.txt","approved"));
    let raw=f.signed(g.clone());let digest=wire::hash(&raw);
    let request=f.ipc.join(format!("request-{digest}.json"));let response=f.ipc.join(format!("response-{digest}.json"));let ack_path=f.ipc.join(format!("ack-{digest}.json"));
    fs::write(&request,&raw).unwrap();
    assert_eq!(a.drain_once().unwrap().published,1);
    let receipt=fs::read(&response).unwrap();
    let valid=wire::Ack::for_verified_publication(&g,&raw,&receipt,&f.receipt_pub,&"1".repeat(64),now()).unwrap();
    let mut wrong=valid.clone();wrong.signed_receipt_sha256="2".repeat(64);
    fs::write(&ack_path,serde_json::to_vec(&wire::SignedAck::sign_after_publication(wrong,&f.issuer).unwrap()).unwrap()).unwrap();
    assert!(a.drain_once().unwrap().ack_held>0);
    assert!(request.exists()&&response.exists());
    assert_eq!(fs::read_dir(&f.journal).unwrap().count(),3);
    fs::write(&ack_path,serde_json::to_vec(&wire::SignedAck::sign_after_publication(valid,&f.issuer).unwrap()).unwrap()).unwrap();
    let report=a.drain_once().unwrap();
    assert_eq!(report.acknowledged,1);assert_eq!(report.ack_held,0);assert_eq!(report.retired_records,4);
    assert!(!request.exists()&&!response.exists()&&!ack_path.exists());
    assert_eq!(fs::read_dir(&f.journal).unwrap().count(),3); // two claims + durable ACK
    assert_eq!(f.adapter().dispatch(&raw),Err(Error::Held)); // unexpired, never execute
    assert_eq!(fs::read(f.target.join("ack.txt")).unwrap(),b"approved");
}
#[test] fn expired_ack_claims_retire_and_original_grant_cannot_execute(){
    let f=Fixture::new();let a=f.adapter();
    let mut g=f.grant("expiring","expiring-grant",create("expires.txt","fixture"));
    g.expires_at=now()+2;
    let raw=f.signed(g.clone());let digest=wire::hash(&raw);
    fs::write(f.ipc.join(format!("request-{digest}.json")),&raw).unwrap();
    assert_eq!(a.drain_once().unwrap().published,1);
    let receipt=fs::read(f.ipc.join(format!("response-{digest}.json"))).unwrap();
    let ack=wire::Ack::for_verified_publication(&g,&raw,&receipt,&f.receipt_pub,&"3".repeat(64),now()).unwrap();
    fs::write(f.ipc.join(format!("ack-{digest}.json")),serde_json::to_vec(&wire::SignedAck::sign_after_publication(ack,&f.issuer).unwrap()).unwrap()).unwrap();
    assert_eq!(a.drain_once().unwrap().acknowledged,1);
    while now()<g.expires_at{std::thread::sleep(std::time::Duration::from_millis(50))}
    let report=f.adapter().drain_once().unwrap();
    assert_eq!(report.ack_held,0);
    assert_eq!(fs::read_dir(&f.journal).unwrap().count(),0);
    assert_eq!(f.adapter().dispatch(&raw),Err(Error::Expired));
    assert_eq!(fs::read(f.target.join("expires.txt")).unwrap(),b"fixture");
}

#[test] fn scoped_capability_dynamic_paths(){
    let mut f=Fixture::new();
    fs::create_dir(f.target.join("project")).unwrap();
    fs::set_permissions(f.target.join("project"),fs::Permissions::from_mode(0o700)).unwrap();
    let policy_before=fs::read(&f.policy).unwrap();
    let a=f.adapter();
    // Exactly one owner policy enrollment for the alias + provider + action
    // set; arbitrary bounded relative filenames need not be pre-enumerated.
    // Each action still has its own exact signed request and one-use grant.
    for (id,path,body) in [("one","project/a.txt","alpha"),("two","project/b.txt","beta")]{
        let g=f.grant(&format!("create-{id}"),&format!("grant-create-{id}"),create(path,body));
        assert_eq!(a.dispatch(&f.signed(g)).unwrap().receipt.status,Status::Completed);
        let read=f.grant(&format!("read-{id}"),&format!("grant-read-{id}"),Action::NativeRead{relative:path.into(),start_line:1,line_count:1});
        assert_eq!(a.dispatch(&f.signed(read)).unwrap().receipt.result["content"],body);
    }
    let list=f.grant("nested-list","grant-list",Action::NativeList{relative:"project".into()});
    assert_eq!(a.dispatch(&f.signed(list)).unwrap().receipt.result["entries"],serde_json::json!(["a.txt","b.txt"]));
    assert_eq!(fs::read(&f.policy).unwrap(),policy_before);
    let hidden=f.grant("hidden","grant-hidden",create("project/.env","fixture"));
    assert_eq!(a.dispatch(&f.signed(hidden)).unwrap().receipt.code,"UNSAFE_PATH");
    let sensitive=f.grant("secret-content","grant-secret-content",create("project/notes.txt","refresh_token=fixture"));
    assert_eq!(a.dispatch(&f.signed(sensitive)).unwrap().receipt.code,"SENSITIVE");
    let escape=f.grant("escape","grant-escape",create("../escaped.txt","fixture"));
    assert!(SignedGrant::sign_after_gate(escape,&f.issuer).is_none());
    assert!(!f.target.join("project/.env").exists());
    assert!(!f.target.join("project/notes.txt").exists());
    // Owner revocation/change of capability policy invalidates old grant scope
    // and prevents create even on an otherwise permitted relative filename.
    let mut policy:OwnerPolicy=serde_json::from_slice(&policy_before).unwrap();
    policy.rules[0].operations=vec![Operation::NativeRead];
    let replacement=serde_json::to_vec(&policy).unwrap();
    fs::write(&f.policy,&replacement).unwrap();
    f.policy_digest=wire::hash(&replacement);
    let read_only=f.adapter();
    let prohibited=f.grant("prohibited","grant-prohibited",create("project/c.txt","not allowed"));
    assert_eq!(read_only.dispatch(&f.signed(prohibited)),Err(Error::Scope));
    assert!(!f.target.join("project/c.txt").exists());
}
