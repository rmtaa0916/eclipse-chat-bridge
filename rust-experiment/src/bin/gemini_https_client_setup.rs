//! Owner-local Gemini HTTPS client bootstrap. No model API, network service,
//! shell, ChatGPT key access, or enrollment authority. Only a provider-bound
//! wrapper around the exact existing HTTPS client binary. Actual Gemini scope
//! must be added by the independently owner-reviewed server generation.
#![cfg(target_os="linux")]
use eclipse_bridge_rust_experiment::tunnel_discovery_state::{self,private_dir,read_private};
use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
use serde::{Serialize,Deserialize};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions,DirBuilder},io::{Read,Write},os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::Command};

type Res<T>=Result<T,String>;
const PROVIDER:&str="gemini";
const KEY:&str="gemini-client.pk8";
const MARKER:&str="provider.json";
const SETUP:&str="owner-approved-setup.json";
const BINDING:&str="client-binding.json";
const MAX_SETUP:u64=64*1024;
const MAX_BINARY:u64=64*1024*1024;
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Identity{schema_version:u32,provider:String,client_public_key:String}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Binding{schema_version:u32,provider:String,client_public_key:String,setup_sha256:String,client_path:PathBuf,client_sha256:String,server_public_key:String,discovery_owner_public_key:String}
fn hash(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn read(p:&Path,max:u64)->Res<Vec<u8>>{read_private(p,max).map_err(|_|"private client input refused".into())}
fn dir(p:&Path)->Res<()>{private_dir(p).map_err(|_|"client directory must be owner-local mode 0700, exact canonical path".into())}
fn write(p:&Path,b:&[u8])->Res<()>{
    dir(p.parent().ok_or("private parent absent")?)?;
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"private client output already exists or unavailable")?;
    f.write_all(b).and_then(|_|f.sync_all()).map_err(|_|"private output write refused")?;
    File::open(p.parent().ok_or("private parent absent")?).and_then(|f|f.sync_all()).map_err(|_|"private output durability refused".into())
}
fn identity(root:&Path)->Res<Identity>{
    dir(root)?;
    let value:Identity=serde_json::from_slice(&read(&root.join(MARKER),1024)?).map_err(|_|"provider marker invalid")?;
    let bytes=read(&root.join(KEY),1024)?;
    let key=Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_|"Gemini private key invalid")?;
    if value.schema_version!=1||value.provider!=PROVIDER||value.client_public_key!=hex(key.public_key().as_ref()){return Err("Gemini provider identity mismatch or incomplete initialization".into())}
    dir(&root.join("queue"))?;
    Ok(value)
}
fn init(root:&Path)->Res<Identity>{
    if root.exists(){return identity(root)}
    let parent=root.parent().ok_or("owner-local parent absent")?;dir(parent)?;
    if !root.is_absolute(){return Err("absolute local client root required".into())}
    DirBuilder::new().mode(0o700).create(root).map_err(|_|"new private Gemini directory refused")?;
    dir(root)?;
    let pk=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"independent key generation failed")?;
    let key=Ed25519KeyPair::from_pkcs8(pk.as_ref()).map_err(|_|"key generation failed")?;
    let value=Identity{schema_version:1,provider:PROVIDER.into(),client_public_key:hex(key.public_key().as_ref())};
    write(&root.join(KEY),pk.as_ref())?;
    DirBuilder::new().mode(0o700).create(root.join("queue")).map_err(|_|"private queue creation refused")?;
    write(&root.join(MARKER),&serde_json::to_vec(&value).map_err(|_|"public identity encoding refused")?)?;
    identity(root)
}
fn field<'a>(v:&'a Value,n:&str)->Res<&'a str>{v[n].as_str().ok_or_else(||format!("setup field {n} missing"))}
fn setup_pins(raw:&[u8],id:&Identity)->Res<(String,String)>{
    let value:Value=serde_json::from_slice(raw).map_err(|_|"owner public setup invalid")?;
    let scope=&value["scope"];
    if scope["schema_version"]!=2||scope["registered_only"].is_null()||!digest(field(&value,"transport_scope_digest")?){return Err("exact registered/capability HTTPS setup required".into())}
    for k in ["route_digest","root_policy_digest"]{if !digest(field(scope,k)?){return Err("scope pin invalid".into())}}
    let rules=scope["rules"].as_array().ok_or("provider rules absent")?;
    let mut gemini=false;let mut chatgpt=false;
    for r in rules{
        let provider=field(r,"provider")?;let pin=field(r,"client_public_key")?;
        if !digest(pin)||pin=="0".repeat(64){return Err("client pin invalid".into())}
        match provider{
            "gemini" if pin==id.client_public_key=>gemini=true,
            "chatgpt" if pin!=id.client_public_key=>chatgpt=true,
            _=>return Err("Gemini not enrolled with distinct provider identity".into()),
        }
    }
    if !gemini||!chatgpt{return Err("both separately enrolled direct provider pins required".into())}
    let server=field(&value,"server_public_key")?;let discovery=field(&value,"discovery_owner_public_key")?;
    if !digest(server)||!digest(discovery)||server=="0".repeat(64)||discovery=="0".repeat(64){return Err("transport/discovery pin invalid".into())}
    Ok((server.into(),discovery.into()))
}
fn binary(path:&Path,expected:&str)->Res<()>{
    if !digest(expected)||!path.is_absolute()||path.canonicalize().map_err(|_|"client binary path refused")?!=path{return Err("exact canonical HTTPS binary required".into())}
    let m=fs::symlink_metadata(path).map_err(|_|"client binary missing")?;
    if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o022!=0||m.mode()&0o100==0||m.len()>MAX_BINARY{return Err("owner-controlled executable HTTPS binary required".into())}
    let mut f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"client binary refused")?;
    let fd=f.metadata().map_err(|_|"client binary refused")?;
    if (m.dev(),m.ino(),m.mode(),m.len())!=(fd.dev(),fd.ino(),fd.mode(),fd.len()){return Err("client binary changed".into())}
    let mut state=Sha256::new();let mut count=0u64;let mut buf=[0u8;32768];
    loop{let n=f.read(&mut buf).map_err(|_|"client binary read refused")?;if n==0{break}count+=n as u64;if count>MAX_BINARY{return Err("client binary exceeds bound".into())}state.update(&buf[..n]);}
    let a=f.metadata().map_err(|_|"client binary metadata refused")?;
    if count!=m.len()||(fd.dev(),fd.ino(),fd.len(),fd.mtime(),fd.mtime_nsec(),fd.ctime(),fd.ctime_nsec(),fd.mode())!=(a.dev(),a.ino(),a.len(),a.mtime(),a.mtime_nsec(),a.ctime(),a.ctime_nsec(),a.mode())||format!("{:x}",state.finalize())!=expected{return Err("exact HTTPS client binary digest changed".into())}
    Ok(())
}
fn binding(root:&Path)->Res<Binding>{
    let id=identity(root)?;
    let b:Binding=serde_json::from_slice(&read(&root.join(BINDING),8192)?).map_err(|_|"owner-approved Gemini binding absent or invalid")?;
    let raw=read(&root.join(SETUP),MAX_SETUP)?;let (server,discovery)=setup_pins(&raw,&id)?;
    if b.schema_version!=1||b.provider!=PROVIDER||b.client_public_key!=id.client_public_key||b.setup_sha256!=hash(&raw)||b.server_public_key!=server||b.discovery_owner_public_key!=discovery{return Err("Gemini binding differs from exact owner-approved setup".into())}
    dir(&root.join("discovery"))?;binary(&b.client_path,&b.client_sha256)?;Ok(b)
}
fn bind(root:&Path,setup:&Path,expected:&str,client:&Path,client_sha:&str)->Res<()>{
    let id=identity(root)?;let raw=read(setup,MAX_SETUP)?;
    if !digest(expected)||hash(&raw)!=expected{return Err("owner-approved setup SHA-256 mismatch".into())}
    let (server,discovery)=setup_pins(&raw,&id)?;
    binary(client,client_sha)?;
    let proposed=Binding{schema_version:1,provider:PROVIDER.into(),client_public_key:id.client_public_key,setup_sha256:expected.into(),client_path:client.into(),client_sha256:client_sha.into(),server_public_key:server,discovery_owner_public_key:discovery};
    if root.join(BINDING).exists(){if binding(root)?==proposed{return Ok(())}return Err("existing binding retained; new owner-reviewed generation required".into())}
    write(&root.join(SETUP),&raw)?;
    let status=Command::new(client).arg("pin-discovery").arg(root.join(SETUP)).arg(root.join("discovery")).status().map_err(|_|"exact HTTPS client discovery bootstrap unavailable")?;
    if !status.success(){return Err("discovery bootstrap refused; partial state held, no request sent".into())}
    write(&root.join(BINDING),&serde_json::to_vec(&proposed).map_err(|_|"binding encoding refused")?)?;
    if binding(root)?!=proposed{return Err("binding readback refused".into())}Ok(())
}
fn q(root:&Path,name:&str)->Res<PathBuf>{
    if name.is_empty()||name.len()>128||!name.as_bytes()[0].is_ascii_alphanumeric()||!name.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))||name.contains(".."){return Err("safe direct queue filename required".into())}
    Ok(root.join("queue").join(name))
}
fn path_str(p:PathBuf)->Res<String>{p.into_os_string().into_string().map_err(|_|"UTF8 local path required".into())}
fn run_exact(root:&Path,b:&Binding,args:&[String])->Res<()>{
    binary(&b.client_path,&b.client_sha256)?;
    let status=Command::new(&b.client_path).args(args).current_dir(root).status().map_err(|_|"exact HTTPS client unavailable")?;
    if status.success(){Ok(())}else{Err("exact HTTPS operation failed or outcome uncertain; do not replay; query the same ID".into())}
}
fn run()->Res<()>{
    let a=std::env::args().skip(1).collect::<Vec<_>>();let args=a.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice(){
        ["init",root]=>{let i=init(Path::new(root))?;println!("{}",serde_json::json!({"provider":PROVIDER,"client_public_key":i.client_public_key,"enrollment_required":true}));Ok(())},
        ["bind",root,setup,setup_sha,client,client_sha]=>{bind(Path::new(root),Path::new(setup),setup_sha,Path::new(client),client_sha)?;println!("GEMINI_HTTPS_LOCAL_BINDING_READY; owner-enrolled setup pinned; no execution sent");Ok(())},
        ["sign",root,alias,profile,registry,request,operation,output]=>{
            if !matches!(*operation,"submit"|"status"){return Err("invalid HTTPS operation".into())}
            let root=Path::new(root);let b=binding(root)?;
            let args=vec!["sign-parity".into(),path_str(root.join(SETUP))?,path_str(root.join(KEY))?,PROVIDER.into(),alias.to_string(),profile.to_string(),registry.to_string(),path_str(q(root,request)?)?,operation.to_string(),path_str(q(root,output)?)?];
            run_exact(root,&b,&args)
        },
        ["send",root,envelope,operation,record,output]=>{
            if !matches!(*operation,"submit"|"status"){return Err("invalid HTTPS operation".into())}
            let root=Path::new(root);let b=binding(root)?;
            let env:Value=serde_json::from_slice(&read(&q(root,envelope)?,64*1024)?).map_err(|_|"signed envelope malformed")?;
            let payload:Value=serde_json::from_str(field(&env,"payload_json")?).map_err(|_|"signed payload malformed")?;
            if payload["provider"]!=PROVIDER{return Err("not a Gemini envelope".into())}
            let args=vec!["send-parity".into(),path_str(root.join(SETUP))?,path_str(root.join(KEY))?,path_str(q(root,envelope)?)?,operation.to_string(),path_str(root.join("discovery"))?,path_str(q(root,record)?)?,path_str(q(root,output)?)?];
            run_exact(root,&b,&args)
        },
        ["ack",root,original,response,output]=>{
            let root=Path::new(root);let b=binding(root)?;
            let env:Value=serde_json::from_slice(&read(&q(root,original)?,64*1024)?).map_err(|_|"original envelope malformed")?;
            let payload:Value=serde_json::from_str(field(&env,"payload_json")?).map_err(|_|"original payload malformed")?;
            if payload["provider"]!=PROVIDER{return Err("not a Gemini envelope".into())}
            let args=vec!["sign-delivery-ack".into(),path_str(root.join(SETUP))?,path_str(root.join(KEY))?,path_str(q(root,original)?)?,path_str(q(root,response)?)?,path_str(q(root,output)?)?];
            run_exact(root,&b,&args)
        },
        _=>Err("init ROOT | bind ROOT OWNER_SETUP SETUP_SHA EXACT_CLIENT CLIENT_SHA | sign ROOT ALIAS PROFILE|- REGISTRY|- REQUEST_FILENAME submit|status OUTPUT_FILENAME | send ROOT ENVELOPE_FILENAME submit|status SIGNED_DISCOVERY_FILENAME OUTPUT_FILENAME | ack ROOT ORIGINAL_FILENAME RESPONSE_FILENAME OUTPUT_FILENAME".into())
    }
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
#[cfg(test)]
mod tests{
    use super::*;
    struct Temp(PathBuf);
    impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("eclipse-gemini-client-{}-{}",std::process::id(),hex(SystemRandom::new().fill_fixture().as_slice())));DirBuilder::new().mode(0o700).create(&p).unwrap();Self(p.canonicalize().unwrap())}}
    trait FixtureRandom{fn fill_fixture(&self)->Vec<u8>;}
    impl FixtureRandom for SystemRandom{fn fill_fixture(&self)->Vec<u8>{use ring::rand::SecureRandom;let mut b=vec![0u8;8];self.fill(&mut b).unwrap();b}}
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    #[test]fn unique_provider_key_and_no_rotate(){
        let f=Temp::new();let a=init(&f.0.join("a")).unwrap();let b=init(&f.0.join("b")).unwrap();
        assert_ne!(a.client_public_key,b.client_public_key);
        assert_eq!(init(&f.0.join("a")).unwrap().client_public_key,a.client_public_key);
        let m=fs::symlink_metadata(f.0.join("a").join(KEY)).unwrap();assert_eq!(m.mode()&0o777,0o600);
    }
    #[test]fn rejects_chatgpt_key_alias_and_unenrolled_provider(){
        let f=Temp::new();let id=init(&f.0.join("gemini")).unwrap();
        let setup=|rules:Value|serde_json::to_vec(&serde_json::json!({"scope":{"schema_version":2,"route_digest":"a".repeat(64),"root_policy_digest":"b".repeat(64),"rules":rules,"registered_only":{}},"transport_scope_digest":"c".repeat(64),"server_public_key":"d".repeat(64),"discovery_owner_public_key":"e".repeat(64)})).unwrap();
        let good=setup(serde_json::json!([{"provider":"chatgpt","client_public_key":"f".repeat(64)},{"provider":"gemini","client_public_key":id.client_public_key}]));
        assert!(setup_pins(&good,&id).is_ok());
        let alias=setup(serde_json::json!([{"provider":"chatgpt","client_public_key":id.client_public_key},{"provider":"gemini","client_public_key":id.client_public_key}]));
        assert!(setup_pins(&alias,&id).is_err());
        let absent=setup(serde_json::json!([{"provider":"chatgpt","client_public_key":"f".repeat(64)}]));assert!(setup_pins(&absent,&id).is_err());
        assert!(q(&f.0,"../key").is_err());
    }
}
