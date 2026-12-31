//! GitHub V3 carrier for the already installed, registered-only encrypted ingress.
//! No arbitrary command, new grant, plaintext payload, or private key is handled here.
use crate::github_v3_broker::{Executor,ExecutionPlan,ExecutionOutcome,V3Request};
use crate::scheduler::Lane;
use base64::{Engine,engine::general_purpose::STANDARD_NO_PAD};
use ring::signature::{UnparsedPublicKey,ED25519};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,fs::{self,OpenOptions},io::{self,BufRead,Read,Write,IsTerminal},os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{Duration,SystemTime,UNIX_EPOCH}};
const REPO:&str="rmtaa0916/eclipse-transport";
const MAX:usize=24*1024;
fn now()->Result<i64,String>{SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs() as i64).map_err(|_|"Clock unavailable".into())}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn id(s:&str)->bool{(8..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn unhex(s:&str,n:usize)->Option<Vec<u8>>{if s.len()!=2*n||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None} (0..n).map(|i|u8::from_str_radix(&s[i*2..i*2+2],16).ok()).collect()}
fn field<'a>(v:&'a Value,k:&str)->Result<&'a str,String>{v[k].as_str().ok_or_else(||"Local configuration invalid".into())}
fn private_parent(p:&Path)->Result<(),String>{let p=p.parent().ok_or("Private parent missing")?;let m=fs::symlink_metadata(p).map_err(|_|"Private parent unavailable")?;if !p.is_absolute()||p.canonicalize().ok().as_deref()!=Some(p)||!m.is_dir()||m.uid()!=unsafe{libc::geteuid()}||m.mode()&0o777!=0o700{return Err("Private parent refused".into())}Ok(())}
fn same(a:&fs::Metadata,b:&fs::Metadata)->bool{a.dev()==b.dev()&&a.ino()==b.ino()&&a.mode()==b.mode()&&a.uid()==b.uid()&&a.len()==b.len()&&a.ctime()==b.ctime()&&a.ctime_nsec()==b.ctime_nsec()&&a.mtime()==b.mtime()&&a.mtime_nsec()==b.mtime_nsec()}
fn read_private(p:&Path,cap:usize)->Result<Vec<u8>,String>{private_parent(p)?;let a=fs::symlink_metadata(p).map_err(|_|"Private file unavailable")?;if !a.is_file()||a.uid()!=unsafe{libc::geteuid()}||a.mode()&0o777!=0o600||a.len()>cap as u64{return Err("Private file refused".into())}let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|"Private file refused")?;let b=f.metadata().map_err(|_|"Private file refused")?;if !same(&a,&b){return Err("Private file changed".into())}let mut v=Vec::new();(&f).take((cap+1) as u64).read_to_end(&mut v).map_err(|_|"Private file unreadable")?;if v.len()>cap||!same(&b,&f.metadata().map_err(|_|"Private file refused")?)||!same(&a,&fs::symlink_metadata(p).map_err(|_|"Private file changed")?){return Err("Private file changed".into())}Ok(v)}
#[derive(Clone)]struct Setup{hash:String,server:String,scope:String,registry:String,horizon:i64,pins:Vec<(String,String)>}
fn record_provider_pin(pins:&mut Vec<(String,String)>,provider:&str,pin:&str)->Result<(),String>{if !matches!(provider,"chatgpt"|"gemini")||unhex(pin,32).is_none(){return Err("Provider pin refused".into())}if let Some((_,existing))=pins.iter().find(|(p,_)|p==provider){if existing!=pin{return Err("Conflicting provider pin refused".into())}return Ok(())}pins.push((provider.into(),pin.into()));Ok(())}

fn reviewed_scope_pins(q:&Value,generation:bool)->Result<Vec<(String,String)>,String>{
 let rules=q["rules"].as_array().ok_or("No enrolled providers")?;
 let capability=&q["registered_only"]["capability_scope"];
 let bindings=if capability.is_null(){None}else{
  if !generation||capability.as_object().is_none_or(|m|m.len()!=2)||unhex(field(capability,"policy_digest")?,32).is_none(){return Err("Capability scope requires signed generation".into())}
  let b=capability["bindings"].as_array().ok_or("Capability bindings missing")?;
  if b.is_empty()||b.len()>32{return Err("Capability bindings refused".into())}
  let mut seen=BTreeSet::new();
  for v in b{
   let provider=field(v,"provider")?;let root=field(v,"root_alias")?;let cid=field(v,"capability_id")?;
   if v.as_object().is_none_or(|m|m.len()!=3)||!matches!(provider,"chatgpt"|"gemini")||root.is_empty()||root.len()>256||cid.is_empty()||cid.len()>256||!seen.insert((provider,cid))
    ||!rules.iter().any(|r|r["provider"]==provider&&r["root_alias"]==root&&r["actions"]==json!(["run_capability"])&&r["profile_digest"].is_null()){return Err("Exact capability binding refused".into())}
  }Some(b)
 };
let history=&q["registered_only"]["historical_capability_scopes"];
 if !history.is_null(){
  if !generation{return Err("Historical capability status requires signed generation".into())}
  let list=history.as_array().ok_or("Historical capability scopes refused")?;
  if list.len()>4{return Err("Historical capability scopes bound exceeded".into())}
  let mut seen=BTreeSet::new();
  for old in list{
   let sig=field(old,"policy_digest")?;
   if old.as_object().is_none_or(|x|x.len()!=2)||unhex(sig,32).is_none()||old["policy_digest"]==capability["policy_digest"]||capability.is_null()||!exact_binding_subset(&old["bindings"],&capability["bindings"])||!seen.insert(sig){return Err("Historical capability status binding refused".into())}
  }
 }
 let mut pins=Vec::new();
 for rule in rules{
  let provider=field(rule,"provider")?;let pin=field(rule,"client_public_key")?;
  if rule["actions"]!=json!(["run_registered"]){
   if !generation||rule["actions"]!=json!(["run_capability"])||!rule["profile_digest"].is_null()||!bindings.is_some_and(|b|b.iter().any(|v|v["provider"]==rule["provider"]&&v["root_alias"]==rule["root_alias"])){return Err("Broad or unbound capability scope refused".into())}
  }
  record_provider_pin(&mut pins,provider,pin)?;
 }
 if let Some(b)=bindings{if b.iter().any(|v|!rules.iter().any(|r|r["provider"]==v["provider"]&&r["actions"]==json!(["run_registered"]))){return Err("Capability provider pin not previously registered".into())}}
 Ok(pins)
}



fn retained_renewal_matches(same:bool,prior:Option<&str>,hash:Option<&str>,count:Option<u64>,array:Option<&Value>,prior_expected:&str,witness:&Value)->Result<(),String>{
 let n=witness.as_array().ok_or("Retained hold witness refused")?.len()as u64;
 let h=sha(&serde_json::to_vec(witness).map_err(|_|"Retained hold witness refused")?);
 if !same||n>4||prior!=Some(prior_expected)||hash!=Some(h.as_str())||count!=Some(n)||array!=Some(witness){return Err("Signed retained Delivery hold renewal witness differs".into())}Ok(())
}


fn exact_binding_subset(old:&Value,new:&Value)->bool{
 let(Some(o),Some(n))=(old.as_array(),new.as_array())else{return false};
 !o.is_empty()&&o.len()<=n.len()&&o.len()<=32&&n.len()<=32&&o.iter().enumerate().all(|(i,v)|!o[..i].contains(v)&&n.contains(v))
}
fn script_expansion_scope_shape(old:&Value,new:&Value)->Result<(),String>{
 let o=&old["registered_only"];let n=&new["registered_only"];
 if old["schema_version"]!=2||new["schema_version"]!=2||old["rules"]!=new["rules"]||old["route_digest"]!=new["route_digest"]||old["root_policy_digest"]!=new["root_policy_digest"]||o["registry_digest"]!=n["registry_digest"]||o["recipes"]!=n["recipes"]||o["historical_status_recipes"]!=n["historical_status_recipes"]||old["expires_at"].as_i64().zip(new["expires_at"].as_i64()).is_none_or(|(a,b)|b>a){return Err("Script-only successor scope differs outside exact capability policy".into())}
 let oc=&o["capability_scope"];let nc=&n["capability_scope"];
 if oc.is_null()||nc.is_null()||!exact_binding_subset(&oc["bindings"],&nc["bindings"])||oc["bindings"].as_array().map(Vec::len)==nc["bindings"].as_array().map(Vec::len)||oc["policy_digest"]==nc["policy_digest"]||unhex(field(nc,"policy_digest")?,32).is_none(){return Err("Script-only strict additive capability binding required".into())}
 // Existing root/provider pin and registered recipe rules remain immutable.
 // Public core independently verifies each added capability is a typed
 // trusted script class in the exact signed owner review. Carrier does not
 // interpret encrypted plaintext or expand any existing execution grant.
 let mut expected=if o["historical_capability_scopes"].is_null(){vec![]}else{o["historical_capability_scopes"].as_array().ok_or("Prior historical capability scopes refused")?.clone()};
 if expected.len()>=4{return Err("Historical scope bound reached".into())}
 expected.push(oc.clone());
 if n["historical_capability_scopes"]!=json!(expected){return Err("Script-only historical status scope differs".into())}
 reviewed_scope_pins(old,true)?;reviewed_scope_pins(new,true)?;Ok(())
}

fn same_rights_scope_shape(old:&Value,new:&Value)->Result<(),String>{
 let o=&old["registered_only"];let n=&new["registered_only"];
 if old["schema_version"]!=2||new["schema_version"]!=2||old["rules"]!=new["rules"]||old["route_digest"]!=new["route_digest"]||old["root_policy_digest"]!=new["root_policy_digest"]||o["recipes"]!=n["recipes"]||o["historical_status_recipes"]!=n["historical_status_recipes"]||old["expires_at"].as_i64().zip(new["expires_at"].as_i64()).is_none_or(|(a,b)|b<=a)||unhex(field(n,"registry_digest")?,32).is_none()||o["registry_digest"]==n["registry_digest"]{return Err("Same-rights successor scope differs".into())}
 let oc=&o["capability_scope"];let nc=&n["capability_scope"];
 if oc.is_null()||nc.is_null()||oc["bindings"]!=nc["bindings"]||oc["policy_digest"]==nc["policy_digest"]||unhex(field(nc,"policy_digest")?,32).is_none(){return Err("Same-rights capability bindings differ".into())}
 let mut expected=if o["historical_capability_scopes"].is_null(){vec![]}else{o["historical_capability_scopes"].as_array().ok_or("Prior historical capability scopes refused")?.clone()};
 if expected.len()>=4{return Err("Historical scope bound reached".into())}expected.push(oc.clone());
 if n["historical_capability_scopes"]!=json!(expected){return Err("Same-rights historical status scope differs".into())}
 reviewed_scope_pins(old,true)?;reviewed_scope_pins(new,true)?;Ok(())
}

#[path="client_pin_replacement_generation.rs"] mod client_pin_replacement_generation;
use client_pin_replacement_generation::client_pin_replacement_scope_shape;

fn setup(p:&Path)->Result<Setup,String>{setup_mode(p,false)}
fn setup_mode(p:&Path,generation:bool)->Result<Setup,String>{setup_mode_with_prior_proof(p,generation,false)}
fn setup_mode_with_prior_proof(p:&Path,generation:bool,prior_proof_only:bool)->Result<Setup,String>{let b=read_private(p,64*1024)?;let v:Value=serde_json::from_slice(&b).map_err(|_|"Public setup invalid")?;let s=&v["setup"];let q=&s["scope"];let r=&v["renewal_status"];if v["transport_mode"]!="registered-only"||r["transport_mode"]!="registered-only"||r["enabled"]!=true||r["revoked"]!=false||q["schema_version"]!=2{return Err("Only existing owner-reviewed registered-only setup allowed".into())}let server=field(s,"server_public_key")?.to_owned();let scope=field(s,"transport_scope_digest")?.to_owned();let registry=field(&q["registered_only"],"registry_digest")?.to_owned();if unhex(&server,32).is_none()||unhex(&scope,32).is_none()||unhex(&registry,32).is_none()||r["server_public_key"]!=server||r["transport_scope_digest"]!=scope{return Err("Setup binding refused".into())}let horizon=r["standing_expires_at"].as_i64().ok_or("Standing expiration missing")?;if (!prior_proof_only&&horizon<=now()?)||s["transport_renewal"]["body"]["standing_expires_at"].as_i64()!=Some(horizon)||s["transport_renewal"]["body"]["transport_scope_digest"]!=scope||s["transport_renewal"]["body"]["server_public_key"]!=server{return Err("Existing transport authorization expired or invalid".into())}let pins=reviewed_scope_pins(q,generation)?;if pins.is_empty()||q["registered_only"]["recipes"].as_array().is_none_or(|x|x.is_empty()){return Err("No exact registered recipes enrolled".into())}Ok(Setup{hash:sha(&b),server,scope,registry,horizon,pins})}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]struct Marker{schema:u8,repo:String,owner:u64,issue:u64,session:String,slots:[u64;4],setup_sha256:String,server:String,scope:String,registry:String,expires_at:i64}
fn binding(s:&Setup,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<Marker,String>{let set:BTreeSet<_>=slots.iter().collect();if owner==0||issue==0||!id(session)||set.len()!=4||slots.contains(&0){return Err("GitHub carrier identity invalid".into())}Ok(Marker{schema:1,repo:REPO.into(),owner,issue,session:session.into(),slots,setup_sha256:s.hash.clone(),server:s.server.clone(),scope:s.scope.clone(),registry:s.registry.clone(),expires_at:s.horizon})}
/// Call only from the explicitly owner-local enrollment CLI, never from a remote action.
pub fn enroll(setup_path:&Path,marker_path:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<(),String>{private_parent(marker_path)?;let s=setup(setup_path)?;let m=binding(&s,owner,issue,session,slots)?;let raw=serde_json::to_vec(&m).map_err(|_|"Marker invalid")?;let phrase=format!("ENABLE GITHUB V3 CARRIER {}",sha(&raw));let tty=OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_|"Local owner terminal required")?;if !tty.is_terminal(){return Err("Local owner terminal required".into())}let mut out=&tty;writeln!(out,"Owner review: registered-only encrypted carrier, private {REPO}, owner {owner}, issue {issue}, session {session}, slots {slots:?}, existing registry {}, scope {}, expires {}. This grants no new commands, paths, or raw scripts.\nType {phrase} or Enter to cancel.",s.registry,s.scope,s.horizon).map_err(|_|"Terminal unavailable")?;out.flush().map_err(|_|"Terminal unavailable")?;let mut line=String::new();io::BufReader::new(&tty).take(180).read_line(&mut line).map_err(|_|"Terminal unavailable")?;if line.trim_matches([' ','\t','\r','\n'])!=phrase{return Err("Cancelled; no carrier enabled".into())}if setup(setup_path)?.hash!=s.hash{return Err("Setup changed during review".into())}let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(marker_path).map_err(|_|"Existing opt-in retained; no overwrite")?;f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|"Carrier opt-in write refused")?;Ok(())}
#[derive(Clone)]pub struct Carrier{setup:PathBuf,marker:PathBuf,owner:u64,issue:u64,session:String,slots:[u64;4],generation:Option<GenerationRuntime>}
impl Carrier{pub fn load(setup_path:&Path,marker_path:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<Self,String>{let c=Self{setup:setup_path.into(),marker:marker_path.into(),owner,issue,session:session.into(),slots,generation:None};c.check()?;Ok(c)}fn check(&self)->Result<Setup,String>{let s=setup_mode(&self.setup,self.generation.is_some())?;let raw=read_private(&self.marker,8192)?;let m:Marker=if let Some(g)=&self.generation{let gm:GenerationMarker=serde_json::from_slice(&raw).map_err(|_|"Generation marker refused")?;verify_activation(g,&s,&gm,&raw,&self.setup)?;gm.marker}else{serde_json::from_slice(&raw).map_err(|_|"Local carrier opt-in invalid")?};if m!=binding(&s,self.owner,self.issue,&self.session,self.slots)?{return Err("Carrier owner opt-in changed, expired or revoked".into())}Ok(s)}}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Action{kind:String,operation:String,message:Value}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Hello{version:u8,provider:String,operation:String,client_ephemeral:String,nonce:String,issued_at:u64,expires_at:u64,signature:String}
impl Hello{fn bytes(&self)->Vec<u8>{format!("ECLIPSE_HTTPS_V2_CLIENT_HELLO\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",self.version,self.provider,self.operation,self.client_ephemeral,self.nonce,self.issued_at,self.expires_at).into_bytes()}fn check(&self,s:&Setup,n:u64)->bool{let Some((_,pin))=s.pins.iter().find(|(p,_)|p==&self.provider)else{return false};self.version==2&&matches!(self.operation.as_str(),"submit"|"status")&&self.issued_at<=n.saturating_add(5)&&self.expires_at>n&&self.expires_at.checked_sub(self.issued_at).is_some_and(|v|v>0&&v<=30)&&unhex(&self.client_ephemeral,32).is_some()&&unhex(&self.nonce,32).is_some()&&verify(pin,&self.bytes(),&self.signature)}fn digest(&self)->Option<String>{let mut b=self.bytes();b.extend(unhex(&self.signature,64)?);Some(sha(&b))}}
fn verify(pin:&str,bytes:&[u8],sig:&str)->bool{match(unhex(pin,32),unhex(sig,64)){(Some(p),Some(s))=>UnparsedPublicKey::new(&ED25519,p).verify(bytes,&s).is_ok(),_=>false}}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ServerHello{version:u8,hello_digest:String,session_id:String,server_ephemeral:String,issued_at:u64,expires_at:u64,signature:String}
impl ServerHello{fn check(&self,h:&Hello,s:&Setup,n:u64)->bool{self.version==2&&h.digest().as_ref()==Some(&self.hello_digest)&&self.issued_at<=n.saturating_add(5)&&self.expires_at>n&&self.expires_at<=h.expires_at&&self.expires_at.checked_sub(self.issued_at).is_some_and(|v|v>0&&v<=30)&&unhex(&self.session_id,32).is_some()&&unhex(&self.server_ephemeral,32).is_some()&&verify(&s.server,format!("ECLIPSE_HTTPS_V2_SERVER_HELLO\n{}\n{}\n{}\n{}\n{}\n{}\n",self.version,self.hello_digest,self.session_id,self.server_ephemeral,self.issued_at,self.expires_at).as_bytes(),&self.signature)}}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Opaque{version:u8,session_id:String,ciphertext:String}
impl Opaque{fn valid(&self)->bool{self.version==2&&unhex(&self.session_id,32).is_some()&&self.ciphertext.len()<=MAX&&STANDARD_NO_PAD.decode(&self.ciphertext).ok().is_some_and(|b|b.len()>=16&&STANDARD_NO_PAD.encode(b)==self.ciphertext)}}
fn validate(a:&Action,s:&Setup,n:u64)->bool{if a.kind!="registered_encrypted"||serde_json::to_vec(&a.message).ok().is_none_or(|b|b.len()>MAX){return false}match a.operation.as_str(){"hello"=>serde_json::from_value::<Hello>(a.message.clone()).ok().is_some_and(|h|h.check(s,n)),"submit"|"status"=>serde_json::from_value::<Opaque>(a.message.clone()).ok().is_some_and(|o|o.valid()),_=>false}}
fn response_ok(a:&Action,s:&Setup,v:&Value,n:u64)->bool{if a.operation=="hello"{match(serde_json::from_value::<Hello>(a.message.clone()),serde_json::from_value::<ServerHello>(v.clone())){(Ok(h),Ok(r))=>r.check(&h,s,n),_=>false}}else{match(serde_json::from_value::<Opaque>(a.message.clone()),serde_json::from_value::<Opaque>(v.clone())){(Ok(i),Ok(r))=>r.valid()&&i.session_id==r.session_id,_=>false}}}
fn reject()->ExecutionOutcome{ExecutionOutcome::Rejected(json!({"carrier":"registered_encrypted","status":"local_authorization_or_scope_refused","execution_confirmed":false}))}
fn expired_status_hello_matches(s:&Setup,session:&str,r:&V3Request,n:i64)->bool{let Ok(a)=serde_json::from_value::<Action>(r.action.clone())else{return false};let Ok(h)=serde_json::from_value::<Hello>(a.message)else{return false};r.version==3&&r.session==session&&id(&r.id)&&a.kind=="registered_encrypted"&&a.operation=="hello"&&h.operation=="status"&&r.issued_at>=0&&r.expires_at.checked_sub(r.issued_at).is_some_and(|v|v>0&&v<=300)&&r.expires_at<=n&&n>=0&&h.expires_at<=n as u64&&h.issued_at<=r.issued_at as u64&&h.expires_at<=r.expires_at as u64&&h.check(s,r.issued_at as u64)}

fn expired_status_envelope_matches(s:&Setup,session:&str,r:&V3Request,hello:&V3Request,reply:&Value,n:i64)->bool{
 let Ok(a)=serde_json::from_value::<Action>(r.action.clone())else{return false};let Ok(o)=serde_json::from_value::<Opaque>(a.message)else{return false};
 let Ok(ha)=serde_json::from_value::<Action>(hello.action.clone())else{return false};let Ok(h)=serde_json::from_value::<Hello>(ha.message)else{return false};let Ok(sh)=serde_json::from_value::<ServerHello>(reply.clone())else{return false};
 r.version==3&&hello.version==3&&r.session==session&&hello.session==session&&r.id!=hello.id&&id(&r.id)&&id(&hello.id)&&a.kind=="registered_encrypted"&&a.operation=="status"&&o.valid()&&ha.kind=="registered_encrypted"&&ha.operation=="hello"&&h.operation=="status"&&hello.issued_at>=0&&r.issued_at>=0&&n>=0&&r.expires_at.checked_sub(r.issued_at).is_some_and(|v|v>0&&v<=300)&&r.expires_at<=n&&h.check(s,hello.issued_at as u64)&&sh.issued_at>=h.issued_at&&hello.expires_at>0&&sh.issued_at<hello.expires_at as u64&&sh.check(&h,s,sh.issued_at)&&sh.session_id==o.session_id&&sh.issued_at<=r.issued_at as u64&&(r.issued_at as u64)<sh.expires_at&&sh.expires_at<=n as u64
}


fn signed_transport_deadline(s:&Setup,session:&str,r:&V3Request,hello:&V3Request,reply:&Value)->Option<i64>{
 let a:Action=serde_json::from_value(r.action.clone()).ok()?;let o:Opaque=serde_json::from_value(a.message).ok()?;
 let ha:Action=serde_json::from_value(hello.action.clone()).ok()?;let h:Hello=serde_json::from_value(ha.message).ok()?;let sh:ServerHello=serde_json::from_value(reply.clone()).ok()?;
 if r.version!=3||hello.version!=3||r.session!=session||hello.session!=session||r.id==hello.id||!id(&r.id)||!id(&hello.id)||a.kind!="registered_encrypted"||!matches!(a.operation.as_str(),"submit"|"status")||!o.valid()||ha.kind!="registered_encrypted"||ha.operation!="hello"||h.operation!=a.operation||hello.issued_at<0||r.issued_at<0||r.expires_at.checked_sub(r.issued_at).is_none_or(|v|v<=0||v>300)||!h.check(s,hello.issued_at as u64)||sh.issued_at<h.issued_at||hello.expires_at<=0||sh.issued_at>=hello.expires_at as u64||!sh.check(&h,s,sh.issued_at)||sh.session_id!=o.session_id||sh.issued_at>r.issued_at as u64{return None}
 i64::try_from(sh.expires_at).ok()
}
fn before_post(operation:&str,n:i64,floor:i64,deadline:Option<i64>)->Result<(),&'static str>{
 if n<floor{return Err("clock_changed_before_transport")}
 if matches!(operation,"submit"|"status"){match deadline{None=>return Err("session_challenge_unverified_before_transport"),Some(e) if n>=e=>return Err("session_expired_before_transport"),_=>()}}Ok(())
}
fn pretransport_rejected(reason:&str)->ExecutionOutcome{ExecutionOutcome::Rejected(json!({"reason":reason,"transport_attempted":false,"execution_confirmed":false}))}

impl Executor for Carrier{fn transport_deadline(&self,r:&V3Request,h:&V3Request,reply:&Value)->Option<i64>{let s=self.check().ok()?;signed_transport_deadline(&s,&self.session,r,h,reply)}fn expired_status_envelope(&self,r:&V3Request,h:&V3Request,reply:&Value,n:i64)->bool{self.check().ok().is_some_and(|s|expired_status_envelope_matches(&s,&self.session,r,h,reply,n))}fn expired_status_hello(&self,r:&V3Request,n:i64)->bool{self.check().ok().is_some_and(|s|expired_status_hello_matches(&s,&self.session,r,n))}
fn authorize(&self,r:&V3Request,n:i64)->Option<ExecutionPlan>{let s=self.check().ok()?;let a:Action=serde_json::from_value(r.action.clone()).ok()?;if r.session!=self.session||!id(&r.id)||r.issued_at>n||r.expires_at<=n||r.expires_at.checked_sub(r.issued_at).is_none_or(|v|v<=0||v>300)||n<0||!validate(&a,&s,n as u64){return None}Some(ExecutionPlan{lane:if a.operation=="submit"{Lane::Delivery}else{Lane::ReadOnly},resources:vec![],estimated_mem_kib:4096})}
fn execute(&self,r:&V3Request)->ExecutionOutcome{let Ok(n)=now()else{return reject()};self.execute_bound(r,n,None)}
fn execute_bound(&self,r:&V3Request,clock_floor:i64,deadline:Option<i64>)->ExecutionOutcome{let Ok(n)=now()else{return reject()};if self.authorize(r,n).is_none(){return reject()}let Ok(s)=self.check()else{return reject()};let Ok(a)=serde_json::from_value::<Action>(r.action.clone())else{return reject()};if !validate(&a,&s,n as u64)||now().ok().is_none_or(|v|v>=r.expires_at){return reject()}let endpoint=match a.operation.as_str(){"hello"=>"http://127.0.0.1:8767/v2/hello","submit"=>"http://127.0.0.1:8767/v2/submit","status"=>"http://127.0.0.1:8767/v2/status",_=>return reject()};let Ok(raw)=serde_json::to_vec(&a.message)else{return reject()};let agent=ureq::AgentBuilder::new().redirects(0).try_proxy_from_env(false).timeout_connect(Duration::from_secs(2)).timeout(Duration::from_secs(8)).build();let Ok(send_now)=now()else{return pretransport_rejected("clock_unavailable_before_transport")};if let Err(reason)=before_post(&a.operation,send_now,clock_floor,deadline){return pretransport_rejected(reason)}if send_now>=r.expires_at{return pretransport_rejected("request_expired_before_transport")}let res=match agent.post(endpoint).set("Content-Type","application/json").send_bytes(&raw){Ok(v)=>v,Err(ureq::Error::Status(_,v))=>v,Err(_)=>return ExecutionOutcome::Uncertain};let code=res.status();if !(200..600).contains(&code)||(300..400).contains(&code)||!res.header("Content-Type").is_some_and(|v|v.eq_ignore_ascii_case("application/json")){return ExecutionOutcome::Uncertain}let mut bytes=Vec::new();if res.into_reader().take((MAX+1) as u64).read_to_end(&mut bytes).is_err()||bytes.len()>MAX{return ExecutionOutcome::Uncertain}let Ok(v)=serde_json::from_slice::<Value>(&bytes)else{return ExecutionOutcome::Uncertain};let Ok(n)=now()else{return ExecutionOutcome::Uncertain};if !response_ok(&a,&s,&v,n as u64){return ExecutionOutcome::Uncertain}ExecutionOutcome::Verified(json!({"carrier":"registered_encrypted","operation":a.operation,"http_status":code,"response":v,"execution_confirmed":false,"verification":"client_must_verify_signed_inner_receipt"}))}}
#[cfg(test)]mod tests{use super::*;#[test]fn fixed_carrier_actions(){let s=Setup{hash:"a".repeat(64),server:"b".repeat(64),scope:"c".repeat(64),registry:"d".repeat(64),horizon:99999,pins:vec![("chatgpt".into(),"e".repeat(64))]};let o=json!({"version":2,"session_id":"a".repeat(64),"ciphertext":STANDARD_NO_PAD.encode([0u8;16])});let good:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"status","message":o})).unwrap();assert!(validate(&good,&s,100));let bad:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"http://untrusted","message":{}})).unwrap();assert!(!validate(&bad,&s,100));assert!(serde_json::from_value::<Action>(json!({"kind":"registered_encrypted","operation":"submit","message":{},"script":"echo unsafe"})).is_err());assert!(serde_json::from_value::<Opaque>(json!({"version":2,"session_id":"a".repeat(64),"ciphertext":"bad","plaintext":"forbidden"})).is_err());}#[test]fn slots_must_be_distinct(){let s=Setup{hash:"h".into(),server:"s".into(),scope:"d".into(),registry:"r".into(),horizon:100,pins:vec![]};assert!(binding(&s,1,2,"session-123",[1,2,3,4]).is_ok());assert!(binding(&s,1,2,"session-123",[1,2,2,4]).is_err());}}


#[cfg(test)]mod expired_status_tests {
use super::*;
use ring::signature::{Ed25519KeyPair,KeyPair};
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
#[test]fn exact_expired_status_signed_hello_and_negative_cases(){
 let k=Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();
 let s=Setup{hash:"x".into(),server:"b".repeat(64),scope:"c".repeat(64),registry:"d".repeat(64),horizon:99999,pins:vec![("chatgpt".into(),hex(k.public_key().as_ref()))]};
 let mut h=Hello{version:2,provider:"chatgpt".into(),operation:"status".into(),client_ephemeral:"a".repeat(64),nonce:"b".repeat(64),issued_at:99,expires_at:129,signature:String::new()};
 let signed=|h:&mut Hello|{h.signature=hex(k.sign(&h.bytes()).as_ref());json!({"version":h.version,"provider":h.provider,"operation":h.operation,"client_ephemeral":h.client_ephemeral,"nonce":h.nonce,"issued_at":h.issued_at,"expires_at":h.expires_at,"signature":h.signature})};
 let mut r=V3Request{version:3,session:"fixture-session".into(),id:"fixture-hello".into(),issued_at:100,expires_at:145,action:json!({"kind":"registered_encrypted","operation":"hello","message":signed(&mut h)})};
 assert!(expired_status_hello_matches(&s,"fixture-session",&r,146));
 assert!(!expired_status_hello_matches(&s,"fixture-session",&r,128));
 r.action["message"]["signature"]=json!("0".repeat(128));assert!(!expired_status_hello_matches(&s,"fixture-session",&r,146));
 h.operation="submit".into();r.action["message"]=signed(&mut h);assert!(!expired_status_hello_matches(&s,"fixture-session",&r,146));
 h.operation="status".into();r.action["message"]=signed(&mut h);r.action["operation"]=json!("submit");assert!(!expired_status_hello_matches(&s,"fixture-session",&r,146));
 r.action["operation"]=json!("unknown");assert!(!expired_status_hello_matches(&s,"fixture-session",&r,146));
}
}

#[cfg(test)]mod additive_generation_pin_tests{use super::*;#[test]fn same_provider_multiple_roots_preserve_exact_key(){let mut p=vec![];let a="a".repeat(64);let b="b".repeat(64);assert!(record_provider_pin(&mut p,"chatgpt",&a).is_ok());assert!(record_provider_pin(&mut p,"chatgpt",&a).is_ok());assert_eq!(p.len(),1);assert!(record_provider_pin(&mut p,"chatgpt",&b).is_err());assert!(record_provider_pin(&mut p,"unknown",&a).is_err());assert!(record_provider_pin(&mut p,"gemini","bad").is_err());assert!(record_provider_pin(&mut p,"gemini",&b).is_ok());assert_eq!(p.len(),2);}}


#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivationBinding{pub commit_path:PathBuf,pub manifest_sha256:String,pub prior_server_pin:String}
#[derive(Clone)]struct GenerationRuntime{config_path:PathBuf,activation:ActivationBinding}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationMarker{schema:u8,marker:Marker,manifest_sha256:String,plan_sha256:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationPlan{schema_version:u8,old_config_sha256:String,old_config_path:PathBuf,old_setup_path:PathBuf,old_marker_path:PathBuf,new_config_sha256:String,old_setup_sha256:String,old_marker_sha256:String,new_scope_digest:String,server_public_key:String,generation_manifest_sha256:String,new_setup_path:PathBuf,new_marker_path:PathBuf,new_config_path:PathBuf,activation_commit_path:PathBuf,old_run_sha256:String,new_run_sha256:String,native_pending_path:PathBuf,native_lock_path:PathBuf,native_helper_sha256:String,candidate_binary_path:PathBuf,candidate_binary_sha256:String,native_receipt_path:PathBuf,worker_lock_path:PathBuf,worker_lock_dev:u64,worker_lock_ino:u64,managed_old_launcher_sha256:String,old_deployment:String,new_deployment:String,#[serde(default)]same_rights_renewal:bool,#[serde(default)]script_scope_expansion:bool,#[serde(default)]client_pin_replacement:bool,#[serde(default)]prior_activation_commit_sha256:Option<String>,#[serde(default)]retained_hold_witness_sha256:Option<String>,#[serde(default)]retained_hold_count:Option<u64>,#[serde(default)]retained_delivery_holds:Option<Value>}
fn exact_json(p:&Path,cap:usize)->Result<(Value,Vec<u8>),String>{let raw=read_private(p,cap)?;let value:Value=serde_json::from_slice(&raw).map_err(|_|"Generation JSON refused")?;Ok((value,raw))}
fn approved_body(v:&Value,pin:&str,domain:&str)->Result<Value,String>{
 let obj=v.as_object().ok_or("Signed envelope refused")?;
 if obj.len()!=2||!obj.contains_key("body")||!obj.contains_key("signature"){return Err("Signed envelope refused".into())}
 let b=v["body"].clone();let raw=serde_json::to_string(&b).map_err(|_|"Signed body refused")?;
 if !verify(pin,format!("{domain}\n{raw}\n").as_bytes(),field(v,"signature")?){return Err("Generation signature refused".into())}Ok(b)
}
fn approval_window(b:&Value)->Result<(i64,i64),String>{
 let a=b["approved_at"].as_i64().ok_or("Approval time missing")?;let e=b["expires_at"].as_i64().ok_or("Approval expiry missing")?;
 if a<0||e.checked_sub(a).is_none_or(|v|v<=0||v>300)||b["schema_version"]!=1{return Err("Generation approval window refused".into())}Ok((a,e))
}
fn verify_activation(g:&GenerationRuntime,s:&Setup,m:&GenerationMarker,raw:&[u8],setup_path:&Path)->Result<(),String>{
 if m.schema!=1||m.manifest_sha256!=g.activation.manifest_sha256||s.server!=g.activation.prior_server_pin||unhex(&m.plan_sha256,32).is_none(){return Err("Generation marker binding refused".into())}
 let (env,_)=exact_json(&g.activation.commit_path,32*1024)?;
 let b=approved_body(&env,&g.activation.prior_server_pin,"ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1")?;
 let (a,e)=approval_window(&b)?;
 let committed=b["committed_at"].as_i64().ok_or("Generation commit time missing")?;
 if committed<a||committed>e||committed>now()?||b["generation_manifest_sha256"]!=g.activation.manifest_sha256||b["server_public_key"]!=s.server||b["new_scope_digest"]!=s.scope||b["v3_plan_sha256"]!=m.plan_sha256||b["v3_marker_sha256"]!=sha(raw)||b["v3_config_sha256"]!=sha(&read_private(&g.config_path,16*1024)?)||b["generation_setup_sha256"]!=sha(&read_private(setup_path,64*1024)?){return Err("Generation commit binding refused".into())}
 let approval_path=g.activation.commit_path.with_file_name("activation-review.approved.json");
 let (approval,araw)=exact_json(&approval_path,32*1024)?;
 if b["approval_sha256"]!=sha(&araw){return Err("Generation approval changed".into())}
 let ap=approved_body(&approval,&g.activation.prior_server_pin,"ECLIPSE_GENERATION_OWNER_REVIEW_V1")?;
 if approval_window(&ap)?!=(a,e)||ap.as_object().is_none_or(|fields|fields.iter().any(|(k,v)|b.get(k)!=Some(v))){return Err("Generation approval/commit differs".into())}
 Ok(())
}
impl Carrier{

 /// Previous generation provenance only: returns no Executor and grants
 /// no old scope execution after expiry. New marker/runtime still checks its
 /// own current standing horizon and exact signed generation commit.
 pub fn verify_prior_generation(config_path:&Path,activation:&ActivationBinding,setup_path:&Path,marker_path:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<(),String>{
  let s=setup_mode_with_prior_proof(setup_path,true,true)?;
  let raw=read_private(marker_path,8192)?;let m:GenerationMarker=serde_json::from_slice(&raw).map_err(|_|"Prior generation marker refused")?;
  verify_activation(&GenerationRuntime{config_path:config_path.into(),activation:activation.clone()},&s,&m,&raw,setup_path)?;
  if m.marker!=binding(&s,owner,issue,session,slots)?{return Err("Prior generation identity refused".into())}
  Ok(())
 }

 pub fn load_generation(config_path:&Path,activation:&ActivationBinding,setup_path:&Path,marker_path:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<Self,String>{
  let c=Self{setup:setup_path.into(),marker:marker_path.into(),owner,issue,session:session.into(),slots,generation:Some(GenerationRuntime{config_path:config_path.into(),activation:activation.clone()})};c.check()?;Ok(c)
 }
}
/// Stages an activation-bound marker after exact prior-key signed owner review.
/// The marker cannot load in the old path and does not authorize startup before
/// the signed final commit binds all exact candidate files.
pub fn materialize_generation_marker(old_config:&Path,new_config:&Path,old_setup:&Path,old_marker:&Path,new_setup:&Path,new_marker:&Path,worker_lock:&Path,old_activation:Option<&ActivationBinding>,retained_holds:Option<&Value>,activation:&ActivationBinding,plan_path:&Path,approval_path:&Path,review_path:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4])->Result<(),String>{
 if let Some(prior)=old_activation{Carrier::verify_prior_generation(old_config,prior,old_setup,old_marker,owner,issue,session,slots)?;}else{let _=Carrier::load(old_setup,old_marker,owner,issue,session,slots)?;}
 let old=setup_mode_with_prior_proof(old_setup,old_activation.is_some(),old_activation.is_some())?;let new=setup_mode(new_setup,true)?;
 let (pv,praw)=exact_json(plan_path,32*1024)?;
 let p:GenerationPlan=serde_json::from_value(pv).map_err(|_|"Generation plan refused")?;
 let psha=sha(&praw);
 if let Some(prior)=old_activation{
  let (_,old_scope_raw)=exact_json(old_setup,64*1024)?;let old_value:Value=serde_json::from_slice(&old_scope_raw).map_err(|_|"Prior scope refused")?;
  let (new_value,_)=exact_json(new_setup,64*1024)?;
  if u8::from(p.same_rights_renewal)+u8::from(p.script_scope_expansion)+u8::from(p.client_pin_replacement)!=1{return Err("Exact one successor mode required".into())}
  let witness=retained_holds.ok_or("Retained Delivery hold witness required")?;
  let prior_hash=sha(&read_private(&prior.commit_path,32*1024)?);
  if p.client_pin_replacement{client_pin_replacement_scope_shape(&old_value,&new_value,&prior_hash,&p.generation_manifest_sha256,now()?.try_into().map_err(|_|"Clock refused")?)?;}
  else if p.script_scope_expansion{script_expansion_scope_shape(&old_value["setup"]["scope"],&new_value["setup"]["scope"])?;}else{same_rights_scope_shape(&old_value["setup"]["scope"],&new_value["setup"]["scope"])?;}
  retained_renewal_matches(true,p.prior_activation_commit_sha256.as_deref(),p.retained_hold_witness_sha256.as_deref(),p.retained_hold_count,p.retained_delivery_holds.as_ref(),&prior_hash,witness)?;
 }else if p.same_rights_renewal||p.script_scope_expansion||p.client_pin_replacement||p.prior_activation_commit_sha256.is_some()||p.retained_hold_witness_sha256.is_some()||p.retained_hold_count.is_some()||p.retained_delivery_holds.is_some()||retained_holds.is_some(){return Err("Unexpected second-hop renewal proof".into())}
 let (approval,_)=exact_json(approval_path,32*1024)?;
 let ab=approved_body(&approval,&old.server,"ECLIPSE_GENERATION_OWNER_REVIEW_V1")?;
 let (a,e)=approval_window(&ab)?;let t=now()?;
 if t<a||t>e||p.schema_version!=1||[&p.old_run_sha256,&p.new_run_sha256,&p.native_helper_sha256,&p.candidate_binary_sha256,&p.managed_old_launcher_sha256,&p.old_deployment,&p.new_deployment].iter().any(|h|unhex(h,32).is_none())||!p.native_pending_path.is_absolute()||!p.native_lock_path.is_absolute()||!p.native_receipt_path.is_absolute()||!p.candidate_binary_path.is_absolute()||p.worker_lock_path.as_path()!=worker_lock||p.worker_lock_ino==0||p.old_deployment==p.new_deployment||p.old_run_sha256==p.new_run_sha256||old.server!=new.server||activation.prior_server_pin!=old.server||p.server_public_key!=old.server||p.new_scope_digest!=new.scope||p.generation_manifest_sha256!=activation.manifest_sha256||
 p.old_config_path.as_path()!=old_config||p.old_setup_path.as_path()!=old_setup||p.old_marker_path.as_path()!=old_marker||p.old_config_sha256!=sha(&read_private(old_config,16*1024)?)||p.new_config_sha256!=sha(&read_private(new_config,16*1024)?)||p.old_setup_sha256!=old.hash||p.old_marker_sha256!=sha(&read_private(old_marker,8192)?)||
 p.new_setup_path.as_path()!=new_setup||p.new_marker_path.as_path()!=new_marker||p.new_config_path.as_path()!=new_config||p.activation_commit_path!=activation.commit_path||
 ab["review_sha256"]!=sha(&read_private(review_path,64*1024)?)||ab["generation_manifest_sha256"]!=activation.manifest_sha256||ab["prior_scope_digest"]!=old.scope||ab["new_scope_digest"]!=new.scope||ab["server_public_key"]!=old.server||ab["v3_plan_sha256"]!=psha{return Err("Exact owner generation plan refused".into())}
 let lock=fs::symlink_metadata(worker_lock).map_err(|_|"V3 worker lock unavailable")?;if !lock.is_file()||lock.dev()!=p.worker_lock_dev||lock.ino()!=p.worker_lock_ino{return Err("V3 worker lock identity changed".into())}
 if activation.commit_path.exists(){return Err("Activation commit already present".into())}
 let marker=GenerationMarker{schema:1,marker:binding(&new,owner,issue,session,slots)?,manifest_sha256:activation.manifest_sha256.clone(),plan_sha256:psha};
 let raw=serde_json::to_vec(&marker).map_err(|_|"Generation marker refused")?;
 private_parent(new_marker)?;
 if new_marker.exists(){if read_private(new_marker,8192)?!=raw{return Err("Existing generation marker differs".into())}println!("V3_GENERATION_MARKER_STAGED {}",sha(&raw));return Ok(())}
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(new_marker).map_err(|_|"Generation marker already exists or refused")?;
 f.write_all(&raw).and_then(|_|f.sync_all()).map_err(|_|"Generation marker write refused")?;
 fs::File::open(new_marker.parent().ok_or("Generation marker parent missing")?).and_then(|d|d.sync_all()).map_err(|_|"Generation marker parent sync refused")?;
 println!("V3_GENERATION_MARKER_STAGED {}",sha(&raw));Ok(())
}


#[cfg(test)] mod generation_activation_tests {
 use super::*;
 use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
 #[test]fn generation_review_signature_and_window_fail_closed(){
  let key=Ed25519KeyPair::from_seed_unchecked(&[17;32]).unwrap();let pin=hex(key.public_key().as_ref());let domain="ECLIPSE_GENERATION_OWNER_REVIEW_V1";
  let body=json!({"schema_version":1,"approved_at":100,"expires_at":400,"new_scope_digest":"a".repeat(64)});
  let raw=serde_json::to_string(&body).unwrap();let env=json!({"body":body,"signature":hex(key.sign(format!("{domain}\n{raw}\n").as_bytes()).as_ref())});
  assert_eq!(approval_window(&approved_body(&env,&pin,domain).unwrap()).unwrap(),(100,400));
  assert!(approved_body(&env,&pin,"ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1").is_err());
  let mut tampered=env.clone();tampered["body"]["expires_at"]=json!(401);assert!(approved_body(&tampered,&pin,domain).is_err());assert!(approval_window(&tampered["body"]).is_err());
  assert!(approved_body(&env,&"a".repeat(64),domain).is_err());
 }
 #[test]fn generation_marker_cannot_decode_as_legacy_marker(){
  let setup=Setup{hash:"h".into(),server:"s".into(),scope:"d".into(),registry:"r".into(),horizon:100,pins:vec![]};
  let m=GenerationMarker{schema:1,marker:binding(&setup,1,2,"fixture-session",[1,2,3,4]).unwrap(),manifest_sha256:"a".repeat(64),plan_sha256:"b".repeat(64)};
  assert!(serde_json::from_slice::<Marker>(&serde_json::to_vec(&m).unwrap()).is_err());
 }
}

#[cfg(test)]mod status_envelope_tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
 #[test]fn status_envelope_signed_challenge_only(){
 let client=Ed25519KeyPair::from_seed_unchecked(&[3;32]).unwrap();let server=Ed25519KeyPair::from_seed_unchecked(&[4;32]).unwrap();
 let s=Setup{hash:"x".into(),server:hex(server.public_key().as_ref()),scope:"d".repeat(64),registry:"r".repeat(64),horizon:99999,pins:vec![("chatgpt".into(),hex(client.public_key().as_ref()))]};
 let mut h=Hello{version:2,provider:"chatgpt".into(),operation:"status".into(),client_ephemeral:"b".repeat(64),nonce:"c".repeat(64),issued_at:100,expires_at:130,signature:String::new()};h.signature=hex(client.sign(&h.bytes()).as_ref());
 let hello=V3Request{version:3,session:"fixture-session".into(),id:"fixture-hello".into(),issued_at:101,expires_at:145,action:json!({"kind":"registered_encrypted","operation":"hello","message":{"version":h.version,"provider":h.provider,"operation":h.operation,"client_ephemeral":h.client_ephemeral,"nonce":h.nonce,"issued_at":h.issued_at,"expires_at":h.expires_at,"signature":h.signature}})};
 let hd=h.digest().unwrap();let sid="e".repeat(64);let ephemeral="f".repeat(64);
 let sig=hex(server.sign(format!("ECLIPSE_HTTPS_V2_SERVER_HELLO\n2\n{hd}\n{sid}\n{ephemeral}\n105\n130\n").as_bytes()).as_ref());
 let reply=json!({"version":2,"hello_digest":hd,"session_id":sid,"server_ephemeral":ephemeral,"issued_at":105,"expires_at":130,"signature":sig});
 let mut r=V3Request{version:3,session:"fixture-session".into(),id:"fixture-status".into(),issued_at:110,expires_at:155,action:json!({"kind":"registered_encrypted","operation":"status","message":{"version":2,"session_id":sid,"ciphertext":STANDARD_NO_PAD.encode([0u8;16])}})};
 assert!(expired_status_envelope_matches(&s,"fixture-session",&r,&hello,&reply,156));
 assert!(!expired_status_envelope_matches(&s,"fixture-session",&r,&hello,&reply,129));
 let mut bad=reply.clone();bad["signature"]=json!("0".repeat(128));assert!(!expired_status_envelope_matches(&s,"fixture-session",&r,&hello,&bad,156));
 r.action["operation"]=json!("submit");assert!(!expired_status_envelope_matches(&s,"fixture-session",&r,&hello,&reply,156));
 r.action["operation"]=json!("status");r.action["message"]["session_id"]=json!("1".repeat(64));assert!(!expired_status_envelope_matches(&s,"fixture-session",&r,&hello,&reply,156));
 }
}


/// Native wrapper startup witness: no network, command, queue mutation or grant.

fn native_ui_review(review:&Value,new_deployment:&str)->Result<Option<(String,String)>,String>{
 const UI:&str="/data/data/com.termux/files/home/.local/bin/eclipse-rust-ui";
 const HELPER:&str="/data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release";
 if unhex(new_deployment,32).is_none(){return Err("Native deployment token refused".into())}
 let ui=&review["native_ui"];
 if ui.as_object().is_none_or(|o|o.len()!=4)||ui["path"]!=UI{return Err("Native UI review path refused".into())}
 match ui["link_native_bridge"].as_bool(){
  Some(false)=>{if !ui["new_ui_sha256"].is_null()||(!ui["old_ui_sha256"].is_null()&&ui["old_ui_sha256"].as_str().is_none_or(|v|unhex(v,32).is_none())){return Err("Native UI unchanged review refused".into())}Ok(None)},
  Some(true)=>{
   let old=field(ui,"old_ui_sha256")?;let new=field(ui,"new_ui_sha256")?;
   let wrapper=format!("#!/data/data/com.termux/files/usr/bin/sh\nexec {HELPER} launch {new_deployment} \"$@\"\n");
   if unhex(old,32).is_none()||new!=sha(wrapper.as_bytes())||old==new{return Err("Native UI wrapper digest refused".into())}
   Ok(Some((old.into(),new.into())))
  },
  None=>Err("Native UI review decision missing".into())
 }
}

pub fn native_run_preflight(config_path:&Path,activation:&ActivationBinding,setup_path:&Path,marker_path:&Path,worker_lock:&Path,owner:u64,issue:u64,session:&str,slots:[u64;4],plan_path:&Path,run_sha:&str)->Result<(),String>{
 if unhex(run_sha,32).is_none(){return Err("Native run digest refused".into())}
 let _=Carrier::load_generation(config_path,activation,setup_path,marker_path,owner,issue,session,slots)?;
 let (pv,praw)=exact_json(plan_path,32*1024)?;
 let p:GenerationPlan=serde_json::from_value(pv).map_err(|_|"Native generation plan refused")?;
 let raw=read_private(marker_path,8192)?;
 let m:GenerationMarker=serde_json::from_slice(&raw).map_err(|_|"Generation marker refused")?;
 if p.schema_version!=1||p.new_run_sha256!=run_sha||p.new_config_path.as_path()!=config_path||p.new_setup_path.as_path()!=setup_path||p.new_marker_path.as_path()!=marker_path||p.activation_commit_path!=activation.commit_path||p.generation_manifest_sha256!=activation.manifest_sha256||p.server_public_key!=activation.prior_server_pin||p.worker_lock_path.as_path()!=worker_lock||p.new_config_sha256!=sha(&read_private(config_path,16*1024)?)||m.plan_sha256!=sha(&praw){return Err("Native reviewed run witness refused".into())}
 let l=fs::symlink_metadata(worker_lock).map_err(|_|"Native worker lock unavailable")?;if !l.is_file()||l.dev()!=p.worker_lock_dev||l.ino()!=p.worker_lock_ino{return Err("Native worker lock changed".into())}
 let (env,_)=exact_json(&activation.commit_path,32*1024)?;
 let body=approved_body(&env,&activation.prior_server_pin,"ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1")?;
 let (review,review_raw)=exact_json(&activation.commit_path.with_file_name("activation-review.unapproved.json"),64*1024)?;
 if body["review_sha256"]!=sha(&review_raw)||body["v3_plan_sha256"]!=m.plan_sha256||body["generation_manifest_sha256"]!=activation.manifest_sha256||body["server_public_key"]!=activation.prior_server_pin||body["v3_config_sha256"]!=sha(&read_private(config_path,16*1024)?)||body["v3_marker_sha256"]!=sha(&raw)||body["generation_setup_sha256"]!=sha(&read_private(setup_path,64*1024)?){return Err("Native UI signed review digest refused".into())}
 let ui=native_ui_review(&review,&p.new_deployment)?;
 println!("V3_NATIVE_RUN_PREFLIGHT_PASS");
 if let Some((old,new))=ui{println!("V3_NATIVE_UI_REVIEW_PASS {old} {new}")}else{println!("V3_NATIVE_UI_LINK_UNCHANGED")}
 Ok(())
}

#[cfg(test)]mod native_run_gate_tests{use super::*;#[test]fn native_run_preflight_refuses_invalid_digest_without_io(){let a=ActivationBinding{commit_path:"/fixture/activation-commit.json".into(),manifest_sha256:"a".repeat(64),prior_server_pin:"b".repeat(64)};let p=Path::new("/fixture/missing");assert_eq!(native_run_preflight(p,&a,p,p,p,1,1,"fixture-session",[1,2,3,4],p,"bad").unwrap_err(),"Native run digest refused");assert!(native_run_preflight(p,&a,p,p,p,1,1,"fixture-session",[1,2,3,4],p,&"c".repeat(64)).is_err());}}

#[cfg(test)]mod capability_generation_scope_tests{
 use super::*;
 fn fixture()->Value{let pin="a".repeat(64);json!({"rules":[{"provider":"chatgpt","client_public_key":pin,"root_alias":"old-root","profile_digest":"b".repeat(64),"actions":["run_registered"]},{"provider":"chatgpt","client_public_key":pin,"root_alias":"new-root","profile_digest":null,"actions":["run_capability"]}],"registered_only":{"registry_digest":"c".repeat(64),"recipes":[{"provider":"chatgpt","root_alias":"old-root","profile_digest":"b".repeat(64),"recipe_digest":"d".repeat(64)}],"capability_scope":{"policy_digest":"e".repeat(64),"bindings":[{"provider":"chatgpt","root_alias":"new-root","capability_id":"reviewed-read"}]}}})}
 #[test]fn capability_generation_only_exact_bound_same_pin(){
  let q=fixture();assert!(reviewed_scope_pins(&q,false).is_err());assert_eq!(reviewed_scope_pins(&q,true).unwrap().len(),1);
  let mut bad=q.clone();bad["rules"][1]["actions"]=json!(["run_capability","run"]);assert!(reviewed_scope_pins(&bad,true).is_err());
  let mut bad=q.clone();bad["rules"][1]["client_public_key"]=json!("f".repeat(64));assert!(reviewed_scope_pins(&bad,true).is_err());
  let mut bad=q.clone();bad["registered_only"]["capability_scope"]["bindings"][0]["root_alias"]=json!("other-root");assert!(reviewed_scope_pins(&bad,true).is_err());
  let mut bad=q.clone();bad["registered_only"]["capability_scope"]["bindings"][0]["provider"]=json!("gemini");assert!(reviewed_scope_pins(&bad,true).is_err());
  let mut bad=q.clone();bad["rules"][1]["profile_digest"]=json!("b".repeat(64));assert!(reviewed_scope_pins(&bad,true).is_err());
  let mut legacy=q.clone();legacy["registered_only"].as_object_mut().unwrap().remove("capability_scope");legacy["rules"].as_array_mut().unwrap().pop();assert_eq!(reviewed_scope_pins(&legacy,false).unwrap().len(),1);
 }
 #[test]fn receipt_ack_must_remain_opaque_status_carrier(){
  let s=Setup{hash:"h".into(),server:"s".into(),scope:"d".into(),registry:"r".into(),horizon:100,pins:vec![]};
  let o=json!({"version":2,"session_id":"a".repeat(64),"ciphertext":STANDARD_NO_PAD.encode([0u8;16])});
  let a:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"status","message":o})).unwrap();assert!(validate(&a,&s,50));
  let raw:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"status","message":{"envelope":{},"delivery_ack":{}}})).unwrap();assert!(!validate(&raw,&s,50));
  let raw:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"run_capability","message":{}})).unwrap();assert!(!validate(&raw,&s,50));
  let raw:Action=serde_json::from_value(json!({"kind":"registered_encrypted","operation":"submit","message":{"action":"run_capability","script":"not permitted"}})).unwrap();assert!(!validate(&raw,&s,50));
 }
}

#[cfg(test)]mod native_ui_review_tests{use super::*;
 #[test]fn native_ui_review_exact_wrapper_and_no_link(){
 let token="a".repeat(64);let path="/data/data/com.termux/files/home/.local/bin/eclipse-rust-ui";let wrapper=format!("#!/data/data/com.termux/files/usr/bin/sh\nexec /data/data/com.termux/files/home/.eclipse-execution-pilot/rust-v3-release/github_v3_release launch {token} \"$@\"\n");let new=sha(wrapper.as_bytes());let old="b".repeat(64);
 let r=json!({"native_ui":{"path":path,"link_native_bridge":true,"old_ui_sha256":old,"new_ui_sha256":new}});assert_eq!(native_ui_review(&r,&token).unwrap(),Some((old,new)));
 let mut bad=r.clone();bad["native_ui"]["new_ui_sha256"]=json!("c".repeat(64));assert!(native_ui_review(&bad,&token).is_err());assert!(native_ui_review(&r,&"d".repeat(64)).is_err());
 let no=json!({"native_ui":{"path":path,"link_native_bridge":false,"old_ui_sha256":null,"new_ui_sha256":null}});assert_eq!(native_ui_review(&no,&token).unwrap(),None);
 let mut custom=no.clone();custom["native_ui"]["old_ui_sha256"]=json!("e".repeat(64));assert_eq!(native_ui_review(&custom,&token).unwrap(),None);
 let mut bad=no.clone();bad["native_ui"]["new_ui_sha256"]=json!("a".repeat(64));assert!(native_ui_review(&bad,&token).is_err());
 let mut bad=r.clone();bad["native_ui"]["path"]=json!("/other");assert!(native_ui_review(&bad,&token).is_err());
 }
}

#[cfg(test)]mod first_transport_gate_tests{use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};
 fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
 #[test]fn first_transport_signed_submit_deadline_and_post_gate(){
 let client=Ed25519KeyPair::from_seed_unchecked(&[3;32]).unwrap();let server=Ed25519KeyPair::from_seed_unchecked(&[4;32]).unwrap();
 let s=Setup{hash:"x".into(),server:hex(server.public_key().as_ref()),scope:"d".repeat(64),registry:"r".repeat(64),horizon:99999,pins:vec![("chatgpt".into(),hex(client.public_key().as_ref()))]};
 let mut h=Hello{version:2,provider:"chatgpt".into(),operation:"submit".into(),client_ephemeral:"b".repeat(64),nonce:"c".repeat(64),issued_at:100,expires_at:130,signature:String::new()};h.signature=hex(client.sign(&h.bytes()).as_ref());
 let hello=V3Request{version:3,session:"fixture-session".into(),id:"fixture-hello".into(),issued_at:101,expires_at:145,action:json!({"kind":"registered_encrypted","operation":"hello","message":{"version":h.version,"provider":h.provider,"operation":h.operation,"client_ephemeral":h.client_ephemeral,"nonce":h.nonce,"issued_at":h.issued_at,"expires_at":h.expires_at,"signature":h.signature}})};
 let hd=h.digest().unwrap();let sid="e".repeat(64);let ep="f".repeat(64);let sig=hex(server.sign(format!("ECLIPSE_HTTPS_V2_SERVER_HELLO\n2\n{hd}\n{sid}\n{ep}\n105\n130\n").as_bytes()).as_ref());let reply=json!({"version":2,"hello_digest":hd,"session_id":sid,"server_ephemeral":ep,"issued_at":105,"expires_at":130,"signature":sig});
 let mut r=V3Request{version:3,session:"fixture-session".into(),id:"fixture-submit".into(),issued_at:131,expires_at:176,action:json!({"kind":"registered_encrypted","operation":"submit","message":{"version":2,"session_id":sid,"ciphertext":STANDARD_NO_PAD.encode([0u8;16])}})};
 assert_eq!(signed_transport_deadline(&s,"fixture-session",&r,&hello,&reply),Some(130));assert_eq!(before_post("submit",131,131,Some(130)),Err("session_expired_before_transport"));assert_eq!(before_post("submit",120,119,Some(130)),Ok(()));assert_eq!(before_post("submit",118,119,Some(130)),Err("clock_changed_before_transport"));
 r.action["operation"]=json!("status");assert!(signed_transport_deadline(&s,"fixture-session",&r,&hello,&reply).is_none());
 r.action["operation"]=json!("submit");r.action["message"]["session_id"]=json!("a".repeat(64));assert!(signed_transport_deadline(&s,"fixture-session",&r,&hello,&reply).is_none());
 }
}


#[cfg(test)]mod renewal_generation_tests{
 use super::*;use ring::signature::{Ed25519KeyPair,KeyPair};use std::os::unix::fs::{DirBuilderExt,OpenOptionsExt};
 fn hx(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
 fn scope()->Value{let pin="a".repeat(64);json!({"schema_version":2,"route_digest":"1".repeat(64),"root_policy_digest":"2".repeat(64),"issued_at":1,"expires_at":100,"rules":[{"provider":"chatgpt","client_public_key":pin,"root_alias":"root","profile_digest":"b".repeat(64),"actions":["run_registered"]},{"provider":"chatgpt","client_public_key":pin,"root_alias":"root","profile_digest":null,"actions":["run_capability"]}],"registered_only":{"registry_digest":"c".repeat(64),"recipes":[{"provider":"chatgpt","root_alias":"root","profile_digest":"b".repeat(64),"recipe_digest":"d".repeat(64)}],"capability_scope":{"policy_digest":"e".repeat(64),"bindings":[{"provider":"chatgpt","root_alias":"root","capability_id":"read"}]}}})}
 #[test]fn renewal_generation_exact_same_rights_and_hold_witness(){
 let old=scope();let mut new=old.clone();new["expires_at"]=json!(200);new["registered_only"]["registry_digest"]=json!("f".repeat(64));new["registered_only"]["historical_capability_scopes"]=json!([old["registered_only"]["capability_scope"]]);new["registered_only"]["capability_scope"]["policy_digest"]=json!("3".repeat(64));
 assert!(same_rights_scope_shape(&old,&new).is_ok());assert!(reviewed_scope_pins(&new,false).is_err());
 let mut bad=new.clone();bad["rules"][1]["actions"]=json!(["run_capability","run"]);assert!(same_rights_scope_shape(&old,&bad).is_err());
 let mut bad=new.clone();bad["registered_only"]["historical_capability_scopes"][0]["bindings"][0]["root_alias"]=json!("other");assert!(same_rights_scope_shape(&old,&bad).is_err());
 let held=json!([{"slot":2,"generation":9,"fingerprint":"a".repeat(64),"reservation_state":"HOLD"}]);let hash=sha(&serde_json::to_vec(&held).unwrap());let prior="b".repeat(64);
 assert!(retained_renewal_matches(true,Some(&prior),Some(&hash),Some(1),Some(&held),&prior,&held).is_ok());
 assert!(retained_renewal_matches(true,Some(&prior),Some(&hash),Some(0),Some(&held),&prior,&held).is_err());
 let mut changed=held.clone();changed[0]["slot"]=json!(3);assert!(retained_renewal_matches(true,Some(&prior),Some(&hash),Some(1),Some(&held),&prior,&changed).is_err());
 }

 #[test]fn script_only_additive_generation_preserves_prior_status_exactly(){
  let old=scope();let mut new=old.clone();let cap=&old["registered_only"]["capability_scope"];
  new["registered_only"]["capability_scope"]["policy_digest"]=json!("3".repeat(64));
  new["registered_only"]["capability_scope"]["bindings"].as_array_mut().unwrap().push(json!({"provider":"chatgpt","root_alias":"root","capability_id":"root-trusted-inline"}));
  new["registered_only"]["historical_capability_scopes"]=json!([cap]);
  assert!(script_expansion_scope_shape(&old,&new).is_ok());assert!(same_rights_scope_shape(&old,&new).is_err());assert!(reviewed_scope_pins(&new,false).is_err());
  let mut bad=new.clone();bad["expires_at"]=json!(999);assert!(script_expansion_scope_shape(&old,&bad).is_err());
  let mut bad=new.clone();bad["registered_only"]["registry_digest"]=json!("4".repeat(64));assert!(script_expansion_scope_shape(&old,&bad).is_err());
  let mut bad=new.clone();bad["registered_only"]["capability_scope"]["bindings"][1]["root_alias"]=json!("other");assert!(script_expansion_scope_shape(&old,&bad).is_err());
  let mut bad=new.clone();bad["registered_only"]["historical_capability_scopes"][0]["bindings"][0]["capability_id"]=json!("other");assert!(script_expansion_scope_shape(&old,&bad).is_err());
  let mut bad=new.clone();bad["registered_only"]["capability_scope"]["bindings"][0]["capability_id"]=json!("other");assert!(script_expansion_scope_shape(&old,&bad).is_err());
 }
 #[test]fn renewal_generation_expired_old_scope_is_provenance_only(){
 let key=Ed25519KeyPair::from_seed_unchecked(&[17;32]).unwrap();let pin=hx(key.public_key().as_ref());let n=now().unwrap();let horizon=n-1;
 let root=std::env::temp_dir().join(format!("eclipse-v3-prior-expired-{}",std::process::id()));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();struct Clean(PathBuf);impl Drop for Clean{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _clean=Clean(root.clone());
 let put=|p:&Path,b:&[u8]|{let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).unwrap();f.write_all(b).unwrap();f.sync_all().unwrap();};
 let config=root.join("config");let setup_path=root.join("setup");let marker_path=root.join("marker");let commit_path=root.join("activation-commit.json");let approval_path=root.join("activation-review.approved.json");let scope_digest="f".repeat(64);let manifest="c".repeat(64);let plan="d".repeat(64);
 let mut q=scope();q["rules"][0]["client_public_key"]=json!(pin);q["rules"][1]["client_public_key"]=json!(pin);let raw=json!({"transport_mode":"registered-only","renewal_status":{"transport_mode":"registered-only","enabled":true,"revoked":false,"server_public_key":pin,"transport_scope_digest":scope_digest,"standing_expires_at":horizon},"setup":{"scope":q,"server_public_key":pin,"transport_scope_digest":scope_digest,"transport_renewal":{"body":{"standing_expires_at":horizon,"transport_scope_digest":scope_digest,"server_public_key":pin}}}});
 let setup_raw=serde_json::to_vec(&raw).unwrap();put(&setup_path,&setup_raw);let config_raw=b"{}";put(&config,config_raw);
 let setup_old=setup_mode_with_prior_proof(&setup_path,true,true).unwrap();let marker=GenerationMarker{schema:1,marker:binding(&setup_old,1,2,"fixture-session",[1,2,3,4]).unwrap(),manifest_sha256:manifest.clone(),plan_sha256:plan.clone()};let marker_raw=serde_json::to_vec(&marker).unwrap();put(&marker_path,&marker_raw);
 let sign=|body:&Value,domain:&str|json!({"body":body,"signature":hx(key.sign(format!("{domain}\n{}\n",serde_json::to_string(body).unwrap()).as_bytes()).as_ref())});
 let ap=json!({"schema_version":1,"approved_at":n-120,"expires_at":n-60,"generation_manifest_sha256":manifest,"server_public_key":pin,"new_scope_digest":scope_digest,"v3_plan_sha256":plan});let approval=serde_json::to_vec(&sign(&ap,"ECLIPSE_GENERATION_OWNER_REVIEW_V1")).unwrap();put(&approval_path,&approval);
 let mut cb=ap.clone();cb["committed_at"]=json!(n-90);cb["approval_sha256"]=json!(sha(&approval));cb["v3_marker_sha256"]=json!(sha(&marker_raw));cb["v3_config_sha256"]=json!(sha(config_raw));cb["generation_setup_sha256"]=json!(sha(&setup_raw));
 let commit=serde_json::to_vec(&sign(&cb,"ECLIPSE_GENERATION_ACTIVATION_COMMIT_V1")).unwrap();put(&commit_path,&commit);
 let binding=ActivationBinding{commit_path:commit_path.clone(),manifest_sha256:manifest,prior_server_pin:pin};
 assert!(Carrier::verify_prior_generation(&config,&binding,&setup_path,&marker_path,1,2,"fixture-session",[1,2,3,4]).is_ok());
 assert!(Carrier::load_generation(&config,&binding,&setup_path,&marker_path,1,2,"fixture-session",[1,2,3,4]).is_err());
 // Even prior-only verification still requires the exact signed commit.
 fs::remove_file(&commit_path).unwrap();let bad=json!({"body":cb,"signature":"0".repeat(128)});put(&commit_path,&serde_json::to_vec(&bad).unwrap());assert!(Carrier::verify_prior_generation(&config,&binding,&setup_path,&marker_path,1,2,"fixture-session",[1,2,3,4]).is_err());
 }
}
