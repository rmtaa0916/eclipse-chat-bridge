//! Owner-local opt-in to rolling encrypted transport leases only. The
//! original owner-v2.json remains immutable: its digest continues to bind
//! proposals, status and receipts. No command approval is touched.
use super::*;
const MARKER:&str="transport-renewal-authority.json";
const LEASE:u64=7*86400;
const RENEW_BEFORE:u64=86400;
const MAX_STANDING:u64=90*86400;
const CERT_DOMAIN:&str="ECLIPSE_HTTPS_TRANSPORT_RENEWAL_CERT_V1";
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Authority{schema_version:u8,anchor_digest:String,server_public_key:String,route_digest:String,root_policy_digest:String,routes_path:PathBuf,roots_path:PathBuf,routes_sha:String,roots_sha:String,authorized_at:u64,standing_expires_at:u64,lease_seconds:u64,nonce:String}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct CertificateBody{schema_version:u8,transport_scope_digest:String,server_public_key:String,authority_digest:String,authorized_at:u64,standing_expires_at:u64,lease_seconds:u64}
#[derive(Clone,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Certificate{body:CertificateBody,signature:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant{authority:Authority,certificate:Certificate}
struct LeaseRow{authority_digest:String,issued:u64,expires:u64,generation:u64,clock:u64,revoked:bool,signature:String}
fn authority_digest(a:&Authority)->R<String>{Ok(sha(&serde_json::to_vec(a).map_err(|_|Error::Malformed)?))}
fn cert_message(body:&CertificateBody)->R<Vec<u8>>{
 let mut bytes=format!("{CERT_DOMAIN}\n").into_bytes();bytes.extend(serde_json::to_vec(body).map_err(|_|Error::Malformed)?);Ok(bytes)
}
fn sign_cert(a:&Authority,key:&Ed25519KeyPair)->R<Certificate>{
 let body=CertificateBody{schema_version:1,transport_scope_digest:a.anchor_digest.clone(),server_public_key:a.server_public_key.clone(),authority_digest:authority_digest(a)?,authorized_at:a.authorized_at,standing_expires_at:a.standing_expires_at,lease_seconds:a.lease_seconds};
 Ok(Certificate{signature:hex(key.sign(&cert_message(&body)?).as_ref()),body})
}
fn check_cert(c:&Certificate,anchor:&str,server:&str,n:Option<u64>)->R<u64>{
 let b=&c.body;
 if b.schema_version!=1||b.transport_scope_digest!=anchor||b.server_public_key!=server||b.lease_seconds!=LEASE||
    b.standing_expires_at<=b.authorized_at||b.standing_expires_at-b.authorized_at>MAX_STANDING{return Err(Error::Scope)}
 decode::<32>(&b.authority_digest)?;decode::<32>(anchor)?;
 UnparsedPublicKey::new(&ED25519,decode::<32>(server)?).verify(&cert_message(b)?,&decode::<64>(&c.signature)?).map_err(|_|Error::Authentication)?;
 if n.is_some_and(|n|n<b.authorized_at||n>=b.standing_expires_at){return Err(Error::Expired)}Ok(b.standing_expires_at)
}
fn private_config(path:&Path)->R<Vec<u8>>{
 crate::tunnel_discovery_state::private_dir(path.parent().ok_or(Error::Scope)?).map_err(|_|Error::Scope)?;
 crate::tunnel_discovery_state::read_private(path,65536).map_err(|_|Error::Scope)
}
fn current_paths(ingress:&Ingress,a:&Authority)->R<()>{
 let routes=private_config(&a.routes_path)?;let roots=private_config(&a.roots_path)?;
 if sha(&routes)!=a.routes_sha||sha(&roots)!=a.roots_sha{return Err(Error::Scope)}
 let r=LocalReviewRoutes::load_private(&a.routes_path).map_err(|_|Error::Scope)?;
 let p=RootPolicy::load_private(&a.roots_path).map_err(|_|Error::Scope)?;
 if r.route_digest()!=a.route_digest||p.digest()!=a.root_policy_digest||
    r.route_digest()!=ingress.routes.route_digest()||p.digest()!=ingress.policy.digest()||
    p.direct_transport_roots().map_err(|_|Error::Scope)?!=ingress.policy.direct_transport_roots().map_err(|_|Error::Scope)?{return Err(Error::Scope)}
 Ok(())
}
fn verify_grant(ingress:&Ingress,anchor:&ParityPolicy,digest:&str,g:&Grant,check_paths:bool)->R<String>{
 let a=&g.authority;let key=ingress.server_key()?;let server=public_key(&key);
 if a.schema_version!=1||a.anchor_digest!=digest||a.server_public_key!=server||a.route_digest!=anchor.route_digest||a.root_policy_digest!=anchor.root_policy_digest||
    a.lease_seconds!=LEASE||a.authorized_at<anchor.issued_at||a.authorized_at>=anchor.expires_at||
    a.standing_expires_at<=a.authorized_at||a.standing_expires_at-a.authorized_at>MAX_STANDING{return Err(Error::Scope)}
 decode::<16>(&a.nonce)?;decode::<32>(&a.routes_sha)?;decode::<32>(&a.roots_sha)?;
 let h=authority_digest(a)?;
 check_cert(&g.certificate,digest,&server,None)?;
 if g.certificate.body.authority_digest!=h||g.certificate.body.authorized_at!=a.authorized_at||g.certificate.body.standing_expires_at!=a.standing_expires_at{return Err(Error::Authentication)}
 if check_paths{current_paths(ingress,a)?;}Ok(h)
}
fn marker(ingress:&Ingress)->R<Option<Grant>>{
 let path=ingress.root.join(MARKER);
 match fs::symlink_metadata(&path){
  Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(_)=>Err(Error::Storage),
  Ok(_)=>{let raw=crate::runtime_profile::read_owner_recipe(&path).map_err(|_|Error::Scope)?;serde_json::from_slice(&raw).map(Some).map_err(|_|Error::Malformed)}
 }
}
fn table(c:&Connection)->R<bool>{c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='transport_renewal')",[],|r|r.get(0)).map_err(db)}
fn row(c:&Connection)->R<LeaseRow>{
 let count:i64=c.query_row("SELECT count(*) FROM transport_renewal",[],|r|r.get(0)).map_err(db)?;
 if count!=1{return Err(Error::Scope)}
 c.query_row("SELECT authority_digest,lease_issued,lease_expires,generation,clock_floor,revoked,signature FROM transport_renewal WHERE singleton=1",[],|r|Ok(LeaseRow{authority_digest:r.get(0)?,issued:r.get(1)?,expires:r.get(2)?,generation:r.get(3)?,clock:r.get(4)?,revoked:r.get(5)?,signature:r.get(6)?})).map_err(db)
}
fn lease_message(h:&str,issued:u64,expires:u64,generation:u64,clock:u64,revoked:bool)->String{
 format!("ECLIPSE_HTTPS_TRANSPORT_LEASE_V1\n{h}\n{issued}\n{expires}\n{generation}\n{clock}\n{revoked}\n")
}
fn sign_lease(ingress:&Ingress,a:&Authority,h:&str,issued:u64,expires:u64,generation:u64,clock:u64,revoked:bool)->R<String>{
 let key=ingress.server_key()?;if public_key(&key)!=a.server_public_key{return Err(Error::Scope)}
 Ok(hex(key.sign(lease_message(h,issued,expires,generation,clock,revoked).as_bytes()).as_ref()))
}
fn invariant(r:&LeaseRow,a:&Authority,h:&str)->R<()>{
 if r.authority_digest!=h||r.generation==0||r.issued<a.authorized_at||r.expires<=r.issued||r.expires-r.issued>LEASE||r.expires>a.standing_expires_at||r.clock<r.issued{return Err(Error::Scope)}
 UnparsedPublicKey::new(&ED25519,decode::<32>(&a.server_public_key)?).verify(lease_message(h,r.issued,r.expires,r.generation,r.clock,r.revoked).as_bytes(),&decode::<64>(&r.signature)?).map_err(|_|Error::Authentication)?;Ok(())
}
fn active(r:&LeaseRow,a:&Authority,n:u64)->R<()>{
 if r.revoked{return Err(Error::Scope)}
 if n<r.clock||n<r.issued||n<a.authorized_at{return Err(Error::Conflict)}
 if n>=r.expires||n>=a.standing_expires_at{return Err(Error::Expired)}Ok(())
}
/// Grants created once; renewal updates only times/generation/clock. Opening
/// a table without its exact marker (or vice versa) fails closed, including
/// interrupted initial opt-in. The original anchor is never rewritten.
pub(super) fn effective(ingress:&Ingress,anchor:&ParityPolicy,digest:&str,n:u64)->R<u64>{
 let read=ingress.db_mode(true)?;let has=table(&read)?;let m=marker(ingress)?;
 let Some(g)=m else{if has{return Err(Error::Scope)}if n>=anchor.expires_at{return Err(Error::Expired)}return Ok(anchor.expires_at)};
 if !has{return Err(Error::Scope)}
 let h=verify_grant(ingress,anchor,digest,&g,true)?;let a=&g.authority;
 let old=row(&read)?;invariant(&old,a,&h)?;active(&old,a,n)?;
 if n==old.clock&&old.expires.saturating_sub(n)>RENEW_BEFORE{return Ok(old.expires)}
 drop(read);
 let mut write=ingress.db()?;let t=write.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
 // Revalidate after serialization with concurrent renewal/revocation. No
 // second generation increment if another consumer already renewed.
 let old=row(&t)?;invariant(&old,a,&h)?;active(&old,a,n)?;
 let candidate=n.checked_add(LEASE).ok_or(Error::Expired)?.min(a.standing_expires_at);
 let extend=old.expires-n<=RENEW_BEFORE&&candidate>old.expires;
 let (issued,expiry,generation)=if extend{(n,candidate,old.generation.checked_add(1).ok_or(Error::Capacity)?)}else{(old.issued,old.expires,old.generation)};
 if n>old.clock||extend{
  let signature=sign_lease(ingress,a,&h,issued,expiry,generation,n,false)?;
  if t.execute("UPDATE transport_renewal SET lease_issued=?1,lease_expires=?2,generation=?3,clock_floor=?4,signature=?5 WHERE singleton=1 AND authority_digest=?6 AND revoked=0 AND generation=?7 AND clock_floor=?8",params![issued,expiry,generation,n,signature,h,old.generation,old.clock]).map_err(db)?!=1{return Err(Error::Conflict)}
 }
 t.commit().map_err(db)?;Ok(expiry)
}
fn create_grant(ingress:&Ingress,anchor:&ParityPolicy,digest:&str,routes:&Path,roots:&Path,hours:u64,n:u64)->R<Grant>{
 if !(1..=2160).contains(&hours){return Err(Error::Expired)}
 create_grant_until(ingress,anchor,digest,routes,roots,n.checked_add(hours*3600).ok_or(Error::Expired)?,n)
}
fn create_grant_until(ingress:&Ingress,anchor:&ParityPolicy,digest:&str,routes:&Path,roots:&Path,until:u64,n:u64)->R<Grant>{
 if n<anchor.issued_at||n>=anchor.expires_at||until<=n||until-n>2160*3600{return Err(Error::Expired)}
 let key=ingress.server_key()?;let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_|Error::Storage)?;
 let a=Authority{schema_version:1,anchor_digest:digest.into(),server_public_key:public_key(&key),route_digest:anchor.route_digest.clone(),root_policy_digest:anchor.root_policy_digest.clone(),routes_path:routes.into(),roots_path:roots.into(),routes_sha:sha(&private_config(routes)?),roots_sha:sha(&private_config(roots)?),authorized_at:n,standing_expires_at:until,lease_seconds:LEASE,nonce:hex(&nonce)};
 let certificate=sign_cert(&a,&key)?;let g=Grant{authority:a,certificate};verify_grant(ingress,anchor,digest,&g,true)?;Ok(g)
}
fn install(ingress:&Ingress,anchor:&ParityPolicy,digest:&str,g:&Grant,n:u64)->R<()>{
 let h=verify_grant(ingress,anchor,digest,g,true)?;
 let a=&g.authority;if n<a.authorized_at||n>=a.standing_expires_at||n>=anchor.expires_at{return Err(Error::Expired)}
 let raw=serde_json::to_vec(g).map_err(|_|Error::Malformed)?;
 let mut c=ingress.db()?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
 if table(&tx)?{return Err(Error::Conflict)}
 // Create the durable marker after owner review, before table commit. A
 // power loss between these steps invalidates transport, but explicit owner
 // re-confirmation of the exact same marker can finish opt-in, never reset.
 match marker(ingress)?{
  Some(old) if serde_json::to_vec(&old).map_err(|_|Error::Malformed)?==raw=>(),
  Some(_)=>return Err(Error::Conflict),
  None=>{write_private(&ingress.root.join(MARKER),&raw)?;File::open(&ingress.root).and_then(|d|d.sync_all()).map_err(|_|Error::Storage)?;}
 }
 tx.execute_batch("CREATE TABLE transport_renewal(singleton INTEGER PRIMARY KEY CHECK(singleton=1),authority_digest TEXT NOT NULL,lease_issued INTEGER NOT NULL,lease_expires INTEGER NOT NULL,generation INTEGER NOT NULL,clock_floor INTEGER NOT NULL,revoked INTEGER NOT NULL CHECK(revoked IN(0,1)),signature TEXT NOT NULL);").map_err(db)?;
 let expiry=anchor.expires_at.min(a.standing_expires_at);
 let signature=sign_lease(ingress,a,&h,n,expiry,1,n,false)?;
 tx.execute("INSERT INTO transport_renewal VALUES(1,?1,?2,?3,1,?2,0,?4)",params![h,n,expiry,signature]).map_err(db)?;
 tx.commit().map_err(db)?;Ok(())
}

 /// Internal fresh generation renewal. The owner-local generation release
 /// checker has already approved the exact absolute upper horizon.
 pub(super) fn install_generation_renewal(ingress:&Ingress,routes:&Path,roots:&Path,until:u64)->R<serde_json::Value>{
  let(anchor,digest)=ingress.parity_anchor()?;let n=now()?;
  if marker(ingress)?.is_some()||anchor.registered_only.is_none(){return Err(Error::Scope)}
  let g=create_grant_until(ingress,&anchor,&digest,routes,roots,until,n)?;
  install(ingress,&anchor,&digest,&g,n)?;
  ingress.transport_renewal_status()
 }
fn status_value(g:&Grant,r:&LeaseRow,n:u64)->serde_json::Value{
 serde_json::json!({"opt_in":true,"enabled":!r.revoked&&n<r.expires&&n<g.authority.standing_expires_at,"revoked":r.revoked,"lease_expires_at":r.expires,"lease_generation":r.generation,"standing_expires_at":g.authority.standing_expires_at,"standing_issued_at":g.authority.authorized_at,"transport_scope_digest":g.authority.anchor_digest,"server_public_key":g.authority.server_public_key,"transport_renewal":g.certificate})
}
impl Ingress{
 pub fn enable_transport_renewal(&self,routes:&Path,roots:&Path,hours:u64)->R<serde_json::Value>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Scope)}
  let(anchor,digest)=self.parity_anchor()?;let n=now()?;
  let g=match marker(self)?{
   Some(old)=>{if old.authority.routes_path!=routes||old.authority.roots_path!=roots||old.authority.standing_expires_at-old.authority.authorized_at!=hours.checked_mul(3600).ok_or(Error::Scope)?{return Err(Error::Scope)}old},
   None=>create_grant(self,&anchor,&digest,routes,roots,hours,n)?
  };
  let h=verify_grant(self,&anchor,&digest,&g,true)?;
  println!("Owner-local transport renewal only. Exact existing scope {digest}, server public key {}, route {} and root/profile policy {}. {} providers/root/profile rules unchanged. Rolling leases maximum seven days, standing authorization expires Unix {}. This NEVER renews execution, standing command, recipe, or local-review grants. Type ENABLE RENEWAL {h} or Enter cancels.",g.authority.server_public_key,g.authority.route_digest,g.authority.root_policy_digest,anchor.rules.len(),g.authority.standing_expires_at);
  io::stdout().flush().map_err(|_|Error::Storage)?;
  let mut line=String::new();io::stdin().lock().take(200).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("ENABLE RENEWAL {h}"){return Err(Error::Authentication)}
  let(current,current_digest)=self.parity_anchor()?;if current!=anchor||current_digest!=digest{return Err(Error::Scope)}
  install(self,&anchor,&digest,&g,now()?)?;self.maintain_transport_renewal()?;self.transport_renewal_status()
 }
 pub fn transport_renewal_status(&self)->R<serde_json::Value>{
  let(anchor,digest)=self.parity_anchor()?;let n=now()?;let c=self.db_mode(true)?;let has=table(&c)?;
  let Some(g)=marker(self)? else{if has{return Err(Error::Scope)}return Ok(serde_json::json!({"enabled":false,"opt_in":false,"lease_expires_at":anchor.expires_at,"transport_mode":if anchor.registered_only.is_some(){"registered-only"}else{"parity"}}))};
  if !has{return Err(Error::Scope)}
  let h=verify_grant(self,&anchor,&digest,&g,true)?;let r=row(&c)?;invariant(&r,&g.authority,&h)?;if n<r.clock{return Err(Error::Conflict)}
  let mut result=status_value(&g,&r,n);result["transport_mode"]=serde_json::json!(if anchor.registered_only.is_some(){"registered-only"}else{"parity"});Ok(result)
 }
 pub fn revoke_transport_renewal(&self)->R<serde_json::Value>{
  if !io::stdin().is_terminal()||!io::stdout().is_terminal(){return Err(Error::Scope)}
  let(anchor,digest)=self.parity_anchor()?;let g=marker(self)?.ok_or(Error::Scope)?;let h=verify_grant(self,&anchor,&digest,&g,true)?;
  println!("Revoking exact transport renewal {h} also disables its current encrypted transport lease. No command permissions are changed. Type REVOKE RENEWAL {h} or Enter cancels.");
  io::stdout().flush().map_err(|_|Error::Storage)?;let mut line=String::new();io::stdin().lock().take(200).read_line(&mut line).map_err(|_|Error::Storage)?;
  if line.trim_end_matches(['\r','\n'])!=format!("REVOKE RENEWAL {h}"){return Err(Error::Authentication)}
  revoke(self,&g,&h,now()?)?;self.transport_renewal_status()
 }
 pub fn maintain_transport_renewal(&self)->R<()>{
  // No opt-in means no write and no lease extension.
  if marker(self)?.is_none(){let c=self.db_mode(true)?;if table(&c)?{return Err(Error::Scope)}return Ok(())}
  let(anchor,digest)=self.parity_anchor()?;
  effective(self,&anchor,&digest,now()?).map(|_|())
 }
}
fn revoke(ingress:&Ingress,g:&Grant,h:&str,n:u64)->R<()>{
 let mut c=ingress.db()?;let t=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
 let r=row(&t)?;invariant(&r,&g.authority,h)?;if n<r.clock{return Err(Error::Conflict)}
 let signature=sign_lease(ingress,&g.authority,h,r.issued,r.expires,r.generation,n,true)?;
 if t.execute("UPDATE transport_renewal SET revoked=1,clock_floor=?1,signature=?2 WHERE singleton=1 AND authority_digest=?3",params![n,signature,h]).map_err(db)?!=1{return Err(Error::Conflict)}
 t.commit().map_err(db)
}
/// Client-side certificate proves only that the owner opted into renewal of
/// this unchanged scope, not that a current server lease or action is valid.
pub(super) fn client_expiry(setup:&serde_json::Value,anchor:&ParityPolicy,digest:&str,n:u64)->R<u64>{
 if let Some(value)=setup.get("transport_renewal"){
  let cert:Certificate=serde_json::from_value(value.clone()).map_err(|_|Error::Malformed)?;
  let server=setup["server_public_key"].as_str().ok_or(Error::Malformed)?;
  if cert.body.authorized_at<anchor.issued_at||cert.body.authorized_at>=anchor.expires_at{return Err(Error::Scope)}
  return check_cert(&cert,digest,server,Some(n))
 }
 if n<anchor.issued_at||n>=anchor.expires_at{return Err(Error::Expired)}Ok(anchor.expires_at)
}
pub(super) fn bind_client(setup:&serde_json::Value,certificate:&serde_json::Value,n:u64)->R<serde_json::Value>{
 let anchor:ParityPolicy=serde_json::from_value(setup["scope"].clone()).map_err(|_|Error::Malformed)?;
 let digest=setup["transport_scope_digest"].as_str().ok_or(Error::Malformed)?;
 if anchor.schema_version!=2||sha(&serde_json::to_vec(&anchor).map_err(|_|Error::Malformed)?)!=digest{return Err(Error::Scope)}
 let cert:Certificate=serde_json::from_value(certificate.clone()).map_err(|_|Error::Malformed)?;
 if cert.body.authorized_at<anchor.issued_at||cert.body.authorized_at>=anchor.expires_at{return Err(Error::Scope)}
 check_cert(&cert,digest,setup["server_public_key"].as_str().ok_or(Error::Malformed)?,Some(n))?;
 if setup.get("transport_renewal").is_some_and(|existing|existing!=certificate){return Err(Error::Conflict)}
 let mut result=setup.clone();result.as_object_mut().ok_or(Error::Malformed)?.insert("transport_renewal".into(),certificate.clone());Ok(result)
}

#[cfg(test)]pub(super) fn test_enable(ingress:&Ingress,routes:&Path,roots:&Path)->serde_json::Value{
 let(anchor,digest)=ingress.parity_anchor().unwrap();let n=now().unwrap();let g=create_grant(ingress,&anchor,&digest,routes,roots,2160,n).unwrap();
 install(ingress,&anchor,&digest,&g,n).unwrap();effective(ingress,&anchor,&digest,n).unwrap();ingress.transport_renewal_status().unwrap()
}
#[cfg(test)]mod tests{
 use super::*;
 use std::sync::atomic::{AtomicUsize,Ordering};
 static NEXT:AtomicUsize=AtomicUsize::new(0);
 struct Fixture{root:PathBuf,ingress:Ingress,anchor:ParityPolicy,digest:String,setup:serde_json::Value,client:Ed25519KeyPair,routes:PathBuf,roots:PathBuf,n:u64}
 impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.root);}}
 fn fixture()->Fixture{
  let root=std::env::temp_dir().canonicalize().unwrap().join(format!("renewal-fixture-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
  fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let project=root.join("project");fs::DirBuilder::new().mode(0o700).create(&project).unwrap();
  let routes=root.join("routes.json");let roots=root.join("roots.json");
  write_private(&routes,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"mode":"owner_local_only","chat_doc":"synthetic-chat-renewal-fixture-001","gemini_doc":"synthetic-gem-renewal-fixture-002"})).unwrap()).unwrap();
  write_private(&roots,&serde_json::to_vec(&serde_json::json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[]}]})).unwrap()).unwrap();
  let r=LocalReviewRoutes::load_private(&routes).unwrap();let p=RootPolicy::load_private(&roots).unwrap();
  let n=now().unwrap();let v1=OwnerPolicy{schema_version:1,route_digest:r.route_digest().into(),root_policy_digest:p.digest().into(),registry_digest:"0".repeat(64),issued_at:n,expires_at:n+600,rules:vec![]};
  let path=root.join("rust-https-ingress-fixture");Ingress::init(&path,&r,&p,&v1).unwrap();
  let ingress=Ingress::open(&path,&r,&p).unwrap();let pk=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let client=Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap();
  let setup=test_parity_setup(&ingress,&client,Protocol::Chatgpt);let(anchor,digest)=ingress.parity_anchor().unwrap();let n=now().unwrap();
  Fixture{root,ingress,anchor,digest,setup,client,routes,roots,n}
 }
 fn grant(f:&Fixture,hours:u64)->Grant{create_grant(&f.ingress,&f.anchor,&f.digest,&f.routes,&f.roots,hours,f.n).unwrap()}
 fn installed(f:&Fixture)->Grant{let g=grant(f,2160);install(&f.ingress,&f.anchor,&f.digest,&g,f.n).unwrap();g}
 #[test]fn authenticated_renewal_status_reports_explicit_opt_in(){
  let f=fixture();
  let before=f.ingress.transport_renewal_status().unwrap();assert_eq!(before["opt_in"],false);assert_eq!(before["enabled"],false);
  let g=installed(&f);effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap();
  let active=f.ingress.transport_renewal_status().unwrap();assert_eq!(active["opt_in"],true);assert_eq!(active["enabled"],true);assert_eq!(active["revoked"],false);assert_eq!(active["transport_scope_digest"],f.digest);
  let h=authority_digest(&g.authority).unwrap();revoke(&f.ingress,&g,&h,now().unwrap()).unwrap();
  let revoked=f.ingress.transport_renewal_status().unwrap();assert_eq!(revoked["opt_in"],true);assert_eq!(revoked["enabled"],false);assert_eq!(revoked["revoked"],true);
 }
 #[test]fn no_opt_in_preserves_original_expiry_and_same_scope(){
  let f=fixture();assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap(),f.anchor.expires_at);assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.anchor.expires_at),Err(Error::Expired));
  assert_eq!(client_expiry(&f.setup,&f.anchor,&f.digest,f.anchor.expires_at),Err(Error::Expired));
  assert_eq!(f.ingress.parity_owner().unwrap().1,f.digest);assert!(!table(&f.ingress.db().unwrap()).unwrap());
 }
 #[test]fn renew_before_expiry_preserves_anchor_scope_and_single_generation(){
  let f=fixture();let g=installed(&f);let raw=fs::read(f.ingress.root.join("owner-v2.json")).unwrap();
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap(),f.n+LEASE);
  let first=row(&f.ingress.db().unwrap()).unwrap();assert_eq!(first.generation,2);
  let t=f.n+6*86400;let a=f.ingress.clone();let b=f.ingress.clone();let anchor=f.anchor.clone();let digest=f.digest.clone();let gate=std::sync::Arc::new(std::sync::Barrier::new(2));let gate2=gate.clone();let anchor2=anchor.clone();let digest2=digest.clone();
  let thread=std::thread::spawn(move||{gate2.wait();effective(&a,&anchor2,&digest2,t)});
  gate.wait();let second=effective(&b,&anchor,&digest,t);let other=thread.join().unwrap();assert_eq!(second.unwrap(),t+LEASE);assert_eq!(other.unwrap(),t+LEASE);
  let r=row(&f.ingress.db().unwrap()).unwrap();assert_eq!(r.generation,3);assert_eq!(r.expires,t+LEASE);assert_eq!(fs::read(f.ingress.root.join("owner-v2.json")).unwrap(),raw);
  let cert=serde_json::to_value(&g.certificate).unwrap();let bound=bind_client(&f.setup,&cert,f.n).unwrap();
  assert_eq!(bound["transport_scope_digest"],f.digest);assert_eq!(bound["scope"],f.setup["scope"]);assert_eq!(client_expiry(&bound,&f.anchor,&f.digest,t).unwrap(),g.authority.standing_expires_at);
  assert!(serde_json::to_string(&cert).unwrap().find("routes_path").is_none());
  let req=serde_json::json!({"id":"auto-renewal-same-id","action":"list_files","path":"/root/projects/fixture-root","device_requirement":"background"});
  let before=sign_parity(&f.setup,&f.client,"chatgpt","fixture-root",None,None,&req,Operation::Status).unwrap();
  let after=sign_parity(&bound,&f.client,"chatgpt","fixture-root",None,None,&req,Operation::Status).unwrap();
  let a=canonical_parity(&before.payload_json).unwrap();let b=canonical_parity(&after.payload_json).unwrap();
  let r=extended::parse_review_transport_request(Protocol::Chatgpt,&req.to_string()).unwrap();assert_eq!(parity_binding(&a,&r),parity_binding(&b,&r));
 }
 #[test]fn expired_lease_cannot_be_resurrected_and_clock_rollback_refused(){
  let f=fixture();let _=installed(&f);let expiry=effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap();
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n+10).unwrap(),expiry);
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n+9),Err(Error::Conflict));
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,expiry),Err(Error::Expired));
  assert_eq!(row(&f.ingress.db().unwrap()).unwrap().generation,2);
 }
 #[test]fn standing_expiry_and_revocation_cannot_fall_back_to_anchor(){
  let f=fixture();let g=grant(&f,24);install(&f.ingress,&f.anchor,&f.digest,&g,f.n).unwrap();
  let expiry=effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap();assert_eq!(expiry,g.authority.standing_expires_at);
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,expiry),Err(Error::Expired));
  let cert=serde_json::to_value(&g.certificate).unwrap();let bound=bind_client(&f.setup,&cert,f.n).unwrap();
  assert_eq!(client_expiry(&bound,&f.anchor,&f.digest,expiry),Err(Error::Expired));
  let h=authority_digest(&g.authority).unwrap();revoke(&f.ingress,&g,&h,f.n).unwrap();
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n),Err(Error::Scope));
  assert!(marker(&f.ingress).unwrap().is_some());assert!(row(&f.ingress.db().unwrap()).unwrap().revoked);
  assert_eq!(install(&f.ingress,&f.anchor,&f.digest,&g,f.n),Err(Error::Conflict));
 }
 #[test]fn crash_marker_resume_exact_only_and_transaction_rollback(){
  let f=fixture();let g=grant(&f,2160);let raw=serde_json::to_vec(&g).unwrap();write_private(&f.ingress.root.join(MARKER),&raw).unwrap();
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n),Err(Error::Scope));
  let other=grant(&f,2160);assert_eq!(install(&f.ingress,&f.anchor,&f.digest,&other,f.n),Err(Error::Conflict));
  install(&f.ingress,&f.anchor,&f.digest,&g,f.n).unwrap();let expiry=effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap();
  {let mut c=f.ingress.db().unwrap();let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();tx.execute("UPDATE transport_renewal SET lease_expires=1,generation=999",[]).unwrap();}
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap(),expiry);assert_eq!(row(&f.ingress.db().unwrap()).unwrap().generation,2);
 }
 #[test]fn scope_policy_tamper_and_missing_marker_fail_closed(){
  let f=fixture();let _=installed(&f);let old=fs::read(&f.routes).unwrap();let mut changed=old.clone();changed.push(b' ');
  fs::write(&f.routes,&changed).unwrap();assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n),Err(Error::Scope));
  fs::write(&f.routes,&old).unwrap();assert!(effective(&f.ingress,&f.anchor,&f.digest,f.n).is_ok());
  fs::remove_file(f.ingress.root.join(MARKER)).unwrap();assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n),Err(Error::Scope));
 }
 #[test]fn committed_lease_time_or_generation_tampering_refused(){
  let f=fixture();let _=installed(&f);let expiry=effective(&f.ingress,&f.anchor,&f.digest,f.n).unwrap();
  let c=f.ingress.db().unwrap();c.execute("UPDATE transport_renewal SET generation=generation+1,lease_expires=?1",[expiry-1]).unwrap();drop(c);
  assert_eq!(effective(&f.ingress,&f.anchor,&f.digest,f.n),Err(Error::Authentication));
  assert!(f.ingress.transport_renewal_status().is_err());
 }
 #[test]fn certificate_tamper_wrong_server_and_standing_duration_refused(){
  let f=fixture();assert!(create_grant(&f.ingress,&f.anchor,&f.digest,&f.routes,&f.roots,2161,f.n).is_err());
  let g=grant(&f,2160);let mut certificate=serde_json::to_value(&g.certificate).unwrap();certificate["body"]["standing_expires_at"]=serde_json::json!(f.n+100);
  assert_eq!(bind_client(&f.setup,&certificate,f.n),Err(Error::Authentication));
  let mut setup=f.setup.clone();setup["server_public_key"]=serde_json::json!("f".repeat(64));
  assert_eq!(bind_client(&setup,&serde_json::to_value(&g.certificate).unwrap(),f.n),Err(Error::Scope));
 }
}
