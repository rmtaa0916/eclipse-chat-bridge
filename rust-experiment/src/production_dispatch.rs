//! Real bounded background dispatch candidate. Exact independently reviewed
//! owner-local proof, fresh provider observation, typed global gate and durable
//! single-use permits are mandatory. No live launcher or remote authority.
#![cfg(target_os="linux")]
use crate::{action_dispatch::DispatchReceipt,approved_runner::{self,ExecutionRequest,PreparedProductionRun,Reason},global_admission::{ApprovalBinding,ExecutionLease,ProductionGate,ProductionGateStatusReader,Scope},production_docs_read::ProductionReviewedObservation,production_review::{ApprovalQueue,ApprovalReadSnapshot,BackgroundProof,LocalReviewRoutes},protocol::{Action,Protocol,extended::{self,ExtendedRequest,ExtendedAction,DeviceRequirement}},read_actions,runtime_profile::{self,RuntimeProfile,NativeSelection,PreparedProductionNative,Stop}};
use crate::installed_recipes::{OwnerRecipe,RecipeSelector,ScopedRecipeBinding,RegisteredRegistry};
use crate::runtime_profile::ProfileRunner;
use crate::production_review::RootPolicy;
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,TransactionBehavior};use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},io::AsRawFd},path::{Path,PathBuf},time::{Duration,Instant}};
const PREFIX:&str="rust-prod-dispatch-";const DB:&str="production-dispatch.sqlite";const MAX_GRANTS:i64=512;const MAX_RECEIPT:usize=1_048_576;const AGE:Duration=Duration::from_secs(5);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Error{Scope,Storage,Busy,InvalidRequest,Unsupported,Approval,Expired,Conflict,PreparedExpired,Consumed,Held,Gate,Observation,ObservationExpired,Profile,Root,Receipt,Capacity}
pub type Result<T>=std::result::Result<T,Error>;impl From<rusqlite::Error> for Error{fn from(_:rusqlite::Error)->Self{Self::Storage}}
fn open_db_error(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}}
fn now()->Result<u64>{approved_runner::unix_now().map_err(|_|Error::Expired)}fn sha(s:&[u8])->String{format!("{:x}",Sha256::digest(s))}fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn uid()->u32{unsafe{libc::geteuid()}}
fn private_dir(p:&Path)->Result<()>{let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;if !p.is_absolute()||!m.is_dir()||m.uid()!=uid()||m.mode()&0o777!=0o700||p.canonicalize().map_err(|_|Error::Scope)?!=p{return Err(Error::Scope)}Ok(())}
fn private_file(p:&Path)->Result<fs::Metadata>{let m=fs::symlink_metadata(p).map_err(|_|Error::Scope)?;if !m.is_file()||m.nlink()!=1||m.uid()!=uid()||m.mode()&0o777!=0o600{return Err(Error::Scope)}Ok(m)}
fn create_file(p:&Path)->Result<File>{OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p).map_err(|_|Error::Storage)}
fn read_private(p:&Path)->Result<Vec<u8>>{let m=private_file(p)?;let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|Error::Scope)?;let b=f.metadata().map_err(|_|Error::Scope)?;if(m.dev(),m.ino(),m.len())!=(b.dev(),b.ino(),b.len())||!b.is_file()||b.nlink()!=1||b.uid()!=uid()||b.mode()&0o777!=0o600||b.len()>2048{return Err(Error::Scope)}let mut v=Vec::new();f.take(2049).read_to_end(&mut v).map_err(|_|Error::Storage)?;if v.len()>2048{return Err(Error::Scope)}Ok(v)}
fn lock(root:&Path,create:bool)->Result<File>{let p=root.join("dispatch.lock");let f=if create{create_file(&p)?}else{let m=private_file(&p)?;let f=OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(p).map_err(|_|Error::Scope)?;let a=f.metadata().map_err(|_|Error::Scope)?;if(m.dev(),m.ino())!=(a.dev(),a.ino()){return Err(Error::Scope)}f};if unsafe{libc::flock(f.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{let e=std::io::Error::last_os_error().raw_os_error();return Err(if e==Some(libc::EWOULDBLOCK)||e==Some(libc::EAGAIN){Error::Busy}else{Error::Storage})}Ok(f)}
fn db_open(root:&Path)->Result<Connection>{private_file(&root.join(DB))?;for suffix in ["-wal","-shm","-journal"]{let p=root.join(format!("{DB}{suffix}"));match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Scope)}}let c=Connection::open_with_flags(root.join(DB),OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(open_db_error)?;c.busy_timeout(Duration::from_secs(3)).map_err(open_db_error)?;c.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;").map_err(open_db_error)?;Ok(c)}
fn operation(r:&ExtendedRequest)->Result<&'static str>{if r.device_requirement!=DeviceRequirement::Background||extended::parse_review_transport_request(r.protocol,&r.payload.to_string()).map_err(|_|Error::InvalidRequest)?!=*r{return Err(Error::InvalidRequest)}match &r.action{ExtendedAction::Existing(Action::ReadFile{..})=>Ok("read_file"),ExtendedAction::Existing(Action::ListFiles{..})=>Ok("list_files"),ExtendedAction::Run{timeout_seconds,..}if *timeout_seconds<=60=>Ok("run"),ExtendedAction::RunRust{timeout_seconds,..}if *timeout_seconds<=60=>Ok("run_rust"),ExtendedAction::RunRegistered{..}=>Ok("run_registered"),ExtendedAction::RunCapability{..}=>Ok("run_capability"),_=>Err(Error::Unsupported)}}
fn clip_utf8(s:&mut String,max:usize)->bool{if s.len()<=max{return false}let mut n=max;while !s.is_char_boundary(n){n-=1}s.truncate(n);true}
fn same_root(a:&File,b:&File)->Result<()>{let a=a.metadata().map_err(|_|Error::Root)?;let b=b.metadata().map_err(|_|Error::Root)?;if !a.is_dir()||!b.is_dir()||a.dev()!=b.dev()||a.ino()!=b.ino(){return Err(Error::Root)}Ok(())}
fn profile_ok(r:&ExtendedRequest,proof:&BackgroundProof,profile:Option<&RuntimeProfile>)->Result<()>{match(&r.action,proof.profile_digest(),profile){(ExtendedAction::Run{..}|ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..},Some(d),Some(p))if p.digest().map_err(|_|Error::Profile)?==d=>p.verify_identities().map_err(|_|Error::Profile),(ExtendedAction::Existing(_)|ExtendedAction::RunCapability{..},None,None)=>Ok(()),_=>Err(Error::Profile)}}
struct Row{grant:String,provider:String,doc:String,fp:String,action:String,global_digest:String,local_digest:String,queue_root:String,work_root:String,profile:Option<String>,expires:u64,state:String,receipt:Option<String>}
fn row(c:&Connection,id:&str)->Result<Row>{c.query_row("SELECT grant_id,provider,doc,fingerprint,action,global_digest,local_digest,queue_root,work_root,profile_digest,expires,state,receipt FROM grants WHERE id=?1",[id],|r|Ok(Row{grant:r.get(0)?,provider:r.get(1)?,doc:r.get(2)?,fp:r.get(3)?,action:r.get(4)?,global_digest:r.get(5)?,local_digest:r.get(6)?,queue_root:r.get(7)?,work_root:r.get(8)?,profile:r.get(9)?,expires:r.get(10)?,state:r.get(11)?,receipt:r.get(12)?})).optional()?.ok_or(Error::Approval)}
/// Prepared action pins exact root and profile before fresh observation.
pub struct PreparedAction{root:File,relative:String,proof_digest:String,global_digest:String,dispatcher_root:String,prepared_at:Instant,run:Option<PreparedProductionRun>,native:Option<PreparedProductionNative>,registered:Option<PreparedRegistered>,native_fs:Option<crate::production_native_fs::NativeFsIssuer>,native_registered:Option<PreparedNativeRegistered>,capability:Option<PreparedCapability>,reviewed_tool:Option<crate::reviewed_tool_execution::PreparedReviewedTool>}
struct PreparedCapability{issuer:crate::production_native_fs::NativeFsIssuer,capabilities:crate::owner_capabilities::CapabilityPolicy,policy:RootPolicy}
struct PreparedNativeRegistered{issuer:crate::production_native_fs::NativeFsIssuer,selector:RecipeSelector,native:crate::installed_recipes::NativeSelector,scope_digest:String,registry:RegisteredRegistry,policy:RootPolicy,profile:RuntimeProfile}
struct PreparedRegistered{recipe:OwnerRecipe,runner:ProfileRunner,policy:RootPolicy,selector:RecipeSelector,binding:ScopedRecipeBinding,registry:Option<RegisteredRegistry>}
/// Only constructed after all durable one-use claims; no generic script route.
pub(crate) struct RunPermit{selection:ExecutionRequest,profile:String}
impl RunPermit{pub(crate) fn matches(&self,s:&ExecutionRequest,p:&str)->bool{self.selection==*s&&self.profile==p}}
/// Distinct native permit; cannot be exchanged for a Bash permit. Its sole
/// constructor is the post-claim dispatcher path below.
pub(crate) struct NativeRunPermit{selection:NativeSelection}
impl NativeRunPermit{pub(crate) fn matches(&self,s:&NativeSelection)->bool{self.selection==*s}}
/// Only constructed after the same durable global permit, review reservation,
/// and local RUNNING transition. This is not interchangeable with RunPermit.
pub(crate) struct NativeFsRunPermit{proof_digest:String,global_digest:String}
impl NativeFsRunPermit{pub(crate) fn matches(&self,proof:&BackgroundProof,global:&str)->bool{self.proof_digest==proof.proof_digest()&&self.global_digest==global}}
/// Only issued after independently checked local terminal AND authenticated
/// Docs publication confirmation; status-only direct delivery never qualifies.
pub(crate) struct NativeFsPublicationPermit{id:String,digest:String,root:String}
impl NativeFsPublicationPermit{pub(crate) fn matches(&self,v:&VerifiedProductionReceipt)->bool{self.id==v.request().id&&self.digest==v.receipt_digest()&&self.root==v.dispatcher_root_digest()}}
/// Minted only in the post-global-claim reviewed tool branch. No generic
/// profile, native FS or shell permit can substitute for this proof.
pub(crate) struct ReviewedToolRunPermit{grant:String,binding:String,scope:String,expires:u64}
impl ReviewedToolRunPermit{pub(crate) fn matches(&self,g:&str,b:&str,s:&str)->bool{self.grant==g&&self.binding==b&&self.scope==s}pub(crate) fn expires(&self)->u64{self.expires}}
/// Opaque exact terminal evidence for independently typed receipt publication.
pub struct VerifiedProductionReceipt{doc:String,route:String,request:ExtendedRequest,receipt:DispatchReceipt,receipt_digest:String,root:String}
impl VerifiedProductionReceipt{pub fn document_id(&self)->&str{&self.doc}pub fn route_digest(&self)->&str{&self.route}pub fn request(&self)->&ExtendedRequest{&self.request}pub fn receipt(&self)->&DispatchReceipt{&self.receipt}pub fn receipt_digest(&self)->&str{&self.receipt_digest}pub fn dispatcher_root_digest(&self)->&str{&self.root}}
/// Opaque durable unused-runtime witness for a single exact registered Git
/// incident. Constructed only by the existing full unused recipe verifier.
pub(crate) struct RegisteredUnusedWitness{id:String,proof_digest:String,dispatcher_root:String,expiry:u64}
impl RegisteredUnusedWitness{
 pub(crate) fn matches(&self,proof:&BackgroundProof,root:&str)->bool{self.id==proof.request().id&&self.proof_digest==proof.proof_digest()&&self.dispatcher_root==root&&self.expiry==proof.expires_at()}
}
pub struct ProductionDispatcher{root:PathBuf,routes:LocalReviewRoutes,scope:Scope,conn:Connection,_lock:Option<File>}
impl ProductionDispatcher{
 fn marker(root:&Path,routes:&LocalReviewRoutes,scope:&Scope)->Result<String>{private_dir(root)?;if !root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with(PREFIX))||Scope::new(&scope.epoch,&scope.chatgpt_doc,&scope.gemini_doc).map_err(|_|Error::Scope)?!=*scope||routes.doc_for(Protocol::Chatgpt)!=scope.chatgpt_doc||routes.doc_for(Protocol::Gemini)!=scope.gemini_doc{return Err(Error::Scope)}let m=fs::symlink_metadata(root).map_err(|_|Error::Scope)?;Ok(format!("rust-production-dispatch-v1\n{}\n{}\n{}\n{}\n{}\n",routes.route_digest(),scope.epoch,m.dev(),m.ino(),sha(root.as_os_str().as_encoded_bytes())))}
 pub fn create(root:&Path,routes:&LocalReviewRoutes,scope:&Scope)->Result<Self>{private_dir(root.parent().ok_or(Error::Scope)?)?;if !root.is_absolute()||!root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with(PREFIX)){return Err(Error::Scope)}fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|Error::Scope)?;let marker=Self::marker(root,routes,scope)?;let lock=lock(root,true)?;let mut f=create_file(&root.join("identity"))?;f.write_all(marker.as_bytes()).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)?;create_file(&root.join(DB))?;let conn=db_open(root)?;conn.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE identity(marker TEXT NOT NULL); CREATE TABLE grants(id TEXT PRIMARY KEY,grant_id TEXT UNIQUE NOT NULL,provider TEXT NOT NULL,doc TEXT NOT NULL,fingerprint TEXT NOT NULL,action TEXT NOT NULL,global_digest TEXT NOT NULL,local_digest TEXT NOT NULL,queue_root TEXT NOT NULL,work_root TEXT NOT NULL,profile_digest TEXT,expires INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('APPROVED','RUNNING','TERMINAL')),receipt TEXT); CREATE TABLE registered_bindings(id TEXT PRIMARY KEY,scope_digest TEXT NOT NULL,recipe_digest TEXT NOT NULL,grant_id TEXT NOT NULL,profile_digest TEXT NOT NULL);")?;conn.execute("INSERT INTO identity VALUES(?1)",[marker])?;File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Storage)?;Ok(Self{root:root.into(),routes:routes.clone(),scope:scope.clone(),conn,_lock:Some(lock)})}
 pub fn open(root:&Path,routes:&LocalReviewRoutes,scope:&Scope)->Result<Self>{let m=Self::marker(root,routes,scope)?;let lock=lock(root,false)?;if read_private(&root.join("identity"))?!=m.as_bytes(){return Err(Error::Scope)}let conn=db_open(root)?;let n:i64=conn.query_row("SELECT count(*) FROM identity WHERE marker=?1",[m],|r|r.get(0)).map_err(open_db_error)?;let all:i64=conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0)).map_err(open_db_error)?;if n!=1||all!=1{return Err(Error::Scope)}Ok(Self{root:root.into(),routes:routes.clone(),scope:scope.clone(),conn,_lock:Some(lock)})}
 pub(crate) fn release_drained(&self)->Result<bool>{
  self.dispatch_root_digest()?;
  Ok(self.conn.query_row("SELECT count(*) FROM grants WHERE state='RUNNING'",[],|r|r.get::<_,u64>(0))?==0)
 }
 pub(crate) fn registered_records_present(&self)->Result<bool>{
  self.dispatch_root_digest()?;
  Ok(self.conn.query_row("SELECT EXISTS(SELECT 1 FROM grants WHERE action='run_registered')",[],|r|r.get::<_,bool>(0))?)
 }
 pub fn dispatch_root_digest(&self)->Result<String>{let m=Self::marker(&self.root,&self.routes,&self.scope)?;if read_private(&self.root.join("identity"))?!=m.as_bytes(){return Err(Error::Scope)}let n:i64=self.conn.query_row("SELECT count(*) FROM identity WHERE marker=?1",[&m],|r|r.get(0))?;let all:i64=self.conn.query_row("SELECT count(*) FROM identity",[],|r|r.get(0))?;if n!=1||all!=1{return Err(Error::Scope)}Ok(sha(m.as_bytes()))}
 fn binding(&self,proof:&BackgroundProof)->Result<ApprovalBinding>{let r=proof.request();operation(r)?;if proof.route_digest()!=self.routes.route_digest()||self.routes.doc_for(r.protocol)!=proof.doc_id(){return Err(Error::Scope)}proof.global_binding(&self.scope).map_err(|_|Error::Approval)}
 /// Immutable independent local preparation; no global claim or action.
 pub fn prepare_local(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,profile:Option<&RuntimeProfile>)->Result<ApprovalBinding>{
  if matches!(proof.request().action,ExtendedAction::RunRegistered{..}){return Err(Error::Unsupported)}
  self.prepare_local_inner(queue,proof,scope,profile)
 }
 fn prepare_local_inner(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,profile:Option<&RuntimeProfile>)->Result<ApprovalBinding>{if &self.scope!=scope{return Err(Error::Scope)}self.dispatch_root_digest()?;let b=self.binding(proof)?;let r=proof.request();let action=operation(r)?;profile_ok(r,proof,profile)?;queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;let digest=b.digest().map_err(|_|Error::Approval)?;if now()?>=proof.expires_at(){return Err(Error::Expired)}
  // Idempotent readback of the exact still-unconsumed local binding only.
  if self.conn.query_row("SELECT EXISTS(SELECT 1 FROM grants WHERE id=?1)",[&r.id],|r|r.get::<_,bool>(0))?{self.verify_prepared_binding(proof,&b)?;return Ok(b)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;let n:i64=tx.query_row("SELECT count(*) FROM grants",[],|r|r.get(0))?;if n>=MAX_GRANTS{return Err(Error::Capacity)}let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM grants WHERE id=?1 OR grant_id=?2)",params![r.id,proof.grant_id()],|r|r.get(0))?;if exists{return Err(Error::Conflict)}tx.execute("INSERT INTO grants VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'APPROVED',NULL)",params![r.id,proof.grant_id(),code(r.protocol),proof.doc_id(),r.fingerprint,action,digest,proof.proof_digest(),proof.queue_root_digest(),proof.root_digest(),proof.profile_digest(),proof.expires_at()])?;tx.commit()?;Ok(b)}
 fn exact_row(&self,proof:&BackgroundProof,b:&ApprovalBinding)->Result<Row>{self.dispatch_root_digest()?;if self.binding(proof)?!=*b{return Err(Error::Conflict)}let r=proof.request();let g=row(&self.conn,&r.id)?;if g.grant!=b.grant_id||g.provider!=code(r.protocol)||g.doc!=b.doc_id||g.fp!=r.fingerprint||g.action!=operation(r)?||g.global_digest!=b.digest().map_err(|_|Error::Approval)?||g.local_digest!=proof.proof_digest()||g.queue_root!=proof.queue_root_digest()||g.work_root!=proof.root_digest()||g.profile.as_deref()!=proof.profile_digest()||g.expires!=proof.expires_at(){return Err(Error::Conflict)}Ok(g)}
 /// Reconcile a historical refusal without authorizing or executing it.
 pub(crate) fn verify_registered_unused(&self,proof:&BackgroundProof,policy:&RootPolicy,registry:&RegisteredRegistry,runner:&ProfileRunner)->Result<()>{
  let r=proof.request();let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Err(Error::Unsupported)};
  let b=self.binding(proof)?;let row=self.exact_row(proof,&b)?;
  if row.state!="APPROVED"||row.receipt.is_some()||now()?<row.expires||proof.profile_digest()!=Some(runner.profile_digest())||runner.document_id()!=proof.doc_id(){return Err(Error::Conflict)}
  let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  if stored.1!=*recipe_digest||stored.2!=proof.grant_id()||stored.3!=runner.profile_digest(){return Err(Error::Conflict)}
  let recipe=registry.recipe_for_proof(proof,&self.routes,policy).map_err(|_|Error::Approval)?;
  let selector=RecipeSelector{id:r.id.clone(),recipe_id:recipe_id.clone(),recipe_digest:recipe_digest.clone()};
  recipe.verify_production_unused(runner,policy,proof.root_alias(),proof.doc_id(),&selector,proof.grant_id(),&stored.0,proof.expires_at()).map_err(|_|Error::Approval)
 }
 /// Exact dispatcher half of a reviewed abandoned registered hold.
 /// It is deliberately not a receipt and does not authorize execution.
 pub(crate) fn verify_abandoned_registered_dispatch(&self,proof:&BackgroundProof)->Result<()>{
  let r=proof.request();let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Err(Error::Unsupported)};
  if r.protocol!=Protocol::Chatgpt||!r.id.starts_with("auto-")||recipe_id!="registered-git-version"||proof.root_alias()!="fixture-root"||proof.registered_registry_digest().is_none(){return Err(Error::Unsupported)}
  let b=self.binding(proof)?;let row=self.exact_row(proof,&b)?;
  if row.state!="APPROVED"||row.receipt.is_some()||now()?<row.expires{return Err(Error::Conflict)}
  let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  if stored.0.len()!=64||!stored.0.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v))||stored.1!=*recipe_digest||stored.2!=proof.grant_id()||Some(stored.3.as_str())!=proof.profile_digest(){return Err(Error::Conflict)}
  Ok(())
 }
 pub(crate) fn abandoned_registered_unused_witness(&self,proof:&BackgroundProof,policy:&RootPolicy,registry:&RegisteredRegistry,runner:&ProfileRunner)->Result<RegisteredUnusedWitness>{
  self.verify_abandoned_registered_dispatch(proof)?;
  self.verify_registered_unused(proof,policy,registry,runner)?;
  Ok(RegisteredUnusedWitness{id:proof.request().id.clone(),proof_digest:proof.proof_digest().into(),dispatcher_root:self.dispatch_root_digest()?,expiry:proof.expires_at()})
 }
 pub fn verify_prepared_binding(&self,proof:&BackgroundProof,b:&ApprovalBinding)->Result<()> {let g=self.exact_row(proof,b)?;if now()?>=g.expires{return Err(Error::Expired)}if g.state=="RUNNING"{return Err(Error::Held)}if g.state!="APPROVED"{return Err(Error::Consumed)}Ok(())}
 /// Isolated owner-reviewed transport only. No production launcher invokes this API.
 pub fn prepare_registered_fixture(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,policy:&RootPolicy,recipe:OwnerRecipe,mut runner:ProfileRunner)->Result<PreparedAction>{
  let r=proof.request();let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Err(Error::Unsupported)};
  if proof.root_policy_digest()!=policy.digest()||proof.profile_digest()!=Some(runner.profile_digest())||runner.document_id()!=proof.doc_id(){return Err(Error::Profile)}
  let selector=RecipeSelector{id:r.id.clone(),recipe_id:recipe_id.clone(),recipe_digest:recipe_digest.clone()};
  if recipe.selector(&r.id).map_err(|_|Error::Profile)?!=selector{return Err(Error::Conflict)}
  let profile=runner.reviewed_profile().map_err(|_|Error::Profile)?;
  let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;
  let binding=recipe.prepare_scoped_fixture(&mut runner,policy,proof.root_alias(),proof.doc_id(),proof.grant_id(),&selector,proof.expires_at()).map_err(|_|Error::Approval)?;
  recipe.verify_scoped_ready(&runner,policy,proof.root_alias(),proof.doc_id(),&selector,&binding,proof.expires_at()).map_err(|_|Error::Approval)?;
  let b=self.prepare_local_inner(queue,proof,scope,Some(&profile))?;
  self.conn.execute("INSERT INTO registered_bindings VALUES(?1,?2,?3,?4,?5) ON CONFLICT(id) DO NOTHING",params![r.id,binding.scope_digest(),recipe_digest,proof.grant_id(),runner.profile_digest()])?;
  let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
  if stored!=(binding.scope_digest().into(),recipe_digest.clone(),proof.grant_id().into(),runner.profile_digest().into()){return Err(Error::Conflict)}
  Ok(PreparedAction{root,relative:proof.target_relative().ok_or(Error::Root)?.into(),proof_digest:proof.proof_digest().into(),global_digest:b.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run:None,native:None,registered:Some(PreparedRegistered{recipe,runner,policy:policy.clone(),selector,binding,registry:None}),native_fs:None,native_registered:None,capability:None,reviewed_tool:None})
 }
 /// Actual registered production preparation. The old DB is migrated
 /// additively only while the reviewed production interlock is held.
 pub fn prepare_registered_production(&mut self,interlock:&crate::production_interlock::Interlock,reviewed_route_digest:&str,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,policy:&RootPolicy,registry:&RegisteredRegistry,runner:ProfileRunner)->Result<PreparedAction>{
  interlock.assert_production_intact().map_err(|_|Error::Scope)?;
  if reviewed_route_digest!=proof.route_digest(){return Err(Error::Scope)}
  self.prepare_registered_production_inner(queue,proof,scope,policy,registry,runner)
 }
 fn prepare_registered_production_inner(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,policy:&RootPolicy,registry:&RegisteredRegistry,mut runner:ProfileRunner)->Result<PreparedAction>{
  let r=proof.request();let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Err(Error::Unsupported)};
  if proof.root_policy_digest()!=policy.digest()||proof.profile_digest()!=Some(runner.profile_digest())||runner.document_id()!=proof.doc_id(){return Err(Error::Profile)}
  let recipe=registry.recipe_for_proof(proof,&self.routes,policy).map_err(|_|Error::Approval)?;
  let selector=RecipeSelector{id:r.id.clone(),recipe_id:recipe_id.clone(),recipe_digest:recipe_digest.clone()};
  if recipe.selector(&r.id).map_err(|_|Error::Profile)?!=selector{return Err(Error::Conflict)}
  let profile=runner.reviewed_profile().map_err(|_|Error::Profile)?;
  let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;
  self.dispatch_root_digest()?;
  self.conn.execute_batch("CREATE TABLE IF NOT EXISTS registered_bindings(id TEXT PRIMARY KEY,scope_digest TEXT NOT NULL,recipe_digest TEXT NOT NULL,grant_id TEXT NOT NULL,profile_digest TEXT NOT NULL);")?;
  let binding=recipe.prepare_scoped_production(&mut runner,policy,proof.root_alias(),proof.doc_id(),proof.grant_id(),&selector,proof.expires_at()).map_err(|_|Error::Approval)?;
  recipe.verify_production_ready(&runner,policy,proof.root_alias(),proof.doc_id(),&selector,&binding,proof.expires_at()).map_err(|_|Error::Approval)?;
  let b=self.prepare_local_inner(queue,proof,scope,Some(&profile))?;
  self.conn.execute("INSERT INTO registered_bindings VALUES(?1,?2,?3,?4,?5) ON CONFLICT(id) DO NOTHING",params![r.id,binding.scope_digest(),recipe_digest,proof.grant_id(),runner.profile_digest()])?;
  let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
  if stored!=(binding.scope_digest().into(),recipe_digest.clone(),proof.grant_id().into(),runner.profile_digest().into()){return Err(Error::Conflict)}
  // Ensure registry remains live and identical before exposing preparation
  // to the global one-use gate. No grant minted by the remote selector.
  registry.recipe_for_proof(proof,&self.routes,policy).map_err(|_|Error::Approval)?;
  Ok(PreparedAction{root,relative:proof.target_relative().ok_or(Error::Root)?.into(),proof_digest:proof.proof_digest().into(),global_digest:b.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run:None,native:None,registered:Some(PreparedRegistered{recipe,runner,policy:policy.clone(),selector,binding,registry:Some(registry.clone())}),native_fs:None,native_registered:None,capability:None,reviewed_tool:None})
 }
 /// Dedicated typed registered native action. No ToolRequest exists and no
 /// installed command runs. Existing real profile identity is independently
 /// rechecked; owner registry, root, native policy and exact action bind scope.
 pub fn prepare_registered_native_fs(&mut self,interlock:&crate::production_interlock::Interlock,reviewed_route_digest:&str,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,policy:&RootPolicy,registry:&RegisteredRegistry,runner:ProfileRunner,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<PreparedAction>{
  interlock.assert_production_intact().map_err(|_|Error::Scope)?;if reviewed_route_digest!=proof.route_digest(){return Err(Error::Scope)}
  self.prepare_registered_native_fs_inner(queue,proof,scope,policy,registry,runner,issuer)
 }
 fn prepare_registered_native_fs_inner(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,scope:&Scope,policy:&RootPolicy,registry:&RegisteredRegistry,runner:ProfileRunner,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<PreparedAction>{
  let r=proof.request();let ExtendedAction::RunRegistered{recipe_id,recipe_digest}=&r.action else{return Err(Error::Unsupported)};
  if proof.root_policy_digest()!=policy.digest()||proof.profile_digest()!=Some(runner.profile_digest())||runner.document_id()!=proof.doc_id(){return Err(Error::Profile)}
  let recipe=registry.recipe_for_proof(proof,&self.routes,policy).map_err(|_|Error::Approval)?;
  let selector=RecipeSelector{id:r.id.clone(),recipe_id:recipe_id.clone(),recipe_digest:recipe_digest.clone()};
  let native=recipe.native_selector(&selector).map_err(|_|Error::Approval)?.ok_or(Error::Unsupported)?;
  let profile=runner.reviewed_profile().map_err(|_|Error::Profile)?;
  let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;
  let native_scope=issuer.validate_registered(proof,&native,now()?)?;
  let binding=self.prepare_local_inner(queue,proof,scope,Some(&profile))?;
  self.conn.execute_batch("CREATE TABLE IF NOT EXISTS registered_bindings(id TEXT PRIMARY KEY,scope_digest TEXT NOT NULL,recipe_digest TEXT NOT NULL,grant_id TEXT NOT NULL,profile_digest TEXT NOT NULL);")?;
  self.conn.execute("INSERT INTO registered_bindings VALUES(?1,?2,?3,?4,?5) ON CONFLICT(id) DO NOTHING",params![r.id,native_scope,recipe_digest,proof.grant_id(),runner.profile_digest()])?;
  let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
  if stored!=(native_scope.clone(),recipe_digest.clone(),proof.grant_id().into(),runner.profile_digest().into()){return Err(Error::Conflict)}
  Ok(PreparedAction{root,relative:proof.target_relative().ok_or(Error::Root)?.into(),proof_digest:proof.proof_digest().into(),global_digest:binding.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run:None,native:None,registered:None,native_fs:None,native_registered:Some(PreparedNativeRegistered{issuer:issuer.clone(),selector,native,scope_digest:native_scope,registry:registry.clone(),policy:policy.clone(),profile}),capability:None,reviewed_tool:None})
 }
 /// Hash profile and pin owner-approved working root before new observation.
 pub fn preflight(&self,queue:&mut ApprovalQueue,proof:&BackgroundProof,profile:Option<&RuntimeProfile>)->Result<PreparedAction>{if matches!(proof.request().action,ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..}){return Err(Error::Unsupported)}let b=self.binding(proof)?;self.verify_prepared_binding(proof,&b)?;let r=proof.request();profile_ok(r,proof,profile)?;let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;let relative=proof.target_relative().ok_or(Error::Root)?.to_owned();let run=if let ExtendedAction::Run{script,..}=&r.action{let cwd=read_actions::production_pin_dir(&root,&relative).map_err(|_|Error::Root)?;let selection=ExecutionRequest::from_request(proof.grant_id(),r).map_err(|_|Error::InvalidRequest)?;Some(approved_runner::prepare_production_run(proof.doc_id(),selection,script,cwd,profile.ok_or(Error::Profile)?,proof.profile_digest().ok_or(Error::Profile)?).map_err(|_|Error::Profile)?)}else{None};let native=if matches!(&r.action,ExtendedAction::RunRust{..}){let cwd=read_actions::production_pin_dir(&root,&relative).map_err(|_|Error::Root)?;let selection=NativeSelection::from_request(proof.grant_id(),r,proof.profile_digest().ok_or(Error::Profile)?,&relative).map_err(|_|Error::InvalidRequest)?;Some(runtime_profile::prepare_production_native(selection,cwd,profile.ok_or(Error::Profile)?).map_err(|_|Error::Profile)?)}else{None};if now()?>=proof.expires_at(){return Err(Error::Expired)}Ok(PreparedAction{root,relative,proof_digest:proof.proof_digest().into(),global_digest:b.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run,native,registered:None,native_fs:None,native_registered:None,capability:None,reviewed_tool:None})}
 /// Explicit local owner-enrolled native filesystem backend only. Existing
 /// local review, exact physical root binding and global gate still apply.
 pub fn preflight_native_fs(&self,queue:&mut ApprovalQueue,proof:&BackgroundProof,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<PreparedAction>{
  issuer.validate(proof,now()?)?;
  let mut prepared=self.preflight(queue,proof,None)?;prepared.native_fs=Some(issuer.clone());Ok(prepared)
 }
 pub fn preflight_native_capability(&self,queue:&mut ApprovalQueue,proof:&BackgroundProof,policy:&RootPolicy,capabilities:&crate::owner_capabilities::CapabilityPolicy,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<PreparedAction>{
  let admission=capabilities.authorize_native_extended(proof.request(),&self.routes,policy).map_err(|_|Error::Approval)?;
  issuer.validate_capability(proof,&admission,now()?)?;let b=self.binding(proof)?;self.verify_prepared_binding(proof,&b)?;
  let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;
  Ok(PreparedAction{root,relative:proof.target_relative().ok_or(Error::Root)?.into(),proof_digest:proof.proof_digest().into(),global_digest:b.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run:None,native:None,registered:None,native_fs:None,native_registered:None,capability:Some(PreparedCapability{issuer:issuer.clone(),capabilities:capabilities.clone(),policy:policy.clone()}),reviewed_tool:None})
 }
 fn reviewed_tool_record(&self,id:&str)->Result<Option<(String,String,String,String,String)>>{
  let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='reviewed_tool_bindings')",[],|r|r.get(0))?;
  if !exists{return Ok(None)}Ok(self.conn.query_row("SELECT plan,binding,scope,profile,grant_id FROM reviewed_tool_bindings WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?)
 }
 pub(crate) fn preflight_reviewed_tool(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,policy:&RootPolicy,capabilities:&crate::owner_capabilities::CapabilityPolicy,runner:ProfileRunner)->Result<PreparedAction>{
  let b=self.binding(proof)?;self.verify_prepared_binding(proof,&b)?;let root=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;
  let tool=crate::reviewed_tool_execution::PreparedReviewedTool::prepare(proof,&self.routes,policy,capabilities,runner)?;
  let exact=(tool.plan_digest().to_owned(),tool.binding().to_owned(),tool.scope().to_owned(),tool.profile_digest().to_owned(),proof.grant_id().to_owned());
  if let Some(old)=self.reviewed_tool_record(&proof.request().id)?{if old!=exact{return Err(Error::Conflict)}}else{let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
   tx.execute_batch("CREATE TABLE IF NOT EXISTS reviewed_tool_bindings(id TEXT PRIMARY KEY,plan TEXT NOT NULL,binding TEXT NOT NULL,scope TEXT NOT NULL,profile TEXT NOT NULL,grant_id TEXT NOT NULL);")?;
   if tx.execute("INSERT INTO reviewed_tool_bindings(id,plan,binding,scope,profile,grant_id) SELECT id,?2,?3,?4,?5,?6 FROM grants WHERE id=?1 AND state='APPROVED'",params![proof.request().id,exact.0,exact.1,exact.2,exact.3,exact.4])?!=1{return Err(Error::Held)}tx.commit()?;}
  Ok(PreparedAction{root,relative:proof.target_relative().ok_or(Error::Root)?.into(),proof_digest:proof.proof_digest().into(),global_digest:b.digest().map_err(|_|Error::Approval)?,dispatcher_root:self.dispatch_root_digest()?,prepared_at:Instant::now(),run:None,native:None,registered:None,native_fs:None,native_registered:None,capability:None,reviewed_tool:Some(tool)})
 }
 fn native_fs_record(&self,id:&str)->Result<Option<crate::production_native_fs::NativeRecord>>{
  let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_fs_bindings')",[],|r|r.get(0))?;
  if !exists{return Ok(None)}
  let raw:Option<String>=self.conn.query_row("SELECT record FROM native_fs_bindings WHERE id=?1",[id],|r|r.get(0)).optional()?;
  raw.map(|s|{if s.len()>65536{return Err(Error::Receipt)}let v=serde_json::from_str::<crate::production_native_fs::NativeRecord>(&s).map_err(|_|Error::Receipt)?;if serde_json::to_string(&v).map_err(|_|Error::Receipt)?!=s{return Err(Error::Receipt)}Ok(v)}).transpose()
 }
 fn store_native_fs_record(&mut self,id:&str,record:&crate::production_native_fs::NativeRecord)->Result<()>{
  let raw=serde_json::to_string(record).map_err(|_|Error::Receipt)?;if raw.len()>65536{return Err(Error::Receipt)}
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  tx.execute_batch("CREATE TABLE IF NOT EXISTS native_fs_bindings(id TEXT PRIMARY KEY,record TEXT NOT NULL);")?;
  if tx.execute("INSERT INTO native_fs_bindings(id,record) SELECT id,?2 FROM grants WHERE id=?1 AND state='RUNNING'",params![id,raw])?!=1{return Err(Error::Held)}
  tx.commit()?;Ok(())
 }
 /// Receipt-only reconciliation. Never signs or republishes a request.
 /// Caller must hold the genuine interlock and prove the exact reserved
 /// approval and consumed global permit are already in UNCERTAIN_HOLD.
 pub(crate) fn recover_native_fs_terminal(&mut self,interlock:&crate::production_interlock::Interlock,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&ProductionGate)->Result<bool>{
  interlock.assert_production_intact().map_err(|_|Error::Scope)?;
  let Some(record)=self.native_fs_record(&proof.request().id)? else{return Ok(false)};
  let b=self.binding(proof)?;let global=b.digest().map_err(|_|Error::Approval)?;
  let row=self.exact_row(proof,&b)?;if row.state=="TERMINAL"{return Ok(true)}if row.state!="RUNNING"||row.receipt.is_some(){return Err(Error::Held)}
  queue.verify_reserved(proof).map_err(|_|Error::Approval)?;
  if !gate.verify_native_fs_recovery_permit(proof,&self.dispatch_root_digest()?).map_err(|_|Error::Gate)?{return Err(Error::Gate)}
  record.verify_proof(proof,&global)?;
  let Some(receipt)=record.response()?else{return Ok(false)};
  let(status,result)=record.projection(&receipt)?;
  let r=proof.request();let dispatch=DispatchReceipt{request_id:r.id.clone(),fingerprint:r.fingerprint.clone(),action:operation(r)?.into(),status:status.into(),elapsed_ms:0,result};
  let raw=serde_json::to_string(&dispatch).map_err(|_|Error::Receipt)?;
  if self.conn.execute("UPDATE grants SET state='TERMINAL',receipt=?1 WHERE id=?2 AND state='RUNNING' AND receipt IS NULL",params![raw,r.id])?!=1{return Err(Error::Held)}
  Ok(true)
 }
 /// Actual execution is possible only through the genuine production lock
 /// or an explicitly isolated, marker-checked private test route.
 pub fn dispatch_production(&mut self,interlock:&crate::production_interlock::Interlock,reviewed_route_digest:&str,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&mut ProductionGate,lease:&ExecutionLease,observation:&ProductionReviewedObservation,prepared:PreparedAction)->Result<DispatchReceipt>{
  if matches!(proof.request().action,ExtendedAction::RunRegistered{..})&&prepared.registered.as_ref().and_then(|p|p.registry.as_ref()).is_none()&&prepared.native_registered.is_none(){return Err(Error::Unsupported)}
  interlock.assert_production_intact().map_err(|_|Error::Scope)?;
  if prepared.native_fs.is_some()&&observation.is_https(){return Err(Error::Observation)}
  if observation.is_https()&&!observation.is_parity_https()&&!matches!(proof.request().action,ExtendedAction::RunRegistered{..}){return Err(Error::Observation)}
  if reviewed_route_digest!=proof.route_digest()||!observation.is_native()||observation.is_private_fixture(){return Err(Error::Observation)}
  self.dispatch_checked(queue,proof,gate,lease,observation,prepared)
 }
 pub fn dispatch_private_test(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&mut ProductionGate,lease:&ExecutionLease,observation:&ProductionReviewedObservation,prepared:PreparedAction)->Result<DispatchReceipt>{
  if prepared.native_fs.is_some()||prepared.native_registered.is_some()||prepared.capability.is_some()||prepared.reviewed_tool.is_some()||!observation.is_native()||!observation.is_private_fixture()||prepared.registered.as_ref().is_some_and(|p|p.registry.is_some()){return Err(Error::Observation)}
  self.dispatch_checked(queue,proof,gate,lease,observation,prepared)
 }
 #[cfg(test)]pub(crate) fn dispatch_fixture(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&mut ProductionGate,lease:&ExecutionLease,observation:&ProductionReviewedObservation,prepared:PreparedAction)->Result<DispatchReceipt>{if observation.is_native(){return Err(Error::Observation)}self.dispatch_checked(queue,proof,gate,lease,observation,prepared)}
 #[cfg(test)]pub(crate) fn dispatch_https_fixture(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&mut ProductionGate,lease:&ExecutionLease,observation:&ProductionReviewedObservation,prepared:PreparedAction)->Result<DispatchReceipt>{
  if !observation.is_https()||!observation.is_native()||(!observation.is_parity_https()&&prepared.registered.as_ref().and_then(|p|p.registry.as_ref()).is_none()&&prepared.native_registered.is_none()){return Err(Error::Observation)}
  self.dispatch_checked(queue,proof,gate,lease,observation,prepared)
 }
 fn dispatch_checked(&mut self,queue:&mut ApprovalQueue,proof:&BackgroundProof,gate:&mut ProductionGate,lease:&ExecutionLease,observation:&ProductionReviewedObservation,mut prepared:PreparedAction)->Result<DispatchReceipt>{let r=proof.request();let b=self.binding(proof)?;self.verify_prepared_binding(proof,&b)?;let root_digest=self.dispatch_root_digest()?;
  if prepared.proof_digest!=proof.proof_digest()||prepared.global_digest!=b.digest().map_err(|_|Error::Approval)?||prepared.dispatcher_root!=root_digest||prepared.relative!=proof.target_relative().ok_or(Error::Root)?{return Err(Error::Conflict)}
  if prepared.registered.is_none()&&prepared.native_registered.is_none()&&prepared.reviewed_tool.is_none()&&prepared.prepared_at.elapsed()>AGE{return Err(Error::PreparedExpired)}
  if observation.document_id()!=proof.doc_id()||observation.route_digest()!=proof.route_digest()||observation.reviewed_request()!=r||observation.approval_digest()!=proof.proof_digest(){return Err(Error::Observation)}
  if !observation.is_fresh(proof){return Err(Error::ObservationExpired)}
  let fresh=queue.pin_dispatch_root(proof).map_err(|_|Error::Approval)?;same_root(&fresh,&prepared.root)?;
  let selection=match(&r.action,prepared.run.as_ref(),prepared.native.as_ref()){(ExtendedAction::Run{..},Some(run),None)=>{let s=ExecutionRequest::from_request(proof.grant_id(),r).map_err(|_|Error::InvalidRequest)?;let cwd=read_actions::production_pin_dir(&fresh,&prepared.relative).map_err(|_|Error::Root)?;run.verify_ready(&s,proof.profile_digest().ok_or(Error::Profile)?,&cwd).map_err(|_|Error::Profile)?;Some(s)},(ExtendedAction::Existing(_)|ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..},None,_)=>None,_=>return Err(Error::Conflict)};
  let native_selection=match(&r.action,prepared.native.as_ref()){(ExtendedAction::RunRust{..},Some(native))=>{let s=NativeSelection::from_request(proof.grant_id(),r,proof.profile_digest().ok_or(Error::Profile)?,&prepared.relative).map_err(|_|Error::InvalidRequest)?;let cwd=read_actions::production_pin_dir(&fresh,&prepared.relative).map_err(|_|Error::Root)?;native.verify_ready(&s,&cwd).map_err(|_|Error::Profile)?;Some(s)},(ExtendedAction::Existing(_)|ExtendedAction::Run{..}|ExtendedAction::RunRegistered{..}|ExtendedAction::RunCapability{..},None)=>None,_=>return Err(Error::Conflict)};
  match (&r.action,prepared.registered.as_ref()){
   (ExtendedAction::RunRegistered{recipe_digest,..},Some(p))=>{
    let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
    if stored!=(p.binding.scope_digest().into(),recipe_digest.clone(),proof.grant_id().into(),proof.profile_digest().ok_or(Error::Profile)?.into()){return Err(Error::Conflict)}
    if let Some(registry)=&p.registry{
     registry.recipe_for_proof(proof,&self.routes,&p.policy).map_err(|_|Error::Approval)?;
     p.recipe.verify_production_ready(&p.runner,&p.policy,proof.root_alias(),proof.doc_id(),&p.selector,&p.binding,proof.expires_at()).map_err(|_|Error::Approval)?;
    }else{p.recipe.verify_scoped_ready(&p.runner,&p.policy,proof.root_alias(),proof.doc_id(),&p.selector,&p.binding,proof.expires_at()).map_err(|_|Error::Approval)?;}
    // Registered preparation is an immutable local grant, not an execution
    // permit. Its exact durable binding, root, profile and registry were just
    // revalidated after the authenticated remote observation, so renew only
    // this local verification timestamp; the observation clock is unchanged.
    prepared.prepared_at=Instant::now();
   },(ExtendedAction::RunRegistered{..},None) if prepared.native_registered.is_some()=>{},(ExtendedAction::RunRegistered{..},None)|(_,Some(_))=>return Err(Error::Conflict),_=>{}
  }
  if let Some(p)=&prepared.native_registered{
   let recipe=p.registry.recipe_for_proof(proof,&self.routes,&p.policy).map_err(|_|Error::Approval)?;
   if recipe.native_selector(&p.selector).map_err(|_|Error::Approval)?.as_ref()!=Some(&p.native)||p.profile.digest().map_err(|_|Error::Profile)?.as_str()!=proof.profile_digest().ok_or(Error::Profile)?||p.issuer.validate_registered(proof,&p.native,now()?)?!=p.scope_digest{return Err(Error::Conflict)}
   p.profile.verify_identities().map_err(|_|Error::Profile)?;
   let stored:(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
   if stored!=(p.scope_digest.clone(),p.selector.recipe_digest.clone(),proof.grant_id().into(),proof.profile_digest().ok_or(Error::Profile)?.into()){return Err(Error::Conflict)}
   prepared.prepared_at=Instant::now();
  }
  if let Some(p)=&prepared.capability{let admission=p.capabilities.authorize_native_extended(proof.request(),&self.routes,&p.policy).map_err(|_|Error::Approval)?;p.issuer.validate_capability(proof,&admission,now()?)?;prepared.prepared_at=Instant::now();}
  if let Some(p)=&prepared.reviewed_tool{if prepared.capability.is_some(){return Err(Error::Conflict)}p.recheck(proof,&self.routes)?;let old=self.reviewed_tool_record(&r.id)?.ok_or(Error::Conflict)?;if old!=(p.plan_digest().into(),p.binding().into(),p.scope().into(),p.profile_digest().into(),proof.grant_id().into()){return Err(Error::Conflict)}prepared.prepared_at=Instant::now();}
  if let Some(issuer)=&prepared.native_fs{issuer.validate(proof,now()?)?;}
  if !observation.is_fresh(proof)||now()?>=proof.expires_at(){return Err(Error::ObservationExpired)}
  if prepared.prepared_at.elapsed()>AGE{return Err(Error::PreparedExpired)}
  if !gate.verify_production_execution_lease(lease,proof,&root_digest,now()?).map_err(|_|Error::Gate)?{return Err(Error::Gate)}
  if !observation.is_fresh(proof){return Err(Error::ObservationExpired)}
  if prepared.prepared_at.elapsed()>AGE{return Err(Error::PreparedExpired)}
  if !gate.consume_production_dispatch_permit(lease,proof,&root_digest,now()?).map_err(|_|Error::Gate)?{return Err(Error::Gate)}
  // Any interruption after global permit is permanently held, never replayed.
  queue.reserve_for_future_dispatch(proof).map_err(|_|Error::Held)?;
  if !observation.is_fresh(proof)||prepared.prepared_at.elapsed()>AGE||now()?>=proof.expires_at(){return Err(Error::Held)}
  if self.conn.execute("UPDATE grants SET state='RUNNING' WHERE id=?1 AND state='APPROVED'",[&r.id])?!=1{return Err(Error::Held)}
  let start=Instant::now();let(status,result)=match(&r.action,prepared.run,selection,prepared.native,native_selection){(ExtendedAction::RunCapability{..},None,None,None,None) if prepared.reviewed_tool.is_some()=>{
    let p=prepared.reviewed_tool.ok_or(Error::Held)?;let plan=p.plan_digest().to_owned();let binding=p.binding().to_owned();let scope=p.scope().to_owned();let checkpoint=p.checkpoint_receipt().cloned();
    let permit=ReviewedToolRunPermit{grant:proof.grant_id().into(),binding,scope,expires:proof.expires_at()};
    let executed=p.execute(permit)?;let mut x=executed.receipt;let status=if x.stop==Stop::Completed&&x.exit_code==Some(0){"completed"}else{"failed"};
    x.truncated|=clip_utf8(&mut x.stdout,768)|clip_utf8(&mut x.stderr,768);
    let mut value=serde_json::to_value(x).map_err(|_|Error::Receipt)?;let obj=value.as_object_mut().ok_or(Error::Receipt)?;
    obj.insert("display_schema".into(),serde_json::json!(2));obj.insert("request_fingerprint".into(),serde_json::json!(r.fingerprint));obj.insert("tool_plan_digest".into(),serde_json::json!(plan));obj.insert("execution_boundary".into(),serde_json::json!("trusted_user_level_not_sandbox"));if let Some(checkpoint)=checkpoint{obj.insert("verified_checkpoint".into(),checkpoint);}if let Some(postcondition)=executed.postcondition{obj.insert("verified_postcondition".into(),postcondition);}
    (status,value)
   },(ExtendedAction::RunCapability{..},None,None,None,None)=>{
    let p=prepared.capability.ok_or(Error::Held)?;let global=b.digest().map_err(|_|Error::Approval)?;let admission=p.capabilities.authorize_native_extended(proof.request(),&self.routes,&p.policy).map_err(|_|Error::Held)?;let permit=NativeFsRunPermit{proof_digest:proof.proof_digest().into(),global_digest:global.clone()};
    let record=p.issuer.issue_capability_after_gate(permit,proof,&global,&admission,now()?).map_err(|_|Error::Held)?;record.verify_proof(proof,&global)?;self.store_native_fs_record(&r.id,&record)?;record.publish_once()?;let receipt=record.wait_response()?;record.projection(&receipt)?
   },(ExtendedAction::RunRegistered{..},None,None,None,None) if prepared.native_registered.is_some()=>{
    let p=prepared.native_registered.ok_or(Error::Held)?;let global=b.digest().map_err(|_|Error::Approval)?;
    let permit=NativeFsRunPermit{proof_digest:proof.proof_digest().into(),global_digest:global.clone()};
    let record=p.issuer.issue_registered_after_gate(permit,proof,&global,&p.native,&p.scope_digest,now()?).map_err(|_|Error::Held)?;
    record.verify_proof(proof,&global)?;self.store_native_fs_record(&r.id,&record)?;
    record.publish_once()?;let receipt=record.wait_response()?;record.projection(&receipt)?
   },(ExtendedAction::RunRegistered{..},None,None,None,None)=>{
    let mut p=prepared.registered.ok_or(Error::Held)?;
    let (mut x,terminal)=if let Some(registry)=&p.registry{
     registry.recipe_for_proof(proof,&self.routes,&p.policy).map_err(|_|Error::Held)?;
     let receipt=p.recipe.execute_production_local(&mut p.runner,&p.policy,proof.root_alias(),proof.doc_id(),&p.selector,&p.binding).map_err(|_|Error::Held)?;
     let terminal=p.recipe.verify_production_terminal(&p.runner,proof.doc_id(),&p.selector,&p.binding).map_err(|_|Error::Held)?;(receipt,terminal)
    }else{
     let receipt=p.recipe.execute_scoped_local(&mut p.runner,&p.policy,proof.root_alias(),proof.doc_id(),&p.selector,&p.binding).map_err(|_|Error::Held)?;
     let terminal=p.recipe.verify_scoped_terminal(&p.runner,&p.policy,proof.root_alias(),proof.doc_id(),&p.selector,&p.binding).map_err(|_|Error::Held)?;(receipt,terminal)
    };
    if terminal!=x||x.cleanup_incomplete||x.stop==Stop::SupervisionError{return Err(Error::Held)}
    let status=if x.stop==Stop::Completed&&x.exit_code==Some(0){"completed"}else{"failed"};
    x.truncated|=clip_utf8(&mut x.stdout,768)|clip_utf8(&mut x.stderr,768);
    let mut value=serde_json::to_value(x).map_err(|_|Error::Receipt)?;
    let obj=value.as_object_mut().ok_or(Error::Receipt)?;
    obj.insert("display_schema".into(),serde_json::json!(2));
    obj.insert("request_fingerprint".into(),serde_json::json!(r.fingerprint));
    (status,value)
   },(ExtendedAction::Existing(a),None,None,None,None)=>if let Some(issuer)=prepared.native_fs{
    let global=b.digest().map_err(|_|Error::Approval)?;
    let permit=NativeFsRunPermit{proof_digest:proof.proof_digest().into(),global_digest:global.clone()};
    let record=issuer.issue_after_gate(permit,proof,&global,now()?).map_err(|_|Error::Held)?;
    record.verify_proof(proof,&global)?;self.store_native_fs_record(&r.id,&record)?;
    record.publish_once()?;let receipt=record.wait_response()?;record.projection(&receipt)?
   }else{match read_actions::production_read(&prepared.root,&prepared.relative,a){Ok(v)=>("completed",v),Err(e)=>("failed",e.diagnostic())}},(ExtendedAction::Run{..},Some(run),Some(selection),None,None)=>{let permit=RunPermit{selection,profile:proof.profile_digest().ok_or(Error::Held)?.into()};let x=approved_runner::execute_production_run(permit,run).map_err(|_|Error::Held)?;if x.pipe_cleanup_incomplete||x.reason==Reason::SupervisionError{return Err(Error::Held)}let status=if x.reason==Reason::Completed&&x.exit_code==Some(0){"completed"}else{"failed"};let mut value=serde_json::to_value(x).map_err(|_|Error::Receipt)?;value.as_object_mut().ok_or(Error::Receipt)?.insert("display_schema".into(),serde_json::json!(2));(status,value)},(ExtendedAction::RunRust{..},None,None,Some(native),Some(selection))=>{
    let grant_id=selection.grant_id().to_owned();let request_fingerprint=selection.request_fingerprint().to_owned();
    let permit=NativeRunPermit{selection};let mut x=runtime_profile::execute_production_native(permit,native).map_err(|_|Error::Held)?;
    if x.cleanup_incomplete||x.stop==Stop::SupervisionError{return Err(Error::Held)}
    let status=if x.stop==Stop::Completed&&x.exit_code==Some(0){"completed"}else{"failed"};
    // Preserve exact durable receipt inside bounded V1 publication/recovery.
    // Six-byte JSON escaping per input byte is the worst case.
    x.truncated|=clip_utf8(&mut x.stdout,768)|clip_utf8(&mut x.stderr,768);
    let truncated=x.truncated;
    let mut value=serde_json::to_value(x).map_err(|_|Error::Receipt)?;
    let obj=value.as_object_mut().ok_or(Error::Receipt)?;
    obj.insert("display_schema".into(),serde_json::json!(2));
    obj.insert("grant_id".into(),serde_json::json!(grant_id));
    obj.insert("request_fingerprint".into(),serde_json::json!(request_fingerprint));
    obj.insert("output_truncated".into(),serde_json::json!(truncated));
    (status,value)},_=>return Err(Error::Held)};
  let receipt=DispatchReceipt{request_id:r.id.clone(),fingerprint:r.fingerprint.clone(),action:operation(r)?.into(),status:status.into(),elapsed_ms:start.elapsed().as_millis().min(u64::MAX as u128) as u64,result};let raw=serde_json::to_string(&receipt).map_err(|_|Error::Receipt)?;if raw.len()>MAX_RECEIPT{return Err(Error::Held)}if self.conn.execute("UPDATE grants SET state='TERMINAL',receipt=?1 WHERE id=?2 AND state='RUNNING'",params![raw,r.id])?!=1{return Err(Error::Held)}Ok(receipt)
 }
 pub fn verified_terminal_receipt(&self,doc:&str,r:&ExtendedRequest,grant_id:&str,profile:Option<&str>,global_digest:&str)->Result<DispatchReceipt>{self.dispatch_root_digest()?;if self.routes.doc_for(r.protocol)!=doc{return Err(Error::Scope)}let g=row(&self.conn,&r.id)?;if g.grant!=grant_id||g.doc!=doc||g.provider!=code(r.protocol)||g.fp!=r.fingerprint||g.action!=operation(r)?||g.profile.as_deref()!=profile||g.global_digest!=global_digest{return Err(Error::Conflict)}if g.state!="TERMINAL"{return Err(Error::Held)}let raw=g.receipt.ok_or(Error::Receipt)?;if raw.len()>MAX_RECEIPT{return Err(Error::Receipt)}let receipt:DispatchReceipt=serde_json::from_str(&raw).map_err(|_|Error::Receipt)?;if receipt.request_id!=r.id||receipt.fingerprint!=r.fingerprint||receipt.action!=operation(r)?||!matches!(receipt.status.as_str(),"completed"|"failed"){return Err(Error::Receipt)}if matches!(r.action,ExtendedAction::Run{..}|ExtendedAction::RunRust{..})&&receipt.result.get("profile_digest").and_then(serde_json::Value::as_str)!=profile{return Err(Error::Receipt)}if let ExtendedAction::RunRust{artifact,artifact_sha256,..}=&r.action{let value=&receipt.result;if value.get("native_artifact_sha256").and_then(serde_json::Value::as_str)!=Some(artifact_sha256.as_str())||value.get("fingerprint").and_then(serde_json::Value::as_str)!=Some(r.fingerprint.as_str())||value.get("request_fingerprint").and_then(serde_json::Value::as_str)!=Some(r.fingerprint.as_str())||value.get("id").and_then(serde_json::Value::as_str)!=Some(r.id.as_str())||value.get("grant_id").and_then(serde_json::Value::as_str)!=Some(grant_id)||value.get("tool").and_then(serde_json::Value::as_str)!=Some(artifact.as_str()){return Err(Error::Receipt)}}
 if let ExtendedAction::RunRegistered{recipe_digest,..}=&r.action{let v=&receipt.result;let(scope,digest,grant,stored_profile):(String,String,String,String)=self.conn.query_row("SELECT scope_digest,recipe_digest,grant_id,profile_digest FROM registered_bindings WHERE id=?1",[&r.id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
 if digest!=*recipe_digest||grant!=grant_id||Some(stored_profile.as_str())!=profile||v.get("recipe_digest").and_then(serde_json::Value::as_str)!=Some(digest.as_str())||v.get("recipe_grant_id").and_then(serde_json::Value::as_str)!=Some(grant.as_str())||v.get("recipe_scope_digest").and_then(serde_json::Value::as_str)!=Some(scope.as_str())||v.get("profile_digest").and_then(serde_json::Value::as_str)!=profile||v.get("id").and_then(serde_json::Value::as_str)!=Some(r.id.as_str())||v.get("request_fingerprint").and_then(serde_json::Value::as_str)!=Some(r.fingerprint.as_str()){return Err(Error::Receipt)}}
 if matches!(r.action,ExtendedAction::RunCapability{..}){if let Some((plan,binding,scope,p,g))=self.reviewed_tool_record(&r.id)?{let v=&receipt.result;if g!=grant_id||v["tool_plan_digest"]!=plan||v["recipe_digest"]!=binding||v["recipe_scope_digest"]!=scope||v["profile_digest"]!=p||v["recipe_grant_id"]!=g||v["request_fingerprint"]!=r.fingerprint||v["id"]!=r.id||v["execution_boundary"]!="trusted_user_level_not_sandbox"||self.native_fs_record(&r.id)?.is_some(){return Err(Error::Receipt)}let ExtendedAction::RunCapability{capability_json}=&r.action else{return Err(Error::Receipt)};let req=crate::owner_capabilities::CapabilityRequest::parse(capability_json.as_bytes()).map_err(|_|Error::Receipt)?;let script_digest=match &req.action{crate::owner_capabilities::CapabilityAction::TrustedWorkspaceScript{source_sha256,..}=>Some(source_sha256),crate::owner_capabilities::CapabilityAction::TrustedInlineWorkspaceScript{script_sha256,..}=>Some(script_sha256),_=>None};let post=&v["verified_postcondition"];if let Some(expected)=script_digest{if post["verified_script_sha256"]!=*expected||post["sealed_data_stdin"]!=true||post["trusted_user_level"]!=true||post["filesystem_network_sandbox"]!=false{return Err(Error::Receipt)}}else if post.get("verified_script_sha256").is_some(){return Err(Error::Receipt)}let is_inline_rust=matches!(&req.action,crate::owner_capabilities::CapabilityAction::TrustedInlineWorkspaceScript{interpreter:crate::trusted_workspace_script::Interpreter::Rustc,..});if is_inline_rust{let c=&v["rust_compile"];let hex=|x:&serde_json::Value|x.as_str().is_some_and(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)));if !hex(&c["compiler_sha256"])||!hex(&c["diagnostic_sha256"])||c["run_started"].as_bool().is_none()||post["interpreter"]!="rustc"{return Err(Error::Receipt)}if c["run_started"]==true&&(!hex(&c["artifact_sha256"])||c["stop"]!="Completed"||c["exit_code"]!=0){return Err(Error::Receipt)}if receipt.status=="completed"&&c["run_started"]!=true{return Err(Error::Receipt)}}else if v.get("rust_compile").is_some(){return Err(Error::Receipt)}if let crate::owner_capabilities::CapabilityAction::ReviewedCheckpointBuild{task}=&req.action{let c=&v["verified_checkpoint"];let expected=serde_json::to_value(task).map_err(|_|Error::Receipt)?;if c["task"]!=expected||!c["verified_checkpoint_sha256"].as_str().is_some_and(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))||c["declared_source_commit_independently_verified"]!=false{return Err(Error::Receipt)}}else if v.get("verified_checkpoint").is_some(){return Err(Error::Receipt)}if receipt.status=="completed"{use crate::owner_capabilities::CapabilityAction;use crate::capability_tool_adapters::ToolOperation;match req.action{CapabilityAction::ReviewedTool{operation:ToolOperation::GitStagingPush{source_commit,..}}=>if v["verified_postcondition"]["verified_remote_head"]!=source_commit||v["verified_postcondition"]["nonforce"]!=true||v["verified_postcondition"]["atomic_compare_and_swap"]!=false{return Err(Error::Receipt)},CapabilityAction::ReviewedTool{operation:ToolOperation::GitCommit{expected_head,expected_index_tree,..}}=>if v["verified_postcondition"]["verified_commit_parent"]!=expected_head||v["verified_postcondition"]["verified_commit_tree"]!=expected_index_tree{return Err(Error::Receipt)},_=>{}}}}else if receipt.result.get("tool_plan_digest").is_some(){return Err(Error::Receipt)}}
 match self.native_fs_record(&r.id)?{Some(record)=>record.check_terminal(r,grant_id,doc,self.routes.route_digest(),global_digest,&receipt)?,None if receipt.result.get("native_filesystem").is_some()=>return Err(Error::Receipt),None=>{}}
 Ok(receipt)}
 pub(crate) fn acknowledge_native_confirmed(&mut self,verified:&VerifiedProductionReceipt,journal:&crate::production_receipts::ProductionReceiptJournal,issuer:&crate::production_native_fs::NativeFsIssuer)->Result<bool>{self.acknowledge_native_delivery(verified,journal,issuer,None)}
 pub(crate) fn acknowledge_native_delivery(&mut self,verified:&VerifiedProductionReceipt,journal:&crate::production_receipts::ProductionReceiptJournal,issuer:&crate::production_native_fs::NativeFsIssuer,direct:Option<&crate::https_ingress::VerifiedDirectDelivery>)->Result<bool>{
  let Some(record)=self.native_fs_record(&verified.request().id)?else{return Ok(false)};
  let root=self.dispatch_root_digest()?;if root!=verified.dispatcher_root_digest()||verified.document_id()!=self.routes.doc_for(verified.request().protocol)||verified.route_digest()!=self.routes.route_digest(){return Err(Error::Receipt)}
  let row=row(&self.conn,&verified.request().id)?;let receipt=self.verified_terminal_receipt(verified.document_id(),verified.request(),&row.grant,row.profile.as_deref(),&row.global_digest)?;
  if &receipt!=verified.receipt()||sha(&serde_json::to_vec(&receipt).map_err(|_|Error::Receipt)?)!=verified.receipt_digest(){return Err(Error::Receipt)}
  if !journal.is_confirmed(verified.document_id(),&verified.request().id,verified.receipt_digest()).map_err(|_|Error::Receipt)?&&!direct.is_some_and(|a|a.matches(verified)){return Ok(false)}
  self.conn.execute_batch("CREATE TABLE IF NOT EXISTS native_fs_acknowledged(id TEXT PRIMARY KEY,receipt_digest TEXT NOT NULL);")?;
  let prior:Option<String>=self.conn.query_row("SELECT receipt_digest FROM native_fs_acknowledged WHERE id=?1",[&verified.request().id],|r|r.get(0)).optional()?;
  if let Some(prior)=prior{return if prior==verified.receipt_digest(){Ok(true)}else{Err(Error::Receipt)}}
  let permit=NativeFsPublicationPermit{id:verified.request().id.clone(),digest:verified.receipt_digest().into(),root};
  record.acknowledge_confirmed(issuer,permit,verified,now()?)?;
  if self.conn.execute("INSERT INTO native_fs_acknowledged VALUES(?1,?2)",params![verified.request().id,verified.receipt_digest()])?!=1{return Err(Error::Held)}Ok(true)
 }
 pub fn verified_publication(&self,proof:&BackgroundProof,queue:&mut ApprovalQueue,gate:&ProductionGate)->Result<VerifiedProductionReceipt>{let b=self.binding(proof)?;self.exact_row(proof,&b)?;queue.verify_reserved(proof).map_err(|_|Error::Approval)?;let receipt=self.verified_terminal_receipt(proof.doc_id(),proof.request(),proof.grant_id(),proof.profile_digest(),&b.digest().map_err(|_|Error::Approval)?)?;let digest=sha(&serde_json::to_vec(&receipt).map_err(|_|Error::Receipt)?);let terminal=gate.terminal_digest(proof.doc_id(),proof.request()).map_err(|_|Error::Gate)?.ok_or(Error::Receipt)?;if terminal.receipt_digest!=digest||terminal.state!=receipt.status.to_ascii_uppercase(){return Err(Error::Receipt)}Ok(VerifiedProductionReceipt{doc:proof.doc_id().into(),route:proof.route_digest().into(),request:proof.request().clone(),receipt,receipt_digest:digest,root:self.dispatch_root_digest()?})}
}


/** Read-only dispatcher view. The wrapped dispatcher is private, has no
 * flock handle, and uses SQLite READ_ONLY (query_only as additional defense).
 * Reuse the existing receipt verification, not a second receipt model. */
fn status_sqlite(e:rusqlite::Error)->Error{match e.sqlite_error_code(){Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)=>Error::Busy,_=>Error::Storage}}
pub(crate) struct VerifiedStatusReceipt{receipt:DispatchReceipt,receipt_digest:String}
impl VerifiedStatusReceipt{pub fn receipt(&self)->&DispatchReceipt{&self.receipt}pub fn receipt_digest(&self)->&str{&self.receipt_digest}}
pub(crate) struct ProductionDispatcherStatusReader{dispatcher:ProductionDispatcher,db_identity:(u64,u64)}
impl ProductionDispatcherStatusReader{
 pub fn open(root:&Path,routes:&LocalReviewRoutes,scope:&Scope)->Result<Self>{
  let marker=ProductionDispatcher::marker(root,routes,scope)?;
  if read_private(&root.join("identity"))?!=marker.as_bytes(){return Err(Error::Scope)}
  let path=root.join(DB);let before=private_file(&path)?;
  for suffix in ["-wal","-shm","-journal"]{
   let p=root.join(format!("{DB}{suffix}"));
   match fs::symlink_metadata(&p){Ok(_)=>{private_file(&p)?;},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),Err(_)=>return Err(Error::Scope)}
  }
  let conn=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(status_sqlite)?;
  conn.busy_timeout(Duration::from_millis(150)).map_err(status_sqlite)?;
  conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN DEFERRED;").map_err(status_sqlite)?;
  conn.query_row("SELECT count(*) FROM sqlite_master",[],|r|r.get::<_,i64>(0)).map_err(status_sqlite)?;
  let dispatcher=ProductionDispatcher{root:root.into(),routes:routes.clone(),scope:scope.clone(),conn,_lock:None};
  dispatcher.dispatch_root_digest()?;
  let after=private_file(&path)?;
  if (before.dev(),before.ino())!=(after.dev(),after.ino()){return Err(Error::Scope)}
  Ok(Self{dispatcher,db_identity:(before.dev(),before.ino())})
 }
 fn check_root(&self)->Result<String>{
  let m=private_file(&self.dispatcher.root.join(DB))?;
  if (m.dev(),m.ino())!=self.db_identity{return Err(Error::Scope)}
  self.dispatcher.dispatch_root_digest()
 }
 /// Historical status/preflight only. Never mint or consume a permit.
 pub(crate) fn verified_abandoned(&self,proof:&BackgroundProof,queue:&ApprovalReadSnapshot,gate:&ProductionGateStatusReader)->Result<()>{
  let root=self.check_root()?;
  queue.verify_reserved(proof).map_err(|_|Error::Approval)?;
  self.dispatcher.verify_abandoned_registered_dispatch(proof)?;
  if !gate.reviewed_abandoned_snapshot(proof).map_err(|_|Error::Gate)?||self.check_root()?!=root{return Err(Error::Receipt)}
  Ok(())
 }
 pub fn verified_publication(&self,proof:&BackgroundProof,queue:&ApprovalReadSnapshot,gate:&ProductionGateStatusReader)->Result<VerifiedStatusReceipt>{
  let root=self.check_root()?;
  let d=&self.dispatcher;let b=d.binding(proof)?;d.exact_row(proof,&b)?;
  queue.verify_reserved(proof).map_err(|e|if e==crate::production_review::Error::Busy{Error::Busy}else{Error::Approval})?;
  let receipt=d.verified_terminal_receipt(proof.doc_id(),proof.request(),proof.grant_id(),proof.profile_digest(),&b.digest().map_err(|_|Error::Approval)?)?;
  let digest=sha(&serde_json::to_vec(&receipt).map_err(|_|Error::Receipt)?);
  let terminal=gate.verified_terminal_for(proof,&root).map_err(|_|Error::Gate)?;
  if terminal.receipt_digest!=digest||terminal.state!=receipt.status.to_ascii_uppercase(){return Err(Error::Receipt)}
  if self.check_root()?!=root{return Err(Error::Scope)}
  Ok(VerifiedStatusReceipt{receipt,receipt_digest:digest})
 } 
 /// Receipt publication only, derived from an independently verified
 /// historical read-only queue proof and exact global terminal digest.
 /// No mutable retired approval queue can be reopened for execution.
 pub(crate) fn historical_delivery_proof(&self,proof:&BackgroundProof,queue:&ApprovalReadSnapshot,gate:&ProductionGateStatusReader)->Result<VerifiedProductionReceipt>{
  let v=self.verified_publication(proof,queue,gate)?;let root=self.check_root()?;
  Ok(VerifiedProductionReceipt{doc:proof.doc_id().into(),route:proof.route_digest().into(),request:proof.request().clone(),receipt:v.receipt,receipt_digest:v.receipt_digest,root})
 }

}

#[cfg(test)]mod tests{
 use super::*;use crate::{actual_history,docs_sync::{Snapshot,TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END,GEM_START,GEM_END},global_admission::{HistoryBinding,Decision,Claim},legacy_docs_compat::Route,production_docs_read::mock_reviewed_observation,production_review::{RootPolicy,confirm_fixture_local},runtime_profile::{ReviewedPath,ReviewedTool}};use serde_json::json;use std::{os::unix::fs::PermissionsExt,sync::atomic::{AtomicUsize,Ordering}};
 const CHAT:&str="synthetic-production-read-chat-01";const GEM:&str="synthetic-production-read-gem-02";static SERIAL:AtomicUsize=AtomicUsize::new(0);struct Temp(PathBuf);impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn write(path:&Path,v:&serde_json::Value){let mut f=create_file(path).unwrap();f.write_all(&serde_json::to_vec(v).unwrap()).unwrap();}
 fn prepare()->(Temp,LocalReviewRoutes,Scope,RootPolicy,ApprovalQueue,ProductionDispatcher,ProductionGate,RuntimeProfile){prepare_mode(false)}
 fn prepare_mode(native:bool)->(Temp,LocalReviewRoutes,Scope,RootPolicy,ApprovalQueue,ProductionDispatcher,ProductionGate,RuntimeProfile){let root=std::env::temp_dir().canonicalize().unwrap().join(format!("prod-dispatch-fixture-{}-{}",std::process::id(),SERIAL.fetch_add(1,Ordering::Relaxed)));fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let project=root.join("project");fs::DirBuilder::new().mode(0o700).create(&project).unwrap();fs::write(project.join("demo.txt"),"first line\nsecond line\n").unwrap();fs::DirBuilder::new().mode(0o700).create(project.join("trial")).unwrap();let bin=root.join("reviewed-bin");fs::DirBuilder::new().mode(0o700).create(&bin).unwrap();let tool=bin.join("fixture-tool");fs::write(&tool,"#!/bin/sh\nprintf 'profiled-local-fixture'").unwrap();fs::set_permissions(&tool,fs::Permissions::from_mode(0o700)).unwrap();let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};let mut tools=vec![ReviewedTool{alias:"fixture-tool".into(),executable:review(&tool)}];if native{let binary=bin.join("fixture-rust");fs::copy(std::env::current_exe().unwrap(),&binary).unwrap();fs::set_permissions(&binary,fs::Permissions::from_mode(0o500)).unwrap();tools.push(ReviewedTool{alias:"fixture-rust".into(),executable:review(&binary)});}let profile=RuntimeProfile::review_local("fixture-profile-test",&[review(&bin)],&[],None,&tools).unwrap();let policy=root.join("roots.json");write(&policy,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[profile.digest().unwrap()]}]}));let policy=RootPolicy::load_private(&policy).unwrap();let routes=LocalReviewRoutes::new(CHAT,GEM).unwrap();let scope=Scope::new("production-candidate-fixture-epoch",CHAT,GEM).unwrap();let q=ApprovalQueue::create(&root.join("rust-prod-review-fixture"),&routes,&policy).unwrap();let d=ProductionDispatcher::create(&root.join("rust-prod-dispatch-fixture"),&routes,&scope).unwrap();let source=root.join("source");fs::DirBuilder::new().mode(0o700).create(&source).unwrap();let db=source.join("queue.sqlite");create_file(&db).unwrap();let c=Connection::open(&db).unwrap();c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT); CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL); CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);").unwrap();drop(c);let hroot=root.join("rust-stage-history-rehearsal-prod-fixture");actual_history::rehearse(&db,&hroot,None).unwrap();let hpath=hroot.join("history-rehearsal.sqlite");let h=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();let g=ProductionGate::create(&root.join("rust-global-admission-production-fixture"),scope.clone(),h,&routes).unwrap();(Temp(root),routes,scope,policy,q,d,g,profile)}
 fn approve(t:&Path,q:&mut ApprovalQueue,p:Protocol,id:&str,action:serde_json::Value,profile:Option<&str>)->BackgroundProof{let mut r=json!({"id":id});r.as_object_mut().unwrap().extend(action.as_object().unwrap().clone());let n=now().unwrap();let file=t.join(format!("{id}.json"));write(&file,&json!({"schema_version":1,"provider":code(p),"doc_id":if p==Protocol::Chatgpt{CHAT}else{GEM},"grant_id":format!("grant-{id}"),"root_alias":"fixture-root","profile_digest":profile,"issued_at":n,"expires_at":n+90,"request_json":r.to_string()}));let c=q.review_file(&file).unwrap();q.approve_local(&c,confirm_fixture_local(&c)).unwrap()}
 fn observation(routes:&LocalReviewRoutes,proof:&BackgroundProof)->ProductionReviewedObservation{let r=proof.request();let route=Route::new(Some(CHAT),Some(GEM),proof.doc_id(),r.protocol).unwrap();let(a,b)=r.protocol.markers();let latest=if r.protocol==Protocol::Chatgpt{format!("{CHAT_START}\n{{}}\n{CHAT_END}\n")}else{format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{GEM_END}\n",crate::legacy_docs_transport::fixture_previous(Protocol::Gemini).unwrap())};let text=format!("{MANAGED_START}\nProvider: {}\nSynthetic only\n{MANAGED_END}\n{latest}{a}\n{}\n{b}\n",code(r.protocol),r.payload);let doc=Snapshot{id:proof.doc_id().into(),title:route.expected_title().into(),revision:"synthetic-production-revision".into(),runs:vec![TextRun{start:1,end:1+text.encode_utf16().count(),text}]};mock_reviewed_observation(routes,&doc,proof).unwrap()}
 fn execute(routes:&LocalReviewRoutes,scope:&Scope,q:&mut ApprovalQueue,d:&mut ProductionDispatcher,g:&mut ProductionGate,proof:&BackgroundProof,profile:Option<&RuntimeProfile>,recover:bool)->DispatchReceipt{d.prepare_local(q,proof,scope,profile).unwrap();assert_eq!(g.approve_background(proof,q,d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(proof,now().unwrap()).unwrap(),Decision::Queued);let prep=d.preflight(q,proof,profile).unwrap();let o=observation(routes,proof);let Claim::Granted(lease)=g.claim_background(proof,"synthetic-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};assert!(!g.verify_production_execution_lease(&lease,proof,&"f".repeat(64),now().unwrap()).unwrap_or(false));let receipt=d.dispatch_fixture(q,proof,g,&lease,&o,prep).unwrap();assert!(!g.consume_production_dispatch_permit(&lease,proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));assert!(q.lookup(proof.request().protocol,proof.doc_id(),&proof.request().id).is_err());let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(!g.finish_prepermit_refused(&lease,proof,d,now().unwrap()).unwrap());assert!(d.verified_publication(proof,q,g).is_err());if recover{assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());assert!(g.reconcile_production_receipt(proof,q,d,&rd,now().unwrap()).unwrap());}else{assert!(g.finish_production_receipt(&lease,proof,q,d,&rd,now().unwrap()).unwrap());}let verified=d.verified_publication(proof,q,g).unwrap();assert_eq!(verified.receipt(),&receipt);assert_eq!(verified.receipt_digest(),rd);assert_eq!(q.lookup_reserved(proof.request().protocol,proof.doc_id(),&proof.request().id).unwrap().proof_digest(),proof.proof_digest());receipt}
 #[test]fn trusted_workspace_scripts_real_shared_gate(){
  use crate::{production_native_fs::{NativeFsIssuer,wire},https_ingress::{self,Operation},owner_capabilities::{self,CapabilityRule,CapabilityClass,CapabilityRequest,CapabilityAction,ArgumentBound,WorkspaceScriptBinding},capability_tool_adapters::ExecutionBoundary,trusted_workspace_script::{Interpreter,Limits,source_digest}};
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_profile)=prepare();let project=t.0.join("project");
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let rustc_lookup=std::process::Command::new("rustup").args(["which","rustc"]).output().unwrap();assert!(rustc_lookup.status.success());let rustc=std::path::PathBuf::from(std::str::from_utf8(&rustc_lookup.stdout).unwrap().trim());let profile=RuntimeProfile::review_local("workspace-script-fixture",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))},ReviewedTool{alias:"bash".into(),executable:review(Path::new("/usr/bin/bash"))},ReviewedTool{alias:"rustc".into(),executable:review(&rustc)}]).unwrap();let pd=profile.digest().unwrap();
  let script="printf 'reviewed-%s\\n' \"$1\"";let script_sha=source_digest(script.as_bytes());create_file(&project.join("fixture.sh")).unwrap().write_all(script.as_bytes()).unwrap();
  let roots=t.0.join("script-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[pd]}]}));let policy=RootPolicy::load_private(&roots).unwrap();
  let profiles=t.0.join("script-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();let runner_root=profiles.join("rust-runtime-chatgpt");let fixture_runner=ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap();fixture_runner.verify_reviewed_rustc_fixture().unwrap();drop(fixture_runner);
  let mk=||Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let ik=mk();let rk=mk();let ikey=Ed25519KeyPair::from_pkcs8(ik.as_ref()).unwrap();let peer=Ed25519KeyPair::from_pkcs8(rk.as_ref()).unwrap();
  let key=t.0.join("script-issuer.key");create_file(&key).unwrap().write_all(ik.as_ref()).unwrap();let ipc=t.0.join("script-ipc");let journal=t.0.join("script-journal");for p in [&ipc,&journal]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  let pin=|p:&Path|{let m=fs::symlink_metadata(p).unwrap();json!({"physical":p,"dev":m.dev(),"ino":m.ino(),"uid":m.uid()})};let n=now().unwrap();
  let file=t.0.join("script-native-policy.json");write(&file,&json!({"schema_version":1,"issuer_public_key":wire::hex(ikey.public_key().as_ref()),"receipt_public_key":wire::hex(peer.public_key().as_ref()),"route_digest":routes.route_digest(),"bridge_root_policy_digest":policy.digest(),"expires_at":n+600,"journal":pin(&journal),"ipc":pin(&ipc),"rules":[{"alias":"fixture-root","pin":pin(&project),"providers":["chatgpt"],"operations":["native_read"]}]}));let native_sha=sha(&fs::read(&file).unwrap());let issuer=NativeFsIssuer::load(&file,&native_sha,&key).unwrap();
  let recipe=t.0.join("script-git-version.json");write(&recipe,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":pd,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));let recipe_digest=OwnerRecipe::load_private(&recipe).unwrap().digest().to_owned();
  let registry_file=profiles.join("registered-recipes.json");write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"recipe_file":recipe,"root_alias":"fixture-root","profile_digest":pd,"standing":true}]}));let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
  let limits=Limits{address_space_mib:512,file_size_mib:4};
  let rules=vec![CapabilityRule{capability_id:"named-script".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::TrustedWorkspaceScripts{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest:pd.clone(),scripts:vec![WorkspaceScriptBinding{entrypoint:"fixture.sh".into(),source_sha256:script_sha.clone(),interpreter:Interpreter::Bash,cwd_prefixes:vec![String::new()],arguments:vec![ArgumentBound::Literal{choices:vec!["one".into(),"two".into()]}],timeout_seconds:5,limits:limits.clone()}]}},CapabilityRule{capability_id:"trusted-inline".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::TrustedInlineWorkspaceScript{execution_boundary:ExecutionBoundary::TrustedUserLevel,trust_acknowledgement:"trusted_owner_uid_no_filesystem_or_network_sandbox".into(),profile_digest:pd.clone(),interpreters:[Interpreter::Bash].into_iter().collect(),cwd_prefixes:vec![String::new()],arguments:vec![],timeout_seconds:5,max_script_bytes:2048,limits:limits.clone()}},CapabilityRule{capability_id:"trusted-inline-rust".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::TrustedInlineWorkspaceScript{execution_boundary:ExecutionBoundary::TrustedUserLevel,trust_acknowledgement:"trusted_owner_uid_no_filesystem_or_network_sandbox".into(),profile_digest:pd.clone(),interpreters:[Interpreter::Rustc].into_iter().collect(),cwd_prefixes:vec![String::new()],arguments:vec![],timeout_seconds:60,max_script_bytes:2048,limits:Limits{address_space_mib:4096,file_size_mib:64}}}];
  let cap=owner_capabilities::test_enroll(&t.0.join("script-capabilities.json"),&routes,&policy,rules);
  let(old,client,_)=https_ingress::test_registered_only_setup(&t.0.join("rust-https-ingress-script-prior"),&routes,&policy,&registry,&profiles,Protocol::Chatgpt);let(ingress,setup)=https_ingress::test_capability_scope(&t.0.join("rust-https-ingress-script-next"),&old,&routes,&policy,&registry,&cap,&issuer);
  let mut q=ApprovalQueue::create(&t.0.join("rust-prod-review-script"),&routes,&policy).unwrap();
  let sources=["printf 'inline-first\\n'; printf 'local fixture' > local-script-output","printf 'inline-second\\n'; cat local-script-output"];
  for i in 0..6{
   let (id,action,expected)=if i<2{("named-script",CapabilityAction::TrustedWorkspaceScript{entrypoint:"fixture.sh".into(),source_sha256:script_sha.clone(),relative_cwd:String::new(),argv:vec![if i==0{"one".into()}else{"two".into()}],timeout_seconds:5},script_sha.clone())}else if i<4{let text=sources[i-2].to_owned();let digest=source_digest(text.as_bytes());("trusted-inline",CapabilityAction::TrustedInlineWorkspaceScript{interpreter:Interpreter::Bash,script_text:text,script_sha256:digest.clone(),relative_cwd:String::new(),argv:vec![],timeout_seconds:5},digest)}else{let text=if i==4{r#"fn main(){assert!(std::env::var("HOME").is_err());println!("inline-rust");}"#}else{"fn main(){ INVALID SYNTAX }"}.to_owned();let digest=source_digest(text.as_bytes());("trusted-inline-rust",CapabilityAction::TrustedInlineWorkspaceScript{interpreter:Interpreter::Rustc,script_text:text,script_sha256:digest.clone(),relative_cwd:String::new(),argv:vec![],timeout_seconds:60},digest)};
   let request=CapabilityRequest{schema_version:1,id:format!("auto-workspace-script-{i}"),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:id.into(),issued_at:now().unwrap(),expires_at:now().unwrap()+60,action};
   let admitted=cap.authorize(Protocol::Chatgpt,&request,&routes,&policy).unwrap();let plan=admitted.tool_plan().unwrap().fingerprint().unwrap();assert!(cap.authorize(Protocol::Gemini,&request,&routes,&policy).is_err());
   let req=json!({"id":request.id,"action":"run_capability","capability_json":serde_json::to_string(&request).unwrap(),"device_requirement":"background"});let env=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",None,Some(registry.digest()),&req,Operation::Submit).unwrap();let validated=ingress.submit_parity(Some(&registry),&env).unwrap();
   assert!(ingress.admit_reviewed_tool(&registry,&cap,&mut q,&profiles).unwrap());let proof=q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&validated.request().id).unwrap();d.prepare_local(&mut q,&proof,&scope,None).unwrap();assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let runner=ProfileRunner::open(&runner_root,proof.doc_id(),&pd).unwrap();let prep=d.preflight_reviewed_tool(&mut q,&proof,&policy,&cap,runner).unwrap();let observation=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&registry),&proof).unwrap().unwrap());let Claim::Granted(lease)=g.claim_background(&proof,"workspace-script-fixture",now().unwrap(),120).unwrap()else{panic!("claim")};
   let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&observation,prep).unwrap();assert_eq!(receipt.status,if i==5{"failed"}else{"completed"},"{:?}",receipt.result);assert_eq!(receipt.result["tool_plan_digest"],plan);assert_eq!(receipt.result["verified_postcondition"]["verified_script_sha256"],expected);assert_eq!(receipt.result["verified_postcondition"]["sealed_data_stdin"],true);assert_eq!(receipt.result["verified_postcondition"]["filesystem_network_sandbox"],false);if i<5{assert!(receipt.result["stdout"].as_str().unwrap().contains(["reviewed-one","reviewed-two","inline-first","inline-second","inline-rust"][i]));}if i==4{assert_eq!(receipt.result["rust_compile"]["run_started"],true);assert_eq!(receipt.result["rust_compile"]["exit_code"],0);assert_eq!(receipt.result["rust_compile"]["artifact_sha256"].as_str().unwrap().len(),64);}if i==5{assert_eq!(receipt.result["rust_compile"]["run_started"],false);assert_ne!(receipt.result["rust_compile"]["exit_code"],0);assert!(receipt.result["rust_compile"]["artifact_sha256"].is_null());}
   let digest=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&digest,now().unwrap()).unwrap());assert_eq!(d.verified_publication(&proof,&mut q,&g).unwrap().receipt(),&receipt);assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  }
  assert_eq!(fs::read_to_string(project.join("local-script-output")).unwrap(),"local fixture");
  let mut denied=CapabilityRequest{schema_version:1,id:"auto-script-denied".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:"trusted-inline".into(),issued_at:now().unwrap(),expires_at:now().unwrap()+60,action:CapabilityAction::TrustedInlineWorkspaceScript{interpreter:Interpreter::Bash,script_text:"printf x".into(),script_sha256:"0".repeat(64),relative_cwd:String::new(),argv:vec![],timeout_seconds:5}};assert!(cap.authorize(Protocol::Chatgpt,&denied,&routes,&policy).is_err());
  denied.action=CapabilityAction::TrustedInlineWorkspaceScript{interpreter:Interpreter::Bash,script_text:"printf x".into(),script_sha256:source_digest(b"printf x"),relative_cwd:"../escape".into(),argv:vec![],timeout_seconds:5};assert!(cap.authorize(Protocol::Chatgpt,&denied,&routes,&policy).is_err());
  denied.capability_id="named-script".into();denied.action=CapabilityAction::TrustedWorkspaceScript{entrypoint:"fixture.sh".into(),source_sha256:script_sha,relative_cwd:String::new(),argv:vec!["one".into()],timeout_seconds:5};fs::write(project.join("fixture.sh"),"changed").unwrap();let admitted=cap.authorize(Protocol::Chatgpt,&denied,&routes,&policy).unwrap();let runner=ProfileRunner::open(&runner_root,routes.doc_for(Protocol::Chatgpt),&pd).unwrap();assert!(crate::reviewed_tool_execution::candidate(&admitted,&runner,&policy).is_err());assert!(!ingress.admit_reviewed_tool(&registry,&cap,&mut q,&profiles).unwrap());
 }
 #[test]fn trusted_reviewed_tool_real_git_same_global_gate(){
  use crate::{production_native_fs::{NativeFsIssuer,wire},https_ingress::{self,Operation}};
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_profile)=prepare();
  let project=t.0.join("project");let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let tools=t.0.join("reviewed-tools");fs::DirBuilder::new().mode(0o700).create(&tools).unwrap();let source=tools.join("fixture.rs");let artifact=tools.join("trusted-rust-fixture");
  create_file(&source).unwrap().write_all(b"fn main(){let arg=std::env::args().nth(1).unwrap();println!(\"fixture-{arg}\");}").unwrap();
  assert!(std::process::Command::new("rustc").args(["--edition=2024","-O"]).arg(&source).arg("-o").arg(&artifact).status().unwrap().success());fs::set_permissions(&artifact,fs::Permissions::from_mode(0o700)).unwrap();let artifact_sha=sha(&fs::read(&artifact).unwrap());let source_sha=sha(&fs::read(&source).unwrap());
  let existing_node=std::env::split_paths(&std::env::var_os("PATH").unwrap()).map(|p|p.join("node")).find(|p|p.is_file()).expect("existing runner node").canonicalize().unwrap();let node=tools.join("node-fixture");fs::copy(&existing_node,&node).unwrap();use std::os::unix::fs::PermissionsExt;fs::set_permissions(&node,fs::Permissions::from_mode(0o700)).unwrap();assert_eq!(sha(&fs::read(&existing_node).unwrap()),sha(&fs::read(&node).unwrap()));let profile_paths=vec![review(Path::new("/usr/bin")),review(&tools)];
  let profile=RuntimeProfile::review_local("native-selector-fixture",&profile_paths,&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))},ReviewedTool{alias:"trusted-rust-fixture".into(),executable:review(&artifact)},ReviewedTool{alias:"node".into(),executable:review(&node)}]).unwrap();let pd=profile.digest().unwrap();
  use crate::checkpoint_guard::{CheckpointManifest,FixedTask};
  let spatial=project.join("webapp/coldwatch/spatial");fs::create_dir_all(spatial.join("tests")).unwrap();fs::create_dir_all(spatial.join("node_modules/.bin")).unwrap();fs::create_dir_all(spatial.join("node_modules/vite/bin")).unwrap();
  for name in ["package.json","package-lock.json"]{fs::write(spatial.join(name),b"{}").unwrap()}fs::write(spatial.join("vite.config.js"),b"export default {}").unwrap();
  for name in ["unit.test.mjs","deployment-shell.test.mjs","sculta-door-dock.test.mjs"]{fs::write(spatial.join("tests").join(name),b"import test from 'node:test'; import assert from 'node:assert/strict'; test('synthetic checkpoint',()=>assert.equal(2+2,4));").unwrap()}
  fs::write(spatial.join("node_modules/vite/bin/vite.js"),b"// synthetic unused vite").unwrap();std::os::unix::fs::symlink("../vite/bin/vite.js",spatial.join("node_modules/.bin/vite")).unwrap();
  let lock=t.0.join("reviewed-checkpoint.lock");create_file(&lock).unwrap();let checkpoint=CheckpointManifest::capture(&project,&"a".repeat(40),&pd,&artifact,&artifact_sha,[FixedTask::UnitTests,FixedTask::ModelTests].into_iter().collect()).unwrap();let checkpoint_file=t.0.join("reviewed-checkpoint.json");create_file(&checkpoint_file).unwrap().write_all(&checkpoint.canonical_bytes().unwrap()).unwrap();let checkpoint_sha=checkpoint.digest().unwrap();
  let roots=t.0.join("native-selector-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[pd]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("native-selector-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");drop(ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap());
  let mk=||Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let ik=mk();let rk=mk();
  let ikey=Ed25519KeyPair::from_pkcs8(ik.as_ref()).unwrap();let peer=Ed25519KeyPair::from_pkcs8(rk.as_ref()).unwrap();
  let key=t.0.join("selector-issuer.key");create_file(&key).unwrap().write_all(ik.as_ref()).unwrap();
  let ipc=t.0.join("native-selector-ipc");let journal=t.0.join("native-selector-journal");for p in [&ipc,&journal]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  let pin=|p:&Path|{let m=fs::symlink_metadata(p).unwrap();json!({"physical":p,"dev":m.dev(),"ino":m.ino(),"uid":m.uid()})};
  let pk=wire::hex(ikey.public_key().as_ref());let rp=wire::hex(peer.public_key().as_ref());let n=now().unwrap();
  let file=t.0.join("selector-native-policy.json");write(&file,&json!({"schema_version":1,"issuer_public_key":pk,"receipt_public_key":rp,"route_digest":routes.route_digest(),"bridge_root_policy_digest":policy.digest(),"expires_at":n+600,"journal":pin(&journal),"ipc":pin(&ipc),"rules":[{"alias":"fixture-root","pin":pin(&project),"providers":["chatgpt"],"operations":["native_read","native_list","native_create_new"]}]}));
  let native_sha=sha(&fs::read(&file).unwrap());let issuer=NativeFsIssuer::load(&file,&native_sha,&key).unwrap();
  let make=|id:&str,recipe:serde_json::Value|{let path=t.0.join(format!("{id}.json"));write(&path,&recipe);let digest=OwnerRecipe::load_private(&path).unwrap().digest().to_owned();
   json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":digest,"recipe_file":path,"root_alias":"fixture-root","profile_digest":pd,"standing":true})};
  let git=make("registered-git-version",json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":pd,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  use crate::owner_capabilities::{self,CapabilityRule,CapabilityClass,CapabilityRequest,CapabilityAction};
  use crate::capability_tool_adapters::{ToolScope,ToolCategory,ToolOperation,ExecutionBoundary};
  let git_bin=Path::new("/usr/bin/git");let run=|args:&[&str]|{assert!(std::process::Command::new(git_bin).current_dir(&project).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&t.0).args(args).status().unwrap().success())};run(&["init","--quiet"]);run(&["config","user.name","Fixture Test"]);run(&["config","user.email","fixture@example.invalid"]);run(&["add","demo.txt"]);run(&["commit","-qm","fixture"]);
  let rules=vec![CapabilityRule{capability_id:"reviewed-tool".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::ReviewedTool{scope:ToolScope{execution_boundary:ExecutionBoundary::TrustedUserLevel,build_checkpoints:Default::default(),root_alias:"fixture-root".into(),profile_digest:pd.clone(),categories:[ToolCategory::GitHistory,ToolCategory::GitStage,ToolCategory::GitCommit].into_iter().collect(),git_destination:None,clasp_destination:None,build_tasks:Default::default()},credentials:Default::default()}},CapabilityRule{capability_id:"trusted-artifact".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::TrustedRustArtifact{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest:pd.clone(),artifact:"trusted-rust-fixture".into(),artifact_path:artifact.clone(),artifact_sha256:artifact_sha.clone(),source_file:source.clone(),source_sha256:source_sha,cwd_prefixes:vec![String::new()],arguments:vec![crate::owner_capabilities::ArgumentBound::Literal{choices:vec!["one".into(),"two".into()]}],timeout_seconds:10}},CapabilityRule{capability_id:"checkpoint-build".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::ReviewedCheckpointBuild{execution_boundary:ExecutionBoundary::TrustedUserLevel,profile_digest:pd.clone(),checkpoint_file:checkpoint_file.clone(),checkpoint_sha256:checkpoint_sha.clone(),lock_file:lock.clone(),guard_artifact_sha256:artifact_sha,tasks:[crate::owner_capabilities::ReviewedTask::UnitTests,crate::owner_capabilities::ReviewedTask::ModelTests].into_iter().collect(),timeout_seconds:45}}];
  let cap_file=t.0.join("owner-capability-fixture.json");let cap=owner_capabilities::test_enroll(&cap_file,&routes,&policy,rules);
  let registry_file=profiles.join("registered-recipes.json");write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[git]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();let(old,client,_)=https_ingress::test_registered_only_setup(&t.0.join("rust-https-ingress-cap-prior"),&routes,&policy,&registry,&profiles,Protocol::Chatgpt);
  let(ingress,setup)=https_ingress::test_capability_scope(&t.0.join("rust-https-ingress-cap-next"),&old,&routes,&policy,&registry,&cap,&issuer);
  let qroot=t.0.join("rust-prod-review-capability");let mut q=ApprovalQueue::create(&qroot,&routes,&policy).unwrap();
  let inspect=|args:&[&str]|{let o=std::process::Command::new(git_bin).current_dir(&project).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&t.0).args(args).output().unwrap();assert!(o.status.success());String::from_utf8(o.stdout).unwrap().trim().to_owned()};
  let initial=inspect(&["rev-parse","HEAD"]);
  for i in 0..8{let action=if i<4{let operation=match i{0=>ToolOperation::GitStatus{},1=>ToolOperation::GitHead{},2=>{fs::write(project.join("demo.txt"),"trusted staged fixture\n").unwrap();ToolOperation::GitStage{paths:vec!["demo.txt".into()],expected_head:initial.clone()}},_=>{let index=fs::read(project.join(".git/index")).unwrap();let tree=crate::trusted_git_index::exact_index_tree(&index).unwrap();assert_eq!(tree,inspect(&["write-tree"]));ToolOperation::GitCommit{expected_head:initial.clone(),expected_index_tree:tree,message:"trusted fixture commit".into()}}};CapabilityAction::ReviewedTool{operation}}else if i<6{CapabilityAction::TrustedRustArtifact{relative_cwd:String::new(),argv:vec![if i==4{"one".into()}else{"two".into()}],timeout_seconds:5}}else{CapabilityAction::ReviewedCheckpointBuild{task:if i==6{crate::owner_capabilities::ReviewedTask::UnitTests}else{crate::owner_capabilities::ReviewedTask::ModelTests}}};

   let request=CapabilityRequest{schema_version:1,id:format!("auto-trusted-tool-{i}"),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:if i<4{"reviewed-tool".into()}else if i<6{"trusted-artifact".into()}else{"checkpoint-build".into()},issued_at:now().unwrap(),expires_at:now().unwrap()+120,action};
   let admitted=cap.authorize(Protocol::Chatgpt,&request,&routes,&policy).unwrap();let plan=admitted.tool_plan().unwrap().fingerprint().unwrap();
   let req=json!({"id":request.id,"action":"run_capability","capability_json":serde_json::to_string(&request).unwrap(),"device_requirement":"background"});
   let env=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",None,Some(registry.digest()),&req,Operation::Submit).unwrap();
   let validated=ingress.submit_parity(Some(&registry),&env).unwrap();
   assert!(!ingress.admit_native_capability(&registry,&cap,&mut q).unwrap());assert!(ingress.admit_reviewed_tool(&registry,&cap,&mut q,&profiles).unwrap());
   let proof=q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&validated.request().id).unwrap();d.prepare_local(&mut q,&proof,&scope,None).unwrap();
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let runner=ProfileRunner::open(&runner_root,proof.doc_id(),&pd).unwrap();let prep=d.preflight_reviewed_tool(&mut q,&proof,&policy,&cap,runner).unwrap();
   let observation=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&registry),&proof).unwrap().unwrap());
   let Claim::Granted(lease)=g.claim_background(&proof,"trusted-tool-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
   let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&observation,prep).unwrap();assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["tool_plan_digest"],plan);assert_eq!(receipt.result["execution_boundary"],"trusted_user_level_not_sandbox");if i==1{assert_eq!(receipt.result["stdout"].as_str().unwrap().trim().len(),40)}if (4..6).contains(&i){assert_eq!(receipt.result["stdout"].as_str().unwrap().trim(),if i==4{"fixture-one"}else{"fixture-two"})}if i>=6{assert_eq!(receipt.result["verified_checkpoint"]["verified_checkpoint_sha256"],checkpoint_sha);assert_eq!(receipt.result["verified_checkpoint"]["declared_source_commit_independently_verified"],false)}
   let digest=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&digest,now().unwrap()).unwrap());assert_eq!(d.verified_publication(&proof,&mut q,&g).unwrap().receipt(),&receipt);assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  }
  let denied=CapabilityRequest{schema_version:1,id:"auto-artifact-denied".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:"trusted-artifact".into(),issued_at:now().unwrap(),expires_at:now().unwrap()+60,action:CapabilityAction::TrustedRustArtifact{relative_cwd:String::new(),argv:vec!["three".into()],timeout_seconds:5}};assert!(cap.authorize(Protocol::Chatgpt,&denied,&routes,&policy).is_err());
  fs::write(&source,b"fn main(){}").unwrap();let mut changed=denied;changed.action=CapabilityAction::TrustedRustArtifact{relative_cwd:String::new(),argv:vec!["one".into()],timeout_seconds:5};assert!(cap.authorize(Protocol::Chatgpt,&changed,&routes,&policy).is_err());
  let bad=CapabilityRequest{schema_version:1,id:"auto-checkpoint-denied".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:"checkpoint-build".into(),issued_at:now().unwrap(),expires_at:now().unwrap()+60,action:CapabilityAction::ReviewedCheckpointBuild{task:crate::owner_capabilities::ReviewedTask::ViteBundle}};assert!(cap.authorize(Protocol::Chatgpt,&bad,&routes,&policy).is_err());
  fs::write(spatial.join("tests/unit.test.mjs"),b"// changed").unwrap();let mut drift=bad;drift.action=CapabilityAction::ReviewedCheckpointBuild{task:crate::owner_capabilities::ReviewedTask::UnitTests};let a=cap.authorize(Protocol::Chatgpt,&drift,&routes,&policy).unwrap();assert!(crate::reviewed_tool_execution::supports(&a));let manifest=CheckpointManifest::read_owner_manifest(&checkpoint_file,&checkpoint_sha).unwrap();assert!(manifest.lock_and_verify_task(&lock,&FixedTask::UnitTests).is_err());
  assert!(!ingress.admit_reviewed_tool(&registry,&cap,&mut q,&profiles).unwrap());assert_eq!(inspect(&["show","-s","--format=%s","HEAD"]),"trusted fixture commit");assert_ne!(inspect(&["rev-parse","HEAD"]),initial);
 }
 #[test]fn native_reusable_capability_classes_authenticated_admission_and_gate(){
  use crate::{production_native_fs::{NativeFsIssuer,wire},https_ingress::{self,Operation}};
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_profile)=prepare();
  let project=t.0.join("project");let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("native-selector-fixture",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}]).unwrap();let pd=profile.digest().unwrap();
  let roots=t.0.join("native-selector-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[pd]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("native-selector-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");drop(ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap());
  let mk=||Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let ik=mk();let rk=mk();
  let ikey=Ed25519KeyPair::from_pkcs8(ik.as_ref()).unwrap();let peer=Ed25519KeyPair::from_pkcs8(rk.as_ref()).unwrap();
  let key=t.0.join("selector-issuer.key");create_file(&key).unwrap().write_all(ik.as_ref()).unwrap();
  let ipc=t.0.join("native-selector-ipc");let journal=t.0.join("native-selector-journal");for p in [&ipc,&journal]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  let pin=|p:&Path|{let m=fs::symlink_metadata(p).unwrap();json!({"physical":p,"dev":m.dev(),"ino":m.ino(),"uid":m.uid()})};
  let pk=wire::hex(ikey.public_key().as_ref());let rp=wire::hex(peer.public_key().as_ref());let n=now().unwrap();
  let file=t.0.join("selector-native-policy.json");write(&file,&json!({"schema_version":1,"issuer_public_key":pk,"receipt_public_key":rp,"route_digest":routes.route_digest(),"bridge_root_policy_digest":policy.digest(),"expires_at":n+600,"journal":pin(&journal),"ipc":pin(&ipc),"rules":[{"alias":"fixture-root","pin":pin(&project),"providers":["chatgpt"],"operations":["native_read","native_list","native_create_new"]}]}));
  let native_sha=sha(&fs::read(&file).unwrap());let issuer=NativeFsIssuer::load(&file,&native_sha,&key).unwrap();
  let make=|id:&str,recipe:serde_json::Value|{let path=t.0.join(format!("{id}.json"));write(&path,&recipe);let digest=OwnerRecipe::load_private(&path).unwrap().digest().to_owned();
   json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":digest,"recipe_file":path,"root_alias":"fixture-root","profile_digest":pd,"standing":true})};
  let git=make("registered-git-version",json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":pd,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  use crate::owner_capabilities::{self,CapabilityRule,CapabilityClass,CapabilityRequest,CapabilityAction};
  let rules=vec![
   CapabilityRule{capability_id:"project-read".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::NativeRead{native_policy_sha256:native_sha.clone(),prefixes:vec!["approved".into()],max_lines:20,max_output_bytes:2048}},
   CapabilityRule{capability_id:"project-list".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::NativeList{native_policy_sha256:native_sha.clone(),prefixes:vec!["approved".into()],max_output_bytes:2048}},
   CapabilityRule{capability_id:"project-create".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),class:CapabilityClass::NativeCreateNew{native_policy_sha256:native_sha.clone(),prefixes:vec!["approved".into()],extensions:vec!["txt".into()],max_text_bytes:128}}];
  let cap_file=t.0.join("owner-capability-fixture.json");let cap=owner_capabilities::test_enroll(&cap_file,&routes,&policy,rules);
  let registry_file=profiles.join("registered-recipes.json");write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[git]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();let(old,client,_)=https_ingress::test_registered_only_setup(&t.0.join("rust-https-ingress-cap-prior"),&routes,&policy,&registry,&profiles,Protocol::Chatgpt);
  let(ingress,setup)=https_ingress::test_capability_scope(&t.0.join("rust-https-ingress-cap-next"),&old,&routes,&policy,&registry,&cap,&issuer);
  let qroot=t.0.join("rust-prod-review-capability");let mut q=ApprovalQueue::create(&qroot,&routes,&policy).unwrap();
  let actions=[("project-read",CapabilityAction::NativeRead{relative:"approved/one.txt".into(),start_line:1,line_count:5}),("project-read",CapabilityAction::NativeRead{relative:"approved/two.txt".into(),start_line:2,line_count:4}),("project-list",CapabilityAction::NativeList{relative:"approved".into()}),("project-create",CapabilityAction::NativeCreateNew{relative:"approved/new.txt".into(),text:"synthetic".into(),content_sha256:wire::hash(b"synthetic")})];
  for (i,(class,action)) in actions.into_iter().enumerate(){
   let request=CapabilityRequest{schema_version:1,id:format!("auto-native-cap-{i}"),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:class.into(),issued_at:now().unwrap(),expires_at:now().unwrap()+120,action};
   let admitted=cap.authorize(Protocol::Chatgpt,&request,&routes,&policy).unwrap();let expected=admitted.native_action().unwrap().1;
   let req=json!({"id":request.id,"action":"run_capability","capability_json":serde_json::to_string(&request).unwrap(),"device_requirement":"background"});
   let env=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",None,Some(registry.digest()),&req,Operation::Submit).unwrap();
   let validated=ingress.submit_parity(Some(&registry),&env).unwrap();assert_eq!(validated.request().fingerprint,admitted.fingerprint());assert!(ingress.admit_native_capability(&registry,&cap,&mut q).unwrap());
   let proof=q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&validated.request().id).unwrap();assert!(proof.grant_id().starts_with("capability-"));d.prepare_local(&mut q,&proof,&scope,None).unwrap();
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let prep=d.preflight_native_capability(&mut q,&proof,&policy,&cap,&issuer).unwrap();let o=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&registry),&proof).unwrap().unwrap());
   let Claim::Granted(lease)=g.claim_background(&proof,"capability-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
   let ipc=ipc.clone();let pk=pk.clone();let peer_ref=&peer;
   std::thread::scope(|threads|{
    let receiver=threads.spawn(move||{let start=Instant::now();loop{for e in fs::read_dir(&ipc).unwrap().flatten(){let p=e.path();if !p.file_name().unwrap().to_str().unwrap().starts_with("request-"){continue}
      let raw=fs::read(&p).unwrap();let Ok(grant)=serde_json::from_slice::<wire::SignedGrant>(&raw)else{continue};if grant.grant.request_id!=format!("auto-native-cap-{i}"){continue}
      assert!(grant.verify(&pk));assert_eq!(grant.grant.action,expected);
      let receipt=wire::Receipt::for_grant(&grant.grant,wire::Status::Completed,"OK",json!({"operation_verified":true})).unwrap();let signed=wire::SignedReceipt::sign(receipt,peer_ref).unwrap();
      let out=ipc.join(format!("response-{}.json",wire::hash(&raw)));let tmp=ipc.join(".test-cap-response");let mut f=create_file(&tmp).unwrap();f.write_all(&serde_json::to_vec(&signed).unwrap()).unwrap();f.sync_all().unwrap();drop(f);fs::rename(tmp,out).unwrap();return;
    }assert!(start.elapsed()<Duration::from_secs(5));std::thread::sleep(Duration::from_millis(20));}});
    let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&o,prep).unwrap();receiver.join().unwrap();let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd,now().unwrap()).unwrap());assert_eq!(d.verified_publication(&proof,&mut q,&g).unwrap().receipt(),&receipt);
    assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
   });
  }
  let denied=CapabilityRequest{schema_version:1,id:"auto-native-cap-denied".into(),provider:"chatgpt".into(),root_alias:"fixture-root".into(),policy_sha256:cap.digest().into(),capability_id:"project-read".into(),issued_at:now().unwrap(),expires_at:now().unwrap()+120,action:CapabilityAction::NativeRead{relative:"unapproved/private.txt".into(),start_line:1,line_count:1}};
  let req=json!({"id":denied.id,"action":"run_capability","capability_json":serde_json::to_string(&denied).unwrap(),"device_requirement":"background"});
  let env=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",None,Some(registry.digest()),&req,Operation::Submit).unwrap();let _=ingress.submit_parity(Some(&registry),&env).unwrap();
  assert!(!ingress.admit_native_capability(&registry,&cap,&mut q).unwrap());assert!(q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&denied.id).is_err());
  assert_eq!(g.state(&denied.id).unwrap(),None);
 }
 #[test]fn two_generation_chain_routes_old_terminal_receipts_and_fences_ids(){
  use crate::{https_ingress::{self,Operation},generation_chain::{ArchiveChainManifest,ArchiveLink,RetainedGenerationChain},production_controller::{ScopeGenerationPreview,ScopeGenerationManifest,WorkerPaths},production_review::{ApprovalReadSnapshot,RetiredIdentities},production_receipts::ProductionReceiptJournal};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_profile)=prepare();let project=t.0.join("project");
  let rp=|p:&Path|ReviewedPath{path:p.into(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("generation-chain-fixture",&[rp(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:rp(Path::new("/usr/bin/git"))}]).unwrap();let pd=profile.digest().unwrap();
  let roots=t.0.join("archive-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[pd]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("chain-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");drop(ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap());
  let recipe=t.0.join("chain-git.json");write(&recipe,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":pd,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));let digest=OwnerRecipe::load_private(&recipe).unwrap().digest().to_owned();
  let rule=json!({"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":digest,"recipe_file":recipe,"root_alias":"fixture-root","profile_digest":pd,"standing":true});
  let n=now().unwrap();let reg=|idx:u64|{let path=t.0.join(format!("chain-registry-{idx}.json"));write(&path,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600-idx*30,"rules":[rule]}));RegisteredRegistry::load(&path,&routes,&policy).unwrap()};
  let regs=[reg(0),reg(1),reg(2)];
  let queues=[t.0.join("rust-prod-review-chain-base"),t.0.join("rust-prod-review-generation-chain-one"),t.0.join("rust-prod-review-generation-chain-two")];
  let ingresses=[t.0.join("rust-https-ingress-chain-base"),t.0.join("rust-https-ingress-generation-chain-one"),t.0.join("rust-https-ingress-generation-chain-two")];
  let jroot=t.0.join("rust-prod-receipts-chain");fs::DirBuilder::new().mode(0o700).create(&jroot).unwrap();let mut j=ProductionReceiptJournal::create(&jroot,&routes).unwrap();
  let hpath=t.0.join("rust-stage-history-rehearsal-prod-fixture/history-rehearsal.sqlite");let history=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();
  let paths=WorkerPaths{review:queues[0].clone(),dispatcher:t.0.join("rust-prod-dispatch-fixture"),gate:t.0.join("rust-global-admission-production-fixture"),receipts:jroot};
  let(mut ingress,client,mut setup)=https_ingress::test_registered_only_setup(&ingresses[0],&routes,&policy,&regs[0],&profiles,Protocol::Chatgpt);
  let mut prior_ids=RetiredIdentities::default();let mut archived=Vec::new();let mut links=Vec::new();
  let mut q=ApprovalQueue::create(&queues[0],&routes,&policy).unwrap();
  for index in 0..2{
   let req=json!({"id":format!("auto-chain-job-{index}"),"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":digest,"device_requirement":"background"});
   let env=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",Some(&pd),Some(regs[index].digest()),&req,Operation::Submit).unwrap();
   let v=ingress.submit_parity(Some(&regs[index]),&env).unwrap();assert!(ingress.admit_any(Some(&regs[index]),None,&mut q).unwrap());let proof=q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&v.request().id).unwrap();
   let runner=ProfileRunner::open(&runner_root,proof.doc_id(),&pd).unwrap();let prep=d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&regs[index],runner).unwrap();
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let o=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&regs[index]),&proof).unwrap().unwrap());j.mark_https_origin(&proof,&o).unwrap();
   let Claim::Granted(lease)=g.claim_background(&proof,"chain-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
   let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&o,prep).unwrap();
   let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd,now().unwrap()).unwrap());assert!(j.direct_only(&proof).unwrap());archived.push((req,rd));
   drop(q);
   ApprovalQueue::create_generation_candidate(&queues[index+1],&routes,&policy).unwrap();
   let snapshot=ApprovalReadSnapshot::open(&queues[index],&routes,&policy).unwrap();let (retained,mut layer_ids)=snapshot.retained_identity_set().unwrap();
   let(inbox,old_ids)=ingress.retained_generation_inventory().unwrap();layer_ids.request_ids.extend(old_ids);
   let preview=ScopeGenerationPreview{schema_version:1,prior_policy_digest:policy.digest().into(),candidate_policy_digest:policy.digest().into(),prior_registry_digest:regs[index].digest().into(),candidate_registry_digest:regs[index+1].digest().into(),new_root_digest:"a".repeat(64),prior_queue_identity_digest:retained.identity_digest,prior_queue_inventory_digest:retained.inventory_digest,expired_approvals:0,reserved_approvals:1,verified_terminal:1,verified_abandoned:0,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_digest:history.sha256.clone(),owner_review_and_drain_required:true};
   let next_snapshot=ApprovalReadSnapshot::open(&queues[index+1],&routes,&policy).unwrap();
   let manifest=ScopeGenerationManifest{schema_version:1,preview_digest:sha(&serde_json::to_vec(&preview).unwrap()),preview,prior_review_root:queues[index].clone(),active_review_root:queues[index+1].clone(),active_queue_identity_digest:next_snapshot.generation_identity_digest().unwrap(),prior_inbox_inventory_digest:inbox,retired_id_count:layer_ids.request_ids.len()};
   let stage=t.0.join(format!("chain-stage-{index}"));fs::DirBuilder::new().mode(0o700).create(&stage).unwrap();let manifest_path=stage.join("generation-manifest.json");let raw=serde_json::to_vec(&manifest).unwrap();create_file(&manifest_path).unwrap().write_all(&raw).unwrap();let msha=sha(&raw);
   let(next,next_setup)=https_ingress::test_chain_rebind(&ingress,&ingresses[index+1],&routes,&policy,&regs[index+1],&msha,&stage);
   links.push(ArchiveLink{manifest_path,manifest_sha256:msha,prior_policy_path:roots.clone(),prior_ingress_root:ingresses[index].clone(),active_ingress_root:ingresses[index+1].clone()});
   prior_ids.request_ids.extend(layer_ids.request_ids);prior_ids.grant_ids.extend(layer_ids.grant_ids);
   q=ApprovalQueue::open_generation(&queues[index+1],&routes,&policy,prior_ids.clone(),&regs[index+1]).unwrap();ingress=next;setup=next_setup;
  }
  drop(q);drop(j);drop(d);drop(g);
  let chain_path=t.0.join("archive-chain.json");let manifest=ArchiveChainManifest{schema_version:1,route_digest:routes.route_digest().into(),epoch:scope.epoch.clone(),history_sha256:history.sha256.clone(),links};
  let raw=serde_json::to_vec(&manifest).unwrap();create_file(&chain_path).unwrap().write_all(&raw).unwrap();
  let chain=RetainedGenerationChain::load(&chain_path,&sha(&raw),&paths,&routes,&scope,&history,&policy,&ingresses[2],&queues[2]).unwrap();
  assert_eq!(chain.retired_request_count(),2);let mut active=ApprovalQueue::open_generation(&queues[2],&routes,&policy,chain.retired_identities(),&regs[2]).unwrap();
  for(req,rd) in &archived{
   let status=https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",Some(&pd),Some(regs[2].digest()),&req,Operation::Status).unwrap();
   let v=ingress.authenticate_parity(Some(&regs[2]),Operation::Status,&status).unwrap();let result=chain.retained_status(&paths,&routes,&scope,&history,&ingress,&v).unwrap().unwrap();
   assert_eq!(result["status"],"completed");assert_eq!(result["receipt_digest"],*rd);assert!(!active.approve_registered_standing(&regs[2],v.request()).unwrap());
  }
  let mut journal=ProductionReceiptJournal::reopen(&paths.receipts,&routes).unwrap();
  let r=crate::protocol::extended::parse_review_transport_request(Protocol::Chatgpt,&archived[0].0.to_string()).unwrap();journal.mark_docs_candidate(&r).unwrap();let pending=chain.historical_delivery(&paths,&routes,&scope,&history,&journal).unwrap();assert_eq!(pending.len(),1);assert_eq!(pending[0].receipt_digest(),archived[0].1);journal.record_verified(&pending[0]).unwrap();assert_eq!(journal.pending_count(Protocol::Chatgpt).unwrap(),1);drop(journal);
  assert!(RetainedGenerationChain::load(&chain_path,&"0".repeat(64),&paths,&routes,&scope,&history,&policy,&ingresses[2],&queues[2]).is_err());
 }
 #[test]fn native_registered_selectors_signed_transport_and_gate(){
  use crate::{production_native_fs::{NativeFsIssuer,wire},https_ingress::{self,Operation}};
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_profile)=prepare();
  let project=t.0.join("project");let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("native-selector-fixture",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}]).unwrap();let pd=profile.digest().unwrap();
  let roots=t.0.join("native-selector-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[pd]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("native-selector-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");drop(ProfileRunner::create(&runner_root,routes.doc_for(Protocol::Chatgpt),profile).unwrap());
  let mk=||Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let ik=mk();let rk=mk();
  let ikey=Ed25519KeyPair::from_pkcs8(ik.as_ref()).unwrap();let peer=Ed25519KeyPair::from_pkcs8(rk.as_ref()).unwrap();
  let key=t.0.join("selector-issuer.key");create_file(&key).unwrap().write_all(ik.as_ref()).unwrap();
  let ipc=t.0.join("native-selector-ipc");let journal=t.0.join("native-selector-journal");for p in [&ipc,&journal]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
  let pin=|p:&Path|{let m=fs::symlink_metadata(p).unwrap();json!({"physical":p,"dev":m.dev(),"ino":m.ino(),"uid":m.uid()})};
  let pk=wire::hex(ikey.public_key().as_ref());let rp=wire::hex(peer.public_key().as_ref());let n=now().unwrap();
  let file=t.0.join("selector-native-policy.json");write(&file,&json!({"schema_version":1,"issuer_public_key":pk,"receipt_public_key":rp,"route_digest":routes.route_digest(),"bridge_root_policy_digest":policy.digest(),"expires_at":n+600,"journal":pin(&journal),"ipc":pin(&ipc),"rules":[{"alias":"fixture-root","pin":pin(&project),"providers":["chatgpt"],"operations":["native_read","native_list","native_create_new"]}]}));
  let native_sha=sha(&fs::read(&file).unwrap());let issuer=NativeFsIssuer::load(&file,&native_sha,&key).unwrap();
  let make=|id:&str,recipe:serde_json::Value|{let path=t.0.join(format!("{id}.json"));write(&path,&recipe);let digest=OwnerRecipe::load_private(&path).unwrap().digest().to_owned();
   json!({"provider":"chatgpt","recipe_id":id,"recipe_digest":digest,"recipe_file":path,"root_alias":"fixture-root","profile_digest":pd,"standing":true})};
  let git=make("registered-git-version",json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":pd,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let create=wire::Action::NativeCreateNew{relative:"fresh-fixture.txt".into(),text:"synthetic fixture".into(),content_sha256:wire::hash(b"synthetic fixture")};
  let actions=[("native-fs-read-fixture",wire::Action::NativeRead{relative:"demo.txt".into(),start_line:1,line_count:1}),("native-fs-list-fixture",wire::Action::NativeList{relative:"".into()}),("native-fs-create-fixture",create)];
  let mut rules=vec![git.clone()];for (id,a) in &actions{rules.push(make(id,json!({"schema_version":3,"recipe_id":id,"profile_digest":pd,"tool":"native-fs","argv":[],"cwd":".","timeout_seconds":10,"native_fs":{"native_policy_sha256":native_sha,"action":a}})));}
  let reg=|path:&Path,rules:Vec<serde_json::Value>|{write(path,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":rules}));RegisteredRegistry::load(path,&routes,&policy).unwrap()};
  let prior=reg(&t.0.join("native-selector-prior.json"),vec![git]);let candidate=reg(&t.0.join("native-selector-candidate.json"),rules.clone());
  let(old,client,_)=https_ingress::test_registered_only_setup(&t.0.join("rust-https-ingress-native-prior"),&routes,&policy,&prior,&profiles,Protocol::Chatgpt);
  let(ingress,setup)=https_ingress::test_native_selector_scope(&t.0.join("rust-https-ingress-native-next"),&old,&routes,&policy,&prior,&candidate,&profiles,&issuer);
  let qroot=t.0.join("rust-prod-review-native-selector");let mut q=ApprovalQueue::create(&qroot,&routes,&policy).unwrap();
  let jr=t.0.join("rust-prod-receipts-native-direct-ack");fs::DirBuilder::new().mode(0o700).create(&jr).unwrap();let journal=crate::production_receipts::ProductionReceiptJournal::create(&jr,&routes).unwrap();
  for (index,(id,expected)) in actions.iter().enumerate(){
   let req=json!({"id":format!("auto-native-selector-{index}"),"action":"run_registered","recipe_id":id,"recipe_digest":rules[index+1]["recipe_digest"],"device_requirement":"background"});
   let sign=|r:&serde_json::Value|https_ingress::sign_parity(&setup,&client,"chatgpt","fixture-root",Some(&pd),Some(candidate.digest()),r,Operation::Submit);
   let mut tampered=req.clone();tampered["text"]="unreviewed".into();assert!(sign(&tampered).is_err());
   let mut tampered=req.clone();tampered["recipe_digest"]="0".repeat(64).into();assert!(sign(&tampered).is_err());
   let env=sign(&req).unwrap();let validated=ingress.submit_parity(Some(&candidate),&env).unwrap();
   assert!(ingress.admit_any(Some(&candidate),None,&mut q).unwrap());
   let proof=q.lookup(Protocol::Chatgpt,routes.doc_for(Protocol::Chatgpt),&validated.request().id).unwrap();
   let runner=ProfileRunner::open(&runner_root,proof.doc_id(),&pd).unwrap();
   let prep=d.prepare_registered_native_fs_inner(&mut q,&proof,&scope,&policy,&candidate,runner,&issuer).unwrap();
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
   assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let o=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&candidate),&proof).unwrap().unwrap());
   let Claim::Granted(lease)=g.claim_background(&proof,"native-selector-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
   let ipc=ipc.clone();let pk=pk.clone();let expected=expected.clone();let peer_ref=&peer;
   std::thread::scope(|threads|{
    let receiver=threads.spawn(move||{let start=Instant::now();loop{for e in fs::read_dir(&ipc).unwrap().flatten(){
      let p=e.path();let name=p.file_name().unwrap().to_str().unwrap();if !name.starts_with("request-"){continue}
      let raw=fs::read(&p).unwrap();let Ok(grant)=serde_json::from_slice::<wire::SignedGrant>(&raw)else{continue};
      if grant.grant.request_id!=format!("auto-native-selector-{index}"){continue}
      assert!(grant.verify(&pk));assert_eq!(grant.grant.action,expected);
      let receipt=wire::Receipt::for_grant(&grant.grant,wire::Status::Completed,"OK",json!({"operation_verified":true})).unwrap();let signed=wire::SignedReceipt::sign(receipt,peer_ref).unwrap();
      let out=ipc.join(format!("response-{}.json",wire::hash(&raw)));let tmp=ipc.join(".test-native-selector-response");let mut f=create_file(&tmp).unwrap();f.write_all(&serde_json::to_vec(&signed).unwrap()).unwrap();f.sync_all().unwrap();drop(f);fs::rename(tmp,out).unwrap();return;
    }assert!(start.elapsed()<Duration::from_secs(5));std::thread::sleep(Duration::from_millis(20));}});
    let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&o,prep).unwrap();receiver.join().unwrap();
    let rd=sha(&serde_json::to_vec(&receipt).unwrap());
    assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
    let verified=d.verified_publication(&proof,&mut q,&g).unwrap();assert_eq!(verified.receipt(),&receipt);
    assert!(!d.acknowledge_native_delivery(&verified,&journal,&issuer,None).unwrap());assert!(ingress.verified_direct_delivery(&verified).unwrap().is_none());
    let state=json!({"status":receipt.status,"id":proof.request().id,"fingerprint":proof.request().fingerprint,"receipt_digest":rd,"receipt":receipt,"scope_binding":validated.binding()});
    let signed=https_ingress::signed_parity_result(&ingress.server_key().unwrap(),&state).unwrap();let response=serde_json::to_vec(&signed).unwrap();
    let ack=https_ingress::sign_verified_delivery_ack(&setup,&client,&env,&response).unwrap();let status=ingress.authenticate_parity(Some(&candidate),Operation::Status,&ack.envelope).unwrap();let client_pin=wire::hex(client.public_key().as_ref());
    let mut wrong=ack.clone();wrong.delivery_ack.body.receipt_digest="0".repeat(64);assert!(ingress.record_client_delivery(&status,&wrong,&state,&client_pin).is_err());
    let mut early=state.clone();early["status"]="hold".into();assert!(ingress.record_client_delivery(&status,&ack,&early,&client_pin).is_err());
    assert!(ingress.verified_direct_delivery(&verified).unwrap().is_none());ingress.record_client_delivery(&status,&ack,&state,&client_pin).unwrap();ingress.record_client_delivery(&status,&ack,&state,&client_pin).unwrap();
    let delivery=ingress.verified_direct_delivery(&verified).unwrap().unwrap();assert!(d.acknowledge_native_delivery(&verified,&journal,&issuer,Some(&delivery)).unwrap());
    assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
   })
  }
 }
 #[test]fn native_fs_signed_shared_gate_exact_receipt_and_no_replay(){
  use crate::production_native_fs::{NativeFsIssuer,wire};
  use ring::{rand::SystemRandom,signature::{Ed25519KeyPair,KeyPair}};
  let(t,routes,scope,policy,mut q,mut d,mut g,_profile)=prepare();
  let mk=||Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();let ik=mk();let rk=mk();
  let issuer=Ed25519KeyPair::from_pkcs8(ik.as_ref()).unwrap();let peer=Ed25519KeyPair::from_pkcs8(rk.as_ref()).unwrap();
  let key=t.0.join("issuer.key");create_file(&key).unwrap().write_all(ik.as_ref()).unwrap();
  let ipc=t.0.join("native-ipc");let journal=t.0.join("native-journal");for x in [&ipc,&journal]{fs::DirBuilder::new().mode(0o700).create(x).unwrap();}
  let pin=|p:&Path|{let m=fs::symlink_metadata(p).unwrap();json!({"physical":p,"dev":m.dev(),"ino":m.ino(),"uid":m.uid()})};
  let pk=wire::hex(issuer.public_key().as_ref());let rp=wire::hex(peer.public_key().as_ref());
  let native=t.0.join("native-policy.json");write(&native,&json!({"schema_version":1,"issuer_public_key":pk,"receipt_public_key":rp,"route_digest":routes.route_digest(),"bridge_root_policy_digest":policy.digest(),"expires_at":now().unwrap()+120,"journal":pin(&journal),"ipc":pin(&ipc),"rules":[{"alias":"fixture-root","pin":pin(&t.0.join("project")),"providers":["chatgpt"],"operations":["native_read"]}]}));
  let native_sha=sha(&fs::read(&native).unwrap());let issuer=NativeFsIssuer::load(&native,&native_sha,&key).unwrap();
  let proof=approve(&t.0,&mut q,Protocol::Chatgpt,"native-fs-shared-read",json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}),None);
  d.prepare_local(&mut q,&proof,&scope,None).unwrap();assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  let prep=d.preflight_native_fs(&mut q,&proof,&issuer).unwrap();let o=observation(&routes,&proof);
  assert_eq!(fs::read_dir(&ipc).unwrap().count(),0);assert!(d.native_fs_record(&proof.request().id).unwrap().is_none());
  let ipc2=ipc.clone();let task=std::thread::spawn(move||{
   let start=Instant::now();loop{
    for e in fs::read_dir(&ipc2).unwrap().flatten(){let p=e.path();let n=p.file_name().unwrap().to_str().unwrap().to_owned();if !n.starts_with("request-"){continue}let raw=fs::read(&p).unwrap();if let Ok(grant)=serde_json::from_slice::<wire::SignedGrant>(&raw){
     assert!(grant.verify(&pk));assert_eq!(grant.grant.action,wire::Action::NativeRead{relative:"demo.txt".into(),start_line:1,line_count:1});
     let receipt=wire::Receipt::for_grant(&grant.grant,wire::Status::Completed,"OK",json!({"content":"first line"})).unwrap();
     let signed=wire::SignedReceipt::sign(receipt,&peer).unwrap();
     let out=ipc2.join(format!("response-{}.json",wire::hash(&raw)));let path=ipc2.join(".test-response.tmp");let mut f=create_file(&path).unwrap();f.write_all(&serde_json::to_vec(&signed).unwrap()).unwrap();f.sync_all().unwrap();drop(f);fs::rename(path,out).unwrap();return;
    }}assert!(start.elapsed()<Duration::from_secs(5));std::thread::sleep(Duration::from_millis(20))
   }
  });
  let Claim::Granted(lease)=g.claim_background(&proof,"native-shared-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
  let receipt=d.dispatch_fixture(&mut q,&proof,&mut g,&lease,&o,prep).unwrap();task.join().unwrap();
  let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["native_result"]["content"],"first line");
  assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());
  assert!(g.verify_native_fs_recovery_permit(&proof,&d.dispatch_root_digest().unwrap()).unwrap());
  assert!(g.reconcile_production_receipt(&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
  let verified=d.verified_publication(&proof,&mut q,&g).unwrap();assert_eq!(verified.receipt(),&receipt);
  let jr=t.0.join("rust-prod-receipts-native-ack");fs::DirBuilder::new().mode(0o700).create(&jr).unwrap();let mut journal=crate::production_receipts::ProductionReceiptJournal::create(&jr,&routes).unwrap();
  assert!(!d.acknowledge_native_confirmed(&verified,&journal,&issuer).unwrap());assert_eq!(fs::read_dir(&ipc).unwrap().count(),2);
  journal.record_verified(&verified).unwrap();assert!(!d.acknowledge_native_confirmed(&verified,&journal,&issuer).unwrap());
  crate::production_receipts::tests::confirm_native_ack_fixture(&mut journal,&routes,Protocol::Chatgpt);
  assert!(journal.is_confirmed(verified.document_id(),&proof.request().id,verified.receipt_digest()).unwrap());
  assert!(d.acknowledge_native_confirmed(&verified,&journal,&issuer).unwrap());
  let ack=fs::read_dir(&ipc).unwrap().flatten().find(|p|p.file_name().to_str().unwrap().starts_with("ack-")).unwrap().path();let raw=fs::read(&ack).unwrap();let signed:wire::SignedAck=serde_json::from_slice(&raw).unwrap();assert_eq!(signed.ack.verified_publication_digest,rd);
  assert!(d.acknowledge_native_confirmed(&verified,&journal,&issuer).unwrap());assert_eq!(fs::read(&ack).unwrap(),raw);
  assert_eq!(fs::read_dir(&ipc).unwrap().count(),3);
  assert!(d.preflight_native_fs(&mut q,&proof,&issuer).is_err());
  // Altered terminal projection may never be accepted by receipt verifier.
  let mut wrong=receipt.clone();wrong.result["native_result"]["content"]="changed".into();
  d.conn.execute("UPDATE grants SET receipt=?1 WHERE id=?2",params![serde_json::to_string(&wrong).unwrap(),proof.request().id]).unwrap();
  assert!(d.verified_publication(&proof,&mut q,&g).is_err());
 }
 #[test]fn registered_receipt_full_isolated_global_path_both_providers(){
  let(t,routes,scope,_policy,_queue,mut d,mut g,_profile)=prepare();
  for p in [Protocol::Chatgpt,Protocol::Gemini]{
   let provider=code(p);let git=Path::new("/usr/bin/git");
   let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
   let profile=RuntimeProfile::review_local("registered-real-git",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
   let runner_path=t.0.join(format!("rust-runtime-registered-{provider}"));
   let runner=ProfileRunner::create(&runner_path,routes.doc_for(p),profile).unwrap();
   let digest=runner.profile_digest().to_owned();
   let root_file=t.0.join(format!("registered-roots-{provider}.json"));
   write(&root_file,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":runner.workspace(),"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
   let policy=RootPolicy::load_private(&root_file).unwrap();
   let mut q=ApprovalQueue::create(&t.0.join(format!("rust-prod-review-registered-{provider}")),&routes,&policy).unwrap();
   let recipe_file=t.0.join(format!("registered-owner-recipe-{provider}.json"));
   write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
   let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();
   let proof=approve(&t.0,&mut q,p,&format!("registered-real-{provider}"),json!({"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"}),Some(&digest));
   assert!(matches!(d.prepare_local(&mut q,&proof,&scope,None),Err(Error::Unsupported)));
   let prep=d.prepare_registered_fixture(&mut q,&proof,&scope,&policy,recipe,runner).unwrap();
   drop(prep); // local approval and preparation remain exactly reusable, not executable yet.
   let runner=ProfileRunner::open(&runner_path,routes.doc_for(p),&digest).unwrap();
   let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();
   let prep=d.prepare_registered_fixture(&mut q,&proof,&scope,&policy,recipe,runner).unwrap();
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
   assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let obs=observation(&routes,&proof);
   let Claim::Granted(lease)=g.claim_background(&proof,"registered-fixture-worker",now().unwrap(),120).unwrap()else{panic!("claim")};
   let receipt=d.dispatch_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap();
   assert_eq!(receipt.status,"completed");assert!(receipt.result["stdout"].as_str().unwrap().starts_with("git version"));
   assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
   let rd=sha(&serde_json::to_vec(&receipt).unwrap());
   assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());
   // Receipt-only recovery remains possible if the owner revokes the recipe.
   fs::remove_file(&recipe_file).unwrap();
   assert!(g.reconcile_production_receipt(&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
   let verified=d.verified_publication(&proof,&mut q,&g).unwrap();
   assert_eq!(verified.receipt(),&receipt);
   let journal_root=t.0.join(format!("rust-prod-receipts-registered-{provider}"));
   fs::DirBuilder::new().mode(0o700).create(&journal_root).unwrap();
   let mut journal=crate::production_receipts::ProductionReceiptJournal::create(&journal_root,&routes).unwrap();
   journal.record_verified(&verified).unwrap();journal.record_verified(&verified).unwrap();
   assert_eq!(journal.pending_count(p).unwrap(),1);
   assert!(!journal.is_confirmed(proof.doc_id(),&proof.request().id,&rd).unwrap());
   let route=Route::new(Some(CHAT),Some(GEM),proof.doc_id(),p).unwrap();
   let terminal=crate::legacy_docs_compat::bind_local_terminal(&route,proof.request(),verified.receipt()).unwrap();
   let displayed=crate::legacy_docs_compat::local_display(&route,&terminal).unwrap().to_string();
   assert!(displayed.contains(&recipe_digest)&&displayed.contains(&proof.request().fingerprint));
   assert!(q.lookup(p,proof.doc_id(),&proof.request().id).is_err());
  }
 }
 #[test]fn production_registered_registry_exact_root_migration_recovery_and_one_use(){
  let(t,routes,scope,_old_policy,_old_queue,mut d,mut g,_old_profile)=prepare();
  // Simulate the existing pre-registered production dispatcher schema.
  d.conn.execute_batch("DROP TABLE registered_bindings;").unwrap();
  let git=Path::new("/usr/bin/git");
  let project=t.0.join("project");let cwd=project.join("trial");
  assert!(std::process::Command::new(git).env_clear().args(["init","--quiet"]).current_dir(&cwd).status().unwrap().success());
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("registered-production-git",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(git)}]).unwrap();
  let digest=profile.digest().unwrap();
  let root_file=t.0.join("registered-production-roots.json");
  write(&root_file,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
  let policy=RootPolicy::load_private(&root_file).unwrap();
  std::os::unix::fs::symlink(&cwd,project.join("redirect")).unwrap();
  assert!(policy.recipe_production_cwd("fixture-root",&digest,"redirect").is_err());
  assert!(policy.recipe_production_cwd("fixture-root",&digest,"../project").is_err());
  std::fs::remove_file(project.join("redirect")).unwrap();
  let mut q=ApprovalQueue::create(&t.0.join("rust-prod-review-registered-production"),&routes,&policy).unwrap();
  for p in [Protocol::Chatgpt,Protocol::Gemini]{
   let provider=code(p);let runner_path=t.0.join(format!("rust-runtime-prod-recipe-{provider}"));
   let runner=ProfileRunner::create(&runner_path,routes.doc_for(p),profile.clone()).unwrap();
   assert_ne!(runner.workspace(),project);
   let recipe_file=t.0.join(format!("production-owner-recipe-{provider}.json"));
   write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-root","profile_digest":digest,"tool":"git","argv":["rev-parse","--show-toplevel"],"cwd":"trial","timeout_seconds":5}));
   let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();
   let registry_file=t.0.join(format!("production-owner-registry-{provider}.json"));
   let n=now().unwrap();
   write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":provider,"recipe_id":"registered-git-root","recipe_digest":recipe_digest,"recipe_file":recipe_file,"root_alias":"fixture-root","profile_digest":digest,"standing":true}]}));
   let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
   let parse=|id:&str,dig:&str,provider:Protocol|extended::parse_review_transport_request(provider,&json!({"id":id,"action":"run_registered","recipe_id":"registered-git-root","recipe_digest":dig,"device_requirement":"background"}).to_string()).unwrap();
   let other=if p==Protocol::Chatgpt{Protocol::Gemini}else{Protocol::Chatgpt};
   assert!(!q.approve_registered_standing(&registry,&parse("auto-registered-wrong-provider",&recipe_digest,other)).unwrap());
   assert!(!q.approve_registered_standing(&registry,&parse("auto-registered-wrong-digest",&"f".repeat(64),p)).unwrap());
   let r=parse(&format!("auto-registered-production-{provider}"),&recipe_digest,p);
   assert!(q.approve_registered_standing(&registry,&r).unwrap());
   assert!(!q.approve_registered_standing(&registry,&r).unwrap());
   let proof=q.lookup(p,routes.doc_for(p),&r.id).unwrap();
   assert_eq!(proof.registered_registry_digest(),Some(registry.digest()));
   assert!(d.prepare_local(&mut q,&proof,&scope,None).is_err());
   let mut prep=d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&registry,runner).unwrap();
   // Simulate >5s remote latency without sleeping; fresh remote observation
   // and independent local revalidation still required before permit.
   prep.prepared_at=Instant::now()-AGE-Duration::from_secs(1);
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
   assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let obs=observation(&routes,&proof);
   let Claim::Granted(lease)=g.claim_background(&proof,"registered-production-test",now().unwrap(),120).unwrap()else{panic!("claim")};
   // Only the test-only mock observation dispatcher; genuine live interlock
   // and authenticated route checks are still required in production.
   let receipt=d.dispatch_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap();
   assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["stdout"].as_str().unwrap().trim(),cwd.to_str().unwrap());
   assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
   let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());
   fs::remove_file(&registry_file).unwrap();fs::remove_file(&recipe_file).unwrap();
   assert!(registry.recipe_for_proof(&proof,&routes,&policy).is_err());
   assert!(g.reconcile_production_receipt(&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
   assert_eq!(d.verified_publication(&proof,&mut q,&g).unwrap().receipt(),&receipt);
   assert!(d.release_drained().unwrap());assert!(g.release_drained(now().unwrap()).unwrap());
   assert!(d.registered_records_present().unwrap());assert!(q.registered_records_present().unwrap());assert!(g.registered_records_present().unwrap());
  }
 }
 #[test]fn encrypted_registered_only_exact_dispatch_and_negative_actions(){
  use crate::https_ingress::{self,Operation,RemoteState};
  use crate::https_ingress_crypto::{ClientPending,ServerHello,EncryptedMessage,SecureOperation};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_old_profile)=prepare();
  let p=Protocol::Chatgpt;let project=t.0.join("project");
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("https-registered-git",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}]).unwrap();
  let digest=profile.digest().unwrap();
  let roots=t.0.join("https-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("https-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");let runner=ProfileRunner::create(&runner_root,routes.doc_for(p),profile).unwrap();
  let recipe_file=t.0.join("https-owner-recipe.json");write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();let registry_file=profiles.join("registered-recipes.json");let n=now().unwrap();
  write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"recipe_file":recipe_file,"root_alias":"fixture-root","profile_digest":digest,"standing":true}]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
  let (ingress,key,setup)=https_ingress::test_registered_only_setup(&t.0.join("rust-https-ingress-restricted"),&routes,&policy,&registry,&profiles,p);
  assert!(ingress.registered_only_mode().unwrap());assert_eq!(setup,ingress.registered_only_public_setup().unwrap());assert_eq!(setup["scope"]["registered_only"]["registry_digest"],registry.digest());
  let routes_file=t.0.join("restricted-routes.json");write(&routes_file,&json!({"schema_version":1,"mode":"owner_local_only","chat_doc":routes.doc_for(Protocol::Chatgpt),"gemini_doc":routes.doc_for(Protocol::Gemini)}));
  let renewal=https_ingress::test_enable_registered_renewal(&ingress,&routes_file,&roots);
  assert_eq!(renewal["transport_mode"],"registered-only");assert!(renewal["lease_expires_at"].as_u64().unwrap()>registry.https_expiry());
  assert_eq!(renewal["transport_scope_digest"],setup["transport_scope_digest"]);
  let setup=https_ingress::bind_transport_renewal(&setup,&renewal["transport_renewal"]).unwrap();
  let qroot=t.0.join("rust-prod-review-restricted");drop(ApprovalQueue::create(&qroot,&routes,&policy).unwrap());
  let journal_root=t.0.join("rust-prod-receipts-restricted");fs::DirBuilder::new().mode(0o700).create(&journal_root).unwrap();drop(crate::production_receipts::ProductionReceiptJournal::create(&journal_root,&routes).unwrap());
  let droot=t.0.join("rust-prod-dispatch-fixture");let groot=t.0.join("rust-global-admission-production-fixture");
  let hpath=t.0.join("rust-stage-history-rehearsal-prod-fixture/history-rehearsal.sqlite");let history=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();
  let paths=crate::production_controller::WorkerPaths{review:qroot.clone(),dispatcher:droot.clone(),gate:groot.clone(),receipts:journal_root.clone()};
  drop(d);drop(g);
  let mut service=crate::https_ingress_service::IngressService::new(ingress.clone(),routes.clone(),policy.clone(),paths,scope.clone(),history.clone(),registry_file.clone()).unwrap();
  let public=service.public_key();
  use std::{net::{TcpListener,TcpStream},io::{Read,Write},sync::{Arc,atomic::{AtomicBool,Ordering as AOrdering}}};
  use ring::signature::KeyPair as _;
  let listener=TcpListener::bind("127.0.0.1:0").unwrap();let addr=listener.local_addr().unwrap();let stop=Arc::new(AtomicBool::new(false));let thread_stop=stop.clone();
  struct Stop(Arc<AtomicBool>);impl Drop for Stop{fn drop(&mut self){self.0.store(true,AOrdering::Release);}}
  let _stop=Stop(stop.clone());let server=std::thread::spawn(move||crate::https_ingress_wire::serve(listener,&thread_stop,|m,p,b|service.handle(m,p,b)).unwrap());
  let calls=AtomicUsize::new(0);
  let post=|route:&str,raw:&[u8]|{
   let call=calls.fetch_add(1,Ordering::Relaxed);if call>=15{std::thread::sleep(Duration::from_millis(520));}
   let mut sock=TcpStream::connect(addr).unwrap();sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
   write!(sock,"POST {route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",raw.len()).unwrap();sock.write_all(raw).unwrap();
   let mut value=vec![];sock.read_to_end(&mut value).unwrap();let i=value.windows(4).position(|w|w==b"\r\n\r\n").unwrap();let head=std::str::from_utf8(&value[..i]).unwrap();(head.split_ascii_whitespace().nth(1).unwrap().parse::<u16>().unwrap(),value[i+4..].to_vec())
  };
  let exchange=|e:&https_ingress::Envelope,op:SecureOperation|{
   let(hello,pending)=ClientPending::begin("chatgpt",op,&key,now().unwrap()).unwrap();
   let(code,raw)=post("/v2/hello",&serde_json::to_vec(&hello).unwrap());assert_eq!(code,200);
   let session=pending.finish(&ServerHello::parse(&raw).unwrap(),&public,now().unwrap()).unwrap();
   let(message,opener)=session.seal(&serde_json::to_vec(e).unwrap(),now().unwrap()).unwrap();
   let route=if op==SecureOperation::Submit{"/v2/submit"}else{"/v2/status"};
   let(code,reply)=post(route,&serde_json::to_vec(&message).unwrap());
   if code==403{return(code,None)}
   let plaintext=opener.open(&EncryptedMessage::parse_response(&reply).unwrap()).unwrap();
   (code,Some(https_ingress::verify_parity_response(&public,&e.payload_json,&plaintext).unwrap()))
  };
  // Deliberately bypass client-side rule checks and sign valid envelopes
  // using the enrolled client key. Server must reject every nonregistered
  // operation even with correct encrypted handshake and signature.
  let denied=vec![
   (json!({"id":"auto-restricted-read","action":"read_file","path":"demo.txt","start_line":1,"line_count":1,"device_requirement":"background"}),None),
   (json!({"id":"auto-restricted-list","action":"list_files","path":"trial","device_requirement":"background"}),None),
   (json!({"id":"auto-restricted-run","action":"run","script":"fixture-tool","cwd":"trial","timeout_seconds":5,"device_requirement":"background"}),Some(digest.as_str())),
   (json!({"id":"auto-restricted-native","action":"run_rust","artifact":"fixture-rust","artifact_sha256":"d".repeat(64),"argv_json":"[]","cwd":"/root/projects/fixture-root/trial","timeout_seconds":5,"device_requirement":"background"}),Some(digest.as_str()))
  ];
  for(req,profile)in denied{
   assert!(extended::parse_review_transport_request(p,&req.to_string()).is_ok(),"negative request must be lexically valid: {}",req["action"]);
   assert!(https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",profile,None,&req,Operation::Submit).is_err());
   let n=now().unwrap();let payload=json!({"schema_version":2,"provider":"chatgpt","route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"transport_scope_digest":setup["transport_scope_digest"],"registry_digest":null,"profile_digest":profile,"root_alias":"fixture-root","issued_at":n,"expires_at":n+55,"request":req}).to_string();
   let sig:String=key.sign(format!("ECLIPSE_HTTPS_INGRESS_V2\nsubmit\n{payload}\n").as_bytes()).as_ref().iter().map(|b|format!("{b:02x}")).collect();
   let e=https_ingress::Envelope{payload_json:payload,signature:sig};assert_eq!(exchange(&e,SecureOperation::Submit).0,403);
  }
  assert_eq!(ingress.generation().unwrap(),0);
  // Preserve a genuine local proof that has expired. It is not removed or
  // reused, and it cannot obstruct the next exact registered proposal.
  let stale=json!({"id":"auto-restricted-stale-approval","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"});
  {let mut q=ApprovalQueue::open(&qroot,&routes,&policy).unwrap();let r=extended::parse_review_transport_request(p,&stale.to_string()).unwrap();assert!(q.approve_registered_standing(&registry,&r).unwrap());q.test_expire_authentic_approval(&r.id);let(live,expired)=q.live_approval_inventory().unwrap();assert!(live.is_empty());assert_eq!(expired,1);}
  let expired_request=json!({"id":"auto-restricted-expired-proposal","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"});
  let expired_submit=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&digest),Some(registry.digest()),&expired_request,Operation::Submit).unwrap();
  assert_eq!(exchange(&expired_submit,SecureOperation::Submit).1.unwrap().state(),RemoteState::Accepted);
  ingress.test_expire_proposal(expired_request["id"].as_str().unwrap());assert_eq!(ingress.pending_hint().unwrap(),None);
  let expired_status=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&digest),Some(registry.digest()),&expired_request,Operation::Status).unwrap();
  let expired_state=exchange(&expired_status,SecureOperation::Status).1.unwrap();
  assert_eq!(expired_state.state(),RemoteState::ReviewRequired);assert_eq!(expired_state.value()["reason"],"expired_unadmitted");
  assert_eq!(https_ingress::fallback(&expired_state,https_ingress::DocsState::VerifiedAbsent),https_ingress::Fallback::Review);
  let request=json!({"id":"auto-restricted-registered","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"});
  let signed=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&digest),Some(registry.digest()),&request,Operation::Submit).unwrap();
  assert_ne!(post("/v1/submit",&serde_json::to_vec(&signed).unwrap()).0,200);
  let(code,state)=exchange(&signed,SecureOperation::Submit);assert_eq!(code,200);assert_eq!(state.unwrap().state(),RemoteState::Accepted);
  let mut q=ApprovalQueue::open(&qroot,&routes,&policy).unwrap();let mut d=ProductionDispatcher::open(&droot,&routes,&scope).unwrap();let mut g=ProductionGate::reopen(&groot,scope.clone(),history.clone(),&routes).unwrap();
  let mut j=crate::production_receipts::ProductionReceiptJournal::reopen(&journal_root,&routes).unwrap();
  assert!(ingress.pending_hint().unwrap().is_some());
  // Force the actual signed transport renewal clock-floor write during
  // pending scan; same-second fast-path would not expose the DELETE-mode
  // read-cursor / nested write self-lock race.
  let floor=ingress.test_renewal_clock_floor();let wait=std::time::Instant::now();
  while now().unwrap()<=floor{assert!(wait.elapsed()<Duration::from_secs(3),"fixture clock did not advance");std::thread::sleep(Duration::from_millis(10));}
  let report=ingress.admit_any_detailed(Some(&registry),None,&mut q).unwrap();
  assert_eq!(report.outcome,"granted","bounded admission refusal categories: {report:?}");
  assert!(ingress.test_renewal_clock_floor()>floor,"renewal floor must advance during scan");assert_eq!(report.auth_busy,0);assert_eq!(report.expired_approvals,1);assert_eq!(report.live_proposals,1);
  assert_eq!(q.live_approval_inventory().unwrap().1,1);
  let id=request["id"].as_str().unwrap();let proof=q.lookup(p,routes.doc_for(p),id).unwrap();assert_eq!(proof.registered_registry_digest(),Some(registry.digest()));
  let prep=d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&registry,runner).unwrap();
  assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  let obs=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&registry),&proof).unwrap().unwrap());assert!(obs.is_parity_https()&&obs.is_fresh(&proof));j.mark_https_origin(&proof,&obs).unwrap();
  let Claim::Granted(lease)=g.claim_background(&proof,"registered-only-fixture",now().unwrap(),120).unwrap()else{panic!("claim")};
  let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap();assert_eq!(receipt.status,"completed");assert!(receipt.result["stdout"].as_str().unwrap().starts_with("git version"));
  let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
  let status=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",Some(&digest),Some(registry.digest()),&request,Operation::Status).unwrap();
  let(code,result)=exchange(&status,SecureOperation::Status);assert_eq!(code,200);let result=result.unwrap();assert_eq!(result.state(),RemoteState::Completed);assert_eq!(result.value()["receipt_digest"],rd);
  let(code,dup)=exchange(&signed,SecureOperation::Submit);assert_eq!(code,200);assert_eq!(dup.unwrap().value(),result.value());assert_eq!(ingress.generation().unwrap(),2);
  assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  // Action expiry remains independently enforced even while transport is
  // renewed: changing only registry expiry invalidates exact registry scope.
  let mut expired:serde_json::Value=serde_json::from_slice(&fs::read(&registry_file).unwrap()).unwrap();expired["expires_at"]=json!(now().unwrap().saturating_sub(1));fs::write(&registry_file,serde_json::to_vec(&expired).unwrap()).unwrap();
  assert_eq!(exchange(&signed,SecureOperation::Submit).0,403);assert_eq!(ingress.generation().unwrap(),2);
  stop.store(true,AOrdering::Release);server.join().unwrap();
 }

 #[test]fn abandoned_registered_consumed_permit_requires_exact_unused_witness_and_survives_restart(){
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_old_profile)=prepare();
  let provider=Protocol::Chatgpt;let project=t.0.join("project");
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("abandoned-fixture-git",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}]).unwrap();
  let digest=profile.digest().unwrap();let roots=t.0.join("abandon-roots.json");
  write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("abandon-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_path=profiles.join("rust-runtime-chatgpt");let runner=ProfileRunner::create(&runner_path,routes.doc_for(provider),profile).unwrap();
  let recipe_file=t.0.join("abandon-owner-recipe.json");write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();let registry_file=profiles.join("registered-recipes.json");let n=now().unwrap();
  write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"recipe_file":recipe_file,"root_alias":"fixture-root","profile_digest":digest,"standing":true}]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
  let qroot=t.0.join("rust-prod-review-abandoned");let mut q=ApprovalQueue::create(&qroot,&routes,&policy).unwrap();
  let id="auto-abandoned-registered-fixture";let request=json!({"id":id,"action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"});
  // Genuine owner-reviewed synthetic proof with deliberately short TTL;
  // this test does not edit proof expiry or execute a tool.
  let n=now().unwrap();let file=t.0.join("abandon-proof.json");
  write(&file,&json!({"schema_version":1,"provider":"chatgpt","doc_id":routes.doc_for(provider),"grant_id":format!("registered-{}-abandonfixture",&registry.digest()[..12]),"root_alias":"fixture-root","profile_digest":digest,"issued_at":n,"expires_at":n+10,"request_json":request.to_string(),"registered_registry_digest":registry.digest()}));
  let candidate=q.review_file(&file).unwrap();let proof=q.approve_local(&candidate,confirm_fixture_local(&candidate)).unwrap();
  let (ingress,key)=crate::https_ingress::test_enroll(&t.0.join("rust-https-ingress-abandoned"),&routes,&policy,&registry,&profiles,provider);
  let signed=crate::https_ingress::test_sign(&ingress,&registry,&key,crate::https_ingress::Operation::Submit,id);
  ingress.submit(&registry,&signed).unwrap();
  let obs=ProductionReviewedObservation::from_https(ingress.observe(&registry,&proof).unwrap().unwrap());
  let journal_root=t.0.join("rust-prod-receipts-abandoned");fs::DirBuilder::new().mode(0o700).create(&journal_root).unwrap();
  let mut journal=crate::production_receipts::ProductionReceiptJournal::create(&journal_root,&routes).unwrap();
  journal.mark_https_origin(&proof,&obs).unwrap();
  let prep=d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&registry,runner).unwrap();
  assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
  assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  let Claim::Granted(lease)=g.claim_background(&proof,"abandoned-fixture",now().unwrap(),120).unwrap()else{panic!("claim")};
  let root=d.dispatch_root_digest().unwrap();assert!(g.consume_production_dispatch_permit(&lease,&proof,&root,now().unwrap()).unwrap());
  q.reserve_for_future_dispatch(&proof).unwrap();assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());drop(prep);
  assert!(!g.release_drained(now().unwrap()).unwrap());assert!(d.verify_abandoned_registered_dispatch(&proof).is_err());
  while now().unwrap()<proof.expires_at(){std::thread::sleep(Duration::from_millis(100));}
  let runner=ProfileRunner::open(&runner_path,proof.doc_id(),proof.profile_digest().unwrap()).unwrap();
  let runtime=Connection::open(runner_path.join("runtime-grants.sqlite")).unwrap();
  runtime.execute("UPDATE grants SET receipt='{}' WHERE id=?1",[id]).unwrap();assert!(d.abandoned_registered_unused_witness(&proof,&policy,&registry,&runner).is_err());
  runtime.execute("UPDATE grants SET receipt=NULL WHERE id=?1",[id]).unwrap();drop(runtime);
  d.conn.execute("UPDATE grants SET receipt='{}' WHERE id=?1",[id]).unwrap();assert!(d.abandoned_registered_unused_witness(&proof,&policy,&registry,&runner).is_err());
  d.conn.execute("UPDATE grants SET receipt=NULL WHERE id=?1",[id]).unwrap();
  let witness=d.abandoned_registered_unused_witness(&proof,&policy,&registry,&runner).unwrap();
  let groot=t.0.join("rust-global-admission-production-fixture");let sql=Connection::open(groot.join("global.sqlite")).unwrap();
  sql.execute("UPDATE dispatch_permits SET root_digest=?1 WHERE id=?2",params!["f".repeat(64),id]).unwrap();
  assert!(!g.abandoned_registered_eligible(&proof,&d,&witness,now().unwrap()).unwrap());
  sql.execute("UPDATE dispatch_permits SET root_digest=?1 WHERE id=?2",params![&root,id]).unwrap();
  sql.execute("INSERT INTO events(id,kind,at) VALUES(?1,'RENEWED',?2)",params![id,now().unwrap()]).unwrap();
  assert!(!g.abandoned_registered_eligible(&proof,&d,&witness,now().unwrap()).unwrap());
  sql.execute("DELETE FROM events WHERE id=?1 AND kind='RENEWED'",[id]).unwrap();
  assert!(g.abandoned_registered_eligible(&proof,&d,&witness,now().unwrap()).unwrap());
  drop(runner);
  let inventory=g.unresolved_execution_ids().unwrap();assert_eq!(inventory,vec![id.to_owned()]);
  assert!(crate::production_controller::verified_restricted_hold_inventory(&g,&d,&mut q,&journal,&routes,&policy,&registry,&profiles,&inventory).unwrap());
  assert!(crate::production_controller::verified_restricted_hold_inventory(&g,&d,&mut q,&journal,&routes,&policy,&registry,&profiles,&[]).is_err());
  // An independent approved selector can execute through the unchanged
  // one-use dispatcher even while the first exact held record remains.
  let independent_id="auto-independent-registered-fixture";
  let signed=crate::https_ingress::test_sign(&ingress,&registry,&key,crate::https_ingress::Operation::Submit,independent_id);
  let independent_request=ingress.submit(&registry,&signed).unwrap().request().clone();
  assert!(q.approve_registered_standing(&registry,&independent_request).unwrap());
  let independent=q.lookup(provider,routes.doc_for(provider),independent_id).unwrap();
  assert!(crate::production_controller::held_mode_candidate_allowed(&independent,&routes,&policy,Some(&registry)));
  let independent_runner=ProfileRunner::open(&runner_path,independent.doc_id(),independent.profile_digest().unwrap()).unwrap();
  let independent_prepared=d.prepare_registered_production_inner(&mut q,&independent,&scope,&policy,&registry,independent_runner).unwrap();
  assert_eq!(g.approve_background(&independent,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
  assert_eq!(g.admit_background(&independent,now().unwrap()).unwrap(),Decision::Queued);
  let independent_obs=ProductionReviewedObservation::from_https(ingress.observe(&registry,&independent).unwrap().unwrap());
  journal.mark_https_origin(&independent,&independent_obs).unwrap();
  let Claim::Granted(independent_lease)=g.claim_background(&independent,"independent-fixture",now().unwrap(),120).unwrap()else{panic!("independent claim")};
  let independent_receipt=d.dispatch_https_fixture(&mut q,&independent,&mut g,&independent_lease,&independent_obs,independent_prepared).unwrap();
  assert_eq!(independent_receipt.status,"completed");
  let independent_digest=sha(&serde_json::to_vec(&independent_receipt).unwrap());
  assert!(g.finish_production_receipt(&independent_lease,&independent,&mut q,&d,&independent_digest,now().unwrap()).unwrap());
  assert_eq!(g.state(id).unwrap().as_deref(),Some("UNCERTAIN_HOLD"));
  assert!(!crate::production_controller::held_mode_candidate_allowed(&proof,&routes,&policy,None));
  assert!(!g.release_drained(now().unwrap()).unwrap());
  assert!(g.mark_reviewed_abandoned_registered(&proof,&mut q,&d,&witness,now().unwrap()).unwrap());
  assert_eq!(g.state(id).unwrap().as_deref(),Some("ABANDONED_HOLD"));assert!(g.reviewed_abandoned_registered(&proof,&d).unwrap());
  assert_eq!(g.reviewed_abandoned_count().unwrap(),1);assert!(g.release_drained(now().unwrap()).unwrap());
  assert_eq!(sql.query_row("SELECT count(*) FROM dispatch_permits WHERE id=?1",[id],|r|r.get::<_,u32>(0)).unwrap(),1);drop(sql);
  assert!(!g.consume_production_dispatch_permit(&lease,&proof,&root,now().unwrap()).unwrap_or(false));
  assert!(!g.mark_reviewed_abandoned_registered(&proof,&mut q,&d,&witness,now().unwrap()).unwrap());
  let hpath=t.0.join("rust-stage-history-rehearsal-prod-fixture/history-rehearsal.sqlite");let history=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();drop(g);
  let mut g=ProductionGate::reopen(&groot,scope.clone(),history,&routes).unwrap();
  assert!(g.reviewed_abandoned_registered(&proof,&d).unwrap());assert!(!matches!(g.claim_background(&proof,"no-replay",now().unwrap(),120),Ok(Claim::Granted(_))));
  // A different uncertain job still prevents release; original exact tombstone
  // cannot clear another job or mint a permit.
  let other=approve(&t.0,&mut q,Protocol::Chatgpt,"abandoned-other-hold",json!({"action":"list_files","path":"trial","device_requirement":"background"}),None);
  d.prepare_local(&mut q,&other,&scope,None).unwrap();g.approve_background(&other,&mut q,&d,now().unwrap()).unwrap();g.admit_background(&other,now().unwrap()).unwrap();
  let Claim::Granted(other_lease)=g.claim_background(&other,"other-hold",now().unwrap(),120).unwrap()else{panic!("other claim")};g.finish_uncertain(&other_lease,now().unwrap()).unwrap();
  assert!(!g.release_drained(now().unwrap()).unwrap());assert!(g.reviewed_abandoned_registered(&proof,&d).unwrap());
  assert!(!crate::production_controller::held_mode_candidate_allowed(&other,&routes,&policy,Some(&registry)));
  let ids=g.unresolved_execution_ids().unwrap();assert_eq!(ids,vec![other.request().id.clone()]);
  assert!(crate::production_controller::verified_restricted_hold_inventory(&g,&d,&mut q,&journal,&routes,&policy,&registry,&profiles,&ids).is_err());
 }
 #[test]fn https_and_docs_share_exact_registered_approval_permit_and_receipt(){
  use crate::https_ingress::{self,Operation};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_old_profile)=prepare();
  let p=Protocol::Chatgpt;let project=t.0.join("project");
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("https-registered-git",&[review(Path::new("/usr/bin"))],&[],None,&[ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}]).unwrap();
  let digest=profile.digest().unwrap();
  let roots=t.0.join("https-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("https-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");let runner=ProfileRunner::create(&runner_root,routes.doc_for(p),profile).unwrap();
  let recipe_file=t.0.join("https-owner-recipe.json");write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();let registry_file=profiles.join("registered-recipes.json");let n=now().unwrap();
  write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"recipe_file":recipe_file,"root_alias":"fixture-root","profile_digest":digest,"standing":true}]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
  let (ingress,key)=https_ingress::test_enroll(&t.0.join("rust-https-ingress-fixture"),&routes,&policy,&registry,&profiles,p);
  let id="auto-https-mixed-transport";
  let signed=https_ingress::test_sign(&ingress,&registry,&key,Operation::Submit,id);
  assert!(ingress.authenticate(&registry,Operation::Status,&signed).is_err()); // domain separated
  let request=ingress.authenticate(&registry,Operation::Submit,&signed).unwrap().request().clone();
  let qroot=t.0.join("rust-prod-review-https-shared");drop(ApprovalQueue::create(&qroot,&routes,&policy).unwrap());
  let journal_root=t.0.join("rust-prod-receipts-https-shared");fs::DirBuilder::new().mode(0o700).create(&journal_root).unwrap();drop(crate::production_receipts::ProductionReceiptJournal::create(&journal_root,&routes).unwrap());
  let droot=t.0.join("rust-prod-dispatch-fixture");let groot=t.0.join("rust-global-admission-production-fixture");
  let hpath=t.0.join("rust-stage-history-rehearsal-prod-fixture/history-rehearsal.sqlite");let history=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();
  let paths=crate::production_controller::WorkerPaths{review:qroot.clone(),dispatcher:droot.clone(),gate:groot.clone(),receipts:journal_root.clone()};
  drop(d);drop(g);
  let mut service=crate::https_ingress_service::IngressService::new(ingress.clone(),routes.clone(),policy.clone(),paths,scope.clone(),history.clone(),registry_file.clone()).unwrap();
  let public=service.public_key();
  use std::{net::{TcpListener,TcpStream},io::{Read,Write},sync::{Arc,atomic::{AtomicBool,Ordering}}};
  let listener=TcpListener::bind("127.0.0.1:0").unwrap();let addr=listener.local_addr().unwrap();
  let stop=Arc::new(AtomicBool::new(false));let thread_stop=stop.clone();
  struct Stop(Arc<AtomicBool>);impl Drop for Stop{fn drop(&mut self){self.0.store(true,Ordering::Release);}}
  let _stop=Stop(stop.clone());
  let server=std::thread::spawn(move||crate::https_ingress_wire::serve(listener,&thread_stop,|m,p,b|service.handle(m,p,b)).unwrap());
  let post=|route:&str,e:&https_ingress::Envelope|{
   let raw=serde_json::to_vec(e).unwrap();let mut s=TcpStream::connect(addr).unwrap();s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
   write!(s,"POST {route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",raw.len()).unwrap();s.write_all(&raw).unwrap();
   let mut value=String::new();s.read_to_string(&mut value).unwrap();let (h,b)=value.split_once("\r\n\r\n").unwrap();(h.split_ascii_whitespace().nth(1).unwrap().parse::<u16>().unwrap(),b.as_bytes().to_vec())
  };
  let mut wrong=signed.clone();wrong.signature="00".repeat(64);assert_eq!(post("/v1/submit",&wrong).0,403);
  let(code,body)=post("/v1/submit",&signed);assert_eq!(code,200);
  let state=https_ingress::verify_response(&public,&signed.payload_json,&body).unwrap();assert_eq!(state.state(),https_ingress::RemoteState::Accepted);
  assert_eq!(post("/v1/submit",&signed).0,200);assert_eq!(ingress.generation().unwrap(),1);
  let mut q=ApprovalQueue::open(&qroot,&routes,&policy).unwrap();let mut d=ProductionDispatcher::open(&droot,&routes,&scope).unwrap();let mut g=ProductionGate::reopen(&groot,scope.clone(),history.clone(),&routes).unwrap();
  assert!(ingress.admit_one(&registry,&mut q).unwrap());assert!(!ingress.admit_one(&registry,&mut q).unwrap());
  assert!(!q.approve_registered_standing(&registry,&request).unwrap()); // Docs fallback same exact request
  let proof=q.lookup(p,routes.doc_for(p),id).unwrap();
  // The worker keeps both exclusive review and dispatcher locks throughout
  // admission plus execution. Authenticated status must nonetheless respond.
  let status=https_ingress::test_sign(&ingress,&registry,&key,Operation::Status,id);
  let check_status=|expected:https_ingress::RemoteState| {
   let(code,body)=post("/v1/status",&status);assert_eq!(code,200);
   assert_eq!(https_ingress::verify_response(&public,&status.payload_json,&body).unwrap().state(),expected);
  };
  check_status(https_ingress::RemoteState::Approved);
  let prep=d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&registry,runner).unwrap();
  assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
  assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  check_status(https_ingress::RemoteState::Queued);
  let obs=ProductionReviewedObservation::from_https(ingress.observe(&registry,&proof).unwrap().unwrap());
  assert!(obs.is_https()&&obs.is_fresh(&proof));
  let mut j=crate::production_receipts::ProductionReceiptJournal::reopen(&journal_root,&routes).unwrap();
  j.mark_https_origin(&proof,&obs).unwrap();assert!(j.direct_only(&proof).unwrap());
  let Claim::Granted(lease)=g.claim_background(&proof,"https-shared-test",now().unwrap(),120).unwrap()else{panic!("claim")};
  check_status(https_ingress::RemoteState::Running);
  let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap();
  assert_eq!(receipt.status,"completed");assert!(receipt.result["stdout"].as_str().unwrap().starts_with("git version"));
  assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());
  // Interrupted terminal acknowledgement can recover only the stored exact receipt.
  assert!(g.reconcile_production_receipt(&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
  let verified=d.verified_publication(&proof,&mut q,&g).unwrap();assert_eq!(verified.receipt(),&receipt);
  check_status(https_ingress::RemoteState::Completed);
  let (terminal_code,terminal_body)=post("/v1/status",&status);assert_eq!(terminal_code,200);
  assert_eq!(https_ingress::verify_response(&public,&status.payload_json,&terminal_body).unwrap().value()["receipt_digest"],rd);
  assert_eq!(post("/v1/status",&status),(200,terminal_body.clone()));
  assert!(crate::production_controller::release_receipt_satisfied(&j,&proof,&verified).unwrap());
  // SQLite writer contention is distinct from the unrelated long-lived
  // worker flock. A transient actual SQLite lock yields signed busy only;
  // once unlocked, the same exact terminal receipt remains available.
  for path in [groot.join("global.sqlite"),qroot.join("background-review.sqlite"),droot.join(DB)]{
   let lock=Connection::open(&path).unwrap();
   lock.execute_batch("BEGIN EXCLUSIVE;").unwrap();
   let(code,body)=post("/v1/status",&status);assert_eq!(code,503);
   assert_eq!(https_ingress::verify_response(&public,&status.payload_json,&body).unwrap().state(),https_ingress::RemoteState::Busy);
   lock.execute_batch("ROLLBACK;").unwrap();drop(lock);
   assert_eq!(post("/v1/status",&status),(200,terminal_body.clone()));
  }
  // The genuine worker still holds its exclusive review and dispatch locks.
  // New status readers must verify the exact receipt without either flock and
  // must not mutate the durable database bytes or emit a second execution.
  let gate_bytes=fs::read(groot.join("global.sqlite")).unwrap();
  let dispatch_bytes=fs::read(droot.join(DB)).unwrap();
  {
   let read_gate=ProductionGateStatusReader::open(&groot,scope.clone(),history.clone(),&routes).unwrap();
   let read_queue=ApprovalReadSnapshot::open(&qroot,&routes,&policy).unwrap();
   let read_dispatch=ProductionDispatcherStatusReader::open(&droot,&routes,&scope).unwrap();
   assert_eq!(read_gate.state_for(routes.doc_for(p),&request).unwrap().as_deref(),Some("COMPLETED"));
   assert_eq!(read_gate.terminal_digest(routes.doc_for(p),&request).unwrap().unwrap().receipt_digest,rd);
   assert_eq!(read_dispatch.verified_publication(&proof,&read_queue,&read_gate).unwrap().receipt(),&receipt);
   assert!(read_dispatch.dispatcher.conn.execute("DELETE FROM grants",[]).is_err());
  }
  assert_eq!(fs::read(groot.join("global.sqlite")).unwrap(),gate_bytes);
  assert_eq!(fs::read(droot.join(DB)).unwrap(),dispatch_bytes);
  assert_eq!(j.pending_count(p).unwrap(),0);drop(j);drop(d);drop(g);drop(q);
  let status=https_ingress::test_sign(&ingress,&registry,&key,Operation::Status,id);
  let(code,body)=post("/v1/status",&status);assert_eq!(code,200);assert_eq!(body,terminal_body);
  let state=https_ingress::verify_response(&public,&status.payload_json,&body).unwrap();
  assert_eq!(state.state(),https_ingress::RemoteState::Completed);
  assert_eq!(state.value()["receipt_digest"],rd);
  assert_eq!(post("/v1/submit",&signed),(200,body.clone())); // exact same signed terminal receipt
  let mut q=ApprovalQueue::open(&qroot,&routes,&policy).unwrap();
  let mut j=crate::production_receipts::ProductionReceiptJournal::reopen(&journal_root,&routes).unwrap();
  assert!(j.direct_only(&proof).unwrap()); // restart without rerunning the request
  assert!(!q.approve_registered_standing(&registry,&request).unwrap());
  // An exact Docs fallback creates only the existing receipt publication.
  let mut conflict=request.clone();conflict.fingerprint="f".repeat(64);assert!(j.mark_docs_candidate(&conflict).is_err());assert!(j.direct_only(&proof).unwrap());
  j.mark_docs_candidate(&request).unwrap();assert!(!j.direct_only(&proof).unwrap());
  assert!(!crate::production_controller::release_receipt_satisfied(&j,&proof,&verified).unwrap());
  j.record_verified(&verified).unwrap();j.record_verified(&verified).unwrap();assert_eq!(j.pending_count(p).unwrap(),1);
  drop(j);drop(q);
  // The retired-generation ID inventory includes a real expired proposal
  // that never reached approval and is unchanged by passage of time.
  let never_approved="auto-retired-inbox-only-fixture";
  let template=https_ingress::test_sign(&ingress,&registry,&key,Operation::Submit,never_approved);
  let mut payload:serde_json::Value=serde_json::from_str(&template.payload_json).unwrap();
  let expiry=now().unwrap()+4;payload["expires_at"]=json!(expiry);let raw=payload.to_string();
  let signature:String=key.sign(format!("ECLIPSE_HTTPS_INGRESS_V1\nsubmit\n{raw}\n").as_bytes()).as_ref().iter().map(|b|format!("{b:02x}")).collect();
  let request=https_ingress::Envelope{payload_json:raw,signature};ingress.submit(&registry,&request).unwrap();
  let (old_digest,old_ids)=ingress.retained_generation_inventory().unwrap();assert!(old_ids.contains(never_approved));assert!(old_ids.contains(id));
  let start=std::time::Instant::now();while now().unwrap()<expiry{assert!(start.elapsed()<Duration::from_secs(6));std::thread::sleep(Duration::from_millis(50));}
  assert_eq!(ingress.retained_generation_inventory().unwrap(),(old_digest,old_ids));
  assert!(ingress.pending(&registry).unwrap().iter().all(|v|v.request().id!=never_approved));
  fs::remove_file(t.0.join("rust-https-ingress-fixture/owner.json")).unwrap();assert_eq!(post("/v1/status",&status).0,403); // owner revocation
  stop.store(true,Ordering::Release);server.join().unwrap();
 }

 #[test]fn encrypted_parity_all_five_same_gate_and_exact_receipts(){
  use crate::https_ingress::{self,Operation,RemoteState};
  use crate::https_ingress_crypto::{ClientPending,ServerHello,EncryptedMessage,SecureOperation};
  use crate::production_review::StandingAuthorization;
  use std::{net::{TcpListener,TcpStream},io::{Read,Write as _},sync::{Arc,atomic::{AtomicBool,Ordering as AOrdering}}};
  let(t,routes,scope,_old_policy,_old_q,mut d,mut g,_old_profile)=prepare_mode(true);
  let p=Protocol::Chatgpt;let project=t.0.join("project");let bin=t.0.join("reviewed-bin");
  let review=|p:&Path|ReviewedPath{path:p.to_owned(),canonical:p.canonicalize().unwrap()};
  let profile=RuntimeProfile::review_local("encrypted-parity-profile",&[review(&bin),review(Path::new("/usr/bin"))],&[],None,&[
   ReviewedTool{alias:"fixture-tool".into(),executable:review(&bin.join("fixture-tool"))},
   ReviewedTool{alias:"fixture-rust".into(),executable:review(&bin.join("fixture-rust"))},
   ReviewedTool{alias:"git".into(),executable:review(Path::new("/usr/bin/git"))}
  ]).unwrap();
  let digest=profile.digest().unwrap();
  let roots=t.0.join("parity-roots.json");write(&roots,&json!({"schema_version":1,"roots":[{"alias":"fixture-root","path":project,"virtual_root":"/root/projects/fixture-root","profile_digests":[digest]}]}));
  let policy=RootPolicy::load_private(&roots).unwrap();let profiles=t.0.join("parity-profiles");fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
  let runner_root=profiles.join("rust-runtime-chatgpt");drop(ProfileRunner::create(&runner_root,routes.doc_for(p),profile.clone()).unwrap());
  let recipe_file=t.0.join("parity-owner-recipe.json");write(&recipe_file,&json!({"schema_version":1,"recipe_id":"registered-git-version","profile_digest":digest,"tool":"git","argv":["--version"],"cwd":".","timeout_seconds":5}));
  let recipe=OwnerRecipe::load_private(&recipe_file).unwrap();let recipe_digest=recipe.digest().to_owned();
  let registry_file=profiles.join("registered-recipes.json");let n=now().unwrap();
  write(&registry_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_policy_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[{"provider":"chatgpt","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"recipe_file":recipe_file,"root_alias":"fixture-root","profile_digest":digest,"standing":true}]}));
  let registry=RegisteredRegistry::load(&registry_file,&routes,&policy).unwrap();
  let standing_file=t.0.join("parity-standing.json");write(&standing_file,&json!({"schema_version":1,"route_digest":routes.route_digest(),"root_digest":policy.digest(),"issued_at":n,"expires_at":n+600,"rules":[
   {"provider":"chatgpt","root_alias":"fixture-root","request":{"action":"read_file","path":"demo.txt","start_line":1,"line_count":1,"device_requirement":"background"}},
   {"provider":"chatgpt","root_alias":"fixture-root","request":{"action":"list_files","path":"trial","device_requirement":"background"}},
   {"provider":"chatgpt","root_alias":"fixture-root","profile_digest":digest,"request":{"action":"run","script":"fixture-tool","cwd":"trial","timeout_seconds":5,"device_requirement":"background"}}
  ]}));
  let standing=StandingAuthorization::load(&standing_file,&routes,&policy).unwrap();
  let(ingress,key)=https_ingress::test_enroll(&t.0.join("rust-https-ingress-parity"),&routes,&policy,&registry,&profiles,p);
  let setup=https_ingress::test_parity_setup(&ingress,&key,p);
  let qroot=t.0.join("rust-prod-review-parity");drop(ApprovalQueue::create(&qroot,&routes,&policy).unwrap());
  let journal_root=t.0.join("rust-prod-receipts-parity");fs::DirBuilder::new().mode(0o700).create(&journal_root).unwrap();drop(crate::production_receipts::ProductionReceiptJournal::create(&journal_root,&routes).unwrap());
  let droot=t.0.join("rust-prod-dispatch-fixture");let groot=t.0.join("rust-global-admission-production-fixture");
  let hpath=t.0.join("rust-stage-history-rehearsal-prod-fixture/history-rehearsal.sqlite");let history=HistoryBinding::new(&hpath,&sha(&fs::read(&hpath).unwrap())).unwrap();
  let paths=crate::production_controller::WorkerPaths{review:qroot.clone(),dispatcher:droot.clone(),gate:groot.clone(),receipts:journal_root.clone()};
  drop(d);drop(g);
  let mut service=crate::https_ingress_service::IngressService::new(ingress.clone(),routes.clone(),policy.clone(),paths,scope.clone(),history.clone(),registry_file.clone()).unwrap();
  let public=service.public_key();
  let listener=TcpListener::bind("127.0.0.1:0").unwrap();let addr=listener.local_addr().unwrap();let stop=Arc::new(AtomicBool::new(false));let thread_stop=stop.clone();
  struct Stop(Arc<AtomicBool>);impl Drop for Stop{fn drop(&mut self){self.0.store(true,AOrdering::Release);}}
  let _stop=Stop(stop.clone());let server=std::thread::spawn(move||crate::https_ingress_wire::serve(listener,&thread_stop,|m,p,b|service.handle(m,p,b)).unwrap());
  // Exercise actual production wire/token bucket, without changing its cap.
  // Fifteen immediate calls fit the burst; pace subsequent calls below the
  // existing two-per-second refill so the simulation cannot hit rate denial.
  let calls=AtomicUsize::new(0);
  let post=|route:&str,raw:&[u8]|{
   let call=calls.fetch_add(1,Ordering::Relaxed);
   if call>=15{std::thread::sleep(Duration::from_millis(520));}
   let mut sock=TcpStream::connect(addr).unwrap();sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
   write!(sock,"POST {route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",raw.len()).unwrap();sock.write_all(raw).unwrap();
   let mut value=vec![];sock.read_to_end(&mut value).unwrap_or_else(|e|panic!("TCP fixture call {call} route {route}: {e}"));let i=value.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
   let head=std::str::from_utf8(&value[..i]).unwrap();(head.split_ascii_whitespace().nth(1).unwrap().parse::<u16>().unwrap(),value[i+4..].to_vec())
  };
  let exchange=|e:&https_ingress::Envelope,op:SecureOperation|{
   let n=now().unwrap();let(hello,pending)=ClientPending::begin("chatgpt",op,&key,n).unwrap();
   let(code,raw)=post("/v2/hello",&serde_json::to_vec(&hello).unwrap());assert_eq!(code,200);
   let reply=ServerHello::parse(&raw).unwrap();let session=pending.finish(&reply,&public,now().unwrap()).unwrap();
   let(message,opener)=session.seal(&serde_json::to_vec(e).unwrap(),now().unwrap()).unwrap();
   let raw=serde_json::to_vec(&message).unwrap();let wire_text=std::str::from_utf8(&raw).unwrap();
   assert!(!wire_text.contains("payload_json")&&!wire_text.contains("fixture-tool")&&!wire_text.contains("demo.txt"));
   let route=if op==SecureOperation::Submit{"/v2/submit"}else{"/v2/status"};
   let(code,reply)=post(route,&raw);let reply=EncryptedMessage::parse_response(&reply).unwrap();
   let plain=opener.open(&reply).unwrap();
   assert_eq!(post(route,&raw).0,403); // one-shot session replay, no new admission
   (code,https_ingress::verify_parity_response(&public,&e.payload_json,&plain).unwrap())
  };
  let mut native=direct_action(&t.0,"native_dispatch_child",5);native["id"]=json!("auto-parity-native-manual");native["device_requirement"]=json!("background");
  let requests=vec![
   (json!({"id":"auto-parity-read","action":"read_file","path":"demo.txt","start_line":1,"line_count":1,"device_requirement":"background"}),None,false),
   (json!({"id":"auto-parity-list","action":"list_files","path":"trial","device_requirement":"background"}),None,false),
   (json!({"id":"auto-parity-run","action":"run","script":"fixture-tool","cwd":"trial","timeout_seconds":5,"device_requirement":"background"}),Some(digest.as_str()),false),
   (native,Some(digest.as_str()),false),
   (json!({"id":"auto-parity-registered","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":recipe_digest,"device_requirement":"background"}),Some(digest.as_str()),true)
  ];
  let mut q=ApprovalQueue::open(&qroot,&routes,&policy).unwrap();let mut d=ProductionDispatcher::open(&droot,&routes,&scope).unwrap();let mut g=ProductionGate::reopen(&groot,scope.clone(),history.clone(),&routes).unwrap();
  let mut j=crate::production_receipts::ProductionReceiptJournal::reopen(&journal_root,&routes).unwrap();
  let mut terminal=vec![];
  for(request,profile_digest,registered)in requests{
   let registry_digest=if registered{Some(registry.digest())}else{None};
   let signed=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",profile_digest,registry_digest,&request,Operation::Submit).unwrap();
   // A sensitive request must not be accepted by the plain v1 endpoint.
   assert_ne!(post("/v1/submit",&serde_json::to_vec(&signed).unwrap()).0,200);
   let(code,state)=exchange(&signed,SecureOperation::Submit);assert_eq!(code,200);assert_eq!(state.state(),RemoteState::Accepted);
   let id=request["id"].as_str().unwrap();let validated=ingress.parity_lookup(Some(&registry),p,id).unwrap();let r=validated.request();
   if request["action"]=="run_rust"{
    // An auto- native ID does not broaden standing permission.
    assert!(!ingress.admit_any(Some(&registry),Some(&standing),&mut q).unwrap());
    assert!(g.state(id).unwrap().is_none());
    let batch=q.prepare_direct_review(r,"fixture-root",profile_digest,Some(&registry)).unwrap();
    let c=&batch.candidates()[0];q.approve_local(c,confirm_fixture_local(c)).unwrap();
   }else{assert!(ingress.admit_any(Some(&registry),Some(&standing),&mut q).unwrap());}
   let proof=q.lookup(p,routes.doc_for(p),id).unwrap();
   assert!(validated.matches_proof(&proof));
   let prof=profile_digest.map(|_|&profile);
   let prep=if registered{
    let runner=ProfileRunner::open(&runner_root,routes.doc_for(p),&digest).unwrap();
    d.prepare_registered_production_inner(&mut q,&proof,&scope,&policy,&registry,runner).unwrap()
   }else{d.prepare_local(&mut q,&proof,&scope,prof).unwrap();d.preflight(&mut q,&proof,prof).unwrap()};
   assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
   assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
   let obs=ProductionReviewedObservation::from_https(ingress.observe_any(Some(&registry),&proof).unwrap().unwrap());
   assert!(obs.is_parity_https()&&obs.is_fresh(&proof));j.mark_https_origin(&proof,&obs).unwrap();
   let Claim::Granted(lease)=g.claim_background(&proof,"parity-direct-test",now().unwrap(),120).unwrap()else{panic!("claim")};
   let receipt=d.dispatch_https_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap();
   assert_eq!(receipt.status,"completed");assert_eq!(receipt.action,request["action"].as_str().unwrap());
   let rd=sha(&serde_json::to_vec(&receipt).unwrap());assert!(g.finish_production_receipt(&lease,&proof,&mut q,&d,&rd,now().unwrap()).unwrap());
   let status=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",profile_digest,registry_digest,&request,Operation::Status).unwrap();
   let(code,result)=exchange(&status,SecureOperation::Status);assert_eq!(code,200);assert_eq!(result.state(),RemoteState::Completed);
   assert_eq!(result.value()["receipt_digest"],rd);assert_eq!(serde_json::from_value::<DispatchReceipt>(result.value()["receipt"].clone()).unwrap(),receipt);
   let(dup_code,duplicate)=exchange(&signed,SecureOperation::Submit);assert_eq!(dup_code,200);assert_eq!(duplicate.value(),result.value());
   assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
   assert_eq!(d.verified_publication(&proof,&mut q,&g).unwrap().receipt(),&receipt);assert!(j.direct_only(&proof).unwrap());
   terminal.push((status,rd,proof));
  }
  assert_eq!(terminal.len(),5);
  // Only after all direct executions finish, observe exact Docs fallbacks.
  // Each journal record retains the original verified receipt independently
  // of whether the corresponding action was manual or standing.
  for(_,_,proof)in &terminal{
   let verified=d.verified_publication(proof,&mut q,&g).unwrap();
   j.mark_docs_candidate(proof.request()).unwrap();assert!(!j.direct_only(proof).unwrap());
   j.record_verified(&verified).unwrap();j.record_verified(&verified).unwrap();
  }
  // Same logical read ID with a different payload is a conflict, not replay.
  let conflict=https_ingress::sign_parity(&setup,&key,"chatgpt","fixture-root",None,None,&json!({"id":"auto-parity-read","action":"read_file","path":"different.txt","start_line":1,"line_count":1,"device_requirement":"background"}),Operation::Submit).unwrap();
  let(code,result)=exchange(&conflict,SecureOperation::Submit);assert_eq!(code,409);assert_eq!(result.state(),RemoteState::ReviewRequired);
  fs::remove_file(t.0.join("project/demo.txt")).unwrap();let read=&terminal[0];let(code,result)=exchange(&read.0,SecureOperation::Status);assert_eq!(code,200);assert_eq!(result.value()["receipt_digest"],read.1);
  // Current transport authorization revocation denies new hello immediately.
  fs::remove_file(t.0.join("rust-https-ingress-parity/owner-v2.json")).unwrap();
  let(hello,_)=ClientPending::begin("chatgpt",SecureOperation::Status,&key,now().unwrap()).unwrap();
  assert_eq!(post("/v2/hello",&serde_json::to_vec(&hello).unwrap()).0,403);
  stop.store(true,AOrdering::Release);server.join().unwrap();
 }
 #[test]fn prior_prepermit_hold_requires_absent_permit_and_expired_grant(){
  let(t,routes,scope,_policy,mut q,mut d,mut g,_profile)=prepare();
  let proof=approve(&t.0,&mut q,Protocol::Gemini,"prior-prepermit-hold-001",json!({"action":"list_files","path":"/root/projects/fixture-root"}),None);
  d.prepare_local(&mut q,&proof,&scope,None).unwrap();
  assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
  assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  let Claim::Granted(lease)=g.claim_background(&proof,"prior-refusal-test",now().unwrap(),120).unwrap()else{panic!("claim")};
  assert!(g.finish_uncertain(&lease,now().unwrap()).unwrap());
  assert!(!g.mark_reviewed_prior_prepermit(&proof,&d,now().unwrap()).unwrap());
  let expired=proof.expires_at()+1;
  assert!(g.mark_reviewed_prior_prepermit(&proof,&d,expired).unwrap());
  assert_eq!(g.state(&proof.request().id).unwrap().as_deref(),Some("NOT_EXECUTED_HOLD"));
  assert!(!g.mark_reviewed_prior_prepermit(&proof,&d,expired).unwrap());
  assert!(g.release_drained(expired).unwrap());
  assert!(g.terminal_digest(proof.doc_id(),proof.request()).unwrap().is_none());
 }
 #[test]fn prepermit_expired_preparation_is_not_executed_and_never_replayed(){
  let(_t,routes,scope,_policy,mut q,mut d,mut g,_profile)=prepare();
  let proof=approve(&_t.0,&mut q,Protocol::Chatgpt,"stale-local-preparation-001",json!({"action":"read_file","path":"demo.txt","start_line":1,"line_count":1}),None);
  d.prepare_local(&mut q,&proof,&scope,None).unwrap();
  assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);
  assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);
  let mut prep=d.preflight(&mut q,&proof,None).unwrap();prep.prepared_at=Instant::now()-AGE-Duration::from_secs(1);
  let obs=observation(&routes,&proof);
  let Claim::Granted(lease)=g.claim_background(&proof,"prepermit-refusal-test",now().unwrap(),120).unwrap()else{panic!("claim")};
  assert_eq!(d.dispatch_fixture(&mut q,&proof,&mut g,&lease,&obs,prep).unwrap_err(),Error::PreparedExpired);
  assert!(g.finish_prepermit_refused(&lease,&proof,&d,now().unwrap()).unwrap());
  assert_eq!(g.state(&proof.request().id).unwrap().as_deref(),Some("NOT_EXECUTED_HOLD"));
  assert!(g.terminal_digest(proof.doc_id(),proof.request()).unwrap().is_none());
  assert!(g.release_drained(now().unwrap()).unwrap());
  assert!(!matches!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved|Decision::Duplicate));
  assert!(!g.consume_production_dispatch_permit(&lease,&proof,&d.dispatch_root_digest().unwrap(),now().unwrap()).unwrap_or(false));
  // The same controller may still serve unrelated jobs after this verified refusal.
  let other=approve(&_t.0,&mut q,Protocol::Gemini,"unrelated-after-prepermit-001",json!({"action":"list_files","path":"/root/projects/fixture-root"}),None);
  let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&other,None,false);assert_eq!(receipt.status,"completed");
 }
 #[test]fn real_reads_lists_both_providers_and_receipt_recovery(){let(t,routes,scope,_policy,mut q,mut d,mut g,_profile)=prepare();let read=approve(&t.0,&mut q,Protocol::Chatgpt,"actual-read-test-001",json!({"action":"read_file","path":"demo.txt","start_line":2,"line_count":1}),None);let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&read,None,false);assert_eq!(receipt.result["content"],"2: second line");let list=approve(&t.0,&mut q,Protocol::Gemini,"actual-list-test-002",json!({"action":"list_files","path":"/root/projects/fixture-root"}),None);let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&list,None,true);assert_eq!(receipt.result["entries"],json!(["demo.txt","trial/"]));}
 #[test]fn real_bounded_profiled_script_and_unsupported_denied(){let(t,routes,scope,_policy,mut q,mut d,mut g,profile)=prepare();let digest=profile.digest().unwrap();let run=approve(&t.0,&mut q,Protocol::Gemini,"actual-profile-test-001",json!({"action":"run","script":"fixture-tool; printf '|%s' \"${HOME-unset}\"","cwd":"trial","timeout_seconds":5}),Some(&digest));assert!(matches!(d.prepare_local(&mut q,&run,&scope,None),Err(Error::Profile)));let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&run,Some(&profile),false);assert_eq!(receipt.status,"completed");assert_eq!(receipt.result["stdout"],"profiled-local-fixture|unset");assert_eq!(receipt.result["profile_digest"],digest);let bad=approve(&t.0,&mut q,Protocol::Chatgpt,"unsupported-result-test",json!({"action":"read_result","source_id":"older-fixture-001"}),None);assert!(matches!(d.prepare_local(&mut q,&bad,&scope,None),Err(Error::Unsupported)));}

 #[test]
 #[ignore = "only invoked by native dispatch test"]
 fn native_dispatch_child(){
  println!("native-dispatch-fixture: {}",6*7);
  assert!(std::env::var_os("HOME").is_none());
  assert!(std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").is_none());
 }
 #[test]
 #[ignore = "only invoked by native dispatch test"]
 fn native_dispatch_child_timeout(){std::thread::sleep(Duration::from_secs(10))}
 fn direct_action(root:&Path,child:&str,timeout:u64)->serde_json::Value{
  let binary=root.join("reviewed-bin/fixture-rust");
  let digest=sha(&fs::read(binary).unwrap());
  let module=module_path!().split_once("::").unwrap().1;
  let argv=vec!["--ignored".to_owned(),"--exact".into(),format!("{module}::{child}"),"--nocapture".into()];
  json!({"action":"run_rust","artifact":"fixture-rust","artifact_sha256":digest,"argv_json":serde_json::to_string(&argv).unwrap(),"cwd":"/root/projects/fixture-root/trial","timeout_seconds":timeout})
 }
 #[test]
 fn native_dispatch_exact_both_provider_routes_and_recovery(){
  let(t,routes,scope,_policy,mut q,mut d,mut g,profile)=prepare_mode(true);
  let digest=profile.digest().unwrap();
  let proof=approve(&t.0,&mut q,Protocol::Chatgpt,"native-chat-test-001",direct_action(&t.0,"native_dispatch_child",5),Some(&digest));
  assert!(matches!(d.prepare_local(&mut q,&proof,&scope,None),Err(Error::Profile)));
  let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&proof,Some(&profile),true);
  assert_eq!(receipt.status,"completed");assert_eq!(receipt.action,"run_rust");
  assert!(receipt.result["stdout"].as_str().unwrap().contains("native-dispatch-fixture: 42"));
  assert_eq!(receipt.result["fingerprint"],proof.request().fingerprint);
  assert_eq!(receipt.result["profile_digest"],digest);
  assert_eq!(&receipt.result["native_artifact_sha256"],&proof.request().payload["artifact_sha256"]);
  assert!(matches!(d.preflight(&mut q,&proof,Some(&profile)),Err(Error::Consumed)));
  let proof=approve(&t.0,&mut q,Protocol::Gemini,"native-gemini-test-002",direct_action(&t.0,"native_dispatch_child_timeout",1),Some(&digest));
  let receipt=execute(&routes,&scope,&mut q,&mut d,&mut g,&proof,Some(&profile),false);
  assert_eq!(receipt.status,"failed");assert_eq!(receipt.action,"run_rust");
  assert_eq!(receipt.result["stop"],"Timeout");
  assert_eq!(receipt.result["fingerprint"],proof.request().fingerprint);
  assert_eq!(&receipt.result["native_artifact_sha256"],&proof.request().payload["artifact_sha256"]);
 }
 #[test]
 fn native_dispatch_rejects_wrong_hash_and_changed_artifact_before_execution(){
  let(t,_routes,scope,_policy,mut q,mut d,_g,profile)=prepare_mode(true);
  let digest=profile.digest().unwrap();
  let mut action=direct_action(&t.0,"native_dispatch_child",5);action["artifact_sha256"]=json!("0".repeat(64));
  let proof=approve(&t.0,&mut q,Protocol::Chatgpt,"native-wrong-hash-001",action,Some(&digest));
  d.prepare_local(&mut q,&proof,&scope,Some(&profile)).unwrap();
  assert!(matches!(d.preflight(&mut q,&proof,Some(&profile)),Err(Error::Profile)));
  let proof=approve(&t.0,&mut q,Protocol::Gemini,"native-changed-file-002",direct_action(&t.0,"native_dispatch_child",5),Some(&digest));
  d.prepare_local(&mut q,&proof,&scope,Some(&profile)).unwrap();
  let binary=t.0.join("reviewed-bin/fixture-rust");
  fs::set_permissions(&binary,fs::Permissions::from_mode(0o700)).unwrap();
  let mut f=OpenOptions::new().append(true).open(binary).unwrap();f.write_all(b"tamper").unwrap();drop(f);
  assert!(matches!(d.preflight(&mut q,&proof,Some(&profile)),Err(Error::Profile)));
 }

 #[test]fn offline_native_route_and_symlink_replacement_denied(){let(t,routes,scope,_policy,mut q,mut d,mut g,_profile)=prepare();let proof=approve(&t.0,&mut q,Protocol::Chatgpt,"symlink-denial-test",json!({"action":"read_file","path":"demo.txt"}),None);d.prepare_local(&mut q,&proof,&scope,None).unwrap();assert_eq!(g.approve_background(&proof,&mut q,&d,now().unwrap()).unwrap(),Decision::Approved);assert_eq!(g.admit_background(&proof,now().unwrap()).unwrap(),Decision::Queued);let pre=d.preflight(&mut q,&proof,None).unwrap();let o=observation(&routes,&proof);let Claim::Granted(lease)=g.claim_background(&proof,"synthetic-fixture-worker",now().unwrap(),60).unwrap()else{panic!("claim")};assert!(matches!(d.dispatch_private_test(&mut q,&proof,&mut g,&lease,&o,pre),Err(Error::Observation)));let pre=d.preflight(&mut q,&proof,None).unwrap();fs::remove_file(t.0.join("project/demo.txt")).unwrap();fs::write(t.0.join("outside.txt"),"synthetic outside").unwrap();std::os::unix::fs::symlink(t.0.join("outside.txt"),t.0.join("project/demo.txt")).unwrap();assert!(d.dispatch_fixture(&mut q,&proof,&mut g,&lease,&o,pre).is_err());assert!(d.verified_publication(&proof,&mut q,&g).is_err());}
}
