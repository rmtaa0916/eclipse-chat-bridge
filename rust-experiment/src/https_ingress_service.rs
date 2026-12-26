//! Reusable bounded ingress HTTP handler. No execution, approval or Docs writes.
#![cfg(target_os="linux")]
use crate::{https_ingress::{self,Ingress,Envelope,Operation},production_review::{LocalReviewRoutes,RootPolicy},installed_recipes::RegisteredRegistry,production_controller::{self,WorkerPaths},global_admission::{HistoryBinding,Scope}};
use ring::signature::Ed25519KeyPair;
use crate::https_ingress_crypto::{ClientHello,ServerSessions,EncryptedMessage,SecureOperation};
use serde::Deserialize;
use std::path::PathBuf;

pub struct IngressService{ingress:Ingress,routes:LocalReviewRoutes,policy:RootPolicy,paths:WorkerPaths,scope:Scope,history:HistoryBinding,registry_path:PathBuf,key:Ed25519KeyPair,sessions:ServerSessions,generation:Option<production_controller::GenerationReviewSelection>,maintenance:Option<(Vec<String>,u32)>}
impl IngressService{
 pub fn new(ingress:Ingress,routes:LocalReviewRoutes,policy:RootPolicy,paths:WorkerPaths,scope:Scope,history:HistoryBinding,registry_path:PathBuf)->Result<Self,String>{
  // Registry is required per registered request, not to start an ingress
  // serving independently enrolled manual/standing read/list/run scopes.
  let key=ingress.server_key().map_err(|_|"Server identity refused")?;
  Ok(Self{ingress,routes,policy,paths,scope,history,registry_path,key,sessions:ServerSessions::new(),generation:None,maintenance:None})
 }
 pub fn with_generation(mut self,generation:production_controller::GenerationReviewSelection)->Result<Self,String>{self.paths=generation.active_status_paths(&self.paths).map_err(|_|"Active status snapshot refused")?;self.generation=Some(generation);Ok(self)}
 pub fn with_maintenance(mut self,args:Vec<String>,core_pid:u32)->Result<Self,String>{if args.len()!=19||core_pid<=1||self.generation.is_none(){return Err("Exact generation maintenance context required".into())}self.maintenance=Some((args,core_pid));Ok(self)}
 fn maintenance_blocks(&self)->bool{self.maintenance.as_ref().is_some_and(|(args,pid)|crate::core_artifact_install::maintenance::blocks_submissions(args,*pid).unwrap_or(true))}
 pub fn public_key(&self)->String{https_ingress::public_key(&self.key)}
 pub fn handle(&mut self,method:&str,path:&str,body:&[u8])->(u16,serde_json::Value){
  #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Challenge{nonce:String}
  let denied=|code,status:&str|(code,serde_json::json!({"status":status}));
  if method=="GET"&&path=="/health"{return (200,serde_json::json!({"status":"ok","service":"eclipse-https-ingress","protocol":1,"server_public_key":self.public_key()}))}
  if method=="POST"&&path=="/v1/challenge"{
   let c:Challenge=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_challenge")};
   return match https_ingress::challenge(&self.key,&c.nonce){Ok(v)=>(200,v),Err(_)=>denied(400,"invalid_challenge")}
  }
  if method=="POST"&&path=="/v2/hello"{
   let hello=match ClientHello::parse(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_handshake")};
   let pin=match self.ingress.parity_client_pin(&hello.provider){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
   let now=match crate::approved_runner::unix_now(){Ok(v)=>v,Err(_)=>return denied(503,"clock_unavailable")};
   return match self.sessions.begin(&hello,&pin,&self.key,now){
    Ok(v)=>(200,serde_json::to_value(v).unwrap_or(serde_json::Value::Null)),Err(_)=>denied(403,"handshake_refused")
   }
  }
  if method=="POST"&&matches!(path,"/v2/submit"|"/v2/status"){
   let(operation,op)=if path=="/v2/submit"{(SecureOperation::Submit,Operation::Submit)}else{(SecureOperation::Status,Operation::Status)};
   let message=match EncryptedMessage::parse_request(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_encrypted_request")};
   let now=match crate::approved_runner::unix_now(){Ok(v)=>v,Err(_)=>return denied(503,"clock_unavailable")};
   let(provider,client_pin,plain,sealer)=match self.sessions.accept(&message,operation,now){Ok(v)=>v,Err(_)=>return denied(403,"encrypted_request_refused")};
   let (e,delivery)=match serde_json::from_slice::<Envelope>(&plain){Ok(v)=>(v,None),Err(_)=>{
    if op!=Operation::Status{return denied(403,"authorization_refused")}
    let a:https_ingress::DeliveryAckEnvelope=match serde_json::from_slice(&plain){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};(a.envelope.clone(),Some(a))
   }};
   // The signer in the encrypted payload must be the SAME provider as the
   // one-shot handshake. A valid signed inner request from another lane
   // cannot be injected into this session or enter the durable inbox.
   let parsed:serde_json::Value=match serde_json::from_str(&e.payload_json){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
   if parsed["provider"].as_str()!=Some(provider.as_str())||self.ingress.parity_client_pin(&provider).ok().as_deref()!=Some(client_pin.as_str()){return denied(403,"authorization_refused")}
   let registry=RegisteredRegistry::load(&self.registry_path,&self.routes,&self.policy).ok();
   let v=match self.ingress.authenticate_parity(registry.as_ref(),op,&e){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
   let state_value=|name:&str|serde_json::json!({"status":name,"id":v.request().id,"fingerprint":v.request().fingerprint});
   let historical_profile=match v.historical_profile_status(&self.ingress){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
   if historical_profile&&(op!=Operation::Status||delivery.is_some()){return denied(403,"authorization_refused")}
   let mut forced=None;
   if op==Operation::Submit{
    if self.maintenance_blocks(){forced=Some((503,state_value("busy")));}
    if let Some(generation)=self.generation.as_ref(){
     match generation.is_retired_id(&v.request().id){
      Ok(false)=>(),Ok(true)=>forced=Some((409,state_value("review_required"))),
      Err(_)=>forced=Some((503,state_value("busy")))
     }
    }
    if forced.is_none(){match self.ingress.submit_parity(registry.as_ref(),&e){
     Ok(exact) if exact.binding()==v.binding()=>(),
     Err(https_ingress::Error::Conflict)=>forced=Some((409,state_value("review_required"))),
     Err(https_ingress::Error::Storage|https_ingress::Error::Busy|https_ingress::Error::Capacity)=>forced=Some((503,state_value("busy"))),
     _=>return denied(403,"authorization_refused")
    }}
   }
   let (mut code,mut state)=if let Some(f)=forced{f}else{
    let retired=if op==Operation::Status{self.generation.as_ref().map(|g|g.retained_status(&self.paths,&self.scope,&self.history,&self.ingress,&v)).transpose()}else{Ok(None)};
    let value=match retired{Ok(Some(Some(state)))=>state,Err(_)=>state_value("review_required"),_ if historical_profile=>state_value("review_required"),_=>production_controller::https_status(&self.paths,&self.routes,&self.scope,&self.history,&self.policy,&self.ingress,&v).unwrap_or_else(|_|state_value("review_required"))};
    let code=match value["status"].as_str(){Some("busy")=>503,Some("review_required")=>409,_=>200};(code,value)
   };
   if let Some(ack)=delivery{
    match self.ingress.record_client_delivery(&v,&ack,&state,&client_pin){
     Ok(())=>{state["delivery_acknowledged"]=true.into();},
     Err(https_ingress::Error::Storage|https_ingress::Error::Busy|https_ingress::Error::Capacity)=>{state=state_value("busy");code=503;},
     Err(_)=>{state=state_value("review_required");code=409;}
    }
   }
   if let Some(obj)=state.as_object_mut(){obj.insert("scope_binding".into(),serde_json::json!(v.binding()));}
   let signed=match https_ingress::signed_parity_result(&self.key,&state){Ok(v)=>v,Err(_)=>return denied(503,"receipt_unavailable")};
   let bytes=match serde_json::to_vec(&signed){Ok(v)=>v,Err(_)=>return denied(503,"receipt_unavailable")};
   return match sealer.seal(&bytes){Ok(v)=>(code,serde_json::to_value(v).unwrap_or(serde_json::Value::Null)),Err(_)=>denied(503,"receipt_unavailable")}
  }
  let op=match(method,path){("POST","/v1/submit")=>Operation::Submit,("POST","/v1/status")=>Operation::Status,_=>return denied(404,"not_found")};
  let envelope:Envelope=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_request")};
  let registry=match RegisteredRegistry::load(&self.registry_path,&self.routes,&self.policy){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
  if op==Operation::Submit&&self.maintenance_blocks(){return denied(503,"busy")}
  let validated=match op{Operation::Submit=>self.ingress.submit(&registry,&envelope),Operation::Status=>self.ingress.authenticate(&registry,op,&envelope)};
  let v=match validated{
   Ok(v)=>v,Err(https_ingress::Error::Conflict)=>return denied(409,"request_conflict"),
   Err(https_ingress::Error::Capacity)=>return denied(429,"inbox_capacity"),
   Err(https_ingress::Error::Storage|https_ingress::Error::Busy)=>return denied(503,"inbox_unavailable"),
   Err(_)=>return denied(403,"authorization_refused")
  };
  let mut state=match production_controller::https_status(&self.paths,&self.routes,&self.scope,&self.history,&self.policy,&self.ingress,&v){Ok(v)=>v,Err(_)=>serde_json::json!({"status":"review_required","id":v.request().id,"fingerprint":v.request().fingerprint})};
  if let Some(obj)=state.as_object_mut(){obj.insert("scope_binding".into(),serde_json::json!(v.binding()));}
  let code=match state["status"].as_str(){Some("busy")=>503,Some("review_required")=>409,_=>200};
  match https_ingress::signed_result(&self.key,&state){Ok(v)=>(code,v),Err(_)=>denied(503,"receipt_unavailable")}
 }
}
