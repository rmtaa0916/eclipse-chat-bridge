//! Reusable bounded ingress HTTP handler. No execution, approval or Docs writes.
#![cfg(target_os="linux")]
use crate::{https_ingress::{self,Ingress,Envelope,Operation},production_review::{LocalReviewRoutes,RootPolicy},installed_recipes::RegisteredRegistry,production_controller::{self,WorkerPaths},global_admission::{HistoryBinding,Scope}};
use ring::signature::Ed25519KeyPair;
use serde::Deserialize;
use std::path::PathBuf;

pub struct IngressService{ingress:Ingress,routes:LocalReviewRoutes,policy:RootPolicy,paths:WorkerPaths,scope:Scope,history:HistoryBinding,registry_path:PathBuf,key:Ed25519KeyPair}
impl IngressService{
 pub fn new(ingress:Ingress,routes:LocalReviewRoutes,policy:RootPolicy,paths:WorkerPaths,scope:Scope,history:HistoryBinding,registry_path:PathBuf)->Result<Self,String>{
  RegisteredRegistry::load(&registry_path,&routes,&policy).map_err(|_|"Registry unavailable")?;
  let key=ingress.server_key().map_err(|_|"Server identity refused")?;
  Ok(Self{ingress,routes,policy,paths,scope,history,registry_path,key})
 }
 pub fn public_key(&self)->String{https_ingress::public_key(&self.key)}
 pub fn handle(&mut self,method:&str,path:&str,body:&[u8])->(u16,serde_json::Value){
  #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct Challenge{nonce:String}
  let denied=|code,status:&str|(code,serde_json::json!({"status":status}));
  if method=="GET"&&path=="/health"{return (200,serde_json::json!({"status":"ok","service":"eclipse-https-ingress","protocol":1,"server_public_key":self.public_key()}))}
  if method=="POST"&&path=="/v1/challenge"{
   let c:Challenge=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_challenge")};
   return match https_ingress::challenge(&self.key,&c.nonce){Ok(v)=>(200,v),Err(_)=>denied(400,"invalid_challenge")}
  }
  let op=match(method,path){("POST","/v1/submit")=>Operation::Submit,("POST","/v1/status")=>Operation::Status,_=>return denied(404,"not_found")};
  let envelope:Envelope=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return denied(400,"invalid_request")};
  let registry=match RegisteredRegistry::load(&self.registry_path,&self.routes,&self.policy){Ok(v)=>v,Err(_)=>return denied(403,"authorization_refused")};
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
