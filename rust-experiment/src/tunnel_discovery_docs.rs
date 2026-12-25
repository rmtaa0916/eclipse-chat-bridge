//! Dedicated discovery-document publisher. No production Bridge document
//! writes, no credential material in discovery, strict full-layout checking.
use crate::{auth::{AuthProvider,GoogleRefresh,AuthError},docs_http::GoogleDocsTransport,docs_sync::{Snapshot,Patch,Transport},tunnel_discovery::{SignedRecord,Error,Result}};
use std::{io::Read,path::Path,time::Duration};
pub const MARKER:&str="ECLIPSE_TUNNEL_DISCOVERY_STAGING_V1";
pub const START:&str="[ECLIPSE DISCOVERY START]";
pub const END:&str="[ECLIPSE DISCOVERY END]";
fn auth_error(e:AuthError)->Error{match e{AuthError::Unavailable=>Error::Network,_=>Error::Authentication}}
fn valid_id(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
#[derive(Debug,Clone)]pub struct Layout{pub previous:Option<SignedRecord>,pub start:usize,pub end:usize}
pub fn layout(doc:&Snapshot,id:&str)->Result<Layout>{
 if doc.id!=id||doc.revision.is_empty(){return Err(Error::Document)}
 let mut text=String::new();let mut pos=1;
 for r in &doc.runs{if r.start!=pos||r.end!=r.start+r.text.encode_utf16().count(){return Err(Error::Document)}text.push_str(&r.text);pos=r.end;}
 if text.len()>4096||!text.ends_with('\n'){return Err(Error::Document)}
 let lines:Vec<_>=text.lines().collect();
 if lines.len()!=4||lines[0]!=MARKER||lines[1]!=START||lines[3]!=END{return Err(Error::Document)}
 let previous=if lines[2]=="UNPUBLISHED"{None}else{Some(SignedRecord::parse(lines[2])?)};
 let start=1+MARKER.len()+1+START.len()+1;let end=start+lines[2].encode_utf16().count();
 Ok(Layout{previous,start,end})
}
pub trait Publisher{fn read(&mut self)->Result<Option<SignedRecord>>;fn publish(&mut self,record:&SignedRecord)->Result<()>;}
pub struct DocsPublisher{
 id:String,owner_pin:String,server_pin:String,auth:AuthProvider<GoogleRefresh>,agent:ureq::Agent
}
impl DocsPublisher{
 pub fn open(id:&str,production_ids:&[String],auth_dir:&Path,owner_pin:&str,server_pin:&str)->Result<Self>{
  if !valid_id(id)||production_ids.len()!=2||production_ids[0]==production_ids[1]||production_ids.iter().any(|p|!valid_id(p)||p==id){return Err(Error::Document)}
  crate::tunnel_discovery::bytes::<32>(owner_pin)?;crate::tunnel_discovery::bytes::<32>(server_pin)?;
  Ok(Self{id:id.into(),owner_pin:owner_pin.into(),server_pin:server_pin.into(),
   auth:AuthProvider::open(auth_dir,GoogleRefresh::default()).map_err(auth_error)?,
   agent:ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(10)).build()})
 }
 fn fetch(&mut self)->Result<Snapshot>{
  for attempt in 0..2{
   let token=self.auth.access_token().map_err(auth_error)?.to_owned();
   let mut adapter=GoogleDocsTransport::new(&self.id,&self.id,token).map_err(|_|Error::Document)?;
   match adapter.fetch(&self.id){Ok(doc)=>return Ok(doc),Err(_)=>{
    if attempt==0&&adapter.last_diagnostic().is_some_and(|e|e.issue==crate::docs_http::HttpIssue::Status(401)){self.auth.invalidate();continue}
    return Err(match adapter.last_diagnostic().map(|e|e.issue){
      Some(crate::docs_http::HttpIssue::Status(401|403))=>Error::Authentication,
      Some(crate::docs_http::HttpIssue::Network|crate::docs_http::HttpIssue::Status(429|500..=599))=>Error::Network,
      _=>Error::Document
    })
   }}
  }Err(Error::Network)
 }
 fn check_old(&self,old:&Layout,new:&SignedRecord)->Result<bool>{
  new.verify_signature(&self.owner_pin,&self.server_pin)?;
  if let Some(old)=&old.previous{
   old.verify_signature(&self.owner_pin,&self.server_pin)?;
   if old==new{return Ok(false)}
   if old.record.generation>=new.record.generation||old.record.revoked{return Err(Error::Rollback)}
  }Ok(true)
 }
}
impl Publisher for DocsPublisher{
 fn read(&mut self)->Result<Option<SignedRecord>>{
  let doc=self.fetch()?;let old=layout(&doc,&self.id)?;
  if let Some(v)=&old.previous{v.verify_signature(&self.owner_pin,&self.server_pin)?;}Ok(old.previous)
 }
 fn publish(&mut self,record:&SignedRecord)->Result<()>{
  let doc=self.fetch()?;let old=layout(&doc,&self.id)?;
  if !self.check_old(&old,record)?{return Ok(())}
  let patch=Patch{required_revision:doc.revision,start:old.start,end:old.end,insert:serde_json::to_string(record).map_err(|_|Error::Invalid)?};
  let body=patch.batch_update().to_string();
  if body.len()>8192{return Err(Error::Invalid)}
  let token=self.auth.access_token().map_err(auth_error)?.to_owned();
  let url=format!("https://docs.googleapis.com/v1/documents/{}:batchUpdate",self.id);
  let response=self.agent.post(&url).set("Authorization",&format!("Bearer {token}")).set("Content-Type","application/json").send_string(&body);
  // Retry the exact same signed generation only when networking failed
  // and authenticated readback is still exactly the prior value. A definite
  // rejected revision, unknown competing value or changed marker never
  // authorizes a fresh write. Exact target readback is always success.
  let transient=match response{
   Ok(response)=>{let mut sink=Vec::new();let read=response.into_reader().take(8193).read_to_end(&mut sink);read.is_err()||sink.len()>8192},
   Err(ureq::Error::Status(401,_))=>{self.auth.invalidate();true},
   Err(ureq::Error::Status(429|500..=599,_))|Err(ureq::Error::Transport(_))=>true,
   Err(_)=>false
  };
  publication_outcome(old.previous.as_ref(),record,self.read()?.as_ref(),transient)

 }
}
fn publication_outcome(old:Option<&SignedRecord>,wanted:&SignedRecord,observed:Option<&SignedRecord>,transient:bool)->Result<()>{
 if observed==Some(wanted){return Ok(())}
 if transient&&observed==old{return Err(Error::Network)}
 Err(Error::Conflict)
}
#[cfg(test)]mod tests{
 use super::*;use crate::docs_sync::TextRun;
 fn doc(text:&str)->Snapshot{Snapshot{id:"fixture".into(),title:"isolated".into(),revision:"r1".into(),runs:vec![TextRun{start:1,end:1+text.encode_utf16().count(),text:text.into()}]}}
 #[test]fn consent_and_scope_errors_do_not_retry(){assert_eq!(auth_error(AuthError::ConsentRequired),Error::Authentication);assert_eq!(auth_error(AuthError::Scope),Error::Authentication);assert_eq!(auth_error(AuthError::Unavailable),Error::Network);}
 #[test]fn retry_only_exact_prior_on_transient_network(){
  use crate::tunnel_discovery::Record;use ring::signature::Ed25519KeyPair;
  let key=Ed25519KeyPair::from_seed_unchecked(&[9;32]).unwrap();let server=crate::tunnel_discovery::public_key(&key);
  let record=|g|SignedRecord::sign(Record::unavailable(g,"11".repeat(16),100,server.clone()).unwrap(),&key).unwrap();
  let old=record(1);let new=record(2);let other=record(3);
  assert_eq!(publication_outcome(Some(&old),&new,Some(&new),true),Ok(()));
  assert_eq!(publication_outcome(Some(&old),&new,Some(&old),true),Err(Error::Network));
  assert_eq!(publication_outcome(Some(&old),&new,Some(&old),false),Err(Error::Conflict));
  assert_eq!(publication_outcome(Some(&old),&new,Some(&other),true),Err(Error::Conflict));
 }
 #[test]fn only_dedicated_full_doc_scope_and_revision(){let text=format!("{MARKER}\n{START}\nUNPUBLISHED\n{END}\n");let d=doc(&text);let l=layout(&d,"fixture").unwrap();assert_eq!(&text[l.start-1..l.end-1],"UNPUBLISHED");assert!(layout(&d,"wrong").is_err());assert!(layout(&doc(&(text.clone()+"user text\n")),"fixture").is_err());assert!(layout(&doc(&text.replace("UNPUBLISHED","UNPUBLISHED\nUNPUBLISHED")),"fixture").is_err());}
}
