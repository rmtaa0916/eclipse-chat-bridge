//! Inert V1 syntax inventory; production parser/dispatcher intentionally do
//! not recognize this action yet. Exact selectors are not authorization.
use super::*;
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct RegisteredRequest{pub protocol:Protocol,pub id:String,pub recipe_id:String,pub recipe_digest:String,pub fingerprint:String,pub payload:Value}
pub fn parse_registered(p:Protocol,raw:&str)->Result<RegisteredRequest,Error>{
 if raw.len()>2048{return Err(Error::RequestTooLarge)}
 let(id,m)=decode_request(p,raw)?;
 if string(&m,"action")?!="run_registered"{return Err(Error::UnsupportedAction)}
 allow_fields(&m,&["recipe_id","recipe_digest","device_requirement"],p)?;
 if m.get("device_requirement").and_then(Value::as_str)!=Some("background"){return Err(Error::InvalidField)}
 let recipe_id=string(&m,"recipe_id")?;let recipe_digest=string(&m,"recipe_digest")?;
 if !valid_id(recipe_id)||recipe_digest.len()!=64||!recipe_digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::InvalidField)}
 let mut h=Sha256::new();h.update(b"eclipse-docs-registered-selector-v1\n");h.update(match p{Protocol::Chatgpt=>b"chatgpt\n".as_slice(),Protocol::Gemini=>b"gemini\n".as_slice()});h.update(python_fingerprint(&m)?.as_bytes());
 Ok(RegisteredRequest{protocol:p,id,recipe_id:recipe_id.into(),recipe_digest:recipe_digest.into(),fingerprint:format!("{:x}",h.finalize()),payload:Value::Object(m)})
}
#[cfg(test)]mod tests{
 use super::*;use serde_json::json;
 #[test]fn exact_selector_both_providers_and_old_dispatch_refused(){
  let input=json!({"id":"registered-request-01","action":"run_registered","recipe_id":"registered-recipe-01","recipe_digest":"a".repeat(64),"device_requirement":"background"});
  let a=parse_registered(Protocol::Chatgpt,&input.to_string()).unwrap();
  let b=parse_registered(Protocol::Gemini,&input.to_string()).unwrap();
  assert_ne!(a.fingerprint,b.fingerprint);
  assert!(parse_request(Protocol::Chatgpt,&input.to_string()).is_err());
  assert!(extended::parse_extended_request(Protocol::Chatgpt,&input.to_string()).is_err());
  let mut changed=input.clone();changed["recipe_digest"]=json!("b".repeat(64));
  assert_ne!(parse_registered(Protocol::Chatgpt,&changed.to_string()).unwrap().fingerprint,a.fingerprint);
  for (key,v) in [("argv",json!(["bad"])),("tool",json!("git")),("cwd",json!("/root/projects")),("device_requirement",json!("awake")),("profile_digest",json!("a".repeat(64)))]{
   let mut x=input.clone();x[key]=v;assert!(parse_registered(Protocol::Chatgpt,&x.to_string()).is_err());
  }
  assert!(parse_registered(Protocol::Chatgpt,&input.to_string().replace("\"action\":\"run_registered\"","\"action\":\"run_registered\",\"action\":\"run_registered\"")).is_err());
 }
}
