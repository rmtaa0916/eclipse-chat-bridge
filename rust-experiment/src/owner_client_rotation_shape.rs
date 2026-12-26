//! SOURCE-ONLY shape guard for an owner-approved *replacement* of a lost
//! client pin. Not a rotation command; does not sign, activate, enroll or
//! modify live state. Integrate with the existing exact generation review,
//! owner signature, proof-of-possession, retained-history and V3 rebind gates.
//! The active release's one-key-per-provider invariant is preserved.
use serde_json::Value;
#[derive(Debug)] pub enum RotationShapeError { Malformed, Pin, Provider, ScopeChanged, Expired }
type R<T> = Result<T, RotationShapeError>;
fn valid_pin(s:&str)->bool{
 s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s.bytes().any(|b|b!=b'0')
}
/// Accept only the exact pre-validated old and successor parity policy
/// values. A trusted typed parser and existing signature verification must
/// reject duplicate fields or unsupported schemas before calling this.
/// No new rights, mode, roots, recipes, route, profile, expiry or other
/// provider may change in this rotation.
pub fn validate_single_provider_replacement(
 old:&Value,new:&Value,provider:&str,old_pin:&str,new_pin:&str,now:u64
)->R<()>{
 if !matches!(provider,"chatgpt"|"gemini"){return Err(RotationShapeError::Provider);}
 if !valid_pin(old_pin)||!valid_pin(new_pin)||old_pin==new_pin{return Err(RotationShapeError::Pin);}
 let expiry=old.get("expires_at").and_then(Value::as_u64).ok_or(RotationShapeError::Malformed)?;
 if expiry<=now{return Err(RotationShapeError::Expired);}
 let mut exact=old.clone();
 let rows=exact.get_mut("rules").and_then(Value::as_array_mut).ok_or(RotationShapeError::Malformed)?;
 let mut changed=0usize;
 for row in rows{
   let p=row.get("provider").and_then(Value::as_str).ok_or(RotationShapeError::Malformed)?.to_owned();
   let k=row.get("client_public_key").and_then(Value::as_str).ok_or(RotationShapeError::Malformed)?.to_owned();
   if p==provider{
     if k!=old_pin{return Err(RotationShapeError::Pin);}
     row.as_object_mut().ok_or(RotationShapeError::Malformed)?.insert("client_public_key".into(),Value::String(new_pin.into()));
     changed+=1;
   }else if k==new_pin||k==old_pin{return Err(RotationShapeError::Pin);}
 }
 if changed==0{return Err(RotationShapeError::Provider);}
 // Structural equality includes every other field, including the exact old
 // issue/expiry times and all historical and current capability bindings.
 if &exact!=new{return Err(RotationShapeError::ScopeChanged);}
 Ok(())
}
#[cfg(test)]mod tests{
 use super::*;use serde_json::json;
 #[test]fn only_pin_may_change(){
  let a="a".repeat(64);let b="b".repeat(64);let g="c".repeat(64);
  let old=json!({"schema_version":2,"issued_at":1,"expires_at":100,"route_digest":"r","root_policy_digest":"p",
   "rules":[{"provider":"chatgpt","client_public_key":a,"root_alias":"coldwatch-spatial","actions":["run_capability"]},
            {"provider":"gemini","client_public_key":g,"root_alias":"fixture-root","actions":["run_registered"]}],
   "registered_only":{"registry_digest":"old","recipes":[],"capability_scope":{"bindings":[]}}});
  let mut new=old.clone();new["rules"][0]["client_public_key"]=json!(b);
  assert!(validate_single_provider_replacement(&old,&new,"chatgpt",&a,&b,10).is_ok());
  let mut broadened=new.clone();broadened["rules"][0]["root_alias"]=json!("arbitrary-root");
  assert!(validate_single_provider_replacement(&old,&broadened,"chatgpt",&a,&b,10).is_err());
  let mut extended=new.clone();extended["expires_at"]=json!(200);
  assert!(validate_single_provider_replacement(&old,&extended,"chatgpt",&a,&b,10).is_err());
  assert!(validate_single_provider_replacement(&old,&new,"chatgpt",&a,&b,101).is_err());
 }
}
