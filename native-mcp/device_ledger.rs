use std::{fs::{self,OpenOptions},io::{self,Write},path::Path};
use std::os::unix::fs::OpenOptionsExt;
pub fn admit(root:&Path,id:&str,fingerprint:&str)->io::Result<bool>{
 if id.len()<8 || id.len()>96 || !id.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)) || id==".." || fingerprint.len()!=64 || !fingerprint.bytes().all(|b|b.is_ascii_hexdigit()){
 return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid operation identity"));
 }
 fs::create_dir_all(root)?;
 let path=root.join(id);
 match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path){
 Ok(mut f)=>{f.write_all(fingerprint.as_bytes())?;f.sync_all()?;fs::File::open(root)?.sync_all()?;Ok(true)},
 Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{
 if fs::read_to_string(path)?==fingerprint {Ok(false)} else {Err(io::Error::new(io::ErrorKind::AlreadyExists,"operation conflict"))}
 },Err(e)=>Err(e)
 }
}
#[cfg(test)] mod tests{
 use super::*;
 #[test] fn duplicate_and_conflict(){
 let p=std::env::temp_dir().join(format!("device-ledger-test-{}",std::process::id()));
 let a="a".repeat(64);let b="b".repeat(64);
 assert!(admit(&p,"operation-1",&a).unwrap());
 assert!(!admit(&p,"operation-1",&a).unwrap());
 assert!(admit(&p,"operation-1",&b).is_err());
 assert!(admit(&p,"../escape",&a).is_err());
 fs::remove_dir_all(p).unwrap();
 }
}
