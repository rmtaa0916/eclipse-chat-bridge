//! Private, write-once host registry for one canonical local pool per Doc.
//! Trusted local operators configure one shared registry. Neither Docs text
//! nor an input request may choose a registry, root or alternate owner.
use crate::protocol::Protocol;
use std::{fs::{self,File,OpenOptions},io::{Read,Write},
    os::unix::fs::{MetadataExt,OpenOptionsExt,PermissionsExt},path::{Path,PathBuf}};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]pub enum Error{Unsafe,Conflict,Unavailable}
type Result<T>=std::result::Result<T,Error>;
fn uid()->u32{unsafe{libc::geteuid()}}
fn doc_ok(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn dir_ok(p:&Path)->bool{
    p.is_absolute()&&p.canonicalize().ok().as_deref()==Some(p)&&
    fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==uid()&&m.permissions().mode()&0o777==0o700)
}
fn separated(a:&Path,b:&Path)->bool{!a.starts_with(b)&&!b.starts_with(a)}
pub struct Registry{root:PathBuf}
impl Registry{
    pub fn open(path:&Path)->Result<Self>{
        if !dir_ok(path)||!path.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-docs-bindings")){return Err(Error::Unsafe)}
        Ok(Self{root:path.into()})
    }
    fn key(&self,id:&str)->Result<PathBuf>{
        if !doc_ok(id)||!dir_ok(&self.root){return Err(Error::Unsafe)}
        Ok(self.root.join(format!("{id}.json")))
    }
    fn expected(&self,id:&str,serial:&str,root:&Path,fixture:&Path,provider:Protocol)->Result<Vec<u8>>{
        if !doc_ok(id)||!doc_ok(serial)||id==serial||!dir_ok(root)||!fixture.is_absolute()||
           fixture.parent().and_then(|p|p.canonicalize().ok()).as_deref()!=fixture.parent()||
           !separated(&self.root,root)||!separated(&self.root,fixture)||!separated(root,fixture){
            return Err(Error::Unsafe)
        }
        let r=root.to_str().ok_or(Error::Unsafe)?;let f=fixture.to_str().ok_or(Error::Unsafe)?;
        let p=match provider{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"};
        serde_json::to_vec(&serde_json::json!({"version":1,"document":id,"serial":serial,"pool":r,"fixture":f,"provider":p})).map_err(|_|Error::Unsafe)
    }
    /// Atomic create-new. Any incomplete prior creation blocks rather than
    /// selecting a new route or erasing the original binding.
    pub fn bind_new(&self,id:&str,serial:&str,root:&Path,fixture:&Path,provider:Protocol)->Result<()>{
        let path=self.key(id)?;let expected=self.expected(id,serial,root,fixture,provider)?;
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|e|{
            if e.kind()==std::io::ErrorKind::AlreadyExists{Error::Conflict}else{Error::Unavailable}
        })?;
        file.write_all(&expected).and_then(|_|file.sync_all()).map_err(|_|Error::Unavailable)?;
        File::open(&self.root).and_then(|f|f.sync_all()).map_err(|_|Error::Unavailable)?;
        Ok(())
    }
    pub fn verify(&self,id:&str,serial:&str,root:&Path,fixture:&Path,provider:Protocol)->Result<()>{
        if !dir_ok(fixture){return Err(Error::Unsafe)}
        let path=self.key(id)?;let expected=self.expected(id,serial,root,fixture,provider)?;
        let md=fs::symlink_metadata(&path).map_err(|_|Error::Unavailable)?;
        let safe=|m:&fs::Metadata|m.is_file()&&m.nlink()==1&&m.uid()==uid()&&m.permissions().mode()&0o777==0o600&&m.len()<=8192;
        if !safe(&md){return Err(Error::Unsafe)}
        let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|Error::Unavailable)?;
        let opened=f.metadata().map_err(|_|Error::Unavailable)?;
        if !safe(&opened)||opened.ino()!=md.ino()||opened.dev()!=md.dev(){return Err(Error::Unsafe)}
        let mut bytes=Vec::new();f.take(8193).read_to_end(&mut bytes).map_err(|_|Error::Unavailable)?;
        if bytes!=expected{return Err(Error::Conflict)}Ok(())
    }
}
#[cfg(test)]
mod tests{
 use super::*;use std::os::unix::fs::DirBuilderExt;
 const DOC:&str="synthetic-pool-document-001";const SERIAL:&str="synthetic-serial-document-002";
 struct Fixture(PathBuf);impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn dir(p:&Path){fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
 fn fixture()->Fixture{
  let mut rnd=[0u8;8];getrandom::getrandom(&mut rnd).unwrap();
  let p=std::env::temp_dir().join(format!("rust-binding-fixture-{}-{}",std::process::id(),u64::from_ne_bytes(rnd)));dir(&p);Fixture(p.canonicalize().unwrap())
 }
 #[test]fn duplicate_roots_and_provider_denied(){
  let f=fixture();let registry=f.0.join("rust-docs-bindings-test");dir(&registry);let p=f.0.join("pool");dir(&p);let alt=f.0.join("alt");dir(&alt);let l=f.0.join("lock");dir(&l);
  let r=Registry::open(&registry).unwrap();r.bind_new(DOC,SERIAL,&p,&l,Protocol::Chatgpt).unwrap();r.verify(DOC,SERIAL,&p,&l,Protocol::Chatgpt).unwrap();
  assert_eq!(r.bind_new(DOC,SERIAL,&alt,&l,Protocol::Chatgpt),Err(Error::Conflict));
  assert_eq!(r.verify(DOC,SERIAL,&alt,&l,Protocol::Chatgpt),Err(Error::Conflict));
  assert_eq!(r.verify(DOC,SERIAL,&p,&l,Protocol::Gemini),Err(Error::Conflict));
 }
 #[test]fn missing_or_unsafe_binding_refused(){
  let f=fixture();let registry=f.0.join("rust-docs-bindings-test");dir(&registry);let p=f.0.join("pool");dir(&p);let l=f.0.join("lock");dir(&l);
  let r=Registry::open(&registry).unwrap();assert!(r.verify(DOC,SERIAL,&p,&l,Protocol::Chatgpt).is_err());
  std::os::unix::fs::symlink("/dev/null",registry.join(format!("{DOC}.json"))).unwrap();
  assert!(r.verify(DOC,SERIAL,&p,&l,Protocol::Chatgpt).is_err());
  assert!(r.bind_new(DOC,SERIAL,&p,&l,Protocol::Chatgpt).is_err());
 }
}
