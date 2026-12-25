//! Conservative ordinary SHA-1 Git v2 index tree calculation for exact
//! commit preflight. No git write-tree mutation before the one-use permit.
use ring::digest::{Context,SHA1_FOR_LEGACY_USE_ONLY};
use std::collections::BTreeMap;
type R<T>=Result<T,()>;
fn digest(raw:&[u8])->[u8;20]{let mut h=Context::new(&SHA1_FOR_LEGACY_USE_ONLY);h.update(raw);h.finish().as_ref().try_into().expect("sha1")}
fn hex(x:&[u8])->String{x.iter().map(|v|format!("{v:02x}")).collect()}
fn be32(x:&[u8])->R<u32>{Ok(u32::from_be_bytes(x.try_into().map_err(|_|())?))}
#[derive(Default)]struct Dir(BTreeMap<Vec<u8>,Node>);
enum Node{File{mode:u32,id:[u8;20]},Tree(Dir)}
fn insert(dir:&mut Dir,parts:&[&[u8]],mode:u32,id:[u8;20])->R<()>{let (name,sub)=parts.split_first().ok_or(())?;if sub.is_empty(){if dir.0.insert(name.to_vec(),Node::File{mode,id}).is_some(){return Err(())}return Ok(())}
 let n=dir.0.entry(name.to_vec()).or_insert_with(||Node::Tree(Dir::default()));let Node::Tree(d)=n else{return Err(())};insert(d,sub,mode,id)}
fn tree(d:&Dir)->[u8;20]{let mut ent=d.0.iter().map(|(n,v)|{let mut key=n.clone();if matches!(v,Node::Tree(_)){key.push(b'/')} (key,n,v)}).collect::<Vec<_>>();ent.sort_by(|a,b|a.0.cmp(&b.0));let mut raw=vec![];
 for(_,name,node)in ent{let(mode,id)=match node{Node::File{mode,id}=>(format!("{mode:o}"),*id),Node::Tree(dir)=>("40000".into(),tree(dir))};raw.extend(mode.as_bytes());raw.push(b' ');raw.extend(name);raw.push(0);raw.extend(id)}
 let mut h=Context::new(&SHA1_FOR_LEGACY_USE_ONLY);h.update(format!("tree {}\0",raw.len()).as_bytes());h.update(&raw);h.finish().as_ref().try_into().expect("tree sha1")}
fn safe_path(name:&[u8])->R<Vec<&[u8]>>{let text=std::str::from_utf8(name).map_err(|_|())?;if text.len()>1024||text.chars().any(char::is_control)||text.contains('\\'){return Err(())}let parts=name.split(|x|*x==b'/').collect::<Vec<_>>();if parts.len()>32||parts.iter().any(|p|p.is_empty()||*p==b"."||*p==b".."||p.eq_ignore_ascii_case(b".git")){return Err(())}Ok(parts)}
pub(crate) fn exact_index_tree(raw:&[u8])->R<String>{
 if raw.len()<32||raw.len()>16*1024*1024||&raw[..4]!=b"DIRC"||be32(&raw[4..8])?!=2{return Err(())}
 let end=raw.len()-20;if digest(&raw[..end]).as_slice()!=&raw[end..]{return Err(())}
 let count=be32(&raw[8..12])?as usize;if count>100_000{return Err(())}
 let mut pos=12usize;let mut dir=Dir::default();let mut prev:Option<Vec<u8>>=None;
 for _ in 0..count{let start=pos;let fixed=raw.get(pos..pos.checked_add(62).ok_or(())?).ok_or(())?;if pos+62>end{return Err(())}
  let mode=be32(&fixed[24..28])?;if !matches!(mode,0o100644|0o100755){return Err(())}
  let flags=u16::from_be_bytes(fixed[60..62].try_into().map_err(|_|())?);if flags&0xf000!=0{return Err(())}
  let id:[u8;20]=fixed[40..60].try_into().map_err(|_|())?;if id.iter().all(|x|*x==0){return Err(())}
  pos+=62;let len=raw.get(pos..end).ok_or(())?.iter().position(|b|*b==0).ok_or(())?;if flags&0x0fff!=0x0fff&&(flags&0x0fff)as usize!=len{return Err(())}
  let name=&raw[pos..pos+len];if prev.as_ref().is_some_and(|p|p.as_slice()>=name){return Err(())}prev=Some(name.to_vec());insert(&mut dir,&safe_path(name)?,mode,id)?;
  let used=62+len+1;let padded=(used+7)&!7;pos=start.checked_add(padded).ok_or(())?;if pos>end||raw[start+used..pos].iter().any(|x|*x!=0){return Err(())}
 }
 // TREE cache extension is optional and ignored; unknown extensions fail
 // closed (split/sparse indexes are deliberately unsupported).
 while pos<end{let header=raw.get(pos..pos.checked_add(8).ok_or(())?).ok_or(())?;if &header[..4]!=b"TREE"{return Err(())}let len=be32(&header[4..8])?as usize;pos=pos.checked_add(8).and_then(|x|x.checked_add(len)).ok_or(())?;if pos>end{return Err(())}}
 Ok(hex(&tree(&dir)))
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn real_git_index_matches_tree_without_mutation(){use std::{fs,process::Command};let mut nonce=[0;8];getrandom::getrandom(&mut nonce).unwrap();let p=std::env::temp_dir().join(format!("trusted-index-{}",hex(&nonce)));fs::create_dir(&p).unwrap();struct Cleanup(std::path::PathBuf);impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}let _cleanup=Cleanup(p.clone());let run=|args:&[&str]|{let o=Command::new("git").current_dir(&p).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&p).args(args).output().unwrap();assert!(o.status.success());String::from_utf8(o.stdout).unwrap()};run(&["init","-q"]);fs::create_dir_all(p.join("foo/bar")).unwrap();for n in ["a.txt","foo.txt","foo/bar/data.txt","foo/x.rs"]{fs::write(p.join(n),n).unwrap()}run(&["add","--","a.txt","foo.txt","foo/bar/data.txt","foo/x.rs"]);let raw=fs::read(p.join(".git/index")).unwrap();let ours=exact_index_tree(&raw).unwrap();assert_eq!(fs::read(p.join(".git/index")).unwrap(),raw);assert_eq!(ours,run(&["write-tree"]).trim());let raw=fs::read(p.join(".git/index")).unwrap();assert_eq!(ours,exact_index_tree(&raw).unwrap());let mut corrupt=raw.clone();corrupt[20]^=1;assert!(exact_index_tree(&corrupt).is_err());}
}
