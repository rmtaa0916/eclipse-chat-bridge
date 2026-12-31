//! Owner-local, signed, versioned Device Readiness V1 installer.
//! Not exposed as an MCP tool. Native owner approval is mandatory.
//! No service restarts; switching the version pointer alone never activates a running server.
use std::{env,fs::{self,File,OpenOptions},io::{self},os::unix::{fs::{symlink,PermissionsExt},io::AsRawFd},path::{Path,PathBuf},process::{Command,Stdio}};
const HOME:&str="/data/data/com.termux/files/home";
const KEY:&str="/data/data/com.termux/files/home/.local/share/eclipse-owner/native-release-public.pem";
const RELEASES:&str="/data/data/com.termux/files/home/.local/opt/eclipse-device-readiness";
unsafe extern "C"{fn flock(fd:i32,op:i32)->i32;}
struct Lock(File);
impl Drop for Lock{fn drop(&mut self){unsafe{flock(self.0.as_raw_fd(),8)};}}
fn lock(dir:&Path)->io::Result<Lock>{
    let f=OpenOptions::new().write(true).create(true).open(dir.join(".owner-release.lock"))?;
    if unsafe{flock(f.as_raw_fd(),6)}!=0{return Err(io::Error::other("owner release lock occupied"))}
    Ok(Lock(f))
}
fn err(msg:&str)->io::Error{io::Error::other(msg)}
fn sha(path:&Path)->io::Result<String>{
    let v=Command::new("/data/data/com.termux/files/usr/bin/sha256sum")
        .arg(path).stderr(Stdio::null()).output()?;
    if !v.status.success(){return Err(err("checksum command failed"))}
    let s=String::from_utf8(v.stdout).map_err(|_|err("invalid checksum output"))?;
    let h=s.split_whitespace().next().unwrap_or("");
    if h.len()!=64||!h.bytes().all(|b|b.is_ascii_hexdigit()){return Err(err("invalid checksum"))}
    Ok(h.to_owned())
}
#[derive(Clone)]
struct Manifest{commit:String,binary:String,appium:String,installer:String}
impl Manifest{
    fn parse(input:&str)->io::Result<Self>{
        let mut map=std::collections::BTreeMap::new();
        for line in input.lines(){
            let (k,v)=line.split_once('=').ok_or_else(||err("invalid manifest"))?;
            if map.insert(k.to_string(),v.to_string()).is_some(){return Err(err("duplicate manifest key"))}
        }
        if map.len()!=5 || map.get("format").map(String::as_str)!=Some("ECLIPSE_DEVICE_V1"){
            return Err(err("invalid manifest format"))
        }
        let get=|k|map.get(k).cloned().ok_or_else(||err("missing manifest field"));
        let out=Self{commit:get("commit")?,binary:get("binary_sha256")?,
            appium:get("appium_sha256")?,installer:get("installer_sha256")?};
        if out.commit.len()!=40||!out.commit.bytes().all(|b|b.is_ascii_hexdigit())
            || [&out.binary,&out.appium,&out.installer].iter().any(|s|
                s.len()!=64||!s.bytes().all(|b|b.is_ascii_hexdigit())){
            return Err(err("invalid manifest digests"))
        }
        Ok(out)
    }
}
fn checked(pkg:&Path)->io::Result<Manifest>{
    let meta=fs::symlink_metadata(pkg)?;
    if !meta.is_dir()||meta.file_type().is_symlink(){return Err(err("unsafe package directory"))}
    let manifest=pkg.join("manifest.txt");
    if !fs::symlink_metadata(&manifest)?.file_type().is_file(){return Err(err("unsafe manifest file"))}
    let text=fs::read_to_string(manifest)?;
    let m=Manifest::parse(&text)?;
    for (name,expected) in [("device-owner",&m.binary),("appium_server.py",&m.appium),
        ("device-installer",&m.installer)]{
        let f=pkg.join(name);
        let fm=fs::symlink_metadata(&f)?;
        if !fm.is_file()||fm.file_type().is_symlink()||sha(&f)?!=*expected{
            return Err(err("artifact hash mismatch"))
        }
    }
    Ok(m)
}
fn verify_owner(pkg:&Path)->io::Result<()>{
    // EL30 active-review.json is not a transferable signature or reusable grant.
    // This installer must verify its own artifact-bound owner signing authority.
    let key=Path::new(KEY);
    if !key.is_file(){return Err(err("OWNER_NATIVE_KEY_NOT_ENROLLED: owner review required"))}
    let signature=pkg.join("owner-approval.sig");
    if !signature.is_file(){return Err(err("OWNER_NATIVE_SIGNATURE_REQUIRED"))}
    let status=Command::new("/data/data/com.termux/files/usr/bin/openssl")
        .args(["pkeyutl","-verify","-rawin","-pubin","-inkey",KEY,"-in"])
        .arg(pkg.join("manifest.txt")).arg("-sigfile").arg(&signature)
        .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if !status.success(){return Err(err("OWNER_NATIVE_SIGNATURE_INVALID"))}
    Ok(())
}
fn install(pkg:&Path)->io::Result<()>{
    let m=checked(pkg)?;verify_owner(pkg)?;
    let home=Path::new(HOME);
    if !home.is_dir(){return Err(err("requires native Termux home"))}
    let base=Path::new(RELEASES);
    fs::create_dir_all(base.join("versions"))?;
    let _hold=lock(base)?;
    let target=base.join("versions").join(&m.commit);
    if target.exists(){
        checked(&target)?;
        verify_owner(&target)?;
        if sha(&target.join("manifest.txt"))?!=sha(&pkg.join("manifest.txt"))? {return Err(err("existing revision manifest mismatch"))}
    }else{
        let partial=base.join("versions").join(format!(".{}.installing",m.commit));
        fs::create_dir(&partial)?;
        for name in ["device-owner","device-installer","appium_server.py","manifest.txt","owner-approval.sig"]{
            fs::copy(pkg.join(name),partial.join(name))?;
        }
        for name in ["device-owner","device-installer"]{
            fs::set_permissions(partial.join(name),fs::Permissions::from_mode(0o700))?;
        }
        for name in ["manifest.txt","owner-approval.sig","appium_server.py"]{
            fs::set_permissions(partial.join(name),fs::Permissions::from_mode(0o600))?;
        }
        for name in ["device-owner","device-installer","appium_server.py","manifest.txt","owner-approval.sig"]{
            File::open(partial.join(name))?.sync_all()?;
        }
        File::open(&partial)?.sync_all()?;
        fs::rename(&partial,&target)?;
        File::open(base.join("versions"))?.sync_all()?;
    }
    let current=base.join("current");
    let previous=base.join("previous");
    let tmp=base.join(".current.next");
    if current.is_symlink(){
        let prior=fs::read_link(&current)?;
        if prior!=PathBuf::from(format!("versions/{}",m.commit)){
            let ptmp=base.join(".previous.next");
            let _=fs::remove_file(&ptmp);
            symlink(prior,&ptmp)?;
            fs::rename(ptmp,&previous)?;
        }
    }
    let _=fs::remove_file(&tmp);
    symlink(format!("versions/{}",m.commit),&tmp)?;
    fs::rename(tmp,&current)?;
    File::open(base)?.sync_all()?;
    println!("OWNER_NATIVE_INSTALL_VERIFIED commit={} active_pointer={} appium_restart=NOT_PERFORMED",
        m.commit,current.display());
    Ok(())
}
fn rollback()->io::Result<()>{
    let base=Path::new(RELEASES);
    let _hold=lock(base)?;
    let previous=fs::read_link(base.join("previous"))?;
    if !previous.starts_with("versions/") || previous.components().count()!=2 {
        return Err(err("invalid previous version"))
    }
    let dir=base.join(&previous);
    let _m=checked(&dir)?;
    verify_owner(&dir)?;
    let tmp=base.join(".rollback.next");
    let _=fs::remove_file(&tmp);
    symlink(&previous,&tmp)?;
    fs::rename(tmp,base.join("current"))?;
    File::open(base)?.sync_all()?;
    println!("OWNER_NATIVE_ROLLBACK_POINTER_VERIFIED target={}",previous.display());
    Ok(())
}
fn main()->io::Result<()>{
    let args:Vec<_>=env::args().collect();
    match args.as_slice(){
        [_,command,dir] if command=="check"=>{
            let pkg=Path::new(dir);let m=checked(pkg)?;
            println!("INTEGRITY_PASS commit={} owner_signature={}",
                m.commit,if pkg.join("owner-approval.sig").is_file(){"PRESENT_UNVERIFIED"}else{"PENDING"});
            Ok(())
        }
        [_,command,dir] if command=="install"=>install(Path::new(dir)),
        [_,command] if command=="rollback"=>rollback(),
        _=>Err(err("usage: device-installer check|install PACKAGE_DIR | rollback (owner native approval mandatory)"))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn invalid_manifest(){
        assert!(Manifest::parse("format=UNKNOWN\n").is_err());
        let valid=format!("format=ECLIPSE_DEVICE_V1\ncommit={}\nbinary_sha256={}\nappium_sha256={}\ninstaller_sha256={}\n",
            "a".repeat(40),"b".repeat(64),"c".repeat(64),"d".repeat(64));
        assert_eq!(Manifest::parse(&valid).unwrap().commit.len(),40);
    }
}
