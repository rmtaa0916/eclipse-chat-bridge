//! Owner-local, signed, versioned Device Readiness V1 installer.
//! Not exposed as an MCP tool. Native owner approval is mandatory.
//! No service restarts; switching the version pointer alone never activates a running server.
use std::{env,fs::{self,File,OpenOptions},io::{self,Write},os::unix::{fs::{symlink,PermissionsExt},io::AsRawFd},path::{Path,PathBuf},process::{Command,Stdio}};
const HOME:&str="/data/data/com.termux/files/home";
const KEY:&str="/data/data/com.termux/files/home/.local/share/eclipse-owner/device-readiness-public.pem";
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
// Approval envelope binds the operation to the exact artifact manifest.
fn approval(input:&str, digest:&str, predecessor:&str, now:u64, fresh:bool, operation:&str)->io::Result<String>{
    let fields:Vec<_>=input.lines().collect();
    if fields.len()!=6 || fields[0]!="format=ECLIPSE_DEVICE_APPROVAL_V2" || fields[1]!=format!("operation={}",operation) {
        return Err(err("invalid approval scope"))
    }
    if fields[2].strip_prefix("manifest_sha256=")!=Some(digest){return Err(err("approval artifact mismatch"))}
    if fields[3].strip_prefix("predecessor=")!=Some(predecessor){return Err(err("approval predecessor mismatch"))}
    let nonce=fields[4].strip_prefix("nonce=").ok_or_else(||err("missing nonce"))?;
    if nonce.len()!=64 || !nonce.bytes().all(|b|b.is_ascii_hexdigit()){return Err(err("invalid nonce"))}
    let expiry=fields[5].strip_prefix("expires=").and_then(|v|v.parse::<u64>().ok()).ok_or_else(||err("invalid expiry"))?;
    if fresh && (expiry<=now || expiry-now>900){return Err(err("approval expired or outside validity window"))}
    Ok(nonce.to_owned())
}
fn now()->io::Result<u64>{
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|err("invalid clock"))?.as_secs())
}
fn verify_owner(pkg:&Path,predecessor:&str,fresh:bool,operation:&str)->io::Result<String>{
    // EL30 active-review.json is not a transferable signature or reusable grant.
    // This installer must verify its own artifact-bound owner signing authority.
    let key=Path::new(KEY);
    if !key.is_file(){return Err(err("OWNER_NATIVE_KEY_NOT_ENROLLED: owner review required"))}
    let envelope=pkg.join("owner-approval.txt");
    let nonce=approval(&fs::read_to_string(&envelope)?,&sha(&pkg.join("manifest.txt"))?,predecessor,now()?,fresh,operation)?;
    let signature=pkg.join("owner-approval.sig");
    if !signature.is_file(){return Err(err("OWNER_NATIVE_SIGNATURE_REQUIRED"))}
    let status=Command::new("/data/data/com.termux/files/usr/bin/openssl")
        .args(["pkeyutl","-verify","-rawin","-pubin","-inkey",KEY,"-in"])
        .arg(&envelope).arg("-sigfile").arg(&signature)
        .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if !status.success(){return Err(err("OWNER_NATIVE_SIGNATURE_INVALID"))}
    Ok(nonce)
}
// Legacy records were install-only. Never interpret them as rollback grants.
fn pending_matches(record:&str,operation:&str,commit:&str,digest:&str,predecessor:&str)->bool{
    record==format!("PENDING {} {} {} {}\n",operation,commit,digest,predecessor)
        || (operation=="install" && record==format!("PENDING {} {} {}\n",commit,digest,predecessor))
}
fn durable_record(dir:&Path,path:&Path,nonce:&str,record:&str)->io::Result<()>{
    let tmp=dir.join(format!(".{}.journal",nonce));
    match fs::remove_file(&tmp){Ok(())=>(),Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(e)=>return Err(e)}
    let mut f=OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(record.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp,path)?;
    File::open(dir)?.sync_all()
}
fn publish_previous(base:&Path,predecessor:&str,desired:&Path)->io::Result<()>{
    if predecessor=="NONE"{return Ok(())}
    let (commit,digest)=predecessor.split_once(':').ok_or_else(||err("invalid predecessor identity"))?;
    if commit.len()!=40 || !commit.bytes().all(|b|b.is_ascii_hexdigit()){return Err(err("invalid predecessor commit"))}
    let prior=PathBuf::from(format!("versions/{}",commit));
    if prior==desired{return Ok(())}
    checked(&base.join(&prior))?;
    if sha(&base.join(&prior).join("manifest.txt"))?!=digest{return Err(err("predecessor digest mismatch"))}
    let tmp=base.join(".previous.next");
    match fs::remove_file(&tmp){Ok(())=>(),Err(e) if e.kind()==io::ErrorKind::NotFound=>(),Err(e)=>return Err(e)}
    symlink(prior,&tmp)?;
    fs::rename(tmp,base.join("previous"))?;
    File::open(base)?.sync_all()
}
fn install(pkg:&Path,operation:&str)->io::Result<()>{
    let m=checked(pkg)?;
    let home=Path::new(HOME);
    if !home.is_dir(){return Err(err("requires native Termux home"))}
    let base=Path::new(RELEASES);
    fs::create_dir_all(base.join("versions"))?;
    let _hold=lock(base)?;
    let predecessor=match fs::symlink_metadata(base.join("current")){
        Err(e) if e.kind()==io::ErrorKind::NotFound=>"NONE".to_owned(),
        Err(e)=>return Err(e),
        Ok(meta)=>{
            if !meta.file_type().is_symlink(){return Err(err("invalid current pointer"))}
            let p=fs::read_link(base.join("current"))?;
            let m=checked(&base.join(&p))?;
            if p!=PathBuf::from(format!("versions/{}",m.commit)){return Err(err("invalid current version"))}
            format!("{}:{}",m.commit,sha(&base.join(p).join("manifest.txt"))?)
        }
    };
    let envelope=fs::read_to_string(pkg.join("owner-approval.txt"))?;
    let signed_predecessor=envelope.lines().nth(3).and_then(|v|v.strip_prefix("predecessor=")).ok_or_else(||err("missing signed predecessor"))?;
    let nonce=verify_owner(pkg,signed_predecessor,false,operation)?;
    let approved_digest=sha(&pkg.join("manifest.txt"))?;
    let used=base.join("consumed");
    fs::create_dir_all(&used)?;
    let marker_path=used.join(&nonce);
    let current=base.join("current");
    let desired=PathBuf::from(format!("versions/{}",m.commit));
    // Reconcile only an already-published exact transaction; never reapply it.
    if marker_path.exists(){
        let record=fs::read_to_string(&marker_path)?;
        let pending=pending_matches(&record,operation,&m.commit,&approved_digest,signed_predecessor);
        if pending && fs::read_link(&current).ok().as_ref()==Some(&desired){
            let installed=base.join(&desired);
            checked(&installed)?;
            if sha(&installed.join("manifest.txt"))?!=approved_digest {return Err(err("recovery digest mismatch"))}
            publish_previous(base,signed_predecessor,&desired)?;
            durable_record(&used,&marker_path,&nonce,&format!("COMPLETE {} {}\n",m.commit,approved_digest))?;
            println!("OWNER_NATIVE_TRANSACTION_RECONCILED");
            return Ok(())
        }
        if pending && signed_predecessor==predecessor {
            // No publication occurred. Cancel the exact transaction durably;
            // its nonce remains consumed and a fresh foreground grant is required.
            durable_record(&used,&marker_path,&nonce,&format!("CANCELLED {} {} {} {}\n",operation,m.commit,approved_digest,signed_predecessor))?;
            return Err(err("TRANSACTION_CANCELLED_BEFORE_PUBLICATION: obtain fresh foreground approval"))
        }
        return Err(err("approval already consumed; fresh foreground approval required"))
    }

    // Reject unrelated pending transactions before consuming another approval.
    for entry in fs::read_dir(&used)? {
        let entry=entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {continue}
        if fs::read_to_string(entry.path())?.starts_with("PENDING ") {
            return Err(err("CONFLICTING_PENDING_TRANSACTION: reconcile exact prior transaction first"))
        }
    }
    if signed_predecessor!=predecessor{return Err(err("approval predecessor mismatch"))}
    verify_owner(pkg,&predecessor,true,operation)?;
    if operation=="rollback" {
        if fs::read_link(base.join("previous"))?!=desired || predecessor==format!("{}:{}",m.commit,approved_digest) {
            return Err(err("rollback must target exact previous release"));
        }
        let existing=base.join(&desired);
        checked(&existing)?;
        if sha(&existing.join("manifest.txt"))?!=approved_digest {return Err(err("rollback target mismatch"))}
    }
    // A consumed approval is never replayed, even after interruption.
    durable_record(&used,&marker_path,&nonce,&format!("PENDING {} {} {} {}\n",operation,m.commit,approved_digest,signed_predecessor))?;
    let target=base.join("versions").join(&m.commit);
    if target.exists(){
        checked(&target)?;
        
        if sha(&target.join("manifest.txt"))?!=approved_digest {return Err(err("existing revision manifest mismatch"))}
    }else{
        let partial=base.join("versions").join(format!(".{}.installing",m.commit));
        // Only the release lock holder may discard an interrupted staging directory.
        if partial.exists(){
            if !fs::symlink_metadata(&partial)?.file_type().is_dir(){return Err(err("invalid staging directory"))}
            fs::remove_dir_all(&partial)?;
        }
        fs::create_dir(&partial)?;
        for name in ["device-owner","device-installer","appium_server.py","manifest.txt","owner-approval.txt","owner-approval.sig"]{
            fs::copy(pkg.join(name),partial.join(name))?;
        }
        for name in ["device-owner","device-installer"]{
            fs::set_permissions(partial.join(name),fs::Permissions::from_mode(0o700))?;
        }
        for name in ["manifest.txt","owner-approval.txt","owner-approval.sig","appium_server.py"]{
            fs::set_permissions(partial.join(name),fs::Permissions::from_mode(0o600))?;
        }
        for name in ["device-owner","device-installer","appium_server.py","manifest.txt","owner-approval.txt","owner-approval.sig"]{
            File::open(partial.join(name))?.sync_all()?;
        }
        checked(&partial)?;
        if sha(&partial.join("manifest.txt"))?!=approved_digest || verify_owner(&partial,&predecessor,true,operation)?!=nonce {
            return Err(err("staged approval mismatch"))
        }
        File::open(&partial)?.sync_all()?;
        fs::rename(&partial,&target)?;
        File::open(base.join("versions"))?.sync_all()?;
    }
    let current=base.join("current");
    let tmp=base.join(".current.next");
    let _=fs::remove_file(&tmp);
    symlink(format!("versions/{}",m.commit),&tmp)?;
    fs::rename(tmp,&current)?;
    File::open(base)?.sync_all()?;
    publish_previous(base,signed_predecessor,&desired)?;
    durable_record(&used,&marker_path,&nonce,&format!("COMPLETE {} {}\n",m.commit,approved_digest))?;
    println!("OWNER_NATIVE_INSTALL_VERIFIED commit={} active_pointer={} appium_restart=NOT_PERFORMED",
        m.commit,current.display());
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
        [_,command,dir] if command=="install"=>install(Path::new(dir),"install"),
        [_,command,dir] if command=="rollback"=>install(Path::new(dir),"rollback"),
        [_,command] if command=="rollback"=>Err(err("ROLLBACK_APPROVAL_REQUIRED: unsigned rollback disabled pending operation-specific owner authorization")),
        _=>Err(err("usage: device-installer check|install PACKAGE_DIR | rollback PACKAGE_DIR (owner native approval mandatory)"))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn legacy_pending_scope(){
        assert!(pending_matches("PENDING c d NONE\n","install","c","d","NONE"));
        assert!(!pending_matches("PENDING c d NONE\n","rollback","c","d","NONE"));
        assert!(pending_matches("PENDING rollback c d NONE\n","rollback","c","d","NONE"));
        assert!(!pending_matches("PENDING install c d NONE\n","rollback","c","d","NONE"));
    }
    #[test]fn approval_binding(){
        let digest="a".repeat(64);
        let envelope=format!("format=ECLIPSE_DEVICE_APPROVAL_V2\noperation=install\nmanifest_sha256={}\npredecessor=NONE\nnonce={}\nexpires=200\n",digest,"b".repeat(64));
        assert!(approval(&envelope,&digest,"NONE",100,true,"install").is_ok());
        assert!(approval(&envelope,&digest,"NONE",100,true,"rollback").is_err());
        let rollback=envelope.replace("operation=install","operation=rollback");
        assert!(approval(&rollback,&digest,"NONE",100,true,"rollback").is_ok());
        assert!(approval(&rollback,&digest,"NONE",100,true,"install").is_err());
        assert!(approval(&envelope,&digest,"changed",100,true,"install").is_err());
        assert!(approval(&envelope,&digest,"NONE",200,true,"install").is_err());
        assert!(approval(&envelope,"wrong","NONE",100,true,"install").is_err());
        assert!(approval(&envelope,&digest,"NONE",200,false,"install").is_ok());
    }
    #[test]fn invalid_manifest(){
        assert!(Manifest::parse("format=UNKNOWN\n").is_err());
        let valid=format!("format=ECLIPSE_DEVICE_V1\ncommit={}\nbinary_sha256={}\nappium_sha256={}\ninstaller_sha256={}\n",
            "a".repeat(40),"b".repeat(64),"c".repeat(64),"d".repeat(64));
        assert_eq!(Manifest::parse(&valid).unwrap().commit.len(),40);
    }
}
