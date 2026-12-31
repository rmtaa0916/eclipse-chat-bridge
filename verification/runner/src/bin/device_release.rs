//! Build-only, Android-native Device Readiness release packager.
//! It never signs for the owner, installs, activates, or restarts services.
use sha2::{Digest,Sha256};
use std::{env,fs::{self,File},io::{self,Read,Write},os::unix::fs::{DirBuilderExt,PermissionsExt},path::{Path,PathBuf},process::{Command,Stdio},time::Instant};

const NATIVE:&str="/data/data/com.termux/files/usr/bin/rustc";
const CLANG:&str="/data/data/com.termux/files/usr/bin/clang";
const ROOT:&str="/data/data/com.termux/files/home/.local/share/eclipse-device-readiness/candidates";
fn digest(path:&Path)->Result<String,String>{
    let mut f=File::open(path).map_err(|e|e.to_string())?;
    let mut h=Sha256::new();let mut chunk=[0u8;65536];
    loop{let n=f.read(&mut chunk).map_err(|e|e.to_string())?;if n==0{break}h.update(&chunk[..n]);}
    Ok(format!("{:x}",h.finalize()))
}
fn exec(label:&str,exe:&str,args:&[&str],cwd:&Path)->Result<(),String>{
    let t=Instant::now();
    let out=Command::new(exe).args(args).current_dir(cwd)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).output()
        .map_err(|e|format!("{label}: {e}"))?;
    println!("DEVICE_RELEASE_STAGE={} RESULT={} ELAPSED_MS={}",
        label,if out.status.success(){"PASS"}else{"FAILED"},t.elapsed().as_millis());
    if !out.status.success(){
        let msg=String::from_utf8_lossy(&out.stderr);
        return Err(format!("{label}: exit={}\n{}",out.status,
            msg.chars().rev().take(3500).collect::<String>().chars().rev().collect::<String>()))
    }
    Ok(())
}
fn build(root:&Path,sha:&str,source:&str,out:&Path)->Result<(),String>{
    let runner=out.to_str().ok_or("non-UTF8 native binary path")?;
    exec("android-rust-compile",NATIVE,&["--edition=2021","-O",
         "-C",&format!("linker={CLANG}"),source,"-o",runner],root)?;
    let binary=fs::read(out).map_err(|e|e.to_string())?;
    if !binary.starts_with(b"\x7fELF") ||
        !binary.windows(b"/system/bin/linker64".len()).any(|v|v==b"/system/bin/linker64"){
        return Err(format!("{}: not an Android Bionic executable for source {sha}",source))
    }
    fs::set_permissions(out,fs::Permissions::from_mode(0o700)).map_err(|e|e.to_string())?;
    File::open(out).and_then(|f|f.sync_all()).map_err(|e|e.to_string())
}
fn main_inner()->Result<(),String>{
    let root=env::current_dir().map_err(|e|e.to_string())?;
    let out=Command::new("git").args(["rev-parse","HEAD"]).current_dir(&root)
        .output().map_err(|e|e.to_string())?;
    if !out.status.success(){return Err("source commit not verified".into())}
    let commit=String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if commit.len()!=40||!commit.bytes().all(|b|b.is_ascii_hexdigit()){
        return Err("invalid source commit".into())
    }
    let status=Command::new("git").args(["status","--porcelain"]).current_dir(&root)
        .output().map_err(|e|e.to_string())?;
    if !status.status.success()||!status.stdout.is_empty(){
        return Err("dirty source checkout; release refused".into())
    }
    let base=Path::new(ROOT);
    fs::DirBuilder::new().recursive(true).mode(0o700).create(base).map_err(|e|e.to_string())?;
    let final_dir=base.join(&commit);
    if final_dir.exists(){
        println!("RELEASE_CHECKPOINT_REUSED={}",final_dir.display());
        return Ok(())
    }
    let pending=base.join(format!(".{}.building",commit));
    fs::create_dir(&pending).map_err(|e|e.to_string())?;
    fs::set_permissions(&pending,fs::Permissions::from_mode(0o700)).map_err(|e|e.to_string())?;
    let result=(||{
        build(&root,&commit,"native-mcp/owner_run.rs",&pending.join("device-owner"))?;
        build(&root,&commit,"native-mcp/release/device_installer.rs",&pending.join("device-installer"))?;
        fs::copy(root.join("native-mcp/appium/owner_qualified_appium_mcp_server.py"),
                 pending.join("appium_server.py")).map_err(|e|e.to_string())?;
        fs::set_permissions(pending.join("appium_server.py"),
            fs::Permissions::from_mode(0o600)).map_err(|e|e.to_string())?;
        let manifest=format!("format=ECLIPSE_DEVICE_V1\ncommit={}\nbinary_sha256={}\nappium_sha256={}\ninstaller_sha256={}\n",
            commit,digest(&pending.join("device-owner"))?,
            digest(&pending.join("appium_server.py"))?,
            digest(&pending.join("device-installer"))?);
        let mut m=File::create(pending.join("manifest.txt")).map_err(|e|e.to_string())?;
        m.write_all(manifest.as_bytes()).and_then(|_|m.sync_all()).map_err(|e|e.to_string())?;
        let readme=format!("ECLIPSE Device Readiness V1\nCommit: {commit}\n\
            Status: OWNER_NATIVE_SIGNATURE_PENDING\n\
            This bundle is NOT authorized for activation.\n\
            Native owner must approve this exact manifest and supply owner-approval.sig.\n\
            Existing enrolled native approval key is mandatory; no new credentials are created.\n\
            Installer: device-installer check PACKAGE_DIR (read-only)\n\
            Activation: device-installer install PACKAGE_DIR (native owner only)\n\
            Rollback: device-installer rollback (native owner only)\n\
            The installer switches only version pointers and never restarts Bridge or Appium.\n");
        let mut f=File::create(pending.join("README.txt")).map_err(|e|e.to_string())?;
        f.write_all(readme.as_bytes()).and_then(|_|f.sync_all()).map_err(|e|e.to_string())?;
        let installer=pending.join("device-installer");
        exec("package-integrity",installer.to_str().ok_or("non-UTF8 installer")?,
            &["check",pending.to_str().ok_or("non-UTF8 package")?],&root)?;
        File::open(&pending).and_then(|f|f.sync_all()).map_err(|e|e.to_string())?;
        fs::rename(&pending,&final_dir).map_err(|e|e.to_string())?;
        File::open(base).and_then(|f|f.sync_all()).map_err(|e|e.to_string())?;
        let archive=base.join(format!("device-readiness-{}.tar.gz",commit));
        exec("deterministic-archive","tar",&["--sort=name","--mtime=@0",
            "--owner=0","--group=0","--numeric-owner","-czf",
            archive.to_str().ok_or("non-UTF8 archive")?,
            "-C",base.to_str().ok_or("non-UTF8 base")?,&commit],&root)?;
        println!("CANDIDATE_DIR={} ARCHIVE={} SHA256={} MANIFEST_SHA256={} OWNER_SIGNATURE=PENDING_NATIVE_APPROVAL",
            final_dir.display(),archive.display(),digest(&archive)?,
            digest(&final_dir.join("manifest.txt"))?);
        Ok(())
    })();
    if result.is_err(){let _=fs::remove_dir_all(&pending);}
    result
}
fn main(){
    if let Err(e)=main_inner(){eprintln!("DEVICE_RELEASE_BLOCKED: {e}");std::process::exit(1)}
}
