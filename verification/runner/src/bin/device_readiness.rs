//! Device Readiness V1: consolidated, no-shell CI qualification runner.
//! Invoked by GitHub Actions after tool provisioning; no deployment side effects.
use std::{env,fs,path::{Path,PathBuf},process::{Command,Stdio},time::Instant};

fn run(label:&str,cmd:&str,args:&[&str],cwd:&Path)->Result<(),String>{
    let start=Instant::now();
    let output=Command::new(cmd).args(args).current_dir(cwd)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).output()
        .map_err(|e|format!("{label}: spawn failed: {e}"))?;
    let tail=|bytes:&[u8]|{
        let s=String::from_utf8_lossy(bytes);
        let len=s.len();
        let mut start=len.saturating_sub(9000);
        while !s.is_char_boundary(start){start+=1;}
        s[start..].to_string()
    };
    println!("ECLIPSE_DEVICE_GATE stage={} elapsed_ms={} status={}",
        label,start.elapsed().as_millis(),
        if output.status.success(){"PASS"}else{"FAILED"});
    println!("{}{}",tail(&output.stdout),tail(&output.stderr));
    if output.status.success(){Ok(())}else{
        Err(format!("{label}: exited {}",output.status))
    }
}
struct Temp(PathBuf);
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn main_inner()->Result<(),String>{
    let root=env::current_dir().map_err(|e|e.to_string())?;
    let tmp=env::temp_dir().join(format!("eclipse-device-ci-{}",std::process::id()));
    fs::create_dir(&tmp).map_err(|e|e.to_string())?;
    let _cleanup=Temp(tmp.clone());
    let tests=tmp.join("native-tests");
    let native=tmp.join("native-owner");
    let test_path=tests.to_str().ok_or("invalid temporary path")?;
    let native_path=native.to_str().ok_or("invalid temporary path")?;

    run("appium-adapter","python3",&[
        "-m","unittest","discover","-s","native-mcp/appium",
        "-p","test_screen_adapter.py","-q"],&root)?;
    run("bridge-lifecycle","python3",&[
        "-m","unittest","test_bridge_device_lifecycle",
        "test_screen_auth_integration","test_bridge_chatgpt_continuation","-q"],&root)?;
    run("native-rust-compile-tests","rustc",&[
        "--edition=2021","--test","native-mcp/owner_run.rs","-o",test_path],&root)?;
    run("native-rust-tests",test_path,&["--test-threads=1"],&root)?;
    run("native-rust-compile-artifact","rustc",&[
        "--edition=2021","native-mcp/owner_run.rs","-o",native_path],&root)?;
    run("native-rust-binary-digest","sha256sum",&[native_path],&root)?;
    println!("ECLIPSE_DEVICE_GATE result=PASS compiled_source=current_checkout production_changed=false");
    Ok(())
}
fn main(){
    if let Err(error)=main_inner(){
        eprintln!("ECLIPSE_DEVICE_GATE result=FAILED reason={error}");
        std::process::exit(1)
    }
}
