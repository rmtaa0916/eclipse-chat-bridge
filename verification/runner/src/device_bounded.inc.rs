use std::{io::Read as _,process::{Command as BCommand,Stdio as BStdio,Output as BOutput},path::Path as BPath};
fn bounded(exe:&str,args:&[&str],cwd:&BPath)->Result<BOutput,String>{
    let mut child=BCommand::new("timeout").args(["--kill-after=5s","90s","prlimit","--as=4294967296","--",exe]).args(args)
        .current_dir(cwd).stdin(BStdio::null()).stdout(BStdio::piped()).stderr(BStdio::piped()).spawn().map_err(|e|e.to_string())?;
    fn drain(mut r:impl std::io::Read)->std::io::Result<Vec<u8>>{
        let mut tail=Vec::new();let mut buf=[0u8;4096];
        loop{let n=r.read(&mut buf)?;if n==0{break}tail.extend_from_slice(&buf[..n]);if tail.len()>9000{tail.drain(..tail.len()-9000);}}
        Ok(tail)
    }
    let stdout=child.stdout.take().ok_or("missing stdout")?;
    let stderr=child.stderr.take().ok_or("missing stderr")?;
    let a=std::thread::spawn(move||drain(stdout));let b=std::thread::spawn(move||drain(stderr));
    let status=child.wait().map_err(|e|e.to_string())?;
    Ok(BOutput{status,stdout:a.join().map_err(|_|"stdout reader failed")?.map_err(|e|e.to_string())?,stderr:b.join().map_err(|_|"stderr reader failed")?.map_err(|e|e.to_string())?})
}
