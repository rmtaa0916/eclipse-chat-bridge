//! Called as a one-shot native child by the existing owner-controlled Termux
//! supervisor. Grant bytes come from a restricted local IPC/spool handoff.
//! No web server, persistent background service, shell, or remote root config.
use eclipse_native_fs_dispatch::{Adapter,wire::MAX_ENVELOPE};
use std::{io::{self,Read,Write},path::Path};
fn run()->Result<(),String>{
    if !cfg!(target_os="android"){return Err("native Android target required (Linux fixture only)".into())}
    let a=std::env::args_os().skip(1).collect::<Vec<_>>();
    // Arguments are supplied only by the owner-local launcher; no untrusted
    // request may choose policy/key configuration or filesystem roots.
    let drain=a.len()==4&&a[3]=="--drain-once";
    if a.len()!=3&&!drain{return Err("usage: native_fs_dispatch <owner-policy> <pinned-policy-sha256> <receipt-key> [--drain-once]".into())}
    let digest=a[1].to_str().ok_or("invalid policy digest")?;
    let adapter=Adapter::load(Path::new(&a[0]),digest,Path::new(&a[2])).map_err(|e|format!("local adapter refused: {e:?}"))?;
    if drain {
        let report=adapter.drain_once().map_err(|e|format!("native spool refused or held: {e:?}"))?;
        println!("{}",serde_json::to_string(&report).map_err(|_|"spool report failed")?);
        if report.held>0||report.ack_held>0{return Err("native spool has held work; no execution replay".into())}
        return Ok(());
    }
    let mut raw=Vec::new();
    io::stdin().take((MAX_ENVELOPE+1) as u64).read_to_end(&mut raw).map_err(|_|"grant input unavailable")?;
    if raw.len()>MAX_ENVELOPE{return Err("grant input too large".into())}
    let receipt=adapter.dispatch(&raw).map_err(|e|format!("native dispatch refused or held: {e:?}"))?;
    let mut out=io::stdout().lock();
    serde_json::to_writer(&mut out,&receipt).map_err(|_|"receipt output held")?;
    out.write_all(b"\n").and_then(|_|out.flush()).map_err(|_|"receipt output held")?;
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("{e}");std::process::exit(2)}}
