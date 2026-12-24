//! Generates a new synthetic Python-schema queue in a fresh private staging
//! directory, runs the existing quarantine importer and verifies rollback
//! refusal. No arguments can supply an existing DB, production path or token.
use eclipse_bridge_rust_experiment::{migration,protocol::{self,Protocol},queue::Queue};
use rusqlite::{Connection,params};
use serde_json::json;
use sha2::{Digest,Sha256};
use std::{fs::{self,OpenOptions},io::Write,path::Path,os::unix::fs::{DirBuilderExt,OpenOptionsExt}};
fn digest(path:&Path)->Result<String,Box<dyn std::error::Error>>{Ok(format!("{:x}",Sha256::digest(fs::read(path)?)))}
fn private(path:&Path,data:&[u8])->Result<(),Box<dyn std::error::Error>>{
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;f.write_all(data)?;f.sync_all()?;Ok(())
}
fn run(root:&Path)->Result<(),Box<dyn std::error::Error>>{
    if !root.is_absolute()||root.parent()!=Some(Path::new("/tmp"))||
        !root.file_name().and_then(|x|x.to_str()).is_some_and(|s|s.starts_with("rust-stage-migration-rehearsal-"))||
        Path::new("/tmp").canonicalize()?!=Path::new("/tmp"){return Err("new synthetic /tmp rehearsal root required".into())}
    fs::DirBuilder::new().mode(0o700).create(root)?;
    private(&root.join("SYNTHETIC_ONLY"),b"SYNTHETIC_MIGRATION_FIXTURE_V1\n")?;
    let src=root.join("synthetic-python-queue.db");
    private(&src,b"")?;
    let c=Connection::open(&src)?;
    c.execute_batch("CREATE TABLE queue(id TEXT PRIMARY KEY,protocol TEXT NOT NULL,doc_id TEXT NOT NULL,sha256 TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,result TEXT,error_msg TEXT,enqueued_at REAL NOT NULL,started_at REAL,completed_at REAL,doc_synced INTEGER NOT NULL DEFAULT 0,delivery_channel TEXT);
      CREATE TABLE authentication_wait(request_id TEXT PRIMARY KEY,user_id TEXT,attempted_at REAL NOT NULL);
      CREATE INDEX idx_queue_status_enqueued ON queue(status,enqueued_at);")?;
    let success=r#"{"status":"completed","action":"read_file","result":{"output":"synthetic output"}}"#;
    let wrong=r#"{"status":"error","action":"read_file","result":{"output":"synthetic wrong status"}}"#;
    for(id,status,result,synced) in [
      ("synthetic-queued","QUEUED",None,0),("synthetic-running","RUNNING",None,0),
      ("synthetic-interrupted","INTERRUPTED",None,0),("synthetic-auth","WAITING_AUTH",None,0),
      ("synthetic-delivered","COMPLETED",Some(success),1),("synthetic-undelivered","COMPLETED",Some(success),0),
      ("synthetic-declined","DECLINED",None,0),("synthetic-corrupt-receipt","COMPLETED",Some(wrong),0)]{
        let payload=json!({"id":id,"action":"read_file","path":"fixture.txt"}).to_string();
        let fp=protocol::parse_request(Protocol::Chatgpt,&payload).map_err(|_|"synthetic parser rejected")?.fingerprint;
        let completed=matches!(status,"COMPLETED"|"DECLINED").then_some(110.0f64);
        c.execute("INSERT INTO queue(id,protocol,doc_id,sha256,action,payload,status,result,enqueued_at,completed_at,doc_synced) VALUES(?1,'chatgpt','synthetic-doc',?2,'read_file',?3,?4,?5,100,?6,?7)",params![id,fp,payload,status,result,completed,synced])?;
    }
    c.execute("INSERT INTO authentication_wait VALUES('synthetic-auth','0',105)",[])?;
    drop(c);
    let source_before=digest(&src)?;
    let inspect=migration::inspect(&src)?;
    let dest=root.join("migration-plan.db");
    if dest.exists(){return Err("unexpected destination before import".into())}
    let imported=migration::import_synthetic(&src,&dest)?;
    let source_unchanged=source_before==digest(&src)?;
    let no_executable_queue=Queue::reopen(&dest).is_err();
    let c=Connection::open_with_flags(&dest,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let holds:i64=c.query_row("SELECT count(*) FROM quarantined_row WHERE state='HOLD'",[],|r|r.get(0))?;drop(c);
    let dest_before=digest(&dest)?;
    let duplicate_import_refused=matches!(migration::import_synthetic(&src,&dest),Err(migration::Error::DestinationExists));
    let rollback_preserved=dest_before==digest(&dest)?&&source_before==digest(&src)?;
    if inspect.counts!=imported.counts || imported.rows.len()!=8 || holds!=8 || !source_unchanged ||
      !no_executable_queue||!duplicate_import_refused||!rollback_preserved||
      imported.counts.get("INTERRUPTED_NEVER_REPLAY")!=Some(&2)||
      imported.counts.get("UNRESOLVED")!=Some(&1){return Err("synthetic rehearsal assertion failed".into())}
    println!("{}",serde_json::to_string_pretty(&json!({
      "synthetic_only":true,"production_actions":0,"source_sha256":source_before,
      "source_unchanged":source_unchanged,"inspect_matches_import":true,"hold_rows":holds,
      "dispositions":imported.counts,"ledger_rejected_by_queue":no_executable_queue,
      "repeat_import_refused":duplicate_import_refused,"rollback_originals_unchanged":rollback_preserved,
      "production_cutover_ready":false
    }))?);
    Ok(())
}
fn main(){
    let args:Vec<_>=std::env::args_os().skip(1).collect();
    if args.len()!=1{eprintln!("usage: cutover_rehearsal /tmp/rust-stage-migration-rehearsal-NEW");std::process::exit(2)}
    if run(Path::new(&args[0])).is_err(){eprintln!("Synthetic rehearsal failed closed (no source or credential contents displayed)");std::process::exit(1)}
}
