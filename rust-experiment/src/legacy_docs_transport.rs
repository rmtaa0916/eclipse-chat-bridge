//! Typed native Docs transport for separately provisioned legacy-layout test
//! documents only. No production IDs, no execution, no generic mutation.
#![cfg(target_os="linux")]
use crate::{docs_http::LegacyNativeWire,docs_sync::{self,Snapshot},legacy_docs_compat::{self as legacy,Route,Plan,LocalTerminal,QueueCounts,RequestStatus},protocol::Protocol};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde_json::Value;
use std::{fs::{self,OpenOptions},os::unix::fs::{MetadataExt,PermissionsExt,OpenOptionsExt},path::Path,time::Duration};
pub const NATIVE_TEST_MARKER:&str="RUST_BRIDGE_LEGACY_NATIVE_TEST_V1";
const APP_ID:i64=0x524c4a4c;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error {Route,Layout,Journal,Plan,Conflict,Hold,Transport,Uncertain}
pub type Result<T>=std::result::Result<T,Error>;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Outcome{Applied,Unchanged,Reconciled}
fn valid_id(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
/// Both existing live document IDs must be provided independently as deny-list
/// values. Test IDs come from different trusted configuration. A dedicated
/// new private Doc with explicit standalone marker is still required.
pub struct LegacyTestGate{route:Route,provider:Protocol}
impl LegacyTestGate{
    pub fn new(test_chat:Option<&str>,test_gem:Option<&str>,live_chat:&str,live_gem:&str,target:&str,provider:Protocol)->Result<Self>{
        if !valid_id(live_chat)||!valid_id(live_gem)||live_chat==live_gem||
           [test_chat,test_gem].into_iter().flatten().any(|s|!valid_id(s)||s==live_chat||s==live_gem)||
           target==live_chat||target==live_gem{return Err(Error::Route);}
        let route=Route::new(test_chat,test_gem,target,provider).map_err(|_|Error::Route)?;
        Ok(Self{route,provider})
    }
    pub fn id(&self)->&str{self.route.id()}
    pub fn route(&self)->&Route{&self.route}
    pub(crate) fn validate(&self,doc:&Snapshot)->Result<()>{
        legacy::validate_native_test_marker(&self.route,doc,NATIVE_TEST_MARKER).map_err(|_|Error::Layout)
    }
}
fn private_root(p:&Path)->Result<()>{
    let meta=fs::symlink_metadata(p).map_err(|_|Error::Journal)?;
    if !p.is_absolute()||p.canonicalize().map_err(|_|Error::Journal)?!=p||
       !p.file_name().and_then(|v|v.to_str()).is_some_and(|s|s.starts_with("rust-stage-legacy-"))||
       !meta.is_dir()||meta.uid()!=unsafe{libc::geteuid()}||meta.permissions().mode()&0o777!=0o700{return Err(Error::Journal);}
    Ok(())
}
fn private_db(path:&Path)->Result<()>{
    private_root(path.parent().ok_or(Error::Journal)?)?;
    if path.file_name().and_then(|s|s.to_str())!=Some("legacy-intents.sqlite"){return Err(Error::Journal);}
    let m=fs::symlink_metadata(path).map_err(|_|Error::Journal)?;
    if !m.is_file()||m.uid()!=unsafe{libc::geteuid()}||m.permissions().mode()&0o777!=0o600||m.nlink()!=1{return Err(Error::Journal);}
    for suffix in ["-journal","-wal","-shm"]{
        let extra=path.with_file_name(format!("legacy-intents.sqlite{suffix}"));
        match fs::symlink_metadata(&extra){
            Ok(m) if m.is_file()&&m.uid()==unsafe{libc::geteuid()}&&m.nlink()==1&&m.permissions().mode()&0o077==0=>{},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            _=>return Err(Error::Journal),
        }
    }
    Ok(())
}
struct Pending{key:String,prior_revision:String,after_sha:String}
/// Private durable write-intent journal. Once an intent is INFLIGHT, no
/// further mutation is attempted until exact post-state proof is read back.
/// Ambiguous writes survive process restart and never automatically replay.
pub struct IntentJournal{db:Connection,persistent:bool}
impl IntentJournal{
    fn init(db:Connection,persistent:bool)->Result<Self>{
        db.busy_timeout(Duration::from_secs(3)).map_err(|_|Error::Journal)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        BEGIN IMMEDIATE;
        CREATE TABLE intents(seq INTEGER PRIMARY KEY AUTOINCREMENT,doc TEXT NOT NULL,provider TEXT NOT NULL,ikey TEXT UNIQUE NOT NULL,prior_revision TEXT NOT NULL,after_sha TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('INFLIGHT','CONFIRMED','REJECTED')));
        CREATE UNIQUE INDEX one_inflight ON intents(doc) WHERE state='INFLIGHT'; COMMIT;").map_err(|_|Error::Journal)?;
        db.pragma_update(None,"application_id",APP_ID).map_err(|_|Error::Journal)?;
        db.pragma_update(None,"user_version",1).map_err(|_|Error::Journal)?;
        Ok(Self{db,persistent})
    }
    fn memory()->Result<Self>{Self::init(Connection::open_in_memory().map_err(|_|Error::Journal)?,false)}
    pub fn create(root:&Path)->Result<Self>{
        private_root(root)?;
        let path=root.join("legacy-intents.sqlite");
        OpenOptions::new().create_new(true).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|_|Error::Journal)?;
        private_db(&path)?;
        let result=Self::init(Connection::open(&path).map_err(|_|Error::Journal)?,true)?;
        fs::File::open(root).and_then(|f|f.sync_all()).map_err(|_|Error::Journal)?;
        Ok(result)
    }
    pub fn reopen(root:&Path)->Result<Self>{
        let path=root.join("legacy-intents.sqlite");private_db(&path)?;
        fn check(c:&Connection)->Result<()>{
            if c.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)).map_err(|_|Error::Journal)?!=APP_ID||
               c.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).map_err(|_|Error::Journal)?!=1{return Err(Error::Journal);}Ok(())
        }
        let c=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_|Error::Journal)?;
        check(&c)?;drop(c);
        let db=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|_|Error::Journal)?;
        check(&db)?;db.busy_timeout(Duration::from_secs(3)).map_err(|_|Error::Journal)?;
        db.execute_batch("PRAGMA synchronous=FULL;").map_err(|_|Error::Journal)?;
        Ok(Self{db,persistent:true})
    }
    fn pending(&self,gate:&LegacyTestGate)->Result<Option<Pending>>{
        let row=self.db.query_row("SELECT provider,ikey,prior_revision,after_sha FROM intents WHERE doc=?1 AND state='INFLIGHT'",
            [gate.id()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).optional().map_err(|_|Error::Journal)?;
        if let Some((p,key,prior_revision,after_sha))=row{
            if p!=code(gate.provider)||key.len()!=64||after_sha.len()!=64||prior_revision.is_empty(){return Err(Error::Journal);}
            Ok(Some(Pending{key,prior_revision,after_sha}))
        }else{Ok(None)}
    }
    fn begin(&mut self,gate:&LegacyTestGate,plan:&Plan)->Result<String>{
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|Error::Journal)?;
        let busy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM intents WHERE doc=?1 AND state='INFLIGHT')",[gate.id()],|r|r.get(0)).map_err(|_|Error::Journal)?;
        if busy{return Err(Error::Hold);}
        let count:i64=tx.query_row("SELECT count(*) FROM intents WHERE doc=?1",[gate.id()],|r|r.get(0)).map_err(|_|Error::Journal)?;
        if count>=256{return Err(Error::Journal);}
        let key=plan.intent_sha();
        let prior:Option<String>=tx.query_row("SELECT state FROM intents WHERE ikey=?1",[&key],|r|r.get(0)).optional().map_err(|_|Error::Journal)?;
        // Even a rejected identical plan isn't replayed automatically. A
        // changed revision/new exact plan may be consciously prepared later.
        if prior.is_some(){return Err(Error::Hold);}
        tx.execute("INSERT INTO intents(doc,provider,ikey,prior_revision,after_sha,state) VALUES(?1,?2,?3,?4,?5,'INFLIGHT')",
            params![gate.id(),code(gate.provider),key,plan.required_revision(),plan.after_sha()]).map_err(|_|Error::Journal)?;
        tx.commit().map_err(|_|Error::Journal)?;Ok(key)
    }
    fn finish(&mut self,gate:&LegacyTestGate,key:&str,state:&str)->Result<()>{
        let n=self.db.execute("UPDATE intents SET state=?1 WHERE doc=?2 AND provider=?3 AND ikey=?4 AND state='INFLIGHT'",params![state,gate.id(),code(gate.provider),key]).map_err(|_|Error::Journal)?;
        if n!=1{return Err(Error::Journal);}Ok(())
    }
}
/// Private transport interface. Only a validated Plan can reach the POST.
/// Tests inject a in-memory fixture; public callers have no wire access.
pub(crate) trait LegacyWire{
    fn fetch(&mut self,gate:&LegacyTestGate)->docs_sync::Result<Snapshot>;
    fn post(&mut self,gate:&LegacyTestGate,plan:&Plan,snapshot:&Snapshot)->docs_sync::Result<()>;
}
struct Session<W>{gate:LegacyTestGate,journal:IntentJournal,wire:W}
impl<W:LegacyWire> Session<W>{
    fn read(&mut self)->Result<Snapshot>{
        let doc=self.wire.fetch(&self.gate).map_err(|_|Error::Transport)?;self.gate.validate(&doc)?;Ok(doc)
    }
    fn reconcile(&mut self)->Result<Outcome>{
        let Some(p)=self.journal.pending(&self.gate)?else{return Ok(Outcome::Unchanged)};
        let doc=self.read().map_err(|_|Error::Hold)?;
        let sha=legacy::snapshot_sha(self.gate.route(),&doc).map_err(|_|Error::Hold)?;
        if doc.revision==p.prior_revision||sha!=p.after_sha{return Err(Error::Hold);}
        self.journal.finish(&self.gate,&p.key,"CONFIRMED")?;
        Ok(Outcome::Reconciled)
    }
    fn apply(&mut self,build:impl FnOnce(&Route,&Snapshot)->legacy::Result<Option<Plan>>)->Result<Outcome>{
        // An uncertain earlier effect can only be reconciled by readback.
        // Return the reconciliation result alone; never issue another POST
        // during the invocation that acknowledges a previously unknown effect.
        if self.journal.pending(&self.gate)?.is_some(){return self.reconcile();}
        let doc=self.read()?;
        let Some(plan)=build(self.gate.route(),&doc).map_err(|_|Error::Plan)?else{return Ok(Outcome::Unchanged)};
        plan.checked_patch(self.gate.route(),&doc).map_err(|_|Error::Conflict)?;
        let key=self.journal.begin(&self.gate,&plan)?;
        match self.wire.post(&self.gate,&plan,&doc){
            Ok(())=>{},
            Err(docs_sync::Error::Conflict)=>{self.journal.finish(&self.gate,&key,"REJECTED")?;return Err(Error::Conflict);}
            Err(_)=>return Err(Error::Uncertain),
        }
        // Ack alone is insufficient. Failed/mismatched readback holds intent.
        let actual=self.read().map_err(|_|Error::Uncertain)?;
        plan.verify_readback(self.gate.route(),&actual).map_err(|_|Error::Uncertain)?;
        self.journal.finish(&self.gate,&key,"CONFIRMED")?;
        Ok(Outcome::Applied)
    }
}
/// Concrete native typed test session. Requires a persistent private journal.
/// No method accepts a generic Docs patch or remote-supplied approval.
pub struct NativeLegacySession {inner:Session<LegacyNativeWire>}
impl NativeLegacySession{
    pub fn open(gate:LegacyTestGate,journal:IntentJournal,access_token:String)->Result<Self>{
        if !journal.persistent{return Err(Error::Journal);}
        let wire=LegacyNativeWire::new(&gate,access_token).map_err(|_|Error::Transport)?;
        Ok(Self{inner:Session{gate,journal,wire}})
    }
    pub fn inspect(&mut self)->Result<legacy::Inspection>{
        let doc=self.inner.read()?;legacy::inspect(self.inner.gate.route(),&doc).map_err(|_|Error::Layout)
    }
    pub fn reconcile(&mut self)->Result<Outcome>{self.inner.reconcile()}
    pub fn latest(&mut self,receipt:&LocalTerminal,previous_display:Option<&Value>)->Result<Outcome>{
        self.inner.apply(|route,doc|legacy::plan_latest(route,doc,receipt,previous_display))
    }
    pub fn status(&mut self,counts:&QueueCounts,rows:&[RequestStatus],observed_at:u64)->Result<Outcome>{
        self.inner.apply(|route,doc|legacy::plan_status(route,doc,counts,rows,observed_at))
    }
    pub fn recovery(&mut self,receipt:&LocalTerminal,known_local:&[Value])->Result<Outcome>{
        self.inner.apply(|route,doc|legacy::plan_recovery(route,doc,receipt,known_local))
    }
}

/// Synthetic mock rehearsal only, callable without a token or network. It
/// exercises both provider layouts through the same durable-intent orchestration.
pub fn mock_smoke()->Result<()>{
    for provider in [Protocol::Chatgpt,Protocol::Gemini]{
        let gate=fixture_gate(provider)?;
        let doc=fixture_doc(&gate);
        let receipt=fixture_receipt(&gate)?;
        let previous=fixture_previous(provider);
        let mut session=Session{gate,journal:IntentJournal::memory()?,wire:MockWire{doc,posts:0,unknown:false,apply_unknown:false,conflict:false,fail_readback:false}};
        let outcome=session.apply(|r,d|legacy::plan_latest(r,d,&receipt,previous.as_ref()))?;
        if outcome!=Outcome::Applied||session.wire.posts!=1{return Err(Error::Uncertain);}
        if legacy::inspect(session.gate.route(),&session.wire.doc).map_err(|_|Error::Layout)?.latest_receipt_id.as_deref()!=Some("legacy-smoke-001"){return Err(Error::Uncertain);}
    }
    Ok(())
}
fn fixture_gate(p:Protocol)->Result<LegacyTestGate>{
    let c="synthetic-legacy-chat-test-001";let g="synthetic-legacy-gem-test-002";
    LegacyTestGate::new(Some(c),Some(g),"synthetic-deny-chat-live-003","synthetic-deny-gem-live-004",if p==Protocol::Chatgpt{c}else{g},p)
}
/// Exact locally constructed test fixture; never derived from remote content.
pub fn fixture_receipt(gate:&LegacyTestGate)->Result<LocalTerminal>{
    let payload=serde_json::json!({"id":"legacy-smoke-001","action":"read_file","path":"synthetic-fixture.txt"});
    let request=crate::protocol::parse_request(gate.provider,&payload.to_string()).map_err(|_|Error::Plan)?;
    LocalTerminal::from_local(gate.route(),&request.id,&request.fingerprint,serde_json::json!({
        "status":"completed","action":"read_file","result":{"content":"Synthetic legacy native test only; no execution."}
    })).map_err(|_|Error::Plan)
}
/// Expected exact prior Gemini test display. ChatGPT fixture begins empty.
pub fn fixture_previous(p:Protocol)->Option<Value>{
    if p==Protocol::Gemini{Some(serde_json::json!({"id":"legacy-smoke-empty","status":"completed","action":"fixture","result":{}}))}else{None}
}
fn fixture_doc(gate:&LegacyTestGate)->Snapshot{
    let latest=match gate.provider{
        Protocol::Chatgpt=>format!("{}\n{{}}\n{}\n",docs_sync::CHAT_START,docs_sync::CHAT_END),
        Protocol::Gemini=>format!("{}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n",docs_sync::GEM_START,fixture_previous(gate.provider).unwrap(),docs_sync::GEM_END),
    };
    let body=format!("{}\nProvider: {}\nOperator-validated checkout: {}\nSynthetic test instructions 😀\n{}\n{NATIVE_TEST_MARKER}\n{latest}{}\n[]\n{}\n{}\n{{}}\n{}\nPreserve history.\n",
        docs_sync::MANAGED_START,code(gate.provider),"a".repeat(40),docs_sync::MANAGED_END,
        legacy::QUERY_START,legacy::QUERY_END,legacy::REPLY_START,legacy::REPLY_END);
    Snapshot{id:gate.id().into(),title:gate.route().expected_title().into(),revision:"fixture-rev-1".into(),
        runs:vec![docs_sync::TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
}
struct MockWire{doc:Snapshot,posts:usize,unknown:bool,apply_unknown:bool,conflict:bool,fail_readback:bool}
impl LegacyWire for MockWire{
    fn fetch(&mut self,gate:&LegacyTestGate)->docs_sync::Result<Snapshot>{
        if self.fail_readback&&self.posts>0{return Err(docs_sync::Error::Transport);}
        gate.validate(&self.doc).map_err(|_|docs_sync::Error::InvalidDocument)?;Ok(self.doc.clone())
    }
    fn post(&mut self,gate:&LegacyTestGate,plan:&Plan,snapshot:&Snapshot)->docs_sync::Result<()>{
        if snapshot!=&self.doc||self.conflict{return Err(docs_sync::Error::Conflict);}
        self.posts+=1;
        if !self.unknown||self.apply_unknown{
            self.doc=plan.mock_compare_apply(gate.route(),snapshot,&format!("mock-rev-{}",self.posts+1)).map_err(|_|docs_sync::Error::Conflict)?;
        }
        if self.unknown{return Err(docs_sync::Error::AmbiguousAcknowledgment);}
        Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn setup(p:Protocol)->Session<MockWire>{
        let gate=fixture_gate(p).unwrap();let doc=fixture_doc(&gate);
        Session{gate,journal:IntentJournal::memory().unwrap(),wire:MockWire{doc,posts:0,unknown:false,apply_unknown:false,conflict:false,fail_readback:false}}
    }
    fn apply(s:&mut Session<MockWire>)->Result<Outcome>{
        let r=fixture_receipt(&s.gate)?;let previous=fixture_previous(s.gate.provider);
        s.apply(|route,doc|legacy::plan_latest(route,doc,&r,previous.as_ref()))
    }
    #[test]fn both_providers_mock_roundtrip(){mock_smoke().unwrap();}
    #[test]fn live_ids_and_missing_marker_denied(){
        assert!(matches!(LegacyTestGate::new(Some("synthetic-deny-chat-live-003"),None,"synthetic-deny-chat-live-003","synthetic-deny-gem-live-004","synthetic-deny-chat-live-003",Protocol::Chatgpt),Err(Error::Route)));
        let mut s=setup(Protocol::Chatgpt);let text=s.wire.doc.runs[0].text.replace(NATIVE_TEST_MARKER,"wrong");
        s.wire.doc.runs[0].text=text;s.wire.doc.runs[0].end=1+s.wire.doc.runs[0].text.encode_utf16().count();
        assert!(apply(&mut s).is_err());assert_eq!(s.wire.posts,0);
    }
    #[test]fn unknown_applied_ack_reconciles_without_second_post(){
        let mut s=setup(Protocol::Chatgpt);s.wire.unknown=true;s.wire.apply_unknown=true;
        assert_eq!(apply(&mut s),Err(Error::Uncertain));
        assert_eq!(apply(&mut s),Ok(Outcome::Reconciled));assert_eq!(s.wire.posts,1);
    }
    #[test]fn unknown_not_applied_stays_held_no_replay(){
        let mut s=setup(Protocol::Gemini);s.wire.unknown=true;
        assert_eq!(apply(&mut s),Err(Error::Uncertain));
        assert_eq!(apply(&mut s),Err(Error::Hold));assert_eq!(s.wire.posts,1);
    }
    #[test]fn acknowledged_but_readback_unavailable_reconciles_later(){
        let mut s=setup(Protocol::Chatgpt);s.wire.fail_readback=true;
        assert_eq!(apply(&mut s),Err(Error::Uncertain));
        assert_eq!(apply(&mut s),Err(Error::Hold));s.wire.fail_readback=false;
        assert_eq!(apply(&mut s),Ok(Outcome::Reconciled));assert_eq!(s.wire.posts,1);
    }
    #[test]fn definite_conflict_no_automatic_retry(){
        let mut s=setup(Protocol::Gemini);s.wire.conflict=true;
        assert_eq!(apply(&mut s),Err(Error::Conflict));assert_eq!(s.wire.posts,0);
        assert_eq!(apply(&mut s),Err(Error::Hold));assert_eq!(s.wire.posts,0);
    }
    #[test]fn recovery_and_status_preserve_history_and_use_typed_plan(){
        let mut s=setup(Protocol::Chatgpt);let r=fixture_receipt(&s.gate).unwrap();
        assert_eq!(s.apply(|route,doc|legacy::plan_recovery(route,doc,&r,&[])),Ok(Outcome::Applied));
        assert_eq!(s.apply(|route,doc|legacy::plan_recovery(route,doc,&r,&[])),Ok(Outcome::Unchanged));
        assert_eq!(s.apply(|route,doc|legacy::plan_status(route,doc,&QueueCounts::default(),&[],42)),Ok(Outcome::Applied));
        assert!(s.wire.doc.runs[0].text.contains("Preserve history."));
        assert!(s.wire.doc.runs[0].text.contains(legacy::RECOVERY_PREFIX));assert_eq!(s.wire.posts,2);
    }
    #[test]fn persistent_intent_survives_restart(){
        static N:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
        use std::os::unix::fs::DirBuilderExt;
        let root=std::env::temp_dir().join(format!("rust-stage-legacy-test-{}-{}",std::process::id(),N.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct C(std::path::PathBuf);impl Drop for C{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _c=C(root.clone());
        let mut s=setup(Protocol::Chatgpt);s.journal=IntentJournal::create(&root).unwrap();s.wire.unknown=true;s.wire.apply_unknown=true;
        assert_eq!(apply(&mut s),Err(Error::Uncertain));
        drop(s.journal);s.journal=IntentJournal::reopen(&root).unwrap();
        assert_eq!(apply(&mut s),Ok(Outcome::Reconciled));assert_eq!(s.wire.posts,1);
    }
}
