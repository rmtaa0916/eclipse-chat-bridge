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
pub enum Error {Route,Layout,Journal,Plan,Conflict,Hold,Transport,Uncertain,AuthUnavailable,AuthDenied,Observation(legacy::ObservationError)}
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
    pub fn provider(&self)->Protocol{self.provider}
    pub fn route(&self)->&Route{&self.route}
    /// Offline mock/rehearsal observation, clearly distinguished from fresh
    /// native transport observation. Remote commands are never returned.
    pub fn observe_reviewed_snapshot(&self,doc:&Snapshot,reviewed:&crate::protocol::extended::ExtendedRequest)->Result<legacy::ReviewedObservation>{
        self.validate(doc)?;
        legacy::observe_reviewed(self.route(),doc,reviewed,legacy::ObservationOrigin::OfflineSnapshot).map_err(Error::Observation)
    }
    pub fn revalidate_reviewed_snapshot(&self,doc:&Snapshot,proof:&legacy::ReviewedObservation)->Result<()>{
        self.validate(doc)?;
        legacy::revalidate_reviewed(self.route(),doc,proof,legacy::ObservationOrigin::OfflineSnapshot).map_err(Error::Observation)
    }
    /// Separate offline receipt verification for mock migration checks.
    pub fn verify_terminal_snapshot(&self,doc:&Snapshot,reviewed:&crate::protocol::extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->Result<legacy::TerminalObservation>{
        self.validate(doc)?;
        legacy::observe_terminal(self.route(),doc,reviewed,receipt).map_err(Error::Observation)
    }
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
pub(crate) struct Session<W>{gate:LegacyTestGate,journal:IntentJournal,wire:W}
impl<W:LegacyWire> Session<W>{
    fn read(&mut self)->Result<Snapshot>{
        let doc=self.wire.fetch(&self.gate).map_err(|_|Error::Transport)?;self.gate.validate(&doc)?;Ok(doc)
    }
    fn observe_reviewed(&mut self,reviewed:&crate::protocol::extended::ExtendedRequest)->Result<legacy::ReviewedObservation>{
        if self.journal.pending(&self.gate)?.is_some(){return Err(Error::Hold);}
        let doc=self.read()?;
        legacy::observe_reviewed(self.gate.route(),&doc,reviewed,legacy::ObservationOrigin::NativeRead).map_err(Error::Observation)
    }
    fn revalidate_observation(&mut self,proof:&legacy::ReviewedObservation)->Result<()>{
        if self.journal.pending(&self.gate)?.is_some(){return Err(Error::Hold);}
        let doc=self.read()?;
        legacy::revalidate_reviewed(self.gate.route(),&doc,proof,legacy::ObservationOrigin::NativeRead).map_err(Error::Observation)
    }
    fn verify_terminal_receipt(&mut self,reviewed:&crate::protocol::extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->Result<legacy::TerminalObservation>{
        // Exact snapshot readback alone cannot override an uncertain whole-doc
        // intent. Reconcile that journal via its separate read-only method.
        if self.journal.pending(&self.gate)?.is_some(){return Err(Error::Hold);}
        let doc=self.read()?;
        legacy::observe_terminal(self.gate.route(),&doc,reviewed,receipt).map_err(Error::Observation)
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
    pub fn document_id(&self)->&str{self.inner.gate.id()}
    pub fn provider(&self)->Protocol{self.inner.gate.provider()}
    /// Explicit staged native OAuth refresh, never retry an unknown mutation.
    pub fn refresh_from<T:crate::auth::RefreshTransport>(&mut self,auth:&mut crate::auth::AuthProvider<T>)->Result<()>{
        let token=auth.access_token().map_err(|e|if matches!(e,crate::auth::AuthError::Unavailable){Error::AuthUnavailable}else{Error::AuthDenied})?.to_owned();
        self.inner.wire.replace_token(token).map_err(|_|Error::AuthDenied)
    }
    pub fn metadata_revision(&mut self)->Result<Option<String>>{
        self.inner.wire.metadata_revision(&self.inner.gate).map_err(|_|Error::Transport)
    }
    pub fn last_diagnostic(&self)->Option<crate::docs_http::HttpDiagnostic>{self.inner.wire.diagnostic()}
    pub fn inspect_revisioned(&mut self)->Result<(String,legacy::Inspection)>{
        let doc=self.inner.read()?;
        let result=legacy::inspect(self.inner.gate.route(),&doc).map_err(|_|Error::Layout)?;
        Ok((doc.revision,result))
    }
    pub fn inspect(&mut self)->Result<legacy::Inspection>{
        let doc=self.inner.read()?;legacy::inspect(self.inner.gate.route(),&doc).map_err(|_|Error::Layout)
    }
    /// Observe only the exact trusted local reviewed selector in a fresh
    /// full native snapshot. This is NOT approval, execution or mutation.
    pub fn observe_reviewed(&mut self,reviewed:&crate::protocol::extended::ExtendedRequest)->Result<legacy::ReviewedObservation>{
        self.inner.observe_reviewed(reviewed)
    }
    /// Refresh exact snapshot/revision before a caller's separate claim/gate.
    pub fn revalidate_observation(&mut self,proof:&legacy::ReviewedObservation)->Result<()>{
        self.inner.revalidate_observation(proof)
    }
    /// Receipt readback is separate from the new-execution observation.
    pub fn verify_terminal_receipt(&mut self,reviewed:&crate::protocol::extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->Result<legacy::TerminalObservation>{
        self.inner.verify_terminal_receipt(reviewed,receipt)
    }
    pub fn reconcile(&mut self)->Result<Outcome>{self.inner.reconcile()}
    /// Publish only a receipt independently verified by the caller against the
    /// durable local store. Recheck its exact V1 request on the same snapshot
    /// used to build the revision-guarded plan; a changed request cannot receive
    /// a stale receipt even if it changes after the preceding observation.
    pub fn latest_reviewed(&mut self,reviewed:&crate::protocol::extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt,previous_display:Option<&Value>)->Result<Outcome>{
        self.inner.apply(|route,doc|{
            let verified=legacy::observe_terminal(route,doc,reviewed,receipt).map_err(|_|legacy::Error::InvalidEvidence)?;
            if verified.location()!=legacy::ReceiptLocation::Missing{return Ok(None)}
            legacy::plan_latest(route,doc,verified.terminal(),previous_display)
        })
    }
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

impl<W:LegacyWire> crate::legacy_rolling::RollingSession for Session<W>{
    fn route(&self)->&Route{self.gate.route()}
    fn provider(&self)->Protocol{self.gate.provider()}
    fn reconcile(&mut self)->Result<Outcome>{Session::reconcile(self)}
    fn observe_batch(&mut self,rows:&[crate::legacy_rolling::Row])->Result<(legacy::Inspection,Vec<legacy::TerminalObservation>)>{
        if self.journal.pending(&self.gate)?.is_some(){return Err(Error::Hold);}
        let d=self.read()?;
        let inspection=legacy::inspect(self.gate.route(),&d).map_err(|_|Error::Layout)?;
        let evidence=rows.iter().map(|row|legacy::observe_terminal_policy(self.gate.route(),&d,&row.request,&row.receipt,row.preservation_allowed()).map_err(Error::Observation)).collect::<Result<Vec<_>>>()?;
        Ok((inspection,evidence))
    }
    fn verify(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt,allow:bool)->Result<legacy::TerminalObservation>{
        if self.journal.pending(&self.gate)?.is_some(){return Err(Error::Hold);}
        let d=self.read()?;
        legacy::observe_terminal_policy(self.gate.route(),&d,r,v,allow).map_err(Error::Observation)
    }
    fn preserve_gemini(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt)->Result<Outcome>{
        self.apply(|route,doc|legacy::plan_preserve_gemini_history(route,doc,r,v))
    }
    fn preserve_chat(&mut self,t:&LocalTerminal,known:&[Value])->Result<Outcome>{
        self.apply(|route,doc|legacy::plan_recovery(route,doc,t,known))
    }
    fn latest(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt,previous:Option<&Value>)->Result<Outcome>{
        self.apply(|route,doc|{
            let evidence=legacy::observe_terminal(route,doc,r,v).map_err(|_|legacy::Error::InvalidEvidence)?;
            if evidence.location()!=legacy::ReceiptLocation::Missing{return Ok(None);}
            legacy::plan_latest(route,doc,evidence.terminal(),previous)
        })
    }
}
impl crate::legacy_rolling::RollingSession for NativeLegacySession{
    fn route(&self)->&Route{self.inner.gate.route()}
    fn provider(&self)->Protocol{self.inner.gate.provider()}
    fn reconcile(&mut self)->Result<Outcome>{NativeLegacySession::reconcile(self)}
    fn observe_batch(&mut self,rows:&[crate::legacy_rolling::Row])->Result<(legacy::Inspection,Vec<legacy::TerminalObservation>)>{
        crate::legacy_rolling::RollingSession::observe_batch(&mut self.inner,rows)
    }
    fn verify(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt,allow:bool)->Result<legacy::TerminalObservation>{
        crate::legacy_rolling::RollingSession::verify(&mut self.inner,r,v,allow)
    }
    fn preserve_gemini(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt)->Result<Outcome>{
        crate::legacy_rolling::RollingSession::preserve_gemini(&mut self.inner,r,v)
    }
    fn preserve_chat(&mut self,t:&LocalTerminal,known:&[Value])->Result<Outcome>{
        crate::legacy_rolling::RollingSession::preserve_chat(&mut self.inner,t,known)
    }
    fn latest(&mut self,r:&crate::protocol::extended::ExtendedRequest,v:&crate::action_dispatch::DispatchReceipt,previous:Option<&Value>)->Result<Outcome>{
        self.latest_reviewed(r,v,previous)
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
    const ORDINARY_ID:&str="ordinary-request-001";
    fn reviewed(p:Protocol)->crate::protocol::extended::ExtendedRequest{
        crate::protocol::extended::parse_extended_request(p,&serde_json::json!({"id":ORDINARY_ID,"action":"read_file","path":"synthetic-fixture.txt"}).to_string()).unwrap()
    }
    fn request_frame(r:&crate::protocol::extended::ExtendedRequest)->String{
        let(a,b)=r.protocol.markers();format!("{a}\n{}\n{b}\n",r.payload)
    }
    fn append_body(s:&mut Session<MockWire>,text:&str){
        s.wire.doc.runs[0].text.push_str(text);
        s.wire.doc.runs[0].end=1+s.wire.doc.runs[0].text.encode_utf16().count();
        s.wire.doc.revision=format!("{}-changed",s.wire.doc.revision);
    }
    fn edit_body(s:&mut Session<MockWire>,old:&str,new:&str){
        s.wire.doc.runs[0].text=s.wire.doc.runs[0].text.replace(old,new);
        s.wire.doc.runs[0].end=1+s.wire.doc.runs[0].text.encode_utf16().count();
        s.wire.doc.revision=format!("{}-edited",s.wire.doc.revision);
    }
    fn terminal(r:&crate::protocol::extended::ExtendedRequest)->crate::action_dispatch::DispatchReceipt{
        crate::action_dispatch::DispatchReceipt{request_id:r.id.clone(),fingerprint:r.fingerprint.clone(),action:"read_file".into(),
            status:"completed".into(),elapsed_ms:2,result:serde_json::json!({"content":"exact local fixture result"})}
    }
    #[test]fn reviewed_observation_both_routes_and_origin_enforced(){
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let mut s=setup(p);let request=reviewed(p);append_body(&mut s,&request_frame(&request));
            let proof=s.observe_reviewed(&request).unwrap();
            assert_eq!(proof.request_id(),ORDINARY_ID);assert_eq!(proof.fingerprint(),request.fingerprint);
            assert_eq!(proof.reviewed_request(),&request);assert_eq!(proof.provider(),p);assert_eq!(proof.doc_id(),s.gate.id());
            assert_eq!(proof.origin(),legacy::ObservationOrigin::NativeRead);
            assert_eq!(s.revalidate_observation(&proof),Ok(()));
            let offline=s.gate.observe_reviewed_snapshot(&s.wire.doc,&request).unwrap();
            assert_eq!(offline.origin(),legacy::ObservationOrigin::OfflineSnapshot);
            assert_eq!(s.revalidate_observation(&offline),Err(Error::Observation(legacy::ObservationError::Route)));
            assert_eq!(s.gate.revalidate_reviewed_snapshot(&s.wire.doc,&offline),Ok(()));assert_eq!(s.wire.posts,0);
        }
    }
    #[test]fn original_gemini_request_id_alias_normalized_exactly(){
        let mut s=setup(Protocol::Gemini);
        let raw=serde_json::json!({"request_id":ORDINARY_ID,"action":"read_file","path":"synthetic-fixture.txt"}).to_string();
        let local=crate::protocol::extended::parse_extended_request(Protocol::Gemini,&raw).unwrap();
        let(a,b)=Protocol::Gemini.markers();append_body(&mut s,&format!("{a}\n{raw}\n{b}\n"));
        let proof=s.observe_reviewed(&local).unwrap();assert_eq!(proof.fingerprint(),local.fingerprint);
        assert_eq!(proof.reviewed_request(),&local);assert_eq!(s.wire.posts,0);
    }
    #[test]fn reviewed_missing_foreign_changed_unsupported_and_local_forgery(){
        let mut s=setup(Protocol::Chatgpt);let local=reviewed(Protocol::Chatgpt);
        assert_eq!(s.observe_reviewed(&local).unwrap_err(),Error::Observation(legacy::ObservationError::Missing));
        append_body(&mut s,&request_frame(&reviewed(Protocol::Gemini)));
        assert_eq!(s.observe_reviewed(&local).unwrap_err(),Error::Observation(legacy::ObservationError::Foreign));
        let mut s=setup(Protocol::Chatgpt);
        let changed=crate::protocol::extended::parse_extended_request(Protocol::Chatgpt,&serde_json::json!({"id":ORDINARY_ID,"action":"read_file","path":"changed.txt"}).to_string()).unwrap();
        append_body(&mut s,&request_frame(&changed));
        assert_eq!(s.observe_reviewed(&local).unwrap_err(),Error::Observation(legacy::ObservationError::Changed));
        let mut s=setup(Protocol::Chatgpt);let(a,b)=Protocol::Chatgpt.markers();
        append_body(&mut s,&format!("{a}\n{}\n{b}\n",serde_json::json!({"id":ORDINARY_ID,"action":"unsupported"})));
        assert_eq!(s.observe_reviewed(&local).unwrap_err(),Error::Observation(legacy::ObservationError::Unsupported));
        let mut forged=local.clone();forged.fingerprint="a".repeat(64);
        assert_eq!(s.observe_reviewed(&forged).unwrap_err(),Error::Observation(legacy::ObservationError::LocalSelector));
        let auth=crate::protocol::extended::parse_extended_request(Protocol::Chatgpt,&serde_json::json!({"id":ORDINARY_ID,"action":"run","script":"printf 'fixture'","cwd":"trial","timeout_seconds":3,"device_requirement":"authenticated"}).to_string()).unwrap();
        assert_eq!(s.observe_reviewed(&auth).unwrap_err(),Error::Observation(legacy::ObservationError::LocalSelector));
        assert_eq!(s.wire.posts,0);
    }
    #[test]fn duplicate_historical_and_stale_revision_refused(){
        let mut s=setup(Protocol::Chatgpt);let local=reviewed(Protocol::Chatgpt);let f=request_frame(&local);
        append_body(&mut s,&f);append_body(&mut s,&f);
        assert!(s.observe_reviewed(&local).is_err());assert_eq!(s.wire.posts,0);
        let mut s=setup(Protocol::Chatgpt);append_body(&mut s,&f);
        let proof=s.observe_reviewed(&local).unwrap();
        append_body(&mut s,"unrelated revision change\n");
        assert_eq!(s.revalidate_observation(&proof),Err(Error::Observation(legacy::ObservationError::Stale)));
        append_body(&mut s,&format!("<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>\n{}\n<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>\n",serde_json::json!({"id":ORDINARY_ID,"result":{"status":"completed"}})));
        assert_eq!(s.observe_reviewed(&local).unwrap_err(),Error::Observation(legacy::ObservationError::Historical));assert_eq!(s.wire.posts,0);
    }
    #[test]fn missing_marker_rejects_offline_and_native_observation(){
        let mut s=setup(Protocol::Chatgpt);let local=reviewed(Protocol::Chatgpt);append_body(&mut s,&request_frame(&local));
        edit_body(&mut s,NATIVE_TEST_MARKER,"wrong marker");
        assert!(s.observe_reviewed(&local).is_err());
        assert!(s.gate.observe_reviewed_snapshot(&s.wire.doc,&local).is_err());assert_eq!(s.wire.posts,0);
    }
    #[test]fn exact_bound_receipt_and_readback_separate_from_new_execution(){
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let mut s=setup(p);let request=reviewed(p);let frame=request_frame(&request);append_body(&mut s,&frame);
            let proof=s.observe_reviewed(&request).unwrap();let receipt=terminal(&request);
            let mut wrong=receipt.clone();wrong.fingerprint="f".repeat(64);
            assert!(matches!(proof.bind_terminal(&wrong),Err(legacy::ObservationError::ReceiptConflict)));
            let bound=proof.bind_terminal(&receipt).unwrap();
            let previous=fixture_previous(p);
            assert_eq!(s.apply(|r,d|legacy::plan_latest(r,d,&bound,previous.as_ref())),Ok(Outcome::Applied));
            let evidence=s.verify_terminal_receipt(&request,&receipt).unwrap();
            assert_eq!(evidence.location(),legacy::ReceiptLocation::LatestVerified);
            assert_eq!(s.observe_reviewed(&request).unwrap_err(),Error::Observation(legacy::ObservationError::Historical));
            edit_body(&mut s,&frame,"");
            // Request removal after execution is compatible with exact
            // durable terminal readback, but never with a new execution.
            assert_eq!(s.verify_terminal_receipt(&request,&receipt).unwrap().location(),legacy::ReceiptLocation::LatestVerified);
            assert_eq!(s.observe_reviewed(&request).unwrap_err(),Error::Observation(legacy::ObservationError::Missing));
            assert_eq!(s.wire.posts,1);
        }
    }
    #[test]fn terminal_evidence_recovery_copy_and_forged_receipt_hold(){
        let mut s=setup(Protocol::Chatgpt);let request=reviewed(Protocol::Chatgpt);append_body(&mut s,&request_frame(&request));
        let proof=s.observe_reviewed(&request).unwrap();let receipt=terminal(&request);
        assert_eq!(s.verify_terminal_receipt(&request,&receipt).unwrap().location(),legacy::ReceiptLocation::Missing);
        let bound=proof.bind_terminal(&receipt).unwrap();
        assert_eq!(s.apply(|r,d|legacy::plan_latest(r,d,&bound,None)),Ok(Outcome::Applied));
        assert_eq!(s.apply(|r,d|legacy::plan_recovery(r,d,&bound,&[])),Ok(Outcome::Applied));
        assert_eq!(s.verify_terminal_receipt(&request,&receipt).unwrap().location(),legacy::ReceiptLocation::LatestAndRecoveryVerified);
        let mut wrong=receipt.clone();wrong.result=serde_json::json!({"content":"forged"});
        assert_eq!(s.verify_terminal_receipt(&request,&wrong).unwrap_err(),Error::Observation(legacy::ObservationError::ReceiptConflict));
        assert_eq!(s.wire.posts,2);
    }
    #[test]fn exact_historical_copy_is_readback_only_and_duplicate_history_holds(){
        let mut s=setup(Protocol::Chatgpt);let request=reviewed(Protocol::Chatgpt);append_body(&mut s,&request_frame(&request));
        let receipt=terminal(&request);let bound=s.observe_reviewed(&request).unwrap().bind_terminal(&receipt).unwrap();
        assert_eq!(s.apply(|r,d|legacy::plan_latest(r,d,&bound,None)),Ok(Outcome::Applied));
        let body=s.wire.doc.runs[0].text.clone();
        let exact=body.split_once(crate::docs_sync::CHAT_START).unwrap().1.split_once(crate::docs_sync::CHAT_END).unwrap().0.to_owned();
        edit_body(&mut s,&format!("{}{exact}{}",crate::docs_sync::CHAT_START,crate::docs_sync::CHAT_END),
            &format!("{}\n{{}}\n{}",crate::docs_sync::CHAT_START,crate::docs_sync::CHAT_END));
        let archived=format!("<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>{exact}<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>\n");
        append_body(&mut s,&archived);
        assert_eq!(s.verify_terminal_receipt(&request,&receipt).unwrap().location(),legacy::ReceiptLocation::HistoricalVerified);
        assert_eq!(s.observe_reviewed(&request).unwrap_err(),Error::Observation(legacy::ObservationError::Historical));
        append_body(&mut s,&archived);
        assert_eq!(s.verify_terminal_receipt(&request,&receipt).unwrap_err(),Error::Observation(legacy::ObservationError::ReceiptConflict));
        assert_eq!(s.wire.posts,1);
    }
    #[test]fn unknown_intent_blocks_observation_and_terminal_readback_until_reconcile(){
        let mut s=setup(Protocol::Chatgpt);let request=reviewed(Protocol::Chatgpt);append_body(&mut s,&request_frame(&request));
        let bound=s.observe_reviewed(&request).unwrap().bind_terminal(&terminal(&request)).unwrap();
        s.wire.unknown=true;s.wire.apply_unknown=true;
        assert_eq!(s.apply(|r,d|legacy::plan_latest(r,d,&bound,None)),Err(Error::Uncertain));
        assert_eq!(s.observe_reviewed(&request).unwrap_err(),Error::Hold);
        assert_eq!(s.verify_terminal_receipt(&request,&terminal(&request)).unwrap_err(),Error::Hold);
        assert_eq!(s.reconcile(),Ok(Outcome::Reconciled));
        assert_eq!(s.verify_terminal_receipt(&request,&terminal(&request)).unwrap().location(),legacy::ReceiptLocation::LatestVerified);
        assert_eq!(s.wire.posts,1);
    }
    fn second_reviewed(p:Protocol)->crate::protocol::extended::ExtendedRequest{
        crate::protocol::extended::parse_extended_request(p,&serde_json::json!({"id":"ordinary-request-002","action":"read_file","path":"second-fixture.txt"}).to_string()).unwrap()
    }
    fn receipt_sha(r:&crate::action_dispatch::DispatchReceipt)->String{
        use sha2::{Digest,Sha256};format!("{:x}",Sha256::digest(serde_json::to_vec(r).unwrap()))
    }
    #[test]fn rolling_two_ordinary_requests_both_providers_preserve_remote_history(){
        use crate::legacy_rolling::{RollingJournal,RollingOutcome};
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let mut s=setup(p);let first=reviewed(p);let second=second_reviewed(p);
            append_body(&mut s,&request_frame(&first));append_body(&mut s,&request_frame(&second));
            let r1=terminal(&first);let r2=terminal(&second);
            let mut j=RollingJournal::memory().unwrap();
            j.record_fixture(s.gate.route(),&first,&r1).unwrap();
            j.record_fixture(s.gate.route(),&second,&r2).unwrap();
            assert_eq!(j.pending_count_for(s.gate.id()).unwrap(),2);
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);
            assert!(j.is_confirmed(s.gate.id(),&first.id,&receipt_sha(&r1)).unwrap());
            assert!(j.is_confirmed(s.gate.id(),&second.id,&receipt_sha(&r2)).unwrap());
            assert_eq!(j.pending_count_for(s.gate.id()).unwrap(),0);
            assert_eq!(s.verify_terminal_receipt(&first,&r1).unwrap().location(),if p==Protocol::Chatgpt{legacy::ReceiptLocation::RecoveryVerified}else{legacy::ReceiptLocation::HistoricalVerified});
            assert_eq!(s.verify_terminal_receipt(&second,&r2).unwrap().location(),legacy::ReceiptLocation::LatestVerified);
            assert!(s.wire.doc.runs[0].text.contains("Preserve history."));
            let posts=s.wire.posts;assert_eq!(posts,3);
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Idle);assert_eq!(s.wire.posts,posts);
        }
    }
    #[test]fn rolling_unknown_prior_slot_holds_without_overwrite(){
        use crate::legacy_rolling::{RollingJournal,Error as RollError};
        let mut s=setup(Protocol::Chatgpt);let first=reviewed(Protocol::Chatgpt);
        append_body(&mut s,&request_frame(&first));
        edit_body(&mut s,&format!("{}\n{{}}\n{}",crate::docs_sync::CHAT_START,crate::docs_sync::CHAT_END),
            &format!("{}\n{}\n{}",crate::docs_sync::CHAT_START,serde_json::json!({"id":"unknown-old-001","result":{"status":"completed"}}),crate::docs_sync::CHAT_END));
        let mut j=RollingJournal::memory().unwrap();
        j.record_fixture(s.gate.route(),&first,&terminal(&first)).unwrap();
        let before=s.wire.doc.clone();
        assert_eq!(j.deliver_with(&mut s),Err(RollError::DeliveryHold));assert_eq!(s.wire.doc,before);assert_eq!(s.wire.posts,0);
    }
    #[test]fn rolling_unknown_preservation_ack_reconciles_before_new_latest(){
        use crate::legacy_rolling::{RollingJournal,RollingOutcome,Error as RollError};
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let mut s=setup(p);let first=reviewed(p);let second=second_reviewed(p);
            append_body(&mut s,&request_frame(&first));append_body(&mut s,&request_frame(&second));
            let r1=terminal(&first);let r2=terminal(&second);let mut j=RollingJournal::memory().unwrap();
            j.record_fixture(s.gate.route(),&first,&r1).unwrap();j.record_fixture(s.gate.route(),&second,&r2).unwrap();
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);
            s.wire.unknown=true;s.wire.apply_unknown=true;
            assert_eq!(j.deliver_with(&mut s),Err(RollError::DeliveryHold));assert_eq!(s.wire.posts,2);
            s.wire.unknown=false;
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Reconciled);assert_eq!(s.wire.posts,2);
            assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);assert_eq!(s.wire.posts,3);
            assert!(j.is_confirmed(s.gate.id(),&second.id,&receipt_sha(&r2)).unwrap());
        }
    }
    #[test]fn rolling_concurrent_revision_refusal_keeps_old_latest(){
        use crate::legacy_rolling::{RollingJournal,RollingOutcome,Error as RollError};
        let p=Protocol::Gemini;let mut s=setup(p);let first=reviewed(p);let second=second_reviewed(p);
        append_body(&mut s,&request_frame(&first));append_body(&mut s,&request_frame(&second));
        let r1=terminal(&first);let r2=terminal(&second);let mut j=RollingJournal::memory().unwrap();
        j.record_fixture(s.gate.route(),&first,&r1).unwrap();j.record_fixture(s.gate.route(),&second,&r2).unwrap();
        assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);
        s.wire.conflict=true;assert_eq!(j.deliver_with(&mut s),Err(RollError::DeliveryHold));assert_eq!(s.wire.posts,1);
        assert_eq!(s.verify_terminal_receipt(&first,&r1).unwrap().location(),legacy::ReceiptLocation::LatestVerified);
        s.wire.conflict=false;append_body(&mut s,"concurrent outside edit\n");
        assert_eq!(j.deliver_with(&mut s).unwrap(),RollingOutcome::Applied);assert_eq!(s.wire.posts,3);
        assert!(j.is_confirmed(s.gate.id(),&second.id,&receipt_sha(&r2)).unwrap());
    }
    #[test]fn staged_native_oauth_mock_refresh_and_session_is_send(){
        use std::{io::Write,os::unix::fs::DirBuilderExt,sync::{Arc,atomic::{AtomicUsize,Ordering}}};
        use crate::auth::{self,AuthProvider,OAuthConfig,TokenReply,RefreshTransport};
        fn require_send<T:Send>(){}require_send::<NativeLegacySession>();
        static N:AtomicUsize=AtomicUsize::new(0);
        let suffix=format!("{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed));
        let authroot=std::env::temp_dir().join(format!("rust-stage-auth-rolling-{suffix}"));
        let journalroot=std::env::temp_dir().join(format!("rust-stage-legacy-rolling-{suffix}"));
        struct Cleanup(Vec<std::path::PathBuf>);impl Drop for Cleanup{fn drop(&mut self){for p in &self.0{let _=fs::remove_dir_all(p);}}}
        let _c=Cleanup(vec![authroot.clone(),journalroot.clone()]);
        for p in [&authroot,&journalroot]{fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
        let write=|name:&str,body:&str|{
            let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(authroot.join(name)).unwrap();
            f.write_all(body.as_bytes()).unwrap();f.sync_all().unwrap();
        };
        write("oauth-desktop.json",r#"{"installed":{"client_id":"synthetic-id","client_secret":"synthetic-secret","token_uri":"https://oauth2.googleapis.com/token"}}"#);
        write("oauth-refresh.json",&serde_json::json!({"refresh_token":"synthetic-refresh","scope":auth::DOCS_SCOPE}).to_string());
        struct MockRefresh(Arc<AtomicUsize>);
        impl RefreshTransport for MockRefresh{
            fn refresh(&mut self,_:&OAuthConfig,_:&str)->std::result::Result<TokenReply,auth::AuthError>{
                self.0.fetch_add(1,Ordering::SeqCst);
                Ok(serde_json::from_value(serde_json::json!({"access_token":"synthetic-access-token","expires_in":3600,"token_type":"Bearer","scope":auth::DOCS_SCOPE})).unwrap())
            }
        }
        let calls=Arc::new(AtomicUsize::new(0));
        let mut provider=AuthProvider::open(&authroot,MockRefresh(calls.clone())).unwrap();
        let gate=fixture_gate(Protocol::Chatgpt).unwrap();let j=IntentJournal::create(&journalroot).unwrap();
        // Construct native HTTPS adapter but never fetch or POST: only mock
        // native OAuth wrapper token replacement, proving no real traffic.
        let mut session=NativeLegacySession::open(gate,j,"synthetic-initial".into()).unwrap();
        session.refresh_from(&mut provider).unwrap();session.refresh_from(&mut provider).unwrap();assert_eq!(calls.load(Ordering::SeqCst),1);
        provider.invalidate();session.refresh_from(&mut provider).unwrap();assert_eq!(calls.load(Ordering::SeqCst),2);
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
