//! Dedicated opt-in Docs staging integration for the locally approved pool.
//! No production routing. Documents can select only pre-reviewed requests;
//! no grant or external/device action is created by this module.
#![cfg(target_os="linux")]
use crate::{
    action_dispatch::DispatchReceipt,
    docs_sync::{self,Snapshot},
    protocol::{self,Protocol,extended::{self,ExtendedRequest,DeviceRequirement,ExtendedAction}},
    receipt_sync::{self,Scope,Ledger,ReceiptTransport,Heartbeat},
    scheduler::ResourceSample,
};
use std::{collections::BTreeMap,sync::atomic::{AtomicBool,Ordering}};
pub const POOL_MARKER:&str="RUST_BRIDGE_APPROVED_POOL_V1";
const PREFIX:&str="rustfixture-pool-";
const LIMIT:usize=32;

#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Error {Scope,Layout,UnsafeRequest,QueuedSelectorMissing,Conflict,Pool,Capacity,Receipt,Docs,Clock}
impl Error{pub fn code(self)->&'static str{match self{
    Self::Scope=>"POOL_STAGING_SCOPE_DENIED",Self::Layout=>"POOL_STAGING_LAYOUT_INVALID",
    Self::UnsafeRequest=>"POOL_STAGING_REQUEST_DENIED",Self::QueuedSelectorMissing=>"POOL_QUEUED_SELECTOR_REMOVED_HOLD_CANCEL_LOCALLY",Self::Conflict=>"POOL_REQUEST_IDENTITY_CONFLICT",
    Self::Pool=>"POOL_STATE_OR_APPROVAL_UNCERTAIN",Self::Capacity=>"POOL_LIFETIME_CAPACITY_REACHED_HOLD_NEW_ADMISSION",Self::Receipt=>"POOL_RECEIPT_UNCERTAIN_NO_REPLAY",
    Self::Docs=>"POOL_DOCS_SYNC_FAILED",Self::Clock=>"POOL_CLOCK_INVALID",
}}}
pub type Result<T>=std::result::Result<T,Error>;
pub struct DocumentScope{doc:String,provider:Protocol,receipt:Scope}
impl DocumentScope{
    pub fn new(expected_pool:&str,target:&str,serial_doc:&str,provider:Protocol)->Result<Self>{
        let valid=|s:&str|(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_');
        if !valid(serial_doc)||target==serial_doc||expected_pool!=target||!valid(target){return Err(Error::Scope);}
        let receipt=Scope::new(expected_pool,target,provider).map_err(|_|Error::Scope)?;
        Ok(Self{doc:target.into(),provider,receipt})
    }
    pub fn id(&self)->&str{&self.doc}
    pub fn provider(&self)->Protocol{self.provider}
    fn request_ok(&self,r:&ExtendedRequest)->bool{
        r.protocol==self.provider&&r.id.starts_with(PREFIX)&&protocol::valid_id(&r.id)&&r.device_requirement==DeviceRequirement::Background&&!matches!(&r.action,ExtendedAction::RunRust{..}|ExtendedAction::RunRegistered{..})
    }
    fn validate(&self,doc:&Snapshot)->Result<Vec<ExtendedRequest>>{
        if doc.id!=self.doc||doc.revision.is_empty(){return Err(Error::Scope);}
        receipt_sync::validate_staging_layout(&self.receipt,doc).map_err(|_|Error::Layout)?;
        let body:String=doc.runs.iter().map(|r|r.text.as_str()).collect();
        if body.lines().filter(|l|*l==POOL_MARKER).count()!=1{return Err(Error::Layout);}
        // The marker itself may not be in a request, receipt/archive, status or
        // managed block. Require it before every protocol/section start marker.
        let marker_pos=body.split_inclusive('\n').scan(0usize,|pos,line|{let old=*pos;*pos+=line.len();Some((old,line))})
            .find(|(_,line)|line.trim_end_matches(['\r','\n'])==POOL_MARKER).map(|(p,_)|p).ok_or(Error::Layout)?;
        let managed_end=body.find(docs_sync::MANAGED_END);
        if managed_end.is_some_and(|p|marker_pos<=p){return Err(Error::Layout);}
        let starts=[Protocol::Chatgpt.markers().0,Protocol::Gemini.markers().0,
            self.receipt.markers(false).0,self.receipt.markers(true).0,receipt_sync::QS,receipt_sync::RS,
            docs_sync::CHAT_START,docs_sync::GEM_START];
        if starts.iter().filter_map(|s|body.find(s)).any(|p|p<marker_pos){return Err(Error::Layout);}
        let requests=extended::parse_extended_document(&body).map_err(|_|Error::UnsafeRequest)?;
        if requests.len()>LIMIT||requests.iter().any(|r|!self.request_ok(r)){return Err(Error::UnsafeRequest);}
        let mut ids=BTreeMap::new();
        for r in &requests{
            if ids.insert(&r.id,&r.fingerprint).is_some(){return Err(Error::Conflict);}
        }
        Ok(requests)
    }
}
#[derive(Clone,Debug)]
pub struct Admitted {pub request:ExtendedRequest,pub status:String}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Admission{Inserted,Duplicate,Waiting}
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub struct Tick{pub claimed:usize,pub recovered:usize,pub reconciled:usize,pub metrics_unavailable:bool}
/// The native implementer is backed by immutable locally approved selectors.
/// A Docs request never creates a grant or workspace.
pub trait PoolBackend{
    fn admitted(&self)->Result<Vec<Admitted>>;
    fn submit(&mut self,r:&ExtendedRequest,now:i64)->Result<Admission>;
    fn terminal_receipt(&self,id:&str)->Result<Option<DispatchReceipt>>;
    fn tick(&mut self,now:i64,stop:&AtomicBool,metrics:&mut dyn FnMut()->Option<ResourceSample>)->Result<Tick>;
}
#[derive(Debug,Default,Eq,PartialEq)]
pub struct Cycle{pub admitted:usize,pub waiting:usize,pub duplicates:usize,pub published:usize,pub claimed:usize,pub recovered:usize,pub reconciled:usize,pub metrics_unavailable:bool}
fn action_name(r:&ExtendedRequest)->&'static str{match &r.action{
    ExtendedAction::RunCapability{..}=>"run_capability",
    ExtendedAction::Run{..}=>"run",
    ExtendedAction::RunRust{..}=>"run_rust",
    ExtendedAction::RunRegistered{..}=>"run_registered",
    ExtendedAction::ContextSnapshot{..}=>"context_snapshot",
    ExtendedAction::ContextSearch{..}=>"context_search",
    ExtendedAction::ContextOverview{..}=>"context_overview",
    ExtendedAction::Existing(a)=>match a{
        protocol::Action::ReadFile{..}=>"read_file",protocol::Action::ListFiles{..}=>"list_files",
        protocol::Action::ReadResult{..}=>"read_result",protocol::Action::FindResult{..}=>"find_result",
    },
}}
fn index(pool:&impl PoolBackend,scope:&DocumentScope)->Result<BTreeMap<String,Admitted>>{
    let mut admitted=BTreeMap::new();
    let rows=pool.admitted()?;
    if rows.len()>256{return Err(Error::Pool);}
    for row in rows{
        if !scope.request_ok(&row.request)||admitted.insert(row.request.id.clone(),row).is_some(){return Err(Error::Conflict);}
    }
    Ok(admitted)
}
fn publish<P:PoolBackend,T:ReceiptTransport>(p:&P,ledger:&mut Ledger,t:&mut T,scope:&DocumentScope,admitted:&BTreeMap<String,Admitted>)->Result<usize>{
    let mut delivered=0;
    // Read all admitted selectors, not only those currently present in Docs.
    // This is necessary when the request was removed after execution.
    for row in admitted.values(){
        let req=&row.request;
        let receipt=p.terminal_receipt(&req.id)?;
        let Some(receipt)=receipt else{
            if matches!(row.status.as_str(),"VERIFIED"|"FAILED"){return Err(Error::Receipt);}
            continue;
        };
        if receipt.request_id!=req.id||receipt.fingerprint!=req.fingerprint||receipt.action!=action_name(req)||
           !matches!((row.status.as_str(),receipt.status.as_str()),("VERIFIED","completed")|("FAILED","failed")){return Err(Error::Receipt);}
        ledger.record(&scope.receipt,&req.id,&req.fingerprint,&serde_json::to_value(&receipt).map_err(|_|Error::Receipt)?)
            .map_err(|_|Error::Receipt)?;
        let sync=receipt_sync::deliver(ledger,t,&scope.receipt,&req.id).map_err(|_|Error::Receipt)?;
        if sync!=receipt_sync::Sync::AlreadyConfirmed{delivered+=1;}
    }
    Ok(delivered)
}
/// First prove all incoming identities and delivery layout, reconcile durable
/// terminal receipts, then admit exact local grants. Never execute on an
/// uncertain pending receipt or a changed selector. No request is synthesized.
fn check_queued(admitted:&BTreeMap<String,Admitted>,requests:&[ExtendedRequest])->Result<()>{
    for row in admitted.values(){
        if row.status=="QUEUED"&&requests.iter().find(|r|r.id==row.request.id)!=Some(&row.request){
            // A removed queued selector is not permission to execute. Explicit
            // trusted local cancellation is separate; retain durable state.
            return Err(Error::QueuedSelectorMissing);
        }
    }
    Ok(())
}
fn check_incoming(admitted:&BTreeMap<String,Admitted>,requests:&[ExtendedRequest])->Result<usize>{
    let mut duplicates=0;
    for req in requests{
        if let Some(old)=admitted.get(&req.id){
            if old.request!=*req{return Err(Error::Conflict);}
            duplicates+=1;
        }
    }
    Ok(duplicates)
}
fn evidence<T:ReceiptTransport>(ledger:&Ledger,t:&mut T,scope:&DocumentScope)->Result<(Vec<ExtendedRequest>,receipt_sync::LedgerEvidence)>{
    let snapshot=t.fetch(scope.id()).map_err(|_|Error::Docs)?;
    let requests=scope.validate(&snapshot)?;
    let evidence=receipt_sync::validate_ledger_evidence(ledger,&scope.receipt,&snapshot).map_err(|_|Error::Receipt)?;
    Ok((requests,evidence))
}
pub fn cycle<P:PoolBackend,T:ReceiptTransport>(
    pool:&mut P,ledger:&mut Ledger,t:&mut T,scope:&DocumentScope,stop:&AtomicBool,mut metrics:impl FnMut()->Option<ResourceSample>,
    now:i64,elapsed_ms:u64,cycle_no:u64,
)->Result<Cycle>{
    if now<0{return Err(Error::Clock);}
    if stop.load(Ordering::SeqCst){return Ok(Cycle::default());}
    let (requests,_)=evidence(ledger,t,scope)?;
    let admitted=index(pool,scope)?;
    let mut report=Cycle::default();
    check_incoming(&admitted,&requests)?;
    // Publish independently saved terminal receipts even when their original
    // request disappeared; queued selectors are checked only afterwards.
    report.published=publish(pool,ledger,t,scope,&admitted)?;
    let (fresh,gate)=evidence(ledger,t,scope)?;
    if gate!=receipt_sync::LedgerEvidence::Clean{return Err(Error::Receipt);}
    let admitted=index(pool,scope)?;
    report.duplicates=check_incoming(&admitted,&fresh)?;
    check_queued(&admitted,&fresh)?;
    for req in &fresh{
        if stop.load(Ordering::SeqCst){break;}
        if admitted.contains_key(&req.id){continue;}
        match pool.submit(req,now)?{
            Admission::Inserted=>report.admitted+=1,
            Admission::Duplicate=>report.duplicates+=1,
            Admission::Waiting=>report.waiting+=1,
        }
    }
    if !stop.load(Ordering::SeqCst){
        // Admission may have taken time. Immediately before the bounded
        // scheduling wave, reread the current revision and canonical evidence.
        let (latest,gate)=evidence(ledger,t,scope)?;
        if gate!=receipt_sync::LedgerEvidence::Clean{return Err(Error::Receipt);}
        let current=index(pool,scope)?;
        check_incoming(&current,&latest)?;
        check_queued(&current,&latest)?;
        let tick=pool.tick(now,stop,&mut metrics)?;
        report.claimed=tick.claimed;report.recovered=tick.recovered;report.reconciled=tick.reconciled;
        report.metrics_unavailable=tick.metrics_unavailable;
    }
    let after=index(pool,scope)?;
    evidence(ledger,t,scope)?;
    report.published+=publish(pool,ledger,t,scope,&after)?;
    let count=|names:&[&str]|after.values().filter(|r|names.contains(&r.status.as_str())).count()as u64;
    receipt_sync::sync_status(ledger,t,&scope.receipt,Heartbeat{cycle:cycle_no,elapsed_ms,observed_at:now as u64,
        queued:count(&["QUEUED"]),running:count(&["RUNNING","LEASED"]),completed:count(&["VERIFIED"]),failed:count(&["FAILED","HOLD","INTERRUPTED","CANCELLED","BLOCKED"])})
        .map_err(|_|Error::Receipt)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{docs_sync::{Patch,TextRun,Transport},receipt_sync::ReceiptWrite};
    use serde_json::json;
    const DOC:&str="synthetic-pool-document-001";
    const SERIAL:&str="synthetic-serial-document-002";
    const RID:&str="rustfixture-pool-test001";
    const RID2:&str="rustfixture-pool-test002";
    fn scope()->DocumentScope{DocumentScope::new(DOC,DOC,SERIAL,Protocol::Chatgpt).unwrap()}
    fn req(id:&str,path:&str)->ExtendedRequest{extended::parse_extended_request(Protocol::Chatgpt,&json!({"id":id,"action":"read_file","path":path}).to_string()).unwrap()}
    fn frame(r:&ExtendedRequest)->String{let (a,b)=r.protocol.markers();format!("{a}\n{}\n{b}\n",r.payload)}
    struct MockDocs{body:String,rev:usize,posts:usize,unknown:bool,fetches:usize,remove_on_fetch:Option<(usize,String)>}
    impl MockDocs{fn new(s:&DocumentScope,requests:&[ExtendedRequest])->Self{
        let(a,b)=s.receipt.markers(false);let(c,d)=s.receipt.markers(true);
        Self{body:format!("RUST_BRIDGE_STAGING_FIXTURES_V1\n{POOL_MARKER}\n{a}\n{b}\n{c}\n{d}\n{}\n[]\n{}\n{}\n{{}}\n{}\n{}",
            receipt_sync::QS,receipt_sync::QE,receipt_sync::RS,receipt_sync::RE,requests.iter().map(frame).collect::<String>()),rev:1,posts:0,unknown:false,fetches:0,remove_on_fetch:None}
    }}
    impl Transport for MockDocs{
        fn revision(&mut self,_:&str)->docs_sync::Result<Option<String>>{Ok(Some(self.rev.to_string()))}
        fn fetch(&mut self,id:&str)->docs_sync::Result<Snapshot>{
            self.fetches+=1;
            if let Some((n,remove))=&self.remove_on_fetch{if self.fetches==*n{self.body=self.body.replace(remove,"");self.rev+=1;}}
            Ok(Snapshot{id:id.into(),title:"staging".into(),revision:self.rev.to_string(),runs:vec![TextRun{start:1,end:1+self.body.encode_utf16().count(),text:self.body.clone()}]})
        }
        fn guarded_update(&mut self,_:&str,_:&Patch)->docs_sync::Result<String>{panic!("generic patch forbidden")}
    }
    impl ReceiptTransport for MockDocs{
        fn guarded_receipt_update(&mut self,id:&str,w:&ReceiptWrite<'_>)->docs_sync::Result<String>{
            let doc=self.fetch(id)?;receipt_sync::validate_receipt_write(&doc,w)?;
            let p=w.patch();let mut u:Vec<u16>=self.body.encode_utf16().collect();
            u.splice(p.start-1..p.end-1,p.insert.encode_utf16());self.body=String::from_utf16(&u).unwrap();
            self.rev+=1;self.posts+=1;
            if self.unknown{self.unknown=false;return Err(docs_sync::Error::AmbiguousAcknowledgment);}
            Ok(id.into())
        }
    }
    #[derive(Default)]
    struct FakePool{approved:BTreeMap<String,ExtendedRequest>,rows:BTreeMap<String,Admitted>,runs:usize,submits:usize,wrong_receipt:bool}
    impl PoolBackend for FakePool{
        fn admitted(&self)->Result<Vec<Admitted>>{Ok(self.rows.values().cloned().collect())}
        fn submit(&mut self,r:&ExtendedRequest,_:i64)->Result<Admission>{
            self.submits+=1;
            if self.approved.get(&r.id)!=Some(r){return Ok(Admission::Waiting);}
            if self.rows.contains_key(&r.id){return Ok(Admission::Duplicate);}
            self.rows.insert(r.id.clone(),Admitted{request:r.clone(),status:"QUEUED".into()});Ok(Admission::Inserted)
        }
        fn terminal_receipt(&self,id:&str)->Result<Option<DispatchReceipt>>{
            let Some(row)=self.rows.get(id)else{return Ok(None)};
            if row.status!="VERIFIED"{return Ok(None);}
            let r=&row.request;
            Ok(Some(DispatchReceipt{request_id:r.id.clone(),fingerprint:if self.wrong_receipt{"bad".into()}else{r.fingerprint.clone()},
                action:action_name(r).into(),status:"completed".into(),elapsed_ms:1,result:json!({"fixture":true})}))
        }
        fn tick(&mut self,_:i64,stop:&AtomicBool,m:&mut dyn FnMut()->Option<ResourceSample>)->Result<Tick>{
            if stop.load(Ordering::SeqCst){return Ok(Tick::default());}
            if m().is_none(){return Ok(Tick{metrics_unavailable:true,..Tick::default()});}
            let mut n=0;
            for row in self.rows.values_mut(){if row.status=="QUEUED"{row.status="VERIFIED".into();n+=1;}}
            self.runs+=n;Ok(Tick{claimed:n,..Tick::default()})
        }
    }
    fn run(p:&mut FakePool,l:&mut Ledger,t:&mut MockDocs,s:&DocumentScope)->Result<Cycle>{
        cycle(p,l,t,s,&AtomicBool::new(false),||Some(ResourceSample{available_kib:500000,cpu_load_per_cpu_milli:100}),1,2,3)
    }
    #[test] fn exact_local_grants_only_and_repeat_never_dispatches(){
        let s=scope();let a=req(RID,"a.txt");let b=req(RID2,"b.txt");
        let mut p=FakePool::default();p.approved.insert(RID.into(),a.clone());
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[a,b]);
        let r=run(&mut p,&mut l,&mut t,&s).unwrap();assert_eq!((r.admitted,r.waiting,r.claimed,r.published),(1,1,1,1));assert_eq!(p.runs,1);
        let r=run(&mut p,&mut l,&mut t,&s).unwrap();assert_eq!((r.admitted,r.duplicates,r.claimed,r.published),(0,1,0,0));assert_eq!(p.runs,1);
    }
    #[test] fn changed_identity_rejected_before_dispatch(){
        let s=scope();let a=req(RID,"a.txt");let mut p=FakePool::default();p.approved.insert(RID.into(),a.clone());
        p.rows.insert(RID.into(),Admitted{request:a,status:"QUEUED".into()});
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[req(RID,"changed.txt")]);
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Conflict));assert_eq!((p.runs,p.submits,t.posts),(0,0,0));
    }
    #[test] fn removed_request_still_publishes_durable_receipt(){
        let s=scope();let mut p=FakePool::default();
        p.rows.insert(RID.into(),Admitted{request:req(RID,"a.txt"),status:"VERIFIED".into()});
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[]);
        let r=run(&mut p,&mut l,&mut t,&s).unwrap();assert_eq!((r.published,p.runs,p.submits),(1,0,0));
        assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::Confirmed);
    }
    #[test] fn ambiguous_receipt_blocks_new_dispatch_then_exactly_reconciles(){
        let s=scope();let mut p=FakePool::default();let b=req(RID2,"b.txt");p.approved.insert(RID2.into(),b.clone());
        p.rows.insert(RID.into(),Admitted{request:req(RID,"a.txt"),status:"VERIFIED".into()});
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[b]);t.unknown=true;
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));assert_eq!((p.runs,p.submits),(0,0));
        assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::Inflight);
        let r=run(&mut p,&mut l,&mut t,&s).unwrap();assert_eq!((r.claimed,p.runs),(1,1));
    }
    #[test] fn removed_queued_request_holds_after_known_terminal_publication(){
        let s=scope();let mut p=FakePool::default();
        p.rows.insert(RID.into(),Admitted{request:req(RID,"a.txt"),status:"VERIFIED".into()});
        p.rows.insert(RID2.into(),Admitted{request:req(RID2,"b.txt"),status:"QUEUED".into()});
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[]);
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::QueuedSelectorMissing));
        assert_eq!(p.runs,0);assert_eq!(p.rows[RID2].status,"QUEUED");
        assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::Confirmed);
    }
    #[test] fn selector_removed_after_admission_before_tick_holds(){
        let s=scope();let a=req(RID,"a.txt");let mut p=FakePool::default();
        p.approved.insert(RID.into(),a.clone());
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[a.clone()]);
        t.remove_on_fetch=Some((3,frame(&a)));
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::QueuedSelectorMissing));
        assert_eq!((p.runs,p.submits),(0,1));assert_eq!(p.rows[RID].status,"QUEUED");
    }
    fn known_receipt(s:&DocumentScope,l:&mut Ledger,t:&mut MockDocs)->String{
        l.record(&s.receipt,RID,&"a".repeat(64),&json!({"status":"completed","result":"exact"})).unwrap();
        receipt_sync::deliver(l,t,&s.receipt,RID).unwrap();
        let (start,end)=s.receipt.markers(false);
        t.body.split_once(start).unwrap().1.split_once(end).unwrap().0.to_owned()
    }
    #[test] fn unknown_preexisting_receipt_is_refused(){
        let s=scope();let mut p=FakePool::default();let mut t=MockDocs::new(&s,&[]);
        let mut other=Ledger::memory().unwrap();known_receipt(&s,&mut other,&mut t);
        let mut l=Ledger::memory().unwrap();let before=t.posts;
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));
        assert_eq!((p.runs,p.submits,t.posts),(0,0,before));
    }
    #[test] fn forged_receipt_and_missing_confirmed_evidence_hold(){
        let s=scope();let mut p=FakePool::default();let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[]);
        let block=known_receipt(&s,&mut l,&mut t);let before=t.posts;
        let original=t.body.clone();t.body=t.body.replace(&block,&block.replace("exact","forged"));
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));
        t.body=original.replace(&block,"\n");
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));
        assert_eq!(t.posts,before);assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::Confirmed);
    }
    #[test] fn exact_archive_transitional_duplicate_holds_new_execution(){
        let s=scope();let new=req(RID2,"b.txt");let mut p=FakePool::default();p.approved.insert(RID2.into(),new.clone());
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[new]);
        known_receipt(&s,&mut l,&mut t);t.unknown=true;
        assert!(receipt_sync::archive_confirmed(&mut l,&mut t,&s.receipt,RID,true).is_err());
        assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::ArchiveCopyInflight);
        let doc=t.fetch(DOC).unwrap();
        assert_eq!(receipt_sync::validate_ledger_evidence(&l,&s.receipt,&doc).unwrap(),receipt_sync::LedgerEvidence::ArchiveHold);
        let before=t.posts;
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));
        assert_eq!((p.runs,p.submits,t.posts),(0,0,before));
    }
    #[test] fn cross_section_duplicate_confirmed_receipt_holds(){
        let s=scope();let mut p=FakePool::default();let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[]);
        let block=known_receipt(&s,&mut l,&mut t);let before=t.posts;
        let(a,b)=s.receipt.markers(true);
        t.body=t.body.replace(&format!("{a}\n{b}"),&format!("{a}{block}{b}"));
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));
        assert_eq!((p.runs,p.submits,t.posts),(0,0,before));
    }
    #[test] fn wrong_terminal_receipt_blocks_publication(){
        let s=scope();let mut p=FakePool{wrong_receipt:true,..Default::default()};
        p.rows.insert(RID.into(),Admitted{request:req(RID,"a.txt"),status:"VERIFIED".into()});
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[]);
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Receipt));assert_eq!((p.runs,t.posts),(0,0));
    }
    #[test] fn marker_scope_and_device_action_gate(){
        assert!(matches!(DocumentScope::new(DOC,DOC,DOC,Protocol::Chatgpt),Err(Error::Scope)));
        let s=scope();let mut p=FakePool::default();let mut l=Ledger::memory().unwrap();
        let req=extended::parse_extended_request(Protocol::Chatgpt,&json!({"id":RID,"action":"run","script":"true","cwd":"trial","device_requirement":"authenticated"}).to_string()).unwrap();
        let mut t=MockDocs::new(&s,&[req]);assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::UnsafeRequest));
        let mut t=MockDocs::new(&s,&[]);t.body=t.body.replace(POOL_MARKER,"wrong");
        assert_eq!(run(&mut p,&mut l,&mut t,&s),Err(Error::Layout));assert_eq!((p.runs,p.submits,t.posts),(0,0,0));
    }
    #[test] fn native_pool_local_approval_and_mock_docs_end_to_end(){
        use crate::approved_dispatch_pool::{ApprovedDispatchPool,Config};
        use std::{fs,io::Write,os::unix::fs::OpenOptionsExt};
        static N:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
        let path=std::env::temp_dir().join(format!("rust-dispatch-pool-docs-{}-{}",std::process::id(),N.fetch_add(1,Ordering::SeqCst)));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
        let _cleanup=Cleanup(path.clone());
        let mut p=ApprovedDispatchPool::create(&path,Config::new(DOC,2,2,30).unwrap(),2).unwrap();
        let s=scope();let a=req(RID,"fixture.txt");
        let mut d=p.prepare_dispatcher(RID).unwrap();
        let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(d.read_workspace_path().join("fixture.txt")).unwrap();
        file.write_all(b"synthetic exact native approved evidence\n").unwrap();file.sync_all().unwrap();
        let now=crate::approved_runner::unix_now().unwrap();
        d.approve_local("pool-docs-test-grant-001",&a,now+120).unwrap();drop(d);
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[a]);
        let metrics=||Some(ResourceSample{available_kib:1024*1024,cpu_load_per_cpu_milli:100});
        let r=cycle(&mut p,&mut l,&mut t,&s,&AtomicBool::new(false),metrics,now as i64,1,1).unwrap();
        assert_eq!((r.admitted,r.claimed,r.published),(1,1,1));
        assert_eq!(l.state(&s.receipt,RID).unwrap(),receipt_sync::State::Confirmed);
        assert_eq!(l.full_receipt(&s.receipt,RID).unwrap()["status"],"completed");
        let n=p.admitted_requests().unwrap();assert_eq!(n.len(),1);
        assert!(p.has_prepared_dispatcher(RID).unwrap());assert!(!p.has_prepared_dispatcher(RID2).unwrap());
        let r=cycle(&mut p,&mut l,&mut t,&s,&AtomicBool::new(false),metrics,now as i64+1,2,2).unwrap();
        assert_eq!((r.admitted,r.claimed,r.published,r.duplicates),(0,0,0,1));
    }
    #[test] fn resource_sample_missing_does_not_execute(){
        let s=scope();let a=req(RID,"a.txt");let mut p=FakePool::default();p.approved.insert(RID.into(),a.clone());
        let mut l=Ledger::memory().unwrap();let mut t=MockDocs::new(&s,&[a]);
        let r=cycle(&mut p,&mut l,&mut t,&s,&AtomicBool::new(false),||None,1,2,3).unwrap();
        assert!(r.metrics_unavailable);assert_eq!(r.claimed,0);assert_eq!(p.runs,0);
    }
}

/// Real integration is limited to the separately provisioned native pool.
/// No request representation can synthesize a dispatcher, grant or workdir.
impl PoolBackend for crate::approved_dispatch_pool::ApprovedDispatchPool {
    fn admitted(&self)->Result<Vec<Admitted>>{
        self.admitted_requests().map_err(|_|Error::Pool).map(|rows|rows.into_iter().map(|(request,status)|Admitted{request,status}).collect())
    }
    fn submit(&mut self,r:&ExtendedRequest,now:i64)->Result<Admission>{
        use crate::{approved_dispatch_pool::Error as P, action_dispatch::Error as D,scheduler::Admission as A};
        if !self.has_prepared_dispatcher(&r.id).map_err(|_|Error::Pool)?{return Ok(Admission::Waiting);}
        // Independent request-local roots; only exact reviewed background
        // request grants. No request-supplied dependencies, priority or resources.
        match self.submit_approved(r,&[],&[],0,now){
            Ok(A::Inserted)=>Ok(Admission::Inserted),Ok(A::Duplicate)=>Ok(Admission::Duplicate),Ok(A::Conflict)=>Err(Error::Conflict),
            Err(P::Dispatcher(D::MissingApproval|D::Expired))=>Ok(Admission::Waiting),
            Err(P::Dispatcher(D::GrantMismatch))=>Err(Error::Conflict),
            Err(P::Capacity)=>Err(Error::Capacity),
            Err(_)=>Err(Error::Pool),
        }
    }
    fn terminal_receipt(&self,id:&str)->Result<Option<DispatchReceipt>>{
        crate::approved_dispatch_pool::ApprovedDispatchPool::terminal_receipt(self,id).map_err(|_|Error::Pool)
    }
    fn tick(&mut self,now:i64,stop:&AtomicBool,metrics:&mut dyn FnMut()->Option<ResourceSample>)->Result<Tick>{
        self.tick_with_metrics(now,stop,metrics).map_err(|_|Error::Pool)
            .map(|r|Tick{claimed:r.claimed,recovered:r.recovered,reconciled:r.reconciled,metrics_unavailable:r.metrics_unavailable})
    }
}
