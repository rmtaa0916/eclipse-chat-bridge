//! Explicit existing V1 production Docs GET-only inspection and polling.
//! Does not open an execution gate or expose remote commands to callers.
use crate::{auth::{AuthError,AuthProvider,RefreshTransport},docs_http::{ProductionReadWire,HttpDiagnostic,HttpIssue,HttpOperation},
    docs_sync::Snapshot,legacy_docs_compat::{self as compat,Route,Support},production_route::ProductionRoutes,production_review::LocalReviewRoutes,protocol::Protocol};
use sha2::{Digest,Sha256};
use std::{fmt,time::Duration};

#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum ReadError{Route,Authorization,AuthUnavailable,Transport,UnsafeLayout,Policy,Cursor}
type Result<T>=std::result::Result<T,ReadError>;

#[derive(Debug,Clone,Copy,Default,Eq,PartialEq)]
pub struct InspectionSummary{
    pub request_frames:usize,pub compatible_frames:usize,pub unsupported_frames:usize,
    pub foreign_frames:usize,pub unverified_fingerprints:usize,pub historical_responses:usize,
    pub recovery_receipts:usize,pub has_latest_slot:bool,pub has_latest_receipt:bool,pub status_queries:usize,
}
/// Read evidence, NOT dispatcher authority or owner approval. No raw request,
/// status query, receipt, history text, identifier or credential is exported.
/// Debug includes only provider and aggregate counts.
pub struct ObservedInspection{route_digest:String,provider:Protocol,revision:String,snapshot_sha:String,summary:InspectionSummary}
impl fmt::Debug for ObservedInspection{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("ObservedInspection").field("provider",&self.provider).field("summary",&self.summary).finish()
    }
}
impl ObservedInspection{
    pub fn provider(&self)->Protocol{self.provider}
    pub fn route_digest(&self)->&str{&self.route_digest}
    pub fn revision(&self)->&str{&self.revision}
    pub fn snapshot_sha256(&self)->&str{&self.snapshot_sha}
    pub fn summary(&self)->InspectionSummary{self.summary}
}
fn inspect_snapshot(route:&Route,route_digest:&str,provider:Protocol,doc:&Snapshot)->Result<ObservedInspection>{
    if doc.id!=route.id()||doc.title!=route.expected_title(){return Err(ReadError::Route);}
    let i=compat::inspect(route,doc).map_err(|_|ReadError::UnsafeLayout)?;
    let mut summary=InspectionSummary{request_frames:i.requests.len(),historical_responses:i.historical_response_count,
      recovery_receipts:i.recovery_ids.len(),has_latest_slot:i.has_latest_slot,has_latest_receipt:i.latest_receipt_id.is_some(),
      status_queries:i.status_queries.len(),..Default::default()};
    for r in i.requests{
        match r.support{
            Support::InertCompatible=>summary.compatible_frames+=1,
            Support::UnsupportedSchema=>summary.unsupported_frames+=1,
            Support::ForeignProvider=>summary.foreign_frames+=1,
            Support::UnverifiedFingerprint=>summary.unverified_fingerprints+=1,
        }
    }
    let mut hash=Sha256::new();
    for run in &doc.runs{hash.update(run.text.as_bytes());}
    Ok(ObservedInspection{route_digest:route_digest.into(),provider,revision:doc.revision.clone(),
        snapshot_sha:format!("{:x}",hash.finalize()),summary})
}

/// Separate the two read-only views of the same authenticated Docs
/// revision. The receipt-only vector may contain manually selected IDs and
/// native Rust jobs; it MUST NOT be fed to standing authorization.
#[derive(Debug,Clone,Copy,Default,Eq,PartialEq,serde::Serialize)]
pub struct CandidateDiagnostics{
    pub compatible_frames:usize,pub unsupported_frames:usize,pub foreign_frames:usize,
    pub unverified_fingerprints:usize,pub inert_capability_frames:usize,
    pub receipt_candidates:usize,pub standing_candidates:usize,pub registered_standing_candidates:usize,
}
pub struct CandidateInventories{
    standing:Vec<crate::protocol::extended::ExtendedRequest>,
    receipts:Vec<crate::protocol::extended::ExtendedRequest>,
    diagnostics:CandidateDiagnostics,
}
impl CandidateInventories{
    pub fn diagnostics(&self)->CandidateDiagnostics{self.diagnostics}
    pub fn receipt_candidates(&self)->&[crate::protocol::extended::ExtendedRequest]{&self.receipts}
    pub fn into_standing_candidates(self)->Vec<crate::protocol::extended::ExtendedRequest>{self.standing}
}
fn receipt_candidate_inventories(route:&Route,doc:&Snapshot)->Result<CandidateInventories>{
    let (receipts,summary)=compat::pending_receipt_candidates_with_summary(route,doc).map_err(|_|ReadError::UnsafeLayout)?;
    // Match the existing standing filter exactly: auto-ID, same provider,
    // supported schema, read/list, legacy reviewed run, or registered
    // selector. No run_rust or manual-ID request can enter this vector.
    let standing:Vec<_>=receipts.iter().filter(|r|r.id.starts_with("auto-")&&
        matches!(r.payload.get("action").and_then(serde_json::Value::as_str),
            Some("read_file"|"list_files"|"run"|"run_registered"))).cloned().collect();
    let diagnostics=CandidateDiagnostics{
        compatible_frames:summary.compatible,unsupported_frames:summary.unsupported,foreign_frames:summary.foreign,
        unverified_fingerprints:summary.unverified,inert_capability_frames:summary.inert_capabilities,
        receipt_candidates:receipts.len(),standing_candidates:standing.len(),
        registered_standing_candidates:standing.iter().filter(|r|matches!(&r.action,crate::protocol::extended::ExtendedAction::RunRegistered{..})).count(),
    };
    Ok(CandidateInventories{standing,receipts,diagnostics})
}
pub struct ProductionReadSession{route_digest:String,provider:Protocol,route:Route,wire:ProductionReadWire}
impl ProductionReadSession{
    /// Explicit runtime token only; no default route, token discovery or test marker.
    /// Uses the existing fixed Google endpoint backend but structurally GET-only.
    pub fn open(routes:&ProductionRoutes,provider:Protocol,access_token:String)->Result<Self>{
        let route=Route::new(Some(routes.doc_for(Protocol::Chatgpt)),Some(routes.doc_for(Protocol::Gemini)),routes.doc_for(provider),provider).map_err(|_|ReadError::Route)?;
        let wire=ProductionReadWire::new(routes,provider,access_token).map_err(|_|ReadError::Authorization)?;
        Ok(Self{route_digest:routes.route_digest().into(),provider,route,wire})
    }
    /// Explicit owner-local route configuration, with no approval Doc.
    pub fn open_local(routes:&LocalReviewRoutes,provider:Protocol,access_token:String)->Result<Self>{
        let route=Route::new(Some(routes.doc_for(Protocol::Chatgpt)),Some(routes.doc_for(Protocol::Gemini)),routes.doc_for(provider),provider).map_err(|_|ReadError::Route)?;
        let wire=ProductionReadWire::new_local(routes,provider,access_token).map_err(|_|ReadError::Authorization)?;
        Ok(Self{route_digest:routes.route_digest().into(),provider,route,wire})
    }
    pub fn provider(&self)->Protocol{self.provider}
    pub fn route_digest(&self)->&str{&self.route_digest}
    pub fn refresh_from<T:RefreshTransport>(&mut self,auth:&mut AuthProvider<T>)->Result<()>{
        let token=auth.access_token().map_err(|e|if e==AuthError::Unavailable{ReadError::AuthUnavailable}else{ReadError::Authorization})?;
        self.wire.replace_token(token.to_owned()).map_err(|_|ReadError::Authorization)
    }
    pub fn metadata_revision(&mut self)->Result<String>{self.wire.metadata_revision().map_err(|_|ReadError::Transport)}
    pub fn inspect(&mut self)->Result<ObservedInspection>{
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        inspect_snapshot(&self.route,&self.route_digest,self.provider,&doc)
    }
    /// Exact owner-selected proposals for local manual review only. One bounded
    /// GET; never creates approvals, writes Docs, or executes any request.
    pub fn select_pending_review(&mut self,ids:&[String])->Result<Vec<crate::protocol::extended::ExtendedRequest>>{
        if ids.is_empty()||ids.len()>8{return Err(ReadError::UnsafeLayout)}
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        compat::select_pending_review(&self.route,&doc,ids).map_err(|_|ReadError::UnsafeLayout)
    }
    /// Return bounded exact candidates marked for locally enrolled authorization.
    /// Merely reading them does not approve them.
    pub fn standing_candidates(&mut self)->Result<Vec<crate::protocol::extended::ExtendedRequest>>{
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        let inventory=compat::inspect(&self.route,&doc).map_err(|_|ReadError::UnsafeLayout)?;
        let mut out=Vec::new();
        for item in inventory.requests.iter().filter(|r|r.id.starts_with("auto-")&&r.protocol==self.provider&&r.support==Support::InertCompatible&&(r.action=="read_file"||r.action=="list_files"||r.action=="run"||r.action=="run_registered")){
            if let Ok(mut found)=compat::select_pending_review(&self.route,&doc,&[item.id.clone()]){out.append(&mut found);}
            if out.len()>128{return Err(ReadError::Policy)}
        }
        Ok(out)
    }
    /// One authenticated full GET. Both views come from the same revision,
    /// so enabling direct receipt fallback performs no extra Docs read.
    pub fn candidate_inventories(&mut self)->Result<CandidateInventories>{
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        receipt_candidate_inventories(&self.route,&doc)
    }
    /// Full pending receipt candidates (all five existing background
    /// operations), not an authorization inventory.
    pub fn receipt_candidates(&mut self)->Result<Vec<crate::protocol::extended::ExtendedRequest>>{
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        compat::pending_receipt_candidates(&self.route,&doc).map_err(|_|ReadError::UnsafeLayout)
    }
    /// Separate capability intake; no unsigned fallback to standing inventory.
    /// Two fresh owner-only ACL observations surround the exact Docs GET.
    /// A verified signed owner enrollment authorizes only the listed subset;
    /// the caller still needs the existing durable local approval/dispatch path.
    pub(crate) fn enrolled_capability_candidates(&mut self,raw:&[u8],routes:&LocalReviewRoutes,roots:&crate::production_review::RootPolicy,policy:&crate::owner_capabilities::CapabilityPolicy,scope_digest:&str,scope_expiry:u64,owner_pin:&str,scope_bindings:&[crate::docs_owner_enrollment::Binding])->Result<Vec<(crate::protocol::extended::ExtendedRequest,bool)>>{
        if self.route_digest!=routes.route_digest(){return Err(ReadError::Route)}
        let pre=self.wire.owner_only_acl().map_err(|_|ReadError::Authorization)?;
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        let post=self.wire.owner_only_acl().map_err(|_|ReadError::Authorization)?;
        let now=crate::approved_runner::unix_now().map_err(|_|ReadError::Policy)?;
        crate::docs_owner_enrollment::same_observation(&pre,&post,now).map_err(|_|ReadError::Authorization)?;
        let enrollment=crate::docs_owner_enrollment::verify(raw,self.provider,routes,roots,policy,scope_digest,scope_expiry,owner_pin,scope_bindings,&post,now).map_err(|_|ReadError::Policy)?;
        let inventory=receipt_candidate_inventories(&self.route,&doc)?;
        Ok(inventory.receipts.into_iter().filter_map(|r|enrollment.allows(&r,policy,routes,roots,now).ok().map(|native|(r,native))).collect())
    }
    /// Local owner TTY enrollment only, after signed generation preflight in
    /// the controller. This cannot be invoked by Docs/HTTPS proposal text.
    pub(crate) fn review_docs_enrollment(&mut self,ingress:&crate::https_ingress::Ingress,policy:&crate::owner_capabilities::CapabilityPolicy)->Result<()>{
        let acl=self.wire.owner_only_acl().map_err(|_|{eprintln!("DOCS_ENROLLMENT_REFUSED stage=OWNER_ACL_BEFORE http={:?}",self.wire.diagnostic());ReadError::Authorization})?;
        ingress.install_docs_enrollment(self.provider,policy,&acl,||self.wire.owner_only_acl().map_err(|_|{eprintln!("DOCS_ENROLLMENT_REFUSED stage=OWNER_ACL_AFTER http={:?}",self.wire.diagnostic());crate::https_ingress::Error::Scope})).map_err(|e|{eprintln!("DOCS_ENROLLMENT_REFUSED stage=SIGN_INSTALL reason={e:?}");ReadError::Policy})
    }
    pub(crate) fn admit_enrolled_capability(&mut self,ingress:&crate::https_ingress::Ingress,routes:&LocalReviewRoutes,roots:&crate::production_review::RootPolicy,policy:&crate::owner_capabilities::CapabilityPolicy,queue:&mut crate::production_review::ApprovalQueue,profile_parent:&std::path::Path)->Result<bool>{
        let Some(raw)=ingress.read_docs_enrollment(self.provider).map_err(|_|ReadError::Policy)? else{return Ok(false)};
        if !queue.list_approved().map_err(|_|ReadError::Policy)?.is_empty(){return Ok(false)}
        let (scope,expiry,pin,bindings)=ingress.docs_capability_context(self.provider,policy).map_err(|_|ReadError::Policy)?;
        let candidates=self.enrolled_capability_candidates(&raw,routes,roots,policy,&scope,expiry,&pin,&bindings)?;
        for (r,native) in candidates{
            // Read the signed sidecar again immediately prior to admission.
            if ingress.read_docs_enrollment(self.provider).map_err(|_|ReadError::Policy)?.as_deref()!=Some(raw.as_slice()){return Ok(false)}
            if !native{
                let a=policy.authorize_tool_extended(&r,routes,roots).map_err(|_|ReadError::Policy)?;
                let plan=a.tool_plan().ok_or(ReadError::Policy)?;
                let path=profile_parent.join(if self.provider==Protocol::Chatgpt{"rust-runtime-chatgpt"}else{"rust-runtime-gemini"});
                let Ok(runner)=crate::runtime_profile::ProfileRunner::open(&path,routes.doc_for(self.provider),&plan.profile_digest)else{continue};
                if crate::reviewed_tool_execution::candidate(&a,&runner,roots).is_err(){continue}
            }
            let decision=if native{queue.approve_native_capability(policy,&r)}else{queue.approve_reviewed_tool_capability(policy,&r)};
            match decision{Ok(true)=>return Ok(true),Ok(false)|Err(crate::production_review::Error::Expired)=>continue,Err(_)=>return Err(ReadError::Policy)}
        }
        Ok(false)
    }
    pub fn last_diagnostic(&self)->Option<HttpDiagnostic>{self.wire.diagnostic()}
}

#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum PollStop{Deadline,CycleLimit,RetryLimit,Authorization,UnsafeRead,LocalState}
#[derive(Debug)]
pub enum PollStep{Wait(Duration),Unchanged,Snapshot(ObservedInspection),Stopped(PollStop)}
pub struct ReadPolicy{interval:Duration,max_backoff:Duration,max_elapsed:Duration,max_cycles:usize,max_failures:usize}
impl ReadPolicy{
    pub fn new(interval:Duration,max_backoff:Duration,max_elapsed:Duration,max_cycles:usize,max_failures:usize)->Result<Self>{
        if !(Duration::from_secs(2)..=Duration::from_secs(60)).contains(&interval)||
           !(interval..=Duration::from_secs(300)).contains(&max_backoff)||
           !(Duration::from_secs(2)..=Duration::from_secs(900)).contains(&max_elapsed)||
           !(1..=60).contains(&max_cycles)||!(1..=8).contains(&max_failures){return Err(ReadError::Policy);}
        Ok(Self{interval,max_backoff,max_elapsed,max_cycles,max_failures})
    }
}
trait Source{
    fn scope(&self)->(&str,Protocol);
    fn refresh(&mut self)->Result<()>;
    fn invalidate(&mut self);
    fn metadata(&mut self)->Result<String>;
    fn inspect(&mut self)->Result<ObservedInspection>;
    fn diagnostic(&self)->Option<HttpDiagnostic>;
}
struct LiveSource<'a,T:RefreshTransport>{session:&'a mut ProductionReadSession,auth:&'a mut AuthProvider<T>}
impl<T:RefreshTransport> Source for LiveSource<'_,T>{
    fn scope(&self)->(&str,Protocol){(self.session.route_digest(),self.session.provider())}
    fn refresh(&mut self)->Result<()>{self.session.refresh_from(self.auth)}
    fn invalidate(&mut self){self.auth.invalidate()}
    fn metadata(&mut self)->Result<String>{self.session.metadata_revision()}
    fn inspect(&mut self)->Result<ObservedInspection>{self.session.inspect()}
    fn diagnostic(&self)->Option<HttpDiagnostic>{self.session.last_diagnostic()}
}
pub struct ReadPoller{
    route:String,provider:Protocol,policy:ReadPolicy,next_due:Duration,last_elapsed:Duration,
    cycles:usize,failures:usize,refreshed:bool,last:Option<String>,offered:Option<(String,String)>,halt:Option<PollStop>,
}
impl ReadPoller{
    pub fn new(routes:&ProductionRoutes,provider:Protocol,policy:ReadPolicy)->Self{
        Self::new_bound(routes.route_digest(),provider,policy)
    }
    pub fn new_local(routes:&LocalReviewRoutes,provider:Protocol,policy:ReadPolicy)->Self{
        Self::new_bound(routes.route_digest(),provider,policy)
    }
    fn new_bound(route_digest:&str,provider:Protocol,policy:ReadPolicy)->Self{
        Self{route:route_digest.into(),provider,policy,next_due:Duration::ZERO,last_elapsed:Duration::ZERO,
        cycles:0,failures:0,refreshed:false,last:None,offered:None,halt:None}
    }
    pub fn mark_processed(&mut self,obs:&ObservedInspection)->Result<()>{
        if self.halt.is_some()||obs.route_digest()!=self.route||obs.provider()!=self.provider||
           self.offered.as_ref().is_none_or(|(rev,sha)|rev!=obs.revision()||sha!=obs.snapshot_sha256()){return Err(ReadError::Cursor);}
        self.last=self.offered.take().map(|(rev,_)|rev);Ok(())
    }
    fn stop(&mut self,s:PollStop)->PollStep{self.halt=Some(s);self.offered=None;PollStep::Stopped(s)}
    fn healthy(&mut self,elapsed:Duration){
        self.failures=0;self.refreshed=false;
        self.next_due=elapsed.saturating_add(self.policy.interval).min(self.policy.max_elapsed);
    }
    fn retry(&mut self,elapsed:Duration)->PollStep{
        self.offered=None;self.last=None;self.failures+=1;
        if self.failures>=self.policy.max_failures{return self.stop(PollStop::RetryLimit);}
        let scale=1u32.checked_shl(self.failures.saturating_sub(1) as u32).unwrap_or(u32::MAX);
        let delay=self.policy.interval.saturating_mul(scale).min(self.policy.max_backoff).min(self.policy.max_elapsed.saturating_sub(elapsed));
        if delay.is_zero(){return self.stop(PollStop::Deadline);}
        self.next_due=elapsed.saturating_add(delay);PollStep::Wait(delay)
    }
    fn fault(&mut self,source:&mut impl Source,elapsed:Duration)->PollStep{
        match source.diagnostic(){
            Some(d) if d.operation!=HttpOperation::Write&&d.issue==HttpIssue::Status(401)&&!self.refreshed=>{
                self.refreshed=true;source.invalidate();self.retry(elapsed)
            },
            Some(d) if matches!(d.issue,HttpIssue::Status(401|403))=>self.stop(PollStop::Authorization),
            Some(d) if d.operation!=HttpOperation::Write&&matches!(d.issue,HttpIssue::Network|HttpIssue::Status(429|500..=599))=>self.retry(elapsed),
            _=>self.stop(PollStop::UnsafeRead),
        }
    }
    fn poll(&mut self,source:&mut impl Source,elapsed:Duration)->PollStep{
        if let Some(s)=self.halt{return PollStep::Stopped(s);}
        if source.scope()!=(self.route.as_str(),self.provider)||elapsed<self.last_elapsed{return self.stop(PollStop::LocalState);}
        self.last_elapsed=elapsed;
        if elapsed>=self.policy.max_elapsed{return self.stop(PollStop::Deadline);}
        if self.cycles>=self.policy.max_cycles{return self.stop(PollStop::CycleLimit);}
        if elapsed<self.next_due{return PollStep::Wait(self.next_due-elapsed);}
        self.cycles+=1;
        match source.refresh(){Ok(())=>{},Err(ReadError::AuthUnavailable)=>return self.retry(elapsed),Err(_)=>return self.stop(PollStop::Authorization)}
        let rev=match source.metadata(){Ok(r)=>r,Err(_)=>return self.fault(source,elapsed)};
        if self.offered.is_none()&&self.last.as_deref()==Some(rev.as_str()){self.healthy(elapsed);return PollStep::Unchanged;}
        match source.inspect(){
            Ok(o) if o.route_digest()==self.route&&o.provider()==self.provider=>{
                // Body may reflect a later revision than metadata; only the exact validated body can advance the cursor.
                self.offered=Some((o.revision().into(),o.snapshot_sha256().into()));
                self.healthy(elapsed);PollStep::Snapshot(o)
            },
            Ok(_)=>self.stop(PollStop::LocalState),
            Err(ReadError::UnsafeLayout|ReadError::Route)=>self.stop(PollStop::UnsafeRead),
            Err(_)=>self.fault(source,elapsed),
        }
    }
    /// Caller owns interruptible waiting, not the reader. No remote write calls.
    /// An auth failure triggers at most one explicit read-only 401 invalidation
    /// before stopping; 403, malformed layout and identity mismatch stop.
    pub fn poll_native<T:RefreshTransport>(&mut self,session:&mut ProductionReadSession,auth:&mut AuthProvider<T>,elapsed:Duration)->PollStep{
        self.poll(&mut LiveSource{session,auth},elapsed)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::docs_sync::{TextRun,MANAGED_START,MANAGED_END,CHAT_START,CHAT_END};
    use std::collections::VecDeque;
    fn routes()->ProductionRoutes{ProductionRoutes::new("synthetic-chatgpt-document-001","synthetic-gemini-document-002","synthetic-approval-doc-003","synthetic-owner").unwrap()}
    fn route(r:&ProductionRoutes,p:Protocol)->Route{Route::new(Some(r.doc_for(Protocol::Chatgpt)),Some(r.doc_for(Protocol::Gemini)),r.doc_for(p),p).unwrap()}
    fn snap(r:&ProductionRoutes,p:Protocol,rev:&str)->Snapshot{
        let provider=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
        let(a,b)=p.markers();
        let request=if p==Protocol::Chatgpt{r#"{"id":"secret-request-id","action":"run","command":"private-command"}"#}else{r#"{"request_id":"secret-request-id","action":"list_files","path":"private-path"}"#};
        let body=format!("{MANAGED_START}\nProvider: {provider}\n{MANAGED_END}\n{a}\n{request}\n{b}\n{CHAT_START}\n{{}}\n{CHAT_END}\n");
        Snapshot{id:r.doc_for(p).into(),title:route(r,p).expected_title().into(),revision:rev.into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
    }
    #[test]fn original_layout_no_test_marker_and_no_payload_in_debug(){
        let r=routes();for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let d=snap(&r,p,"private-revision");
            let o=inspect_snapshot(&route(&r,p),r.route_digest(),p,&d).unwrap();
            assert_eq!(o.summary().request_frames,1);
            let text=format!("{o:?}");assert!(!text.contains("secret-request-id")&&!text.contains("private-")&&!text.contains("synthetic-"));
            let mut wrong=d.clone();wrong.title="unrelated".into();
            assert!(matches!(inspect_snapshot(&route(&r,p),r.route_digest(),p,&wrong),Err(ReadError::Route)));
            let mut invalid=d;invalid.runs[0].text.push_str("<<<ECLIPSE_UNKNOWN>>>\n");invalid.runs[0].end=1+invalid.runs[0].text.encode_utf16().count();
            assert!(matches!(inspect_snapshot(&route(&r,p),r.route_digest(),p,&invalid),Err(ReadError::UnsafeLayout)));
        }
    }
    fn candidate_snap(r:&ProductionRoutes,p:Protocol,rows:&[serde_json::Value],history:Option<&str>)->Snapshot{
        use crate::docs_sync::{GEM_START,GEM_END};
        let provider=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
        let mut body=format!("{MANAGED_START}\nProvider: {provider}\n{MANAGED_END}\n");
        if p==Protocol::Chatgpt{body.push_str(&format!("{CHAT_START}\n{{}}\n{CHAT_END}\n"));}
        else{body.push_str(&format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n{GEM_END}\n"));}
        let(a,b)=p.markers();for row in rows{body.push_str(&format!("{a}\n{row}\n{b}\n"));}
        if let Some(id)=history{
            let (start,end)=if p==Protocol::Chatgpt{("<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>","<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>")}else{("<<<ECLIPSE_GEMINI_RESPONSE_V1>>>","<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>")};
            body.push_str(&format!("{start}\n{}\n{end}\n",serde_json::json!({"id":id,"result":{"status":"completed"}})));
        }
        Snapshot{id:r.doc_for(p).into(),title:route(r,p).expected_title().into(),revision:"fixture-inventory-1".into(),runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
    }
    #[test]fn direct_receipt_inventory_all_live_actions_but_no_manual_or_native_auto_approval(){
        use serde_json::json;
        let rows=vec![
            json!({"id":"manual-read-01","action":"read_file","path":"fixture.txt"}),
            json!({"id":"auto-list-01","action":"list_files","path":"fixture"}),
            json!({"id":"manual-run-01","action":"run","script":"printf fixed","cwd":"/root/projects/fixture-root","timeout_seconds":5}),
            json!({"id":"auto-native-01","action":"run_rust","artifact":"reviewed-native","artifact_sha256":"a".repeat(64),"argv_json":"[]","cwd":"/root/projects/fixture-root","timeout_seconds":5,"device_requirement":"background"}),
            json!({"id":"manual-native-01","action":"run_rust","artifact":"reviewed-native","artifact_sha256":"b".repeat(64),"argv_json":"[]","cwd":"/root/projects/fixture-root","timeout_seconds":5,"device_requirement":"background"}),
            json!({"id":"auto-recipe-01","action":"run_registered","recipe_id":"reviewed-recipe-01","recipe_digest":"c".repeat(64),"device_requirement":"background"}),
            json!({"id":"manual-recipe-01","action":"run_registered","recipe_id":"reviewed-recipe-01","recipe_digest":"c".repeat(64),"device_requirement":"background"}),
            json!({"id":"auto-run-01","action":"run","script":"printf fixed","cwd":"/root/projects/fixture-root","timeout_seconds":5}),
            json!({"id":"auto-read-01","action":"read_file","path":"fixture.txt"}),
            json!({"id":"manual-list-01","action":"list_files","path":"fixture"}),
            json!({"id":"auto-historical-01","action":"read_file","path":"fixture.txt"}),
            json!({"id":"auto-context-01","action":"context_snapshot","project":"fixture","goal":"inspect"}),
            json!({"id":"auto-awake-01","action":"run","script":"printf fixed","cwd":"/root/projects/fixture-root","timeout_seconds":5,"device_requirement":"awake"}),
            json!({"id":"auto-too-long-01","action":"run","script":"printf fixed","cwd":"/root/projects/fixture-root","timeout_seconds":61})
        ];
        let r=routes();
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let rt=route(&r,p);let mut d=candidate_snap(&r,p,&rows,Some("auto-historical-01"));
            let other=if p==Protocol::Chatgpt{Protocol::Gemini}else{Protocol::Chatgpt};
            let(a,b)=other.markers();
            d.runs[0].text.push_str(&format!("{a}\n{}\n{b}\n",json!({"id":"auto-foreign-01","action":"list_files","path":"fixture"})));
            d.runs[0].end=1+d.runs[0].text.encode_utf16().count();
            let inv=receipt_candidate_inventories(&rt,&d).unwrap();
            let expected_receipt_ids=["manual-read-01","auto-list-01","manual-run-01","auto-native-01","manual-native-01","auto-recipe-01","manual-recipe-01","auto-run-01","auto-read-01","manual-list-01"];
            assert_eq!(inv.receipt_candidates().iter().map(|v|v.id.as_str()).collect::<Vec<_>>(),expected_receipt_ids);
            // Full receipt-only selectors agree bit-for-bit with the old exact
            // per-ID review selector, but are never returned to auto intake.
            for v in inv.receipt_candidates(){
                assert_eq!(compat::select_pending_review(&rt,&d,&[v.id.clone()]).unwrap(),vec![v.clone()]);
            }
            let standing=inv.into_standing_candidates();
            assert_eq!(standing.iter().map(|v|v.id.as_str()).collect::<Vec<_>>(),["auto-list-01","auto-recipe-01","auto-run-01","auto-read-01"]);
            // The former standing algorithm on the same authenticated body
            // returns identical exact requests; broad receipt discovery is
            // not an expansion of standing authorization.
            let mut previous=Vec::new();
            for item in compat::inspect(&rt,&d).unwrap().requests.iter().filter(|v|v.id.starts_with("auto-")&&v.protocol==p&&v.support==Support::InertCompatible&&matches!(v.action.as_str(),"read_file"|"list_files"|"run"|"run_registered")){
                if let Ok(mut found)=compat::select_pending_review(&rt,&d,&[item.id.clone()]){previous.append(&mut found);}
            }
            assert_eq!(standing,previous);
        }
    }
    #[test]fn docs_registered_candidates_diagnosed_without_capability_authorization(){
        use serde_json::json;
        let routes=routes();
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let provider=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
            let rt=route(&routes,p);
            let capability=json!({"schema_version":1,"id":"auto-capability-01","provider":provider}).to_string();
            let rows=[
                json!({"id":"auto-registered-01","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"c".repeat(64),"device_requirement":"background"}),
                json!({"id":"manual-registered-01","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"c".repeat(64),"device_requirement":"background"}),
                json!({"id":"auto-historical-01","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"c".repeat(64),"device_requirement":"background"}),
                json!({"id":"auto-invalid-01","action":"run_registered","recipe_id":"registered-git-version","recipe_digest":"invalid","device_requirement":"background"}),
                json!({"id":"auto-capability-01","action":"run_capability","capability_json":capability,"device_requirement":"background"}),
            ];
            let inv=receipt_candidate_inventories(&rt,&candidate_snap(&routes,p,&rows,Some("auto-historical-01"))).unwrap();
            let diagnostics=inv.diagnostics();
            assert_eq!(diagnostics.compatible_frames,4);
            assert_eq!(diagnostics.unsupported_frames,1);
            assert_eq!(diagnostics.inert_capability_frames,1);
            assert_eq!(diagnostics.receipt_candidates,2);
            assert_eq!(diagnostics.standing_candidates,1);
            assert_eq!(diagnostics.registered_standing_candidates,1);
            assert_eq!(inv.into_standing_candidates().iter().map(|v|v.id.as_str()).collect::<Vec<_>>(),["auto-registered-01"]);
        }
    }
    #[test]fn direct_receipt_inventory_is_bounded_and_route_or_duplicate_refused(){
        use serde_json::json;
        let r=routes();let p=Protocol::Chatgpt;let rt=route(&r,p);
        let mut rows=(0..128).map(|i|json!({"id":format!("manual-fixture-{i:03}"),"action":"list_files","path":"fixture"})).collect::<Vec<_>>();
        let d=candidate_snap(&r,p,&rows,None);
        let inv=receipt_candidate_inventories(&rt,&d).unwrap();
        assert_eq!(inv.receipt_candidates().len(),128);assert!(inv.into_standing_candidates().is_empty());
        rows.push(json!({"id":"manual-fixture-over-limit","action":"list_files","path":"fixture"}));
        assert!(matches!(receipt_candidate_inventories(&rt,&candidate_snap(&r,p,&rows,None)),Err(ReadError::UnsafeLayout)));
        let mut duplicate=candidate_snap(&r,p,&[rows[0].clone(),rows[0].clone()],None);
        assert!(receipt_candidate_inventories(&rt,&duplicate).is_err());
        duplicate=candidate_snap(&r,p,&[rows[0].clone()],None);
        duplicate.id=r.doc_for(Protocol::Gemini).into();
        assert!(receipt_candidate_inventories(&rt,&duplicate).is_err());
    }
    struct Mock{r:ProductionRoutes,p:Protocol,metadata:VecDeque<Result<String>>,bodies:VecDeque<Result<ObservedInspection>>,diag:Option<HttpDiagnostic>,reads:usize,invalidated:usize}
    impl Source for Mock{
        fn scope(&self)->(&str,Protocol){(self.r.route_digest(),self.p)}
        fn refresh(&mut self)->Result<()>{Ok(())}
        fn invalidate(&mut self){self.invalidated+=1;}
        fn metadata(&mut self)->Result<String>{self.metadata.pop_front().unwrap_or(Err(ReadError::Transport))}
        fn inspect(&mut self)->Result<ObservedInspection>{self.reads+=1;self.bodies.pop_front().unwrap_or(Err(ReadError::Transport))}
        fn diagnostic(&self)->Option<HttpDiagnostic>{self.diag}
    }
    fn policy()->ReadPolicy{ReadPolicy::new(Duration::from_secs(2),Duration::from_secs(8),Duration::from_secs(60),12,5).unwrap()}
    fn mock(r:&ProductionRoutes)->Mock{Mock{r:r.clone(),p:Protocol::Chatgpt,metadata:VecDeque::new(),bodies:VecDeque::new(),diag:None,reads:0,invalidated:0}}
    fn obs(r:&ProductionRoutes,rev:&str)->ObservedInspection{let p=Protocol::Chatgpt;inspect_snapshot(&route(r,p),r.route_digest(),p,&snap(r,p,rev)).unwrap()}
    #[test]fn only_processed_body_revision_skips_reads(){
        let r=routes();let mut m=mock(&r);let mut p=ReadPoller::new(&r,Protocol::Chatgpt,policy());
        m.metadata=[Ok("r1".into()),Ok("r2".into()),Ok("r2".into())].into();
        m.bodies=[Ok(obs(&r,"r2")),Ok(obs(&r,"r2"))].into();
        let PollStep::Snapshot(o)=p.poll(&mut m,Duration::ZERO)else{panic!("snapshot")};
        assert_eq!(o.revision(),"r2");assert!(p.mark_processed(&obs(&r,"r1")).is_err());
        assert!(matches!(p.poll(&mut m,Duration::from_secs(1)),PollStep::Wait(_)));
        // Not acknowledged: same metadata must fetch body again.
        let PollStep::Snapshot(o)=p.poll(&mut m,Duration::from_secs(2))else{panic!("snapshot")};
        p.mark_processed(&o).unwrap();
        assert!(matches!(p.poll(&mut m,Duration::from_secs(4)),PollStep::Unchanged));
        assert_eq!(m.reads,2);
    }
    #[test]fn bounded_network_retry_and_auth_invalidation(){
        let r=routes();let mut m=mock(&r);let mut p=ReadPoller::new(&r,Protocol::Chatgpt,policy());
        m.diag=Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Status(429)});
        assert!(matches!(p.poll(&mut m,Duration::ZERO),PollStep::Wait(t) if t==Duration::from_secs(2)));
        m.diag=Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Status(503)});
        assert!(matches!(p.poll(&mut m,Duration::from_secs(2)),PollStep::Wait(t) if t==Duration::from_secs(4)));
        m.diag=Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Status(401)});
        assert!(matches!(p.poll(&mut m,Duration::from_secs(6)),PollStep::Wait(t) if t==Duration::from_secs(8)));
        assert_eq!(m.invalidated,1);
        assert!(matches!(p.poll(&mut m,Duration::from_secs(14)),PollStep::Stopped(PollStop::Authorization)));
        assert_eq!(m.invalidated,1);
    }
    #[test]fn local_owner_routes_not_interchangeable_with_approval_doc_routes(){
        let r=routes();let local=LocalReviewRoutes::new(r.doc_for(Protocol::Chatgpt),r.doc_for(Protocol::Gemini)).unwrap();
        let a=ProductionReadSession::open_local(&local,Protocol::Chatgpt,"synthetic-token".into()).unwrap();
        assert_eq!(a.route_digest(),local.route_digest());
        assert_ne!(a.route_digest(),r.route_digest());
        let mut p=ReadPoller::new_local(&local,Protocol::Chatgpt,policy());
        let mut old=mock(&r);
        assert!(matches!(p.poll(&mut old,Duration::ZERO),PollStep::Stopped(PollStop::LocalState)));
    }
    #[test]fn foreign_scope_and_unsafe_layout_stop(){
        let r=routes();let mut m=mock(&r);let mut p=ReadPoller::new(&r,Protocol::Chatgpt,policy());
        m.p=Protocol::Gemini;
        assert!(matches!(p.poll(&mut m,Duration::ZERO),PollStep::Stopped(PollStop::LocalState)));
        let mut m=mock(&r);let mut p=ReadPoller::new(&r,Protocol::Chatgpt,policy());
        m.metadata.push_back(Ok("r1".into()));m.bodies.push_back(Err(ReadError::UnsafeLayout));
        assert!(matches!(p.poll(&mut m,Duration::ZERO),PollStep::Stopped(PollStop::UnsafeRead)));
    }
}


// Owner-local production observation: exact approved selector only. No execution.
use crate::production_review::BackgroundProof;
use std::time::Instant;
enum ObservedTransport{Docs(compat::ReviewedObservation),Https(crate::https_ingress::HttpsObservation)}
pub struct ProductionReviewedObservation{
    route_digest:String,approval_digest:String,inner:ObservedTransport,
    observed:Instant,native:bool,fixture:bool,
}
impl fmt::Debug for ProductionReviewedObservation{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("ProductionReviewedObservation").field("provider",&self.provider()).field("native",&self.native).field("https",&self.is_https()).finish_non_exhaustive()
    }
}
impl ProductionReviewedObservation{
    pub(crate) fn from_https(o:crate::https_ingress::HttpsObservation)->Self{
        Self{route_digest:o.route().into(),approval_digest:o.approval().into(),inner:ObservedTransport::Https(o),observed:Instant::now(),native:true,fixture:false}
    }
    pub fn document_id(&self)->&str{match &self.inner{ObservedTransport::Docs(v)=>v.document_id(),ObservedTransport::Https(v)=>v.doc()}}
    pub fn provider(&self)->Protocol{match &self.inner{ObservedTransport::Docs(v)=>v.provider(),ObservedTransport::Https(v)=>v.request().protocol}}
    pub fn route_digest(&self)->&str{&self.route_digest}
    pub fn request_id(&self)->&str{match &self.inner{ObservedTransport::Docs(v)=>v.request_id(),ObservedTransport::Https(v)=>&v.request().id}}
    pub fn fingerprint(&self)->&str{match &self.inner{ObservedTransport::Docs(v)=>v.fingerprint(),ObservedTransport::Https(v)=>&v.request().fingerprint}}
    pub fn revision(&self)->&str{match &self.inner{ObservedTransport::Docs(v)=>v.revision(),ObservedTransport::Https(v)=>v.revision()}}
    // HTTPS uses the signed proposal hash, never claims a Google Docs snapshot.
    pub fn snapshot_sha256(&self)->&str{match &self.inner{ObservedTransport::Docs(v)=>v.snapshot_sha256(),ObservedTransport::Https(v)=>v.revision()}}
    pub fn reviewed_request(&self)->&crate::protocol::extended::ExtendedRequest{match &self.inner{ObservedTransport::Docs(v)=>v.reviewed_request(),ObservedTransport::Https(v)=>v.request()}}
    pub fn approval_digest(&self)->&str{&self.approval_digest}
    pub fn is_native(&self)->bool{self.native}
    pub fn is_https(&self)->bool{matches!(&self.inner,ObservedTransport::Https(_))}
    pub(crate) fn is_parity_https(&self)->bool{matches!(&self.inner,ObservedTransport::Https(v) if v.is_parity())}
    pub(crate) fn is_private_fixture(&self)->bool{self.fixture}
    fn matches_approval(&self,approved:&BackgroundProof)->bool{
        self.route_digest()==approved.route_digest()&&self.document_id()==approved.doc_id()&&
        self.approval_digest()==approved.proof_digest()&&self.reviewed_request()==approved.request()
    }
    pub fn is_fresh(&self,approved:&BackgroundProof)->bool{
        self.matches_approval(approved)&&self.observed.elapsed()<=Duration::from_secs(5)&&
        crate::approved_runner::unix_now().is_ok_and(|now|now<approved.expires_at())&&
        match &self.inner{ObservedTransport::Docs(_)=>true,ObservedTransport::Https(v)=>v.fresh(approved)}
    }
}
pub(crate) fn reviewed_from_snapshot(route:&Route,route_digest:&str,doc:&Snapshot,approved:&BackgroundProof,native:bool,fixture:bool)->Result<ProductionReviewedObservation>{
    if route_digest!=approved.route_digest()||route.id()!=approved.doc_id()||
       crate::approved_runner::unix_now().map_err(|_|ReadError::Authorization)? >=approved.expires_at(){return Err(ReadError::Route);}
    let origin=if native{compat::ObservationOrigin::NativeRead}else{compat::ObservationOrigin::OfflineSnapshot};
    let inner=compat::observe_reviewed(route,doc,approved.request(),origin).map_err(|_|ReadError::UnsafeLayout)?;
    Ok(ProductionReviewedObservation{route_digest:route_digest.into(),approval_digest:approved.proof_digest().into(),inner:ObservedTransport::Docs(inner),observed:Instant::now(),native,fixture})
}
impl ProductionReadSession{
    /// Full exact GET; local route digest is independently bound by BackgroundProof.
    pub fn observe_reviewed(&mut self,approved:&BackgroundProof)->Result<ProductionReviewedObservation>{
        if self.route_digest()!=approved.route_digest()||self.route.id()!=approved.doc_id()||
           self.provider()!=approved.request().protocol{return Err(ReadError::Route);}
        let doc=self.wire.fetch().map_err(|_|ReadError::Transport)?;
        reviewed_from_snapshot(&self.route,self.route_digest(),&doc,approved,true,false)
    }
    /// Revalidation permits no changed full revision/body. The replacement proof
    /// is fresh, but still not an execution permit. Recheck immediately before
    /// dispatch and consume the local approval through the independent gate.
    pub fn revalidate_observation(&mut self,prior:&ProductionReviewedObservation,approved:&BackgroundProof)->Result<ProductionReviewedObservation>{
        if prior.is_https()||!prior.is_native()||!prior.matches_approval(approved){return Err(ReadError::Route);}
        let current=self.observe_reviewed(approved)?;
        if current.route_digest()!=prior.route_digest()||current.provider()!=prior.provider()||
           current.revision()!=prior.revision()||current.snapshot_sha256()!=prior.snapshot_sha256(){return Err(ReadError::UnsafeLayout);}
        Ok(current)
    }
}
#[cfg(test)]
pub(crate) fn mock_reviewed_observation(routes:&LocalReviewRoutes,doc:&Snapshot,approved:&BackgroundProof)->Result<ProductionReviewedObservation>{
    let provider=approved.request().protocol;
    let route=Route::new(Some(routes.doc_for(Protocol::Chatgpt)),Some(routes.doc_for(Protocol::Gemini)),routes.doc_for(provider),provider).map_err(|_|ReadError::Route)?;
    reviewed_from_snapshot(&route,routes.route_digest(),doc,approved,false,false)
}
