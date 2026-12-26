//! Isolated staging-only Google Docs HTTP adapter. The only endpoints are
//! Google's Docs API; no credential discovery, refresh or storage occurs here.
use crate::docs_sync::{Error, Patch, Result, Snapshot, TextRun, Transport, CHAT_START, CHAT_END};
use serde_json::Value;
use crate::{protocol::Protocol,receipt_sync::{ReceiptTransport,ReceiptWrite,validate_receipt_write,verify_receipt_readback}};
use std::{io::Read, time::Duration};

pub const STAGING_MARKER: &str = "RUST_BRIDGE_STAGING_FIXTURES_V1";
const DOCS: &str = "https://docs.googleapis.com/v1/documents/";
const MAX_DOC_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACK_BYTES: usize = 64 * 1024;
const MAX_PATCH_BYTES: usize = 16 * 1024;
const MAX_HISTORY_PATCH_BYTES: usize = 512 * 1024;
const META_FIELDS: &str = "?fields=documentId%2CrevisionId";
const BODY_FIELDS: &str = "?fields=documentId%2Ctitle%2CrevisionId%2Cbody(content)";
/// Safe, bounded telemetry: no response payload, document ID, URL or token.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum HttpOperation { Metadata, Read, Write }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum HttpIssue { Network, Status(u16), Oversized, InvalidResponse }
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct HttpDiagnostic { pub operation: HttpOperation, pub issue: HttpIssue }
struct Reply {status:u16, body:Vec<u8>}
enum Method {Get,Post}
trait Backend: Send {
    fn send(&mut self, method:Method, url:&str, token:&str, body:Option<&str>, max_bytes:usize)->std::result::Result<Reply,()>;
}
struct Native {agent:ureq::Agent}
impl Native {
    fn new()->Self { Self {agent:ureq::AgentBuilder::new()
        .redirects(0).timeout_connect(Duration::from_secs(8))
        .timeout_read(Duration::from_secs(20)).timeout_write(Duration::from_secs(20))
        .timeout(Duration::from_secs(25)).build()} }
}
impl Backend for Native {
    fn send(&mut self, method:Method,url:&str, token:&str, body:Option<&str>, max_bytes:usize)->std::result::Result<Reply,()> {
        let authorization=format!("Bearer {token}");
        let request=match method {Method::Get=>self.agent.get(url),Method::Post=>self.agent.post(url)}
            .set("Authorization",&authorization).set("Accept","application/json");
        let response=match body {
            Some(s)=>request.set("Content-Type","application/json").send_string(s),
            None=>request.call(),
        };
        // A rejected HTTP response is still data. Transport errors are not
        // logged because they may echo request metadata or credentials.
        let response=match response {
            Ok(r)=>r,Err(ureq::Error::Status(_,r))=>r,Err(ureq::Error::Transport(_))=>return Err(()),
        };
        let status=response.status();
        let mut body=Vec::new();
        response.into_reader().take((max_bytes+1) as u64).read_to_end(&mut body).map_err(|_|())?;

        Ok(Reply{status,body})
    }
}
/// Target and independently supplied expected test document must match.
/// Public source contains no actual document ID and no default.
pub struct GoogleDocsTransport {
    doc_id:String,
    token:String,
    backend:Box<dyn Backend>,
    snapshot:Option<Snapshot>,
    diagnostic:Option<HttpDiagnostic>,
    receipt_provider:Option<Protocol>,
}
impl GoogleDocsTransport {
    pub fn new(expected_staging_id:&str,target_doc_id:&str,access_token:String)->Result<Self> {
        Self::with_backend(expected_staging_id,target_doc_id,access_token,Box::new(Native::new()))
    }
    /// Explicit staging document/provider receipt mode. Generic latest-slot
    /// writes are disabled in this mode; typed receipt permits alone can write.
    pub fn new_receipt_mode(expected_staging_id:&str,target_doc_id:&str,access_token:String,provider:Protocol)->Result<Self>{
        crate::receipt_sync::Scope::new(expected_staging_id,target_doc_id,provider).map_err(|_|Error::IdentityMismatch)?;
        let mut adapter=Self::new(expected_staging_id,target_doc_id,access_token)?;
        adapter.receipt_provider=Some(provider);
        Ok(adapter)
    }
    fn with_backend(expected:&str,target:&str,token:String,backend:Box<dyn Backend>)->Result<Self> {
        let valid_id=|id:&str| !id.is_empty() && id.len()<=256 && id.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'_' || b==b'-');
        if !valid_id(expected) || !valid_id(target) || expected!=target {return Err(Error::IdentityMismatch);}
        if token.is_empty() || token.len()>8192 || !token.bytes().all(|b|(33..127).contains(&b)) {return Err(Error::InvalidPayload);}
        Ok(Self {doc_id:target.into(),token,backend,snapshot:None,diagnostic:None,receipt_provider:None})
    }
    pub fn replace_access_token(&mut self,token:String)->Result<()> {
        if token.is_empty() || token.len()>8192 || !token.bytes().all(|b|(33..127).contains(&b)) {return Err(Error::InvalidPayload);}
        self.token=token;self.snapshot=None;self.diagnostic=None;Ok(())
    }
    pub fn last_diagnostic(&self)->Option<HttpDiagnostic> {self.diagnostic}
    fn note(&mut self,operation:HttpOperation,issue:HttpIssue) {self.diagnostic=Some(HttpDiagnostic{operation,issue});}
    fn check(&self,id:&str)->Result<()> {
        if id!=self.doc_id {return Err(Error::IdentityMismatch);}
        Ok(())
    }
    fn get(&mut self,id:&str,fields:&str,limit:usize)->Result<Value> {
        self.diagnostic=None;
        self.check(id)?;
        let operation=if fields==META_FIELDS {HttpOperation::Metadata}else{HttpOperation::Read};
        let url=format!("{DOCS}{id}{fields}");
        let reply=match self.backend.send(Method::Get,&url,&self.token,None,limit) {
            Ok(r)=>r,Err(())=>{self.note(operation,HttpIssue::Network);return Err(Error::Transport);}
        };
        if reply.body.len()>limit {self.note(operation,HttpIssue::Oversized);return Err(Error::Transport);}
        if reply.status!=200 {self.note(operation,HttpIssue::Status(reply.status));return Err(Error::Transport);}
        let v:Value=serde_json::from_slice(&reply.body).map_err(|_|{self.note(operation,HttpIssue::InvalidResponse);Error::InvalidDocument})?;
        if v.get("documentId").and_then(Value::as_str)!=Some(id) {return Err(Error::IdentityMismatch);}
        Ok(v)
    }
}
fn revision(v:&Value)->Result<String> {
    v.get("revisionId").and_then(Value::as_str).filter(|s|!s.is_empty() && s.len()<=4096).map(String::from).ok_or(Error::InvalidDocument)
}
fn parse_snapshot(v:&Value,id:&str)->Result<Snapshot> {
    let title=v.get("title").and_then(Value::as_str).ok_or(Error::InvalidDocument)?;
    let revision=revision(v)?;
    let blocks=v.pointer("/body/content").and_then(Value::as_array).ok_or(Error::InvalidDocument)?;
    let mut end=1;
    let mut runs=vec![];
    for (n,b) in blocks.iter().enumerate() {
        if n==0 && b.get("sectionBreak").is_some() && b.get("endIndex").and_then(Value::as_u64)==Some(1) {continue;}
        let elements=b.pointer("/paragraph/elements").and_then(Value::as_array).ok_or(Error::InvalidDocument)?;
        for element in elements {
            let index=|key:&str| element.get(key).and_then(Value::as_u64).and_then(|v|usize::try_from(v).ok()).ok_or(Error::InvalidDocument);
            let start=index("startIndex")?;
            let finish=index("endIndex")?;
            let text=element.pointer("/textRun/content").and_then(Value::as_str).ok_or(Error::InvalidDocument)?;
            if start!=end || finish!=start.checked_add(text.encode_utf16().count()).ok_or(Error::InvalidDocument)? || element.get("suggestedInsertionIds").is_some() || element.get("suggestedDeletionIds").is_some() {
                return Err(Error::InvalidDocument);
            }
            runs.push(TextRun{start,end:finish,text:text.into()});
            end=finish;
        }
    }
    if !runs.last().is_some_and(|r|r.text.ends_with('\n')) {return Err(Error::InvalidDocument);}
    Ok(Snapshot{id:id.into(),title:title.into(),revision,runs})
}
/// Hard defense in depth: even a direct adapter call can replace only the
/// precisely scoped ChatGPT diagnostic slot, never request or header content.
fn verify_patch(doc:&Snapshot,p:&Patch)->Result<()> {
    if p.required_revision!=doc.revision || p.required_revision.is_empty() {
        return Err(Error::Conflict);
    }
    let text:String=doc.runs.iter().map(|r|r.text.as_str()).collect();
    if text.lines().filter(|line| *line==STAGING_MARKER).count()!=1 {return Err(Error::InvalidMarker);}
    let mut start=Vec::new();let mut finish=Vec::new();let mut pos=1;
    for line in text.split_inclusive('\n') {
        let stripped=line.strip_suffix('\n').unwrap_or(line);
        let marker=stripped.strip_suffix('\r').unwrap_or(stripped);
        if marker==CHAT_START {start.push(pos+stripped.encode_utf16().count());}
        if marker==CHAT_END {finish.push(pos);}
        pos+=line.encode_utf16().count();
    }
    if start.as_slice()!=[p.start] || finish.as_slice()!=[p.end] || p.start>=p.end || p.end>=pos ||
        !p.insert.starts_with('\n') || !p.insert.ends_with('\n') ||
        p.insert.contains(CHAT_START) || p.insert.contains(CHAT_END) {return Err(Error::InvalidMarker);}
    let value:Value=serde_json::from_str(p.insert.trim()).map_err(|_|Error::InvalidPayload)?;
    if !value.get("id").and_then(Value::as_str).is_some_and(|s|s.starts_with("rustfixture-")) || value.get("result").is_none() || value.as_object().map(|m|m.len())!=Some(2) {
        return Err(Error::InvalidPayload);
    }
    Ok(())
}
fn revision_conflict(reply:&Reply)->bool {
    if reply.status==412 {return true;}
    if !matches!(reply.status,400|409) {return false;}
    let msg = serde_json::from_slice::<Value>(&reply.body).ok()
        .and_then(|v|v.pointer("/error/message").and_then(Value::as_str).map(|s|s.to_ascii_lowercase()));
    msg.is_some_and(|m|m.contains("revision") || m.contains("precondition"))
}
impl Transport for GoogleDocsTransport {
    fn revision(&mut self,id:&str)->Result<Option<String>> {
        let v=self.get(id,META_FIELDS,MAX_ACK_BYTES)?;
        Ok(Some(revision(&v)?))
    }
    fn fetch(&mut self,id:&str)->Result<Snapshot> {
        self.check(id)?;
        self.snapshot=None;
        let v=self.get(id,BODY_FIELDS,MAX_DOC_BYTES)?;
        let parsed=parse_snapshot(&v,id)?;
        self.snapshot=Some(parsed.clone());
        Ok(parsed)
    }
    fn guarded_update(&mut self,id:&str,patch:&Patch)->Result<String> {
        self.diagnostic=None;
        self.check(id)?;
        if self.receipt_provider.is_some(){return Err(Error::InvalidPayload);}
        let doc=self.snapshot.take().ok_or(Error::InvalidDocument)?;
        verify_patch(&doc,patch)?;
        self.send_patch(id,patch,MAX_PATCH_BYTES)
    }
}

impl GoogleDocsTransport {
    fn send_patch(&mut self,id:&str,patch:&Patch,limit:usize)->Result<String>{
        let body=patch.batch_update().to_string();
        if body.len()>limit {return Err(Error::InvalidPayload);}
        let url=format!("{DOCS}{id}:batchUpdate");
        let reply=match self.backend.send(Method::Post,&url,&self.token,Some(&body),MAX_ACK_BYTES) {Ok(r)=>r,Err(())=>{self.note(HttpOperation::Write,HttpIssue::Network);return Err(Error::AmbiguousAcknowledgment);}};
        if reply.body.len()>MAX_ACK_BYTES {self.note(HttpOperation::Write,HttpIssue::Oversized);return Err(Error::AmbiguousAcknowledgment);}
        if revision_conflict(&reply) {self.note(HttpOperation::Write,HttpIssue::Status(reply.status));return Err(Error::Conflict);}
        if reply.status!=200 {
            self.note(HttpOperation::Write,HttpIssue::Status(reply.status));
            return Err(if matches!(reply.status,400|401|403|404|409|429) {Error::Transport}else{Error::AmbiguousAcknowledgment});
        }
        let v:Value=serde_json::from_slice(&reply.body).map_err(|_|{self.note(HttpOperation::Write,HttpIssue::InvalidResponse);Error::AmbiguousAcknowledgment})?;
        if v.get("documentId").and_then(Value::as_str)!=Some(id) {self.note(HttpOperation::Write,HttpIssue::InvalidResponse);return Err(Error::AmbiguousAcknowledgment);}
        Ok(id.into())
    }
}
impl ReceiptTransport for GoogleDocsTransport{
    fn guarded_receipt_update(&mut self,id:&str,write:&ReceiptWrite<'_>)->Result<String>{
        self.diagnostic=None;
        self.check(id)?;
        if self.receipt_provider!=Some(write.provider()){return Err(Error::InvalidPayload);}
        let doc=self.snapshot.take().ok_or(Error::InvalidDocument)?;
        validate_receipt_write(&doc,write)?;
        self.send_patch(id,write.patch(),MAX_HISTORY_PATCH_BYTES)?;
        let after=self.fetch(id).map_err(|_|Error::AmbiguousAcknowledgment)?;
        verify_receipt_readback(&after,write)?;
        Ok(id.into())
    }
}

/// Intentionally private native wire for original-layout test documents.
/// It exposes neither Transport nor raw/generic Patch submission to callers.
#[cfg(target_os="linux")]
pub(crate) struct LegacyNativeWire{inner:GoogleDocsTransport}
#[cfg(target_os="linux")]
impl LegacyNativeWire{
    pub(crate) fn replace_token(&mut self,token:String)->Result<()>{self.inner.replace_access_token(token)}
    pub(crate) fn metadata_revision(&mut self,gate:&crate::legacy_docs_transport::LegacyTestGate)->Result<Option<String>>{self.inner.revision(gate.id())}
    pub(crate) fn diagnostic(&self)->Option<HttpDiagnostic>{self.inner.last_diagnostic()}
    pub(crate) fn new(gate:&crate::legacy_docs_transport::LegacyTestGate,token:String)->Result<Self>{
        Ok(Self{inner:GoogleDocsTransport::new(gate.id(),gate.id(),token)?})
    }
}
#[cfg(target_os="linux")]
impl crate::legacy_docs_transport::LegacyWire for LegacyNativeWire{
    fn fetch(&mut self,gate:&crate::legacy_docs_transport::LegacyTestGate)->Result<Snapshot>{
        let doc=self.inner.fetch(gate.id())?;
        gate.validate(&doc).map_err(|_|Error::InvalidDocument)?;
        Ok(doc)
    }
    fn post(&mut self,gate:&crate::legacy_docs_transport::LegacyTestGate,plan:&crate::legacy_docs_compat::Plan,snapshot:&Snapshot)->Result<()>{
        self.inner.check(gate.id())?;
        let cached=self.inner.snapshot.take().ok_or(Error::InvalidDocument)?;
        if &cached!=snapshot{return Err(Error::Conflict);}
        gate.validate(&cached).map_err(|_|Error::InvalidDocument)?;
        let patch=plan.checked_patch(gate.route(),&cached).map_err(|e|if e==crate::legacy_docs_compat::Error::Conflict{Error::Conflict}else{Error::InvalidPayload})?;
        self.inner.send_patch(gate.id(),patch,128*1024)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docs_sync::{sync_chatgpt, Outcome, Poller, Poll};
    use serde_json::json;
    use std::{collections::VecDeque,sync::{Arc,Mutex}};
    const ID:&str="synthetic-test-document";
    const RID:&str="rustfixture-mocked";
    fn doc(body:&str,revision:&str)->Value {
        json!({"documentId":ID,"title":"staging","revisionId":revision,"body":{"content":[
            {"sectionBreak":{},"endIndex":1},
            {"paragraph":{"elements":[{"startIndex":1,"endIndex":1+body.encode_utf16().count(),"textRun":{"content":body}}]}}
        ]}})
    }
    fn response(status:u16,value:Value)->std::result::Result<Reply,()> {
        Ok(Reply{status,body:value.to_string().into_bytes()})
    }
    type Requests=Arc<Mutex<Vec<(String,Option<String>)>>>;
    struct Fake {answers:VecDeque<std::result::Result<Reply,()>>, requests:Requests}
    impl Backend for Fake {
        fn send(&mut self,_:Method,url:&str,token:&str,body:Option<&str>,_:usize)->std::result::Result<Reply,()> {
            assert_eq!(token,"synthetic-token");
            self.requests.lock().unwrap().push((url.into(),body.map(String::from)));
            self.answers.pop_front().expect("unexpected request")
        }
    }
    fn transport(answers:Vec<std::result::Result<Reply,()>>)->(GoogleDocsTransport,Requests) {
        let requests=Arc::new(Mutex::new(vec![]));
        let t=GoogleDocsTransport::with_backend(ID,ID,"synthetic-token".into(),Box::new(Fake{answers:answers.into(),requests:requests.clone()})).unwrap();
        (t,requests)
    }
    fn sample()->String{format!("{STAGING_MARKER}\nrequest 😀\n{CHAT_START}\nold\n{CHAT_END}\n")}
    #[cfg(target_os="linux")]
    #[test] fn legacy_original_layout_typed_native_http_payload_both_routes(){
        use crate::legacy_docs_transport::{LegacyTestGate,LegacyWire,NATIVE_TEST_MARKER,fixture_receipt,fixture_previous};
        use crate::legacy_docs_compat;
        for provider in [Protocol::Chatgpt,Protocol::Gemini]{
            let gate=LegacyTestGate::new(
                (provider==Protocol::Chatgpt).then_some(ID),(provider==Protocol::Gemini).then_some(ID),
                "synthetic-old-chat-denied-001","synthetic-old-gem-denied-002",ID,provider).unwrap();
            let latest=if provider==Protocol::Chatgpt{
                format!("{CHAT_START}\n{{}}\n{CHAT_END}\n")
            }else{
                format!("{}\nLATEST DIAGNOSTIC RESULT\n<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>\n{}\n",
                    crate::docs_sync::GEM_START,fixture_previous(provider).unwrap(),crate::docs_sync::GEM_END)
            };
            let body=format!("{}\nProvider: {}\nSynthetic instructions 😀\n{}\n{NATIVE_TEST_MARKER}\n{latest}",
                crate::docs_sync::MANAGED_START,if provider==Protocol::Chatgpt{"chatgpt"}else{"gemini"},crate::docs_sync::MANAGED_END);
            let mut payload=doc(&body,"legacy-r1");payload["title"]=json!(gate.route().expected_title());
            let (inner,requests)=transport(vec![response(200,payload),response(200,json!({"documentId":ID}))]);
            let mut wire=LegacyNativeWire{inner};
            let snapshot=wire.fetch(&gate).unwrap();
            let receipt=fixture_receipt(&gate).unwrap();let previous=fixture_previous(provider);
            let plan=legacy_docs_compat::plan_latest(gate.route(),&snapshot,&receipt,previous.as_ref()).unwrap().unwrap();
            wire.post(&gate,&plan,&snapshot).unwrap();
            let r=requests.lock().unwrap();assert_eq!(r.len(),2);assert!(r[1].0.ends_with(":batchUpdate"));
            let posted:Value=serde_json::from_str(r[1].1.as_ref().unwrap()).unwrap();
            assert_eq!(posted["writeControl"]["requiredRevisionId"],"legacy-r1");
            assert_eq!(posted["requests"][0]["deleteContentRange"]["range"]["startIndex"],plan.bounds().0);
            assert_eq!(posted["requests"][0]["deleteContentRange"]["range"]["endIndex"],plan.bounds().1);
        }
    }
    #[test] fn target_mismatch_and_uri_injection() {
        assert!(matches!(GoogleDocsTransport::new(ID,"other","synthetic-token".into()),Err(Error::IdentityMismatch)));
        assert!(matches!(GoogleDocsTransport::new("foo/bar","foo/bar","synthetic-token".into()),Err(Error::IdentityMismatch)));
        let (mut t,r)=transport(vec![]);
        assert_eq!(t.fetch("other"),Err(Error::IdentityMismatch));
        assert!(r.lock().unwrap().is_empty());
    }
    #[test] fn metadata_then_full_then_skip() {
        let (mut t,r)=transport(vec![response(200,json!({"documentId":ID,"revisionId":"r1"})),response(200,doc(&sample(),"r1")),response(200,json!({"documentId":ID,"revisionId":"r1"}))]);
        let mut p=Poller::default();
        assert_eq!(p.poll(&mut t,ID, |_|Ok(())),Ok(Poll::Processed));
        assert_eq!(p.poll(&mut t,ID, |_|panic!("must skip")),Ok(Poll::Unchanged));
        assert!(r.lock().unwrap()[0].0.ends_with(META_FIELDS));
        assert!(r.lock().unwrap()[1].0.ends_with(BODY_FIELDS));
        assert_eq!(r.lock().unwrap().len(),3);
    }
    #[test] fn guarded_update_utf16_and_readback() {
        let value=json!({"status":"completed"});
        let before=sample();
        let result=format!("\n{}\n",serde_json::to_string_pretty(&json!({"id":RID,"result":value})).unwrap());
        let after=before.replace("\nold\n",&result);
        let (mut t,r)=transport(vec![response(200,doc(&before,"r1")),response(200,json!({"documentId":ID})),response(200,doc(&after,"r2"))]);
        assert_eq!(sync_chatgpt(&mut t,ID,RID,&value),Ok(Outcome::Applied));
        let patch:Value=serde_json::from_str(r.lock().unwrap()[1].1.as_ref().unwrap()).unwrap();
        assert_eq!(patch["writeControl"]["requiredRevisionId"],"r1");
        let start=before.find("\nold\n").unwrap();
        assert_eq!(patch["requests"][0]["deleteContentRange"]["range"]["startIndex"],1+before[..start].encode_utf16().count());
        assert!(r.lock().unwrap()[1].0.ends_with(":batchUpdate"));
    }
    #[test] fn refuses_direct_edit_outside_slot() {
        let (mut t,r)=transport(vec![response(200,doc(&sample(),"r1"))]);
        t.fetch(ID).unwrap();
        assert_eq!(t.guarded_update(ID,&Patch{required_revision:"r1".into(),start:1,end:2,insert:"x".into()}),Err(Error::InvalidMarker));
        assert_eq!(r.lock().unwrap().len(),1);
    }
    #[test] fn refuses_nonfixture_result() {
        let (mut t,r)=transport(vec![response(200,doc(&sample(),"r1"))]);
        assert_eq!(sync_chatgpt(&mut t,ID,"other",&json!({})),Err(Error::InvalidPayload));
        assert_eq!(r.lock().unwrap().len(),1);
    }
    #[test] fn precondition_retries_other_edit_unknown_ack_never_retries() {
        let before=sample();let moved=format!("changed\n{before}");
        let (mut t,r)=transport(vec![response(200,doc(&before,"r1")),response(400,json!({"error":{"message":"revision mismatch"}})),response(200,doc(&moved,"r2")),Err(())]);
        assert_eq!(sync_chatgpt(&mut t,ID,RID,&json!({})),Err(Error::AmbiguousAcknowledgment));
        assert_eq!(r.lock().unwrap().len(),4);
        let patch:Value=serde_json::from_str(r.lock().unwrap()[3].1.as_ref().unwrap()).unwrap();
        assert_eq!(patch["writeControl"]["requiredRevisionId"],"r2");
    }
    #[test] fn unmarked_or_duplicate_stage_marker_denies_write() {
        for before in [sample().replace(STAGING_MARKER,"not staging"),
            format!("{STAGING_MARKER}\n{}",sample())] {
            let (mut t,r)=transport(vec![response(200,doc(&before,"r1"))]);
            assert_eq!(sync_chatgpt(&mut t,ID,RID,&json!({})),Err(Error::InvalidMarker));
            assert_eq!(r.lock().unwrap().len(),1);
        }
    }
    #[test] fn oversized_or_bad_ack_never_replays() {
        let (mut t,r)=transport(vec![response(200,doc(&sample(),"r1")),
            Ok(Reply{status:200,body:vec![b'x';MAX_ACK_BYTES+1]})]);
        assert_eq!(sync_chatgpt(&mut t,ID,RID,&json!({})),Err(Error::AmbiguousAcknowledgment));
        assert_eq!(r.lock().unwrap().len(),2);
        let (mut t,r)=transport(vec![response(200,doc(&sample(),"r1")),
            response(200,json!({"documentId":"wrong"}))]);
        assert_eq!(sync_chatgpt(&mut t,ID,RID,&json!({})),Err(Error::AmbiguousAcknowledgment));
        assert_eq!(r.lock().unwrap().len(),2);
    }
    #[test] fn docs_title_subtitle_and_split_text_runs() {
        let chunks=[("TITLE","Rust Bridge Staging\n"),("SUBTITLE","Private synthetic test only\n"),
            ("NORMAL_TEXT","RUST_BRIDGE_STAGING_FIXTURES_V1\n"),("NORMAL_TEXT","request 😀\n")];
        let mut pos=1;
        let mut blocks=vec![json!({"sectionBreak":{},"endIndex":1})];
        for (style,chunk) in chunks {
            let end=pos+chunk.encode_utf16().count();
            blocks.push(json!({"startIndex":pos,"endIndex":end,"paragraph":{"paragraphStyle":{"namedStyleType":style},
                "elements":[{"startIndex":pos,"endIndex":end,"textRun":{"content":chunk}}]}}));
            pos=end;
        }
        let markers=format!("{CHAT_START}\nold\n{CHAT_END}\n");
        let end=pos+markers.encode_utf16().count();
        blocks.push(json!({"paragraph":{"elements":[{"startIndex":pos,"endIndex":end,"textRun":{"content":markers}}]}}));
        let v=json!({"documentId":ID,"title":"staging","revisionId":"r1","body":{"content":blocks}});
        let (mut t,r)=transport(vec![response(200,v)]);
        let s=t.fetch(ID).unwrap();
        assert_eq!(s.runs.len(),5);
        assert_eq!(s.runs.last().unwrap().end,end);
        assert!(!r.lock().unwrap()[0].0.contains("includeTabsContent"));
    }
    #[test] fn typed_errors_only_contain_http_operation_and_status() {
        for status in [403,429,503] {
            let (mut t,_)=transport(vec![response(status,json!({"error":{"message":"do not log this confidential response"}}))]);
            assert_eq!(t.fetch(ID),Err(Error::Transport));
            let d=t.last_diagnostic().unwrap();
            assert_eq!(d,HttpDiagnostic{operation:HttpOperation::Read,issue:HttpIssue::Status(status)});
            assert!(!format!("{d:?}").contains("confidential"));
        }
        let (mut t,_)=transport(vec![Err(())]);
        assert_eq!(t.revision(ID),Err(Error::Transport));
        assert_eq!(t.last_diagnostic(),Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Network}));
    }
    struct HistoryState{body:String,rev:usize,posts:usize,conflicts:usize,unknown_at:Option<usize>,drop_readback:bool,fail_readback_at:Option<usize>}
    struct HistoryBackend(Arc<Mutex<HistoryState>>);
    impl Backend for HistoryBackend{
        fn send(&mut self,method:Method,url:&str,token:&str,body:Option<&str>,_:usize)->std::result::Result<Reply,()>{
            assert_eq!(token,"synthetic-token");
            let mut state=self.0.lock().unwrap();
            match method{
                Method::Get=>{
                    if state.drop_readback{return Err(());}
                    assert!(url.starts_with(&format!("{DOCS}{ID}?")));
                    response(200,doc(&state.body,&state.rev.to_string()))
                }
                Method::Post=>{
                    assert_eq!(url,format!("{DOCS}{ID}:batchUpdate"));
                    state.posts+=1;
                    let payload:Value=serde_json::from_str(body.unwrap()).unwrap();
                    assert_eq!(payload["writeControl"]["requiredRevisionId"],state.rev.to_string());
                    if state.conflicts>0{
                        state.conflicts-=1;state.rev+=1;state.body.push_str("concurrent outside edit\n");
                        return response(400,json!({"error":{"message":"revision mismatch"}}));
                    }
                    let mut u:Vec<u16>=state.body.encode_utf16().collect();
                    for p in payload["requests"].as_array().unwrap(){
                        if let Some(range)=p.pointer("/deleteContentRange/range"){
                            let a=range["startIndex"].as_u64().unwrap() as usize-1;
                            let b=range["endIndex"].as_u64().unwrap() as usize-1;
                            u.drain(a..b);
                        }else{
                            let a=p.pointer("/insertText/location/index").unwrap().as_u64().unwrap() as usize-1;
                            let v=p.pointer("/insertText/text").unwrap().as_str().unwrap();u.splice(a..a,v.encode_utf16());
                        }
                    }
                    state.body=String::from_utf16(&u).unwrap();state.rev+=1;
                    if state.unknown_at==Some(state.posts){return Err(());}
                    if state.fail_readback_at==Some(state.posts){state.drop_readback=true;}
                    response(200,json!({"documentId":ID}))
                }
            }
        }
    }
    fn history_transport(provider:Protocol,enable:bool)->(GoogleDocsTransport,crate::receipt_sync::Scope,Arc<Mutex<HistoryState>>){
        use crate::receipt_sync::{QS,QE,RS,RE};
        let scope=crate::receipt_sync::Scope::new(ID,ID,provider).unwrap();
        let (a,b)=scope.markers(false);let (c,d)=scope.markers(true);
        let body=format!("{STAGING_MARKER}\n{a}\n{b}\n{c}\n{d}\n{QS}\n[]\n{QE}\n{RS}\n{{}}\n{RE}\nunchanged 😀\n");
        let s=Arc::new(Mutex::new(HistoryState{body,rev:1,posts:0,conflicts:0,unknown_at:None,drop_readback:false,fail_readback_at:None}));
        let mut t=GoogleDocsTransport::with_backend(ID,ID,"synthetic-token".into(),Box::new(HistoryBackend(s.clone()))).unwrap();
        if enable{t.receipt_provider=Some(provider);}
        (t,scope,s)
    }
    #[test] fn receipt_mode_explicit_both_providers_and_revision_conflict(){
        use crate::receipt_sync::{Ledger,deliver,archive_confirmed,State};
        for provider in [Protocol::Chatgpt,Protocol::Gemini]{
            let (mut t,s,state)=history_transport(provider,true);
            let mut l=Ledger::memory().unwrap();l.record(&s,RID,&"a".repeat(64),&json!({"status":"completed","result":"sample"})).unwrap();
            state.lock().unwrap().conflicts=1;
            assert!(deliver(&mut l,&mut t,&s,RID).is_ok());assert_eq!(l.state(&s,RID).unwrap(),State::Confirmed);
            assert!(archive_confirmed(&mut l,&mut t,&s,RID,true).is_ok());assert_eq!(l.state(&s,RID).unwrap(),State::Archived);
            assert_eq!(state.lock().unwrap().posts,4);assert!(state.lock().unwrap().body.contains("unchanged 😀"));assert!(state.lock().unwrap().body.contains("concurrent outside edit"));
        }
    }
    #[test] fn default_adapter_refuses_typed_receipt_and_receipt_mode_refuses_generic_patch(){
        use crate::receipt_sync::{Ledger,deliver};
        let (mut t,s,state)=history_transport(Protocol::Chatgpt,false);
        let mut l=Ledger::memory().unwrap();l.record(&s,RID,&"a".repeat(64),&json!({})).unwrap();
        assert!(deliver(&mut l,&mut t,&s,RID).is_err());assert_eq!(state.lock().unwrap().posts,0);
        let (mut t,_,state)=history_transport(Protocol::Chatgpt,true);
        let d=t.fetch(ID).unwrap();assert_eq!(t.guarded_update(ID,&Patch{start:1,end:2,required_revision:d.revision,insert:"bad".into()}),Err(Error::InvalidPayload));
        assert_eq!(state.lock().unwrap().posts,0);
    }
    #[test] fn receipt_provider_and_wrong_document_denied_before_post(){
        use crate::receipt_sync::{Ledger,Scope,deliver};
        let (mut t,_,state)=history_transport(Protocol::Gemini,true);
        let s=Scope::new(ID,ID,Protocol::Chatgpt).unwrap();
        // Deliberately place both marker sets; mode still cannot authorize other provider.
        let (a,b)=s.markers(false);let(c,d)=s.markers(true);
        state.lock().unwrap().body.push_str(&format!("{a}\n{b}\n{c}\n{d}\n"));
        let mut l=Ledger::memory().unwrap();l.record(&s,RID,&"a".repeat(64),&json!({})).unwrap();
        assert!(deliver(&mut l,&mut t,&s,RID).is_err());assert_eq!(state.lock().unwrap().posts,0);
        assert_eq!(t.fetch("wrong-document"),Err(Error::IdentityMismatch));
    }
    #[test] fn native_receipt_unknown_ack_reconciles_and_unconfirmed_archive_refused(){
        use crate::receipt_sync::{Ledger,deliver,archive_confirmed,State,Sync};
        let (mut t,s,state)=history_transport(Protocol::Gemini,true);
        let mut l=Ledger::memory().unwrap();l.record(&s,RID,&"a".repeat(64),&json!({})).unwrap();
        assert!(archive_confirmed(&mut l,&mut t,&s,RID,true).is_err());assert_eq!(state.lock().unwrap().posts,0);
        state.lock().unwrap().unknown_at=Some(1);
        assert!(deliver(&mut l,&mut t,&s,RID).is_err());assert_eq!(l.state(&s,RID).unwrap(),State::Inflight);
        assert_eq!(deliver(&mut l,&mut t,&s,RID).unwrap(),Sync::Reconciled);assert_eq!(state.lock().unwrap().posts,1);
    }
    #[test] fn receipt_mode_ack_without_readback_is_uncertain_not_replayed(){
        use crate::receipt_sync::{Ledger,deliver,State,Sync};
        let (mut t,s,state)=history_transport(Protocol::Chatgpt,true);
        let mut l=Ledger::memory().unwrap();l.record(&s,RID,&"a".repeat(64),&json!({})).unwrap();
        state.lock().unwrap().fail_readback_at=Some(1);
        assert!(deliver(&mut l,&mut t,&s,RID).is_err());
        assert_eq!(l.state(&s,RID).unwrap(),State::Inflight);
        state.lock().unwrap().drop_readback=false;
        assert_eq!(deliver(&mut l,&mut t,&s,RID).unwrap(),Sync::Reconciled);assert_eq!(state.lock().unwrap().posts,1);
    }
    #[test] fn native_status_write_readback_and_protected_request(){
        use crate::receipt_sync::{Ledger,Heartbeat,sync_status,Sync};
        let (mut t,s,state)=history_transport(Protocol::Chatgpt,true);
        let l=Ledger::memory().unwrap();
        let h=Heartbeat{cycle:1,elapsed_ms:20,observed_at:0,queued:0,running:0,completed:0,failed:0};
        assert_eq!(sync_status(&l,&mut t,&s,h).unwrap(),Sync::Applied);
        assert_eq!(sync_status(&l,&mut t,&s,h).unwrap(),Sync::AlreadyConfirmed);
        assert_eq!(state.lock().unwrap().posts,1);
        let (rq_start,rq_end)=Protocol::Chatgpt.markers();
        let (start,end)=s.markers(false);
        let before=state.lock().unwrap().body.clone();
        state.lock().unwrap().body=before.replace(start,&format!("{rq_start}\n{start}")).replace(end,&format!("{end}\n{rq_end}"));
        let h=Heartbeat{cycle:2,..h};
        assert!(sync_status(&l,&mut t,&s,h).is_err());assert_eq!(state.lock().unwrap().posts,1);
    }
    #[test] fn malformed_body_and_document_identity_rejected() {
        let mut v=doc(&sample(),"r1");v["documentId"]=json!("wrong");
        let (mut t,_)=transport(vec![response(200,v)]);
        assert_eq!(t.fetch(ID),Err(Error::IdentityMismatch));
        let mut v=doc(&sample(),"r1");v["body"]["content"][1]["paragraph"]["elements"][0]["endIndex"]=json!(100000);
        let (mut t,_)=transport(vec![response(200,v)]);
        assert_eq!(t.fetch(ID),Err(Error::InvalidDocument));
    }
}

/// Distinct GET-only capability for explicitly configured existing production
/// routes. Its state has no mutation plan, staging adapter, or write method.
/// The only network call path is read_json below with Method::Get.
#[cfg(target_os="linux")]
pub(crate) struct ProductionReadWire {
    id:String, title:&'static str, token:String, backend:Box<dyn Backend>,
    diagnostic:Option<HttpDiagnostic>,
}
#[cfg(target_os="linux")]
impl ProductionReadWire {
    pub(crate) fn new(routes:&crate::production_route::ProductionRoutes,provider:Protocol,token:String)->Result<Self>{
        Self::with_backend(routes,provider,token,Box::new(Native::new()))
    }
    pub(crate) fn new_local(routes:&crate::production_review::LocalReviewRoutes,provider:Protocol,token:String)->Result<Self>{
        Self::with_pair_backend(routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini),provider,token,Box::new(Native::new()))
    }
    fn with_backend(routes:&crate::production_route::ProductionRoutes,provider:Protocol,token:String,backend:Box<dyn Backend>)->Result<Self>{
        Self::with_pair_backend(routes.doc_for(Protocol::Chatgpt),routes.doc_for(Protocol::Gemini),provider,token,backend)
    }
    fn with_pair_backend(chat:&str,gemini:&str,provider:Protocol,token:String,backend:Box<dyn Backend>)->Result<Self>{
        let id=match provider{Protocol::Chatgpt=>chat,Protocol::Gemini=>gemini};
        let route=crate::legacy_docs_compat::Route::new(Some(chat),Some(gemini),id,provider).map_err(|_|Error::IdentityMismatch)?;
        let mut wire=Self{id:id.into(),title:route.expected_title(),token:String::new(),backend,diagnostic:None};
        wire.replace_token(token)?;
        Ok(wire)
    }
    pub(crate) fn replace_token(&mut self,token:String)->Result<()>{
        if token.is_empty()||token.len()>8192||!token.bytes().all(|b|(33..127).contains(&b)){return Err(Error::InvalidPayload);}
        self.token=token;self.diagnostic=None;Ok(())
    }
    pub(crate) fn diagnostic(&self)->Option<HttpDiagnostic>{self.diagnostic}
    fn note(&mut self,operation:HttpOperation,issue:HttpIssue){self.diagnostic=Some(HttpDiagnostic{operation,issue});}
    fn read_json(&mut self,full:bool)->Result<Value>{
        self.diagnostic=None;
        let (fields,limit,operation)=if full{(BODY_FIELDS,MAX_DOC_BYTES,HttpOperation::Read)}
          else{("?fields=documentId%2Ctitle%2CrevisionId",MAX_ACK_BYTES,HttpOperation::Metadata)};
        let url=format!("{DOCS}{}{fields}",self.id);
        let reply=match self.backend.send(Method::Get,&url,&self.token,None,limit){
            Ok(r)=>r,Err(())=>{self.note(operation,HttpIssue::Network);return Err(Error::Transport);}
        };
        if reply.body.len()>limit{self.note(operation,HttpIssue::Oversized);return Err(Error::Transport);}
        if reply.status!=200{self.note(operation,HttpIssue::Status(reply.status));return Err(Error::Transport);}
        let v:Value=serde_json::from_slice(&reply.body).map_err(|_|{self.note(operation,HttpIssue::InvalidResponse);Error::InvalidDocument})?;
        if v.get("documentId").and_then(Value::as_str)!=Some(self.id.as_str())||v.get("title").and_then(Value::as_str)!=Some(self.title){
            self.note(operation,HttpIssue::InvalidResponse);return Err(Error::IdentityMismatch);
        }
        Ok(v)
    }
    /// Exact owner-only Drive ACL observation for this pinned request document.
    /// GET-only; no new token discovery, no remote-selected endpoints.
    pub(crate) fn owner_only_acl(&mut self)->Result<crate::docs_owner_enrollment::AclWitness>{
        self.diagnostic=None;
        let id=self.id.clone();
        let base="https://www.googleapis.com/drive/v3/";
        let urls=[
            ("ABOUT",format!("{base}about?fields=user(permissionId)")),
            ("FILE",format!("{base}files/{id}?fields=id,mimeType,ownedByMe,shared,trashed,driveId,version,owners(permissionId,me)&supportsAllDrives=true")),
            ("PERMISSIONS",format!("{base}files/{id}/permissions?fields=nextPageToken,permissions(id,type,role,deleted,permissionDetails(permissionType,role,inherited,inheritedFrom),expirationTime,pendingOwner,view)&pageSize=100&supportsAllDrives=true&includePermissionsForView=published"))
        ];
        let mut values=Vec::new();
        for (stage,url) in urls{
            let r=match self.backend.send(Method::Get,&url,&self.token,None,MAX_ACK_BYTES){
                Ok(v)=>v,Err(())=>{self.note(HttpOperation::Metadata,HttpIssue::Network);eprintln!("DOCS_ACL_REFUSED stage={stage} issue=Network");return Err(Error::Transport)}
            };
            if r.body.len()>MAX_ACK_BYTES{self.note(HttpOperation::Metadata,HttpIssue::Oversized);eprintln!("DOCS_ACL_REFUSED stage={stage} issue=Oversized");return Err(Error::Transport)}
            if r.status!=200{self.note(HttpOperation::Metadata,HttpIssue::Status(r.status));eprintln!("DOCS_ACL_REFUSED stage={stage} http_status={}",r.status);return Err(Error::Transport)}
            let v=match serde_json::from_slice::<Value>(&r.body){
                Ok(v) if v.is_object()=>v,_=>{self.note(HttpOperation::Metadata,HttpIssue::InvalidResponse);eprintln!("DOCS_ACL_REFUSED stage={stage} issue=InvalidJson");return Err(Error::InvalidDocument)}
            };
            values.push(v);
        }
        let account=match values[0].pointer("/user/permissionId").and_then(Value::as_str){
            Some(v)=>v,None=>{self.note(HttpOperation::Metadata,HttpIssue::InvalidResponse);eprintln!("DOCS_ACL_REFUSED stage=ABOUT predicate=OwnerIdentity");return Err(Error::IdentityMismatch)}
        };
        let now=match crate::approved_runner::unix_now(){
            Ok(v)=>v,Err(_)=>{eprintln!("DOCS_ACL_REFUSED stage=CLOCK");return Err(Error::InvalidDocument)}
        };
        match crate::docs_owner_enrollment::AclWitness::from_owner_only_drive(&id,account,&values[1],&values[2],now){
            Ok(v)=>Ok(v),Err(e)=>{self.note(HttpOperation::Metadata,HttpIssue::InvalidResponse);eprintln!("DOCS_ACL_REFUSED stage=ACL predicate={e:?}");Err(Error::IdentityMismatch)}
        }
    }
    pub(crate) fn metadata_revision(&mut self)->Result<String>{
        let v=self.read_json(false)?;
        revision(&v).map_err(|e|{self.note(HttpOperation::Metadata,HttpIssue::InvalidResponse);e})
    }
    pub(crate) fn fetch(&mut self)->Result<Snapshot>{
        let v=self.read_json(true)?;
        parse_snapshot(&v,&self.id).map_err(|e|{self.note(HttpOperation::Read,HttpIssue::InvalidResponse);e})
    }
}

#[cfg(all(target_os="linux",test))]
mod production_get_only_tests{
    use super::*;
    use std::sync::{Arc,Mutex};
    struct ReadMock{seen:Arc<Mutex<usize>>,responses:std::collections::VecDeque<Reply>}
    impl Backend for ReadMock{
        fn send(&mut self,method:Method,url:&str,token:&str,body:Option<&str>,limit:usize)->std::result::Result<Reply,()>{
            assert!(matches!(method,Method::Get));assert!(body.is_none());
            assert_eq!(token,"synthetic-token");assert!(url.starts_with(DOCS));
            assert!(url.contains("fields=documentId%2Ctitle%2CrevisionId"));
            assert!(!url.contains("batchUpdate"));assert!(limit<=MAX_DOC_BYTES);
            *self.seen.lock().unwrap()+=1;
            self.responses.pop_front().ok_or(())
        }
    }
    fn routes()->crate::production_route::ProductionRoutes{
        crate::production_route::ProductionRoutes::new("synthetic-chatgpt-document-001","synthetic-gemini-document-002","synthetic-approval-doc-003","synthetic-owner").unwrap()
    }
    fn reply(id:&str,title:&str,rev:&str,full:bool)->Reply{
        let mut v=serde_json::json!({"documentId":id,"title":title,"revisionId":rev});
        if full{v["body"]=serde_json::json!({"content":[{"paragraph":{"elements":[{"startIndex":1,"endIndex":3,"textRun":{"content":"x\n"}}]}}]});}
        Reply{status:200,body:v.to_string().into_bytes()}
    }
    #[test]fn production_wire_gets_exact_title_on_metadata_and_full_snapshot(){
        let r=routes();let p=Protocol::Chatgpt;let id=r.doc_for(p);let title="ECLIPSE — ChatGPT Termux Bridge and Handoff";
        let seen=Arc::new(Mutex::new(0));
        let mut w=ProductionReadWire::with_backend(&r,p,"synthetic-token".into(),Box::new(ReadMock{seen:seen.clone(),responses:[
            reply(id,title,"r1",false),reply(id,title,"r2",true),reply(id,"wrong-title","r3",false)
        ].into()})).unwrap();
        assert_eq!(w.metadata_revision().unwrap(),"r1");assert_eq!(w.fetch().unwrap().revision,"r2");
        assert_eq!(w.metadata_revision(),Err(Error::IdentityMismatch));
        assert_eq!(*seen.lock().unwrap(),3);
    }
    #[test]fn production_wire_rejects_wrong_id_and_redacts_http_failure(){
        let r=routes();let p=Protocol::Gemini;let seen=Arc::new(Mutex::new(0));
        let mut w=ProductionReadWire::with_backend(&r,p,"synthetic-token".into(),Box::new(ReadMock{seen,responses:[
            reply(r.doc_for(Protocol::Chatgpt),"ECLIPSE Gemini Bridge","r1",false),
            Reply{status:429,body:b"private synthetic response".to_vec()}
        ].into()})).unwrap();
        assert_eq!(w.metadata_revision(),Err(Error::IdentityMismatch));
        assert_eq!(w.metadata_revision(),Err(Error::Transport));
        assert_eq!(w.diagnostic(),Some(HttpDiagnostic{operation:HttpOperation::Metadata,issue:HttpIssue::Status(429)}));
    }
}


/// Separate actual production write capability, not the read-only wire.
/// Only a crate-private opaque durable write intent can reach POST. The
/// real lifetime-borrowed production interlock is checked at every operation.
#[cfg(target_os="linux")]
pub(crate) struct ProductionReceiptMutationWire<'a>{
  read:ProductionReadWire,route_digest:String,
  guard:&'a crate::production_interlock::Interlock,cached:Option<Snapshot>,
}
#[cfg(target_os="linux")]
impl<'a> ProductionReceiptMutationWire<'a>{
 pub(crate) fn new(routes:&crate::production_review::LocalReviewRoutes,provider:Protocol,reviewed_route_digest:&str,
    guard:&'a crate::production_interlock::Interlock,token:String)->Result<Self>{
  if routes.route_digest()!=reviewed_route_digest{return Err(Error::IdentityMismatch)}
  guard.assert_production_intact().map_err(|_|Error::IdentityMismatch)?;
  let read=ProductionReadWire::new_local(routes,provider,token)?;
  Ok(Self{read,route_digest:routes.route_digest().into(),guard,cached:None})
 }
 pub(crate) fn replace_token(&mut self,token:String)->Result<()>{
  self.guard.assert_production_intact().map_err(|_|Error::IdentityMismatch)?;self.cached=None;self.read.replace_token(token)
 }
 pub(crate) fn fetch(&mut self,route:&crate::legacy_docs_compat::Route)->Result<Snapshot>{
  self.guard.assert_production_intact().map_err(|_|Error::IdentityMismatch)?;
  if route.id()!=self.read.id{return Err(Error::IdentityMismatch)}self.cached=None;
  let doc=self.read.fetch()?;self.cached=Some(doc.clone());Ok(doc)
 }
 pub(crate) fn post(&mut self,intent:&crate::production_receipts::VerifiedWriteIntent<'_>)->Result<()>{
  self.guard.assert_production_intact().map_err(|_|Error::IdentityMismatch)?;
  if self.route_digest!=intent.route_digest()||self.read.id!=intent.route().id(){return Err(Error::IdentityMismatch)}
  let cached=self.cached.take().ok_or(Error::InvalidDocument)?;
  if &cached!=intent.before(){return Err(Error::Conflict)}
  let patch=intent.plan().checked_patch(intent.route(),&cached).map_err(|e|if e==crate::legacy_docs_compat::Error::Conflict{Error::Conflict}else{Error::InvalidPayload})?;
  let body=patch.batch_update().to_string();if body.len()>128*1024{return Err(Error::InvalidPayload)}
  // No generic patch API and no write retry. Exact revision precondition and
  // subsequent full readback are enforced by the journal.
  self.guard.assert_production_intact().map_err(|_|Error::IdentityMismatch)?;
  let url=format!("{DOCS}{}:batchUpdate",self.read.id);
  let reply=self.read.backend.send(Method::Post,&url,&self.read.token,Some(&body),MAX_ACK_BYTES).map_err(|_|Error::AmbiguousAcknowledgment)?;
  if reply.body.len()>MAX_ACK_BYTES{return Err(Error::AmbiguousAcknowledgment)}
  if revision_conflict(&reply){return Err(Error::Conflict)}
  if reply.status!=200{return Err(Error::AmbiguousAcknowledgment)}
  let v:Value=serde_json::from_slice(&reply.body).map_err(|_|Error::AmbiguousAcknowledgment)?;
  if v.get("documentId").and_then(Value::as_str)!=Some(self.read.id.as_str()){return Err(Error::AmbiguousAcknowledgment)}
  Ok(())
 }
}
