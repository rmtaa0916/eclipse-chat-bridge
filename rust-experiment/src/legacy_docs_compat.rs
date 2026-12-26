//! Offline production V1 document compatibility inventory and patch rehearsal.
//! No Transport implementation, OAuth, real document writes or execution.
//! Remote content is never an approval. A future migration gate must supply
//! actual locally verified receipts and exact configured document IDs.
use crate::{docs_sync::{Snapshot,TextRun,Patch,CHAT_START,CHAT_END,GEM_START,GEM_END,MANAGED_START,MANAGED_END},protocol::{self,Protocol,extended}};
use serde::de::{self,Deserialize,Deserializer,Visitor,MapAccess,SeqAccess};
use serde_json::{json,Value,Map};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fmt};

pub const RECOVERY_PREFIX:&str="<<<ECLIPSE_BRIDGE_RECOVERY_RECEIPT_V1>>> ";
pub const QUERY_START:&str="<<<ECLIPSE_STATUS_QUERIES_V1>>>";
pub const QUERY_END:&str="<<<END_ECLIPSE_STATUS_QUERIES_V1>>>";
pub const REPLY_START:&str="<<<ECLIPSE_STATUS_REPLIES_V1>>>";
pub const REPLY_END:&str="<<<END_ECLIPSE_STATUS_REPLIES_V1>>>";
const CHAT_RESP_START:&str="<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>";
const CHAT_RESP_END:&str="<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>";
const GEM_RESP_START:&str="<<<ECLIPSE_GEMINI_RESPONSE_V1>>>";
const GEM_RESP_END:&str="<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>";
const GEM_HEADING:&str="LATEST DIAGNOSTIC RESULT";
const MAX_DOC:usize=4*1024*1024;
const MAX_RECOVERY:usize=24576;
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum Error {WrongRoute,InvalidStructure,InvalidJson,DuplicateId,InvalidRequest,Capacity,InvalidEvidence,MissingSlot,Conflict,Uncertain,UnsupportedNumeric}
pub type Result<T>=std::result::Result<T,Error>;
fn code(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"}}
fn title(p:Protocol)->&'static str{match p{Protocol::Chatgpt=>"ECLIPSE — ChatGPT Termux Bridge and Handoff",Protocol::Gemini=>"ECLIPSE Gemini Bridge"}}
fn valid_doc(s:&str)->bool{(20..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn sha(s:&str)->String{format!("{:x}",Sha256::digest(s.as_bytes()))}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
/// Route values must come from trusted local configuration; no hardcoded
/// production IDs and no test marker requirements.
pub struct Route {doc:String,protocol:Protocol}
impl Route {
    pub fn new(chatgpt:Option<&str>,gemini:Option<&str>,target:&str,protocol:Protocol)->Result<Self>{
        if !valid_doc(target)||chatgpt.is_some_and(|s|!valid_doc(s))||gemini.is_some_and(|s|!valid_doc(s))||
           (chatgpt.is_some()&&chatgpt==gemini){return Err(Error::WrongRoute);}
        if (match protocol{Protocol::Chatgpt=>chatgpt,Protocol::Gemini=>gemini})!=Some(target){return Err(Error::WrongRoute);}
        Ok(Self{doc:target.into(),protocol})
    }
    pub fn expected_title(&self)->&'static str{title(self.protocol)}
    pub fn id(&self)->&str{&self.doc}
}
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict{
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Strict;
            fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("unambiguous JSON")}
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{
                let mut m=Map::new();while let Some((k,v))=a.next_entry::<String,Strict>()?{if m.insert(k,v.0).is_some(){return Err(de::Error::custom("duplicate"));}}Ok(Strict(Value::Object(m)))
            }
            fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{
                let mut out=vec![];while let Some(v)=a.next_element::<Strict>()?{out.push(v.0);}Ok(Strict(Value::Array(out)))
            }
            fn visit_u64<E:de::Error>(self,v:u64)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_i64<E:de::Error>(self,v:i64)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_f64<E:de::Error>(self,v:f64)->std::result::Result<Strict,E>{serde_json::Number::from_f64(v).map(|n|Strict(Value::Number(n))).ok_or_else(||de::Error::custom("nonfinite"))}
            fn visit_str<E:de::Error>(self,v:&str)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_bool<E:de::Error>(self,v:bool)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_unit<E:de::Error>(self)->std::result::Result<Strict,E>{Ok(Strict(Value::Null))}
        }
        d.deserialize_any(V)
    }
}
fn parse(raw:&str,max:usize)->Result<Value>{if raw.len()>max{return Err(Error::Capacity);}serde_json::from_str::<Strict>(raw).map(|v|v.0).map_err(|_|Error::InvalidJson)}
fn ascii_string(s:&str,ascii:bool)->String{
    if !ascii{return serde_json::to_string(s).expect("strings serialize");}
    let mut out=String::from("\"");
    for c in s.chars(){match c{
        '"'=>out.push_str("\\\""),'\\'=>out.push_str("\\\\"),'\n'=>out.push_str("\\n"),'\r'=>out.push_str("\\r"),'\t'=>out.push_str("\\t"),
        '\u{8}'=>out.push_str("\\b"),'\u{c}'=>out.push_str("\\f"),
        c if (' '..='~').contains(&c)=>out.push(c),
        c=>{let mut units=[0u16;2];for u in c.encode_utf16(&mut units){out.push_str(&format!("\\u{u:04x}"));}}
    }}
    out.push('"');out
}
// Only integer/string/bool/null/arrays/maps have established Python canonical
// parity. Finite floats can be inventoried but are never treated as a verified
// fingerprint/digest without a separate cross-language numeric parity gate.
fn canonical(v:&Value,ascii:bool,spaces:bool)->Result<String>{
    let sep=if spaces{", "}else{","};let colon=if spaces{": "}else{":"};
    Ok(match v{
        Value::String(s)=>ascii_string(s,ascii),
        Value::Number(n) if n.is_f64()=>return Err(Error::UnsupportedNumeric),
        Value::Number(n)=>n.to_string(),
        Value::Bool(b)=>b.to_string(),Value::Null=>"null".into(),
        Value::Array(a)=>format!("[{}]",a.iter().map(|v|canonical(v,ascii,spaces)).collect::<Result<Vec<_>>>()?.join(sep)),
        Value::Object(m)=>{
            let mut keys=m.keys().collect::<Vec<_>>();keys.sort();
            let mut parts=vec![];for k in keys{parts.push(format!("{}{}{}",ascii_string(k,ascii),colon,canonical(&m[k],ascii,spaces)?));}
            format!("{{{}}}",parts.join(sep))
        }
    })
}
fn flat(route:&Route,doc:&Snapshot)->Result<String>{
    if doc.id!=route.doc||doc.title!=route.expected_title()||doc.revision.is_empty(){return Err(Error::WrongRoute);}
    let mut body=String::new();let mut next=1;
    for r in &doc.runs{
        if r.start!=next||r.start.checked_add(r.text.encode_utf16().count())!=Some(r.end)||body.len().saturating_add(r.text.len())>MAX_DOC{return Err(Error::InvalidStructure);}
        next=r.end;body.push_str(&r.text);
    }
    if body.is_empty()||!body.ends_with('\n'){return Err(Error::InvalidStructure);}
    Ok(body)
}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
enum Kind{Managed,ChatRequest,GemRequest,ChatResponse,GemResponse,ChatLatest,GemLatest,Query,Reply}
fn pair(k:Kind)->(&'static str,&'static str){match k{
    Kind::Managed=>(MANAGED_START,MANAGED_END),Kind::ChatRequest=>Protocol::Chatgpt.markers(),Kind::GemRequest=>Protocol::Gemini.markers(),
    Kind::ChatResponse=>(CHAT_RESP_START,CHAT_RESP_END),Kind::GemResponse=>(GEM_RESP_START,GEM_RESP_END),
    Kind::ChatLatest=>(CHAT_START,CHAT_END),Kind::GemLatest=>(GEM_START,GEM_END),Kind::Query=>(QUERY_START,QUERY_END),Kind::Reply=>(REPLY_START,REPLY_END),
}}
const KINDS:[Kind;9]=[Kind::Managed,Kind::ChatRequest,Kind::GemRequest,Kind::ChatResponse,Kind::GemResponse,Kind::ChatLatest,Kind::GemLatest,Kind::Query,Kind::Reply];
#[derive(Debug,Clone)]
struct Span{kind:Kind,start:usize,inner_start:usize,inner_end:usize,end:usize,parent:Option<Kind>}
#[derive(Debug,Clone,Eq,PartialEq)]
pub enum Support{InertCompatible,UnsupportedSchema,ForeignProvider,UnverifiedFingerprint}
/// Inventory only; never dispatch these values or infer approval. The historically
/// named python_fingerprint carries the wire fingerprint, domain-separated for RunRust.
#[derive(Debug,Clone)]
pub struct RequestInventory{pub protocol:Protocol,pub id:String,pub action:String,pub python_fingerprint:Option<String>,pub support:Support}
#[derive(Debug)]
pub struct Inspection {pub requests:Vec<RequestInventory>,pub historical_response_count:usize,pub recovery_ids:Vec<String>,pub latest_receipt_id:Option<String>,pub status_queries:Vec<Value>,pub has_latest_slot:bool}
struct Layout{body:String,spans:Vec<Span>,requests:Vec<RequestInventory>,history:usize,recovery:BTreeMap<String,Value>,latest:Option<Value>,queries:Vec<Value>,prior_replies:Option<Value>}
fn span_one(spans:&[Span],k:Kind)->Result<Option<&Span>>{
    let mut a=spans.iter().filter(|s|s.kind==k&&s.parent.is_none());let first=a.next();if a.next().is_some(){return Err(Error::InvalidStructure);}Ok(first)
}
fn interior<'a>(body:&'a str,s:&Span)->&'a str{&body[s.inner_start..s.inner_end]}
fn de_fence(raw:&str)->Result<String>{
    let raw=raw.trim();
    if raw.starts_with("```"){
        let mut lines=raw.lines();let start=lines.next().ok_or(Error::InvalidRequest)?;
        if !matches!(start,"```"|"```json"){return Err(Error::InvalidRequest);}
        let mut rest=lines.collect::<Vec<_>>();if rest.pop()!=Some("```"){return Err(Error::InvalidRequest);}
        Ok(rest.join("\n"))
    }else{Ok(raw.into())}
}
fn request(route:&Route,k:Kind,raw:&str)->Result<RequestInventory>{
    let protocol=if k==Kind::ChatRequest{Protocol::Chatgpt}else{Protocol::Gemini};
    let raw=de_fence(raw)?;
    let value=parse(&raw,32000)?;
    let mut map=value.as_object().cloned().ok_or(Error::InvalidRequest)?;
    let id=match(map.get("id"),map.get("request_id"),protocol){
        (Some(Value::String(s)),_,Protocol::Chatgpt)=>s.clone(),
        (Some(Value::String(s)),None,Protocol::Gemini)=>s.clone(),
        (None,Some(Value::String(s)),Protocol::Gemini)=>s.clone(),
        (Some(Value::String(a)),Some(Value::String(b)),Protocol::Gemini) if a==b=>a.clone(),
        _=>return Err(Error::InvalidRequest),
    };
    if !protocol::valid_id(&id){return Err(Error::InvalidRequest);}
    if protocol==Protocol::Gemini{map.insert("id".into(),json!(id));}
    let action=map.get("action").and_then(Value::as_str).unwrap_or("task").to_owned();
    let payload=Value::Object(map);
    let fp=match canonical(&payload,true,true){
        Ok(x)=>{
            let legacy=sha(&x);
            // RunRust has an explicitly separate fingerprint namespace. This
            // independent inventory computation must mirror the strict parser;
            // legacy action fingerprints remain byte-compatible.
            if action=="run_capability"{
                // Match the exact capability-request fingerprint domain without
                // accepting a claimed hash or normalizing the signed inner bytes.
                payload.get("capability_json").and_then(Value::as_str)
                    .map(|raw|sha(&format!("eclipse-owner-capability-request-v1\0{raw}")))
            }else{
                Some(if action=="run_rust"{sha(&format!("eclipse-run-rust-v1\0{legacy}"))}else if action=="run_registered"{sha(&format!("eclipse-docs-registered-selector-v1\n{}\n{legacy}",if protocol==Protocol::Chatgpt{"chatgpt"}else{"gemini"}))}else{legacy})
            }
        },
        Err(Error::UnsupportedNumeric)=>None,Err(e)=>return Err(e)};
    let compatible=extended::parse_review_transport_request(protocol,&raw).ok().is_some_and(|r|Some(r.fingerprint)==fp);
    let support=if route.protocol!=protocol{Support::ForeignProvider}else if fp.is_none(){Support::UnverifiedFingerprint}else if compatible{Support::InertCompatible}else{Support::UnsupportedSchema};
    Ok(RequestInventory{protocol,id,action,python_fingerprint:fp,support})
}
fn response(raw:&str)->Result<Value>{
    let v=parse(raw.trim(),65536)?;
    if !v.as_object().is_some_and(|m|m.get("id").and_then(Value::as_str).is_some_and(protocol::valid_id)){return Err(Error::InvalidStructure);}
    Ok(v)
}
fn queries(raw:&str)->Result<Vec<Value>>{
    let v=parse(raw.trim(),8192)?;let rows=v.as_array().ok_or(Error::InvalidStructure)?;
    if rows.len()>8{return Err(Error::Capacity);}let mut ids=BTreeSet::new();
    for q in rows{
        let m=q.as_object().ok_or(Error::InvalidStructure)?;
        let id=m.get("id").and_then(Value::as_str).filter(|s|protocol::valid_id(s)).ok_or(Error::InvalidStructure)?;
        if !ids.insert(id){return Err(Error::DuplicateId);}
        match m.get("action").and_then(Value::as_str){
            Some("queue_status") if m.len()==2=>{},
            Some("request_status") if m.len()==3&&m.get("request_id").and_then(Value::as_str).is_some_and(protocol::valid_id)=>{},
            _=>return Err(Error::InvalidStructure),
        }
    }
    Ok(rows.clone())
}
fn layout(route:&Route,doc:&Snapshot)->Result<Layout>{
    let body=flat(route,doc)?;
    let mut spans=vec![];let mut open:Vec<(Kind,usize,usize,Option<Kind>)>=vec![];
    let mut recovery=BTreeMap::new();let mut journal_bytes=0usize;let mut pos=0usize;
    for line in body.split_inclusive('\n'){
        let bare=line.strip_suffix('\n').unwrap_or(line);let token=bare.strip_suffix('\r').unwrap_or(bare);
        if let Some(raw)=token.strip_prefix(RECOVERY_PREFIX){
            if !open.is_empty()||route.protocol!=Protocol::Chatgpt{return Err(Error::InvalidStructure);}
            let v=extended::validate_receipt(raw,&route.doc).map_err(|_|Error::InvalidEvidence)?;
            let id=v["request_id"].as_str().ok_or(Error::InvalidEvidence)?.to_owned();
            journal_bytes=journal_bytes.saturating_add(raw.len());
            if journal_bytes>MAX_RECOVERY||recovery.insert(id,v).is_some(){return Err(Error::InvalidEvidence);}
        }else if let Some(kind)=KINDS.iter().copied().find(|k|pair(*k).0==token){
            let parent=open.last().map(|x|x.0);
            if parent.is_some()&&!(parent==Some(Kind::GemLatest)&&kind==Kind::GemResponse){return Err(Error::InvalidStructure);}
            open.push((kind,pos,pos+bare.len(),parent));
        }else if let Some(kind)=KINDS.iter().copied().find(|k|pair(*k).1==token){
            let (k,start,inner_start,parent)=open.pop().ok_or(Error::InvalidStructure)?;
            if k!=kind||inner_start>=pos{return Err(Error::InvalidStructure);}
            spans.push(Span{kind,start,inner_start,inner_end:pos,end:pos+line.len(),parent});
            if spans.len()>protocol::MAX_BLOCKS{return Err(Error::Capacity);}
        }else if token.starts_with("<<<ECLIPSE_")||token.starts_with("<<<END_ECLIPSE_"){
            // Unknown block syntax is not safe to edit around.
            return Err(Error::InvalidStructure);
        }
        pos+=line.len();
    }
    if !open.is_empty(){return Err(Error::InvalidStructure);}
    spans.sort_by_key(|s|s.start);
    let header=span_one(&spans,Kind::Managed)?.ok_or(Error::InvalidStructure)?;
    let header_body=interior(&body,header);
    if header.start!=0||header_body.lines().find(|s|!s.is_empty())!=Some(format!("Provider: {}",code(route.protocol)).as_str())||
       header_body.contains("<<<")||header_body.contains(">>>"){return Err(Error::WrongRoute);}
    let mut requests=vec![];let mut request_ids=BTreeSet::new();let mut history=0;
    for s in &spans{
        match s.kind{
            Kind::ChatRequest|Kind::GemRequest=>{
                let item=request(route,s.kind,interior(&body,s))?;
                if !request_ids.insert(item.id.clone()){return Err(Error::DuplicateId);}
                requests.push(item);
            }
            Kind::ChatResponse|Kind::GemResponse if s.parent.is_none()=>{response(interior(&body,s))?;history+=1;}
            _=>{},
        }
    }
    // Python polls ChatGPT requests first, then Gemini requests per document.
    requests.sort_by_key(|r|if r.protocol==Protocol::Chatgpt{0}else{1});
    let chat=span_one(&spans,Kind::ChatLatest)?;
    let gem=span_one(&spans,Kind::GemLatest)?;
    let chat_latest=if let Some(s)=chat{
        let raw=interior(&body,s).trim();
        if raw.is_empty()||raw=="{}"{None}else{let v=response(raw)?;if v.get("result").is_none(){return Err(Error::InvalidStructure);}Some(v)}
    }else{None};
    let gem_latest=if let Some(s)=gem{
        let children:Vec<_>=spans.iter().filter(|x|x.parent==Some(Kind::GemLatest)&&s.start<x.start&&x.end<=s.end).collect();
        // A freshly prepared lane has the exact heading and an empty result
        // slot. It is not a fabricated terminal receipt. Never accept other
        // empty, malformed or multiple nested response shapes.
        if children.is_empty() && interior(&body,s).trim()==GEM_HEADING {
            None
        } else {
            if children.len()!=1{return Err(Error::InvalidStructure);}
            let c=children[0];
            if body[s.inner_start..c.start].trim()!=GEM_HEADING||!body[c.end..s.inner_end].trim().is_empty(){return Err(Error::InvalidStructure);}
            Some(response(interior(&body,c))?)
        }
    }else{None};
    let (queries,prior_replies)=match(span_one(&spans,Kind::Query)?,span_one(&spans,Kind::Reply)?){
        (None,None)=>(vec![],None),
        (Some(q),Some(r)) if q.end<=r.start=>{
            let old=parse(interior(&body,r).trim(),16384)?;
            if !old.is_object(){return Err(Error::InvalidStructure);}
            (queries(interior(&body,q))?,Some(old))
        }
        _=>return Err(Error::InvalidStructure),
    };
    let latest=if route.protocol==Protocol::Chatgpt{chat_latest}else{gem_latest};
    Ok(Layout{body,spans,requests,history,recovery,latest,queries,prior_replies})
}
/// Additional marker required only by the independent native test adapter,
/// not by the original layout inspector or offline compatibility planner.
pub(crate) fn validate_native_test_marker(route:&Route,doc:&Snapshot,marker:&str)->Result<()>{
    let l=layout(route,doc)?;
    let mut pos=0usize;let mut found=vec![];
    for line in l.body.split_inclusive('\n'){
        if line.trim_end_matches(['\r','\n'])==marker{found.push((pos,pos+line.len()));}
        pos+=line.len();
    }
    if found.len()!=1{return Err(Error::WrongRoute);}
    let (a,b)=found[0];
    let header=span_one(&l.spans,Kind::Managed)?.ok_or(Error::InvalidStructure)?;
    if a<header.end||l.spans.iter().any(|s|a<s.end&&s.start<b){return Err(Error::WrongRoute);}
    Ok(())
}
pub(crate) fn snapshot_sha(route:&Route,doc:&Snapshot)->Result<String>{
    Ok(sha(&layout(route,doc)?.body))
}
pub fn inspect(route:&Route,doc:&Snapshot)->Result<Inspection>{
    let l=layout(route,doc)?;
    let kind=if route.protocol==Protocol::Chatgpt{Kind::ChatLatest}else{Kind::GemLatest};
    Ok(Inspection{has_latest_slot:span_one(&l.spans,kind)?.is_some(),latest_receipt_id:l.latest.as_ref().and_then(|v|v["id"].as_str()).map(String::from),
        requests:l.requests,historical_response_count:l.history,recovery_ids:l.recovery.keys().cloned().collect(),status_queries:l.queries})
}
/// Selection failure is inert, not an executable command or approval.
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum ObservationError{Route,InvalidLayout,LocalSelector,Missing,Foreign,Changed,Unsupported,Historical,Ambiguous,Stale,ReceiptConflict}
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum ObservationOrigin{OfflineSnapshot,NativeRead}
/// Private fields and no deserialization: proof binds only the *locally
/// reviewed* selector to an exact full revision. Arbitrary remote payloads
/// never leave the matching function.
pub struct ReviewedObservation{doc:String,provider:Protocol,revision:String,snapshot_sha:String,reviewed:extended::ExtendedRequest,origin:ObservationOrigin}
impl fmt::Debug for ReviewedObservation{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("ReviewedObservation").field("provider",&self.provider).field("origin",&self.origin).finish_non_exhaustive()
    }
}
impl ReviewedObservation{
    pub fn document_id(&self)->&str{&self.doc}
    pub fn doc_id(&self)->&str{&self.doc}
    pub fn provider(&self)->Protocol{self.provider}
    pub fn request_id(&self)->&str{&self.reviewed.id}
    pub fn fingerprint(&self)->&str{&self.reviewed.fingerprint}
    pub fn revision(&self)->&str{&self.revision}
    pub fn snapshot_sha256(&self)->&str{&self.snapshot_sha}
    pub fn reviewed_request(&self)->&extended::ExtendedRequest{&self.reviewed}
    pub fn origin(&self)->ObservationOrigin{self.origin}
    /// Merely checks exact receipt shape/binding; does not prove durable queue
    /// execution, authorize an action or perform a document write.
    #[cfg(target_os="linux")]
    pub fn bind_terminal(&self,receipt:&crate::action_dispatch::DispatchReceipt)->std::result::Result<LocalTerminal,ObservationError>{
        let route=Route{doc:self.doc.clone(),protocol:self.provider};
        bind_local_terminal(&route,&self.reviewed,receipt)
    }
}
fn exact_local(route:&Route,reviewed:&extended::ExtendedRequest)->std::result::Result<(),ObservationError>{
    if reviewed.protocol!=route.protocol{return Err(ObservationError::Foreign);}
    if reviewed.device_requirement!=extended::DeviceRequirement::Background||!protocol::valid_id(&reviewed.id)||!hex64(&reviewed.fingerprint){return Err(ObservationError::LocalSelector);}
    let reparsed=extended::parse_review_transport_request(reviewed.protocol,&reviewed.payload.to_string()).map_err(|_|ObservationError::LocalSelector)?;
    if reparsed!=*reviewed{return Err(ObservationError::LocalSelector);}
    Ok(())
}
fn observation_layout(route:&Route,doc:&Snapshot)->std::result::Result<Layout,ObservationError>{
    layout(route,doc).map_err(|e|match e{Error::WrongRoute=>ObservationError::Route,Error::DuplicateId=>ObservationError::Ambiguous,_=>ObservationError::InvalidLayout})
}
fn check_remote_request(route:&Route,l:&Layout,reviewed:&extended::ExtendedRequest,require:bool)->std::result::Result<(),ObservationError>{
    let Some(item)=l.requests.iter().find(|r|r.id==reviewed.id)else{return if require{Err(ObservationError::Missing)}else{Ok(())}};
    if item.protocol!=route.protocol{return Err(ObservationError::Foreign);}
    if item.support!=Support::InertCompatible{return Err(ObservationError::Unsupported);}
    if item.python_fingerprint.as_deref()!=Some(reviewed.fingerprint.as_str())||item.action!=reviewed.payload.get("action").and_then(Value::as_str).unwrap_or(""){return Err(ObservationError::Changed);}
    // Independently reparse the matching frame with exact schema. Compare to
    // the caller-reviewed request, not just the claimed remote hash.
    let mut matched=false;
    for span in l.spans.iter().filter(|s|matches!(s.kind,Kind::ChatRequest|Kind::GemRequest)){
        let p=if span.kind==Kind::ChatRequest{Protocol::Chatgpt}else{Protocol::Gemini};
        if p!=route.protocol{continue;}
        let raw=de_fence(interior(&l.body,span)).map_err(|_|ObservationError::InvalidLayout)?;
        if let Ok(parsed)=extended::parse_review_transport_request(p,&raw){
            if parsed.id==reviewed.id{
                if matched||parsed!=*reviewed{return Err(ObservationError::Changed);}
                matched=true;
            }
        }
    }
    if !matched{return Err(ObservationError::Unsupported);}Ok(())
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum ReceiptKind{Latest,Historical,Recovery}
fn receipt_occurrences(l:&Layout,id:&str)->std::result::Result<Vec<(Protocol,ReceiptKind,Value)>,ObservationError>{
    let mut found=vec![];
    for span in &l.spans{
        let (p,k)=match span.kind{
            Kind::ChatLatest=>(Protocol::Chatgpt,ReceiptKind::Latest),
            Kind::GemResponse=>(Protocol::Gemini,if span.parent==Some(Kind::GemLatest){ReceiptKind::Latest}else{ReceiptKind::Historical}),
            Kind::ChatResponse=>(Protocol::Chatgpt,ReceiptKind::Historical),
            _=>continue,
        };
        let raw=interior(&l.body,span).trim();
        if raw.is_empty()||raw=="{}"{continue;}
        let v=response(raw).map_err(|_|ObservationError::InvalidLayout)?;
        if v.get("id").and_then(Value::as_str)==Some(id){found.push((p,k,v));}
    }
    if let Some(v)=l.recovery.get(id){found.push((Protocol::Chatgpt,ReceiptKind::Recovery,v.clone()));}
    Ok(found)
}
/// Inventory exact pending background selectors for receipt matching. This
/// only reads one independently checked snapshot; it cannot authorize work.
/// The original per-ID selector below remains the manual review authority.
/// Build receipt and request indexes once, avoiding repeated full-document
/// parsing when the worker checks several direct-origin receipts.
#[cfg(target_os="linux")]
pub(crate) fn pending_receipt_candidates(route:&Route,doc:&Snapshot)->std::result::Result<Vec<extended::ExtendedRequest>,ObservationError>{
    pending_receipt_candidates_with_summary(route,doc).map(|(requests,_)|requests)
}
/// Aggregate syntactic observations only. Never a grant or rejection of an
/// approved request, and never contains document content or identifiers.
#[cfg(target_os="linux")]
#[derive(Debug,Clone,Copy,Default,Eq,PartialEq)]
pub(crate) struct PendingCandidateSummary{
    pub(crate) compatible:usize,pub(crate) unsupported:usize,pub(crate) foreign:usize,
    pub(crate) unverified:usize,pub(crate) inert_capabilities:usize,
}
#[cfg(target_os="linux")]
pub(crate) fn pending_receipt_candidates_with_summary(route:&Route,doc:&Snapshot)->std::result::Result<(Vec<extended::ExtendedRequest>,PendingCandidateSummary),ObservationError>{
    const MAX_PENDING:usize=128;
    let l=observation_layout(route,doc)?;
    let mut summary=PendingCandidateSummary::default();
    for item in &l.requests{
        match item.support{
            Support::InertCompatible=>{
                summary.compatible+=1;
                if item.action=="run_capability"{summary.inert_capabilities+=1;}
            }
            Support::UnsupportedSchema=>summary.unsupported+=1,
            Support::ForeignProvider=>summary.foreign+=1,
            Support::UnverifiedFingerprint=>summary.unverified+=1,
        }
    }
    let items:BTreeMap<_,_>=l.requests.iter().map(|r|(r.id.as_str(),r)).collect();
    // The same terminal frame kinds used by receipt_occurrences. Exclude
    // receipts from either provider, including recovery, before projecting a
    // pending candidate. Only the configured provider's request can enter.
    let mut terminal:BTreeSet<String>=l.recovery.keys().cloned().collect();
    for span in l.spans.iter().filter(|s|matches!(s.kind,Kind::ChatLatest|Kind::ChatResponse|Kind::GemResponse)){
        let raw=interior(&l.body,span).trim();
        if raw.is_empty()||raw=="{}"{continue}
        let v=response(raw).map_err(|_|ObservationError::InvalidLayout)?;
        let id=v.get("id").and_then(Value::as_str).ok_or(ObservationError::InvalidLayout)?;
        terminal.insert(id.to_owned());
    }
    let mut result=Vec::new();let mut seen=BTreeSet::new();
    for span in l.spans.iter().filter(|s|matches!(s.kind,Kind::ChatRequest|Kind::GemRequest)){
        let p=if span.kind==Kind::ChatRequest{Protocol::Chatgpt}else{Protocol::Gemini};
        if p!=route.protocol{continue}
        let raw=de_fence(interior(&l.body,span)).map_err(|_|ObservationError::InvalidLayout)?;
        let Ok(r)=extended::parse_review_transport_request(p,&raw)else{continue};
        if !seen.insert(r.id.clone()){return Err(ObservationError::Ambiguous)}
        let item=items.get(r.id.as_str()).ok_or(ObservationError::Missing)?;
        if item.protocol!=route.protocol||item.support!=Support::InertCompatible||terminal.contains(&r.id){continue}
        if item.python_fingerprint.as_deref()!=Some(r.fingerprint.as_str())||item.action!=r.payload.get("action").and_then(Value::as_str).unwrap_or(""){continue}
        if exact_local(route,&r).is_err()||!production_background_action(&r){continue}
        if result.len()>=MAX_PENDING{return Err(ObservationError::InvalidLayout)}
        result.push(r);
    }
    Ok((result,summary))
}
#[cfg(target_os="linux")]
fn production_background_action(r:&extended::ExtendedRequest)->bool{
    matches!(&r.action,extended::ExtendedAction::Existing(protocol::Action::ReadFile{..}|protocol::Action::ListFiles{..})|extended::ExtendedAction::Run{timeout_seconds:1..=60,..}|extended::ExtendedAction::RunRust{timeout_seconds:1..=60,..}|extended::ExtendedAction::RunRegistered{..})
}
/// Read-only selector for manual owner review. Results are untrusted proposals,
/// not approvals: exact user-selected IDs only, no terminal/history reuse.
#[cfg(target_os="linux")]
pub(crate) fn select_pending_review(route:&Route,doc:&Snapshot,ids:&[String])->std::result::Result<Vec<extended::ExtendedRequest>,ObservationError>{
    if ids.is_empty()||ids.len()>8||ids.iter().any(|id|!protocol::valid_id(id)){return Err(ObservationError::LocalSelector)}
    let unique:std::collections::BTreeSet<_>=ids.iter().collect();if unique.len()!=ids.len(){return Err(ObservationError::Ambiguous)}
    let l=observation_layout(route,doc)?;
    let mut selected=Vec::new();
    for id in ids{
        let item=l.requests.iter().find(|r|&r.id==id).ok_or(ObservationError::Missing)?;
        if item.protocol!=route.protocol{return Err(ObservationError::Foreign)}
        if item.support!=Support::InertCompatible||!receipt_occurrences(&l,id)?.is_empty(){return Err(ObservationError::Unsupported)}
        let mut exact=None;
        for span in l.spans.iter().filter(|s|matches!(s.kind,Kind::ChatRequest|Kind::GemRequest)){
            let p=if span.kind==Kind::ChatRequest{Protocol::Chatgpt}else{Protocol::Gemini};if p!=route.protocol{continue}
            let raw=de_fence(interior(&l.body,span)).map_err(|_|ObservationError::InvalidLayout)?;
            if let Ok(r)=extended::parse_review_transport_request(p,&raw){if &r.id==id{if exact.is_some(){return Err(ObservationError::Ambiguous)}exact=Some(r)}}
        }
        let r=exact.ok_or(ObservationError::Unsupported)?;exact_local(route,&r)?;check_remote_request(route,&l,&r,true)?;
        if !production_background_action(&r){return Err(ObservationError::Unsupported)}
        selected.push(r);
    }
    Ok(selected)
}
/// Called only by the independently marker-checked test gate / session.
/// No action is run and no command is selected from arbitrary document text.
pub(crate) fn observe_reviewed(route:&Route,doc:&Snapshot,reviewed:&extended::ExtendedRequest,origin:ObservationOrigin)->std::result::Result<ReviewedObservation,ObservationError>{
    exact_local(route,reviewed)?;
    let l=observation_layout(route,doc)?;
    check_remote_request(route,&l,reviewed,true)?;
    if !receipt_occurrences(&l,&reviewed.id)?.is_empty(){return Err(ObservationError::Historical);}
    Ok(ReviewedObservation{doc:route.doc.clone(),provider:route.protocol,revision:doc.revision.clone(),snapshot_sha:sha(&l.body),reviewed:reviewed.clone(),origin})
}
pub(crate) fn revalidate_reviewed(route:&Route,doc:&Snapshot,proof:&ReviewedObservation,required_origin:ObservationOrigin)->std::result::Result<(),ObservationError>{
    if proof.doc!=route.doc||proof.provider!=route.protocol||proof.origin!=required_origin{return Err(ObservationError::Route);}
    let current=observe_reviewed(route,doc,&proof.reviewed,required_origin)?;
    if current.revision!=proof.revision||current.snapshot_sha!=proof.snapshot_sha{return Err(ObservationError::Stale);}
    Ok(())
}
#[cfg(target_os="linux")]
pub(crate) fn bind_local_terminal(route:&Route,reviewed:&extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->std::result::Result<LocalTerminal,ObservationError>{
    exact_local(route,reviewed)?;
    let action=reviewed.payload.get("action").and_then(Value::as_str).ok_or(ObservationError::LocalSelector)?;
    if receipt.request_id!=reviewed.id||receipt.fingerprint!=reviewed.fingerprint||receipt.action!=action||
       !matches!(receipt.status.as_str(),"completed"|"failed"){return Err(ObservationError::ReceiptConflict);}
    // The native artifact digest and request fingerprint must be repeated
    // exactly by the dispatcher. A shell-run result or result for another
    // artifact cannot become a native execution receipt.
    let native=if let extended::ExtendedAction::RunRust{artifact_sha256,..}=&reviewed.action{
        if receipt.result.get("native_artifact_sha256").and_then(Value::as_str)!=Some(artifact_sha256.as_str())||
           receipt.result.get("fingerprint").and_then(Value::as_str)!=Some(reviewed.fingerprint.as_str())||
           receipt.result.get("display_schema").and_then(Value::as_u64)!=Some(2){
            return Err(ObservationError::ReceiptConflict);
        }
        true
    }else if let extended::ExtendedAction::RunRegistered{recipe_digest,..}=&reviewed.action{
        if receipt.result.get("recipe_digest").and_then(Value::as_str)!=Some(recipe_digest.as_str())||receipt.result.get("request_fingerprint").and_then(Value::as_str)!=Some(reviewed.fingerprint.as_str())||receipt.result.get("display_schema").and_then(Value::as_u64)!=Some(2){return Err(ObservationError::ReceiptConflict);}
        true
    }else{false};
    // Preserve the full exact native receipt as local evidence (including
    // request fingerprint, elapsed time and result); formatters may bound the
    // displayed subset, never run any input.
    let saved=serde_json::to_value(receipt).map_err(|_|ObservationError::ReceiptConflict)?;
    let terminal=LocalTerminal::from_local(route,&reviewed.id,&reviewed.fingerprint,saved).map_err(|_|ObservationError::ReceiptConflict)?;
    // Validate that a new native ChatGPT receipt can later be recovered before
    // publishing it in the replaceable latest slot. Never truncate exact proof.
    if native&&route.protocol==Protocol::Chatgpt{
        recovery_envelope(route,&terminal).map_err(|_|ObservationError::ReceiptConflict)?;
    }
    Ok(terminal)
}
#[cfg(target_os="linux")]
#[derive(Debug,Clone,Copy,Eq,PartialEq)]
pub enum ReceiptLocation{Missing,LatestVerified,RecoveryVerified,HistoricalVerified,LatestAndRecoveryVerified,LatestAndHistoricalVerified}
/// Separate terminal readback proof. NOT a new-execution observation. Exact
/// durable local receipt provenance remains the caller/global gate's job.
#[cfg(target_os="linux")]
pub struct TerminalObservation{terminal:LocalTerminal,location:ReceiptLocation,revision:String,snapshot_sha:String}
#[cfg(target_os="linux")]
impl fmt::Debug for TerminalObservation{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("TerminalObservation").field("location",&self.location).finish_non_exhaustive()
    }
}
#[cfg(target_os="linux")]
impl TerminalObservation{
    pub fn location(&self)->ReceiptLocation{self.location}
    pub fn terminal(&self)->&LocalTerminal{&self.terminal}
    pub fn revision(&self)->&str{&self.revision}
    pub fn snapshot_sha256(&self)->&str{&self.snapshot_sha}
}
#[cfg(target_os="linux")]
pub(crate) fn observe_terminal(route:&Route,doc:&Snapshot,reviewed:&extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->std::result::Result<TerminalObservation,ObservationError>{
    observe_terminal_policy(route,doc,reviewed,receipt,false)
}
#[cfg(target_os="linux")]
pub(crate) fn observe_terminal_policy(route:&Route,doc:&Snapshot,reviewed:&extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt,allow_preservation_transition:bool)->std::result::Result<TerminalObservation,ObservationError>{
    let terminal=bind_local_terminal(route,reviewed,receipt)?;
    let l=observation_layout(route,doc)?;
    // Removal after execution is allowed for exact durable receipt recovery.
    // A reused ID with changed remaining request is never accepted.
    check_remote_request(route,&l,reviewed,false)?;
    let desired=if route.protocol==Protocol::Chatgpt{chat_display(&terminal)}else{gem_display(&terminal)}.map_err(|_|ObservationError::ReceiptConflict)?;
    let mut latest=false;let mut recovery=false;let mut historic=false;
    for (p,kind,seen) in receipt_occurrences(&l,&reviewed.id)?{
        if p!=route.protocol{return Err(ObservationError::ReceiptConflict);}
        match kind{
            ReceiptKind::Latest=>{if latest||seen!=desired{return Err(ObservationError::ReceiptConflict);}latest=true;}
            ReceiptKind::Historical=>{if historic||seen!=desired{return Err(ObservationError::ReceiptConflict);}historic=true;}
            ReceiptKind::Recovery=>{
                if recovery||seen!=recovery_envelope(route,&terminal).map_err(|_|ObservationError::ReceiptConflict)?{return Err(ObservationError::ReceiptConflict);}
                recovery=true;
            }
        }
    }
    let location=match(latest,recovery,historic){
        (false,false,false)=>ReceiptLocation::Missing,
        (true,false,false)=>ReceiptLocation::LatestVerified,
        (false,true,false)=>ReceiptLocation::RecoveryVerified,
        (false,false,true)=>ReceiptLocation::HistoricalVerified,
        // The legacy recovery journal is deliberately independent of the
        // replaceable latest display; exact matching copies are recognized.
        (true,true,false)=>ReceiptLocation::LatestAndRecoveryVerified,
        (true,false,true) if allow_preservation_transition&&route.protocol==Protocol::Gemini=>ReceiptLocation::LatestAndHistoricalVerified,
        _=>return Err(ObservationError::Ambiguous),
    };
    Ok(TerminalObservation{terminal,location,revision:doc.revision.clone(),snapshot_sha:sha(&l.body)})
}
/// Explicit local terminal input for an offline plan. The constructor checks
/// shape and scope; obtaining it from a verified durable local queue remains
/// the caller's separate migration responsibility.
pub struct LocalTerminal{doc:String,protocol:Protocol,id:String,fingerprint:String,result:Value}
impl LocalTerminal{
    pub fn from_local(route:&Route,id:&str,fingerprint:&str,result:Value)->Result<Self>{
        if !protocol::valid_id(id)||!hex64(fingerprint)||!result.is_object()||
           !result.get("action").and_then(Value::as_str).is_some_and(|s|!s.is_empty()&&s.len()<=128)||
           !result.get("status").and_then(Value::as_str).is_some_and(|s|matches!(s,"completed"|"error"|"failed")){
            return Err(Error::InvalidEvidence);
        }
        if result.get("action").and_then(Value::as_str)==Some("run_rust")&&(
            result.get("fingerprint").and_then(Value::as_str)!=Some(fingerprint)||
            result.pointer("/result/fingerprint").and_then(Value::as_str)!=Some(fingerprint)||
            !result.pointer("/result/native_artifact_sha256").and_then(Value::as_str).is_some_and(hex64)||
            result.pointer("/result/display_schema").and_then(Value::as_u64)!=Some(2)){
            return Err(Error::InvalidEvidence);
        }
        // Canonical proof is intentionally restricted until numeric parity
        // for arbitrary Python floating-point receipt values is verified.
        if canonical(&result,false,false)?.len()>1024*1024{return Err(Error::Capacity);}
        Ok(Self{doc:route.doc.clone(),protocol:route.protocol,id:id.into(),fingerprint:fingerprint.into(),result})
    }
    fn check(&self,route:&Route)->Result<()>{
        if self.doc!=route.doc||self.protocol!=route.protocol||!hex64(&self.fingerprint){return Err(Error::WrongRoute);}Ok(())
    }
}
fn char_len(s:&str)->usize{s.chars().count()}
fn truncate(s:&str,first:usize,last:usize)->String{
    let chars:Vec<_>=s.chars().collect();
    format!("{}\n... [truncated] ...\n{}",chars[..first].iter().collect::<String>(),chars[chars.len()-last..].iter().collect::<String>())
}
fn chat_display(receipt:&LocalTerminal)->Result<Value>{
    if receipt.result.get("action").and_then(Value::as_str)==Some("run_registered"){
        let r=receipt.result.get("result").ok_or(Error::InvalidEvidence)?;
        let digest=r.get("recipe_digest").and_then(Value::as_str).filter(|d|hex64(d)).ok_or(Error::InvalidEvidence)?;
        let stdout=r.get("stdout").and_then(Value::as_str).unwrap_or("");
        let stderr=r.get("stderr").and_then(Value::as_str).unwrap_or("");
        for cap in [120usize,60,20,0]{
            let clipped=stdout.chars().count()>cap||stderr.chars().count()>cap||r.get("truncated").and_then(Value::as_bool)==Some(true);
            let compact=json!({"status":receipt.result["status"],"action":"run_registered","fingerprint":receipt.fingerprint,
            "elapsed_ms":receipt.result["elapsed_ms"],"result":{"recipe_digest":digest,"exit_code":r["exit_code"],
            "stdout":stdout.chars().take(cap).collect::<String>(),"stderr":stderr.chars().take(cap).collect::<String>(),"truncated":clipped}});
            if char_len(&canonical(&compact,false,true)?)<=650{return Ok(json!({"id":receipt.id,"result":compact}))}
        }
        return Err(Error::Capacity)
    }
    // Native receipts retain exact identity and artifact digest even when
    // output needs clipping; existing shell-run projections are untouched.
    if receipt.result.get("action").and_then(Value::as_str)==Some("run_rust"){
        let r=receipt.result.get("result").ok_or(Error::InvalidEvidence)?;
        let stdout=r.get("stdout").and_then(Value::as_str).unwrap_or("");
        let stderr=r.get("stderr").and_then(Value::as_str).unwrap_or("");
        let digest=r.get("native_artifact_sha256").and_then(Value::as_str).filter(|s|hex64(s)).ok_or(Error::InvalidEvidence)?;
        for cap in [120usize,60,20,0]{
            let clipped=stdout.chars().count()>cap||stderr.chars().count()>cap||
                r.get("truncated").and_then(Value::as_bool)==Some(true)||r.get("output_truncated").and_then(Value::as_bool)==Some(true);
            let compact=json!({"status":receipt.result["status"],"action":"run_rust","fingerprint":receipt.fingerprint,
                "elapsed_ms":receipt.result["elapsed_ms"],"result":{"native_artifact_sha256":digest,
                "exit_code":r["exit_code"],"stdout":stdout.chars().take(cap).collect::<String>(),
                "stderr":stderr.chars().take(cap).collect::<String>(),"truncated":clipped,
                "output_redacted":r.get("redacted").and_then(Value::as_bool)==Some(true)||r.get("output_redacted").and_then(Value::as_bool)==Some(true)}});
            if char_len(&canonical(&compact,false,true)?)<=650{return Ok(json!({"id":receipt.id,"result":compact}))}
        }
        return Err(Error::Capacity);
    }
    // New terminal records explicitly opt into a compact output projection.
    // Historical confirmed receipt projections must remain byte-compatible.
    if receipt.result.pointer("/result/display_schema").and_then(Value::as_u64)==Some(2)&&receipt.result.get("action").and_then(Value::as_str)==Some("run"){
        let r=receipt.result.get("result").ok_or(Error::InvalidEvidence)?;
        let stdout=r.get("stdout").and_then(Value::as_str).unwrap_or("");
        let stderr=r.get("stderr").and_then(Value::as_str).unwrap_or("");
        for cap in [220usize,120,60,20,0]{
            let clipped=stdout.chars().count()>cap||stderr.chars().count()>cap||r.get("output_truncated").and_then(Value::as_bool)==Some(true);
            let compact=json!({"status":receipt.result["status"],"action":"run","elapsed_ms":receipt.result["elapsed_ms"],
                "result":{"exit_code":r["exit_code"],"stdout":stdout.chars().take(cap).collect::<String>(), "stderr":stderr.chars().take(cap).collect::<String>(),
                    "truncated":clipped,"output_redacted":r.get("output_redacted").and_then(Value::as_bool).unwrap_or(false)}});
            if char_len(&canonical(&compact,false,true)?)<=650{return Ok(json!({"id":receipt.id,"result":compact}))}
        }
        return Err(Error::Capacity);
    }
    let mut bounded=receipt.result.clone();
    if char_len(&canonical(&bounded,false,true)?)>650{
        if let Some(sub)=bounded.get_mut("result").and_then(Value::as_object_mut){
            for key in ["output","content"]{
                if let Some(s)=sub.get(key).and_then(Value::as_str){
                    if char_len(s)>250{let short=truncate(s,120,100);sub.insert(key.into(),json!(short));sub.insert("truncated".into(),json!(true));}
                }
            }
            if let Some(a)=sub.get("entries").and_then(Value::as_array){
                if a.len()>5{let n=a.len();let sample=a[..5].to_vec();sub.insert("total_entries".into(),json!(n));sub.insert("sample_entries".into(),json!(sample));sub.remove("entries");sub.insert("truncated".into(),json!(true));}
            }
        }
        if char_len(&canonical(&bounded,false,true)?)>650{
            bounded=json!({"status":bounded.get("status").and_then(Value::as_str).unwrap_or("completed"),
                "action":bounded.get("action").and_then(Value::as_str).unwrap_or("unknown"),"truncated":true,
                "note":"Output bounded to protect Google Doc capacity; raw output saved locally",
                "full_output_file":bounded.pointer("/result/full_output_file")});
        }
        if char_len(&canonical(&bounded,false,true)?)>650{return Err(Error::Capacity);}
    }
    Ok(json!({"id":receipt.id,"result":bounded}))
}
fn gem_display(receipt:&LocalTerminal)->Result<Value>{
    let res=&receipt.result;
    let status=res.get("status").and_then(Value::as_str).ok_or(Error::InvalidEvidence)?;
    let action=res.get("action").and_then(Value::as_str).ok_or(Error::InvalidEvidence)?;
    let mut display=json!({"id":receipt.id,"status":status,"action":action});
    if action=="run_rust"||action=="run_registered"{display["fingerprint"]=json!(receipt.fingerprint);}
    let raw=res.get("result").cloned().or_else(||if status!="error"{Some(res.clone())}else{None});
    if let Some(mut raw)=raw{
        if let Some(m)=raw.as_object_mut(){
            if m.contains_key("content"){m.remove("raw_content");m.remove("lines");}
            if m.get("truncated").and_then(Value::as_bool)==Some(true){m.insert("partial_delivery".into(),json!(true));display["partial_delivery"]=json!(true);}
        }
        display["result"]=raw;
    }
    if let Some(error)=res.get("error"){display["error"]=error.clone();}
    let size=|v:&Value|->Result<usize>{Ok(char_len(&serde_json::to_string_pretty(v).map_err(|_|Error::InvalidJson)?)+GEM_RESP_START.len()+GEM_RESP_END.len()+2)};
    if size(&display)?>32768{
        // Preserve status/action/identity, indicate partial display; exact
        // legacy long-content truncation parity remains a separate test gate.
        display=json!({"id":receipt.id,"status":status,"action":action,"truncated":true,"partial_delivery":true,
            "result":{"truncated":true,"partial_delivery":true,"summary":"Response payload bounded to limit","content":""}});
        if action=="run_rust"{
            display["fingerprint"]=json!(receipt.fingerprint);
            display["result"]["native_artifact_sha256"]=res.pointer("/result/native_artifact_sha256").cloned().ok_or(Error::InvalidEvidence)?;
        }
    }
    if size(&display)?>32768{return Err(Error::Capacity);}
    Ok(display)
}
/// Offline mutation plan only, private fields prevent accidentally wiring this
/// into current staging Transport. Mock CAS operates on memory snapshots.
pub struct Plan{patch:Patch,before:String,after:String,doc:String,protocol:Protocol}
impl fmt::Debug for Plan{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.debug_struct("LegacyDocPatchPlan").field("start",&self.patch.start).field("end",&self.patch.end)
            .field("insert_bytes",&self.patch.insert.len()).finish_non_exhaustive()
    }
}
impl Plan{
    pub fn bounds(&self)->(usize,usize){(self.patch.start,self.patch.end)}
    pub fn required_revision(&self)->&str{&self.patch.required_revision}
    /// Crate-private typed test adapter handoff. Exact full snapshot and
    /// revision must still agree; no caller-supplied generic Patch.
    pub(crate) fn checked_patch(&self,route:&Route,doc:&Snapshot)->Result<&Patch>{
        if route.doc!=self.doc||route.protocol!=self.protocol{return Err(Error::WrongRoute);}
        if doc.revision!=self.patch.required_revision||layout(route,doc)?.body!=self.before{return Err(Error::Conflict);}
        Ok(&self.patch)
    }
    pub(crate) fn after_sha(&self)->String{sha(&self.after)}
    pub(crate) fn intent_sha(&self)->String{
        sha(&format!("{}:{}:{}:{}",sha(&self.doc),sha(&self.patch.required_revision),sha(&self.before),self.after_sha()))
    }
    /// Rehearse one revision-guarded edit against an independent mock snapshot.
    /// No network, no Transport implementation, no real write.
    pub fn mock_compare_apply(&self,route:&Route,doc:&Snapshot,next_rev:&str)->Result<Snapshot>{
        if route.doc!=self.doc||route.protocol!=self.protocol{return Err(Error::WrongRoute);}
        if doc.revision!=self.patch.required_revision||flat(route,doc)?!=self.before{return Err(Error::Conflict);}
        if next_rev.is_empty()||next_rev==doc.revision{return Err(Error::Conflict);}
        let mut utf:Vec<u16>=self.before.encode_utf16().collect();
        if self.patch.start<1||self.patch.end<self.patch.start||self.patch.end-1>utf.len(){return Err(Error::InvalidStructure);}
        utf.splice(self.patch.start-1..self.patch.end-1,self.patch.insert.encode_utf16());
        let after=String::from_utf16(&utf).map_err(|_|Error::InvalidStructure)?;
        if after!=self.after{return Err(Error::Uncertain);}
        Ok(Snapshot{id:doc.id.clone(),title:doc.title.clone(),revision:next_rev.into(),runs:vec![TextRun{start:1,end:1+utf.len(),text:after}]})
    }
    /// Exact mock readback; unknown acknowledgement is never treated as proof.
    /// Layout is parsed again and all unmodified history must remain identical.
    pub fn verify_readback(&self,route:&Route,doc:&Snapshot)->Result<()>{
        if route.doc!=self.doc||route.protocol!=self.protocol||doc.revision==self.patch.required_revision{return Err(Error::Uncertain);}
        let l=layout(route,doc)?;
        if l.body!=self.after{return Err(Error::Uncertain);}
        Ok(())
    }
}
fn plan(route:&Route,doc:&Snapshot,l:&Layout,a:usize,b:usize,replacement:String)->Result<Plan>{
    if a>b||b>l.body.len()||!l.body.is_char_boundary(a)||!l.body.is_char_boundary(b)||l.body.len()-b+a+replacement.len()>MAX_DOC{return Err(Error::Capacity);}
    let after=format!("{}{}{}",&l.body[..a],replacement,&l.body[b..]);
    if !after.ends_with('\n'){return Err(Error::InvalidStructure);}
    Ok(Plan{patch:Patch{required_revision:doc.revision.clone(),start:1+l.body[..a].encode_utf16().count(),end:1+l.body[..b].encode_utf16().count(),insert:replacement},
        before:l.body.clone(),after,doc:route.doc.clone(),protocol:route.protocol})
}
#[cfg(target_os="linux")]
pub(crate) fn local_display(route:&Route,terminal:&LocalTerminal)->Result<Value>{
    terminal.check(route)?;
    if route.protocol==Protocol::Chatgpt{chat_display(terminal)}else{gem_display(terminal)}
}
/// Controlled rolling preservation: append the exact previously displayed
/// Gemini receipt as a legacy historical response. No original frame deleted.
/// An exact duplicate is recognized only for the caller's durable transition.
#[cfg(target_os="linux")]
pub(crate) fn plan_preserve_gemini_history(route:&Route,doc:&Snapshot,reviewed:&extended::ExtendedRequest,receipt:&crate::action_dispatch::DispatchReceipt)->Result<Option<Plan>>{
    if route.protocol!=Protocol::Gemini{return Err(Error::WrongRoute);}
    let terminal=observe_terminal_policy(route,doc,reviewed,receipt,true).map_err(|_|Error::InvalidEvidence)?;
    match terminal.location(){
        ReceiptLocation::LatestAndHistoricalVerified|ReceiptLocation::HistoricalVerified=>return Ok(None),
        ReceiptLocation::LatestVerified=>{},
        _=>return Err(Error::InvalidEvidence),
    }
    let l=layout(route,doc)?;
    let desired=local_display(route,terminal.terminal())?;
    let body=serde_json::to_string_pretty(&desired).map_err(|_|Error::InvalidJson)?;
    if body.len()+GEM_RESP_START.len()+GEM_RESP_END.len()+2>128*1024{return Err(Error::Capacity);}
    let end=l.body.len()-1;
    plan(route,doc,&l,end,end,format!("\n{GEM_RESP_START}\n{body}\n{GEM_RESP_END}\n")).map(Some)
}
/// Existing managed latest slot only. Any old nonempty body must agree exactly
/// with supplied local previous-display evidence before replacement. Historical
/// request/recovery/legacy response blocks and managed header remain unchanged.
pub fn plan_latest(route:&Route,doc:&Snapshot,receipt:&LocalTerminal,previous_display:Option<&Value>)->Result<Option<Plan>>{
    receipt.check(route)?;
    let l=layout(route,doc)?;
    let kind=if route.protocol==Protocol::Chatgpt{Kind::ChatLatest}else{Kind::GemLatest};
    let s=span_one(&l.spans,kind)?.ok_or(Error::MissingSlot)?;
    let desired=if route.protocol==Protocol::Chatgpt{chat_display(receipt)?}else{gem_display(receipt)?};
    // Current display is not a trustworthy previous receipt by itself.
    if l.latest.as_ref()!=previous_display{return Err(Error::InvalidEvidence);}
    if l.latest.as_ref()==Some(&desired){return Ok(None);}
    if l.latest.as_ref().and_then(|v|v.get("id")).and_then(Value::as_str)==Some(receipt.id.as_str()){return Err(Error::InvalidEvidence);}
    let serialized=serde_json::to_string_pretty(&desired).map_err(|_|Error::InvalidJson)?;
    let replacement=if route.protocol==Protocol::Chatgpt{format!("\n{serialized}\n")}else{
        format!("\n{GEM_HEADING}\n{GEM_RESP_START}\n{serialized}\n{GEM_RESP_END}\n")
    };
    plan(route,doc,&l,s.inner_start,s.inner_end,replacement).map(Some)
}
/// Full local legacy recovery evidence (distinct from bounded latest display).
/// This preserves the existing public Python recovery V1 envelope exactly.
pub fn recovery_envelope(route:&Route,receipt:&LocalTerminal)->Result<Value>{
    receipt.check(route)?;
    if route.protocol!=Protocol::Chatgpt||receipt.result.get("result").is_none(){return Err(Error::InvalidEvidence);}
    let v=json!({"version":1,"request_id":receipt.id,"doc_id":receipt.doc,"result":receipt.result,"result_sha256":sha(&canonical(&receipt.result,false,false)?)});
    let encoded=canonical(&v,false,false)?;
    if encoded.len()>16384{return Err(Error::Capacity);}
    extended::validate_receipt(&encoded,&route.doc).map_err(|_|Error::InvalidEvidence)?;
    Ok(v)
}
/// Append one exact recovery line at the existing document end, never replace
/// the latest diagnostic or historical frames. All prior lines must be matched
/// with independently supplied local evidence before planning an append.
pub fn plan_recovery(route:&Route,doc:&Snapshot,receipt:&LocalTerminal,known_local:&[Value])->Result<Option<Plan>>{
    let expected=recovery_envelope(route,receipt)?;
    let l=layout(route,doc)?;
    let mut known=BTreeMap::new();
    for v in known_local{
        let wire=canonical(v,false,false)?;
        extended::validate_receipt(&wire,&route.doc).map_err(|_|Error::InvalidEvidence)?;
        let id=v.get("request_id").and_then(Value::as_str).ok_or(Error::InvalidEvidence)?;
        if known.insert(id,v).is_some(){return Err(Error::DuplicateId);}
    }
    for (id,remote) in &l.recovery{
        if id==&receipt.id{
            if remote!=&expected{return Err(Error::InvalidEvidence);}
        }else if known.get(id.as_str())!=Some(&remote){return Err(Error::InvalidEvidence);}
    }
    if let Some(remote)=l.recovery.get(&receipt.id){
        return if remote==&expected{Ok(None)}else{Err(Error::InvalidEvidence)};
    }
    let wire=canonical(&expected,false,false)?;
    let total=l.recovery.values().map(|v|canonical(v,false,false).map(|s|s.len())).collect::<Result<Vec<_>>>()?.into_iter().sum::<usize>();
    if total.saturating_add(wire.len()).saturating_add(l.recovery.len()+3)>MAX_RECOVERY{return Err(Error::Capacity);}
    let end=l.body.len()-1; // preserve the final paragraph newline
    plan(route,doc,&l,end,end,format!("\n{RECOVERY_PREFIX}{wire}\n")).map(Some)
}
#[derive(Debug,Clone,Default)]
pub struct QueueCounts{pub queued:u64,pub running:u64,pub completed:u64,pub failed:u64,pub declined:u64,pub interrupted:u64,pub waiting_auth:u64}
pub struct RequestStatus{pub id:String,pub doc_id:String,pub state:String,pub enqueued_at:Option<u64>,pub started_at:Option<u64>,pub completed_at:Option<u64>,pub doc_synced:bool}
/// Legacy status request/reply format. Exact local queue scope is caller
/// supplied; a request status from another document is always NOT_FOUND.
/// Existing unchanged query batches follow the Python no-write behavior.
pub fn plan_status(route:&Route,doc:&Snapshot,counts:&QueueCounts,rows:&[RequestStatus],observed_at:u64)->Result<Option<Plan>>{
    let l=layout(route,doc)?;
    let Some(old)=l.prior_replies.as_ref()else{return Ok(None)};
    let r=span_one(&l.spans,Kind::Reply)?.ok_or(Error::InvalidStructure)?;
    if old.get("queries")==Some(&json!(l.queries)){return Ok(None);}
    let mut seen=BTreeSet::new();
    for row in rows{
        if !protocol::valid_id(&row.id)||!valid_doc(&row.doc_id)||!seen.insert((&row.doc_id,&row.id))||
           !matches!(row.state.as_str(),"QUEUED"|"RUNNING"|"COMPLETED"|"FAILED"|"DECLINED"|"INTERRUPTED"|"WAITING_AUTH"|"WAITING_AUTHENTICATION"){return Err(Error::InvalidEvidence);}
    }
    let mut replies=vec![];
    for q in &l.queries{
        let id=&q["id"];let action=&q["action"];
        let mut reply=json!({"id":id,"action":action,"observed_at":observed_at});
        if action=="queue_status"{
            reply["scope"]=json!("shared_queue");
            reply["counts"]=json!({"queued":counts.queued,"running":counts.running,"completed":counts.completed,"failed":counts.failed,"declined":counts.declined,"interrupted":counts.interrupted,"waiting_auth":counts.waiting_auth});
        }else{
            let rid=q["request_id"].as_str().ok_or(Error::InvalidStructure)?;
            reply["request_id"]=json!(rid);
            if let Some(row)=rows.iter().find(|r|r.id==rid&&r.doc_id==route.doc){
                reply["status"]=json!(row.state);reply["doc_synced"]=json!(row.doc_synced);
                for (key,time) in [("enqueued_at",row.enqueued_at),("started_at",row.started_at),("completed_at",row.completed_at)]{if let Some(t)=time{reply[key]=json!(t);}}
            }else{reply["status"]=json!("NOT_FOUND");}
        }
        replies.push(reply);
    }
    let replacement=format!("\n{}\n",canonical(&json!({"queries":l.queries,"replies":replies}),true,false)?);
    if replacement.len()>16384{return Err(Error::Capacity);}
    plan(route,doc,&l,r.inner_start,r.inner_end,replacement).map(Some)
}
#[cfg(test)]
mod tests{
    use super::*;
    const CHAT:&str="synthetic-chatgpt-document-001";
    const GEM:&str="synthetic-gemini-document-002";
    const RID:&str="normal-001";
    fn route(p:Protocol)->Route{Route::new(Some(CHAT),Some(GEM),if p==Protocol::Chatgpt{CHAT}else{GEM},p).unwrap()}
    fn header(r:&Route)->String{format!("{MANAGED_START}\nProvider: {}\nOperator-validated checkout: {}\nPreserve reference 😀\n{MANAGED_END}\n",code(r.protocol),"a".repeat(40))}
    fn req(p:Protocol,value:Value)->String{let(a,b)=p.markers();format!("{a}\n{}\n{b}\n",value)}
    fn frame(p:Protocol,id:&str)->String{let(a,b)=if p==Protocol::Chatgpt{(CHAT_RESP_START,CHAT_RESP_END)}else{(GEM_RESP_START,GEM_RESP_END)};
        format!("{a}\n{}\n{b}\n",json!({"id":id,"result":{"status":"completed"}}))}
    fn fake(r:&Route,body:String,rev:&str)->Snapshot{
        Snapshot{id:r.doc.clone(),title:r.expected_title().into(),revision:rev.into(),
            runs:vec![TextRun{start:1,end:1+body.encode_utf16().count(),text:body}]}
    }
    fn base(r:&Route)->String{
        let latest=if r.protocol==Protocol::Chatgpt{
            format!("{CHAT_START}\n{{}}\n{CHAT_END}\n")
        }else{
            format!("{GEM_START}\n{GEM_HEADING}\n{}{GEM_END}\n",frame(Protocol::Gemini,"previous-001"))
        };
        format!("{}{}{}previous historical note\n{QUERY_START}\n[]\n{QUERY_END}\n{REPLY_START}\n{{}}\n{REPLY_END}\n",
            header(r),latest,frame(r.protocol,"historic-001"))
    }
    fn terminal(r:&Route,id:&str)->LocalTerminal{
        LocalTerminal::from_local(r,id,&"b".repeat(64),json!({"action":"read_file","result":{"content":"é 😀"},"status":"completed"})).unwrap()
    }
    #[test] fn v1_real_style_ids_fingerprints_and_foreign_provider_inert(){
        let r=route(Protocol::Chatgpt);
        let body=format!("{}{}{}{}{}",base(&r),
            req(Protocol::Chatgpt,json!({"id":"normal-001","action":"read_file","path":"demo/ñ-📁.txt","line_count":10})),
            req(Protocol::Gemini,json!({"request_id":"gemini-001","action":"list_files","path":"demo"})),
            req(Protocol::Chatgpt,json!({"id":"old-task-01","action":"task","nested":{"n":-2,"b":true,"x":[null,"é"]}})),
            req(Protocol::Chatgpt,json!({"id":"float-001","action":"task","x":1.5})));
        let d=fake(&r,body,"r1");
        let out=inspect(&r,&d).unwrap();
        assert_eq!(out.requests.len(),4);
        assert_eq!(out.requests[0].python_fingerprint.as_deref(),Some("95421e9bbb29bcfc895d345224dd628f34782c9bbe9f07e545e58f3bed9c1138"));
        assert_eq!(out.requests[0].support,Support::InertCompatible);
        assert_eq!(out.requests[1].python_fingerprint.as_deref(),Some("4aa18bbc08b2a0d9b5a53061f5a853f76dc0bab147c064493906219fa9f028e7"));
        assert_eq!(out.requests[1].support,Support::UnsupportedSchema);
        assert_eq!(out.requests[2].support,Support::UnverifiedFingerprint);
        assert_eq!(out.requests[3].python_fingerprint.as_deref(),Some("0d94aec64ba2b72502a96680ecee1cfc3e706cefaca4b9374335a058a0e32451"));
        assert_eq!(out.requests[3].support,Support::ForeignProvider);
        assert_eq!(out.historical_response_count,1);
    }
    #[test] fn capability_fingerprint_is_exact_but_docs_selection_remains_inert(){
        for p in [Protocol::Chatgpt,Protocol::Gemini]{
            let r=route(p);
            let provider=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
            let id="auto-capability-fixture-01";
            let inner=json!({"schema_version":1,"id":id,"provider":provider}).to_string();
            let row=json!({"id":id,"action":"run_capability","capability_json":inner,"device_requirement":"background"});
            let expected=extended::parse_review_transport_request(p,&row.to_string()).unwrap();
            let d=fake(&r,format!("{}{}",base(&r),req(p,row.clone())),"r-cap");
            let out=inspect(&r,&d).unwrap();
            assert_eq!(out.requests[0].support,Support::InertCompatible);
            assert_eq!(out.requests[0].python_fingerprint.as_deref(),Some(expected.fingerprint.as_str()));
            assert_eq!(expected.fingerprint,sha(&format!("eclipse-owner-capability-request-v1\0{}",row["capability_json"].as_str().unwrap())));
            let(mut changed,changed_inner)=(row.clone(),format!(" {}",row["capability_json"].as_str().unwrap()));
            changed["capability_json"]=json!(changed_inner);
            let d2=fake(&r,format!("{}{}",base(&r),req(p,changed)),"r-cap2");
            assert_ne!(inspect(&r,&d2).unwrap().requests[0].python_fingerprint,out.requests[0].python_fingerprint);
            #[cfg(target_os="linux")]
            {
                let (pending,summary)=pending_receipt_candidates_with_summary(&r,&d).unwrap();
                assert!(pending.is_empty());
                assert_eq!(summary.inert_capabilities,1);
                assert!(matches!(select_pending_review(&r,&d,&[id.to_owned()]),Err(ObservationError::Unsupported)));
            }
            let mut invalid=row;
            invalid["capability_json"]=Value::String(json!({"schema_version":1,"id":"different-id","provider":provider}).to_string());
            let d3=fake(&r,format!("{}{}",base(&r),req(p,invalid)),"r-cap3");
            assert_eq!(inspect(&r,&d3).unwrap().requests[0].support,Support::UnsupportedSchema);
        }
    }
    #[test] fn route_title_identity_and_managed_header_required(){
        assert!(matches!(Route::new(Some(CHAT),Some(CHAT),CHAT,Protocol::Chatgpt),Err(Error::WrongRoute)));
        let r=route(Protocol::Chatgpt);let mut d=fake(&r,base(&r),"r1");d.title="wrong".into();
        assert_eq!(inspect(&r,&d).unwrap_err(),Error::WrongRoute);
        let d=fake(&r,base(&r).replace("Provider: chatgpt","Provider: gemini"),"r1");
        assert_eq!(inspect(&r,&d).unwrap_err(),Error::WrongRoute);
    }
    #[test] fn duplicate_key_nested_request_and_cross_provider_id_hold(){
        let r=route(Protocol::Chatgpt);let (a,b)=Protocol::Chatgpt.markers();
        let d=fake(&r,format!("{}{a}\n{{\"id\":\"duplicate01\",\"action\":\"task\",\"x\":{{\"n\":1,\"n\":2}}}}\n{b}\n",base(&r)),"r1");
        assert_eq!(inspect(&r,&d).unwrap_err(),Error::InvalidJson);
        let frame=json!({"id":"duplicate01","action":"read_file","path":"a"});
        let d=fake(&r,format!("{}{}{}",base(&r),req(Protocol::Chatgpt,frame.clone()),req(Protocol::Gemini,frame)),"r1");
        assert_eq!(inspect(&r,&d).unwrap_err(),Error::DuplicateId);
    }
    #[test] fn malformed_nested_slot_and_wrong_utf16_refused(){
        let r=route(Protocol::Chatgpt);let (a,b)=Protocol::Chatgpt.markers();
        let body=base(&r).replace(CHAT_START,&format!("{a}\n{CHAT_START}")).replace(CHAT_END,&format!("{CHAT_END}\n{b}"));
        let d=fake(&r,body,"r1");assert_eq!(inspect(&r,&d).unwrap_err(),Error::InvalidStructure);
        let mut d=fake(&r,base(&r),"r1");d.runs[0].end-=1;
        assert_eq!(inspect(&r,&d).unwrap_err(),Error::InvalidStructure);
    }
    #[test] fn mock_chat_latest_revision_cas_and_history_preservation(){
        let r=route(Protocol::Chatgpt);let d=fake(&r,base(&r),"r1");let receipt=terminal(&r,RID);
        let plan=plan_latest(&r,&d,&receipt,None).unwrap().unwrap();
        assert_eq!(plan.required_revision(),"r1");
        let body=&d.runs[0].text;
        let prefix=body.find(CHAT_START).unwrap()+CHAT_START.len();
        assert_eq!(plan.bounds().0,1+body[..prefix].encode_utf16().count());
        let mut stale=d.clone();stale.revision="r2".into();
        assert_eq!(plan.mock_compare_apply(&r,&stale,"r3").unwrap_err(),Error::Conflict);
        let changed=plan.mock_compare_apply(&r,&d,"r2").unwrap();
        plan.verify_readback(&r,&changed).unwrap();
        assert!(changed.runs[0].text.contains("previous historical note"));
        assert_eq!(inspect(&r,&changed).unwrap().latest_receipt_id.as_deref(),Some(RID));
        assert!(matches!(plan_latest(&r,&changed,&receipt,None),Err(Error::InvalidEvidence)));
        let display=chat_display(&receipt).unwrap();
        assert!(plan_latest(&r,&changed,&receipt,Some(&display)).unwrap().is_none());
    }
    #[test] fn gemini_latest_matches_prior_local_display_and_preserves_nested_frame(){
        let r=route(Protocol::Gemini);let d=fake(&r,base(&r),"r1");let receipt=terminal(&r,"gemini-001");
        assert!(matches!(plan_latest(&r,&d,&receipt,None),Err(Error::InvalidEvidence)));
        let old=json!({"id":"previous-001","result":{"status":"completed"}});
        let p=plan_latest(&r,&d,&receipt,Some(&old)).unwrap().unwrap();
        let changed=p.mock_compare_apply(&r,&d,"r2").unwrap();p.verify_readback(&r,&changed).unwrap();
        let out=inspect(&r,&changed).unwrap();
        assert_eq!(out.latest_receipt_id.as_deref(),Some("gemini-001"));assert_eq!(out.historical_response_count,1);
        assert!(changed.runs[0].text.contains(GEM_HEADING));
    }
    #[test] fn clean_gemini_latest_empty_no_fabricated_receipt_and_first_real_result(){
        let r=route(Protocol::Gemini);
        let body=format!("{}{GEM_START}\n{GEM_HEADING}\n{GEM_END}\n{QUERY_START}\n[]\n{QUERY_END}\n{REPLY_START}\n{{}}\n{REPLY_END}\n",header(&r));
        let d=fake(&r,body.clone(),"r1");
        let i=inspect(&r,&d).unwrap();
        assert!(i.has_latest_slot && i.latest_receipt_id.is_none());
        assert!(i.requests.is_empty()&&i.historical_response_count==0);
        let receipt=terminal(&r,"gemini-first-001");
        let p=plan_latest(&r,&d,&receipt,None).unwrap().unwrap();
        let after=p.mock_compare_apply(&r,&d,"r2").unwrap();
        p.verify_readback(&r,&after).unwrap();
        assert_eq!(inspect(&r,&after).unwrap().latest_receipt_id.as_deref(),Some("gemini-first-001"));
        let bad=fake(&r,body.replace(GEM_HEADING,"Unknown status"),"r1");
        assert!(matches!(inspect(&r,&bad),Err(Error::InvalidStructure)));
        let bad=fake(&r,body.replace(GEM_HEADING,&format!("{GEM_HEADING}\nUnverified receipt")),"r1");
        assert!(matches!(inspect(&r,&bad),Err(Error::InvalidStructure)));
    }
    #[test] fn missing_latest_slot_never_bootstraps_implicitly(){
        let r=route(Protocol::Chatgpt);
        let body=base(&r).replace(&format!("{CHAT_START}\n{{}}\n{CHAT_END}\n"),"");
        let d=fake(&r,body,"r1");
        assert!(!inspect(&r,&d).unwrap().has_latest_slot);
        assert!(matches!(plan_latest(&r,&d,&terminal(&r,RID),None),Err(Error::MissingSlot)));
    }
    #[test] fn recovery_envelope_exact_python_hash_and_unknown_legacy_receipt_hold(){
        let r=route(Protocol::Chatgpt);let d=fake(&r,base(&r),"r1");let receipt=terminal(&r,RID);
        let expected=recovery_envelope(&r,&receipt).unwrap();
        assert_eq!(expected["result_sha256"],"0c60a1b9ad6239dd6f23bf390a5074295629b3277f0d9640fcecf269028abd18");
        let p=plan_recovery(&r,&d,&receipt,&[]).unwrap().unwrap();
        let changed=p.mock_compare_apply(&r,&d,"r2").unwrap();p.verify_readback(&r,&changed).unwrap();
        assert_eq!(inspect(&r,&changed).unwrap().recovery_ids,vec![RID]);
        assert!(plan_recovery(&r,&changed,&receipt,&[]).unwrap().is_none());
        let new=terminal(&r,"normal-002");
        assert!(matches!(plan_recovery(&r,&changed,&new,&[]),Err(Error::InvalidEvidence)));
        let p=plan_recovery(&r,&changed,&new,&[expected]).unwrap().unwrap();
        let after=p.mock_compare_apply(&r,&changed,"r3").unwrap();
        assert_eq!(inspect(&r,&after).unwrap().recovery_ids,vec!["normal-001","normal-002"]);
    }
    #[test] fn legacy_status_panel_scopes_request_and_preserves_old_queries(){
        let r=route(Protocol::Chatgpt);
        let q=json!([{"id":"query-001","action":"request_status","request_id":RID},{"id":"query-002","action":"queue_status"}]);
        let body=base(&r).replace("\n[]\n",&format!("\n{q}\n"));
        let d=fake(&r,body,"r1");
        let row=RequestStatus{id:RID.into(),doc_id:GEM.into(),state:"COMPLETED".into(),enqueued_at:None,started_at:None,completed_at:Some(123),doc_synced:true};
        let p=plan_status(&r,&d,&QueueCounts::default(),&[row],42).unwrap().unwrap();
        let changed=p.mock_compare_apply(&r,&d,"r2").unwrap();p.verify_readback(&r,&changed).unwrap();
        assert!(changed.runs[0].text.contains("NOT_FOUND"));assert!(!changed.runs[0].text.contains("completed_at"));
        assert!(plan_status(&r,&changed,&QueueCounts::default(),&[],43).unwrap().is_none());
    }
    #[test] fn readback_uncertain_if_any_history_changed(){
        let r=route(Protocol::Chatgpt);let d=fake(&r,base(&r),"r1");
        let p=plan_latest(&r,&d,&terminal(&r,RID),None).unwrap().unwrap();
        let changed=p.mock_compare_apply(&r,&d,"r2").unwrap();
        let modified=fake(&r,changed.runs[0].text.replace("previous historical note","changed note"),"r3");
        assert_eq!(p.verify_readback(&r,&modified),Err(Error::Uncertain));
    }
}

#[cfg(all(test,target_os="linux"))]
mod pending_review_tests{
 use super::*;use crate::docs_sync::TextRun;use serde_json::json;
 const CHAT:&str="synthetic-manual-review-chat-001";const GEM:&str="synthetic-manual-review-gem-002";
 fn fixture(p:Protocol,frames:&[(Protocol,Value)],latest:Option<Value>)->(Route,Snapshot){
  let id=if p==Protocol::Chatgpt{CHAT}else{GEM};let route=Route::new(Some(CHAT),Some(GEM),id,p).unwrap();
  let label=if p==Protocol::Chatgpt{"chatgpt"}else{"gemini"};
  let slot=if p==Protocol::Chatgpt{format!("{CHAT_START}\n{}\n{CHAT_END}\n",latest.unwrap_or_else(||json!({})))}else{format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n{GEM_RESP_START}\n{}\n{GEM_RESP_END}\n{GEM_END}\n",latest.unwrap_or_else(||json!({"id":"synthetic-gem-prior-01","action":"read_file","status":"completed","result":{}})))};
  let mut text=format!("{MANAGED_START}\nProvider: {label}\nSynthetic review only\n{MANAGED_END}\n{slot}");for (provider,v) in frames{let(a,b)=provider.markers();text.push_str(&format!("{a}\n{v}\n{b}\n"));}
  let doc=Snapshot{id:id.into(),title:route.expected_title().into(),revision:"synthetic-review-revision".into(),runs:vec![TextRun{start:1,end:1+text.encode_utf16().count(),text}]};(route,doc)
 }
 #[test]fn exact_selection_both_providers_no_implicit_or_historical_proposal(){for p in [Protocol::Chatgpt,Protocol::Gemini]{let a=json!({"id":"owner-review-read-01","action":"read_file","path":"demo.txt"});let b=json!({"id":"owner-review-list-02","action":"list_files","path":"demo"});let(r,d)=fixture(p,&[(p,a.clone()),(p,b)],None);let selected=select_pending_review(&r,&d,&["owner-review-read-01".into()]).unwrap();assert_eq!(selected.len(),1);assert_eq!(selected[0].payload,a);assert!(select_pending_review(&r,&d,&["not-present-01".into()]).is_err());assert!(select_pending_review(&r,&d,&["owner-review-read-01".into(),"owner-review-read-01".into()]).is_err());let(r,d)=fixture(p,&[(p,a)],Some(json!({"id":"owner-review-read-01","action":"read_file","status":"completed","result":{}})));assert!(select_pending_review(&r,&d,&["owner-review-read-01".into()]).is_err());}}
 #[test]fn native_selection_is_exact_and_never_reuses_shell_or_previous_receipt(){
  for p in [Protocol::Chatgpt,Protocol::Gemini]{
   let mut payload=json!({"id":"native-review-01","action":"run_rust","artifact":"native-task","artifact_sha256":"a".repeat(64),"argv_json":"[\"hello\"]","cwd":"/root/projects/native-demo","timeout_seconds":5,"device_requirement":"background"});
   if p==Protocol::Gemini{
       let id=payload.as_object_mut().unwrap().remove("id").unwrap();
       payload["request_id"]=id;
   }
   let(r,d)=fixture(p,&[(p,payload.clone())],None);
   let selected=select_pending_review(&r,&d,&["native-review-01".into()]).unwrap();
   assert!(matches!(selected[0].action,extended::ExtendedAction::RunRust{..}));
   let mut changed=payload.clone();changed["artifact_sha256"]=json!("b".repeat(64));
   let(_,other)=fixture(p,&[(p,changed)],None);
   assert!(matches!(observe_reviewed(&r,&other,&selected[0],ObservationOrigin::OfflineSnapshot),Err(ObservationError::Changed)));
   let shell=json!({"id":"native-review-01","action":"run","script":"printf fixture","cwd":"/root/projects/native-demo","timeout_seconds":5,"device_requirement":"background"});
   let(_,other)=fixture(p,&[(p,shell)],None);
   assert!(matches!(observe_reviewed(&r,&other,&selected[0],ObservationOrigin::OfflineSnapshot),Err(ObservationError::Changed)));
   let(_,historic)=fixture(p,&[(p,payload)],Some(json!({"id":"native-review-01","action":"run_rust","status":"completed","result":{}})));
   assert!(select_pending_review(&r,&historic,&["native-review-01".into()]).is_err());
  }
 }
 #[test]fn foreground_foreign_unsupported_or_duplicate_frames_refused(){let p=Protocol::Chatgpt;for (provider,v) in [(p,json!({"id":"owner-review-bad-01","action":"run","script":"printf test","cwd":"trial","timeout_seconds":5,"device_requirement":"awake"})),(p,json!({"id":"owner-review-bad-01","action":"read_result","source_id":"prior-fixture-001"})),(Protocol::Gemini,json!({"id":"owner-review-bad-01","action":"read_file","path":"demo.txt"}))]{let(r,d)=fixture(p,&[(provider,v)],None);assert!(select_pending_review(&r,&d,&["owner-review-bad-01".into()]).is_err());}let a=json!({"id":"owner-review-bad-01","action":"read_file","path":"demo.txt"});let(r,d)=fixture(p,&[(p,a.clone()),(p,a)],None);assert!(select_pending_review(&r,&d,&["owner-review-bad-01".into()]).is_err());}
}

#[cfg(test)]
mod compact_run_projection_tests{
 use super::*;
 #[test]fn versioned_run_output_is_visible_and_old_projection_unchanged(){
  let doc="compact-run-chat-route-001";let route=Route::new(Some(doc),None,doc,Protocol::Chatgpt).unwrap();
  let mut body=json!({"action":"run","status":"completed","elapsed_ms":12,"result":{"exit_code":0,"stdout":"Rust standing command verified","stderr":"","output_truncated":false,"profile_verification":"x".repeat(1000)}});
  let old=LocalTerminal::from_local(&route,"compact-old-run-001",&"a".repeat(64),body.clone()).unwrap();
  assert!(chat_display(&old).unwrap()["result"]["truncated"].as_bool().unwrap());
  body["result"]["display_schema"]=json!(2);
  let new=LocalTerminal::from_local(&route,"compact-new-run-001",&"b".repeat(64),body).unwrap();
  let display=chat_display(&new).unwrap();
  assert_eq!(display["result"]["result"]["stdout"],"Rust standing command verified");
  assert_eq!(display["result"]["result"]["exit_code"],0);
  assert_eq!(display["result"]["result"]["truncated"],false);
 }
}
