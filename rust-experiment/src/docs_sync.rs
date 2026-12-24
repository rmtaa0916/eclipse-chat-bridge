//! Offline, transport-neutral Docs revision guards. No HTTP, OAuth or live
//! document adapter is included. Offsets are one-based UTF-16 code units.
use serde_json::{json, Value};
use std::collections::HashMap;

pub const CHAT_START: &str = "<<<ECLIPSE_BRIDGE_LATEST_DIAGNOSTIC_START_V1>>>";
pub const CHAT_END: &str = "<<<ECLIPSE_BRIDGE_LATEST_DIAGNOSTIC_END_V1>>>";
pub const GEM_START: &str = "<<<ECLIPSE_DIAGNOSTIC_SECTION_V1>>>";
pub const GEM_END: &str = "<<<END_ECLIPSE_DIAGNOSTIC_SECTION_V1>>>";
pub const MANAGED_START: &str = "[BRIDGE MANAGED INSTRUCTIONS START V1]";
pub const MANAGED_END: &str = "[BRIDGE MANAGED INSTRUCTIONS END V1]";

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Error {
    Conflict, ConcurrentSlotEdit, InvalidDocument, InvalidMarker, InvalidPayload,
    IdentityMismatch, AmbiguousAcknowledgment, Transport, Intake,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TextRun { pub start: usize, pub end: usize, pub text: String }
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Snapshot {
    pub id: String, pub title: String, pub revision: String, pub runs: Vec<TextRun>,
}
fn u16len(s: &str) -> usize { s.encode_utf16().count() }
impl Snapshot {
    fn text(&self, id: &str) -> Result<String> {
        if self.id != id { return Err(Error::IdentityMismatch); }
        if self.revision.is_empty() || self.runs.is_empty() { return Err(Error::InvalidDocument); }
        let mut end = 1;
        let mut text = String::new();
        for r in &self.runs {
            if r.start != end || r.end != r.start + u16len(&r.text) {
                return Err(Error::InvalidDocument);
            }
            end = r.end;
            text.push_str(&r.text);
        }
        if !text.ends_with('\n') { return Err(Error::InvalidDocument); }
        Ok(text)
    }
}
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Patch {
    pub required_revision: String, pub start: usize, pub end: usize, pub insert: String,
}
impl Patch {
    pub fn batch_update(&self) -> Value {
        let mut requests = vec![];
        if self.start < self.end {
            requests.push(json!({"deleteContentRange":{"range":{"startIndex":self.start,"endIndex":self.end}}}));
        }
        if !self.insert.is_empty() {
            requests.push(json!({"insertText":{"location":{"index":self.start},"text":self.insert}}));
        }
        json!({"requests":requests,"writeControl":{"requiredRevisionId":self.required_revision}})
    }
}
/// Implementations must classify *only* definite rejected preconditions as
/// Conflict; timeouts/unknown application status are AmbiguousAcknowledgment.
/// The experimental crate supplies no live implementation.
pub trait Transport {
    fn revision(&mut self, id: &str) -> Result<Option<String>>;
    fn fetch(&mut self, id: &str) -> Result<Snapshot>;
    fn guarded_update(&mut self, id: &str, patch: &Patch) -> Result<String>;
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Poll { Unchanged, Processed }
#[derive(Default)]
pub struct Poller { last: HashMap<String, String> }
impl Poller {
    /// Intake must durably enqueue/deduplicate and finish status handling
    /// before returning Ok; this cache is not queue identity state.
    pub fn poll<T: Transport, F: FnOnce(&str) -> Result<()>>(
        &mut self, t: &mut T, id: &str, intake: F,
    ) -> Result<Poll> {
        if let Ok(Some(rev)) = t.revision(id) {
            if !rev.is_empty() && self.last.get(id) == Some(&rev) {
                return Ok(Poll::Unchanged);
            }
        }
        self.last.remove(id);
        let doc = t.fetch(id)?;
        let body = doc.text(id)?;
        intake(&body)?;
        self.last.insert(id.to_owned(), doc.revision);
        Ok(Poll::Processed)
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Outcome { Applied, Unchanged }
#[derive(Debug, Clone)]
struct Plan { patch: Option<Patch>, previous: String }
fn plan_range(doc: &Snapshot, text: &str, start: usize, end: usize, desired: String) -> Plan {
    let old = text[start..end].to_owned();
    let patch = if old == desired { None } else { Some(Patch{
        required_revision: doc.revision.clone(), start: 1+u16len(&text[..start]),
        end: 1+u16len(&text[..end]), insert: desired,
    })};
    Plan { patch, previous: old }
}
fn marker_positions(text: &str, token: &str) -> Vec<(usize, usize)> {
    let mut positions = vec![];
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let no_lf = line.strip_suffix('\n').unwrap_or(line);
        let plain = no_lf.strip_suffix('\r').unwrap_or(no_lf);
        if plain == token { positions.push((offset, offset + no_lf.len())); }
        offset += line.len();
    }
    positions
}
fn paired_marker(text: &str, start: &str, end: &str) -> Result<Option<((usize, usize), (usize, usize))>> {
    let s = marker_positions(text, start);
    let e = marker_positions(text, end);
    match (s.as_slice(), e.as_slice()) {
        ([], []) => Ok(None),
        ([a], [b]) if a.1 < b.0 => Ok(Some((*a,*b))),
        _ => Err(Error::InvalidMarker),
    }
}
fn bounded_result(result: &Value) -> Value {
    if result.to_string().chars().count() <= 650 { return result.clone(); }
    let mut v = result.clone();
    if let Some(sub) = v.get_mut("result").and_then(Value::as_object_mut) {
        for key in ["output","content"] {
            if let Some(s) = sub.get(key).and_then(Value::as_str) {
                let chars: Vec<char> = s.chars().collect();
                if chars.len() > 250 {
                    let prefix: String = chars[..120].iter().collect();
                    let suffix: String = chars[chars.len()-100..].iter().collect();
                    sub.insert(key.into(), json!(format!("{prefix}\n... [truncated] ...\n{suffix}")));
                    sub.insert("truncated".into(), json!(true));
                }
            }
        }
        if let Some(entries) = sub.get("entries").and_then(Value::as_array) {
            if entries.len() > 5 {
                let n = entries.len();
                let sample = entries[..5].to_vec();
                sub.insert("sample_entries".into(), json!(sample));
                sub.insert("total_entries".into(), json!(n));
                sub.remove("entries");
                sub.insert("truncated".into(), json!(true));
            }
        }
    }
    if v.to_string().chars().count() <= 650 { return v; }
    json!({"status":v.get("status").and_then(Value::as_str).unwrap_or("completed"),
        "action":v.get("action").and_then(Value::as_str).unwrap_or("unknown"),
        "truncated":true,"note":"Output bounded to protect Google Doc capacity; raw output saved locally",
        "full_output_file":v.pointer("/result/full_output_file")})
}
fn chat_plan(doc: &Snapshot, text: &str, id: &str, result: &Value) -> Result<Plan> {
    if id.is_empty() || id.contains('\n') || id.contains('\r') { return Err(Error::InvalidPayload); }
    let (a,b) = paired_marker(text, CHAT_START, CHAT_END)?.ok_or(Error::InvalidMarker)?;
    let desired = format!("\n{}\n", serde_json::to_string_pretty(&json!({"id":id,"result":bounded_result(result)})).map_err(|_|Error::InvalidPayload)?);
    if let Ok(old) = serde_json::from_str::<Value>(text[a.1..b.0].trim()) {
        if old.get("id").and_then(Value::as_str) == Some(id) {
            if old.get("result") == Some(&bounded_result(result)) { return Ok(Plan{patch:None, previous:text[a.1..b.0].into()}); }
            return Err(Error::ConcurrentSlotEdit);
        }
    }
    Ok(plan_range(doc,text,a.1,b.0,desired))
}
/// Gemini's already formatted response block is supplied by protocol layer;
/// the diagnostic slot may be explicitly created when absent, unlike ChatGPT.
fn gemini_plan(doc: &Snapshot, text: &str, response: &str) -> Result<Plan> {
    const RS: &str = "<<<ECLIPSE_GEMINI_RESPONSE_V1>>>";
    const RE: &str = "<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>";
    if response.contains(GEM_START) || response.contains(GEM_END)
        || !response.starts_with(&format!("{RS}\n")) || !response.ends_with(RE) {
        return Err(Error::InvalidPayload);
    }
    let (a,b) = paired_marker(response, RS, RE)?.ok_or(Error::InvalidPayload)?;
    let payload:Value = serde_json::from_str(response[a.1..b.0].trim()).map_err(|_|Error::InvalidPayload)?;
    let request_id = payload.get("id").and_then(Value::as_str).ok_or(Error::InvalidPayload)?;
    if request_id.is_empty() { return Err(Error::InvalidPayload); }
    let desired = format!("{GEM_START}\nLATEST DIAGNOSTIC RESULT\n{response}\n{GEM_END}\n");
    if let Some((a,b)) = paired_marker(text, GEM_START, GEM_END)? {
        let end = b.1 + usize::from(text.as_bytes().get(b.1)==Some(&b'\n'));
        let old = &text[a.0..end];
        if let Some((ra,rb)) = paired_marker(old,RS,RE)? {
            let previous:Value = serde_json::from_str(old[ra.1..rb.0].trim()).map_err(|_|Error::InvalidPayload)?;
            if previous.get("id").and_then(Value::as_str)==Some(request_id) {
                if previous==payload {return Ok(Plan{patch:None,previous:old.into()});}
                return Err(Error::ConcurrentSlotEdit);
            }
        }
        Ok(plan_range(doc,text,a.0,end,desired))
    } else {
        let p=text.len()-1;
        Ok(plan_range(doc,text,p,p,format!("\n{desired}")))
    }
}
fn apply<T:Transport,F:Fn(&Snapshot,&str)->Result<Plan>>(t:&mut T,id:&str, planner:F) -> Result<Outcome> {
    let mut target:Option<String>=None;
    for _ in 0..3 {
        let doc=t.fetch(id)?;
        let text=doc.text(id)?;
        let plan=planner(&doc,&text)?;
        let Some(patch)=plan.patch else {return Ok(Outcome::Unchanged);};
        if target.as_ref().is_some_and(|s| s!=&plan.previous) {return Err(Error::ConcurrentSlotEdit);}
        target=Some(plan.previous);
        match t.guarded_update(id,&patch) {
            Ok(ack) if ack==id => {
                let readback=t.fetch(id)?;
                let body=readback.text(id)?;
                if planner(&readback,&body)?.patch.is_some() {return Err(Error::AmbiguousAcknowledgment);}
                return Ok(Outcome::Applied);
            }
            Ok(_) => return Err(Error::IdentityMismatch),
            Err(Error::Conflict)=>continue,
            Err(e)=>return Err(e),
        }
    }
    Err(Error::Conflict)
}
pub fn sync_chatgpt<T:Transport>(t:&mut T,doc_id:&str,request_id:&str,result:&Value)->Result<Outcome> {
    apply(t,doc_id,|doc,text|chat_plan(doc,text,request_id,result))
}
pub fn sync_gemini<T:Transport>(t:&mut T,doc_id:&str,response_block:&str)->Result<Outcome> {
    apply(t,doc_id,|doc,text|gemini_plan(doc,text,response_block))
}
/// Managed header planning is separate: explicit bootstrap; no implicit writes,
/// and must be invoked only after checking configured provider document IDs.
pub fn plan_managed_header(doc:&Snapshot,id:&str,provider:&str,instructions:&str,commit:&str,bootstrap:bool,deployment:Option<&str>)->Result<Option<Patch>> {
    let title=match provider {
        "chatgpt"=>"ECLIPSE — ChatGPT Termux Bridge and Handoff",
        "gemini"=>"ECLIPSE Gemini Bridge",
        _=>return Err(Error::InvalidPayload)
    };
    if doc.title!=title {return Err(Error::IdentityMismatch);}
    let text=doc.text(id)?;
    let hex=|s:&str,n|s.len()==n && s.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !hex(commit,40) || instructions.trim().is_empty() || [MANAGED_START,MANAGED_END,"<<<",">>>"].iter().any(|s|instructions.contains(s)) || deployment.is_some_and(|s|!hex(s,64)) {return Err(Error::InvalidPayload);}
    let identity=match deployment {
        Some(d)=>format!("Verified reconciled deployment: {commit}\nDeployment manifest SHA-256: {d}\n"),
        None=>format!("Operator-validated checkout: {commit}\n"),
    };
    let desired=format!("{MANAGED_START}\nProvider: {provider}\n{identity}{}\n{MANAGED_END}\n",instructions.trim());
    if !text.contains(MANAGED_START) && !text.contains(MANAGED_END) {
        if !bootstrap {return Err(Error::InvalidMarker);}
        return Ok(plan_range(doc,&text,0,0,format!("{desired}\n")).patch);
    }
    if text.matches(MANAGED_START).count()!=1 || text.matches(MANAGED_END).count()!=1 || !text.starts_with(&format!("{MANAGED_START}\nProvider: {provider}\n")) {return Err(Error::InvalidMarker);}
    let end=text.find(&format!("{MANAGED_END}\n")).ok_or(Error::InvalidMarker)?+MANAGED_END.len()+1;
    if text[..end].contains("<<<") || text[..end].contains(">>>") {return Err(Error::InvalidMarker);}
    Ok(plan_range(doc,&text,0,end,desired).patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake { body:String, rev:usize, fetches:usize, writes:usize, conflicts:usize, concurrent_slot:bool, fail_ack:bool }
    impl Fake {
        fn new(body:String)->Self {Self{body,rev:1,fetches:0,writes:0,conflicts:0,concurrent_slot:false,fail_ack:false}}
        fn snap(&self)->Snapshot {Snapshot{id:"doc".into(),title:"ECLIPSE — ChatGPT Termux Bridge and Handoff".into(),revision:self.rev.to_string(),runs:vec![TextRun{start:1,end:1+u16len(&self.body),text:self.body.clone()}]}}
    }
    impl Transport for Fake {
        fn revision(&mut self,_:&str)->Result<Option<String>> {Ok(Some(self.rev.to_string()))}
        fn fetch(&mut self,_:&str)->Result<Snapshot> {self.fetches+=1;Ok(self.snap())}
        fn guarded_update(&mut self,_:&str,p:&Patch)->Result<String> {
            self.writes+=1;
            if self.conflicts>0 {
                self.conflicts-=1;self.rev+=1;
                if self.concurrent_slot {self.body=self.body.replace("\nold\n","\nNEW\n");}
                else { self.body.insert_str(0,"concurrent 😀\n"); }
                return Err(Error::Conflict);
            }
            assert_eq!(p.required_revision,self.rev.to_string());
            let mut s:Vec<u16>=self.body.encode_utf16().collect();
            s.splice(p.start-1..p.end-1,p.insert.encode_utf16());
            self.body=String::from_utf16(&s).unwrap();
            self.rev+=1;
            if self.fail_ack {return Err(Error::AmbiguousAcknowledgment);}
            Ok("doc".into())
        }
    }
    fn sample()->String {format!("prefix 😀\n{CHAT_START}\nold\n{CHAT_END}\nrequest remains\n")}
    #[test] fn unchanged_revision_skips_body() {
        let mut f=Fake::new(sample());let mut p=Poller::default();
        assert_eq!(p.poll(&mut f,"doc", |_|Ok(())),Ok(Poll::Processed));
        assert_eq!(p.poll(&mut f,"doc", |_|panic!("must skip")),Ok(Poll::Unchanged));
        assert_eq!(f.fetches,1);
    }
    #[test] fn failed_intake_not_cached() {
        let mut f=Fake::new(sample());let mut p=Poller::default();
        assert_eq!(p.poll(&mut f,"doc", |_|Err(Error::Intake)),Err(Error::Intake));
        assert_eq!(p.poll(&mut f,"doc", |_|Ok(())),Ok(Poll::Processed));
    }
    #[test] fn utf16_conflict_preserves_markers_and_body_deduplicates() {
        let mut f=Fake::new(sample());f.conflicts=1;
        let r=json!({"status":"completed"});
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&r),Ok(Outcome::Applied));
        assert!(f.body.starts_with("concurrent 😀\nprefix 😀\n"));
        assert!(f.body.ends_with(&format!("{CHAT_END}\nrequest remains\n")));
        assert_eq!(f.body.matches(CHAT_START).count(),1);
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&r),Ok(Outcome::Unchanged));
        assert_eq!(f.writes,2);
    }
    #[test] fn changed_slot_conflict_fails_closed() {
        let mut f=Fake::new(sample());f.conflicts=1;f.concurrent_slot=true;
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&json!({})),Err(Error::ConcurrentSlotEdit));
        assert!(f.body.contains("NEW"));
        assert_eq!(f.writes,1);
    }
    #[test] fn retry_bounded() {
        let mut f=Fake::new(sample());f.conflicts=9;
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&json!({})),Err(Error::Conflict));
        assert_eq!(f.writes,3);
    }
    #[test] fn unknown_ack_no_replay_then_dedup() {
        let mut f=Fake::new(sample());f.fail_ack=true;
        let r=json!({});
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&r),Err(Error::AmbiguousAcknowledgment));
        assert_eq!(f.writes,1);
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&r),Ok(Outcome::Unchanged));
        assert_eq!(f.writes,1);
    }
    #[test] fn duplicate_standalone_marker_refused_inline_ignored() {
        let mut f=Fake::new(format!("inline {CHAT_START}\n{}",sample()));
        assert!(sync_chatgpt(&mut f,"doc","req1",&json!({})).is_ok());
        let mut f=Fake::new(format!("{}{}\n",sample(),CHAT_START));
        assert_eq!(sync_chatgpt(&mut f,"doc","req1",&json!({})),Err(Error::InvalidMarker));
        assert_eq!(f.writes,0);
    }
    #[test] fn gemini_append_once() {
        let mut f=Fake::new("request\n".into());f.conflicts=1;
        let response="<<<ECLIPSE_GEMINI_RESPONSE_V1>>>\n{\"id\":\"req1\",\"result\":{}}\n<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>";
        assert_eq!(sync_gemini(&mut f,"doc",response),Ok(Outcome::Applied));
        assert_eq!(sync_gemini(&mut f,"doc",response),Ok(Outcome::Unchanged));
        assert_eq!(f.body.matches(GEM_START).count(),1);
    }
    #[test] fn managed_guard_and_utf16() {
        let mut f=Fake::new(sample());let hash="a".repeat(40);
        assert_eq!(plan_managed_header(&f.snap(),"doc","chatgpt","Old 😀",&hash,false,None),Err(Error::InvalidMarker));
        let p=plan_managed_header(&f.snap(),"doc","chatgpt","Old 😀",&hash,true,None).unwrap().unwrap();
        f.guarded_update("doc",&p).unwrap();
        assert!(plan_managed_header(&f.snap(),"doc","chatgpt","Old 😀",&hash,false,None).unwrap().is_none());
        let p=plan_managed_header(&f.snap(),"doc","chatgpt","New",&hash,false,None).unwrap().unwrap();
        f.guarded_update("doc",&p).unwrap();
        assert!(f.body.ends_with(&sample()));
    }
}
