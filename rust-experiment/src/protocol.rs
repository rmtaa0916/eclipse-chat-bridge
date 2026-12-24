//! Offline V1 request syntax and validation. This module cannot execute requests.
//! An accepted request is NOT authorization to access a filesystem or device.
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::path::{Component, Path};

pub mod extended;

pub const MAX_REQUEST_BYTES: usize = 32_000;
pub const MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BLOCKS: usize = 1024;
pub const MAX_RESULT_OFFSET: u64 = 1_048_576;
pub const PROJECT_ROOT: &str = "/root/projects";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol { Chatgpt, Gemini }
impl Protocol {
    pub fn markers(self) -> (&'static str, &'static str) {
        match self {
            Self::Chatgpt => ("<<<ECLIPSE_BRIDGE_REQUEST_V1>>>", "<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>"),
            Self::Gemini => ("<<<ECLIPSE_GEMINI_REQUEST_V1>>>", "<<<END_ECLIPSE_GEMINI_REQUEST_V1>>>"),
        }
    }
    fn response_markers(self) -> (&'static str, &'static str) {
        match self {
            Self::Chatgpt => ("<<<ECLIPSE_BRIDGE_RESPONSE_V1>>>", "<<<END_ECLIPSE_BRIDGE_RESPONSE_V1>>>"),
            Self::Gemini => ("<<<ECLIPSE_GEMINI_RESPONSE_V1>>>", "<<<END_ECLIPSE_GEMINI_RESPONSE_V1>>>"),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    DocumentTooLarge, TooManyBlocks, InvalidFrame, RequestTooLarge,
    InvalidJson, InvalidId, InvalidAction, UnsupportedAction, UnexpectedField,
    InvalidField, UnsafePath, DuplicateId, ResponseTooLarge,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    ReadFile { path: String, start_line: u64, line_count: u64 },
    ListFiles { path: String },
    ReadResult { source_id: String, offset: u64, max_bytes: u64 },
    FindResult { source_id: String, query: String, start_offset: u64, max_bytes: u64 },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub protocol: Protocol,
    pub id: String,
    pub action: Action,
    pub fingerprint: String,
    pub payload: Value,
}
pub fn valid_id(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
// Top-level duplicate detection: accepted request fields can only be scalars;
// nested objects are rejected by schema before fingerprinting.
struct StrictObject(Map<String, Value>);
impl<'de> Deserialize<'de> for StrictObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjVisitor;
        impl<'de> Visitor<'de> for ObjVisitor {
            type Value = StrictObject;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("unique-key JSON object") }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut map = Map::new();
                while let Some((k, v)) = a.next_entry::<String, Value>()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate JSON key")); }
                }
                Ok(StrictObject(map))
            }
        }
        deserializer.deserialize_map(ObjVisitor)
    }
}
fn string<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a str, Error> {
    m.get(k).and_then(Value::as_str).ok_or(Error::InvalidField)
}
fn bounded(m: &Map<String, Value>, k: &str, default: u64, low: u64, high: u64) -> Result<u64, Error> {
    let num = match m.get(k) { Some(v) => v.as_u64().ok_or(Error::InvalidField)?, None => default };
    if (low..=high).contains(&num) { Ok(num) } else { Err(Error::InvalidField) }
}
fn allow_fields(m: &Map<String, Value>, fields: &[&str], protocol: Protocol) -> Result<(), Error> {
    if m.keys().any(|k| k != "id" && k != "action"
        && !(protocol == Protocol::Gemini && k == "request_id")
        && !fields.contains(&k.as_str())) { Err(Error::UnexpectedField) } else { Ok(()) }
}
// This is lexical preflight only. A future executor must open descriptor-relative,
// no-follow beneath its trusted root, re-screen symlink targets and perform file
// type/link-count/size checks. No path opened in this module.
fn preflight_path(p: &str) -> Result<String, Error> {
    if p.is_empty() || p.len() > 4096 || p.trim() != p || p.contains('\\')
        || p.chars().any(char::is_control) || p.starts_with('~') {
        return Err(Error::UnsafePath);
    }
    let path = Path::new(p);
    if path.is_absolute() && !path.starts_with(PROJECT_ROOT) { return Err(Error::UnsafePath); }
    for c in path.components() {
        match c {
            Component::RootDir => (),
            Component::Normal(s) => {
                let s = s.to_str().ok_or(Error::UnsafePath)?.to_ascii_lowercase();
                let denied = [".ssh",".gnupg",".aws",".config",".kube",".docker",".npmrc",".pypirc",
                    "token.json","credentials.json","id_rsa","id_ed25519","id_ecdsa","id_dsa",
                    "authorized_keys","known_hosts","cookies.sqlite","cookies","login data"];
                if denied.contains(&s.as_str()) || s.starts_with(".env") || s.contains("secret")
                    || s.contains("credential") || s.contains("token")
                    || [".pem",".key",".p12",".pfx"].iter().any(|e| s.ends_with(*e)) {
                    return Err(Error::UnsafePath);
                }
            },
            _ => return Err(Error::UnsafePath),
        }
    }
    // Path::components may normalize "." so inspect raw separators as well.
    if p.split('/').any(|c| c == "." || c == "..") { return Err(Error::UnsafePath); }
    Ok(p.to_owned())
}
// Python json.dumps(sort_keys=True) defaults to ensure_ascii=True and separators
// ", ", ": ". For the validated scalar schema, this reproduces Python exactly.
fn python_ascii_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"), '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) { out.push_str(&format!("\\u{:04x}", unit)); }
            }
        }
    }
    out.push('"'); out
}
fn python_fingerprint(m: &Map<String, Value>) -> Result<String, Error> {
    let mut entries = m.iter().collect::<Vec<_>>();
    entries.sort_by(|a,b| a.0.cmp(b.0));
    let mut pairs = Vec::new();
    for (k,v) in entries {
        let encoded = if let Some(s) = v.as_str() { python_ascii_string(s) }
        else if let Some(n) = v.as_u64() { n.to_string() }
        else { return Err(Error::InvalidField); };
        pairs.push(format!("{}: {}", python_ascii_string(k), encoded));
    }
    Ok(format!("{:x}", Sha256::digest(format!("{{{}}}", pairs.join(", ")).as_bytes())))
}
fn decode_request(protocol: Protocol, raw: &str) -> Result<(String, Map<String, Value>), Error> {
    let mut text = raw.trim();
    let unfenced;
    if text.starts_with("```") && text.ends_with("```") {
        let mut lines = text.lines();
        let fence = lines.next().ok_or(Error::InvalidFrame)?;
        if fence != "```" && fence != "```json" { return Err(Error::InvalidFrame); }
        let mut body = lines.collect::<Vec<_>>();
        if body.pop() != Some("```") { return Err(Error::InvalidFrame); }
        unfenced = body.join("\n");
        text = unfenced.trim();
    }
    if text.len() > MAX_REQUEST_BYTES { return Err(Error::RequestTooLarge); }
    let StrictObject(mut m) = serde_json::from_str(text).map_err(|_| Error::InvalidJson)?;
    let id = match (m.get("id"), m.get("request_id"), protocol) {
        (Some(Value::String(s)), None, _) => s.clone(),
        (None, Some(Value::String(s)), Protocol::Gemini) => s.clone(),
        (Some(Value::String(s)), Some(Value::String(t)), Protocol::Gemini) if s == t => s.clone(),
        _ => return Err(Error::InvalidId),
    };
    if !valid_id(&id) { return Err(Error::InvalidId); }
    m.insert("id".to_owned(), Value::String(id.clone()));
    Ok((id,m))
}
pub fn parse_request(protocol: Protocol, raw: &str) -> Result<Request, Error> {
    let (id,m) = decode_request(protocol,raw)?;
    let action = match m.get("action").and_then(Value::as_str).ok_or(Error::InvalidAction)? {
        "read_file" => {
            allow_fields(&m, &["path","start_line","line_count"], protocol)?;
            Action::ReadFile { path: preflight_path(string(&m,"path")?)?,
                start_line: bounded(&m,"start_line",1,1,2_000_001)?,
                line_count: bounded(&m,"line_count",120,1,200)? }
        }
        "list_files" => {
            allow_fields(&m, &["path"], protocol)?;
            let path = if m.contains_key("path") { string(&m,"path")? } else { PROJECT_ROOT };
            Action::ListFiles { path: preflight_path(path)? }
        }
        "read_result" => {
            allow_fields(&m, &["source_id","offset","max_bytes"], protocol)?;
            let source_id = string(&m,"source_id")?;
            if !valid_id(source_id) { return Err(Error::InvalidId); }
            Action::ReadResult { source_id: source_id.to_owned(),
                offset: bounded(&m,"offset",0,0,MAX_RESULT_OFFSET)?,
                max_bytes: bounded(&m,"max_bytes",240,1,1024)? }
        }
        "find_result" => {
            allow_fields(&m, &["source_id","query","start_offset","max_bytes"], protocol)?;
            let source_id = string(&m,"source_id")?;
            if !valid_id(source_id) { return Err(Error::InvalidId); }
            let query = string(&m,"query")?;
            if !(2..=64).contains(&query.len()) || !query.bytes().all(|b| (32..=126).contains(&b)) {
                return Err(Error::InvalidField);
            }
            Action::FindResult { source_id: source_id.to_owned(), query: query.to_owned(),
                start_offset: bounded(&m,"start_offset",0,0,MAX_RESULT_OFFSET)?,
                max_bytes: bounded(&m,"max_bytes",240,1,1024)? }
        }
        _ => return Err(Error::UnsupportedAction),
    };
    let fingerprint = python_fingerprint(&m)?;
    Ok(Request { protocol,id,action,fingerprint,payload: Value::Object(m) })
}
/// Strict fail-closed document parser: any malformed, unsupported or duplicate
/// request makes the entire batch invalid; no partial acceptance. Ignores prose
/// outside request frames. Orders ChatGPT before Gemini like the Python watcher.
pub fn parse_document(input: &str) -> Result<Vec<Request>, Error> {
    parse_frames(input, parse_request, |r| (&r.id,r.protocol))
}
fn parse_frames<T>(input: &str, parse: impl Fn(Protocol,&str)->Result<T,Error>, info: impl Fn(&T)->(&str,Protocol)) -> Result<Vec<T>,Error> {
    if input.len() > MAX_DOCUMENT_BYTES { return Err(Error::DocumentTooLarge); }
    let mut frame: Option<(Protocol, Vec<&str>)> = None;
    let mut requests = Vec::new();
    let mut ids = HashSet::new();
    let protocols = [Protocol::Chatgpt, Protocol::Gemini];
    for raw_line in input.split_inclusive('\n') {
        let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let start = protocols.iter().copied().find(|p| line == p.markers().0);
        let end = protocols.iter().copied().find(|p| line == p.markers().1);
        if let Some(p) = start {
            if frame.is_some() { return Err(Error::InvalidFrame); }
            frame = Some((p, Vec::new()));
        } else if let Some(p) = end {
            let (active, lines) = frame.take().ok_or(Error::InvalidFrame)?;
            if p != active { return Err(Error::InvalidFrame); }
            if requests.len() >= MAX_BLOCKS { return Err(Error::TooManyBlocks); }
            let req = parse(p, &lines.concat())?;
            if !ids.insert(info(&req).0.to_owned()) { return Err(Error::DuplicateId); }
            requests.push(req);
        } else if let Some((_, lines)) = frame.as_mut() { lines.push(raw_line); }
    }
    if frame.is_some() { return Err(Error::InvalidFrame); }
    requests.sort_by_key(|r| if info(r).1 == Protocol::Chatgpt {0} else {1});
    Ok(requests)
}
/// Frames an already-validated, synthetic response for offline preview only.
/// This cannot publish into document slots. Oversize responses fail closed;
/// lossless bounded delivery/parity with the Python publisher is not implemented.
pub fn format_offline_response(protocol: Protocol, id: &str, result: &Value) -> Result<String, Error> {
    if !valid_id(id) { return Err(Error::InvalidId); }
    let payload = match protocol {
        Protocol::Chatgpt => serde_json::json!({"id":id,"result":result}),
        Protocol::Gemini => serde_json::json!({"id":id,"status":"completed","action":"","result":result}),
    };
    let body = serde_json::to_string_pretty(&payload).map_err(|_| Error::InvalidJson)?;
    let (start,end) = protocol.response_markers();
    let framed = format!("{}\n{}\n{}",start,body,end);
    let max = if protocol == Protocol::Chatgpt { 650 } else { 32768 };
    if framed.len() > max { return Err(Error::ResponseTooLarge); }
    Ok(framed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn chat(s: &str) -> Result<Request, Error> { parse_request(Protocol::Chatgpt, s) }
    fn frame(p: Protocol, s: &str) -> String {
        let (start,end) = p.markers(); format!("{}\n{}\n{}\n",start,s,end)
    }
    #[test]
    fn valid_ids() {
        for bad in ["", "1234567", "-1234567", "1234567é", "12345678\n", "12345678/"] { assert!(!valid_id(bad)); }
        assert!(valid_id("a_b-c123"));
        assert!(!valid_id(&"a".repeat(65)));
    }
    #[test]
    fn fingerprint_matches_python_unicode() {
        let req = chat(r#"{"id":"sample-001","action":"read_file","path":"demo/ñ-📁.txt","line_count":10}"#).unwrap();
        assert_eq!(req.fingerprint,"9073134ccf7aed2fb439bcebe2e8d4d8265aebaf7bdc018e02876af75c65d595");
        let req2 = chat(r#"{"path":"demo/ñ-📁.txt","line_count":10,"action":"read_file","id":"sample-001"}"#).unwrap();
        assert_eq!(req.fingerprint, req2.fingerprint);
    }
    #[test]
    fn gemini_alias_and_fingerprint() {
        let req = parse_request(Protocol::Gemini,r#"{"request_id":"sample-002","action":"read_result","source_id":"source-001"}"#).unwrap();
        assert_eq!(req.id,"sample-002");
        assert_eq!(req.fingerprint,"e70bab61e52410259d1ee79d70ad21553bc993e304e4a86194061d390da65d40");
        assert_eq!(parse_request(Protocol::Gemini,r#"{"id":"sample-002","request_id":"sample-003","action":"list_files"}"#),Err(Error::InvalidId));
    }
    #[test]
    fn duplicate_json_keys_and_ids_rejected() {
        assert_eq!(chat(r#"{"id":"sample-001","id":"sample-002","action":"list_files"}"#),Err(Error::InvalidJson));
        let body = r#"{"id":"sample-001","action":"list_files"}"#;
        assert_eq!(parse_document(&(frame(Protocol::Chatgpt,body)+&frame(Protocol::Gemini,body))),Err(Error::DuplicateId));
    }
    #[test]
    fn malformed_and_unsupported_rejected() {
        for s in ["[]", "{", "null", "{}", "{\"id\":\"sample-001\",\"action\":\"list_files\",}"] { assert!(chat(s).is_err()); }
        for a in ["run","context_snapshot","context_overview","context_search","managed","unknown"] {
            let s = format!(r#"{{"id":"sample-001","action":"{}"}}"#,a);
            assert_eq!(chat(&s),Err(Error::UnsupportedAction));
        }
        assert_eq!(chat(r#"{"id":"sample-001","action":"list_files","script":"echo nope"}"#),Err(Error::UnexpectedField));
    }
    #[test]
    fn path_strict_preflight() {
        for p in ["/etc/passwd","/root/projects-other/test","../test","demo/../foo",
            "demo/.env.production","demo/.ssh/file","demo/credentials.json","demo/private.key",
            "demo/secret_note","~/foo","demo/Id_RSA","demo\\foo","demo/./foo"] {
            let s = serde_json::json!({"id":"sample-001","action":"read_file","path":p}).to_string();
            assert_eq!(chat(&s),Err(Error::UnsafePath),"{}",p);
        }
        assert!(chat(r#"{"id":"sample-001","action":"read_file","path":"/root/projects/example/file.txt"}"#).is_ok());
        assert!(chat(r#"{"id":"sample-001","action":"list_files"}"#).is_ok());
    }
    #[test]
    fn result_bounds_and_types() {
        let base = r#"{"id":"sample-001","action":"read_result","source_id":"source-001""#;
        for extra in [r#","offset":1048577}"#,r#","offset":-1}"#,r#","offset":1.0}"#,r#","max_bytes":true}"#,r#","max_bytes":1025}"#,r#","max_bytes":0}"#] {
            assert_eq!(chat(&format!("{}{}",base,extra)),Err(Error::InvalidField));
        }
        assert!(chat(&format!("{},\"offset\":1048576,\"max_bytes\":1024}}",base)).is_ok());
        assert_eq!(chat(r#"{"id":"sample-001","action":"read_result","source_id":"../test.txt"}"#),Err(Error::InvalidId));
    }
    #[test]
    fn search_literal_bounds() {
        for q in ["a","éé","test\n", &"a".repeat(65)] {
            let s = serde_json::json!({"id":"sample-001","action":"find_result","source_id":"source-001","query":q}).to_string();
            assert_eq!(chat(&s),Err(Error::InvalidField));
        }
        assert!(chat(r#"{"id":"sample-001","action":"find_result","source_id":"source-001","query":"[a-z]+"}"#).is_ok());
    }
    #[test]
    fn read_file_bounds() {
        for n in ["0","201","2.0","true"] {
            let s = format!(r#"{{"id":"sample-001","action":"read_file","path":"f.txt","line_count":{}}}"#,n);
            assert_eq!(chat(&s),Err(Error::InvalidField));
        }
    }
    #[test]
    fn document_order_crlf_and_fences() {
        let g = frame(Protocol::Gemini,r#"{"request_id":"sample-001","action":"list_files"}"#);
        let c = frame(Protocol::Chatgpt,"```json\n{\"id\":\"sample-002\",\"action\":\"list_files\"}\n```");
        let rs = parse_document(&(g+c.as_str()).replace('\n',"\r\n")).unwrap();
        assert_eq!(rs[0].protocol,Protocol::Chatgpt);
        assert_eq!(rs[1].protocol,Protocol::Gemini);
    }
    #[test]
    fn malformed_document_no_partial_acceptance() {
        let valid = frame(Protocol::Chatgpt,r#"{"id":"sample-001","action":"list_files"}"#);
        let nested = frame(Protocol::Gemini,&valid);
        assert_eq!(parse_document(&nested),Err(Error::InvalidFrame));
        assert_eq!(parse_document(&(valid+Protocol::Gemini.markers().0)),Err(Error::InvalidFrame));
    }
    #[test]
    fn resource_bounds() {
        assert_eq!(chat(&"a".repeat(MAX_REQUEST_BYTES+1)),Err(Error::RequestTooLarge));
        assert_eq!(parse_document(&"a".repeat(MAX_DOCUMENT_BYTES+1)),Err(Error::DocumentTooLarge));
        let doc = (0..=MAX_BLOCKS).map(|i| frame(Protocol::Chatgpt,&format!(r#"{{"id":"sample-{:04}","action":"list_files"}}"#,i))).collect::<String>();
        assert_eq!(parse_document(&doc),Err(Error::TooManyBlocks));
    }
    #[test]
    fn offline_response_bounded() {
        let r = format_offline_response(Protocol::Gemini,"sample-001",&serde_json::json!({"text":"demo"})).unwrap();
        assert!(r.starts_with(Protocol::Gemini.response_markers().0));
        assert!(r.ends_with(Protocol::Gemini.response_markers().1));
        assert_eq!(format_offline_response(Protocol::Chatgpt,"sample-001",&Value::String("é".repeat(1000))),Err(Error::ResponseTooLarge));
        assert_eq!(format_offline_response(Protocol::Gemini,"bad",&Value::Null),Err(Error::InvalidId));
    }
}

pub mod registered;
