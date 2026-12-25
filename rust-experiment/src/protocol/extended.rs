//! Syntax-only compatibility inventory. No dispatch interface, no filesystem,
//! no subprocess launching, no network. The staging worker still uses only
//! the original strict four-action parser and its separate fixture gate.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExtendedAction {
    Existing(Action),
    Run { script: String, cwd: String, timeout_seconds: u64 },
    RunRegistered { recipe_id: String, recipe_digest: String },
    RunCapability { capability_json:String },
    RunRust { artifact: String, artifact_sha256: String, argv_json: String, cwd: String, timeout_seconds: u64 },
    ContextSnapshot { project: String, goal: String },
    ContextOverview { root: String, query: Option<String>, max_chars: Option<u64>, max_results: Option<u64> },
    ContextSearch { root: String, query: Option<String>, max_chars: Option<u64>, max_results: Option<u64> },
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum DeviceRequirement { Background, Awake, Authenticated }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtendedRequest {
    pub protocol: Protocol,
    pub device_requirement: DeviceRequirement,
    pub id: String,
    pub action: ExtendedAction,
    pub fingerprint: String,
    pub payload: Value,
}
/// All variants are inert, including Existing. No conversion into runner jobs.
pub fn parse_extended_request(p: Protocol, raw: &str) -> Result<ExtendedRequest,Error> {
    match parse_request(p,raw) {
        Ok(r) => return Ok(ExtendedRequest{protocol:r.protocol,device_requirement:DeviceRequirement::Background,id:r.id, action:ExtendedAction::Existing(r.action),fingerprint:r.fingerprint,payload:r.payload}),
        Err(Error::UnsupportedAction | Error::UnexpectedField) => {},
        Err(e) => return Err(e),
    }
    let (id,m)=decode_request(p,raw)?;
    let op=string(&m,"action")?;
    let device_requirement=match m.get("device_requirement"){
        None=>DeviceRequirement::Background,
        Some(Value::String(s)) if s=="background"=>DeviceRequirement::Background,
        Some(Value::String(s)) if s=="awake"&&op=="run"=>DeviceRequirement::Awake,
        Some(Value::String(s)) if s=="authenticated"&&op=="run"=>DeviceRequirement::Authenticated,
        _=>return Err(Error::InvalidField),
    };
    let action=match op {
        "read_file"|"list_files"|"read_result"|"find_result"=>{
            // Original worker parser stays unchanged; for compatibility only,
            // validate the same scalar schema less the background-only field.
            let mut data=m.clone();
            data.remove("device_requirement");
            let validated=parse_request(p,&Value::Object(data).to_string())?;
            ExtendedAction::Existing(validated.action)
        }
        "run_capability"=>{
            allow_fields(&m,&["capability_json","device_requirement"],p)?;
            let raw=string(&m,"capability_json")?;if raw.len()>16384{return Err(Error::RequestTooLarge)}
            let StrictTree(inner)=serde_json::from_str::<StrictTree>(raw).map_err(|_|Error::InvalidField)?;
            let inner=object(&inner)?;let provider=match p{Protocol::Chatgpt=>"chatgpt",Protocol::Gemini=>"gemini"};
            if inner.get("id").and_then(Value::as_str)!=Some(id.as_str())||inner.get("provider").and_then(Value::as_str)!=Some(provider)||inner.get("schema_version").and_then(Value::as_u64)!=Some(1){return Err(Error::InvalidField)}
            ExtendedAction::RunCapability{capability_json:raw.into()}
        }
        "run"=>{
            allow_fields(&m,&["script","cwd","timeout_seconds","device_requirement"],p)?;
            let script=string(&m,"script")?;
            if script.trim().is_empty() || script.len()>24_000 || script.contains('\0') { return Err(Error::InvalidField); }
            let cwd=if m.contains_key("cwd"){string(&m,"cwd")?}else{"/root/projects/chat-run-docs"};
            ExtendedAction::Run{script:script.to_owned(),cwd:preflight_path(cwd)?,timeout_seconds:bounded(&m,"timeout_seconds",60,1,120)?}
        }
        "run_rust"=>{
            allow_fields(&m,&["artifact","artifact_sha256","argv_json","cwd","timeout_seconds","device_requirement"],p)?;
            let artifact=string(&m,"artifact")?;
            let artifact_sha256=string(&m,"artifact_sha256")?;
            let argv_json=string(&m,"argv_json")?;
            let cwd=string(&m,"cwd")?;
            if !name(artifact,1,64,true)||!hex(artifact_sha256,64){return Err(Error::InvalidField);}
            parse_rust_argv(argv_json)?;
            // Explicit absolute, unambiguous working directory. Lexical only;
            // the trusted dispatcher must independently enforce descriptor scope.
            if !Path::new(cwd).is_absolute() || cwd.ends_with('/') ||
                cwd.strip_prefix('/').is_none_or(|rest|rest.split('/').any(str::is_empty)) {
                return Err(Error::UnsafePath);
            }
            let cwd=preflight_path(cwd)?;
            if !m.contains_key("timeout_seconds"){return Err(Error::InvalidField);}
            ExtendedAction::RunRust{artifact:artifact.to_owned(),artifact_sha256:artifact_sha256.to_owned(),argv_json:argv_json.to_owned(),cwd,timeout_seconds:bounded(&m,"timeout_seconds",60,1,120)?}
        }
        "context_snapshot"=>{
            allow_fields(&m,&["project","goal","device_requirement"],p)?;
            let project=string(&m,"project")?;
            if !name(project,1,64,true) {return Err(Error::InvalidField);}
            let goal=string(&m,"goal")?;
            if goal.trim().is_empty() || goal.chars().count()>400 || goal.contains('\0') {return Err(Error::InvalidField);}
            ExtendedAction::ContextSnapshot{project:project.to_owned(),goal:goal.to_owned()}
        }
        op @ ("context_overview"|"context_search")=>{
            allow_fields(&m,&["cwd","root","query","max_chars","max_results","device_requirement"],p)?;
            // Legacy accepts either path and prioritizes cwd; conflicting
            // inputs are refused because scope must not be ambiguous.
            let root=match (m.get("cwd"),m.get("root")) {
                (Some(Value::String(c)),Some(Value::String(r))) if c==r=>c.as_str(),
                (Some(Value::String(c)),None)=>c.as_str(),
                (None,Some(Value::String(r)))=>r.as_str(),
                (None,None)=>PROJECT_ROOT,
                _=>return Err(Error::InvalidField),
            };
            let root=preflight_path(root)?;
            let query=if m.contains_key("query"){
                let q=string(&m,"query")?;
                if q.trim().is_empty()||q.len()>4096||q.contains('\0'){return Err(Error::InvalidField);}
                Some(q.to_owned())
            }else{None};
            // External trusted Python context reader is not part of this repo.
            // Conservative local caps only; not an assertion of exact reader parity.
            let max_chars=if m.contains_key("max_chars"){Some(bounded(&m,"max_chars",1,1,32000)?)}else{None};
            let max_results=if m.contains_key("max_results"){Some(bounded(&m,"max_results",1,1,1000)?)}else{None};
            if op=="context_overview"{ExtendedAction::ContextOverview{root,query,max_chars,max_results}}
            else{ExtendedAction::ContextSearch{root,query,max_chars,max_results}}
        }
        _=>return Err(Error::UnsupportedAction),
    };
    let fingerprint=if op=="run_capability"{
        let raw=string(&m,"capability_json")?;let mut digest=Sha256::new();digest.update(b"eclipse-owner-capability-request-v1\0");digest.update(raw.as_bytes());format!("{:x}",digest.finalize())
    }else if op=="run_rust"{
        // Explicit domain separation; do not alter any historical V1 identity.
        let canonical=python_fingerprint(&m)?;
        let mut digest=Sha256::new();
        digest.update(b"eclipse-run-rust-v1\0");
        digest.update(canonical.as_bytes());
        format!("{:x}",digest.finalize())
    }else{python_fingerprint(&m)?};
    Ok(ExtendedRequest{protocol:p,device_requirement,id,action,fingerprint,payload:Value::Object(m)})
}
/// Explicit opt-in parser for owner-reviewed registered transport, not legacy runner.
pub(crate) fn parse_review_transport_request(p:Protocol,raw:&str)->Result<ExtendedRequest,Error>{
    match parse_extended_request(p,raw){Ok(r)=>Ok(r),Err(Error::UnsupportedAction)=>{let r=super::registered::parse_registered(p,raw)?;Ok(ExtendedRequest{protocol:r.protocol,device_requirement:DeviceRequirement::Background,id:r.id,action:ExtendedAction::RunRegistered{recipe_id:r.recipe_id,recipe_digest:r.recipe_digest},fingerprint:r.fingerprint,payload:r.payload})},Err(e)=>Err(e)}
}
pub fn parse_extended_document(text: &str)->Result<Vec<ExtendedRequest>,Error>{
    parse_frames(text,parse_extended_request,|r|(&r.id,r.protocol))
}
/// RunRust uses a scalar string containing a canonical, compact JSON array of
/// literal arguments. No shell parsing, no objects, no numbers or control bytes.
/// This is syntax validation only, never authorization to execute the artifact.
pub fn parse_rust_argv(raw:&str)->Result<Vec<String>,Error>{
    if raw.len()>8192{return Err(Error::RequestTooLarge);}
    let argv:Vec<String>=serde_json::from_str(raw).map_err(|_|Error::InvalidField)?;
    if argv.len()>32 || argv.iter().any(|s|s.len()>1024||s.chars().any(char::is_control)){
        return Err(Error::InvalidField);
    }
    if serde_json::to_string(&argv).map_err(|_|Error::InvalidField)?!=raw{return Err(Error::InvalidField);}
    Ok(argv)
}
fn name(s:&str,min:usize,max:usize,first_alnum:bool)->bool{
    (min..=max).contains(&s.len()) && (!first_alnum || s.as_bytes()[0].is_ascii_alphanumeric()) &&
    s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')
}
fn hex(s:&str,n:usize)->bool {s.len()==n && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn uuid(s:&str)->bool{
    s.len()==36 && s.bytes().enumerate().all(|(i,b)| if [8,13,18,23].contains(&i){b==b'-'} else { b.is_ascii_digit()||(b'a'..=b'f').contains(&b)})
}
fn object(v:&Value)->Result<&Map<String,Value>,Error>{v.as_object().ok_or(Error::InvalidField)}
fn exact_fields(m:&Map<String,Value>,required:&[&str],optional:&[&str])->Result<(),Error>{
    if required.iter().all(|k|m.contains_key(*k)) && m.keys().all(|k|required.contains(&k.as_str())||optional.contains(&k.as_str())){Ok(())}else{Err(Error::UnexpectedField)}
}
// Nested receipt/manifests need duplicate key rejection at every object level.
// No floats: Python float serialization/overflow semantics need separate parity.
struct StrictTree(Value);
impl<'de> Deserialize<'de> for StrictTree{
    fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=StrictTree;
            fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("bounded unambiguous JSON")}
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->Result<Self::Value,A::Error>{
                let mut m=Map::new();
                while let Some((k,v))=a.next_entry::<String,StrictTree>()? {
                    if m.insert(k,v.0).is_some(){return Err(de::Error::custom("duplicate key"));}
                }
                Ok(StrictTree(Value::Object(m)))
            }
            fn visit_seq<A:de::SeqAccess<'de>>(self,mut a:A)->Result<Self::Value,A::Error>{
                let mut out=Vec::new();while let Some(v)=a.next_element::<StrictTree>()?{out.push(v.0);}
                Ok(StrictTree(Value::Array(out)))
            }
            fn visit_u64<E:de::Error>(self,v:u64)->Result<Self::Value,E>{Ok(StrictTree(Value::from(v)))}
            fn visit_i64<E:de::Error>(self,v:i64)->Result<Self::Value,E>{Ok(StrictTree(Value::from(v)))}
            fn visit_bool<E:de::Error>(self,v:bool)->Result<Self::Value,E>{Ok(StrictTree(Value::from(v)))}
            fn visit_str<E:de::Error>(self,v:&str)->Result<Self::Value,E>{Ok(StrictTree(Value::from(v)))}
            fn visit_unit<E:de::Error>(self)->Result<Self::Value,E>{Ok(StrictTree(Value::Null))}
        }
        d.deserialize_any(V)
    }
}
fn parse_tree(raw:&str,max:usize)->Result<Value,Error>{
    if raw.len()>max{return Err(Error::RequestTooLarge);}
    let StrictTree(v)=serde_json::from_str(raw).map_err(|_|Error::InvalidJson)?;
    Ok(v)
}
/// Syntax-only verification of owner-provided manifest data (not authorizing it).
/// In particular this does not read owner-only manifests or validate file paths
/// against descriptor scope, grants, installed commit or current authorization.
pub fn validate_manifest(raw:&str,allow_dependencies:bool)->Result<Value,Error>{
    let v=parse_tree(raw,65536)?;
    let m=object(&v)?;
    exact_fields(m,&["schema_version","objectives"],&[])?;
    let dag=match m.get("schema_version").and_then(Value::as_u64){Some(1)=>false,Some(2) if allow_dependencies=>true,_=>return Err(Error::InvalidField)};
    let objectives=m["objectives"].as_array().ok_or(Error::InvalidField)?;
    if !(1..=8).contains(&objectives.len()){return Err(Error::InvalidField);}
    let mut oids=HashSet::new();
    for o in objectives{
        let o=object(o)?;
        exact_fields(o,&["id","title","root","tasks"],&["origin_conv_uuid"])?;
        let oid=string(o,"id")?;
        if !name(oid,1,64,false)||!oids.insert(oid){return Err(Error::DuplicateId);}
        let title=string(o,"title")?;
        if title.trim().is_empty()||title.chars().count()>200||title.contains('\0'){return Err(Error::InvalidField);}
        let root=string(o,"root")?;
        if !Path::new(root).is_absolute()||root=="/"{return Err(Error::UnsafePath);}
        // Narrower than Python manifest schema: require the same projects scope.
        preflight_path(root)?;
        if let Some(origin)=o.get("origin_conv_uuid"){if !origin.as_str().is_some_and(uuid){return Err(Error::InvalidField);}}
        let tasks=o["tasks"].as_array().ok_or(Error::InvalidField)?;
        if !(1..=32).contains(&tasks.len()){return Err(Error::InvalidField);}
        let mut graph=std::collections::BTreeMap::<String,Vec<String>>::new();
        for task in tasks{
            let t=object(task)?;
            if dag{exact_fields(t,&["id","path","sha256","depends_on"],&["initial_status"])?;}else{exact_fields(t,&["id","path","sha256"],&[])?;}
            let tid=string(t,"id")?;
            if !name(tid,1,64,false)||graph.contains_key(tid){return Err(Error::DuplicateId);}
            let path=string(t,"path")?;
            if path.len()>512||Path::new(path).is_absolute(){return Err(Error::UnsafePath);}
            preflight_path(path)?;
            if !hex(string(t,"sha256")?,64){return Err(Error::InvalidField);}
            let mut deps=Vec::new();
            if dag{
                let d=t["depends_on"].as_array().ok_or(Error::InvalidField)?;
                if d.len()>31{return Err(Error::InvalidField);}
                for x in d{
                    let x=x.as_str().ok_or(Error::InvalidField)?;
                    if !name(x,1,64,false)||x==tid||deps.iter().any(|p|p==x){return Err(Error::InvalidField);}
                    deps.push(x.to_owned());
                }
                if let Some(s)=t.get("initial_status"){if s.as_str()!=Some("WAITING_APPROVAL")||!deps.is_empty(){return Err(Error::InvalidField);}}
            }
            graph.insert(tid.to_owned(),deps);
        }
        let mut complete=HashSet::new();
        while complete.len()<graph.len(){
            let ready:Vec<_>=graph.iter().filter(|(id,deps)|!complete.contains(*id)&&deps.iter().all(|d|complete.contains(d))).map(|(id,_)|id.clone()).collect();
            if ready.is_empty(){return Err(Error::InvalidField);}
            complete.extend(ready);
        }
    }
    Ok(v)
}
/// Verify an inert recovery receipt against an explicitly supplied *expected*
/// trusted doc ID. Digest alone is not authority: no marking synced or publishing.
pub fn validate_receipt(raw:&str,expected_doc:&str)->Result<Value,Error>{
    let v=parse_tree(raw,16384)?;
    let m=object(&v)?;
    exact_fields(m,&["version","request_id","doc_id","result","result_sha256"],&[])?;
    if m["version"].as_u64()!=Some(1)||!valid_id(string(m,"request_id")?)||expected_doc.is_empty()||string(m,"doc_id")?!=expected_doc{return Err(Error::InvalidField);}
    let result=object(&m["result"])?;
    if !["action","result","status"].iter().all(|x|result.contains_key(*x))||string(result,"action")?.is_empty(){return Err(Error::InvalidField);}
    if !["completed","error","failed"].contains(&string(result,"status")?){return Err(Error::InvalidField);}
    let digest=string(m,"result_sha256")?;
    let encoded=serde_json::to_vec(&m["result"]).map_err(|_|Error::InvalidJson)?;
    // serde_json's default ordered maps and compact UTF-8 serialization match
    // Python receipt canonical() on our restricted integer/string/boolean/null domain.
    if !hex(digest,64)||format!("{:x}",Sha256::digest(encoded))!=digest{return Err(Error::InvalidField);}
    if serde_json::to_vec(&v).map_err(|_|Error::InvalidJson)?.len()>16384{return Err(Error::RequestTooLarge);}
    Ok(v)
}

/// Recognize only legacy correction disposition labels as inert data.
/// Authorization requires authenticated actor, binding, token, checkpoint and
/// transaction state; none are evaluated here.
pub fn correction_disposition(choice:&str)->Result<&'static str,Error>{
    match choice {
        "pause"=>Ok("PAUSED"),
        "terminate"=>Ok("TERMINATED"),
        "switch_provider"=>Ok("LOCAL_PROVIDER_REVIEW"),
        "custom"=>Ok("LOCAL_INSTRUCTION_REVIEW"),
        _=>Err(Error::UnsupportedAction),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_validated_not_dispatchable(){
        let raw=r#"{"id":"sample-run01","action":"run","script":"echo synthetic","timeout_seconds":5}"#;
        assert_eq!(parse_request(Protocol::Chatgpt,raw),Err(Error::UnsupportedAction));
        let r=parse_extended_request(Protocol::Chatgpt,raw).unwrap();
        assert_eq!(r.fingerprint,"4dc72c5b0e4757dd250c06f36ce173d30ac30db7e6c9b953a06138e734b03655");
        assert!(matches!(r.action,ExtendedAction::Run{timeout_seconds:5,..}));
        for n in ["true","0","121","1.5"]{
            let raw=format!(r#"{{"id":"sample-run01","action":"run","script":"echo synthetic","timeout_seconds":{}}}"#,n);
            assert!(parse_extended_request(Protocol::Chatgpt,&raw).is_err());
        }
    }
    fn rust_request()->Value{
        serde_json::json!({"id":"sample-rust01","action":"run_rust","artifact":"verification-runner","artifact_sha256":"0".repeat(64),"argv_json":"[\"status\",\"--quiet\"]","cwd":"/root/projects/demo","timeout_seconds":30})
    }
    #[test]
    fn rust_request_domain_and_literal_args(){
        let data=rust_request(); let raw=data.to_string();
        assert_eq!(parse_request(Protocol::Chatgpt,&raw),Err(Error::UnsupportedAction));
        let r=parse_extended_request(Protocol::Chatgpt,&raw).unwrap();
        assert_eq!(r.device_requirement,DeviceRequirement::Background);
        assert!(matches!(r.action,ExtendedAction::RunRust{timeout_seconds:30,..}));
        assert_ne!(r.fingerprint,python_fingerprint(data.as_object().unwrap()).unwrap());
        let reordered=format!(r#"{{"timeout_seconds":30,"cwd":"/root/projects/demo","argv_json":"[\"status\",\"--quiet\"]","artifact_sha256":"{}","artifact":"verification-runner","action":"run_rust","id":"sample-rust01"}}"#,"0".repeat(64));
        // Test stable identity even when object keys are reordered.
        assert_eq!(parse_extended_request(Protocol::Chatgpt,&reordered).unwrap().fingerprint,r.fingerprint);
        for (key,value) in [
            ("artifact",serde_json::json!("another-runner")),
            ("artifact_sha256",serde_json::json!("1".repeat(64))),
            ("argv_json",serde_json::json!("[]")),
            ("cwd",serde_json::json!("/root/projects/another")),
            ("timeout_seconds",serde_json::json!(31))
        ]{let mut d=data.clone();d[key]=value;assert_ne!(parse_extended_request(Protocol::Chatgpt,&d.to_string()).unwrap().fingerprint,r.fingerprint);}
        assert_eq!(parse_rust_argv(r#"["--literal","a; b",""]"#).unwrap(),vec!["--literal","a; b",""]);
        assert_eq!(parse_rust_argv("[]").unwrap(),Vec::<String>::new());
        let mut background=data.clone();background["device_requirement"]=serde_json::json!("background");
        assert_eq!(parse_extended_request(Protocol::Chatgpt,&background.to_string()).unwrap().device_requirement,DeviceRequirement::Background);
        assert_eq!(parse_rust_argv(r#"["é"]"#).unwrap(),vec!["é"]);
    }
    #[test]
    fn rust_request_rejects_noncanonical_and_unsafe(){
        for argv in ["null","{}","[1]","[true]","[null]","[[]]","[{}]"," [\"x\"]","[\"x\", \"y\"]","[\"\\u0078\"]","[\"\\u0000\"]","[\"\\n\"]","[\"x\"]\n"]{
            assert!(parse_rust_argv(argv).is_err(),"accepted {argv:?}");
        }
        assert!(parse_rust_argv(&serde_json::to_string(&vec!["x";33]).unwrap()).is_err());
        assert!(parse_rust_argv(&serde_json::to_string(&vec!["x".repeat(1025)]).unwrap()).is_err());
        assert!(parse_rust_argv(&serde_json::to_string(&vec!["x".repeat(1024);9]).unwrap()).is_err());
        let data=rust_request();
        for (key,bad) in [
            ("artifact",serde_json::json!("../runner")),("artifact",serde_json::json!("-runner")),
            ("artifact",serde_json::json!("a".repeat(65))),
            ("artifact_sha256",serde_json::json!("A".repeat(64))),("artifact_sha256",serde_json::json!("0".repeat(63))),
            ("argv_json",serde_json::json!(["status"])),("argv_json",serde_json::json!("[1]")),
            ("cwd",serde_json::json!("/etc")),("cwd",serde_json::json!("demo")),
            ("cwd",serde_json::json!("/root/projects//demo")),("cwd",serde_json::json!("/root/projects/demo/")),
            ("cwd",serde_json::json!("/root/projects/demo/..")),("cwd",serde_json::json!("/root/projects/demo/.ssh")),
            ("timeout_seconds",serde_json::json!(0)),("timeout_seconds",serde_json::json!(121)),("timeout_seconds",serde_json::json!(1.0)),
            ("device_requirement",serde_json::json!("awake")),("device_requirement",serde_json::json!("authenticated")),
            ("script",serde_json::json!("echo forbidden")),("env",serde_json::json!({}))
        ]{let mut d=data.clone();d[key]=bad;assert!(parse_extended_request(Protocol::Chatgpt,&d.to_string()).is_err(),"accepted {key}");}
        for key in ["artifact","artifact_sha256","argv_json","cwd","timeout_seconds"]{
            let mut d=data.clone();d.as_object_mut().unwrap().remove(key);assert!(parse_extended_request(Protocol::Chatgpt,&d.to_string()).is_err(),"missing {key}");
        }
        let raw=data.to_string().replacen(r#""artifact":"#,r#""artifact":"duplicate","artifact":"#,1);
        assert_eq!(parse_extended_request(Protocol::Chatgpt,&raw),Err(Error::InvalidJson));
    }
    #[test]
    fn rust_request_gemini_and_duplicate_documents(){
        let mut data=rust_request(); let id=data.as_object_mut().unwrap().remove("id").unwrap(); data["request_id"]=id;
        let r=parse_extended_request(Protocol::Gemini,&data.to_string()).unwrap();
        assert_eq!(r.id,"sample-rust01");
        let (gs,ge)=Protocol::Gemini.markers();let (cs,ce)=Protocol::Chatgpt.markers();
        let doc=format!("{gs}\n{}\n{ge}\n{cs}\n{}\n{ce}\n",data,rust_request());
        assert_eq!(parse_extended_document(&doc),Err(Error::DuplicateId));
    }
    #[test]
    fn request_context_schemas(){
        for raw in [
            r#"{"id":"sample-ctx1","action":"context_snapshot","project":"demo","goal":"read source"}"#,
            r#"{"id":"sample-ctx1","action":"context_overview","root":"/root/projects/demo","max_chars":2000}"#,
            r#"{"id":"sample-ctx1","action":"context_search","query":"example","max_results":10}"#,
        ]{assert!(parse_extended_request(Protocol::Chatgpt,raw).is_ok());assert_eq!(parse_request(Protocol::Chatgpt,raw),Err(Error::UnsupportedAction));}
        for raw in [
            r#"{"id":"sample-ctx1","action":"context_snapshot","project":"../demo","goal":"read source"}"#,
            r#"{"id":"sample-ctx1","action":"context_snapshot","project":"demo","goal":" "}"#,
            r#"{"id":"sample-ctx1","action":"context_search","cwd":"/root/projects/a","root":"/root/projects/b"}"#,
            r#"{"id":"sample-ctx1","action":"context_search","root":"/root/projects/demo/.env"}"#,
        ]{assert!(parse_extended_request(Protocol::Chatgpt,raw).is_err());}
    }
    #[test]
    fn extended_document_keeps_framing_and_no_duplicates(){
        let (s,e)=Protocol::Gemini.markers();
        let text=format!("{s}\n{{\"request_id\":\"sample-ctx1\",\"action\":\"context_snapshot\",\"project\":\"demo\",\"goal\":\"test\"}}\n{e}\n");
        assert_eq!(parse_extended_document(&text).unwrap().len(),1);
        assert_eq!(parse_extended_document(&(text.clone()+&text)),Err(Error::DuplicateId));
        assert_eq!(parse_document(&text),Err(Error::UnsupportedAction));
    }
    fn dag()->Value{
        serde_json::json!({"schema_version":2,"objectives":[{"id":"demo","title":"example","root":"/root/projects/demo","tasks":[{"id":"a","path":"a.txt","sha256":"0".repeat(64),"depends_on":[]},{"id":"b","path":"b.txt","sha256":"1".repeat(64),"depends_on":["a"]}]}]})
    }
    #[test]
    fn manifest_dependencies_and_strict_gate(){
        let d=dag();
        assert!(validate_manifest(&d.to_string(),true).is_ok());
        assert!(validate_manifest(&d.to_string(),false).is_err());
        let mut c=d.clone();c["objectives"][0]["tasks"][0]["depends_on"]=serde_json::json!(["b"]);
        assert!(validate_manifest(&c.to_string(),true).is_err());
        let mut missing=d.clone();missing["objectives"][0]["tasks"][1]["depends_on"]=serde_json::json!(["z"]);
        assert!(validate_manifest(&missing.to_string(),true).is_err());
        let mut wrong=d.clone();wrong["objectives"][0]["tasks"][1]["initial_status"]=serde_json::json!("WAITING_APPROVAL");
        assert!(validate_manifest(&wrong.to_string(),true).is_err());
        let mut path=d;path["objectives"][0]["tasks"][0]["path"]=serde_json::json!("../secret");
        assert!(validate_manifest(&path.to_string(),true).is_err());
    }
    #[test]
    fn receipt_python_digest_and_scope(){
        let r=r#"{"version":1,"request_id":"sample-001","doc_id":"synthetic-doc","result":{"action":"read_file","result":{"content":"démo"},"status":"completed"},"result_sha256":"efdf81ed21d79fc4202d09d0489bae5c394a178028a900178755d38bd072b48e"}"#;
        assert!(validate_receipt(r,"synthetic-doc").is_ok());
        assert!(validate_receipt(r,"wrong-doc").is_err());
        assert!(validate_receipt(&r.replace("démo","changed"),"synthetic-doc").is_err());
        assert!(validate_receipt(&r.replace("\"content\":","\"content\":\"duplicate\",\"content\":"),"synthetic-doc").is_err());
    }
    #[test]
    fn correction_data_is_not_approval(){
        assert_eq!(correction_disposition("pause"),Ok("PAUSED"));
        assert_eq!(correction_disposition("switch_provider"),Ok("LOCAL_PROVIDER_REVIEW"));
        assert_eq!(correction_disposition("approve_task"),Err(Error::UnsupportedAction));
        assert_eq!(correction_disposition("retry"),Err(Error::UnsupportedAction));
    }
    #[test]
    fn device_requirements_are_inert_and_legacy_bounded(){
        for (value,expected) in [("background",DeviceRequirement::Background),("awake",DeviceRequirement::Awake),("authenticated",DeviceRequirement::Authenticated)] {
            let raw=serde_json::json!({"id":"sample-run01","action":"run","script":"echo synthetic","device_requirement":value}).to_string();
            assert_eq!(parse_extended_request(Protocol::Chatgpt,&raw).unwrap().device_requirement,expected);
            assert_eq!(parse_request(Protocol::Chatgpt,&raw),Err(Error::UnsupportedAction));
        }
        for value in ["awake","authenticated","invalid"]{
            let raw=serde_json::json!({"id":"sample-run01","action":"list_files","device_requirement":value}).to_string();
            assert_eq!(parse_extended_request(Protocol::Chatgpt,&raw),Err(Error::InvalidField));
        }
        let raw=r#"{"id":"sample-run01","action":"list_files","device_requirement":"background"}"#;
        assert_eq!(parse_extended_request(Protocol::Chatgpt,raw).unwrap().device_requirement,DeviceRequirement::Background);
        assert_eq!(parse_request(Protocol::Chatgpt,raw),Err(Error::UnexpectedField));
    }

}
