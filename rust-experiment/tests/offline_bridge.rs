//! End-to-end synthetic admission and receipt test.
//! This does not read a real project or execute a request.
use eclipse_bridge_rust_experiment::{protocol::{parse_document, format_offline_response, Protocol}, queue::{Queue, Enqueue, Mode, RetryPolicy}};
use serde_json::json;
#[test]
fn synthetic_request_to_receipt_without_executing() {
    let doc = r#"<<<ECLIPSE_BRIDGE_REQUEST_V1>>>
{"id":"synthetic_req_0001","action":"list_files","path":"/root/projects/sample"}
<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>"#;
    let requests = parse_document(doc).unwrap();
    assert_eq!(requests.len(),1);
    let req=&requests[0];
    let mut queue=Queue::memory().unwrap();
    let payload=serde_json::to_string(&req.payload).unwrap();
    assert_eq!(queue.enqueue(&req.id,&req.fingerprint,&payload,0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).unwrap(), Enqueue::Inserted);
    assert_eq!(queue.enqueue(&req.id,&req.fingerprint,&payload,0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).unwrap(), Enqueue::Duplicate);
    let job=queue.claim(Mode::LegacyFifo,"offline-worker",100,10).unwrap().unwrap();
    assert_eq!(job.id,req.id);
    let receipt=format_offline_response(Protocol::Chatgpt,&req.id,&json!({"status":"completed","offline_fixture":true,"result":{"files":[]}})).unwrap();
    assert!(queue.finish(&job,101,true,&receipt).unwrap());
    assert!(receipt.contains("synthetic_req_0001"));
    assert!(queue.claim(Mode::LegacyFifo,"offline-worker",102,10).unwrap().is_none());
}

#[cfg(target_os="linux")]
#[test]
fn fake_document_fixture_roundtrip_with_repoll() {
    use eclipse_bridge_rust_experiment::{docs_sync::{self, Transport, Snapshot, TextRun, Patch, Poller, Poll, Outcome}, runner::{FixtureRoot, Fixture, RunLimits}};
    struct FakeDoc { text: String, rev: usize, writes: usize }
    impl Transport for FakeDoc {
        fn revision(&mut self, _: &str) -> docs_sync::Result<Option<String>> { Ok(Some(self.rev.to_string())) }
        fn fetch(&mut self, id: &str) -> docs_sync::Result<Snapshot> {
            Ok(Snapshot{id:id.into(), title:"Synthetic fixture only".into(),revision:self.rev.to_string(),runs:vec![TextRun{start:1,end:1+self.text.encode_utf16().count(),text:self.text.clone()}]})
        }
        fn guarded_update(&mut self,id:&str,p:&Patch)->docs_sync::Result<String>{
            if p.required_revision!=self.rev.to_string(){return Err(docs_sync::Error::Conflict);}
            let mut body:Vec<u16>=self.text.encode_utf16().collect();
            body.splice(p.start-1..p.end-1,p.insert.encode_utf16());
            self.text=String::from_utf16(&body).map_err(|_|docs_sync::Error::InvalidDocument)?;
            self.rev+=1;self.writes+=1;Ok(id.into())
        }
    }
    let text=format!("Synthetic 🌿\n{}\nold\n{}\n<<<ECLIPSE_BRIDGE_REQUEST_V1>>>\n{{\"id\":\"fixture_roundtrip_01\",\"action\":\"list_files\",\"path\":\"/root/projects/synthetic\"}}\n<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>\n",docs_sync::CHAT_START,docs_sync::CHAT_END);
    let mut doc=FakeDoc{text,rev:1,writes:0};
    let mut poller=Poller::default();
    let mut queue=Queue::memory().unwrap();
    fn admit(q:&mut Queue, body:&str)->docs_sync::Result<()> {
        for r in parse_document(body).map_err(|_|docs_sync::Error::Intake)? {
            let payload=serde_json::to_string(&r.payload).map_err(|_|docs_sync::Error::Intake)?;
            if q.enqueue(&r.id,&r.fingerprint,&payload,0,Mode::LegacyFifo,&[],RetryPolicy::NeverReplay,1).map_err(|_|docs_sync::Error::Intake)?==Enqueue::FingerprintConflict {return Err(docs_sync::Error::Intake);}
        } Ok(())
    }
    assert_eq!(poller.poll(&mut doc,"fixture-doc",|body|admit(&mut queue,body)).unwrap(),Poll::Processed);
    assert_eq!(poller.poll(&mut doc,"fixture-doc",|_|panic!("unchanged revision")).unwrap(),Poll::Unchanged);
    let job=queue.claim(Mode::LegacyFifo,"fixture-worker",0,30).unwrap().unwrap();
    // Deliberately execute a fixed synthetic fixture, NOT the document's action.
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir=std::env::temp_dir().join(format!("bridge-rust-integration-{}-{stamp}",std::process::id()));
    let f=FixtureRoot::create(&dir).unwrap();
    let r=f.run_fixture(std::path::Path::new("."),Fixture::Success,RunLimits::default()).unwrap();
    assert_eq!(r.exit_code,Some(0));
    std::fs::remove_dir_all(&dir).unwrap();
    let receipt=json!({"status":"completed","offline_fixture":true,"result":{"exit_code":r.exit_code,"output":String::from_utf8_lossy(&r.stdout)}});
    assert!(queue.finish(&job,1,true,&receipt.to_string()).unwrap());
    assert_eq!(docs_sync::sync_chatgpt(&mut doc,"fixture-doc",&job.id,&receipt).unwrap(),Outcome::Applied);
    assert_eq!(docs_sync::sync_chatgpt(&mut doc,"fixture-doc",&job.id,&receipt).unwrap(),Outcome::Unchanged);
    assert_eq!(doc.writes,1);
    assert_eq!(poller.poll(&mut doc,"fixture-doc",|body|admit(&mut queue,body)).unwrap(),Poll::Processed);
    assert!(queue.claim(Mode::LegacyFifo,"fixture-worker",2,30).unwrap().is_none());
    assert!(doc.text.contains("Synthetic 🌿"));
    assert!(doc.text.contains("<<<ECLIPSE_BRIDGE_REQUEST_V1>>>"));
}
