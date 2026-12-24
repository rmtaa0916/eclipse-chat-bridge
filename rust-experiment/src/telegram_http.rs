//! Telegram Bot API request/response foundation. Tests use MOCK HTTP ONLY.
//! Fixed HTTPS origin, explicit staging-only native transport constructor;
//! no credential loading, no production poller or execution.
use crate::approval_journal::{self as journal,Journal,Scope,Ticket,Inbound,Delivery,Choice,Kind,State};
use serde::de::{self,Deserialize,Deserializer,Visitor,MapAccess,SeqAccess};
use serde_json::{json,Map,Value};
use std::{fmt,collections::BTreeSet};

const ORIGIN:&str="https://api.telegram.org";
const MAX_RESPONSE:usize=256_000;
const MAX_UPDATES:usize=32;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Method{GetMe,GetChat,GetWebhookInfo,GetUpdates,SendMessage,AnswerCallbackQuery}
impl Method{fn name(self)->&'static str{match self{
    Self::GetMe=>"getMe",Self::GetChat=>"getChat",Self::GetWebhookInfo=>"getWebhookInfo",Self::GetUpdates=>"getUpdates",Self::SendMessage=>"sendMessage",Self::AnswerCallbackQuery=>"answerCallbackQuery"
}} fn write(self)->bool{matches!(self,Self::SendMessage|Self::AnswerCallbackQuery)}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Issue{Identity,UnsafeResponse,TooLarge,Transport,RateLimit,Conflict,Rejected,WriteUncertain,Journal}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Diagnostic{pub method:Method,pub issue:Issue}
type Result<T>=std::result::Result<T,Diagnostic>;
/// No Debug: URL/body never printed. Contract requires HTTPS, no redirects,
/// bounded response, fixed deadline; never log URL or body.
pub struct HttpRequest{
    pub method:Method,pub url:String,pub body:Vec<u8>,pub timeout_seconds:u64,
    pub allow_redirects:bool,pub max_response_bytes:usize,
}
pub struct HttpResponse{pub status:u16,pub effective_url:String,pub body:Vec<u8>}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TransportFailure{Unavailable,Timeout}
pub trait HttpTransport{fn post(&mut self,req:HttpRequest)->std::result::Result<HttpResponse,TransportFailure>;}
pub struct Adapter<T>{transport:T,bot:i64,owner:i64,chat:i64}
pub struct SentDecision{pub scope:Scope,pub ticket:Ticket}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RouteStatus{Empty,Complete,PendingUnrelated,PendingStorage}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct PollReport{pub status:RouteStatus,pub accepted:usize,pub refused:usize,pub custom_text_required:usize}
fn diag(method:Method,issue:Issue)->Diagnostic{Diagnostic{method,issue}}
fn int(v:&Value,key:&str)->Option<i64>{v.get(key)?.as_i64()}
fn yes(v:&Value,k:&str)->bool{v.get(k).and_then(Value::as_bool)==Some(true)}
fn no(v:&Value,k:&str)->bool{v.get(k).and_then(Value::as_bool)==Some(false)}
fn string<'a>(v:&'a Value,k:&str)->Option<&'a str>{v.get(k)?.as_str()}
fn obj(v:&Value)->bool{v.is_object()}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn forwarded(v:&Value)->bool{
    ["forward_origin","forward_from","forward_from_chat","forward_sender_name","forward_date","forward_from_message_id","sender_chat","via_bot","external_reply","business_connection_id","is_automatic_forward"].iter().any(|k|v.get(k).is_some())
}
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict{
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V{
            type Value=Strict;
            fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("unique-key JSON")}
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->std::result::Result<Self::Value,A::Error>{let mut m=Map::new();while let Some((k,v))=a.next_entry::<String,Strict>()?{if m.insert(k,v.0).is_some(){return Err(de::Error::custom("duplicate key"))}}Ok(Strict(Value::Object(m)))}
            fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->std::result::Result<Self::Value,A::Error>{let mut v=Vec::new();while let Some(x)=a.next_element::<Strict>()?{v.push(x.0);}Ok(Strict(Value::Array(v)))}
            fn visit_i64<E:de::Error>(self,x:i64)->std::result::Result<Self::Value,E>{Ok(Strict(Value::from(x)))}
            fn visit_u64<E:de::Error>(self,x:u64)->std::result::Result<Self::Value,E>{Ok(Strict(Value::from(x)))}
            fn visit_f64<E:de::Error>(self,x:f64)->std::result::Result<Self::Value,E>{if !x.is_finite(){return Err(E::custom("nonfinite"))}Ok(Strict(Value::from(x)))}
            fn visit_bool<E:de::Error>(self,x:bool)->std::result::Result<Self::Value,E>{Ok(Strict(Value::from(x)))}
            fn visit_str<E:de::Error>(self,x:&str)->std::result::Result<Self::Value,E>{Ok(Strict(Value::from(x)))}
            fn visit_unit<E:de::Error>(self)->std::result::Result<Self::Value,E>{Ok(Strict(Value::Null))}
        }
        d.deserialize_any(V)
    }
}
const APPROVAL:&[(Choice,&str)]=&[(Choice::Approve,"Approve"),(Choice::Deny,"Deny")];
const CORRECTION:&[(Choice,&str)]=&[(Choice::Inspect,"Inspect"),(Choice::Pause,"Pause"),(Choice::Terminate,"Terminate"),(Choice::SwitchProvider,"Review provider"),(Choice::Retry,"Request fresh retry"),(Choice::Custom,"Enter instructions"),(Choice::Deny,"Deny")];
fn choices(k:Kind)->&'static[(Choice,&'static str)]{match k{Kind::Approval=>APPROVAL,Kind::Correction=>CORRECTION}}
fn word_choice(s:&str)->Option<Choice>{Some(match s.to_ascii_lowercase().as_str(){"approve"=>Choice::Approve,"deny"=>Choice::Deny,"inspect"=>Choice::Inspect,"pause"=>Choice::Pause,"terminate"=>Choice::Terminate,"switch_provider"=>Choice::SwitchProvider,"retry"=>Choice::Retry,"custom"=>Choice::Custom,_=>return None})}
fn select(s:&str,k:Kind)->Option<Choice>{
    let c=if s.len()==1&&s.as_bytes()[0].is_ascii_digit(){s.parse::<usize>().ok().and_then(|i|i.checked_sub(1)).and_then(|i|choices(k).get(i)).map(|(c,_)|*c)?}else{word_choice(s)?};
    choices(k).iter().any(|(a,_)|*a==c).then_some(c)
}
impl<T:HttpTransport> Adapter<T>{
    /// Inert synthetic credential built from a numeric fixture bot ID. This
    /// constructor cannot load or accept real tokens.
    pub fn new_mock(transport:T,bot:i64,owner:i64,chat:i64)->Result<Self>{
        if bot<=0||owner<=0||chat!=owner||bot==owner{return Err(diag(Method::GetMe,Issue::Identity));}
        Ok(Self{transport,bot,owner,chat})
    }
    fn call(&mut self,method:Method,body:Value)->Result<Value>{
        let url=format!("{ORIGIN}/bot{}:INVALID_RUST_FIXTURE_ONLY/{}",self.bot,method.name());
        let fail=|issue|diag(method,if method.write(){Issue::WriteUncertain}else{issue});
        let body=serde_json::to_vec(&body).map_err(|_|fail(Issue::UnsafeResponse))?;
        let response=self.transport.post(HttpRequest{method,url:url.clone(),body,timeout_seconds:if method==Method::GetUpdates{15}else{10},allow_redirects:false,max_response_bytes:MAX_RESPONSE}).map_err(|_|fail(Issue::Transport))?;
        if response.effective_url!=url{return Err(fail(Issue::UnsafeResponse));}
        if response.status==409{return Err(fail(Issue::Conflict));}
        if response.status==429{return Err(fail(Issue::RateLimit));}
        if response.status!=200{return Err(fail(Issue::Rejected));}
        if response.body.len()>MAX_RESPONSE{return Err(fail(Issue::TooLarge));}
        let Strict(v)=serde_json::from_slice(&response.body).map_err(|_|fail(Issue::UnsafeResponse))?;
        if !yes(&v,"ok"){return Err(fail(Issue::Rejected));}
        v.get("result").cloned().ok_or_else(||fail(Issue::UnsafeResponse))
    }
    fn preflight(&mut self)->Result<()>{
        let me=self.call(Method::GetMe,json!({}))?;
        if int(&me,"id")!=Some(self.bot)||!yes(&me,"is_bot"){return Err(diag(Method::GetMe,Issue::Identity));}
        let chat=self.call(Method::GetChat,json!({"chat_id":self.chat}))?;
        if !self.private_chat(&chat){return Err(diag(Method::GetChat,Issue::Identity));}
        let hook=self.call(Method::GetWebhookInfo,json!({}))?;
        if string(&hook,"url")!=Some(""){return Err(diag(Method::GetWebhookInfo,Issue::Identity));}
        Ok(())
    }
    fn private_chat(&self,v:&Value)->bool{int(v,"id")==Some(self.chat)&&string(v,"type")==Some("private")}
    fn source(&self,v:&Value,id:Option<i64>)->bool{
        obj(v)&&!forwarded(v)&&int(v,"message_id").is_some_and(|m|m>0&&id.is_none_or(|i|i==m))
        &&int(v,"date").is_some_and(|d|d>0)
        &&v.get("chat").is_some_and(|c|self.private_chat(c))
        &&v.get("from").is_some_and(|f|int(f,"id")==Some(self.bot)&&yes(f,"is_bot"))
    }
    /// Durably reserve exact draft before sending; a lost or malformed ack
    /// leaves SENDING and a repeated attempt fails before any write.
    /// Only a fixed synthetic decision notice is generated, no arbitrary text.
    pub fn send_and_issue(&mut self,j:&mut Journal,draft:&Scope,now:u64)->Result<SentDecision>{
        self.preflight()?;
        if draft.owner_id!=self.owner||draft.chat_id!=self.chat||draft.decision_id.len()>48{return Err(diag(Method::SendMessage,Issue::Identity));}
        j.reserve_telegram(self.bot,draft,now).map_err(|_|diag(Method::SendMessage,Issue::Journal))?;
        let keys=choices(draft.kind).iter().enumerate().map(|(i,(_,name))|json!([{"text":name,"callback_data":format!("agd:{}:{}",draft.decision_id,i+1)}])).collect::<Vec<_>>();
        let text=format!("Decision required. Reply directly to this message: DECISION {}: <choice>.",draft.decision_id);
        let sent=self.call(Method::SendMessage,json!({"chat_id":self.chat,"text":&text,"reply_markup":{"inline_keyboard":keys}}))?;
        if !self.source(&sent,None)||string(&sent,"text")!=Some(text.as_str()){return Err(diag(Method::SendMessage,Issue::WriteUncertain));}
        let mut scope=draft.clone();scope.source_message_id=int(&sent,"message_id").ok_or_else(||diag(Method::SendMessage,Issue::WriteUncertain))?;
        j.confirm_telegram(self.bot,&scope).map_err(|_|diag(Method::SendMessage,Issue::WriteUncertain))?;
        let ticket=j.issue(&scope,now).map_err(|_|diag(Method::SendMessage,Issue::WriteUncertain))?;
        Ok(SentDecision{scope,ticket})
    }
    /// One bounded mock poll. Stop at unrelated/shared traffic or storage error;
    /// never acknowledge past an unresolved head. Cursor persists after each
    /// handled candidate; journal replay protection covers crash before cursor.
    /// Caller supplies current, locally validated scope & ticket, not update data.
    pub fn poll_and_route(&mut self,j:&mut Journal,scope:&Scope,ticket:&Ticket,now:u64)->Result<PollReport>{
        self.preflight()?;
        if scope.owner_id!=self.owner||scope.chat_id!=self.chat||!j.confirmed_telegram(self.bot,scope).map_err(|_|diag(Method::GetUpdates,Issue::Journal))?||!hex(&ticket.nonce,32)||!hex(&ticket.scope_digest,64){return Err(diag(Method::GetUpdates,Issue::Identity));}
        let cursor=j.telegram_cursor(self.bot).map_err(|_|diag(Method::GetUpdates,Issue::Journal))?;
        let result=self.call(Method::GetUpdates,json!({"offset":cursor,"limit":MAX_UPDATES,"timeout":5,"allowed_updates":["message","callback_query"]}))?;
        let rows=result.as_array().ok_or_else(||diag(Method::GetUpdates,Issue::UnsafeResponse))?;
        if rows.len()>MAX_UPDATES{return Err(diag(Method::GetUpdates,Issue::TooLarge));}
        let mut seen=BTreeSet::new();
        let mut ordered=Vec::new();
        for u in rows{
            let n=int(u,"update_id").filter(|n|*n>0&&*n<i64::MAX).ok_or_else(||diag(Method::GetUpdates,Issue::UnsafeResponse))?;
            if !seen.insert(n){return Err(diag(Method::GetUpdates,Issue::UnsafeResponse));}
            ordered.push((n,u));
        }
        ordered.sort_by_key(|(n,_)|*n);
        let mut report=PollReport{status:if rows.is_empty(){RouteStatus::Empty}else{RouteStatus::Complete},accepted:0,refused:0,custom_text_required:0};
        for (n,u) in ordered{
            if n<cursor{continue;}
            match self.normalize(u,scope,ticket,n){
                Candidate::Unrelated=>{report.status=RouteStatus::PendingUnrelated;break;}
                Candidate::Refused=>report.refused+=1,
                Candidate::TextRequired=>report.custom_text_required+=1,
                Candidate::Ready(msg)=>match j.resolve(scope,&msg,now){
                    Ok(State::Approved|State::Denied|State::CorrectionHeld)=>report.accepted+=1,
                    Err(journal::Error::Storage|journal::Error::UnsafeState|journal::Error::Conflict)=>{report.status=RouteStatus::PendingStorage;break;}
                    _=>report.refused+=1,
                }
            }
            j.advance_telegram(self.bot,n+1).map_err(|_|diag(Method::GetUpdates,Issue::Journal))?;
        }
        Ok(report)
    }
    fn normalize(&self,u:&Value,scope:&Scope,ticket:&Ticket,n:i64)->Candidate{
        if let Some(c)=u.get("callback_query"){
            let Some(data)=string(c,"data")else{return Candidate::Unrelated;};
            let tokens:Vec<_>=data.split(':').collect();
            if !data.starts_with("agd:")&&!data.starts_with("brc1:"){return Candidate::Unrelated;}
            // Do not acknowledge another decision on a shared bot.
            if tokens.len()!=3{return Candidate::Refused;}
            if tokens[0]=="agd"&&tokens[1]!=scope.decision_id{return Candidate::Unrelated;}
            if tokens[0]=="brc1"&&tokens[1]!=ticket.nonce{return Candidate::Unrelated;}
            if u.get("message").is_some()||!string(c,"id").is_some_and(|v|!v.is_empty()&&v.len()<=128)||forwarded(c)||!c.get("from").is_some_and(|f|int(f,"id")==Some(self.owner)&&no(f,"is_bot"))||!c.get("message").is_some_and(|m|self.source(m,Some(scope.source_message_id))){return Candidate::Refused;}
            let Some(choice)=select(tokens[2],scope.kind)else{return Candidate::Refused;};
            if tokens[0]=="brc1"&&scope.kind!=Kind::Correction{return Candidate::Refused;}
            if choice==Choice::Custom{return Candidate::TextRequired;}
            return Candidate::Ready(Inbound{update_id:n,sender_id:self.owner,chat_id:self.chat,source_message_id:scope.source_message_id,reply_message_id:None,reply_to_message_id:None,delivery:Delivery::Callback,forwarded:false,sender_is_bot:false,anonymous_sender:false,nonce:ticket.nonce.clone(),decision_id:scope.decision_id.clone(),scope_digest:ticket.scope_digest.clone(),choice,custom:None});
        }
        let Some(m)=u.get("message")else{return Candidate::Unrelated;};
        let Some(text)=string(m,"text")else{return Candidate::Unrelated;};
        let custom=text.strip_prefix("BRIDGE instruction:").or_else(||text.strip_prefix("Modify instructions:"));
        let choice=if custom.is_some(){Some(Choice::Custom)}else if let Some(body)=text.strip_prefix("DECISION "){
            let Some((id,body))=body.split_once(':')else{return Candidate::Refused;};
            if id!=scope.decision_id{return Candidate::Unrelated;}
            select(body.trim(),scope.kind)
        }else{return Candidate::Unrelated;};
        if forwarded(m)||!int(m,"date").is_some_and(|d|d>0)||!m.get("from").is_some_and(|f|int(f,"id")==Some(self.owner)&&no(f,"is_bot"))||!m.get("chat").is_some_and(|c|self.private_chat(c))
            ||!m.get("reply_to_message").is_some_and(|s|self.source(s,Some(scope.source_message_id))){return Candidate::Refused;}
        let Some(choice)=choice else{return Candidate::Refused;};
        let Some(mid)=int(m,"message_id").filter(|id|*id>scope.source_message_id)else{return Candidate::Refused;};
        if choice==Choice::Custom&&(scope.kind!=Kind::Correction||custom.is_none()){return Candidate::TextRequired;}
        Candidate::Ready(Inbound{update_id:n,sender_id:self.owner,chat_id:self.chat,source_message_id:scope.source_message_id,reply_message_id:Some(mid),reply_to_message_id:Some(scope.source_message_id),delivery:Delivery::Reply,forwarded:false,sender_is_bot:false,anonymous_sender:false,nonce:ticket.nonce.clone(),decision_id:scope.decision_id.clone(),scope_digest:ticket.scope_digest.clone(),choice,custom:custom.map(|s|s.trim().to_owned())})
    }
}
/// Native TLS transport for explicit local staging only. No token discovery,
/// file reads or logging. No live calls are used by tests. Ureq emits URL
/// details at debug/trace, so the dependency log max level is capped at INFO
/// at compile time and the constructor checks that invariant.
pub struct StagingTlsTransport{bot:i64,token:String}
impl Adapter<StagingTlsTransport>{
    pub fn new_native_staging(bot:i64,owner:i64,chat:i64,local_token:String,explicit_staging:bool)->Result<Self>{
        if !explicit_staging||log::STATIC_MAX_LEVEL>log::LevelFilter::Info{
            return Err(diag(Method::GetMe,Issue::Identity));
        }
        let valid=local_token.split_once(':').is_some_and(|(b,t)|
            b==bot.to_string()&&(20..=128).contains(&t.len())&&t.bytes().all(|v|v.is_ascii_alphanumeric()||v==b'_'||v==b'-'));
        if !valid{return Err(diag(Method::GetMe,Issue::Identity));}
        Self::new_mock(StagingTlsTransport{bot,token:local_token},bot,owner,chat)
    }
}
impl HttpTransport for StagingTlsTransport{
    fn post(&mut self,req:HttpRequest)->std::result::Result<HttpResponse,TransportFailure>{
        use std::io::Read;
        use std::time::Duration;
        // Validate abstract request, then use a freshly built *exact* endpoint.
        // Neither arbitrary URLs nor credential-bearing redirect responses leave
        // this function. Fresh agent + disabled pooling avoids unknown-ack retry.
        let expected=format!("{ORIGIN}/bot{}:INVALID_RUST_FIXTURE_ONLY/{}",self.bot,req.method.name());
        if req.url!=expected||req.allow_redirects||req.max_response_bytes>MAX_RESPONSE||req.max_response_bytes==0
            ||!(1..=15).contains(&req.timeout_seconds)||req.body.len()>16_384||log::STATIC_MAX_LEVEL>log::LevelFilter::Info{
            return Err(TransportFailure::Unavailable);
        }
        let actual=format!("{ORIGIN}/bot{}/{}",self.token,req.method.name());
        let agent=ureq::AgentBuilder::new().https_only(true).try_proxy_from_env(false).redirects(0)
            .max_idle_connections(0).max_idle_connections_per_host(0)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(req.timeout_seconds))
            .timeout_write(Duration::from_secs(req.timeout_seconds))
            .timeout(Duration::from_secs(req.timeout_seconds)).build();
        let response=match agent.post(&actual).set("Accept","application/json").set("Content-Type","application/json").send_bytes(&req.body){
            Ok(r)=>r,Err(ureq::Error::Status(_,r))=>r,
            Err(ureq::Error::Transport(_))=>return Err(TransportFailure::Unavailable),
        };
        if response.get_url()!=actual{return Err(TransportFailure::Unavailable);}
        let status=response.status();
        let mut body=Vec::new();
        response.into_reader().take((req.max_response_bytes+1) as u64).read_to_end(&mut body).map_err(|_|TransportFailure::Unavailable)?;
        // Return harmless logical URL, not the credential-bearing actual path.
        Ok(HttpResponse{status,effective_url:expected,body})
    }
}
enum Candidate{Unrelated,Refused,TextRequired,Ready(Inbound)}
#[cfg(test)]
mod tests{
    use super::*;
    use std::{collections::VecDeque,path::PathBuf,fs};
    #[derive(Clone)]
    enum Fake{Result(Value),Raw(String),Redirect,Timeout,Status(u16)}
    #[derive(Default)]
    struct Http{queue:VecDeque<(Method,Fake)>,writes:usize,offsets:Vec<i64>}
    impl HttpTransport for Http{
        fn post(&mut self,r:HttpRequest)->std::result::Result<HttpResponse,TransportFailure>{
            assert_eq!(r.url,format!("{ORIGIN}/bot100:INVALID_RUST_FIXTURE_ONLY/{}",r.method.name()));
            assert!(!r.allow_redirects);assert!(r.timeout_seconds<=15);assert_eq!(r.max_response_bytes,MAX_RESPONSE);
            let body:Value=serde_json::from_slice(&r.body).unwrap();
            if r.method.write(){self.writes+=1;}
            if r.method==Method::GetUpdates{self.offsets.push(int(&body,"offset").unwrap());}
            let (m,v)=self.queue.pop_front().expect("unexpected call");
            assert_eq!(r.method,m);
            let mk=|status,body:Vec<u8>,url|HttpResponse{status,body,effective_url:url};
            Ok(match v{
                Fake::Result(v)=>mk(200,json!({"ok":true,"result":v}).to_string().into_bytes(),r.url),
                Fake::Raw(s)=>mk(200,s.into_bytes(),r.url),
                Fake::Redirect=>mk(200,vec![],"https://untrusted.invalid/".into()),
                Fake::Timeout=>return Err(TransportFailure::Timeout),
                Fake::Status(n)=>mk(n,vec![],r.url),
            })
        }
    }
    impl Http{
        fn push(&mut self,m:Method,f:Fake){self.queue.push_back((m,f));}
        fn verify(&mut self){
            self.push(Method::GetMe,Fake::Result(json!({"id":100,"is_bot":true})));
            self.push(Method::GetChat,Fake::Result(json!({"id":77,"type":"private"})));
            self.push(Method::GetWebhookInfo,Fake::Result(json!({"url":""})));
        }
    }
    struct Temp(PathBuf);
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn fixture()->(Temp,Journal,Adapter<Http>,Scope){
        let p=std::env::temp_dir().join(format!("telegram-mock-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let j=Journal::create(&p,77,77).unwrap();
        let adapter=Adapter::new_mock(Http::default(),100,77,77).unwrap();
        let draft=Scope{decision_id:"mock-dec01".into(),request_id:"mock-req01".into(),fingerprint:"a".repeat(64),action:"run".into(),origin_uuid:"12345678-1234-1234-1234-123456789abc".into(),checkpoint_hash:"b".repeat(64),owner_id:77,chat_id:77,source_message_id:0,kind:Kind::Approval,issued_at:100,expires_at:200};
        (Temp(p),j,adapter,draft)
    }
    fn source()->Value{json!({"message_id":400,"date":101,"chat":{"id":77,"type":"private"},"from":{"id":100,"is_bot":true},"text":"Decision required. Reply directly to this message: DECISION mock-dec01: <choice>."})}
    fn callback(n:i64,data:&str)->Value{json!({"update_id":n,"callback_query":{"id":"mock-cb","from":{"id":77,"is_bot":false},"message":source(),"data":data}})}
    fn reply(n:i64,text:&str)->Value{json!({"update_id":n,"message":{"message_id":401,"date":110,"from":{"id":77,"is_bot":false},"chat":{"id":77,"type":"private"},"reply_to_message":source(),"text":text}})}
    fn send(j:&mut Journal,a:&mut Adapter<Http>,d:&Scope)->SentDecision{
        a.transport.verify();a.transport.push(Method::SendMessage,Fake::Result(source()));
        a.send_and_issue(j,d,100).unwrap()
    }
    fn poll(j:&mut Journal,a:&mut Adapter<Http>,s:&SentDecision,rows:Value)->Result<PollReport>{
        a.transport.verify();a.transport.push(Method::GetUpdates,Fake::Result(rows));a.poll_and_route(j,&s.scope,&s.ticket,111)
    }
    #[test]
    fn exact_http_and_owner_callback_routes_once(){
        let (_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        let c=callback(12,"agd:mock-dec01:1");
        let r=poll(&mut j,&mut a,&s,json!([c.clone()])).unwrap();
        assert_eq!(r.accepted,1);assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::Approved));
        let r=poll(&mut j,&mut a,&s,json!([c])).unwrap();
        assert_eq!(r.accepted,0);assert_eq!(a.transport.offsets,vec![0,13]);
        assert_eq!(a.transport.writes,1);
    }
    #[test]
    fn uncertain_send_is_durable_and_never_replayed(){
        let(f,mut j,mut a,d)=fixture();
        a.transport.verify();a.transport.push(Method::SendMessage,Fake::Timeout);
        assert!(matches!(a.send_and_issue(&mut j,&d,100),Err(Diagnostic{issue:Issue::WriteUncertain,..})));
        drop(j);let mut j=Journal::open(&f.0,77,77).unwrap();
        a.transport.verify();
        assert!(matches!(a.send_and_issue(&mut j,&d,101),Err(Diagnostic{issue:Issue::Journal,..})));
        assert_eq!(a.transport.writes,1);
    }
    #[test]
    fn spoofed_reply_callback_and_forward_refused(){
        let(_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        let mut x=callback(1,"agd:mock-dec01:1");x["callback_query"]["from"]["id"]=json!(78);
        let mut y=reply(2,"DECISION mock-dec01: approve");y["message"]["forward_origin"]=json!({"type":"user"});
        let mut z=callback(3,"agd:mock-dec01:1");z["callback_query"]["message"]["from"]["id"]=json!(101);
        let mut q=reply(4,"DECISION mock-dec01: approve");q["message"]["reply_to_message"]["message_id"]=json!(399);
        let r=poll(&mut j,&mut a,&s,json!([x,y,z,q])).unwrap();
        assert_eq!(r.refused,4);assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::Pending));
    }
    #[test]
    fn correct_reply_denies_and_replay_remains_terminal(){
        let(_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        assert_eq!(poll(&mut j,&mut a,&s,json!([reply(5,"DECISION mock-dec01: deny")])).unwrap().accepted,1);
        assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::Denied));
        let r=poll(&mut j,&mut a,&s,json!([callback(6,"agd:mock-dec01:1")])).unwrap();
        assert_eq!(r.refused,1);assert!(j.consume(&s.scope,112).is_err());
    }
    #[test]
    fn correction_custom_requires_text_and_stays_held(){
        let(_f,mut j,mut a,mut d)=fixture();d.kind=Kind::Correction;let s=send(&mut j,&mut a,&d);
        let r=poll(&mut j,&mut a,&s,json!([callback(5,"agd:mock-dec01:6")])).unwrap();
        assert_eq!(r.custom_text_required,1);assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::Pending));
        let r=poll(&mut j,&mut a,&s,json!([reply(6,"BRIDGE instruction: synthetic hold")])).unwrap();
        assert_eq!(r.accepted,1);assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::CorrectionHeld));
        assert!(j.consume(&s.scope,112).is_err());
    }
    #[test]
    fn unrelated_head_never_advances_over_later_decision(){
        let(_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        let r=poll(&mut j,&mut a,&s,json!([callback(2,"agd:mock-dec01:1"),reply(1,"unrelated")])).unwrap();
        assert_eq!(r.status,RouteStatus::PendingUnrelated);assert_eq!(r.accepted,0);
        assert_eq!(j.telegram_cursor(100).unwrap(),0);
        assert_eq!(j.state(&d.decision_id).unwrap(),Some(State::Pending));
    }
    #[test]
    fn duplicate_update_batch_and_unconfirmed_scope_rejected(){
        let(_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        let c=callback(5,"agd:mock-dec01:1");
        assert!(matches!(poll(&mut j,&mut a,&s,json!([c.clone(),c])),Err(Diagnostic{issue:Issue::UnsafeResponse,..})));
        let mut wrong=s.scope.clone();wrong.source_message_id=999;
        a.transport.verify();
        assert!(matches!(a.poll_and_route(&mut j,&wrong,&s.ticket,110),Err(Diagnostic{issue:Issue::Identity,..})));
        assert_eq!(j.telegram_cursor(100).unwrap(),0);
    }
    #[test]
    fn identity_webhook_redirect_and_duplicate_json_rejected(){
        let(_f,mut j,mut a,d)=fixture();
        a.transport.push(Method::GetMe,Fake::Redirect);
        assert!(matches!(a.send_and_issue(&mut j,&d,100),Err(Diagnostic{issue:Issue::UnsafeResponse,..})));
        a.transport.push(Method::GetMe,Fake::Raw(r#"{"ok":true,"result":{"id":100,"id":100,"is_bot":true}}"#.into()));
        assert!(matches!(a.send_and_issue(&mut j,&d,100),Err(Diagnostic{issue:Issue::UnsafeResponse,..})));
        a.transport.push(Method::GetMe,Fake::Result(json!({"id":100,"is_bot":true})));
        a.transport.push(Method::GetChat,Fake::Result(json!({"id":77,"type":"private"})));
        a.transport.push(Method::GetWebhookInfo,Fake::Result(json!({"url":"nonempty"})));
        assert!(matches!(a.send_and_issue(&mut j,&d,100),Err(Diagnostic{issue:Issue::Identity,..})));
        assert_eq!(a.transport.writes,0);
    }
    #[test]
    fn conflict_and_rate_limit_read_only_no_retry(){
        let(_f,mut j,mut a,d)=fixture();let s=send(&mut j,&mut a,&d);
        for (status,issue) in [(409,Issue::Conflict),(429,Issue::RateLimit)]{
            a.transport.verify();a.transport.push(Method::GetUpdates,Fake::Status(status));
            assert_eq!(a.poll_and_route(&mut j,&s.scope,&s.ticket,111),Err(diag(Method::GetUpdates,issue)));
        }
        assert_eq!(j.telegram_cursor(100).unwrap(),0);
    }
    #[test]
    fn native_constructor_rejects_unsafe_token_and_requires_staging_without_http(){
        let sample="100:INVALID_TEST_CONSTRUCTOR_ONLY_000000".to_owned();
        assert!(Adapter::new_native_staging(100,77,77,sample.clone(),true).is_ok());
        assert!(Adapter::new_native_staging(100,77,77,sample.clone(),false).is_err());
        assert!(Adapter::new_native_staging(101,77,77,sample,true).is_err());
        assert!(Adapter::new_native_staging(100,77,77,"100:bad/path?foo=bar".into(),true).is_err());
        assert!(log::STATIC_MAX_LEVEL<=log::LevelFilter::Info);
    }

}
