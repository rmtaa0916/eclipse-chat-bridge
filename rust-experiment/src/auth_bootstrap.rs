//! Native OAuth desktop loopback bootstrap for an isolated test credential.
//! Never launches a browser or prints a token. The caller may display only
//! consent_url() to the owner, who manually opens it on the same device.
use crate::auth::{self, AuthError, OAuthConfig, DOCS_SCOPE, TOKEN_URL, MAX_FILE};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{io::{Read,Write}, net::{Ipv4Addr,TcpListener,TcpStream}, path::{Path,PathBuf}, thread, time::{Duration,Instant}};
use url::{Url,form_urlencoded};

const AUTH_URL:&str="https://accounts.google.com/o/oauth2/v2/auth";
const CALLBACK:&str="/oauth/callback";
const MAX_CALLBACK:usize=8192;
type Result<T>=std::result::Result<T, AuthError>;
pub struct ConsentSession {
    dir:PathBuf, config:OAuthConfig, listener:TcpListener, port:u16,
    verifier:String, state:String, redirect_uri:String, consent_url:Url,
}
fn random_secret()->Result<String> {
    let mut data=[0u8;32]; getrandom::getrandom(&mut data).map_err(|_|AuthError::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(data))
}
fn challenge(verifier:&str)->String { URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) }
fn same_state(a:&str,b:&str)->bool {
    if a.len()!=b.len(){return false}
    a.bytes().zip(b.bytes()).fold(0u8,|acc,(x,y)|acc|x^y)==0
}
impl ConsentSession {
    pub fn begin(dir:&Path)->Result<Self> {
        let config=auth::bootstrap_config(dir)?;
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).map_err(|_|AuthError::Unavailable)?;
        let port=listener.local_addr().map_err(|_|AuthError::Unavailable)?.port();
        listener.set_nonblocking(true).map_err(|_|AuthError::Unavailable)?;
        let state=random_secret()?;
        let verifier=random_secret()?;
        let redirect_uri=format!("http://127.0.0.1:{port}{CALLBACK}");
        let mut consent_url=Url::parse(AUTH_URL).map_err(|_|AuthError::Unavailable)?;
        consent_url.query_pairs_mut()
            .append_pair("client_id",&config.client_id)
            .append_pair("redirect_uri",&redirect_uri)
            .append_pair("response_type","code")
            .append_pair("scope",DOCS_SCOPE)
            .append_pair("access_type","offline")
            .append_pair("prompt","consent")
            .append_pair("include_granted_scopes","false")
            .append_pair("state",&state)
            .append_pair("code_challenge",&challenge(&verifier))
            .append_pair("code_challenge_method","S256");
        Ok(Self{dir:dir.to_owned(),config,listener,port,verifier,state,redirect_uri,consent_url})
    }
    /// Private user-facing consent URL; do not persist in logs or share in public.
    pub fn consent_url(&self)->&str { self.consent_url.as_str() }
    /// Wait for owner consent for at most ten minutes. A denied consent returns
    /// ConsentRequired. No external service is called until verified callback.
    pub fn complete(self, timeout:Duration)->Result<()> {
        let mut exchange=GoogleExchange;
        self.complete_with(timeout,&mut exchange)
    }
    fn complete_with(self, timeout:Duration, exchange:&mut impl Exchange)->Result<()> {
        if timeout.is_zero() || timeout>Duration::from_secs(600){return Err(AuthError::Rejected)}
        let deadline=Instant::now()+timeout;
        let mut attempts=0;
        while Instant::now()<deadline && attempts<24 {
            let (mut stream, peer)= match self.listener.accept(){
                Ok(pair)=>pair,
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{thread::sleep(Duration::from_millis(25));continue}
                Err(_)=>return Err(AuthError::Unavailable)
            };
            attempts+=1;
            if !peer.ip().is_loopback(){continue}
            let remain=deadline.saturating_duration_since(Instant::now());
            if remain.is_zero(){break}
            let io_timeout=remain.min(Duration::from_secs(2));
            stream.set_read_timeout(Some(io_timeout)).map_err(|_|AuthError::Unavailable)?;
            stream.set_write_timeout(Some(io_timeout)).map_err(|_|AuthError::Unavailable)?;
            let received=read_callback(&mut stream,deadline).and_then(|r|parse_callback(&r,self.port,&self.state));
            match received {
                Ok(Callback::Code(code))=>{
                    if Instant::now()>=deadline {respond(&mut stream,false);return Err(AuthError::Unavailable)}
                    // Token request may outlive the callback deadline by at most 25s.
                    let outcome=exchange.exchange(&self.config,&code,&self.verifier,&self.redirect_uri)
                        .and_then(|token|auth::bootstrap_save(&self.dir,token.refresh_token,token.scope));
                    respond(&mut stream,outcome.is_ok());
                    return outcome
                }
                Ok(Callback::Denied)=>{respond(&mut stream,false);return Err(AuthError::ConsentRequired)}
                Err(_)=>{respond(&mut stream,false);continue}
            }
        }
        Err(AuthError::Unavailable)
    }
}
enum Callback { Code(String),Denied }
fn read_callback(stream:&mut TcpStream,deadline:Instant)->Result<String>{
    let mut data=Vec::new();
    let mut buf=[0u8;512];
    while data.len()<MAX_CALLBACK && Instant::now()<deadline {
        let remaining=deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero(){return Err(AuthError::Unavailable)}
        stream.set_read_timeout(Some(remaining.min(Duration::from_secs(2)))).map_err(|_|AuthError::Unavailable)?;
        let n=stream.read(&mut buf).map_err(|_|AuthError::Unavailable)?;
        if n==0{break}
        data.extend_from_slice(&buf[..n]);
        if data.len()>MAX_CALLBACK{return Err(AuthError::Rejected)}
        if let Some(i)=data.windows(4).position(|x|x==b"\r\n\r\n"){
            if i+4!=data.len(){return Err(AuthError::Rejected)}
            return String::from_utf8(data).map_err(|_|AuthError::Rejected)
        }
    }
    Err(AuthError::Rejected)
}
fn parse_callback(raw:&str,port:u16,state:&str)->Result<Callback>{
    if raw.len()>MAX_CALLBACK || !raw.ends_with("\r\n\r\n") || raw.bytes().any(|b| b<32 && b!=b'\r' && b!=b'\n' && b!=b'\t'){return Err(AuthError::Rejected)}
    let mut lines=raw.lines();
    let request=lines.next().ok_or(AuthError::Rejected)?;
    let parts:Vec<_>=request.split(' ').collect();
    if parts.len()!=3 || parts[0]!="GET" || parts[2]!="HTTP/1.1"{return Err(AuthError::Rejected)}
    let expected_host=format!("127.0.0.1:{port}");
    let mut host_seen=false;
    for line in lines {
        if line.is_empty(){break}
        if line.starts_with(' ') || line.starts_with('\t'){return Err(AuthError::Rejected)}
        let (name,value)=line.split_once(':').ok_or(AuthError::Rejected)?;
        if name.eq_ignore_ascii_case("host"){
            if host_seen||value.trim()!=expected_host{return Err(AuthError::Rejected)}
            host_seen=true;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") ||
            (name.eq_ignore_ascii_case("content-length")&&value.trim()!="0"){return Err(AuthError::Rejected)}
    }
    if !host_seen{return Err(AuthError::Rejected)}
    let (path,query)=parts[1].split_once('?').ok_or(AuthError::Rejected)?;
    if path!=CALLBACK || query.contains('#'){return Err(AuthError::Rejected)}
    let mut fields=std::collections::HashMap::new();
    for (k,v) in form_urlencoded::parse(query.as_bytes()) {
        if fields.insert(k.into_owned(),v.into_owned()).is_some(){return Err(AuthError::Rejected)}
    }
    if !same_state(fields.remove("state").as_deref().unwrap_or(""),state){return Err(AuthError::Rejected)}
    let code=fields.remove("code");
    let err=fields.remove("error");
    match (code,err) {
        (Some(code),None) if auth::valid_secret(&code)=>Ok(Callback::Code(code)),
        (None,Some(_))=>Ok(Callback::Denied),
        _=>Err(AuthError::Rejected)
    }
}
fn respond(stream:&mut TcpStream,success:bool) {
    let body=if success {"Authorization received. You can close this window."}else{"Authorization was not completed. Return to your terminal."};
    let status=if success {"200 OK"}else{"400 Bad Request"};
    let _=write!(stream,"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
}
#[derive(Deserialize)]
struct ExchangeToken {
    refresh_token:String,
    scope:String,
    token_type:String,
    access_token:String,
}
trait Exchange {
    fn exchange(&mut self,config:&OAuthConfig,code:&str,verifier:&str,redirect:&str)->Result<ExchangeToken>;
}
struct GoogleExchange;
impl Exchange for GoogleExchange {
    fn exchange(&mut self,config:&OAuthConfig,code:&str,verifier:&str,redirect:&str)->Result<ExchangeToken>{
        let agent=ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(8))
          .timeout_read(Duration::from_secs(20)).timeout_write(Duration::from_secs(10)).timeout(Duration::from_secs(25)).build();
        let result=agent.post(TOKEN_URL).set("Accept","application/json").send_form(&[
            ("grant_type","authorization_code"),("client_id",config.client_id.as_str()),
            ("client_secret",config.client_secret.as_str()),("code",code),
            ("code_verifier",verifier),("redirect_uri",redirect)
        ]).map_err(|e| match e{
            ureq::Error::Status(429|500..=599,_)|ureq::Error::Transport(_)=>AuthError::Unavailable,
            _=>AuthError::Rejected,
        })?;
        let mut body=Vec::new();
        result.into_reader().take(MAX_FILE+1).read_to_end(&mut body).map_err(|_|AuthError::Unavailable)?;
        if body.len() as u64>MAX_FILE{return Err(AuthError::Rejected)}
        let token:ExchangeToken=serde_json::from_slice(&body).map_err(|_|AuthError::Rejected)?;
        if !auth::valid_secret(&token.access_token)||!auth::valid_secret(&token.refresh_token)||
          !token.token_type.eq_ignore_ascii_case("bearer"){return Err(AuthError::Rejected)}
        if !auth::valid_scope(&token.scope){return Err(AuthError::Scope)}
        Ok(token)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::fs::{self,OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt,PermissionsExt};
    use std::sync::atomic::{AtomicUsize,Ordering};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn fixture()->Fixture{
        let p=PathBuf::from(format!("/tmp/rust-stage-consent-test-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)));
        auth::AuthProvider::<auth::GoogleRefresh>::prepare(&p).unwrap();
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(p.join("oauth-desktop.json")).unwrap().write_all(br#"{"installed":{"client_id":"fake-client","client_secret":"fake-secret","token_uri":"https://oauth2.googleapis.com/token"}}"#).unwrap();
        Fixture(p)
    }
    fn request(port:u16,path:&str)->String{format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")}
    #[test] fn pkce_rfc_vector(){assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");}
    #[test] fn callback_validation(){
      let r=request(12345,"/oauth/callback?state=right&code=hello%2Dworld");
      assert!(matches!(parse_callback(&r,12345,"right"),Ok(Callback::Code(c)) if c=="hello-world"));
      for bad in [r.replace("GET","POST"),r.replace("127.0.0.1","localhost"),r.replace("state=right","state=wrong"),r.replace("state=right","state=right&state=right"),r.replace("/oauth/callback","/other"),r.replace("code=hello%2Dworld","code=hello&error=denied")]{
         assert!(parse_callback(&bad,12345,"right").is_err());
      }
      assert!(matches!(parse_callback(&request(12345,"/oauth/callback?state=right&error=access_denied"),12345,"right"),Ok(Callback::Denied)));
    }
    struct FakeExchange{calls:usize}
    impl Exchange for FakeExchange{fn exchange(&mut self,_:&OAuthConfig,code:&str,verifier:&str,redirect:&str)->Result<ExchangeToken>{
        assert_eq!(code,"fake-code");assert_eq!(verifier.len(),43);assert!(redirect.starts_with("http://127.0.0.1:"));self.calls+=1;
        Ok(ExchangeToken{refresh_token:"fake-refresh".to_owned(),scope:DOCS_SCOPE.to_owned(),token_type:"Bearer".to_owned(),access_token:"fake-access".to_owned()})
    }}
    #[test] fn local_callback_and_no_overwrite(){
        let f=fixture();let s=ConsentSession::begin(&f.0).unwrap();
        assert_eq!(s.listener.local_addr().unwrap().ip(),Ipv4Addr::LOCALHOST);
        let pairs:std::collections::HashMap<_,_>=Url::parse(s.consent_url()).unwrap().query_pairs().into_owned().collect();
        assert_eq!(pairs["scope"],DOCS_SCOPE);assert_eq!(pairs["code_challenge"],challenge(&s.verifier));assert!(!s.consent_url().contains("fake-secret"));
        let port=s.port;let state=s.state.clone();let handle=thread::spawn(move||{
            let mut sock=TcpStream::connect((Ipv4Addr::LOCALHOST,port)).unwrap();
            sock.write_all(request(port,&format!("{CALLBACK}?state={state}&code=fake-code")).as_bytes()).unwrap();
            let mut out=String::new();sock.read_to_string(&mut out).unwrap();assert!(out.contains("200 OK"));assert!(!out.contains("fake-code"));
        });
        let mut x=FakeExchange{calls:0};s.complete_with(Duration::from_secs(5),&mut x).unwrap();handle.join().unwrap();assert_eq!(x.calls,1);
        assert_eq!(fs::metadata(f.0.join("oauth-refresh.json")).unwrap().permissions().mode()&0o777,0o600);
        assert!(ConsentSession::begin(&f.0).is_err());
        assert!(auth::AuthProvider::open(&f.0,auth::GoogleRefresh::default()).is_ok());
    }
    #[test] fn timeout_does_not_exchange(){
        let f=fixture();let s=ConsentSession::begin(&f.0).unwrap();let mut x=FakeExchange{calls:0};
        assert_eq!(s.complete_with(Duration::from_millis(50),&mut x),Err(AuthError::Unavailable));assert_eq!(x.calls,0);assert!(!f.0.join("oauth-refresh.json").exists());
    }
}
