//! Local synthetic approval/correction journal foundation. No Telegram HTTP,
//! credentials, document intake, execution, or approval-to-run integration.
//! A trusted future transport must independently authenticate metadata; JSON
//! parsing alone is NOT proof of sender identity.
use crate::protocol::valid_id;
use rusqlite::{params,Connection,OpenFlags,OptionalExtension,TransactionBehavior};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,DirBuilder,OpenOptions},io::Write,path::{Path,PathBuf},time::Duration};
use std::os::unix::{fs::{DirBuilderExt,MetadataExt,OpenOptionsExt,PermissionsExt}};
const MARKER:&str="rust-approval-synthetic-v1\n";
const MAX_TTL:u64=900;
const MAX_INPUT:usize=8192;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{UnsafeState,InvalidBinding,InvalidMessage,Unauthorized,Replay,Expired,Conflict,Storage}
type Result<T>=std::result::Result<T,Error>;
#[derive(Clone,Copy,Debug,Deserialize,Serialize,Eq,PartialEq)]
#[serde(rename_all="snake_case")]
pub enum Kind{Approval,Correction}
#[derive(Clone,Copy,Debug,Deserialize,Serialize,Eq,PartialEq)]
#[serde(rename_all="snake_case")]
pub enum Choice{Approve,Deny,Inspect,Retry,SwitchProvider,Pause,Terminate,Custom}
impl Choice{
    fn valid_for(self,k:Kind)->bool {
        match k{Kind::Approval=>matches!(self,Self::Approve|Self::Deny),Kind::Correction=>matches!(self,Self::Inspect|Self::Retry|Self::SwitchProvider|Self::Pause|Self::Terminate|Self::Custom|Self::Deny)}
    }
}
#[derive(Clone,Debug,Deserialize,Serialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub decision_id:String,pub request_id:String,pub fingerprint:String,pub action:String,
    pub origin_uuid:String,pub checkpoint_hash:String,pub owner_id:i64,pub chat_id:i64,
    pub source_message_id:i64,pub kind:Kind,pub issued_at:u64,pub expires_at:u64,
}
#[derive(Clone,Copy,Debug,Deserialize,Serialize,Eq,PartialEq)]
#[serde(rename_all="snake_case")]
pub enum Delivery{Reply,Callback}
/// Normalized metadata from a *trusted transport*. Not an actual Telegram
/// update decoder. No user/document payload may construct this in production.
#[derive(Deserialize,Serialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub update_id:i64,pub sender_id:i64,pub chat_id:i64,pub source_message_id:i64,
    pub reply_message_id:Option<i64>,pub reply_to_message_id:Option<i64>,pub delivery:Delivery,
    pub forwarded:bool,pub sender_is_bot:bool,pub anonymous_sender:bool,
    pub nonce:String,pub decision_id:String,pub scope_digest:String,pub choice:Choice,
    pub custom:Option<String>,
}
impl Inbound{
    /// Synthetic fixture decoding only. Parsing does not authenticate metadata.
    pub fn parse_synthetic(raw:&str)->Result<Self>{
        if raw.len()>MAX_INPUT{return Err(Error::InvalidMessage);}
        serde_json::from_str(raw).map_err(|_|Error::InvalidMessage)
    }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum State{Pending,Approved,Denied,Revoked,Expired,CorrectionHeld,Consumed}
impl State{
    fn from_db(s:&str)->Result<Self>{match s{"PENDING"=>Ok(Self::Pending),"APPROVED"=>Ok(Self::Approved),"DENIED"=>Ok(Self::Denied),"REVOKED"=>Ok(Self::Revoked),"EXPIRED"=>Ok(Self::Expired),"CORRECTION_HELD"=>Ok(Self::CorrectionHeld),"CONSUMED"=>Ok(Self::Consumed),_=>Err(Error::Storage)}}
}
/// Nonce is shown locally only, never Debug/logged.
pub struct Ticket{pub nonce:String,pub scope_digest:String}
pub struct Journal{root:PathBuf,db:Connection,owner:i64,chat:i64}
fn owner()->u32{unsafe{libc::geteuid()}}
fn lower_hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn valid_uuid(s:&str)->bool{s.len()==36&&s.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_digit()||(b'a'..=b'f').contains(&b)})}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn digest(s:&Scope)->Result<String>{Ok(sha(&serde_json::to_vec(s).map_err(|_|Error::InvalidBinding)?))}
fn scope_valid(s:&Scope,own:i64,chat:i64)->bool{
    valid_id(&s.decision_id)&&valid_id(&s.request_id)&&lower_hex(&s.fingerprint,64)&&lower_hex(&s.checkpoint_hash,64)
    &&valid_uuid(&s.origin_uuid)&&s.owner_id==own&&s.chat_id==chat&&s.source_message_id>0
    &&["run","read_file","list_files","read_result","find_result","context_snapshot","context_overview","context_search"].contains(&s.action.as_str())
    &&s.issued_at<=i64::MAX as u64&&s.expires_at<=i64::MAX as u64
    &&s.expires_at>s.issued_at&&s.expires_at-s.issued_at<=MAX_TTL
}
fn private_dir(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p).map_err(|_|Error::UnsafeState)?;
    if !p.is_absolute()||!m.is_dir()||m.uid()!=owner()||m.permissions().mode()&0o777!=0o700||p.canonicalize().map_err(|_|Error::UnsafeState)?!=p{return Err(Error::UnsafeState);}
    Ok(())
}
fn private_file(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p).map_err(|_|Error::UnsafeState)?;
    if !m.is_file()||m.uid()!=owner()||m.nlink()!=1||m.permissions().mode()&0o777!=0o600{return Err(Error::UnsafeState);}
    Ok(())
}
fn fresh_private(p:&Path,content:&[u8])->Result<()>{
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|_|Error::UnsafeState)?;
    f.write_all(content).and_then(|_|f.sync_all()).map_err(|_|Error::Storage)
}
fn db<T>(r:rusqlite::Result<T>)->Result<T>{r.map_err(|_|Error::Storage)}
impl Journal{
    /// Create fresh local owner-only state. Existing state cannot be adopted.
    pub fn create(path:&Path,own:i64,chat:i64)->Result<Self>{
        if own<=0||chat==0||!path.is_absolute(){return Err(Error::InvalidBinding);}
        let parent=path.parent().ok_or(Error::UnsafeState)?;
        if parent.canonicalize().map_err(|_|Error::UnsafeState)?!=parent{return Err(Error::UnsafeState);}
        DirBuilder::new().mode(0o700).create(path).map_err(|_|Error::UnsafeState)?;
        private_dir(path)?;
        fresh_private(&path.join("identity"),MARKER.as_bytes())?;
        fresh_private(&path.join("approval.sqlite"),b"")?;
        Self::connect(path,own,chat,true)
    }
    pub fn open(path:&Path,own:i64,chat:i64)->Result<Self>{Self::connect(path,own,chat,false)}
    fn connect(path:&Path,own:i64,chat:i64,create:bool)->Result<Self>{
        if own<=0||chat==0{return Err(Error::InvalidBinding);}
        private_dir(path)?;
        let id=path.join("identity");
        private_file(&id)?;
        if fs::metadata(&id).map_err(|_|Error::UnsafeState)?.len()!=MARKER.len() as u64||fs::read(&id).map_err(|_|Error::UnsafeState)?!=MARKER.as_bytes(){return Err(Error::UnsafeState);}
        let file=path.join("approval.sqlite");private_file(&file)?;
        // Reject planted SQLite sidecars on every open. DELETE-mode permits
        // SQLite's own hot journal recovery in private owner-only state.
        for suffix in ["-journal","-wal","-shm"]{
            let p=path.join(format!("approval.sqlite{suffix}"));
            if fs::symlink_metadata(&p).is_ok(){private_file(&p)?;}
        }
        let c=db(Connection::open_with_flags(&file,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW))?;
        db(c.busy_timeout(Duration::from_secs(3)))?;
        db(c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;"))?;
        if create{
            db(c.execute_batch("CREATE TABLE binding(owner INTEGER NOT NULL,chat INTEGER NOT NULL); CREATE TABLE decisions(
                id TEXT PRIMARY KEY, scope_json TEXT NOT NULL, digest TEXT NOT NULL, nonce_hash TEXT NOT NULL UNIQUE,
                chat INTEGER NOT NULL, source_message INTEGER NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL,
                state TEXT NOT NULL, choice TEXT, custom_sha TEXT, updated INTEGER NOT NULL, UNIQUE(chat,source_message));
                CREATE TABLE updates(chat INTEGER NOT NULL,update_id INTEGER NOT NULL,reply_id INTEGER,PRIMARY KEY(chat,update_id),UNIQUE(chat,reply_id));"))?;
            db(c.execute("INSERT INTO binding VALUES(?1,?2)",params![own,chat]))?;
        }
        let saved=db(c.query_row("SELECT owner,chat FROM binding",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))))?;
        if saved!=(own,chat){return Err(Error::Unauthorized);}
        Ok(Self{root:path.to_owned(),db:c,owner:own,chat})
    }
    pub fn issue(&mut self,scope:&Scope,now:u64)->Result<Ticket>{
        if !scope_valid(scope,self.owner,self.chat)||scope.issued_at>now||now>=scope.expires_at{return Err(Error::InvalidBinding);}
        private_dir(&self.root)?;
        let scope_digest=digest(scope)?;
        let mut bytes=[0u8;16];getrandom::getrandom(&mut bytes).map_err(|_|Error::Storage)?;
        let nonce=bytes.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let t=db(self.db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let inserted=db(t.execute("INSERT OR IGNORE INTO decisions(id,scope_json,digest,nonce_hash,chat,source_message,issued,expires,state,updated) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'PENDING',?9)",
            params![scope.decision_id,serde_json::to_string(scope).map_err(|_|Error::InvalidBinding)?,scope_digest,sha(nonce.as_bytes()),scope.chat_id,scope.source_message_id,scope.issued_at,scope.expires_at,now]))?;
        if inserted!=1{return Err(Error::Replay);}
        db(t.commit())?;
        Ok(Ticket{nonce,scope_digest})
    }
    /// Caller supplies locally verified *current* scope; stale checkpoint,
    /// changed action, fingerprint, origin or recipient are refused atomically.
    pub fn resolve(&mut self,expected:&Scope,msg:&Inbound,now:u64)->Result<State>{
        if !scope_valid(expected,self.owner,self.chat)||msg.forwarded||msg.sender_is_bot||msg.anonymous_sender
            ||msg.sender_id!=self.owner||msg.chat_id!=self.chat||msg.source_message_id!=expected.source_message_id
            ||msg.decision_id!=expected.decision_id||msg.update_id<=0||!lower_hex(&msg.nonce,32)
            ||!msg.choice.valid_for(expected.kind){return Err(Error::Unauthorized);}
        match msg.delivery {
            Delivery::Reply if msg.reply_to_message_id==Some(expected.source_message_id)&&msg.reply_message_id.is_some_and(|v|v>expected.source_message_id)=>{},
            Delivery::Callback if msg.reply_to_message_id.is_none()&&msg.reply_message_id.is_none()=>{},
            _=>return Err(Error::InvalidMessage)
        }
        let custom_sha=match(&msg.choice,&msg.custom){
            (Choice::Custom,Some(v)) if !v.trim().is_empty()&&v.chars().count()<=2000&&!v.contains('\0')=>Some(sha(v.as_bytes())),
            (Choice::Custom,_)|(_,Some(_))=>return Err(Error::InvalidMessage),
            _=>None
        };
        let d=digest(expected)?;
        if msg.scope_digest!=d{return Err(Error::Unauthorized);}
        private_dir(&self.root)?;
        let t=db(self.db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let row=db(t.query_row("SELECT digest,nonce_hash,state,issued,expires FROM decisions WHERE id=?1",params![expected.decision_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u64>(3)?,r.get::<_,u64>(4)?))).optional())?.ok_or(Error::Unauthorized)?;
        if row.0!=d||row.1!=sha(msg.nonce.as_bytes()){return Err(Error::Unauthorized);}
        if row.2!="PENDING"{return Err(Error::Replay);}
        if now<row.3{return Err(Error::Conflict);}
        if now>=row.4{
            db(t.execute("UPDATE decisions SET state='EXPIRED',updated=?1 WHERE id=?2 AND state='PENDING'",params![now,expected.decision_id]))?;
            db(t.commit())?;return Err(Error::Expired);
        }
        let inserted=db(t.execute("INSERT OR IGNORE INTO updates VALUES(?1,?2,?3)",params![msg.chat_id,msg.update_id,msg.reply_message_id]))?;
        if inserted!=1{return Err(Error::Replay);}
        let (label,state)=match msg.choice{Choice::Approve=>("APPROVED",State::Approved),Choice::Deny=>("DENIED",State::Denied),_=>("CORRECTION_HELD",State::CorrectionHeld)};
        let choice=serde_json::to_string(&msg.choice).map_err(|_|Error::InvalidMessage)?;
        if db(t.execute("UPDATE decisions SET state=?1,choice=?2,custom_sha=?3,updated=?4 WHERE id=?5 AND state='PENDING' AND digest=?6",params![label,choice,custom_sha,now,expected.decision_id,d]))?!=1{return Err(Error::Conflict);}
        db(t.commit())?;Ok(state)
    }
    /// A local decision receipt claim, never a permission to execute. Once
    /// claimed, subsequent claims/revocations cannot authorize anything.
    pub fn consume(&mut self,scope:&Scope,now:u64)->Result<()>{
        self.transition(scope,now,"CONSUMED","AND state='APPROVED'",true)
    }
    pub fn revoke(&mut self,scope:&Scope,now:u64)->Result<()>{
        self.transition(scope,now,"REVOKED","AND state IN ('PENDING','APPROVED','CORRECTION_HELD')",false)
    }
    fn transition(&mut self,scope:&Scope,now:u64,to:&str,guard:&str,require_fresh:bool)->Result<()>{
        if !scope_valid(scope,self.owner,self.chat)||now<scope.issued_at{return Err(Error::InvalidBinding);}
        private_dir(&self.root)?;
        let d=digest(scope)?;
        if require_fresh&&now>=scope.expires_at{return Err(Error::Expired);}
        let t=db(self.db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let sql=format!("UPDATE decisions SET state=?1,updated=?2 WHERE id=?3 AND digest=?4 AND updated<=?2 {guard}");
        if db(t.execute(&sql,params![to,now,scope.decision_id,d]))?!=1{return Err(Error::Conflict);}
        db(t.commit())
    }
    // Mock transport integration; only local verified configuration may call.
    // A delivery is reserved before HTTP, and uncertain writes remain locked.
    fn transport_schema(&self)->Result<()>{
        private_dir(&self.root)?;
        db(self.db.execute_batch("CREATE TABLE IF NOT EXISTS telegram_delivery(
          id TEXT PRIMARY KEY, bot INTEGER NOT NULL, draft_digest TEXT NOT NULL,
          state TEXT NOT NULL, source_message INTEGER, UNIQUE(bot,source_message));
          CREATE TABLE IF NOT EXISTS telegram_native_cursor(bot INTEGER PRIMARY KEY,next_offset INTEGER NOT NULL);"))
    }
    pub(crate) fn reserve_telegram(&mut self,bot:i64,draft:&Scope,now:u64)->Result<()>{
        if bot<=0||bot==self.owner||draft.source_message_id!=0{return Err(Error::InvalidBinding);}
        let mut check=draft.clone();check.source_message_id=1;
        if !scope_valid(&check,self.owner,self.chat)||now<draft.issued_at||now>=draft.expires_at{return Err(Error::InvalidBinding);}
        self.transport_schema()?;
        let t=db(self.db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let n=db(t.execute("INSERT OR IGNORE INTO telegram_delivery VALUES(?1,?2,?3,'SENDING',NULL)",params![draft.decision_id,bot,digest(draft)?]))?;
        if n!=1{return Err(Error::Replay);}
        db(t.commit())
    }
    pub(crate) fn confirm_telegram(&mut self,bot:i64,scope:&Scope)->Result<()>{
        if !scope_valid(scope,self.owner,self.chat){return Err(Error::InvalidBinding);}
        let mut draft=scope.clone();draft.source_message_id=0;
        self.transport_schema()?;
        let t=db(self.db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let n=db(t.execute("UPDATE telegram_delivery SET state='SENT',source_message=?1 WHERE id=?2 AND bot=?3 AND draft_digest=?4 AND state='SENDING'",params![scope.source_message_id,scope.decision_id,bot,digest(&draft)?]))?;
        if n!=1{return Err(Error::Conflict);}
        db(t.commit())
    }
    pub(crate) fn confirmed_telegram(&self,bot:i64,scope:&Scope)->Result<bool>{
        if !scope_valid(scope,self.owner,self.chat){return Err(Error::InvalidBinding);}
        self.transport_schema()?;
        let mut draft=scope.clone();draft.source_message_id=0;
        Ok(db(self.db.query_row("SELECT 1 FROM telegram_delivery WHERE id=?1 AND bot=?2 AND draft_digest=?3 AND source_message=?4 AND state='SENT'",params![scope.decision_id,bot,digest(&draft)?,scope.source_message_id],|r|r.get::<_,i64>(0)).optional())?.is_some())
    }
    pub(crate) fn telegram_cursor(&self,bot:i64)->Result<i64>{
        if bot<=0{return Err(Error::InvalidBinding);}
        self.transport_schema()?;
        Ok(db(self.db.query_row("SELECT next_offset FROM telegram_native_cursor WHERE bot=?1",params![bot],|r|r.get::<_,i64>(0)).optional())?.unwrap_or(0))
    }
    pub(crate) fn advance_telegram(&mut self,bot:i64,next:i64)->Result<()>{
        if bot<=0||next<=0{return Err(Error::InvalidBinding);}
        self.transport_schema()?;
        db(self.db.execute("INSERT INTO telegram_native_cursor VALUES(?1,?2) ON CONFLICT(bot) DO UPDATE SET next_offset=MAX(next_offset,excluded.next_offset)",params![bot,next]))?;
        Ok(())
    }
    pub fn state(&self,id:&str)->Result<Option<State>>{
        if !valid_id(id){return Err(Error::InvalidBinding);}
        let s=db(self.db.query_row("SELECT state FROM decisions WHERE id=?1",params![id],|r|r.get::<_,String>(0)).optional())?;
        s.map(|x|State::from_db(&x)).transpose()
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Fixture(PathBuf);
    impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    fn fixture()->(Fixture,Journal){
        let p=std::env::temp_dir().join(format!("approval-journal-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let j=Journal::create(&p,42,77).unwrap();(Fixture(p),j)
    }
    fn scope()->Scope{Scope{decision_id:"sample-dec1".into(),request_id:"sample-req1".into(),fingerprint:"a".repeat(64),action:"run".into(),origin_uuid:"12345678-1234-1234-1234-123456789abc".into(),checkpoint_hash:"b".repeat(64),owner_id:42,chat_id:77,source_message_id:101,kind:Kind::Approval,issued_at:100,expires_at:200}}
    fn reply(s:&Scope,t:&Ticket)->Inbound{Inbound{update_id:123,sender_id:s.owner_id,chat_id:s.chat_id,source_message_id:s.source_message_id,reply_message_id:Some(102),reply_to_message_id:Some(s.source_message_id),delivery:Delivery::Reply,forwarded:false,sender_is_bot:false,anonymous_sender:false,nonce:t.nonce.clone(),decision_id:s.decision_id.clone(),scope_digest:t.scope_digest.clone(),choice:Choice::Approve,custom:None}}
    #[test]
    fn exact_approval_single_use_after_reopen(){
        let (f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();let m=reply(&s,&t);
        assert!(matches!(j.issue(&s,101),Err(Error::Replay)));
        assert_eq!(j.resolve(&s,&m,110),Ok(State::Approved));
        drop(j);let mut j=Journal::open(&f.0,42,77).unwrap();
        assert_eq!(j.resolve(&s,&m,111),Err(Error::Replay));
        assert_eq!(j.consume(&s,120),Ok(()));
        assert_eq!(j.consume(&s,121),Err(Error::Conflict));
        assert_eq!(j.revoke(&s,121),Err(Error::Conflict));
        assert_eq!(j.state(&s.decision_id),Ok(Some(State::Consumed)));
    }
    #[test]
    fn forwarded_and_wrong_numeric_ids_fail_closed(){
        let (_f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();
        for k in 0..7{
            let mut m=reply(&s,&t);
            match k{0=>m.forwarded=true,1=>m.sender_id=43,2=>m.chat_id=78,3=>m.source_message_id=100,4=>m.reply_to_message_id=Some(999),5=>m.sender_is_bot=true,_=>m.anonymous_sender=true}
            assert!(j.resolve(&s,&m,110).is_err());
            assert_eq!(j.state(&s.decision_id),Ok(Some(State::Pending)));
        }
    }
    #[test]
    fn fingerprint_checkpoint_origin_and_nonce_bind_exactly(){
        let (_f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();
        for kind in 0..4{
            let mut expected=s.clone();
            match kind{0=>expected.fingerprint="c".repeat(64),1=>expected.checkpoint_hash="d".repeat(64),2=>expected.origin_uuid="22345678-1234-1234-1234-123456789abc".into(),_=>expected.action="read_file".into()}
            let mut m=reply(&s,&t);m.scope_digest=digest(&expected).unwrap();
            assert_eq!(j.resolve(&expected,&m,110),Err(Error::Unauthorized));
        }
        let mut m=reply(&s,&t);m.nonce="0".repeat(32);
        assert_eq!(j.resolve(&s,&m,110),Err(Error::Unauthorized));
    }
    #[test]
    fn stale_denied_revoked_never_consumable(){
        let (_f,mut j)=fixture();let mut s=scope();let t=j.issue(&s,100).unwrap();
        assert_eq!(j.resolve(&s,&reply(&s,&t),200),Err(Error::Expired));
        assert_eq!(j.state(&s.decision_id),Ok(Some(State::Expired)));
        assert!(j.consume(&s,200).is_err());
        s.decision_id="sample-dec2".into();s.source_message_id=201;let t=j.issue(&s,100).unwrap();
        let mut m=reply(&s,&t);m.reply_message_id=Some(202);m.choice=Choice::Deny;
        assert_eq!(j.resolve(&s,&m,110),Ok(State::Denied));assert!(j.consume(&s,111).is_err());
        s.decision_id="sample-dec3".into();s.source_message_id=301;let t=j.issue(&s,100).unwrap();
        assert_eq!(j.revoke(&s,101),Ok(()));
        let mut m=reply(&s,&t);m.reply_message_id=Some(302);assert_eq!(j.resolve(&s,&m,110),Err(Error::Replay));
        assert_eq!(j.state(&s.decision_id),Ok(Some(State::Revoked)));
    }
    #[test]
    fn duplicate_updates_cannot_cross_decisions(){
        let (_f,mut j)=fixture();let mut s=scope();let t=j.issue(&s,100).unwrap();
        assert_eq!(j.resolve(&s,&reply(&s,&t),111),Ok(State::Approved));
        s.decision_id="sample-dec2".into();s.source_message_id=201;let t=j.issue(&s,100).unwrap();
        let mut m=reply(&s,&t);m.reply_message_id=Some(202);
        assert_eq!(j.resolve(&s,&m,111),Err(Error::Replay));
    }
    #[test]
    fn correction_is_held_not_approval(){
        let (_f,mut j)=fixture();let mut s=scope();s.kind=Kind::Correction;
        let t=j.issue(&s,100).unwrap();let mut m=reply(&s,&t);
        assert_eq!(j.resolve(&s,&m,110),Err(Error::Unauthorized));
        m.choice=Choice::Custom;m.custom=Some("synthetic instruction".into());
        assert_eq!(j.resolve(&s,&m,110),Ok(State::CorrectionHeld));
        assert_eq!(j.consume(&s,111),Err(Error::Conflict));
    }
    #[test]
    fn normalized_decoder_rejects_malformed_duplicates_and_bad_types(){
        let (_f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();
        let raw=serde_json::to_string(&reply(&s,&t)).unwrap();
        assert!(Inbound::parse_synthetic(&raw).is_ok());
        assert!(matches!(Inbound::parse_synthetic(&raw.replace("\"sender_id\":42","\"sender_id\":true")),Err(Error::InvalidMessage)));
        assert!(matches!(Inbound::parse_synthetic(&raw.replace("\"sender_id\":42","\"sender_id\":42,\"sender_id\":42")),Err(Error::InvalidMessage)));
        assert!(matches!(Inbound::parse_synthetic(&"x".repeat(MAX_INPUT+1)),Err(Error::InvalidMessage)));
    }
    #[test]
    fn reopen_checks_private_root_and_identity(){
        let(f,j)=fixture();drop(j);
        assert!(matches!(Journal::open(&f.0,43,77),Err(Error::Unauthorized)));
        let p=f.0.join("approval.sqlite");
        fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Journal::open(&f.0,42,77),Err(Error::UnsafeState)));
        fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Journal::open(&f.0,42,77).is_ok());
    }
    #[test]
    fn duplicate_source_message_and_short_expiry(){
        let (_f,mut j)=fixture();let mut s=scope();s.expires_at=1001;
        assert!(matches!(j.issue(&s,100),Err(Error::InvalidBinding)));
        s.expires_at=200;assert!(j.issue(&s,100).is_ok());
        s.decision_id="sample-dec2".into();assert!(matches!(j.issue(&s,100),Err(Error::Replay)));
    }
    #[test]
    fn callback_requires_exact_source_and_no_reply(){
        let (_f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();let mut m=reply(&s,&t);m.delivery=Delivery::Callback;
        assert_eq!(j.resolve(&s,&m,110),Err(Error::InvalidMessage));
        m.reply_message_id=None;m.reply_to_message_id=None;
        assert_eq!(j.resolve(&s,&m,110),Ok(State::Approved));
    }
    #[test]
    fn concurrent_replies_commit_only_once(){
        let (f,mut j)=fixture();let s=scope();let t=j.issue(&s,100).unwrap();
        let raw=serde_json::to_string(&reply(&s,&t)).unwrap();
        drop(j);
        let barrier=std::sync::Barrier::new(2);
        std::thread::scope(|threads|{
            let a=threads.spawn(||{let mut j=Journal::open(&f.0,42,77).unwrap();let mut m=Inbound::parse_synthetic(&raw).unwrap();barrier.wait();m.update_id=1;j.resolve(&s,&m,110)});
            let b=threads.spawn(||{let mut j=Journal::open(&f.0,42,77).unwrap();let mut m=Inbound::parse_synthetic(&raw).unwrap();barrier.wait();m.update_id=2;j.resolve(&s,&m,110)});
            let results=[a.join().unwrap(),b.join().unwrap()];
            assert_eq!(results.iter().filter(|r|**r==Ok(State::Approved)).count(),1);
            assert_eq!(results.iter().filter(|r|**r==Err(Error::Replay)).count(),1);
        });
    }

}
