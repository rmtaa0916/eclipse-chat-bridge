//! Read-only production route configuration and owner-only approval ACL preflight.
//! Does not authorize execution, enable a native Docs route, or mutate Google Drive.
use crate::protocol::Protocol;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs::{File, OpenOptions}, io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path};

pub const DRIVE_METADATA_SCOPE: &str = "https://www.googleapis.com/auth/drive.metadata.readonly";
pub const ACL_TTL_SECONDS: u64 = 60;
const MAX_CONFIG: u64 = 4096;
const DOC_MIME: &str = "application/vnd.google-apps.document";
const MAX_PAGES: usize = 8;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RouteError {
    InvalidRoute, Collision, LocalConfiguration, WrongOwner, SharedOrUnknown,
    WrongDocument, Stale, ChangedMetadata, Bounded, ReadUnavailable,
}

fn identifier(s: &str, min: usize) -> bool {
    (min..=160).contains(&s.len()) && s.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'_')
}
fn hash_fields(fields: &[&str]) -> String {
    let mut h = Sha256::new();
    for field in fields { h.update((field.len() as u64).to_be_bytes()); h.update(field.as_bytes()); }
    format!("{:x}", h.finalize())
}

/// Explicit one active ChatGPT route, one active Gemini route and one distinct
/// approval document. Historical/retired Docs are not automatically admitted.
/// These IDs share one namespace; overlap, implicit defaults and swaps fail closed.
/// Intentionally not Debug: avoid incidental route/owner disclosures.
#[derive(Clone, Eq, PartialEq)]
pub struct ProductionRoutes {
    chat: String, gemini: String, approval: String, owner: String, digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    version: u32, chat_doc: String, gemini_doc: String, approval_doc: String,
    owner_permission_id: String,
}
impl ProductionRoutes {
    pub fn new(chat_doc:&str, gemini_doc:&str, approval_doc:&str, owner_permission_id:&str) -> Result<Self,RouteError> {
        if ![chat_doc,gemini_doc,approval_doc].iter().all(|x|identifier(x,8)) || !identifier(owner_permission_id,1) {
            return Err(RouteError::InvalidRoute);
        }
        if chat_doc==gemini_doc || chat_doc==approval_doc || gemini_doc==approval_doc { return Err(RouteError::Collision); }
        let digest=hash_fields(&["production-v1-routes","ChatGPT",chat_doc,"Gemini",gemini_doc,"Approval",approval_doc,"Owner",owner_permission_id]);
        Ok(Self{ chat:chat_doc.into(),gemini:gemini_doc.into(),approval:approval_doc.into(),owner:owner_permission_id.into(),digest })
    }
    pub fn doc_for(&self, provider:Protocol)->&str { match provider {Protocol::Chatgpt=>&self.chat,Protocol::Gemini=>&self.gemini} }
    pub fn provider_for(&self, doc:&str)->Option<Protocol> {
        if doc==self.chat {Some(Protocol::Chatgpt)} else if doc==self.gemini {Some(Protocol::Gemini)} else {None}
    }
    pub fn approval_doc_id(&self)->&str {&self.approval}
    pub fn owner_permission_id(&self)->&str {&self.owner}
    pub fn route_digest(&self)->&str {&self.digest}
    /// Read an explicitly local config only, never document content. No persistence
    /// is created and no route becomes executable by parsing this file.
    /// Owner-only canonical parent + regular single-link 0600 file.
    pub fn load_private(path:&Path)->Result<Self,RouteError> {
        let bad=||RouteError::LocalConfiguration;
        if !path.is_absolute() || path.canonicalize().map_err(|_|bad())? != path {return Err(bad());}
        let parent=path.parent().ok_or_else(bad)?;
        let pm=parent.metadata().map_err(|_|bad())?;
        let uid=unsafe{libc::geteuid()};
        if !pm.is_dir()||pm.uid()!=uid||pm.mode()&0o777!=0o700 {return Err(bad());}
        let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(|_|bad())?;
        Self::load_private_open(file,uid)
    }
    fn load_private_open(file:File, uid:u32)->Result<Self,RouteError> {
        let bad=||RouteError::LocalConfiguration;
        let m=file.metadata().map_err(|_|bad())?;
        if !m.is_file()||m.uid()!=uid||m.nlink()!=1||m.mode()&0o777!=0o600||m.len()>MAX_CONFIG {return Err(bad());}
        let mut buf=Vec::new();
        file.take(MAX_CONFIG+1).read_to_end(&mut buf).map_err(|_|bad())?;
        if buf.len() as u64>MAX_CONFIG {return Err(bad());}
        let raw:RouteFile=serde_json::from_slice(&buf).map_err(|_|bad())?;
        if raw.version!=1 {return Err(bad());}
        Self::new(&raw.chat_doc,&raw.gemini_doc,&raw.approval_doc,&raw.owner_permission_id)
    }
}

/// Typed deserialized metadata only. Optional values model absent API fields
/// and are never silently assumed to be safe.
#[derive(Clone, Eq, PartialEq)]
pub struct DriveFileMetadata {
    pub id: Option<String>, pub mime_type: Option<String>, pub trashed: Option<bool>,
    /// None is absence of driveId, expected for personal My Drive files.
    pub drive_id: Option<String>, pub owner_permission_ids: Option<Vec<String>>,
    pub version: Option<String>, pub can_share: Option<bool>,
}
#[derive(Clone, Eq, PartialEq)]
pub struct DrivePermission {
    pub id: Option<String>, pub kind: Option<String>, pub role: Option<String>,
    pub deleted: Option<bool>, pub pending_owner: Option<bool>,
    pub expiration_time: Option<String>,
    /// Drive permissionDetails is normally omitted on personal My Drive.
    /// If present, every reported inheritance flag must explicitly be false.
    pub inheritance: Option<Vec<Option<bool>>>,
}
pub struct PermissionPage {
    pub entries: Option<Vec<DrivePermission>>, pub next_page_token: Option<String>,
}

/// Adapter contract: read-only Google Drive v3 authorized metadata scope, with
/// explicit fields. Calls must use known configured IDs and fixed endpoints;
/// caller must not pass arbitrary URLs or request content.
pub trait DriveMetadataRead {
    fn viewer_permission_id(&mut self)->Result<String,RouteError>;
    fn file_metadata(&mut self, doc_id:&str)->Result<DriveFileMetadata,RouteError>;
    fn permissions_page(&mut self, doc_id:&str, page_token:Option<&str>)->Result<PermissionPage,RouteError>;
}

fn valid_file(meta:&DriveFileMetadata,r:&ProductionRoutes)->Result<(),RouteError> {
    if meta.id.as_deref()!=Some(r.approval_doc_id()) || meta.mime_type.as_deref()!=Some(DOC_MIME) || meta.trashed!=Some(false) {
        return Err(RouteError::WrongDocument);
    }
    if meta.drive_id.is_some() || meta.can_share!=Some(true) ||
       !meta.version.as_deref().is_some_and(|s|!s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_digit())) {
        return Err(RouteError::SharedOrUnknown);
    }
    if meta.owner_permission_ids.as_ref().is_none_or(|ids|ids.len()!=1||ids[0]!=r.owner_permission_id()) {
        return Err(RouteError::WrongOwner);
    }
    Ok(())
}
fn valid_owner_permission(p:&DrivePermission,r:&ProductionRoutes)->bool {
    p.id.as_deref()==Some(r.owner_permission_id()) && p.kind.as_deref()==Some("user") &&
    p.role.as_deref()==Some("owner") && p.deleted==Some(false) && p.pending_owner!=Some(true) &&
    p.expiration_time.is_none() && p.inheritance.as_ref().is_none_or(|flags|
        !flags.is_empty()&&flags.len()<=8&&flags.iter().all(|v|*v==Some(false)))
}

/// Observed ACL for the exact active route identity, separate from the approval
/// document revision/body and any local authorization. Not Debug or serializable.
pub struct ApprovalAclProof {
    doc: String, owner: String, route: String, observed_at: u64, expires_at: u64, acl_digest: String,
}
impl ApprovalAclProof {
    pub fn approval_doc_id(&self)->&str {&self.doc}
    pub fn owner_permission_id(&self)->&str {&self.owner}
    pub fn route_digest(&self)->&str {&self.route}
    pub fn observed_at(&self)->u64 {self.observed_at}
    pub fn expires_at(&self)->u64 {self.expires_at}
    pub fn acl_digest(&self)->&str {&self.acl_digest}
    pub fn validate(&self,r:&ProductionRoutes,now:u64)->Result<(),RouteError> {
        if self.doc!=r.approval_doc_id()||self.owner!=r.owner_permission_id()||self.route!=r.route_digest() {return Err(RouteError::InvalidRoute);}
        if now<self.observed_at||now>=self.expires_at {return Err(RouteError::Stale);}
        Ok(())
    }
}

/// Verify personal owner-only ACL, same authenticated owner, and stable file
/// version around the complete bounded permission listing. A fresh observation
/// must still be rechecked immediately before consuming an approval. No mutation.
pub fn verify_approval_acl(
    routes:&ProductionRoutes, reader:&mut impl DriveMetadataRead, now:u64,
)->Result<ApprovalAclProof,RouteError> {
    let expires_at=now.checked_add(ACL_TTL_SECONDS).ok_or(RouteError::Stale)?;
    if reader.viewer_permission_id()?!=routes.owner_permission_id(){return Err(RouteError::WrongOwner);}
    let before=reader.file_metadata(routes.approval_doc_id())?;
    valid_file(&before,routes)?;
    let mut seen=HashSet::new();
    let mut token:Option<String>=None;
    let mut owners=0;
    let mut complete=false;
    for _ in 0..MAX_PAGES {
        let page=reader.permissions_page(routes.approval_doc_id(),token.as_deref())?;
        let entries=page.entries.ok_or(RouteError::SharedOrUnknown)?;
        if entries.len()>32 {return Err(RouteError::Bounded);}
        for p in &entries {
            if !valid_owner_permission(p,routes){return Err(RouteError::SharedOrUnknown);}
            owners+=1;
            if owners!=1 {return Err(RouteError::SharedOrUnknown);}
        }
        match page.next_page_token {
            None=>{complete=true;break;}
            Some(t) if !t.is_empty()&&t.len()<=1024&&!t.chars().any(char::is_control)&&seen.insert(t.clone())=>token=Some(t),
            Some(_)=>return Err(RouteError::SharedOrUnknown),
        }
    }
    if !complete{return Err(RouteError::Bounded);}
    if owners!=1{return Err(RouteError::SharedOrUnknown);}
    let after=reader.file_metadata(routes.approval_doc_id())?;
    valid_file(&after,routes)?;
    if before!=after {return Err(RouteError::ChangedMetadata);}
    if reader.viewer_permission_id()?!=routes.owner_permission_id(){return Err(RouteError::WrongOwner);}
    let version=after.version.as_deref().ok_or(RouteError::SharedOrUnknown)?;
    let digest=hash_fields(&["owner-only-drive-acl-v1",routes.route_digest(),routes.approval_doc_id(),routes.owner_permission_id(),version]);
    Ok(ApprovalAclProof{doc:routes.approval_doc_id().into(),owner:routes.owner_permission_id().into(),
        route:routes.route_digest().into(),observed_at:now,expires_at,acl_digest:digest})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    fn routes()->ProductionRoutes{ProductionRoutes::new("chat-doc-111","gem-doc-222","approval-doc-333","owner-perm-444").unwrap()}
    fn file(r:&ProductionRoutes)->DriveFileMetadata{DriveFileMetadata{id:Some(r.approval_doc_id().into()),mime_type:Some(DOC_MIME.into()),trashed:Some(false),
      drive_id:None,owner_permission_ids:Some(vec![r.owner_permission_id().into()]),version:Some("123".into()),can_share:Some(true)}}
    fn owner(r:&ProductionRoutes)->DrivePermission{DrivePermission{id:Some(r.owner_permission_id().into()),kind:Some("user".into()),role:Some("owner".into()),deleted:Some(false),
      pending_owner:None,expiration_time:None,inheritance:None}}
    fn page(entries:Vec<DrivePermission>,token:Option<&str>)->PermissionPage{PermissionPage{entries:Some(entries),next_page_token:token.map(str::to_owned)}}
    struct Mock{viewer:String, files:VecDeque<DriveFileMetadata>, pages:VecDeque<PermissionPage>}
    impl DriveMetadataRead for Mock {
        fn viewer_permission_id(&mut self)->Result<String,RouteError>{Ok(self.viewer.clone())}
        fn file_metadata(&mut self,_:&str)->Result<DriveFileMetadata,RouteError>{self.files.pop_front().ok_or(RouteError::ReadUnavailable)}
        fn permissions_page(&mut self,_:&str,_:Option<&str>)->Result<PermissionPage,RouteError>{self.pages.pop_front().ok_or(RouteError::ReadUnavailable)}
    }
    fn mock(r:&ProductionRoutes,pages:Vec<PermissionPage>)->Mock{Mock{viewer:r.owner_permission_id().into(),files:[file(r),file(r)].into(),pages:pages.into()}}
    #[test] fn exact_route_namespace_and_ttl(){
        let r=routes();
        assert_eq!(r.provider_for(r.doc_for(Protocol::Chatgpt)),Some(Protocol::Chatgpt));
        assert_eq!(r.provider_for(r.approval_doc_id()),None);
        assert_eq!(r.provider_for("retired-doc-999"),None);
        assert!(matches!(ProductionRoutes::new("same-doc-111","same-doc-111","approval-doc-333","owner"),Err(RouteError::Collision)));
        let proof=verify_approval_acl(&r,&mut mock(&r,vec![page(vec![owner(&r)],None)]),20).unwrap();
        assert_eq!(proof.observed_at(),20);assert_eq!(proof.expires_at(),80);
        assert_eq!(proof.route_digest(),r.route_digest());assert_eq!(proof.approval_doc_id(),r.approval_doc_id());
        assert_eq!(proof.acl_digest().len(),64);
        assert_eq!(proof.validate(&r,79),Ok(()));assert_eq!(proof.validate(&r,80),Err(RouteError::Stale));
        assert_eq!(proof.validate(&r,19),Err(RouteError::Stale));
        let swapped=ProductionRoutes::new(r.doc_for(Protocol::Gemini),r.doc_for(Protocol::Chatgpt),r.approval_doc_id(),r.owner_permission_id()).unwrap();
        assert_eq!(proof.validate(&swapped,21),Err(RouteError::InvalidRoute));
    }
    #[test] fn wrong_user_changed_metadata_and_wrong_doc_hold(){
        let r=routes();
        let mut m=mock(&r,vec![page(vec![owner(&r)],None)]);m.viewer="other-user".into();
        assert!(matches!(verify_approval_acl(&r,&mut m,20),Err(RouteError::WrongOwner)));
        let mut m=mock(&r,vec![page(vec![owner(&r)],None)]);m.files[1].version=Some("124".into());
        assert!(matches!(verify_approval_acl(&r,&mut m,20),Err(RouteError::ChangedMetadata)));
        let mut m=mock(&r,vec![page(vec![owner(&r)],None)]);m.files[0].id=Some("foreign-doc".into());
        assert!(matches!(verify_approval_acl(&r,&mut m,20),Err(RouteError::WrongDocument)));
        let mut m=mock(&r,vec![page(vec![owner(&r)],None)]);m.files[0].drive_id=Some("shared-drive".into());
        assert!(matches!(verify_approval_acl(&r,&mut m,20),Err(RouteError::SharedOrUnknown)));
    }
    #[test] fn extra_and_unknown_permissions_denied(){
        let r=routes();let good=owner(&r);
        for p in [
            DrivePermission{kind:Some("anyone".into()),role:Some("reader".into()),..good.clone()},
            DrivePermission{kind:Some("domain".into()),..good.clone()},
            DrivePermission{role:Some("writer".into()),..good.clone()},
            DrivePermission{role:None,..good.clone()},
            DrivePermission{inheritance:Some(vec![None]),..good.clone()},
            DrivePermission{inheritance:Some(vec![Some(true)]),..good.clone()},
            DrivePermission{pending_owner:Some(true),..good.clone()},
            DrivePermission{deleted:None,..good.clone()},
            DrivePermission{expiration_time:Some("soon".into()),..good.clone()},
        ] {
            assert!(matches!(verify_approval_acl(&r,&mut mock(&r,vec![page(vec![p],None)]),20),Err(RouteError::SharedOrUnknown)));
        }
        assert!(matches!(verify_approval_acl(&r,&mut mock(&r,vec![page(vec![good.clone(),good.clone()],None)]),20),Err(RouteError::SharedOrUnknown)));
        assert!(matches!(verify_approval_acl(&r,&mut mock(&r,vec![PermissionPage{entries:None,next_page_token:None}]),20),Err(RouteError::SharedOrUnknown)));
    }
    #[test] fn pagination_requires_complete_unique_owner_and_no_loops(){
        let r=routes();
        assert!(verify_approval_acl(&r,&mut mock(&r,vec![page(vec![],Some("next")),page(vec![owner(&r)],None)]),20).is_ok());
        assert!(matches!(verify_approval_acl(&r,&mut mock(&r,vec![page(vec![owner(&r)],Some("next")),page(vec![],Some("next"))]),20),Err(RouteError::SharedOrUnknown)));
        assert!(matches!(verify_approval_acl(&r,&mut mock(&r,vec![page(vec![],None)]),20),Err(RouteError::SharedOrUnknown)));
        let pages=(0..MAX_PAGES).map(|i|page(vec![],Some(&format!("next{i}")))).collect();
        assert!(matches!(verify_approval_acl(&r,&mut mock(&r,pages),20),Err(RouteError::Bounded)));
    }
}
