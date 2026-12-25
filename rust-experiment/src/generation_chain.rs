//! Historical generation-chain verification, not execution/admission.
//! Every layer is a previously signed owner activation and its exact retired
//! queue/inbox inventory. Bounded chain; old authorization expiry is never
//! renewed or used for action. A new launcher must pin the chain digest in
//! its independently signed owner review before selecting a newer queue.
use crate::{production_controller::{WorkerPaths,ScopeGenerationManifest,Error},production_review::{RootPolicy,LocalReviewRoutes,ApprovalReadSnapshot,RetiredIdentities},global_admission::{Scope,HistoryBinding,ProductionGateStatusReader},production_dispatch::ProductionDispatcherStatusReader,https_ingress::{Ingress,ValidatedRequest},production_receipts::ProductionReceiptJournal};
use serde::{Serialize,Deserialize};use sha2::{Sha256,Digest};use std::{path::{Path,PathBuf},collections::{BTreeMap,BTreeSet}};
type R<T>=Result<T,Error>;
const MAX_GENERATIONS:usize=4;
const MAX_IDENTITIES:usize=4096;
fn hash(raw:&[u8])->String{format!("{:x}",Sha256::digest(raw))}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveLink{
 pub manifest_path:PathBuf,pub manifest_sha256:String,
 pub prior_policy_path:PathBuf,pub prior_ingress_root:PathBuf,
 pub active_ingress_root:PathBuf,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveChainManifest{
 pub schema_version:u32,pub route_digest:String,pub epoch:String,pub history_sha256:String,
 pub links:Vec<ArchiveLink>,
}
fn read_canonical(path:&Path)->R<(serde_json::Value,String)>{
 let raw=crate::runtime_profile::read_owner_recipe(path).map_err(|_|Error::Scope)?;
 let value:serde_json::Value=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
 if serde_json::to_vec(&value).map_err(|_|Error::Scope)?!=raw{return Err(Error::Scope)}Ok((value,hash(&raw)))
}
struct Layer{manifest:ScopeGenerationManifest,policy:RootPolicy,ingress:Ingress,ids:RetiredIdentities}
/// The immutable chain cannot return an approval queue or dispatch permit.
/// New active queues receive only a redacted aggregate replay fence.
pub struct RetainedGenerationChain{
 manifest:ArchiveChainManifest, layers:Vec<Layer>,ids:RetiredIdentities,owner:BTreeMap<String,usize>,active_queue:PathBuf,
}
fn merge_ids(aggregate:&mut RetiredIdentities,owners:&mut BTreeMap<String,usize>,ids:&RetiredIdentities,index:usize)->R<()>{
 if ids.request_ids.iter().any(|r|aggregate.request_ids.contains(r)||owners.contains_key(r))||ids.grant_ids.iter().any(|g|aggregate.grant_ids.contains(g)){return Err(Error::Hold)}
 if aggregate.request_ids.len()+ids.request_ids.len()>MAX_IDENTITIES||aggregate.grant_ids.len()+ids.grant_ids.len()>MAX_IDENTITIES{return Err(Error::Scope)}
 for r in &ids.request_ids{aggregate.request_ids.insert(r.clone());owners.insert(r.clone(),index);}
 aggregate.grant_ids.extend(ids.grant_ids.iter().cloned());Ok(())
}
impl RetainedGenerationChain{
 pub fn load(chain_file:&Path,expected_sha:&str,paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,
 active_policy:&RootPolicy,active_ingress_root:&Path,active_queue_root:&Path)->R<Self>{
  let raw=crate::runtime_profile::read_owner_recipe(chain_file).map_err(|_|Error::Scope)?;
  if hash(&raw)!=expected_sha{return Err(Error::Scope)}
  let manifest:ArchiveChainManifest=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
  if serde_json::to_vec(&manifest).map_err(|_|Error::Scope)?!=raw||manifest.schema_version!=1||manifest.route_digest!=routes.route_digest()||manifest.epoch!=scope.epoch||manifest.history_sha256!=history.sha256||!(1..=MAX_GENERATIONS).contains(&manifest.links.len()){return Err(Error::Scope)}
  let gate=ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
  let dispatch=ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Receipt)?;
  let journal=ProductionReceiptJournal::reopen(&paths.receipts,routes).map_err(|_|Error::Receipt)?;
  let mut layers=Vec::new();let mut ids=RetiredIdentities::default();let mut owner=BTreeMap::new();
  let mut queue_paths=BTreeSet::new();let mut manifest_paths=BTreeSet::new();let mut ingress_paths=BTreeSet::new();
  for (index,l) in manifest.links.iter().enumerate(){
   if !manifest_paths.insert(l.manifest_path.clone())||!ingress_paths.insert(l.prior_ingress_root.clone()){return Err(Error::Scope)}
   let raw=crate::runtime_profile::read_owner_recipe(&l.manifest_path).map_err(|_|Error::Scope)?;
   if hash(&raw)!=l.manifest_sha256{return Err(Error::Scope)}
   let m:ScopeGenerationManifest=serde_json::from_slice(&raw).map_err(|_|Error::Scope)?;
   if serde_json::to_vec(&m).map_err(|_|Error::Scope)?!=raw||m.schema_version!=1||m.preview.schema_version!=1||
    hash(&serde_json::to_vec(&m.preview).map_err(|_|Error::Scope)?)!=m.preview_digest||m.preview.route_digest!=routes.route_digest()||
    m.preview.epoch!=scope.epoch||m.preview.history_digest!=history.sha256||!m.preview.owner_review_and_drain_required{return Err(Error::Scope)}
   let prior_queue=if index==0{paths.review.as_path()}else{layers.last().map(|l:&Layer|l.manifest.active_review_root.as_path()).ok_or(Error::Scope)?};
   if !queue_paths.insert(m.prior_review_root.clone())||m.prior_review_root!=prior_queue||m.active_review_root==m.prior_review_root||m.active_review_root.parent()!=m.prior_review_root.parent()||!m.active_review_root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rust-prod-review-generation-")){return Err(Error::Scope)}
   if index>0{
    let previous=&layers[index-1].manifest;
    if previous.preview.candidate_policy_digest!=m.preview.prior_policy_digest||previous.preview.candidate_registry_digest!=m.preview.prior_registry_digest||manifest.links[index-1].active_ingress_root!=l.prior_ingress_root{return Err(Error::Scope)}
   }
   let prior=RootPolicy::load_private(&l.prior_policy_path).map_err(|_|Error::Scope)?;
   let next_policy=if let Some(next)=manifest.links.get(index+1){RootPolicy::load_private(&next.prior_policy_path).map_err(|_|Error::Scope)?}else{active_policy.clone()};
   if prior.digest()!=m.preview.prior_policy_digest||next_policy.digest()!=m.preview.candidate_policy_digest{return Err(Error::Scope)}
   if let Some(next)=manifest.links.get(index+1){if l.active_ingress_root!=next.prior_ingress_root{return Err(Error::Scope)}}
   else if l.active_ingress_root!=active_ingress_root||m.active_review_root!=active_queue_root{return Err(Error::Scope)}
   let old_ingress=Ingress::open(&l.prior_ingress_root,routes,&prior).map_err(|_|Error::Scope)?;
   let next_ingress=Ingress::open(&l.active_ingress_root,routes,&next_policy).map_err(|_|Error::Scope)?;
   let old_setup=old_ingress.registered_only_public_setup().map_err(|_|Error::Scope)?;
   let next_live=next_ingress.registered_only_public_setup().map_err(|_|Error::Scope)?;
   let (next_setup,new_setup_sha)=read_canonical(&l.active_ingress_root.join("generation-public-setup.json"))?;
   if next_setup["scope"]!=next_live["scope"]||next_setup["server_public_key"]!=next_live["server_public_key"]||next_setup["transport_scope_digest"]!=next_live["transport_scope_digest"]||
      old_setup["scope"]["registered_only"]["registry_digest"]!=m.preview.prior_registry_digest||next_setup["scope"]["registered_only"]["registry_digest"]!=m.preview.candidate_registry_digest{return Err(Error::Scope)}
   // Verify historical rebind without re-evaluating the expired optional
   // transport renewal lease as fresh authority. Raw signed setup bytes are
   // independently pinned below by the original signed final commit.
   let mut historic=next_setup.clone();historic.as_object_mut().ok_or(Error::Scope)?.remove("transport_renewal");
   crate::https_ingress::verify_generation_rebind(&old_setup,&historic,&l.manifest_sha256).map_err(|_|Error::Scope)?;
   let stage=l.manifest_path.parent().ok_or(Error::Scope)?;
   let(approval,approval_sha)=read_canonical(&stage.join("activation-review.approved.json"))?;
   let(commit,_)=read_canonical(&stage.join("activation-commit.json"))?;
   let pin=old_setup["server_public_key"].as_str().ok_or(Error::Scope)?;
   crate::https_ingress::verify_generation_activation_commit(&commit,&approval,pin).map_err(|_|Error::Scope)?;
   let body=&commit["body"];
   if body["generation_manifest_sha256"]!=l.manifest_sha256||body["approval_sha256"]!=approval_sha||body["ingress_setup_sha256"]!=new_setup_sha||body["prior_scope_digest"]!=old_setup["transport_scope_digest"]||body["new_scope_digest"]!=next_setup["transport_scope_digest"]||body["server_public_key"]!=pin{return Err(Error::Scope)}
   let q=ApprovalReadSnapshot::open(&m.prior_review_root,routes,&prior).map_err(|_|Error::Approval)?;
   let(retention,mut layer_ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;
   if retention.identity_digest!=m.preview.prior_queue_identity_digest||retention.inventory_digest!=m.preview.prior_queue_inventory_digest||retention.expired_approvals!=m.preview.expired_approvals||retention.reserved_approvals!=m.preview.reserved_approvals{return Err(Error::Hold)}
   let(inbox,old_ids)=old_ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;
   if inbox!=m.prior_inbox_inventory_digest{return Err(Error::Hold)}layer_ids.request_ids.extend(old_ids);
   // Every archived receipt must independently be terminal and delivered or
   // direct-only; no pending publication/reconciliation may disappear at a
   // cutover. A held request remains held and blocks this transition.
   let(_,proofs)=q.retained_generation().map_err(|_|Error::Hold)?;
   let mut terminal=0;let mut abandoned=0;
   for proof in proofs{
    let r=proof.request();
    if gate.state_for(proof.doc_id(),r).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){
      dispatch.verified_abandoned(&proof,&q,&gate).map_err(|_|Error::Receipt)?;
      journal.verify_absent_for_reconciliation(&r.id).map_err(|_|Error::Receipt)?;
      if !journal.direct_only(&proof).map_err(|_|Error::Receipt)?{return Err(Error::Receipt)}abandoned+=1;
    }else{
      let v=dispatch.verified_publication(&proof,&q,&gate).map_err(|_|Error::Receipt)?;
      let _=journal.is_confirmed(proof.doc_id(),&r.id,v.receipt_digest()).map_err(|_|Error::Receipt)?;
      let _=journal.direct_only(&proof).map_err(|_|Error::Receipt)?;terminal+=1;
    }
   }
   if terminal!=m.preview.verified_terminal||abandoned!=m.preview.verified_abandoned{return Err(Error::Receipt)}
   let active=ApprovalReadSnapshot::open(&m.active_review_root,routes,&next_policy).map_err(|_|Error::Approval)?;
   if active.generation_identity_digest().map_err(|_|Error::Approval)?!=m.active_queue_identity_digest{return Err(Error::Scope)}
   if layer_ids.request_ids.len()!=m.retired_id_count{return Err(Error::Hold)}
   merge_ids(&mut ids,&mut owner,&layer_ids,index)?;
   layers.push(Layer{manifest:m,policy:prior,ingress:old_ingress,ids:layer_ids});
  }
  if queue_paths.contains(active_queue_root)||ingress_paths.contains(active_ingress_root)||manifest.links.last().is_none_or(|l|l.active_ingress_root!=active_ingress_root){return Err(Error::Scope)}
  Ok(Self{manifest,layers,ids,owner,active_queue:active_queue_root.to_owned()})
 }
 pub(crate) fn retired_identities(&self)->RetiredIdentities{self.ids.clone()}
 pub(crate) fn base_queue(&self)->&Path{&self.layers[0].manifest.prior_review_root}
 pub(crate) fn base_policy(&self)->&RootPolicy{&self.layers[0].policy}
 pub(crate) fn checked_retired_identities(&self,routes:&LocalReviewRoutes)->R<RetiredIdentities>{
  let mut ids=RetiredIdentities::default();let mut owners=BTreeMap::new();
  for (i,l) in self.layers.iter().enumerate(){let q=ApprovalReadSnapshot::open(&l.manifest.prior_review_root,routes,&l.policy).map_err(|_|Error::Approval)?;let(before,mut layer_ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;let(inbox,old)=l.ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;layer_ids.request_ids.extend(old);
   if before.identity_digest!=l.manifest.preview.prior_queue_identity_digest||before.inventory_digest!=l.manifest.preview.prior_queue_inventory_digest||inbox!=l.manifest.prior_inbox_inventory_digest||layer_ids.request_ids!=l.ids.request_ids||layer_ids.grant_ids!=l.ids.grant_ids{return Err(Error::Hold)}merge_ids(&mut ids,&mut owners,&layer_ids,i)?;
  }if ids.request_ids!=self.ids.request_ids||ids.grant_ids!=self.ids.grant_ids{return Err(Error::Hold)}Ok(ids)
 }
 pub(crate) fn historical_proof(&self,routes:&LocalReviewRoutes,r:&crate::protocol::extended::ExtendedRequest)->R<Option<crate::production_review::BackgroundProof>>{
  let Some(idx)=self.owner.get(&r.id)else{return Ok(None)};self.checked_retired_identities(routes)?;
  let l=&self.layers[*idx];let q=ApprovalReadSnapshot::open(&l.manifest.prior_review_root,routes,&l.policy).map_err(|_|Error::Approval)?;
  let p=q.lookup_any(r.protocol,routes.doc_for(r.protocol),&r.id).map_err(|_|Error::Approval)?;
  if p.as_ref().is_some_and(|p|p.request()!=r){return Err(Error::Receipt)}Ok(p)
 }
 pub(crate) fn historical_delivery(&self,paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,journal:&ProductionReceiptJournal)->R<Vec<crate::production_dispatch::VerifiedProductionReceipt>>{
  self.checked_retired_identities(routes)?;let gate=ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;let d=ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Receipt)?;
  let mut pending=Vec::new();for l in &self.layers{let q=ApprovalReadSnapshot::open(&l.manifest.prior_review_root,routes,&l.policy).map_err(|_|Error::Approval)?;let(_,proofs)=q.retained_generation().map_err(|_|Error::Hold)?;for p in proofs{
   if gate.state_for(p.doc_id(),p.request()).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){d.verified_abandoned(&p,&q,&gate).map_err(|_|Error::Receipt)?;journal.verify_absent_for_reconciliation(&p.request().id).map_err(|_|Error::Receipt)?;continue}
   let verified=d.historical_delivery_proof(&p,&q,&gate).map_err(|_|Error::Receipt)?;
   if !journal.is_confirmed(p.doc_id(),&p.request().id,verified.receipt_digest()).map_err(|_|Error::Receipt)?&&!journal.direct_only(&p).map_err(|_|Error::Receipt)?{pending.push(verified)}
  }}Ok(pending)
 }
 pub fn retired_request_count(&self)->usize{self.ids.request_ids.len()}
 pub fn active_queue(&self)->&Path{&self.active_queue}
 pub(crate) fn ends_at(&self,manifest:&Path,sha:&str)->bool{self.manifest.links.last().is_some_and(|l|l.manifest_path==manifest&&l.manifest_sha256==sha)}
 pub(crate) fn retained_proofs(&self,routes:&LocalReviewRoutes)->R<Vec<crate::production_review::BackgroundProof>>{
  self.checked_retired_identities(routes)?;let mut out=Vec::new();for l in &self.layers{let q=ApprovalReadSnapshot::open(&l.manifest.prior_review_root,routes,&l.policy).map_err(|_|Error::Approval)?;let(_,proofs)=q.retained_generation().map_err(|_|Error::Hold)?;out.extend(proofs);}Ok(out)
 }
 pub(crate) fn dashboard_delivery_ack(&self,r:&crate::protocol::extended::ExtendedRequest,digest:&str,doc:&str,route:&str)->bool{
  self.layers.iter().any(|l|l.ingress.dashboard_delivery_ack(r,digest,doc,route))
 }
 pub(crate) fn archived_counts(&self)->(usize,usize){(self.layers.iter().map(|l|l.manifest.preview.verified_terminal).sum(),self.layers.iter().map(|l|l.manifest.preview.verified_abandoned).sum())}
 pub fn archive_links(&self)->Vec<ArchiveLink>{self.manifest.links.clone()}
 pub fn contains(&self,id:&str)->bool{self.owner.contains_key(id)}
 /// Read-only exact status cross-check against the correct historical
 /// signer/queue; no live old registry, no receipt replay/re-execution.
 pub(crate) fn retained_status(&self,paths:&WorkerPaths,routes:&LocalReviewRoutes,scope:&Scope,history:&HistoryBinding,active:&Ingress,v:&ValidatedRequest)->R<Option<serde_json::Value>>{
  let r=v.request();let Some(idx)=self.owner.get(&r.id)else{return Ok(None)};
  if self.manifest.route_digest!=routes.route_digest()||self.manifest.epoch!=scope.epoch||self.manifest.history_sha256!=history.sha256{return Err(Error::Scope)}
  let layer=self.layers.get(*idx).ok_or(Error::Scope)?;let q=ApprovalReadSnapshot::open(&layer.manifest.prior_review_root,routes,&layer.policy).map_err(|_|Error::Approval)?;
  let(before,mut ids)=q.retained_identity_set().map_err(|_|Error::Hold)?;let(inbox,old)=layer.ingress.retained_generation_inventory().map_err(|_|Error::Receipt)?;ids.request_ids.extend(old);
  if before.identity_digest!=layer.manifest.preview.prior_queue_identity_digest||before.inventory_digest!=layer.manifest.preview.prior_queue_inventory_digest||inbox!=layer.manifest.prior_inbox_inventory_digest||ids.request_ids!=layer.ids.request_ids||ids.grant_ids!=layer.ids.grant_ids{return Err(Error::Hold)}
  let review=||serde_json::json!({"status":"review_required","id":r.id,"fingerprint":r.fingerprint});
  let Some(proof)=q.lookup_any(r.protocol,routes.doc_for(r.protocol),&r.id).map_err(|_|Error::Approval)?else{return Ok(Some(review()))};
  if proof.request()!=r{return Err(Error::Scope)}
  layer.ingress.authenticate_retained_status(active,v,&proof).map_err(|_|Error::Scope)?;
  let gate=ProductionGateStatusReader::open(&paths.gate,scope.clone(),history.clone(),routes).map_err(|_|Error::History)?;
  let dispatch=ProductionDispatcherStatusReader::open(&paths.dispatcher,routes,scope).map_err(|_|Error::Receipt)?;
  if gate.state_for(proof.doc_id(),r).map_err(|_|Error::History)?.as_deref()==Some("ABANDONED_HOLD"){
    dispatch.verified_abandoned(&proof,&q,&gate).map_err(|_|Error::Receipt)?;return Ok(Some(serde_json::json!({"status":"review_required","reason":"owner_reviewed_abandoned_no_replay","id":r.id,"fingerprint":r.fingerprint})))
  }
  let verified=dispatch.verified_publication(&proof,&q,&gate).map_err(|_|Error::Receipt)?;let rec=verified.receipt();
  if rec.request_id!=r.id||rec.fingerprint!=r.fingerprint||r.payload["action"].as_str()!=Some(rec.action.as_str()){return Err(Error::Receipt)}
  Ok(Some(serde_json::json!({"status":rec.status,"id":r.id,"fingerprint":r.fingerprint,"receipt_digest":verified.receipt_digest(),"receipt":rec})))
 }
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn generation_chain_rejects_duplicate_requests_or_grants_and_routes_two_layers(){
  let mut aggregate=RetiredIdentities::default();let mut owner=BTreeMap::new();
  let mut a=RetiredIdentities::default();a.request_ids.insert("old-request-one".into());a.grant_ids.insert("old-grant-one".into());
  let mut b=RetiredIdentities::default();b.request_ids.insert("middle-request-two".into());b.grant_ids.insert("middle-grant-two".into());
  merge_ids(&mut aggregate,&mut owner,&a,0).unwrap();merge_ids(&mut aggregate,&mut owner,&b,1).unwrap();
  assert_eq!(owner.get("old-request-one"),Some(&0));assert_eq!(owner.get("middle-request-two"),Some(&1));
  assert_eq!(aggregate.request_ids.len(),2);assert!(merge_ids(&mut aggregate,&mut owner,&a,2).is_err());
  let mut duplicate=RetiredIdentities::default();duplicate.request_ids.insert("new-request-three".into());duplicate.grant_ids.insert("middle-grant-two".into());assert!(merge_ids(&mut aggregate,&mut owner,&duplicate,2).is_err());
 }
}
