//! Standalone specification model only, never linked into the Bridge.
//! Digests and VerifiedDecision are symbolic witnesses: production must derive
//! them from descriptor-pinned files and cryptographically verify signatures.
//! No signing, filesystem mutation, authorization creation or execution here.
type Digest = [u8; 32];
type Source = [u8; 20];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Authority {
    root_policy: Digest, registry: Digest, capability_policy: Digest,
    native_policy: Digest, transport_scope: Digest, routes: Digest,
    profile_parent: Digest, client_pins: Digest, server_pin: Digest,
    owner_pin: Digest, expires_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    original_manifest: Digest, original_activation: Digest,
    tip: Digest, sequence: u64, authority: Authority,
    launcher: Digest, binary: Digest, source: Source,
    native_state: Digest, history: Digest, ledger: Digest,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Review {
    prior: Snapshot, prior_record_digest: Digest, candidate: Snapshot, quiescence_witness: Digest,
    issued_at: u64, valid_until: u64,
}
// Only stands for cryptographically authenticated owner decision in this model.
// A production constructor must verify canonical bytes, signature/domain,
// signer continuity and a local review ceremony. Never deserialize this type.
#[derive(Clone, Debug)]
struct VerifiedDecision {
    signer: Digest, proof_digest: Digest, body: Review,
}
#[derive(Clone, Debug)]
struct Evidence {
    observed: Snapshot, measured_candidate: Snapshot,
    witness_digest: Digest, exact_launcher_binary_only_diff: bool,
    production_lock: bool, native_lock: bool, ingress_lock: bool,
    managed_idle: bool, native_idle: bool, unresolved: u64,
    pending: bool, previous_successor_exists: bool, successor_id_seen: bool,
    predecessor_verified: bool, predecessor_record_digest: Digest,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal { Prior, Authority, Candidate, Drain, Fork, Review, Expired }
fn nonzero(d: &Digest) -> bool { *d != [0;32] }

fn validate(prior: &Snapshot, review: &Review, verified: &VerifiedDecision, ev: &Evidence, now: u64)
    -> Result<(), Refusal>
{
    let next = &review.candidate;
    if !ev.predecessor_verified || ev.observed != *prior || review.prior != *prior ||
        !nonzero(&prior.original_manifest) || !nonzero(&prior.original_activation) ||
        !nonzero(&prior.tip) || !nonzero(&review.prior_record_digest) ||
        review.prior_record_digest != ev.predecessor_record_digest || next.original_manifest != prior.original_manifest ||
        next.original_activation != prior.original_activation {
        return Err(Refusal::Prior);
    }
    if next.authority != prior.authority || next.native_state != prior.native_state ||
        next.history != prior.history || next.ledger != prior.ledger {
        return Err(Refusal::Authority);
    }
    if ev.pending || ev.previous_successor_exists || ev.successor_id_seen ||
        prior.sequence.checked_add(1) != Some(next.sequence) ||
        !nonzero(&next.tip) || next.tip == prior.tip {
        return Err(Refusal::Fork);
    }
    if next.binary == prior.binary || next.launcher == prior.launcher || next.source == prior.source ||
        !nonzero(&next.binary) || !nonzero(&next.launcher) || next.source == [0;20] ||
        ev.measured_candidate != *next || !ev.exact_launcher_binary_only_diff {
        return Err(Refusal::Candidate);
    }
    if !ev.production_lock || !ev.native_lock || !ev.ingress_lock || !ev.managed_idle || !ev.native_idle ||
        ev.unresolved != 0 || ev.witness_digest != review.quiescence_witness ||
        !nonzero(&ev.witness_digest) {
        return Err(Refusal::Drain);
    }
    if !nonzero(&prior.authority.owner_pin) || !nonzero(&verified.proof_digest) ||
        verified.signer != prior.authority.owner_pin ||
        verified.body != *review {
        return Err(Refusal::Review);
    }
    if now >= prior.authority.expires_at || now < review.issued_at || now >= review.valid_until ||
        review.valid_until > prior.authority.expires_at ||
        review.valid_until.checked_sub(review.issued_at).is_none_or(|ttl| ttl == 0 || ttl > 300) {
        return Err(Refusal::Expired);
    }
    Ok(())
}

// Model read-only recovery classification. No transition executes a job or
// starts either worker. A pending marker is never automatically cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Marker { Absent, Pending, Committed }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Classification { PriorVerified, CandidateVerified, OwnerRecoveryRequired, Hold }
fn classify(marker: Marker, observed: &Snapshot, prior: &Snapshot, next: &Snapshot,
    proof_verified: bool, guards_clear: bool, now: u64) -> Classification
{
    if !guards_clear || now >= prior.authority.expires_at ||
        next.authority != prior.authority || next.native_state != prior.native_state ||
        next.history != prior.history || next.ledger != prior.ledger {
        return Classification::Hold;
    }
    match marker {
        Marker::Absent if observed == prior && !proof_verified => Classification::PriorVerified,
        Marker::Committed if observed == next && proof_verified => Classification::CandidateVerified,
        Marker::Pending if observed == prior || (observed == next && proof_verified) =>
            Classification::OwnerRecoveryRequired,
        _ => Classification::Hold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Snapshot, Review, VerifiedDecision, Evidence) {
        let prior = Snapshot {
            original_manifest: [1;32], original_activation: [2;32], tip: [3;32], sequence: 3,
            authority: Authority {root_policy:[4;32],registry:[5;32],capability_policy:[6;32],
                native_policy:[7;32],transport_scope:[8;32],routes:[9;32],profile_parent:[10;32],
                client_pins:[11;32],server_pin:[12;32],owner_pin:[13;32],expires_at:1000},
            launcher:[14;32],binary:[15;32],source:[16;20],native_state:[17;32],
            history:[18;32],ledger:[19;32],
        };
        let mut candidate = prior.clone();
        candidate.sequence += 1; candidate.tip=[20;32]; candidate.launcher=[21;32];
        candidate.binary=[22;32]; candidate.source=[23;20];
        let review=Review{prior:prior.clone(),prior_record_digest:[25;32],candidate:candidate.clone(),
            quiescence_witness:[24;32],issued_at:100,valid_until:200};
        let verified=VerifiedDecision{signer:prior.authority.owner_pin,
            proof_digest:[26;32],body:review.clone()};
        let ev=Evidence{observed:prior.clone(),measured_candidate:candidate,witness_digest:[24;32],
            exact_launcher_binary_only_diff:true,production_lock:true,native_lock:true,ingress_lock:true,
            managed_idle:true,native_idle:true,unresolved:0,pending:false,previous_successor_exists:false,
            successor_id_seen:false,predecessor_verified:true,predecessor_record_digest:[25;32]};
        (prior,review,verified,ev)
    }
    #[test] fn exact_binary_replacement_only() {
        let (p,r,v,e)=fixture();
        assert_eq!(validate(&p,&r,&v,&e,150),Ok(()));
    }
    #[test] fn all_authority_and_native_state_changes_refused() {
        let (p,r,v,e)=fixture();
        for mutate in [
            (|s:&mut Snapshot|s.authority.root_policy=[99;32]) as fn(&mut Snapshot),
            |s|s.authority.registry=[99;32], |s|s.authority.capability_policy=[99;32],
            |s|s.authority.native_policy=[99;32], |s|s.authority.transport_scope=[99;32],
            |s|s.authority.routes=[99;32], |s|s.authority.profile_parent=[99;32],
            |s|s.authority.client_pins=[99;32], |s|s.authority.server_pin=[99;32],
            |s|s.authority.owner_pin=[99;32], |s|s.authority.expires_at+=1,
            |s|s.native_state=[99;32], |s|s.history=[99;32], |s|s.ledger=[99;32],
        ] {
            let (mut r,mut v,mut e)=(r.clone(),v.clone(),e.clone());
            mutate(&mut r.candidate); v.body=r.clone(); e.measured_candidate=r.candidate.clone();
            assert_eq!(validate(&p,&r,&v,&e,150),Err(Refusal::Authority));
        }
    }
    #[test] fn stale_predecessor_fork_and_replayed_review_refused() {
        let (p,r,v,e)=fixture();
        let mut x=e.clone(); x.observed.tip=[31;32];
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Prior));
        let mut x=e.clone(); x.predecessor_verified=false;
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Prior));
        let mut x=e.clone(); x.previous_successor_exists=true;
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Fork));
        let mut x=e.clone(); x.successor_id_seen=true;
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Fork));
        let mut x=e.clone(); x.predecessor_record_digest=[31;32];
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Prior));
        let mut x=e.clone(); x.pending=true;
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Fork));
        let mut bad=r.clone(); bad.candidate.sequence=p.sequence;
        assert_eq!(validate(&p,&bad,&v,&e,150),Err(Refusal::Fork));
    }
    #[test] fn candidate_tampering_and_wrong_signature_witness_refused() {
        let (p,r,v,e)=fixture();
        let mut x=e.clone(); x.measured_candidate.binary=[33;32];
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Candidate));
        let mut x=e.clone(); x.exact_launcher_binary_only_diff=false;
        assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Candidate));
        let mut bad=v.clone(); bad.signer=[33;32];
        assert_eq!(validate(&p,&r,&bad,&e,150),Err(Refusal::Review));
        let mut bad=v.clone(); bad.body.quiescence_witness=[33;32];
        assert_eq!(validate(&p,&r,&bad,&e,150),Err(Refusal::Review));
    }
    #[test] fn missing_lock_or_unresolved_execution_refused() {
        let (p,r,v,e)=fixture();
        for mutate in [
            (|x:&mut Evidence|x.production_lock=false) as fn(&mut Evidence),
            |x|x.native_lock=false,|x|x.ingress_lock=false,|x|x.managed_idle=false,
            |x|x.native_idle=false,|x|x.unresolved=1,|x|x.witness_digest=[44;32],
        ] {
            let mut x=e.clone(); mutate(&mut x);
            assert_eq!(validate(&p,&r,&v,&x,150),Err(Refusal::Drain));
        }
    }
    #[test] fn expired_or_future_review_cannot_commit() {
        let (p,r,v,e)=fixture();
        assert_eq!(validate(&p,&r,&v,&e,99),Err(Refusal::Expired));
        assert_eq!(validate(&p,&r,&v,&e,200),Err(Refusal::Expired));
        assert_eq!(validate(&p,&r,&v,&e,1000),Err(Refusal::Expired));
    }
    #[test] fn every_partial_transition_blocks_start_and_requires_local_recovery() {
        let (p,r,_,_)=fixture(); let n=&r.candidate;
        assert_eq!(classify(Marker::Absent,&p,&p,n,false,true,150),Classification::PriorVerified);
        assert_eq!(classify(Marker::Pending,&p,&p,n,true,true,150),Classification::OwnerRecoveryRequired);
        assert_eq!(classify(Marker::Pending,n,&p,n,true,true,150),Classification::OwnerRecoveryRequired);
        assert_eq!(classify(Marker::Pending,n,&p,n,false,true,150),Classification::Hold);
        assert_eq!(classify(Marker::Committed,n,&p,n,true,true,150),Classification::CandidateVerified);
        assert_eq!(classify(Marker::Committed,&p,&p,n,true,true,150),Classification::Hold);
        assert_eq!(classify(Marker::Committed,n,&p,n,false,true,150),Classification::Hold);
        assert_eq!(classify(Marker::Absent,n,&p,n,true,true,150),Classification::Hold);
        assert_eq!(classify(Marker::Committed,n,&p,n,true,false,150),Classification::Hold);
        assert_eq!(classify(Marker::Committed,n,&p,n,true,true,1000),Classification::Hold);
    }
}
