//! Recovery adapter for exact authenticated STATUS. No COMMAND/ACK submission.
//! This crate intentionally reuses existing owner policy/authentication rather
//! than reimplementing the registered-only authorization contract. The same
//! encrypted inner request travels through HTTPS or V3.
use auth_core::{
    https_ingress::{Envelope, Ingress, Operation},
    installed_recipes::RegisteredRegistry,
    production_review::{LocalReviewRoutes, RootPolicy},
};
use recovery_core::{
    https_ingress_crypto::SecureOperation,
    legacy_carrier_status::{self, Carrier, Observation},
    recovery_shared_ingress::{AdmissionBackend, BackendError, BackendReply, TransportVerified},
};
use serde_json::json;
use std::path::PathBuf;

/// The owner-reviewed application supplies the existing authenticated Ingress
/// and its exact route/policy/registry context. No network bind or key loading
/// is performed by this read-only adapter.
pub struct LegacyStatusBackend {
    ingress: Ingress,
    routes: LocalReviewRoutes,
    policy: RootPolicy,
    registry_path: PathBuf,
    queue_db: PathBuf,
}
impl LegacyStatusBackend {
    pub fn new(ingress: Ingress, routes: LocalReviewRoutes, policy: RootPolicy,
        registry_path: PathBuf, queue_db: PathBuf) -> Self {
        Self { ingress, routes, policy, registry_path, queue_db }
    }
}

fn project_status(observation: Option<Observation>) -> (&'static str, u16) {
    match observation.as_ref().map(|v| v.status.as_str()) {
        None => ("unknown", 200),
        Some("QUEUED") => ("queued", 200),
        Some("RUNNING") => ("running", 200),
        Some("WAITING_AUTH" | "INTERRUPTED") => ("hold", 200),
        // Terminal legacy rows are not production DispatchReceipt values.
        // Do not synthesize a completed signed receipt or ACK from their shape.
        Some("COMPLETED" | "FAILED" | "DECLINED") => ("review_required", 409),
        _ => ("review_required", 409),
    }
}
impl AdmissionBackend for LegacyStatusBackend {
    fn current_client_pin(&self, provider: &str) -> Result<String, BackendError> {
        self.ingress.parity_client_pin(provider).map_err(|_| BackendError::Refused)
    }
    fn authorize_and_handle(
        &mut self, request: &TransportVerified<'_>, _now: u64,
    ) -> Result<BackendReply, BackendError> {
        if request.operation() != SecureOperation::Status {
            return Err(BackendError::Refused);
        }
        // A nested delivery ACK is not an ordinary status envelope; keep it
        // disabled until a real adapted terminal receipt and ACK path exists.
        let envelope: Envelope = serde_json::from_slice(request.raw()).map_err(|_| BackendError::Refused)?;
        let registry = RegisteredRegistry::load(&self.registry_path, &self.routes, &self.policy).ok();
        let verified = self.ingress.authenticate_parity(registry.as_ref(), Operation::Status, &envelope)
            .map_err(|_| BackendError::Refused)?;
        let original = verified.request();
        // Both carriers use the exact same inner authorization and receipt ID.
        let observed = legacy_carrier_status::observe(&self.queue_db, Carrier::Https,
            verified.binding(), &original.id, &original.fingerprint)
            .map_err(|_| BackendError::Unavailable)?;
        let (status, http_code) = project_status(observed);
        Ok(BackendReply { http_code, body: json!({
            "status":status,"id":original.id,"fingerprint":original.fingerprint,
            "scope_binding":verified.binding()
        }) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn terminal_legacy_result_is_never_fabricated_as_signed_execution_receipt() {
        for state in ["COMPLETED","FAILED","DECLINED"] {
            assert_eq!(project_status(Some(Observation{id:"fixture_01".into(),status:state.into(),
                result:Some(json!({"status":"completed"})),result_sha256:Some("a".repeat(64))})),
                ("review_required",409));
        }
    }
    #[test]
    fn unresolved_work_is_status_only() {
        assert_eq!(project_status(None),("unknown",200));
        assert_eq!(project_status(Some(Observation{id:"fixture_02".into(),
            status:"INTERRUPTED".into(),result:None,result_sha256:None})),("hold",200));
    }
}

pub mod instant_request_factory;
