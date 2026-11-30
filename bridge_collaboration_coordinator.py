"""BRIDGE-owned extension; do not change ECLIPSE core engine identity."""
from eclipse_collaboration import Coordinator,exclusive,digest,NeedsUser
from collaboration_retry_hook import prepare_retry

class BridgeCoordinator(Coordinator):
    def prepare_telegram_retry(self,task_id,intents,event,*,admission,provider_available,binding_verified,authorized):
        return prepare_retry(self,task_id,intents,event,admission=admission,
          provider_available=provider_available,binding_verified=binding_verified,authorized=authorized,
          exclusive=exclusive,digest=digest,NeedsUser=NeedsUser)
