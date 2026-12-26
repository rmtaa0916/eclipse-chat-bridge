# Legacy-core multi-transport recovery

**Status:** source recovery and integration contract only. No installed release, transport connection, or live rollback is established by this document.

## Baseline and reuse

Preserve commit `62aad0fa385c0beaea0fb89637bb6e8f2465a303` as the recovery base. It contains the existing legacy watcher, queue, managed lifecycle, receipt recovery and guarded rollback. The installed historical checkout may contain owner-local changes; recover and compare it before activation. Do not replace it with an unverified checkout.

* `watch.py:360–408`: existing Docs intake, canonical fingerprinting and durable enqueue.
* `bridge_queue.py:105–159`: transactional enqueue, exact duplicate/conflict handling, rollback holds.
* `watch.py:410–494`: one FIFO claim, device lifecycle, execution, publication and recovery.
* `docs/BRIDGE_CONTROL_CENTER.md`: supervisor-owned start/restart, deferred restart when busy, independent status lane.
* `rust-experiment/PRODUCTION_ROLLBACK_PREPARE_STAGE17.md` and `rust-experiment/PYTHON_FALLBACK_GUARD.md`: guarded return and retained identities.

Reuse the public later source checkpoint `771f0fbd931d3293759d7d47f6a2cee1d9392074` for the HTTPS protocol and cryptographic implementation: `https_ingress_crypto.rs`, `https_ingress.rs`, `https_ingress_service.rs`, `tunnel_discovery.rs`. Preserve the existing V3 signed wire protocol using its independently authorized implementation; do not copy private carrier configuration or operational evidence into this public branch.

## Architecture

```text
Docs -------------+
HTTPS adapter ----+---- authenticated admission ---- durable legacy FIFO ---- legacy executor
V3 adapter -------+                 |                       |
                                     +---- shared status ----+---- terminal result store
                                                             |
                                         carrier-specific signed delivery/ACK
```

Keep the legacy executor and supervisor intact. Use new Rust transport adapters, not separate job executors. A transport is not an authorization grant. Each adapter verifies its own authenticated identity, freshness, scope, and exact request binding before handing an admitted request to a single queue interface. A shared request identity registry and existing rollback holds apply across carriers. Never feed unverified carrier data into the queue, write SQLite directly from a remote adapter, or accept carrier-supplied identity as authoritative.

## Smallest integration surface

1. **Admission:** factor the already-existing Docs enqueue integration into a shared local admission interface without changing known Docs request behavior. Expose it to the Rust adapters only via a local, owner-controlled, peer-authenticated IPC boundary. The interface must derive the authorized provider and route locally, normalize to the existing payload shape, and preserve exact request fingerprint/binding. No remote shell or arbitrary database access is introduced.
2. **Execution:** keep one worker and the existing `fetch_next_fifo`, lifecycle, execution and terminal transition logic. Retain existing path/credential/device boundaries. Shared queue IDs must reject conflicting fingerprints across carriers. A duplicate identical request returns existing status/receipt; it never creates another execution.
3. **Delivery:** the existing worker treats all non-Gemini protocols as ChatGPT Docs; that is the specific compatibility seam. Separate terminal-result persistence from carrier delivery. A Docs request continues existing Docs publication. HTTPS and V3 return their own authenticated status/receipt, and publication failures are delivery-only retries. Preserve exact receipt and ACK semantics. A response for one carrier must never be sent to another user's document or carrier.
4. **Connection recovery:** maintain transport sessions independently, renew discovery behind the scenes, and reconnect with bounded backoff. Recover enrolled client identities through owner-signed enrollment/replacement; do not share private signing keys or weaken verification. A disconnected carrier must not stop other carriers or the shared worker.
5. **Cutover:** prove service ownership and quiescence through the existing managed restart/rollback entrypoint. Retain all old/new request IDs (including uncertain and held states) under the existing rollback guard. Validate the actual local companion checkout, state, receipts and dependencies; do not overwrite owner-local changes. Avoid duplicate workers. Preserve the current installed release for recovery.

## Live acceptance (one harmless read-only operation per carrier)

* Docs: existing protocol request produces one terminal receipt.
* HTTPS: validated signed discovery, authenticated HELLO, admitted request, verified terminal receipt/acknowledgment.
* V3: authenticated HELLO, admitted request, completed signed receipt, exact verified ACK.
* Cross-carrier: same admitted ID with conflicting content is rejected; an exact duplicate is status-only. Delivery interruption or process restart does not repeat execution. Unrelated routes remain available.
* After read qualification, independently verify an explicitly authorized bounded workspace write and rollback. Do not claim write readiness from a list or status test.

No live test, installation, scope change, owner enrollment, or rollback may be inferred from this recovery branch, documentation, or a build alone.
