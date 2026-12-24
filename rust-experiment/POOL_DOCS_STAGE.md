# Local approved dispatcher pool, dedicated Docs staging

This experimental integration is separate from the existing serial fixture/dispatch consumer. It must not be used against production or an existing serial staging Doc. The operator supplies independently configured `ECLIPSE_RUST_POOL_DOC_ID` and the distinct existing serial `ECLIPSE_RUST_TEST_DOC_ID`. The target must exactly match the pool ID; there are no defaults.

The pool Doc needs unique standalone `RUST_BRIDGE_STAGING_FIXTURES_V1` and `RUST_BRIDGE_APPROVED_POOL_V1` markers before request/receipt/status blocks. It also needs the chosen provider's exact receipt/archive markers and the status query/reply markers from RECEIPT_PARITY.md. The provider is pinned in the dedicated local route, and every request must be background-only with a `rustfixture-pool-` ID. Mixed providers, contradictory IDs, malformed protected sections and changed admitted selectors fail closed. No request body can create a grant, pool workspace, file selector, or approval.

The trusted local operator first creates a new canonical owner-private `rust-dispatch-pool-*` root using the local ApprovedDispatchPool API and prepares each exact request-specific Dispatcher grant. A locally reviewed Run script is not OS-sandboxed by its working directory. Review exact scripts; no device-auth or provider actions are enabled by this integration. A script must only perform explicitly approved local fixture work.

The CLI has two explicit modes (all paths absolute and canonical):

- `staging_pool_docs prepare-test-state TEST_DOC POOL_ROOT NEW_FIXTURE_STATE PROVIDER WORKERS`: only for an empty scheduler, creates a separate private fixture-state lock, new durable receipt ledger and route binding. This does not access Docs, read OAuth credentials, create grants or execute jobs.
- `staging_pool_docs run TEST_DOC POOL_ROOT AUTH_DIR FIXTURE_STATE PROVIDER WORKERS MAX_CYCLES POLL_SECONDS`: verifies the durable route, root and lock before native OAuth; runs 1–60 bounded cycles, polling at 2–60 seconds, 1–4 workers, no more than one wave-sized batch per tick. An existing cycle can finish after the 15 minute between-cycle deadline. SIGINT/SIGTERM requests safe stop, not interruption of a write. Missing fresh resource measurement closes admission. No service installation.

Every cycle enumerates all durable admitted selectors, not just visible Doc requests. Terminal receipts must match request ID, fingerprint, action, and scheduler terminal status. Exact local receipt is recorded before typed revision-guarded publication. Unknown acknowledgments must reconcile through exact readback; no new dispatch occurs while a pending receipt is uncertain. A changed request ID/fingerprint is refused. The host-wide write-once registry, local route binding and exclusive fixture lock protect one canonical pool per document. Do not repoint the serial allowlist or configure a second registry. Older independent clients and separate hosts do not share global deduplication. Removing an admitted but still QUEUED request frame holds execution after known terminal receipt publication. It must be explicitly canceled locally or restored as the exact original request. Fresh document revision, canonical frame and local-ledger evidence are rechecked after receipt reconciliation and immediately before the scheduling wave. Unknown/forged receipts, missing confirmed evidence, and duplicates across active/archive sections hold rather than restore or replay. Exact documented archive transitional states hold new execution until the explicit archive reconciliation is finished. Full receipt history stays in the private ledger.

Cloud-only validation: eight integration module tests passed, including actual native pool executing an independently approved local synthetic read fixture with mocked Docs, duplicate polling, locally absent approval, changed fingerprint, missing metrics, removed-frame receipt reconciliation, ambiguous acknowledgment and provider/device/marker gates. The actual CLI was built; missing independent pool allowlist exits before accessing any state or credentials.

No real staging or production Google Docs calls, token reads, external device/provider actions, or production queue/service changes occurred. Live native TLS/Docs interoperability, dedicated route provisioning, real tablet resource measurement and operational cutover are unverified.

Local preparation without writing Rust code:

```sh
staging_pool_admin init "$ECLIPSE_RUST_POOL_DOC_ID" ABS_NEW_POOL_ROOT 2
staging_pool_docs prepare-test-state "$ECLIPSE_RUST_POOL_DOC_ID" ABS_NEW_POOL_ROOT ABS_NEW_FIXTURE_STATE chatgpt 2
staging_pool_admin prepare-job "$ECLIPSE_RUST_POOL_DOC_ID" ABS_NEW_POOL_ROOT 2 rustfixture-pool-example01
```

All commands are local, require the separate serial and pool allowlist
values, and create private fresh state. The admin commands require an
interactive local confirmation and do not grant execution. For the prepared
deterministic job root (POOL_ROOT/rust-stage-job-rustfixture-pool-example01),
use the existing local staging_review approve command with its allowlist
temporarily set to the **pool** document in that command's environment only.
Review the exact full local request in an owner-only canonical JSON file;
never pass remote or unreviewed instructions through automated approval.

A canonical host-wide binding directory must be initialized once, owner
private (0700), and supplied independently by the local operator:

```sh
install -d -m 700 "$HOME/.local/state/rust-docs-bindings"
export ECLIPSE_RUST_POOL_BINDINGS_ROOT="$HOME/.local/state/rust-docs-bindings"
```

All pool consumers on the host must share this exact registry. A write-once
Doc binding pins the chosen pool, fixture lock directory, provider and serial
Doc. Any second root for the same Doc or wrong provider is rejected before
OAuth. The configured registry is a trusted host configuration, not a
remote-input field. Partial binding creation must be reconciled locally,
not silently overwritten or sidestepped with another registry. Distinct
hosts and older independent code paths do not share this ledger; a single
owner-authorized running consumer per Doc remains an operational gate.

The lifetime cap is 256 admitted request identities per dedicated pool. The next new request is refused atomically before scheduling; existing exact queued duplicates do not consume additional capacity. A queued selector absent from the latest verified Doc is held, requiring owner-local cancellation or restoration. Once an actual dispatch begins, deleting a Doc frame cannot interrupt an in-flight side effect.

Integrated verification: **243 all-targets offline tests passed**. The
actual local admin CLI created a synthetic private pool, prepared its
dedicated fixture/receipt state and a fresh request workspace. Duplicate
initialization and an alternate pool root for the same Doc were refused;
the alternate fixture state did not get created. No real credentials,
Google Docs traffic, device traffic, or command approval was involved in
that CLI smoke. The next live validation must use a new isolated Doc
and explicitly approved harmless fixtures.
