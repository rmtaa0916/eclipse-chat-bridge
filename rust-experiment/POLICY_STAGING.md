# Staging authorization capability parity

Baseline f24ab3a2d5b328e9e692b5da91ac553240ee6b85, existing Python implementation. Rust policy is an isolated, opt-in foundation, not a production authority.

## Audited Python behavior

- `bridge_capability_registry.py` exposes availability, authorized flags, side-effect/idempotency/approval metadata, resource lane estimates and alternative probes. Probe success is not user authorization. `bridge_decision_validator.py` validates accepted choices against known capabilities; approval and origin binding reside in `bridge_decision_journal.py`, `bridge_decision_outbox.py`, `bridge_telegram_decision_gateway.py` and managed-intake checks.
- `docs/MANAGED_READ_ONLY_INTAKE.md` requires explicit runtime enablement and an owner-only local manifest for exact root/objective/file-hash tasks. Remote request text cannot authorize roots; payload is rechecked before dispatch. Rust narrows this to fixed read operations, exact request fingerprints, doc/workspace and expiring one-use local grants.
- `watch.py` uses explicit auto/confirm modes, path resolution/credential restrictions for read and list, bounded shell scripts, process groups, timeout and output limits. Merely checking cwd does not sandbox a shell. Rust does not enable arbitrary scripts from this policy.
- `bridge_device_lifecycle.py` and `bridge_screen_auth.py` require opt-in awake/authenticated tasks, cooperative exclusive lease, same-user unlocked evidence and guarded sleep ownership. Background tasks must not touch the screen/device. Unverified auth waits; unknown user does not retry automatically.
- `bridge_supervisor.py`, `bridge.py`, `bin/eclipse-bridge` handle process ownership, health status and controlled lifecycle. Existing local credential-bound helper remains outside public companion checkout; it must be separately audited before any Rust equivalent. Do not run legacy service scripts to test Rust.

## Local trust boundary

`Policy::open(state_dir, expected_doc_id, expected_workspace)` accepts no defaults and must be supplied explicitly by the local operator. The canonical absolute state directory is owner-mode 0700 named rust-stage-*. Workspace is a canonical, owner-mode 0700 descendant with private intervening directories. The local operator provides owner-only 0600, regular single-link `policy-grants.json`; no symlink or credential discovery.

For a synthetic approved request, create a fresh matching manifest using local trusted configuration, not a Google Doc message. Example placeholders (replace with actual synthetic parsed-request fingerprint and current Unix timestamps):

```json
{"schema_version":1,"grants":[{"grant_id":"grant-0001","doc_id":"synthetic-doc","workspace":"/absolute/rust-stage-fixture/workspace","request_id":"request-42","fingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","operation":"read_file","issued_at":100,"expires_at":200}]}
```

Allowed operations: read_file, list_files, read_result, find_result. Write, run, device, network are hard denied even if the manifest says they are authorized; the trusted Docs transport handles its separate fixture-only delivery path. Unknown fields/operations, duplicate grant IDs, conflicting grants, scope mismatch, invalid hashes, more than 128 grants or 64KiB input, stale/future grants and expiry over 15 minutes deny. Re-read manifest each admission; revoking a grant prevents future admission, not an already authorized in-flight read. Local trusted time and filesystem owner are part of this trust boundary. This is not a sandbox against other software running as the same local user; dedicated isolation is required.

Call `authorize_request(doc_id, workspace, &immutable_parsed_request)` immediately before dispatch; it binds the parsed ID/hash/action. This consumes one local approval through atomic create_new private marker (fsync file and directory before returning success). Replayed grant IDs deny even after restart, including attempts to reuse the grant ID for a different request. A crash or storage error can consume the grant without execution, by design: inspect and supply a fresh approved grant if needed. Queue dedupe remains necessary to ensure a request cannot rerun with a different grant. Keep markers on backup/restore, do not reset them to retry. No grant can come from request text. The dispatcher still must verify actual source/path, fingerprint integrity and descriptor-safe filesystem access before reading.

## Remaining parity gates

Approval UI, owner identity and origin verification, nonce/digest, durable decisions/outbox, expiry and replay semantics across channels; full exact managed task DAG authorization and lock renewal; reviewed restricted execution sandbox for approved scripts, no inherited dangerous secrets, timeout, process groups and output safety; device-aware Rust lease/verified readiness and audited credential helper; persistent status/audit journals and recovery; contextual/receipt parity. No automatic production enablement.

Future cutover requires fresh explicit owner approval, exact installed source/manifest comparison, all Python+Rust regressions, isolated realistic end-to-end staging with synthetic data, fault-injection and parity tests, measured latency/memory/power without assuming Rust superiority. Snapshot runtime SQLite with committed WAL, artifacts and current auth settings locally without exposing credentials. Reconcile and drain/pause admissions, confirm no active old watcher/receiver before replacement. Reconcile results and terminal receipts before rollback; never restore stale queue over completed side effects. Keep production Python and credentials unchanged until these gates are met.
