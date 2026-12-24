# Unified local-approved staging dispatch

Base 63a2012593cb9c9c2558e4b344b3dc61a6533631. The module maps strict extended request types to native read/context actions and independently approved scripts. It does not receive Docs traffic, authorize from Docs text, enable production, use device adapters, or deploy anything.

`Dispatcher::create(root, expected_doc_id)` requires a fresh canonical absolute owner-private root with basename `rust-stage-*`. It creates separate `read-state/workspace` and `script-state/workspace` private locations, an exact document identity, a single-worker flock, a private SQLite dispatch ledger, the existing read Policy, and a separate ApprovedRunner database. Reopen verifies the identity and permissions. Local operator code may seed explicitly approved synthetic files at `read_workspace_path()` and setup working directories at `script_workspace_path()`.

Use `approve_local(grant_id, &independently_reviewed_extended_request, expires_at)` **only** from trusted local provisioning/review. TTL 1–900 seconds, request IDs `rustfixture-*`, max 128 grants per staging state. Duplicate grant/request IDs denied. Canonical immutable provider, device/background requirement, action, fingerprint, expiry and exact configured document are bound. The local approval database PREPARING state is inserted before any component-specific authorization; partially provisioned grants are unusable, not auto-repaired. Read actions additionally obtain their exact independent Policy manifest grant; native context operations rely on the exact unified local grant; scripts additionally use the existing ApprovedRunner's local script digest binding and single-use claim. The remote document never supplies a grant ID or executable bytes to the dispatcher.

`dispatch(doc_id, &parsed_extended_request)` verifies the exact validated request, the expected document and **Background only**, then commits RUNNING durably before any action. Terminal success or failure commits a bounded typed receipt. Duplicate delivery cannot execute again; use `receipt(request_id)` to retrieve the existing terminal receipt. An interrupted PREPARING/RUNNING state is uncertain and remains blocked across restart. Underlying uncertain script/storage outcomes are not presented as success. Successful script execution is an independently approved local script in the separate stage, not a remote arbitrary command receiver. As documented by ApprovedRunner, initial cwd/cleared environment are not an OS sandbox; no production credentials, device access or unrestricted network should be available to the approved runner.

The optional local reconciliation method `index_completed(request_id)` derives immutable results only from a stored terminal receipt, never re-executes: context snapshot JSON (verified digest) or complete, nonredacted, nontruncated script **separated stdout/stderr JSON**. The latter is explicitly not Python's interleaved raw stream. Index publication is state-last and idempotent; conflicts refuse rather than overwrite stored source evidence. Subsequent separately approved read_result/find_result can retrieve that exact source. Existing seeded completed source results also work.

## CLI: interactive local review only

Set the expected staging document ID independently (no production default). In a trusted interactive local terminal:

```
export ECLIPSE_RUST_TEST_DOC_ID=<owner-approved-test-document-id>
cargo run --locked --bin staging_review -- init /absolute/private-parent/rust-stage-example <same-test-document-id>
cargo run --locked --bin staging_review -- approve /absolute/private-parent/rust-stage-example <same-test-document-id> grant-local-001 chatgpt /absolute/private-reviewed-request.json 300
```

Local JSON must be a canonical path to an owner-only 0600 regular file, max 32,000 bytes. CLI validates the parsed payload, displays its entire JSON and exact fingerprint before any approval, rejects credential-like or non-ASCII/invisible content, requires TTY and an explicit typed `APPROVE <full fingerprint>`. It never performs automatic approval, receives Docs, requests OAuth tokens, executes scripts, or prints receipts. Root integration may instead provision exact built-in synthetic requests via the local API; that is a separate trust decision, not permission to auto-approve external requests.

Test: `cargo test --locked --offline --lib action_dispatch`; compile CLI via `cargo check --locked --offline --bin staging_review`. All tests use synthetic staging directories, no production data, Android operations or external network. Linux openat2/procfs requirements of the underlying read/script components remain in force; actual tablet compatibility separately validated only by explicit synthetic trial.
