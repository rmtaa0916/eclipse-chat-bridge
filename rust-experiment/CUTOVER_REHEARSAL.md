# Rust cutover rehearsal and exact installed-source gate

Published source checked out: `70bb439b433ee990c1b356d994432c1e808bc075` on a detached cloud-only copy. Main publication is **not** an installed-service transition. The owner's selected direction preserves the existing responding Python watcher/supervisor. No tablet action, remote credential use, live queue read, main edit or deployment performed here.

## 1. Identify actual installed process before comparing source (HOLD)

Evidence from separate earlier read-only Bridge inventories:
- latest runtime check observed one checkout with 17 modified tracked files; Python watcher/supervisor responded;
- earlier inventory reported a different tracked revision and 12 modifications, possibly a separate checkout.
These are not conflicting Git evidence unless the canonical paths, Git roots and process ownership are proven identical. Neither HEAD proves installed runtime. Do not discard, overwrite, commit or publish those modifications.

For a separately owner-authorized read-only installed inventory, use local process IDs and service status (no restarts, no full environment/argv dumps). Resolve watcher PID, parent supervisor PID and canonical `/proc/<pid>/cwd`, `/proc/<pid>/exe`; extract only known source script paths, not arbitrary argv/command contents. Hash service launcher files and confirm the launcher resolves to the exact code path actually loaded. Resolve Git root for each separately identified source/companion path. Record repository identity after redacting any credentials in remotes, exact HEAD, tracked-only status/name-status, and hashes of installed relevant runtime source files plus expected committed blobs. Do not hash/read auth token, credential, env, private device config, profile or unrelated assets; never transmit raw source diffs unless reviewed by owner locally, and never publish dirty installed files. Review each changed file independently: required compatibility/local configuration, bug fix/security behavior, generated change or obsolete; distinguish public Bridge engine and companion `chat-run-docs` OAuth/device helper. Build a private manifest (paths, hashes, candidate versions, approved dispositions, no secrets). Confirm source exactly after each change.

A safe public-source rehearsal is provided under `tools/reconcile-public-fixture.sh`. It **requires** a newly created private canonical `/tmp/rust-stage-cutover-*` directory and owner-only `SYNTHETIC_ONLY` fixture marker containing `PUBLIC_SOURCE_FIXTURE_ONLY_V1` plus newline; two public clones `reference`, `observed` of this exact repo and no actual runtime checkout. It compares only tracked source files against immutable candidate blobs and reports names and SHA-256 of drift, not file contents. It refuses unsafe/missing paths, nonmatching reference commit, or observed HEAD/drift (exit 10). It is not usable as proof of actual production process identity.

Synthetic fixture commands (cloud only):
```sh
umask 077
p="$(mktemp -d /tmp/rust-stage-cutover-XXXXXX)"
printf 'PUBLIC_SOURCE_FIXTURE_ONLY_V1\n' >"$p/SYNTHETIC_ONLY"
git clone --no-hardlinks PUBLIC_CANDIDATE_LOCAL_CHECKOUT "$p/reference"
git clone --no-hardlinks PUBLIC_CANDIDATE_LOCAL_CHECKOUT "$p/observed"
git -C "$p/reference" checkout --detach 70bb439
git -C "$p/observed" checkout --detach 70bb439
./tools/reconcile-public-fixture.sh "$p"
printf '\n# SYNTHETIC DRIFT ONLY\n' >>"$p/observed/watch.py"
./tools/reconcile-public-fixture.sh "$p"  # expected exit 10
```
Verified: 168 tracked runtime/source files, zero differences between public clones; adding one synthetic comment in observed watch.py produced one modified source hash and HOLD_SOURCE_RECONCILIATION exit 10. Other files unaffected. Public match alone does not lift installed-source HOLD.

## 2. Queue and receipt dry run (HOLD before production data)

Use the native Rust synthetic CLI:
```sh
cargo run --locked --offline --bin cutover_rehearsal -- /tmp/rust-stage-migration-rehearsal-NEW_UNIQUE_NAME
```
This creates a **new** private directory (must not already exist) and generated Python-schema fixture. It accepts no source DB or production path. It invokes the committed migration inspector and quarantine importer, checks identical read-only audit/import dispositions, proves original file digest unchanged, confirms every row HOLD, proves Rust runnable Queue::reopen rejects the incompatible quarantine ledger, attempts re-import (must refuse), checks original/destination unchanged. Terminal claimed delivery is not a verified receipt. Interrupted jobs never replay. Receipt mismatch is unresolved. No script execution, actual network, credential, external receipt submission, production queue or service touched. See MIGRATION_PARITY.md and RECEIPT_PARITY.md.

Production-specific plan (requires separate authorization; no live procedure was attempted):
1. Inventory actual queue schemas, SQLite app/version and data integrity, auth wait, agentic scheduler/dependency/task graph, approval/outbox, delivery/receipt histories, local result artifacts, device/auth markers, provider routing/identity, managed configuration. Only counts and non-sensitive state metadata for preliminary review; no secrets or raw payload dumping. Compare actual installed schemas including dirty code against public migration contracts. Existing synthetic importer is deliberately metadata-only, not actual conversion.
2. Review source differences and create a versioned migration mapping including payload/fingerprint semantics for every actual supported operation. Freeze new admissions only after authorization; drain active work, classify executing/uncertain jobs as HOLD before any migration. Snapshot SQLite consistently (backup API; include committed WAL), artifacts, exact installed source and private settings into owner-only storage; do not transfer real credentials or blindly copy a running DB file. Verify integrity, counts and hashes on isolated consented copies.
3. Reconcile all pending/ambiguous receipts using original exact result artifacts, canonical receipt hash and unique request ID with source document/provider, conditional revision append/readback only in authorized flow. Existing doc_synced=1 is a claim until evidence matches. Do not rerun original action to reconstruct missing receipt. Retain legacy tombstones/dedupe, prior auth attempts and approval/expiry evidence. Unknown/unsupported payloads, unknown users, mismatched receipt hashes, orphan states remain HOLD. Dry-run must list each unresolved class with count, owner, next action; zero ambiguous execution admitted.
4. Write and independently review real queue migration for that exact schema, testing rollback on non-production copies, including every actual unresolved case. Compare before/after counts by status/provider/lane, globally unique IDs/fingerprints, receipt hashes, attempt counts, lease/approval states, source hashes; verify no terminal ID becomes queued and no WAITING_AUTH automatically executes. Verify synthetic tests do not imply real migration readiness.

## 3. Physical and integration acceptance (HOLD)

The public 70bb439 candidate has offline native dispatch/queue/receipt/worker-pool/migration foundation, restricted staging commands and earlier test-document fixture evidence, and the exact stage was built and exercised on the tablet, but the next integrated candidate, same-user verified Android readiness, exact shared device and process lease, companion credential boundary, real provider routing (ChatGPT/Gemini/Telegram origin and approvals), dependency/capability handling and durable recovery must be individually validated against the installed manifest. Current staged policies intentionally deny unapproved arbitrary script/device/network work. No untested subsystem can be described as production parity. No live staging should reuse the active queue or production Doc/bot credentials. Measure matched workload idle and active CPU, RSS, elapsed time, battery/thermal behavior and correct results separately from synthetic Linux test times. Preserve quantitative comparison and exact commit/architecture. A new physical test requires separate explicit scope and a verified harmless isolated staging route.

## 4. Rollback proof and later cutover (HOLD, owner did not authorize)

No change now; keep running Python. Before a later explicit cutover approval, require signed-off source manifest, actual schema migration dry-run, zero replay invariants, all critical integration/physical gates, private restore package and witnessed rollback rehearsal. Record pre-cutover service/version/PID/health and latest verified receipt without raw secret contents. Pause admissions; drain or mark ambiguous; copy consistent queue/receipt/artifact snapshot. Stop old watcher only during approved controlled cutover and confirm singleton/lease/receiver released before starting Rust. Do not run both live consumers. Enable only verified actions and existing owner approval policy. Verify harmless read and exact receipt round-trip, unchanged device state for background, no duplicate side effects, expected status and resource budget.

If any unexplained write, duplicate dispatch, receipt mismatch, unintended wake, missing state, crash loop or auth anomaly occurs: stop Rust admissions immediately, preserve logs/snapshots locally, classify all post-cutover rows and reconcile their side effects/receipts before switching back. Restore exact previous source/config and compatible merged queue/artifact state; never overwrite new completions with a stale backup. Keep unknown executions HOLD. Confirm one old watcher/receiver, latest receipt and health, no duplicate submissions. Record rollback time and outcome; if reconciliation is uncertain keep admissions paused and escalate to owner rather than guessing.

The source fixture and Rust migration rehearsal are evidence of safe development controls only. The next operational step is the separately approved read-only actual source provenance and migration inventory, not immediate deployment.
