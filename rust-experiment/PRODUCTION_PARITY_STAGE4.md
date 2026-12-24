# Production migration milestone 4

The last authenticated staging release 68747f3 passed a real authorized
synthetic file read in 2.445 s and a bounded supervisor run. Production
Python remains installed and running. This branch is not a production
replacement.

## This milestone

- Native approved script runner: independently reviewed local exact
  request, digest, doc ID, cwd, timeout and expiration binding, durable
  single-use claim, bounded shell subprocess supervision and terminal
  receipt. A request from Docs cannot approve itself. Background-only
  adapter rejects awake/authenticated selectors until a real device gate
  is validated. Initial cwd and sanitized environment are not an OS
  sandbox. The live smoke CLI accepts only a built-in harmless script
  with exact trusted local approval; never arbitrary document commands.
- Native advanced scheduler: atomic DAG dependency claim/reservations,
  distinct isolated database, lane/global/memory/CPU limits, resource
  exclusion, durable checkpoints, priority aging and restart lease
  fencing. Uncertain tasks hold resources, safe retries require an
  authorized idempotent read capability. Actual production metrics,
  goal replanning and approval journal are not linked.
- Native device boundary: explicit owner-only foreground approval and
  bounded mock adapter contract, verified identity/readiness, exclusive
  staged lease, persistent attempted-auth/dispatch markers and cautious
  restoration. Background runs make zero device calls. Real ADB/PIN
  or screen control remains disabled until separately verified.
- Native context discovery/search/snapshot in a fresh synthetic
  workspace, descriptor-safe source selection and bounded read-only
  report. Python import hints are intentionally partial, not full
  graph or external context-reader parity.
- Provider receipt foundation: durable scoped ChatGPT/Gemini ledger,
  original local full receipts with SHA-bounded summaries, guarded
  exact readback, confirmed-only archive and no automatic uncertain
  replay. Tested with fake transport. Existing live Docs write guard
  remains unchanged and does not allow the new marked receipt/history
  sections yet.
- Integrated staging script trial uses a separate scheduler state,
  local exact grant, background device gate, native approved script
  runner, persistent terminal receipt and the current staging-only
  guarded Docs adapter. The scheduler's resource input is synthetic
  for this one exact trial; the real production resource collector
  remains a separate gate.

## Verification

154 offline tests passed on isolated Linux x86_64, including native script
runner authorization and process cleanup, context fixtures, device mock
boundary, durable receipts, scheduler tests and an integrated exact
approved-script test with wrong-doc/tampered/replay rejection. No live
production actions, private credentials, real device access, or source
data are included in the repository.

## Safe staging tablet validation

Build only the three opt-in binaries. Use the existing staging document
and auth directory with the existing fixture state, not the production
state. Set ECLIPSE_RUST_TEST_DOC_ID independently before the local
setup. Run the known synthetic context search against the earlier
synthetic read workspace. Prepare a new private script root whose name
starts rust-stage-*; the local grant expires in ten minutes. Post only
the exact matching known harmless script request to the private staging
document. No untrusted commands are permitted by this test CLI.

```sh
cargo build --locked --bin staging_script_prepare --bin staging_script_once --bin staging_context_smoke
staging_context_smoke ABS_EXISTING_SYNTHETIC_READ_ROOT
staging_script_prepare ABS_NEW_PRIVATE_SCRIPT_ROOT TEST_DOC_ID
staging_script_once TEST_DOC_ID ABS_NEW_PRIVATE_SCRIPT_ROOT ABS_STAGING_AUTH_DIR ABS_EXISTING_FIXTURE_STATE
```

Exact test request:
```json
{"id":"rustfixture-run-script01","action":"run","script":"printf '%s\\n' 'native rust approved script verified'","cwd":"trial","timeout_seconds":5}
```

A repeat must be refused, not executed. The terminal receipt and local
scheduler status are independently persisted. After confirming the
receipt, retire the completed run request block from the fixture-only
active section. A real tablet trial may fail closed if proot cannot
handle a required descriptor operation.

## Remaining production release gates

The actual installed Python checkout has twelve locally modified
runtime files, including the watcher, scheduler, status panel, managed
intake, supervisor, archive/housekeeping and Telegram components.
Exact installed-source comparison is required before migration. Do not
publish private local differences indiscriminately.

All production command classes and approval workflow, native physical
device adapter, WAITING_AUTH queue integration, Telegram/correction/
replanning/runtime integrations, live provider receipt/archive adapter,
full context implementation, safe queue/import migration and rollback
still require exact-source acceptance tests. Python remains the sole
production watcher. No switch, promotion, or reset merely because the
synthetic test suite passes.
