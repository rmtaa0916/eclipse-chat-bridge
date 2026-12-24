# Rust parity milestone 3

This experimental milestone follows the authenticated tablet smoke trial of
f24ab3a2 (one fixture round-trip 1.723 s, four concurrent fixtures 4.509 s,
all acknowledged, no duplicate execution). Those measured runs included
native OAuth and Docs I/O; they are not a speed comparison with Python.

## Implemented

- Extended request validation: remaining watcher action schemas are parsed
  as inert data through an explicit extended parser, with dependency/cycle,
  receipt scope/digest and correction-label checks. The original worker
  parser still denies unimplemented actions.
- Four native read actions under a newly created owner-private workspace:
  descriptor-confined file/list/result read/search, bounded and checked
  against symlinks, hardlinks, unsafe types and known secret patterns.
  Linux openat2 and procfs are required, no unsafe fallback.
- Local single-use, expiring grants bound to exact staging document,
  canonical workspace, request ID, action and fingerprint. Independent
  dispatcher checks are still required; text in a document cannot grant
  permission. Writes, scripts, device and network actions are denied.
- All-or-nothing batch admission and durable attempt/receipt ledger with
  exact-body acknowledgement and safe migration of experimental databases.
  Fixture worker now uses atomic admission and reconciles the new ledger
  from its durable outbox. Old receipt delivery without legacy evidence
  stays UNKNOWN. The production database is not compatible with this migration.
- Bounded fixture supervisor, exclusive worker lock, idle revision skipping,
  backoff, redacted HTTP diagnostics and native OAuth refresh. Orderly guard
  drop explicitly releases flock after worker fields close; no bypass of a
  busy lock. The supervisor is not a daemon installation.
- One explicit read-only trial executable with local single-use grant,
  full local receipt before guarded Docs update, and the existing fixture
  worker lock held for exclusion. No automatic write or execution replay.

## Validation

All-targets offline suite: 109 tests (96 library + 1 authorized-read integration
+ 2 baseline integration + 5 queue ledger + 5 stress). Passed three consecutive
parallel-scheduled test runs on Linux x86_64. The initial integration uncovered
intermittent busy-lock errors in unrelated parallel tests; the explicit
unlock guard corrected the observed repetitions. No claims about Android
openat2 availability until checked on the real tablet.

## Safe tablet test

Use the same existing private fixture state and auth directories, never a
second fixture state for the same document. Stop the bounded supervisor
before adding a read-only trial request. The current test read dispatcher
only touches a newly created synthetic root and uses a one-shot local grant.
Do not dispatch production documents or real clinical data.

```sh
cargo build --locked --bin staging_supervisor --bin staging_read_prepare --bin staging_read_once
staging_supervisor resume ABS_EXISTING_FIXTURE_STATE TEST_DOC_ID 4 ABS_STAGING_AUTH_DIR 3 25 2
```

For the approved synthetic read trial, use the separately initialized
root named rust-stage-* (new, private, not the live Bridge), grant created
by staging_read_prepare for the fixed request only. Put the matching
request in the dedicated staging document:

```text
<<<ECLIPSE_BRIDGE_REQUEST_V1>>>
{"id":"rustfixture-read-file01","action":"read_file","path":"fixture.txt","start_line":2,"line_count":1}
<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>
```

```sh
staging_read_prepare ABS_NEW_RUST_STAGE_ROOT TEST_DOC_ID
staging_read_once TEST_DOC_ID rustfixture-read-file01 ABS_NEW_RUST_STAGE_ROOT ABS_NEW_RUST_STAGE_ROOT ABS_STAGING_AUTH_DIR ABS_EXISTING_FIXTURE_STATE
```

ECLIPSE_RUST_TEST_DOC_ID must be configured independently at runtime.
Local receipt and used grant prevent an automatic second read. The
supervisor still only runs fixed fixtures; read requests must not be
admitted to it. Remove an acknowledged read-test block from the active
test input or move its result to history before a subsequent fixture-only run.

## Not yet full production parity

Real approved script dispatch, exact live Python permission handling,
context operations, device/Android lifecycle, Telegram, agentic scheduling,
corrections, installation and rollback still require porting and independent
acceptance. The installed Python checkout has local changes; reconcile exact
source before cutover. Do not claim that syntax-only or policy foundation
implements actual execution. No live production service or configuration
changes were made.
