# Production migration milestone 5

Stage 4 commit 63a2012 passed native approved script execution on the
tablet: script 11 ms, full Docs round trip 1.620 s, scheduler VERIFIED,
zero remaining reservations, replay denied. Context search returned
the expected synthetic line. This branch still does not replace Python.

## Integrated components

- Unified native staging dispatcher for read_file, list_files,
  read_result, find_result, context actions and background-only locally
  approved scripts. Each immutable request is bound to an exact local
  expiring grant; dispatch claim and terminal receipt are durable. A
  malformed or changed request, non-background device requirement,
  unapproved request, interrupted state or consumed grant cannot execute.
- Interactive owner-local staging_review CLI displays the complete
  canonical request and requires typing the exact fingerprint. No
  approval can be accepted from Docs text. Never use a logged remote
  terminal or paste credentials into the local review file. Cwd alone
  does not sandbox shell scripts.
- Bounded staging_dispatch_loop can consume already locally approved
  background requests and publish typed confirmed receipts. Unapproved
  requests wait, and uncertainty stops execution rather than replaying.
  The dispatcher is currently serialized; the concurrent native
  worker pool is tested separately and not wired to actual script/file
  operations. Owner can review between bounded cycles.
- Typed native HTTP receipt mode: explicit provider-specific history,
  archive and status sections in the allowlisted staging Doc. Revision,
  exact scope and protected ranges checked; unknown acknowledgement
  is never automatically resent. Archive copies and confirms before
  removing a confirmed synthetic source entry. Default fixture transport
  still writes only the latest diagnostic slot.
- Native owner-bound Telegram-shaped approval/correction journal with
  replay, origin/reply/identity, nonce, TTL and revocation validation;
  no actual Telegram polling or correction execution yet.
- Bounded native agentic worker pool with 36-job synthetic DAG tests,
  resource reservations, lease renewal, checkpoints, cancellation
  and terminal HOLD on uncertain work. Scheduler contention mitigation
  only retries read operations or BEGIN IMMEDIATE before a transaction
  is admitted; never transaction body or commit.
- Synthetic-only migration planner and non-runnable quarantine ledger.
  Rejects corrupt/unknown/versioned/active DBs and never rewrites live
  state. Running tasks and uncertain receipts remain held; no credential
  or payload export and no automatic execution.

## Verification

194 all-targets offline tests passed in the isolated integrated checkout.
The revised scheduler separately passed 20 of 20 repetitions of a
32-job concurrency stress test (640 unique claims), plus forced
write-lock contention with exactly one terminal receipt.

## Live staged unified trial

The explicitly local setup below approves **only** three known harmless
synthetic requests. It provisions a new private root and receipt ledger,
a small synthetic text file, and a separate script workdir. Exact request
IDs and bytes are in unified_trial.rs. No real project files.

Build the opt-in CLI binaries:
```sh
cargo build --locked --bin staging_unified_prepare --bin staging_dispatch_loop --bin staging_unified_once --bin staging_review
```

Run with the independently set ECLIPSE_RUST_TEST_DOC_ID, the existing
private OAuth/fixture state, and a fresh rust-stage-unified-* directory.
The test Doc must contain one each of the provider-specific Rust receipt,
archive and status query/reply markers. Query window is JSON array and
initial reply area is a JSON object. See RECEIPT_PARITY.md.

```sh
staging_unified_prepare ABS_NEW_UNIFIED_ROOT TEST_DOC_ID
staging_dispatch_loop TEST_DOC_ID ABS_NEW_UNIFIED_ROOT ABS_STAGING_AUTH_DIR ABS_EXISTING_FIXTURE_STATE 2 2
staging_unified_once TEST_DOC_ID ABS_NEW_UNIFIED_ROOT ABS_STAGING_AUTH_DIR ABS_EXISTING_FIXTURE_STATE
```

Only after the three test requests have been locally provisioned should
they be submitted to the staging Doc. The second loop cycle must execute
zero tasks; final unified-once checks all three durable receipts, archives
only the confirmed synthetic read receipt, and updates the scoped status
panel. Retire completed input blocks from the fixture-only active window
after confirmation. No production paths or clinical records are involved.

## Remaining cutover conditions

Core background staging now supports locally approved requests and native
Google authorization. It is not a drop-in replacement for all current
production features. Outstanding: real owner-authenticated Telegram/
Gemini provider transport and approval routing, correction/replan
integration, real Android device adapter and incumbent shared lease,
measured host resource collection, parallel dispatch of approved actual
tasks, exact installed source compatibility, production queue migration
reconciliation, managed service start/stop and a verified rollback.

The installed Python checkout has twelve modified tracked runtime files.
Do not overwrite, publish private local changes, or replace the live
service until the exact compatibility and migration checks have passed.
No production cutover is authorized merely by a staging test pass.
