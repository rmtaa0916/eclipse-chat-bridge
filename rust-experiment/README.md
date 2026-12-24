# Rust Bridge transition experiment

This branch begins a full Rust migration of the bridge engine, based on the committed Python source at `73072464087ae3fcb9c99c178a01aa18c643b8bc`. The existing Python implementation remains the production bridge. This crate is an offline compatibility foundation, not a replacement daemon.

## Implemented and tested in this milestone

| Area | Offline implementation |
| --- | --- |
| Request protocol | ChatGPT/Gemini block framing; strict scalar validation; Python-compatible fingerprints for the supported subset; rejects unsupported actions. |
| Queue | Isolated SQLite store, deduplication, FIFO, dependency checks, worker leases, interrupted-job recovery, bounded safe retries; priority mode experimental. |
| Docs synchronization | Mock transport and revision polling, UTF-16 ranges, guarded response slots, conflict/deduplication/ambiguous-ack handling. No HTTP or OAuth adapter. |
| Process supervision | Fixed local synthetic commands only, private test directory, sanitized environment, bounded output, timeouts and child-group termination. Linux only. |
| Integration | Synthetic request admission through protocol, queue, fixed test fixture, mock Docs response and duplicate-repoll checks. |

Run from this directory with a Rust toolchain:

```sh
cargo test --locked
```

Verified on an isolated x86_64 Linux workspace with Rust 1.100.1: 35 unit tests and 2 integration tests passed (37 total, no failure). Also verified 26 existing offline Python queue/document/protocol tests on the same committed source. No actual Google Docs writes, Android actions, or real request execution occurred. No claim of runtime performance or Android parity is made.

## Remaining full-transition gates

See [PARITY.md](PARITY.md), [PROTOCOL_PARITY.md](PROTOCOL_PARITY.md), and [QUEUE_NOTES.md](QUEUE_NOTES.md). The next phases port the complete action dispatcher and safe filesystem/result access, durable receipt journal, live HTTP/OAuth adapter, supervisor/device lifecycle, managed scheduler/approvals, ancillary tools and local installation. Preserve source semantics and fail closed for unported actions. The companion OAuth and device-bound authentication components must be separately audited. Local deployed Python may differ from the committed public source; compare the exact installed version before declaring parity.

Only after offline and isolated Android staging tests, including comparable speed and memory benchmarks, should the owner approve a controlled production cutover. No automatic live migration, queue reuse, credential copying, service restart, or production deployment is included. Existing external tools may still run as subprocesses; calling Python to implement an unported engine feature would remain transitional, not full Rust.

## Isolated live-test candidate (second milestone)

The separate test-document workflow now has a native Rust HTTPS Docs adapter,
OAuth desktop consent and refresh helpers, bounded one-shot staging CLI,
durable terminal receipts, and a parallel fixture stress suite. The integrated
Linux offline suite passed 71 tests (64 unit tests, 7 integration tests).
The four-worker overlap and 32-job dependency tests used synthetic fixtures
and mock Docs, not the live tablet.

Follow [STAGING_TEST_PLAN.md](STAGING_TEST_PLAN.md) and [AUTH_STAGING.md](AUTH_STAGING.md)
for private setup, first consent, and safe isolated execution. No Google
credentials or private test-document IDs are committed here. Real authenticated
Google Docs acceptance and Android performance remain pending.

## Production-parity foundation (third milestone)

See [PARITY_MILESTONE_3.md](PARITY_MILESTONE_3.md) for the expanded read actions,
capability authorization, atomic queue/receipt ledger, bounded supervisor,
and scope-limited test procedure. Offline integrated verification: 109 tests,
three consecutive parallel-scheduled runs. Arbitrary execution and other
unported production features are still disabled. No production cutover.

## Production migration milestone 4

See [PRODUCTION_PARITY_STAGE4.md](PRODUCTION_PARITY_STAGE4.md). Development
adds native approved script execution, advanced scheduler, guarded mock
device lifecycle, staged context operations, provider receipt foundation
and an integrated harmless output trial. 154 tests passed locally. Live
script and platform verification, remaining integrations and exact installed
source compatibility are still release gates; this is not a production deployment.

## Production migration milestone 5

[PRODUCTION_PARITY_STAGE5.md](PRODUCTION_PARITY_STAGE5.md) documents the
unified native staging dispatcher, interactive local grant review,
bounded live Docs receipt loop, worker-pool and approval journal
foundations, and synthetic migration quarantine. 194 offline tests pass.
Production remains the existing Python service until the remaining
physical device, provider routing, actual task concurrency and migration
gates are verified.
