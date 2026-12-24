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
