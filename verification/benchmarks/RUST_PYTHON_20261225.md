# Rust versus legacy Python: matched isolated performance trial

25 December 2026. Source [`9dee113da339fdc3c97811690203e6e4a3cd1fd1`](https://github.com/rmtaa0916/eclipse-chat-bridge/commit/9dee113da339fdc3c97811690203e6e4a3cd1fd1); actual [successful ARM64 CI run 51698054992](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51698054992). Production source from main 89f881c; no production changes, credentials, Google Docs calls, legacy worker restart, or live queue access. ARM64 Ubuntu 24.04, Rust 1.100.1 (dev profile matching deployed build configuration, SHA-256 optimized by existing profile), CPython 3.12.3, Git 2.56.1. CI is not the Android tablet.

## Results

Each language completed 276 measured operations (552 total), five warm-up calls per warm lane, 12 alternating cold process launches per language. Each sample verifies the result, all passed. Each warm lane uses a single process and a fresh isolated database or file fixture. Equivalent workload data, same host, alternating language order per lane. Timings below are milliseconds, median (p50) and nearest-rank p95.

| Operation | n/language | Python p50 / p95 | Rust p50 / p95 | Median conclusion |
|---|---:|---:|---:|---|
| Git --version, actual watcher subprocess vs owner-reviewed Rust recipe | 24 | 250.980 / 251.082 | 30.670 / 31.643 | Rust 8.18× faster |
| SQLite FIFO admission, duplicate, changed-fingerprint conflict, claim, completed receipt/status | 80 | 5.304 / 5.903 | 1.695 / 2.076 | Rust 3.13× faster |
| Cold process launch + first 128-frame parse | 12 | 55.576 / 56.938 | 4.304 / 4.412 | Rust 12.91× faster |
| Warm 128-frame ChatGPT parse and SHA-256 fingerprints | 60 | 0.965 / 0.976 | 2.887 / 2.921 | Python 2.99× faster |
| Read 120 lines of 150-line file + list 65 entries | 100 | 0.410 / 0.431 | 0.922 / 0.949 | Python 2.25× faster |

### CPU and resident memory

Mean self + child CPU ms per measured warm sample (from process getrusage, excludes warm-up). Peak self RSS includes lane startup; child peak is separately recorded, not summed with parent or an aggregate process-tree measurement.

| Warm operation | Python CPU ms | Rust CPU ms | Python peak self RSS MiB | Rust peak self RSS MiB |
|---|---:|---:|---:|---:|
| Git | 2.891 | 26.845 | 20.49 | 5.74 |
| Queue | 3.104 | 0.859 | 20.48 | 4.66 |
| Parse | 0.982 | 2.888 | 20.43 | 3.29 |
| Read + list | 0.414 | 0.926 | 20.48 | 3.29 |

The Rust Git route returns earlier but spends more CPU: the prior watcher explicitly sleeps 250 ms between child polls even for very short commands. The Rust local recipe includes one-use exact approval and complete executable verification. This is not an intrinsic 8× language-speed claim. The Rust queue uses WAL/FULL and persistent connection; Python BridgeQueue WAL/NORMAL and opens a connection each operation. The Rust queue measured here is the actual compatibility FIFO component, not complete live production global admission/interlock. Rust parse has stronger schema/duplicate/path checks than the legacy Python parser, and descriptor-safe file operations have additional identity/sensitivity checks. Python import/AST adapter overhead contributes to cold launch; this is not a cold production-daemon comparison. Strict Rust checks remain mandatory and should not be weakened to match Python speed.

## Reproduce

Run the exact checked-in Rust harness on isolated Linux ARM64:

```text
cargo build --locked --manifest-path rust-experiment/Cargo.toml --bin compare_python
rust-experiment/target/debug/compare_python
```

The new harness is Rust; Python's standard timeit adapter only invokes unchanged legacy `watch.py` function definitions selected by AST and the actual `bridge_queue.BridgeQueue`, without importing live Google Docs dependencies. The Git workload uses the original legacy `run_script` and Rust `installed_recipes::OwnerRecipe` and `runtime_profile::ProfileRunner`. No arbitrary remote code, device access, network, tenant data or new authorization. The harness uses actual `protocol::parse_document`, `queue::Queue`, `read_actions::ReadWorkspace`, and the installed Git recipe. No mock timings. Raw per-sample nanoseconds and CPU/RSS in [JSON](rust-python-20261225.json).

### Interpretation and next refinement

Tested local execution, FIFO queue mechanics and startup advantage is material; Python still wins these narrow warm parser/file tasks. Overall end-to-end live provider performance cannot be attributed to language alone; polling cadence, OAuth and network dominate and are excluded. CI hardware and Android differ. Compare repeated same-operation network-inclusive live receipts independently. Next optimize the strict Rust parsing and file-read measurement while retaining security checks, and separately measure production global gate and verification CPU on the actual tablet only under owner-enrolled read-only scope. Do not claim exactly-once external execution from this benchmark.

### Why local speed is not the same as live Google Docs speed

The old watcher's [subprocess runner, lines 169–190](https://github.com/rmtaa0916/eclipse-chat-bridge/blob/89f881ccb8f474a963750a889f9ff47573cfbb49/watch.py#L169-L190) sleeps for 250 ms every time a child is not yet finished. That directly explains its remarkably flat short-Git latency around 251 ms. This waiting interval, rather than Python arithmetic alone, dominates its measured wall time. The legacy [watcher intake CLI, lines 500–508](https://github.com/rmtaa0916/eclipse-chat-bridge/blob/89f881ccb8f474a963750a889f9ff47573cfbb49/watch.py#L500-L508) defaults to five seconds and refuses intervals below three; the separate [poller loop, line 597](https://github.com/rmtaa0916/eclipse-chat-bridge/blob/89f881ccb8f474a963750a889f9ff47573cfbb49/watch.py#L585-L599) waits the configured interval. The actual prior deployed interval is not independently measured here. The current Rust [production bridge, lines 102–127](https://github.com/rmtaa0916/eclipse-chat-bridge/blob/89f881ccb8f474a963750a889f9ff47573cfbb49/rust-experiment/src/bin/production_bridge.rs#L102-L127) checks standing/registered intake no more frequently than every ten seconds, refuses another intake with outstanding approved work, grants at most one enrolled request, and rotates providers for fairness. Its [controller loop, lines 149–154](https://github.com/rmtaa0916/eclipse-chat-bridge/blob/89f881ccb8f474a963750a889f9ff47573cfbb49/rust-experiment/src/bin/production_bridge.rs#L149-L154) waits five seconds normally. Therefore a request may wait many seconds before admission even though its local operation returns in milliseconds; a bulk queue's end-to-end throughput is not the same as individual local tool speed. A fair live provider comparison uses each request's Docs insertion time and receipt observation time on the same clock, includes polling/revision checks and network latency, and reports observation resolution. It cannot establish a Python production-network baseline with the original service fenced.

## Actual production tablet / Google Docs comparison

Five paired rounds of the exact already-enrolled read-only Git version recipe were submitted concurrently to ChatGPT and Gemini on Dec 25 Manila time. Provider document writes used revision CAS. Readbacks polled approximately every 1.8 seconds plus connector latency, so the table reports an observation interval rather than an exact server completion timestamp. All ten returned matching digests, exit 0 and Git 2.47.3. Median observed acknowledgment-to-receipt: ChatGPT **24.566 s** (20.422–32.333); Gemini **10.787 s** (10.331–19.676). Gemini went first in every paired round: the worker admits only one standing request every ten seconds and rotates the starting provider after a grant. Each second completion pushes the next pair's first grant to the other provider. This is a queue-order effect, not evidence of different language/AI execution speeds. Both providers invoke the same installed Rust worker. ChatGPT's displayed dispatch elapsed and Gemini's inner tool elapsed are not directly comparable.

| Pair | ChatGPT ack-to-observed (s) | Gemini ack-to-observed (s) |
|---|---:|---:|
| 1 | 32.333 | 19.676 |
| 2 | 20.422 | 10.714 |
| 3 | 22.210 | 10.787 |
| 4 | 28.258 | 10.331 |
| 5 | 24.566 | 13.097 |

The subsequent single-request trial was stopped early. ChatGPT completed at 18.346 s after write acknowledgement. Gemini had no result within 45.836 s; the worker stopped for receipt recovery. Exact owner-local Rust read-only diagnostic confirmed no global dispatch permit, approval and dispatcher/profile state APPROVED (no receipt), no publication, and global UNCERTAIN_HOLD. LOCAL_APPROVED and QUEUED occurred at the same second, followed by CLAIMED and UNCERTAIN_HOLD six seconds later. Execution was never authorized by the mandatory one-use dispatch permit; no replay was attempted. The likely timing problem is the five-second local-preparation freshness clock starts before remote Docs observation/lease. The exact dispatch error was not recorded, so this is a source-supported hypothesis, not a verified cause. A new existing-scope V1 read-only request subsequently completed, proving the live worker resumed while the original exact request remained quarantined. No single-provider latency comparison is valid with this incomplete trial. Do not reduce safety gates to obtain a faster benchmark; separate prep revalidation and no-permit failure classification are being developed in staging.

The benchmark does not demonstrate an end-to-end Rust vs Python speedup (old live service is fenced and was not restarted). Raw non-sensitive live timing results in [production-live-20261225.json](production-live-20261225.json).
