# Live Docs worker latency candidate (2026-12-25)

Baseline: fixed ten-second intake and five-second post-delivery polling loop. Previous live paired trial: median ChatGPT 24.566 s vs Gemini 10.787 s; both same Rust engine, serialized grant intake. Fresh solo request Docs acknowledgement to observed receipt 17.168–18.915 s; dispatcher 203 ms. Chat-to-user reply 44.7 s includes hosted observation and message delivery, so optimizing local execution alone cannot explain or guarantee that total.

## Candidate
- Normal intake starts every 4 s; active starts no more often than 3 s; after 10 minutes of inactivity, 10 s cadence. A confirmed result schedules the next cycle without a blanket 5 s gap, but retains minimum 3 s start separation for very short cycles and 250 ms stop-responsive floor.
- Reuse one read connection pool per fixed provider/route; AuthProvider still supplies the current token. Metadata remains revision-only; body is read only on a changed revision. Poll failure rotates next provider and discards failed pools, then waits 8/16/32/60 s (bounded). Existing controller connection failure stop behavior unchanged.
- One grant per intake, only if the approved queue is empty. The provider alternates after each grant. Independent fresh full Docs observation, local preparation revalidation, one-use permit, held interlock, durable receipt, typed CAS publication and exact readback remain unchanged.
- Unchanged normal intake approximately 30 metadata GETs/min; active changed intake at most 80 intake GETs/min, exclusive of controller observation/publication; quiet approximately 12/min. At most 20 healthy short starts/min, with at most two normal receipt writes per result; account for other callers, quotas and rate errors before changing these bounds. Google Docs REST limits and backoff guidance: https://developers.google.com/workspace/docs/api/limits (300 reads and 60 writes/min/user/project). No paid infrastructure.
- A private owner-only worker-timing.jsonl journal records only timing fields, numeric read counts, terminal class and timestamps. Bounded to 128 KiB; when full, reset the timing journal, never execution records. Timing logging failure leaves execution behavior unchanged. No IDs or payloads. Intake time starts at local inspection rather than remote acknowledgement; end-to-end measurements require external acknowledgement/observation timestamps.

## Validation
Run existing production verification gate and `cargo test --locked --manifest-path rust-experiment/Cargo.toml --lib worker_poll`. Test cadence bounds, backoff, no accidental acceleration of failing intake, protected and bounded timing journal. Existing controller/dispatch/receipt tests check separate safety behavior. This is tested behavior, not formal proof of route latency or exactly-once external execution.

Do not deploy based on simulated timing. Compare repeatable solo/paired owner-enrolled Git-version requests on the actual tablet with timestamps at Docs acknowledgement, receipt visibility, and worker journal stage timings. Capture errors, missing receipts, and idle resource/API overhead. No authorization expansion or altered safety windows. 

## Verified candidate evidence at 09:54 Manila

Exact source: `951a1a48cedbec8c7b6c20eb939bf59c493aeaa3` (staging branch `experiment/bridge-latency-20261225`). GitHub compare to main confirmed one commit ahead, zero behind; base `b0c9d2ce37708909ce819abe8a83acd3f879eecb`. Nine changed files: both worker entries, shared cadence/metrics and controller timing, lib module, verification graph/policy/CI and this document. No protocol, authentication, authorization, dispatch, receipt, runtime-profile, dependency, lockfile or enrolled recipe changes.

| Gate | Result |
| --- | --- |
| [Full production CI](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51704260634) | All six lanes and final gate passed. 387 library tests passed, 4 ignored; all integration test binaries passed. |
| Properties/concurrency | 4 Proptest tests and 1 bounded Loom test succeeded; this tests model behavior, not actual external delivery. |
| Formal/safety | Kani bounded model successful; Verus 3 specifications verified, no errors; Miri 1 pure-model test passed. |
| Sanitizer fuzz | 4,742,703 parser inputs, 120s fuzz; no failure, 297.121s including compilation. |
| [ARM64 Linux smoke](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51704506928) | 5 cadence/telemetry, 1 controller, 6 receipt tests passed. Both live worker binaries compiled. |
| [Owner installer](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51704384368) | 5/5 tests on x86-64 and ARM64. Exact helper `b831e5a0d2c65a271e4c8e19103f008f7978c6d5`, SHA-256 `ab7ebcde4b2dbe2d62bbdc8be6fce4945bc068c65740c7b436f4d5132201011a`. |

All verification uses free CI. At this pre-deployment gate, actual tablet and Docs validation was still required; CI did not exercise real Google Docs, PRoot metadata behavior or measure battery. Local polling expectation only: ordinary idle worst intake wait nominally 10s to 4s, uniform-arrival mean 5s to 2s (ignoring network/local scheduling); confirmed work no longer adds the fixed five-second wait, while tiny cycles remain rate bounded. Long-idle cadence remains 10s to conserve resources. Persistent per-provider intake connections retain current token refresh and title/document/revision validation. Reusing further controller read/write connection pools is a follow-up only if real stage timings show transport dominates.

## Actual tablet smoke after owner activation (09:55–09:56 Manila)

The owner reported completion of the exact local installer. The installed binary path/hash and local timing journal were not independently read back. Independent, fresh, unique registered `git --version` requests through each existing Docs route returned matching verified registered receipts, exit code 0; the ChatGPT receipt returned Git 2.47.3. No new standing scope was requested and no old request was replayed.

| Measurement (seconds) | ChatGPT, prior solo | ChatGPT, new solo | Gemini, new solo |
| --- | ---: | ---: | ---: |
| Request pre-read | 0.702 | 1.393 | 0.563 |
| Request CAS write | 0.483 | 0.715 | 0.879 |
| Docs acknowledgement → first observed receipt | 18.915 | 9.216 | 7.824 |
| Last observation without receipt after acknowledgement | 17.168 | 7.522 | 5.254 |
| Total pre-read + write + acknowledgement-to-observation | 20.100 | 11.324 | 9.266 |
| Reported local action/dispatch | 0.203 | 0.186 | 0.007 |

The matched ChatGPT **first-observed receipt upper bound fell by 51.3%** (18.915 to 9.216 seconds; 9.699 seconds less). The true Docs visibility time is interval-bounded by the last absent and first observed polls. This is one new sample per route, not a median, throughput guarantee, controlled battery measurement or proof of exactly-once external execution. The earlier chat-to-final 44.7 seconds included a delayed hosted observation wake and assistant messaging, so it is not a directly matched benchmark.

Both routes passed this smoke test. A repeated matched solo/paired workload, private local stage timing, sustained idle battery and rate-limit behavior remain follow-up measures. No further worker changes were made during this smoke or documentation step.
