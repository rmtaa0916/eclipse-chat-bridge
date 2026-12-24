# Controlled verification trial, 24 December 2026

Evidence: [GitHub Actions run 51597634373](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51597634373), candidate `eb7cd9f9d1669816bd6e4223902d11c470431fbd`, isolated branch and standard hosted x86_64 runner. All six selected lanes and the aggregate gate passed. This was the initial Python-orchestrated pilot; the subsequent native Rust orchestration must independently pass before adoption. No live Bridge worker, authorization, production database, or configuration was changed.

| Check | Actual result | Wall seconds | CPU seconds | Peak direct-child RSS KiB |
|---|---|---:|---:|---:|
| Baseline warm regression suite | 409 passed | 10.690 | 5.613 | 224300 |
| Candidate native regression suite | 414 passed, including five new SQLite integration tests | 25.457 | 37.626 | 813476 |
| Exhaustive abstract gate model | 69 states, 2070 transitions | 0.132 | 0.187 | 139012 |
| Loom | 1 bounded abstract concurrency model | 46.937 | 50.176 | 656264 |
| Proptest | 4 properties over actual parser and fingerprints, 256 configured cases per property | 0.383 | 0.560 | 223744 |
| Kani 0.69.0 | bounded 12-event abstract model successful | 7.853 | 7.996 | 222940 |
| Verus | 3 pure mathematical obligations verified, zero errors | 0.687 | 0.687 | 459616 |
| Miri | 1 executed pure model test passed | 9.399 | 9.435 | 201720 |
| cargo-fuzz 0.13.2 | 2,402,003 input executions, coverage 2197 and feature count 8378 reported, no crash | 243.197 | 338.279 | 1678684 |

Fuzzing itself ran for approximately 61 seconds, 39,377 inputs/sec, with 526 MB observed peak fuzz-process RSS; the longer lane includes sanitizer build. Loom timing includes first build; Proptest reuses compiled dependencies. Kani and Verus prove properties of isolated models under their assumptions, not equivalence to production SQLite, Android, network or OAuth. The tests do not establish exactly-once external execution. Miri checked executed model paths only.

The baseline build took 42.035 seconds; candidate no-run build reused the same target and took 0.275 seconds. The target size grew from 638,230,614 bytes to 642,519,002 bytes (+4,288,388 bytes, approximately 0.67%). Candidate full-suite execution appears to include additional compilation; its 25.457 seconds must not be compared as an equivalent warm speed measurement. The next Rust-native trial measures both warm suites immediately following their builds.

No defects were identified by this finite trial; that is not proof of absence. Coverage increased by five real native integration tests plus four generated-input properties, a Loom model, mathematical proofs, interpreter and sanitizer checks. AI debugging savings are not yet measured. All new dependencies are isolated; no existing production dependency versions changed. No new tablet installations or paid API use. Android/ARM64 execution, actual Graphify refresh, and authorized live post-deployment fixture remain unverified. The post-deployment gate is deliberately blocked without an authorized isolated fixture.

## Native Rust runner follow-up

[GitHub Actions run 51598927112](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51598927112), code commit `01cd7b8ef453d5a03f689d70d2120a6e4fb0830d`: all six selected lanes and aggregate gate passed. Rust replaces the pilot Python selector, baseline measurement and Bash fuzz wrapper; application code and external tools retain their native languages.

| Metric | Baseline | Candidate |
|---|---:|---:|
| Warm regression test count | 409 | 414 |
| Warm wall time (s) | 14.119 | 13.937 |
| Warm child CPU (s) | 6.209 | 6.368 |
| Peak child RSS (KiB) | 224596 | 224716 |
| Build target apparent bytes | 665009283 | 669309958 |
| Build-only wall time (s) | 29.602 | 0.293 (shared cache) |

Matched warm tests were run immediately after each build. Wall time was approximately 1.3% lower despite five additional integration tests, but one measurement does not establish a statistically meaningful performance gain. CPU rose about 2.6%, peak child RSS was essentially unchanged, and the shared target grew by about 4.30 MB (0.65%). These figures describe the controlled regression suite, not live Bridge throughput. Setup and first compilation dominate expensive verification tools.

Native runner unit tests: 14 passed, including timeout, missing tool, bounded output and deterministic planning. Abstract model: 69 reachable states and 2070 transitions. Kani proof passed in 9.699 s; Verus reported 3 verified, 0 errors in 0.657 s; Miri model passed in 6.168 s. Loom passed in 31.055 s including compilation; four Proptest properties passed in 0.429 s. cargo-fuzz executed 2,055,101 inputs, coverage 2164, features 7989, 33,690 executions/s, 520 MB fuzz-process peak RSS, no crash; combined sanitizer build/run wall time 275.683 s. Required gates passed without weakening. No production changes or paid API usage. Native tablet compatibility and actual authorized live post-deployment verification remain unverified.

The separate direct Rust request-transport trial is not part of this verified runner revision; do not confuse the native verification runner with production support for a direct Rust request payload. The current deployed V1 run action still interprets a script through Bash; native task execution requires staged protocol and authorization integration.


See [staged native task transport evidence](../rust-experiment/DIRECT_NATIVE_RUST_TASK.md) for the separately verified request-path upgrade.