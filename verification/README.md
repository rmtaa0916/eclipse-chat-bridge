# Verification-first pilot

This is an isolated development-framework upgrade based on the running Rust Eclipse commit `db74b26e92c8ab7692275b8309784e47e0e24aae`. No production files, dependencies, permissions, or workflows were switched. Scope follows the repository's real risk boundaries rather than migrating to another architecture.

## One command, every agent

Build once with `cargo build --locked --manifest-path verification/runner/Cargo.toml --bins`. Use the compiled Rust binary rather than a Python or Bash task runner. The CLI invokes existing tools directly. All task automation is Rust; GitHub's YAML performs only checkout, tool provisioning and invocation. See [actual initial trial results](TRIAL_RESULTS.md).
- Preview a plan: `verification/runner/target/debug/verify --phase dev --plan`.
- Development: `verification/runner/target/debug/verify --phase dev --jobs 2`.
- Merge: `verification/runner/target/debug/verify --phase merge --base <trusted-base-sha> --jobs 2` (or CI-selected lanes).
- Production gate: `verification/runner/target/debug/verify --phase production --all --jobs 2` in compatible CI.
- Post-deploy: `verification/runner/target/debug/verify --phase post-deploy --all` blocks until an explicitly authorized live fixture is provided.

The selector expands dependency edges, fails conservatively for unknown inputs, removes targeted tests covered by a selected complete suite, and isolates lanes. The static dependency map and Graphify-compatible evidence graph are versioned in this directory. They are not a claim that a native Graphify scan ran. Optional upstream graph refresh can enrich path/edge evidence after review; it cannot lower critical coverage. Codex, Gemini and Antigravity use the same repository policy and check results.

## Tool compatibility and evidence

| Tool | Pilot scope | ARM64 tablet / recommended execution |
|---|---|---|
| Existing Cargo tests | Actual production gate and SQLite races, retry, recovery, receipts | Installed toolchain reused; standard Linux CI for full suite |
| Proptest 1.9.0 | Actual strict/extended parser generated inputs; 64–1024 cases | Ordinary Rust dev dependency; ARM64 plausible, not physically tested |
| Loom 0.7.2 | Abstract mutex/permit schedule, bounded preemptions | Ordinary Rust dev dependency; cannot model SQLite C/process I/O |
| Kani 0.69.0 | 12-event bounded model; assertions and reachability covers | Official GNU/Linux ARM64 bundle exists; Android Bionic/proot unverified. Heavy CI preferred |
| Verus 0.2026.12.20.7c69201 | Pure one-shot lease/permit/recovery specification | ARM64 Linux asset exists; Z3/toolchain compatibility on tablet unverified; x64 CI |
| Miri | Executed pure Rust model interpreter checks | Pinned nightly; target cross-interpretation is not native Android host support; do not run SQLite/FFI under Miri |
| cargo-fuzz 0.13.2 | Actual parser input fuzzing with sanitizer; 60s merge/120s production | Official sanitizer support favors Linux x64; no Android install |

Primary references: [Kani releases](https://github.com/model-checking/kani/releases/tag/kani-0.69.0), [Kani installation](https://model-checking.github.io/kani/install-guide.html), [Kani soundness](https://model-checking.github.io/kani/soundness.html), [Loom](https://docs.rs/crate/loom/0.7.2), [Proptest configuration](https://proptest-rs.github.io/proptest/proptest/tutorial/config.html), [Verus Linux releases](https://github.com/verus-lang/verus/releases/expanded_assets/release/0.2026.12.20.7c69201), [Verus installation](https://github.com/verus-lang/verus/blob/main/INSTALL.md), [Miri](https://github.com/rust-lang/miri), [cargo-fuzz CI](https://rust-fuzz.github.io/book/cargo-fuzz/ci.html).

## Measurement and safety

The existing base has 409 tests verified on GitHub CI. The one-off trial compiles the base, runs warm tests, builds the candidate, then immediately runs candidate warm tests with a shared dependency cache on the same standard x64 runner. Record wall time, child CPU seconds, peak child RSS (not aggregate process-tree memory), test counts and target bytes. Compare warm test times separately from builds; candidate cache reuse is intentional. Formal checks operate on explicit abstract specifications unless a proof harness directly invokes a production function. Never conflate a one-shot local durable permit with exactly-once external execution.

The standard public-repository hosted runner is free ([GitHub runner billing](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)); no paid API costs or new tablet dependencies. Two Cargo build jobs, independent CI lanes, fixed timeouts, per-process memory caps (except ASan which uses its own RSS cap due virtual-memory requirements), bounded logs and artifact retention. The repository's production Cargo.lock is not altered. Fuzz/concurrency dependencies live in separate checks/fuzz crates; pinned lockfiles must remain unchanged for checks. No credentials, live docs, clinical records or production queues belong in the fixtures or CI.

Review the JSON reports for check identity, tool version, invariant, elapsed time, CPU, peak RSS, exit status, bounded failure output and recommendations. The only automatic retry is a transient process-start error; assertions, timeout and uncertainty are not retried blindly. Fix on an isolated branch and rerun. No workflow deploys or executes production jobs. The current postdeploy gate is intentionally blocked until a suitable independently authorized live fixture exists.
