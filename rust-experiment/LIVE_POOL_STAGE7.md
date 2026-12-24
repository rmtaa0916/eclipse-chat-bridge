# Parallel Google Docs tablet trial — stage 7

Candidate: 34f29f1162f7774e279b1daff2e93efc0a1e48b3. Controlled
isolated test performed 24 December 2026 (Manila time). No production
document, queue, provider, device lifecycle, credential migration, or
Python service change. The current Python Bridge remained responsive.

## Results

- Exact staged Rust candidate built on the intended Android/Termux Debian
  environment using the existing Rust toolchain and cached crates
  (locked, offline build). No existing dependencies reinstalled.
- Native resource admission passed: 8 effective CPUs, approximately
  1.3 GiB available after reserved memory, normalized one-minute load
  0.015 per CPU. No cgroup-v2 memory controller was observed; these are
  host-wide measurements, not complete thermal or process-limit evidence.
- Separate private test Google Doc, host registry and canonical local pool
  root, exact two locally approved harmless background scripts, native
  OAuth and typed receipt transport. Both exit codes zero.
- Actual execution intervals overlapped by **3.077 seconds**.
- First bounded cycle: 2 claims, 2 confirmed receipts. Second cycle:
  0 claims, 0 new receipts. Scheduler: two VERIFIED jobs, one attempt
  each, zero remaining reservations; both delivery states CONFIRMED.
- Script A invoked the existing Python interpreter and counted installed
  package distributions. Script B invoked the existing Git and Node.
  These are external workload tools, not Python implementation of the
  Rust dispatch engine. Native Rust remained the scheduler and executor.
- An existing CLASP installation was reachable by its explicit absolute
  executable path even with the restricted runner PATH.

## Remaining cutover gates

Telegram is excluded from initial scope. Keep existing packages, tool
installations, project environments and configuration in place. A native
locally reviewed tool profile must bind safe explicit reusable paths to
exact grants instead of indiscriminately inheriting Python launcher
environment variables.

The live isolated Docs trial does not establish production source parity
or migration correctness. Actual installed-runtime manifest, required
foreground/device behavior, provider/workflow compatibility, consistent
queue/receipt backup and migration dry run, rollback and an expressly
approved cutover remain required. Leave production Python running.
