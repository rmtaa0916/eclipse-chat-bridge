# ECLIPSE BRIDGE — GitHub-first parallel batch development

Status: owner-approved working policy (2026-11-30).
Scope: ECLIPSE BRIDGE development, verification and release engineering.
Current release tracker: [#6](https://github.com/rmtaa0916/eclipse-chat-bridge/issues/6).

## Default operating mode

- ChatGPT performs architecture, implementation and review directly; GitHub is the durable source of truth; BRIDGE executes necessary tablet diagnostics and acceptance tests.
- Do not invoke Codex or Antigravity for this workflow unless the owner explicitly changes that preference.
- Work in dependency-aware batches, not a sequence of isolated tiny edits. Identify independent paths, shared files and integration dependencies before writing.
- Fetch related source files together. Prepare compatible changes and corresponding tests together. Use one atomic multi-file commit per coherent batch where supported; avoid per-file CI churn. Use isolated branches or a staging checkout; compare exact base/head before updating refs. Never force-push over concurrent work.
- Use GitHub Actions for broad offline verification. Run targeted tests once per candidate, then full integration once per meaningful merged revision. Tablet tests should cover actual device behavior or gaps in hosted CI. Do not skip mandatory checks or weaken acceptance thresholds to improve throughput.
- Reuse a clean, isolated development checkout if available; verify its path, revision, disk budget and cleanliness before reuse. Avoid repeated large clones and unbounded logs.
- While a test runs, inspect or prepare nonconflicting work. Use the existing independent diagnostic lane rather than flooding the main queue with status requests. Never start overlapping tests that compete for the same device or resource budget.
- Use explicit bounded operations and durable receipts. Treat queued/running work as pending, not successful. Record exact test counts, skipped tests, commit hashes and CI links.

## Batch algorithm

1. Read the release tracker, exact feature head, outstanding reviews and relevant source/tests in one inspection pass.
2. Build a dependency/file-ownership map; select a coherent package of independent or closely related tasks. Prioritize critical production blockers.
3. Prepare changes plus positive, negative and recovery tests; perform a code review before publishing.
4. Publish atomic commits to an isolated feature branch or approved integration branch using an expected-head check. Open or update a PR; use GitHub CI as the primary offline verification lane.
5. While CI runs, prepare the next compatible package or review deployment/rollback requirements. Do not assume concurrent AI agents exist; parallelize independent tool operations where actually supported.
6. Resolve failures with evidence, rerun the necessary tests, integrate only validated candidates, then verify the combined revision.
7. Use isolated tablet acceptance for real managed dispatch, originating-session authorization, actual Telegram delivery/reply, interruption recovery, resource behavior and provenance. Preserve the foreground browser and single managed watcher.
8. Update the GitHub tracker with completed work, failures, open risks and the next exact step. Leave a durable handoff before ending a session.

## Release safety

Production remains gated until all release criteria are verified: scoped execution, trusted session binding, explicit approval and checkpoint integrity, safe retry/lease handling, genuine Telegram round trip, parallel work without blocking unrelated tasks, resource protection, independent review, final CI, exact installed revision, and rollback. Do not bypass provider controls, permissions or approvals. Keep production disabled until verified; keep main unchanged until release acceptance. Never report unexecuted tests or deployment as complete.

## Performance measurement

Initial throughput target: 2–4x compared with the old workflow; this is an unverified goal, not a measured result. Record elapsed batch time, connector calls, commits, CI runs, completed acceptance criteria, and tablet test time where observable. Compare equivalent work, not raw commit count. Optimize redundant work, not verification rigor.

## Next Phase 5 batch

- A1 (#7): trusted managed executor and explicit objective intake.
- A2 (#8): originating-session authorization and contextual decisions; do not treat stored conversation identifiers as authorization.
- A3–A5 (#9–#11): review integrated recovery, approval and scheduler fencing; verify live behavior.
- A6 (#12): bounded idle work and resource overhead.
- A7–A8 (#13–#14): combined regression, deployment manifest, staging and rollback.

This file is the persistent development preference for future sessions. Read it at the start of BRIDGE development and use it alongside current operating instructions and release evidence. Owner instructions and applicable safety/authorization boundaries take precedence.
