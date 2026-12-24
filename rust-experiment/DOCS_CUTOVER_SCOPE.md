# Initial Rust Bridge cutover scope

The first standalone Rust runtime is a Google Docs bridge. Telegram is
explicitly deferred, not a release blocker for this scope, and no Telegram
transport is to be started. Existing experimental Telegram code remains
opt-in and dormant. A cutover must still verify the following:

1. Native Google OAuth, explicit ChatGPT/Gemini per-Doc provider routing,
   correct owner-local approval binding and truthful status/receipt history.
2. Actual production request corpus and supported action semantics, exact
   installed runtime and companion paths, any local source drift resolved
   without overwriting or exposing private installed changes.
3. Real safe approved background file and script dispatch; queue semantics,
   dependency scheduling, receipt recovery, and duplicate prevention across
   the complete document lifetime. Only one canonical engine may own each
   production document and associated queue.
4. Where the production Docs workflow uses Android/foreground functions,
   reproduce same-user readiness, explicit local authorization, shared
   device lease, permitted lifecycle and restoration; otherwise explicitly
   disable unsupported actions and do not claim feature parity.
5. Measure real host resource limits and thermal behavior with matched
   workload; decline new work when capacity is unknown.
6. Consistent source/queue/artifact backup, isolated exact-schema migration
   and rollback rehearsal, zero re-execution of terminal/uncertain jobs.
7. Separate owner-authorized cutover window. Pause/drain old engine, hold all
   ambiguous states, switch one consumer at a time, validate harmless real
   Docs read/action+receipt, confirm status and ability to rollback.

Publishing source to main is not switching the running service. The
existing Python Bridge stays live until the gates for the selected scope
are verified. This document is not an instruction to launch or operate
anything without the owner's scoped approval.
