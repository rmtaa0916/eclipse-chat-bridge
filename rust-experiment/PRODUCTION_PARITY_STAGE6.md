# Rust native integration milestone 6 (experimental)

Main has the validated stage-5 source (70bb439). It remains an opt-in
staging feature: the owner retained the live Python Bridge. The following
stage-6 work is not a runtime replacement and must not auto-enable on
main or consume a live document.

## Native implementation and isolated verification
- Parallel execution of exact locally approved background requests:
  separate private request roots, shared scheduler, resource reservations,
  exact terminal receipts, no automatic execution retry. Eight integration
  tests; two real harmless approved local scripts overlapped for 2.307 s,
  and restart/durable-receipt recovery did not rerun actions. Fresh metrics
  are required per admitted wave; failure stops new admissions. Doc-level
  production integration and cross-root global deduplication remain gates.
- Telegram: native HTTPS transport compiled, pinned official Bot API,
  local explicit test credentials only, no redirects, bounded responses,
  redacted errors, owner/bot/chat/exact source message matching, durable
  approval/correction journal. Ten mock tests passed; no real Bot API
  traffic, live update ownership, delivery recovery, native execution-grant
  integration or callback acknowledgment was verified.
- Android: read-only native ADB smart-socket adapter, exact existing local
  target/current user, preexisting owner-private lease, bounded fixed
  queries, no wake/authenticate/sleep. Seven mock tests; actual device
  readiness and shared incumbent lease remain unverified. The separate
  same-user Android authentication and restoration behavior is not yet
  implemented by that adapter.
- Host metrics: six offline tests validate memory headroom, load normalization,
  malformed input, cgroup ancestry and stale samples. Actual cloud sample
  correctly refused because the declared cgroup-v2 mount isn't visible.
  Actual tablet memory and thermal acceptance remain pending.
- Cutover rehearsal: source comparator detected 1 synthetic modified source
  out of 168 tracked source files, immutable queue dry run quarantined eight
  synthetic records, preserved originals, refused duplicate import and
  non-compatible executable reopen. No actual queue or state was migrated.

## Release boundaries

See APPROVED_POOL.md, TELEGRAM_HTTP_PARITY.md, DEVICE_READINESS_NATIVE.md,
RESOURCE_METRICS_PARITY.md and CUTOVER_REHEARSAL.md. Existing stage-5 binary
can continue locally reviewed isolated test requests. Stage 6 cannot share
a Doc with the existing serial dispatcher because their independent roots
do not establish global deduplication. Never enable both for a production
Doc. Production activation must wait for exact installed-runtime source
manifest, all required provider/device functions, physical trials, verified
queue/receipt migration and rollback, and separately authorized cutover.

Integrated candidate: 226 all-targets offline tests passed.
