# Stage 11: ordinary V1 request integration

Experimental private-test runtime only; no production runtime replacement.

The isolated legacy-test dispatcher now supports normal V1 request IDs for
background reads and bounded, exactly reviewed scripts, without changing the
old fixture scope. A separate exact local grant and global admission grant
must both match; a fresh native observation is distinct from the explicitly
synthetic offline proof. The global gate persists a trusted clock high-water,
leases, one irreversible dispatch permit per request bound to the dispatcher
root, and independently verified terminal receipts. Expired, changed,
ambiguous, historical or interrupted requests are held, never replayed.

The bounded orchestrator revalidates the selected revision after claim,
checks actual Linux resource headroom for native execution, rechecks the
request in the same immutable snapshot used to plan a revision-guarded write,
and allows receipt recovery only from exact independently stored local
terminal evidence. No generic document mutation or automatic remote approval.
The `legacy_runtime_trial` CLI is restricted to two fixed benign ordinary-ID
fixtures in new private test Docs. Preparation is local only. The actual run
and recovery commands are separate; recovery cannot execute the task again.

## Verification

- Complete pinned cloud test suite: **318 passed, 0 failed**.
- Both provider-specific synthetic V1 ordinary-ID integrated paths executed a
  real local fixture read, produced durable verified receipts, applied mock
  revision-guarded legacy updates, and refused replay.
- Changed snapshot revision before dispatch produced a durable hold.
- Native trial executable compiled; fixed fixture display and two private local
  approvals were rehearsed with synthetic routes. No API traffic or credentials
  were used in this stage.
- Previous Stage10 actual transport trial succeeded 5/5 with fixed synthetic
  receipt payloads; this stage has not yet executed ordinary-ID requests
  against real Google Docs on the tablet.

## Remaining gates

Run the fixed ordinary-ID native test on separately approved new private Docs,
then verify actual receipt contents and recovery. A continuous managed runtime
for the real installed document set, exact installed source parity, historical
snapshot refresh after old watcher drain, runtime configuration, safe rollback,
and authenticated provider/device feature verification within scope are still
required. Existing production Python remains live. No Telegram requirement.
