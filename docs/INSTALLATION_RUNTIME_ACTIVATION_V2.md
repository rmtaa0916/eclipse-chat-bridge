# V2 runtime activation and integration gates — experimental only

## Integrated package coordinator
A locally selected cohort can advance at most two independent packages in one
joined worker cycle. Dependencies bind exact predecessor plan digests and
must be VERIFIED in the durable broker before dispatch, during the guard and
at acceptance. Existing package-wide holds remain authoritative. No direct
ordinary request can choose a cohort or backend. A separate process may race
the advisory scheduler snapshot, but the broker rechecks claims and scope.
The concurrency bound is per coordinator, not a global cross-process cap;
production registration must use a single supervisor or durable global slots.

## Authorization and operation acceptance
The installed V1 candidate executor accepts a local manifest, owner identity,
receipt identity and an operation list. Do not translate a package receipt into
per-step grants without the existing verifier's explicit support. Preserve
both existing activation checks. Owner-side review must establish exact
receipt scope, revocation, expiration, replay behavior and independent
readback. The current synthetic backends are not real approvals.

CLASP: independently confirm capture-project identity, actual baseline,
approved changed file list and full source coverage; retain original manifest
and trigger state. A partial staged diagnostic is not sufficient. Use the
existing authorized profile and reviewed adapter; verify actual remote
source and execution receipt before accepting. Render: bind exact service,
candidate commit, configuration and previous live deployment; use approved
deployment/restore operations and verify health, deployment revision and
restored configuration. No cloud operation is implemented or authorized by
this document.

## Activation order
1. Reconcile reviewed source with installed modules, including the V1 backend.
2. Obtain an authenticated scoped activation decision via the existing route.
3. Verify current installed revision, state compatibility, no unresolved
   operations, backup integrity and a tested restoration procedure.
4. Stage the reviewed candidate; run full relevant regressions in isolation.
5. Under the approved maintenance procedure, activate the reviewed binding
   and verify watcher health, receipt delivery, and read-only canary.
6. Verify denied, expired, replayed and mismatched decisions remain rejected.
7. Only then submit a separately scoped operational canary with documented
   rollback. Never treat fixture success as permission for deployment.

No runtime activation, authorization mechanism replacement, or live adapter
registration is provided by this commit.
