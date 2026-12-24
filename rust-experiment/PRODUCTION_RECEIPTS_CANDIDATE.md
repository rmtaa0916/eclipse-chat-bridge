# Owner-local production receipt candidate

A fresh read-only production observation checks the independently locally
approved selector against exact provider route, ID, fingerprint, full body SHA
and revision, and local approval digest. Five seconds monotonic freshness,
local grant expiry. Revalidation returns a fresh proof only if exact prior
revision and body still match. Synthetic observation is not native proof.
No unreviewed request payload is returned or logged.

The receipt journal accepts only an opaque VerifiedProductionReceipt from
the independently durable production dispatcher/global gate. Independently
rechecks exact route, request/receipt digest, schema and bounds (256 receipt rows,
32 MiB). Separate owner-private directory prefix rust-prod-receipts-, 0600
SQLite/lock, exact scope digest, one lock, terminal ID globally unique. No
staging fake receipt sentinel; clean Gemini empty latest is exact legacy parser shape.

Only the existing legacy typed UTF16 CAS/readback plan applies. Prior exact
local verified latest result is preserved before replacement. Every confirmed
local receipt must have exact evidence. Unknown, changed, missing or duplicate
evidence holds. A durable intent captures exact revision, plan key and expected
full SHA before each write; confirmation requires changed revision and exact
full SHA, atomically updates receipt state with intent. Ambiguous acknowledgment
blocks until readback; identical rejected plan is never automatically resent.

Three capability paths are distinct:
- GET-only production inspection cannot use the mutation endpoint.
- PrivateReceiptTestSession requires exact fixture pair, separately provided
  original live and prepared clean-release pair; all six IDs distinct; every
  operation uses the existing standalone marker-checked native LegacyTestGate.
  Actual private fixture trial only upon explicit owner authorization.
- ProductionReceiptSession requires exact locally reviewed route digest, actual
  lifetime-owned production Interlock and durable verified terminal rows.
  Actual production writer checks assert_production_intact on creation and
  before each read/write; synthetic guard is denied. Separate native wire
  accepts only opaque VerifiedWriteIntent minted after durable local plan.
  No public raw result, generic Patch or POST interface; no automatic retry.

The reviewed route digest is a checksum, not owner authorization; a trusted
local release controller must independently obtain the owner-approved digest
and verify actual production drain, pinned history, identity and process state
before acquiring the genuine interlock. Do not use a remote document callback
as a verifier. No live test/activation was executed by this module's developer;
synthetic tests must be compiled with the independent production dispatcher
and local approval modules. Production cutover integration remains the
release controller responsibility.
