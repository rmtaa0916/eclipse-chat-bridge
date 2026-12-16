# Installation authorization compatibility review

Reviewed baseline: 1195e0c. Q117 verified 107 fixture tests. The
running owner-controlled V1 policy remains in force.

## Existing decision transport versus installation authorization

The repository's Telegram decision gateway, decision journal, outbox and
application receipt are reusable infrastructure for presenting and recording
owner decisions. In the current gateway, approve_task promotes approved task
nodes under a scoped objective and checkpoint. The recorded application
receipt prevents replay of that task promotion. It does not establish a
general installation grant. In particular, a decision resolving or promoting
a collaboration task is not sufficient evidence that a CLASP project, Render
service, or a candidate installation manifest was authorized.

The installed candidate execution interface is a separate owner-controlled
integration not present in this repository's reviewed source. The ordinary
request worker must not invoke it through the general run lane. No conversion
from a task receipt to GrantEvidence is implemented here.

## Binding acceptance conditions

The owner-side implementation must supply a reviewed installation-specific
binding to the existing authenticated decision channel and existing candidate
executor. The binding must establish:

- A locally registered immutable package and exact target/operation scope
  before an authenticated decision is requested.
- Delivery and decision evidence tied to that package, not a preexisting
  collaboration decision; authenticated owner and current scope checks.
- Independent validation of package digest, target binding, checkpoint,
  validity interval, revocation and operation permission on every dispatch.
- Compatibility between the executor's actual receipt semantics and the
  broker's ordered steps. If the existing executor accepts only an atomic
  package receipt, do not split or replay it as multiple step grants.
- Bounded approved CLASP/Render operations, independently obtained readback,
  and explicitly authorized recovery/restoration.
- No runtime registration until reviewed source reconciliation, owner-side
  activation, verified backup/rollback, and end-to-end authenticated acceptance.

## Coldwatch operational readiness

H11 permitted-stage review Q114 matched the expected helper digest, with
23 baseline and 24 candidate permitted files and one excluded protected-name
source in each tree. Full source coverage and remote project identity are
not established by this diagnostic. An independent authorized verification
is needed for complete coverage; do not relax the collector to read protected
contents.

The previously verified Render live baseline is 99f783b. The service metadata
snapshot alone does not establish full configuration equality or healthy
camera monitoring. A fresh baseline check is required before any approved
operational change.

## Explicit disposition

CANDIDATE_INSTALLATION_INTERFACE_UNAVAILABLE remains the operational blocker
until the owner-controlled integration has actually been installed and
verified. The existing controls must not be bypassed, and the owner should
not be sent back through unchanged menus. Further scheduler fixtures are not
a substitute for the missing binding. No runtime or operational mutation
is performed by this review.
