# Rust bridge stage 10: integrated staging foundations

This experimental release is cloud-tested only. The existing production
Python watcher is not switched or restarted. No live document, device,
provider credentials, or actual history database was accessed in this stage.
Telegram remains outside the initial Google Docs bridge scope.

## What passed

- Typed native legacy-layout transport for explicitly provisioned private
  ChatGPT and Gemini test documents. Production IDs must be denied; the
  test marker and exact provider route are independently checked. Revision
  control, full readback, and durable uncertain-write holds are implemented.
- Global immutable-history admission gate: one request-ID namespace across
  both providers, exact local approval and optional runtime-profile binding,
  durable historical and uncertain holds, fenced claims, and no replay.
  The representative 9,291-identity test uses entirely synthetic metadata.
- Optional script grants bind the exact reviewed runtime profile; strict
  legacy grants remain unchanged. Duplicate executable aliases are hashed
  once per verification; each independent execution verifies fresh hashes.
  No blanket environment or live credentials are inherited. This is not an
  OS sandbox or complete transitive package verification.
- Synthetic full-chain test: observe one original V1 request and one historical
  request; refuse historical identity and cross-provider conflict; separately
  grant the fixture locally; perform the exact native read once; record an
  independently verified terminal receipt digest; update a mocked legacy Doc
  with revision comparison; verify readback and refuse replay after reopening.

`cargo test --locked --offline --all-targets`: **299 passed, zero failed**.
Previous stage baseline: 277 passed. The native transport smoke CLI also
passed using mocked Docs only. The staged dispatcher still explicitly
requires `rustfixture-` IDs even though the admission gate accepts ordinary
V1 IDs; the full-chain test is not a production V1 dispatch loop. The actual
installed tools were checked in the previous stage, not reinstalled or
re-authorized here.

## Before any runtime replacement

Use separately authorized new private test Docs for actual native transport
and receipt validation. Connect the gate, native admission, resource limits,
profile-bound action execution, result storage and legacy receipt recovery in
one managed runtime; keep unsupported foreground/device actions disabled
until authorized and tested. The normal-ID dispatcher transition and clock
rollback handling still require review. Validate authenticated tool workflows
only in approved scope. Reconcile the locally modified installed Python
source and refresh the history index after drain, preserving old and new
receipts. Confirm singleton ownership and rollback, then request a separately
authorized controlled cutover. Do not point the experimental CLI at existing
production documents or pull over the active installed checkout.

See the three component reports and the integrated synthetic test for details.
