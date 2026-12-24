# Background-first release preparation

24 December 2026 — experimental source only. No live service was stopped,
started, replaced, or given new permissions by this code.

- Two explicit provider routes with owner-local-only configuration. An
  independently reviewed request file and local interactive confirmation bind
  exact payload, fingerprint, profile, working root, expiration and one-use
  grant. The review CLI does not execute anything.
- A GET-only original-format reader with revision-aware bounded polling;
  separate local route identity, no approval document dependency and no
  request contents in diagnostic output. The `production_background_preflight`
  binary reads both configured Docs with explicit local opt-in; it is not
  a production job launcher.
- A cooperative two-lock interlock with supervisor-first ordering, independently
  verified drain/restart-freeze evidence, exact lock inode binding, and
  failure cleanup.
- A Python-only fallback patch that refuses re-admission/claim of any identity
  in the sealed Rust rollback union, preserving old pending records without
  running them. No modification of the user's installed Python checkout.

Validation: 378 Rust tests across 38 suites, zero failures;
13 Python queue tests (including 8 new rollback tests), zero failures.
The tests use synthetic queues and mock Docs only. This source has not
been installed as a production service.

Remaining actual-release work: confirm exact active service/provenance and
private route files, handle noncanonical historical Doc layouts without
touching live documents, integrate the independent approval proof with the
global history/dispatch gate and actual background executor/receipt writer,
verify a native end-to-end rehearsal and drained single-owner switch with
rollback protection. Foreground/device-auth features are outside the initial
background-first scope. The existing staged OAuth client is not a new
production approval grant. No automatic execution of untrusted Doc requests.
