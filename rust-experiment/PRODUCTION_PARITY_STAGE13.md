# Stage 13 — route boundaries and rollback rehearsal

Cloud-only experiment, 24 December 2026. The production Python service was not stopped, switched or modified.

- The route preflight is an explicit ChatGPT/Gemini pair plus a distinct owner approval route, with a private configuration and a bounded, fail-closed read-only ACL adapter. There is no native live adapter.
- The mock owner approval journal requires an exact reviewed request, route, profile and dispatch root; a short-lived single-use nonce is durably consumed before provisioning. The request document cannot grant approval. Owner-only ACL alone does not prove individual authorship. A separately consented, independently controlled real approval channel remains necessary.
- The rollback rehearsal merges a pinned historical identity index with a sealed, drained native gate snapshot without copying scripts, result text or credentials. The union is hold-only, marks conflicts even if they occurred after a terminal result, and checks independent terminal evidence when supplied. It does not launch or rewrite Python, nor make its existing admission path safe for rollback automatically.

Cloud validation: `cargo test --locked --offline --all-targets`: 359 passed across 36 suites (304 library tests, 0 failed). No actual production credential, route configuration, migration or execution was used for this stage. The test-only binaries remain test-only.

Remaining cutover gates: verify the actual installed routes and changes; agree on the independent approval boundary and supported device modes; integrate the hold-only rollback check into the existing admission path; implement and rehearse a single persistent service owner, trusted consent, drain and controlled cutover. No claim of feature parity or production readiness.
