# Clean route preparation and actual tablet preflight

24 December 2026, 19:03 Manila time.

- Two new owner-private native Google Docs were prepared with canonical
  managed headers and empty response/status slots. There were zero prior
  request frames and zero prior receipts. Existing Docs were retained.
- Exact experimental source d96eb67628970186c328b317f6b6fe524640b10f
  compiled on the tablet with the existing Rust toolchain and locked
  dependencies. No tablet dependencies were reinstalled.
- The native GET-only preflight read both new provider lanes successfully:
  0 requests, 0 unsupported requests, latest response slots present.
  Neither lane was activated for execution.
- A separate consistent read-only historical metadata rehearsal preserved
  9,334 identities and matched all 9,334 projection records, with zero
  fingerprint/status mismatches. Every resulting identity was held and
  non-runnable. The rehearsal did not copy scripts or result contents,
  and did not alter the live Python queue or launch old requests.
- The original watcher and supervisor were observed running on two
  configured routes, with matching lock-file descriptors. This is not
  a proof of drained or exclusive Rust service ownership.

The historical index is a rehearsal snapshot; refresh and seal it under
the verified drain/interlock at a future authorized cutover. The live Python
worker remains in service on the original documents. Native read success is
not a claim of native execution, receipt delivery, or production parity.
