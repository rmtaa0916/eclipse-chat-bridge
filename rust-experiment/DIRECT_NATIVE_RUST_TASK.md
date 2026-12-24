# Native Rust task transport (staged)

The live December 24 Bridge is a native Rust worker, but its legacy V1 `run` action evaluates a Bash script. This branch adds an explicitly distinct `run_rust` action to the existing V1 envelope, while retaining legacy task compatibility and rejecting native requests on old staging dispatch paths. It is not deployed.

Use the established provider request format and a fresh ID. The native action binds a precompiled artifact alias, exact lowercase SHA-256, canonical compact JSON array of literal arguments encoded as a scalar string, absolute approved project working directory and bounded timeout. Example syntax only (not an authorization or runnable request):

```json
{"id":"native-example-001","action":"run_rust","artifact":"reviewed-rust-task","artifact_sha256":"<64-lowercase-hex>","argv_json":"[\"status\"]","cwd":"/root/projects/example","timeout_seconds":10,"device_requirement":"background"}
```

An exact local review must authorize the request and pin the runtime profile; existing Bash grants and standing recipes cannot authorize native tasks. The existing provider identity, root, one-use permit, durable dispatch reservation, expiry, receipt verification and uncertain recovery checks remain in force. The runtime pins, verifies and seals a reviewed ELF artifact and executes it directly with literal argv, without Bash. Terminal receipts retain exact fingerprint, artifact SHA-256, profile and grant binding in both provider routes. Historical native receipts are identity-only and cannot replay. ELF format alone does not prove Rust source provenance; review must establish that provenance and trust runtime dependencies. This is not an OS sandbox. New artifacts require their own review and provisioning; the route does not compile unknown code, grant arbitrary source execution or silently expand standing authority.

## Evidence

- Local Rust artifact fixture: [CI 51599958886](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51599958886), three focused tests passed plus full regression.
- Integrated native route [ARM64 CI 51601728282](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51601728282), 19 passed on aarch64 Linux, four fixture-only child tests marked ignored and explicitly invoked where needed. Direct execution, source digest and argument checks, provider-specific receipts, exact local review, timeout and duplicate refusal passed. Android/proot remains separate.
- Initial comprehensive gate [51601543895](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51601543895) found an old managed fixture timestamp race: independently sampled timestamps could commit out of order. Fix serialized only the fixture's timestamped gate/dispatch section; real rollback guard unchanged. New regression explicitly rejects an old timestamp after a newer transaction, before fresh admission.
- Corrected exact candidate `61a00b89cf407b53eb1f6269bb99c346a126fa22`: [release-scope gate 51602685741](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51602685741) passed all six lanes. 427 regression test results, 14 native runner tests, model checking and property/concurrency checks, 3,627,599 parser fuzz inputs with no crash. The formal model proofs do not establish full production equivalence or exactly-once external execution.
- [ARM64 bootstrap compilation 51602976667](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51602976667): standalone Rust-only tablet rehearsal launcher compiled. It clones a separate private checkout, verifies exact candidate, reuses installed dependency cache, runs offline native tests, and never changes production or live Docs. Tablet execution result pending.

## Release boundary

The current live worker remains unchanged. Finish isolated Android/Debian/Termux rehearsal; independently review a real native fixture with a pinned profile and artifact, verify both live provider routes, and preserve rollback and the existing worker hold. Do not switch production solely from CI, relax local approvals or claim unrestricted code execution. Keep existing approved shell transport available only for legacy compatibility, not newly authored Bridge task implementations.
