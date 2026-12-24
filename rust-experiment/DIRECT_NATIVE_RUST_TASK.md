# Direct native Rust task (offline candidate)

This branch candidate only extends the existing owner-local ProfileRunner. It does not alter the active Google Docs request protocol, production dispatcher, history migration, standing rules or production launcher. Old V1 `run` continues to interpret its script using Bash.

The separate schema is a selector for a locally reviewed native executable:
```json
{"schema_version":1,"id":"native-example-001","artifact":"rust-fixture","artifact_sha256":"<64-lowercase-hex>","profile_digest":"<64-lowercase-hex>","argv":["--example"],"cwd":".","timeout_seconds":5}
```

An actual local operator must first review the exact compiled artifact (including its source/build provenance), exact arguments, runtime profile, working root, expiry and requested work. `NativeRustTask::parse` only validates syntax; it cannot authorize execution. `ProfileRunner::approve_native_local` accepts only the independently reviewed request and creates one single-use durable record. `execute_native` checks the same request, pinned profile/artifact, exact root/cwd, expiry and domain-separated fingerprint. Generic tool grants cannot authorize native tasks and native grants cannot authorize generic execution. A duplicate ID cannot be approved twice or executed twice, and a running interrupted claim cannot automatically replay. No remote approval path exists.

Only ELF is accepted. The native image is copied from the validated descriptor into a sealed Linux memfd; all copied bytes must match the reviewed SHA-256 and source identity. It executes directly using the existing pinned descriptor subprocess supervisor, no shell or source compilation. Unsupported memfd/sealing/execution configurations fail closed. Existing stdout/stderr caps, timeout, process group cleanup, environment allowlist and redaction are retained. Receipts add the exact native artifact SHA-256. This is not an OS sandbox: the local reviewer must trust the executable and its runtime dependencies. ELF does not prove that an artifact is written in Rust. Native shared libraries, system calls, escaped descendants and resource isolation remain host trust concerns. A valid proof-of-concept does not establish Android/Termux/proot compatibility.

Regression tests use a copy of the already compiled Rust test executable and explicit test harness argv, with a separate synthetic timeout case and changed artifact rejection. They also test cross-mode grant rejection, exact argv and hash mismatch, duplicate claims, persisted receipt, duplicate JSON field refusal and non-ELF executable refusal. Run:
```
cargo test --locked runtime_profile::tests::direct_native_
```
The local cloud was provisioned without a compiler; the tests are delivered unexecuted for isolated CI. Do not claim passing tests until results are observed.

Next: add a separate opt-in V1 run_rust kind using scalar argv_json or a strictly canonical nested fingerprint version, never reinterpret current script grants. Carry exact artifact and argv/provenance in local eligibility review, route-bound request observation, global production one-use permit, dispatcher journal, output record and recovery. Update both providers, standing-policy matching only through independently enrolled exact new rules (no inherited approval), receipt publication, legacy history action compatibility and interlock. Test synthetic wrong provider/lease/root/revision/expiry, duplicate global IDs, sealed artifact tamper and crash recovery, then an authorized private tablet trial. Do not compile untrusted source or enable arbitrary commands as a shortcut.
