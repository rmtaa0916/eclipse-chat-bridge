# Encrypted HTTPS transport — existing Rust Bridge operation parity

## Scope

The encrypted v2 adapter is an additional transport for the **same** existing Rust production queue, owner review, global ID namespace, one-use dispatch permit, exact dispatcher and durable receipt. No new root, tool, profile, device, file, shell, native-artifact or remote approval rights are created. Existing v1 remains restricted to its separately enrolled harmless registered Git-version fixture. Apps, external accounts, user confirmation requirements and underlying system resource permissions are unchanged.

| Existing live background action | Existing execution authority retained | v2 transport treatment |
|---|---|---|
| `read_file` | Exact owner standing template or local TTY reviewed request; confined existing root; no profile | Signed encrypted proposal and exact receipt; lexical scope checked before pending, physical target pinned only during existing review/dispatch |
| `list_files` | Same existing root policy, exact standing template or local TTY review; no profile | Same encrypted transport, exact directory confinement and result |
| `run` | Exact current reviewed runtime profile and exact script/cwd/timeout (≤60 s); standing exact template or local TTY review | Encrypted request/receipt; existing preflight, execution timeout, cleanup and permit unchanged. New Bridge orchestration remains Rust |
| `run_rust` | Local TTY manual-only review of existing profile/artifact/digest/canonical argv/cwd/timeout; never a standing grant | Encrypted request/receipt; existing native sealed-artifact and process safety checks mandatory; no capability bypass |
| `run_registered` | Current exact installed recipe and existing profile/registry; existing standing rule only for exact auto selector, otherwise local TTY reviewed request | Encrypted generic registered selector and exact receipt; recipe hash, scope and expiry still checked independently |

The production review/dispatcher does not implement parser-only context, read-result/find-result, authenticated or awake-device routes. They are deliberately not represented as supported live parity. There is no new remote queue inventory endpoint, remote terminal, arbitrary code/file upload or UI/device execution capability.

## Transport and confidentiality

The v2 owner-local enrollment explicitly displays the provider public signing key and existing reviewed root/profile action combinations, with transport expiry no longer than seven days. It requires typed local consent and creates a new private policy file without changing existing permissions or the v1 registry. This permits signed proposals, not execution approvals. Current standing/recipe expiry, revocation, root checks and independent manual approval remain decisive.

Each v2 submit/status uses an authenticated one-shot ephemeral X25519 handshake. The enrolled client signs its hello; the pinned existing server Ed25519 key signs the exact transcript, both ephemeral public keys, session identifier and short expiry. Direction-specific HKDF-SHA256 keys protect one request and one response using ChaCha20-Poly1305, with transcript plus request digest binding. Sessions are consumed before decrypt, only the same provider and key pin can use the encrypted session, and the decrypted signed exact intent is rechecked against current owner policy. No persistent shared secret or private key transfer, and no new dependency was added. The relay sees endpoint metadata, public handshake metadata, ciphertext size and timing and may disrupt traffic; it does not receive plaintext scripts, file paths or receipts on v2. This is tested standard-primitive composition, not a formal proof of the entire cryptographic protocol.

The enclave is the existing private on-device worker and owner-approved client environment. Private pending proposals remain owner-only in the existing bounded inbox. An expired **same exact** v2 proposal can be refreshed with a new authenticated signature, same ID/payload/scope and later expiry; it cannot reset any approval, permit, execution or receipt record. If owner policy or payload changes, the original ID is not reused under a different scope. Fresh status remains independently authenticated. Cryptographic/session replay is rejected; the shared durable ID still prevents duplicate dispatch across HTTPS/Docs. These safeguards do not establish exactly-once delivery for external services outside this worker.

Terminal v2 status projects the complete exact existing receipt only inside the authenticated encryption response. The client checks server signature, exact request ID/fingerprint/scope binding, receipt action/status and re-computed digest of the serialized original receipt. It saves verified responses to local private files, not plaintext logs. The only network invocation is explicit `send-parity` using signed discovery and pinned origin; no automatic retry or redirect, no replacement ID after unknown state. `fallback-parity` requires the caller's freshly verified Docs observation and saves only the same-ID proposal, never sends it.

## Owner review and fallback

The worker automatically approves only existing matching standing rules; native Rust remains manual even for an `auto-` ID. A local owner review can select one to eight authenticated v2 proposal IDs and inspect the exact request/root/profile, releases the review lock during the human decision, revalidates latest same-scope proposals and uses the ordinary TTY grant path. It does not execute anything itself.

The authenticated Docs snapshot now provides two separate inventories: existing standing candidates (unchanged, never admits manual/native) and exact receipt-only candidates covering the five supported operations. Late same-ID Docs observation requests publication only of the pre-existing verified direct receipt. Direct-only receipt remains eligible for controlled release without fabricating a Docs delivery. Existing signed discovery and shared worker receipt recovery remain in place.

## Limits and rollout

This staging branch combines the independently verified continuous lifecycle/OAuth changes with encrypted operation parity. Native Linux x86/ARM64 CI and the combined release gate are required before any owner-local tablet rehearsal. Actual Android/Termux/PRoot parent-death, flock, atomic private credential rotation and sealed native execution behavior are **not inferred** from Linux ARM64 tests. The installer must run a separate synthetic local capability probe and the same targeted encrypted parity fixture using the existing toolchain before stopping any live worker or transport. A failed required capability stops the release; it does not downgrade approval, native execution or process safety checks. Full unattended availability also requires actual renewal/recovery observation, not only test results.

The current inherited **128 retained-proposal inbox limit** is intentionally unchanged. It bounds private storage and refuses excess rather than erasing durable identities. High-volume long-term use will require a separately verified compact immutable identity/tombstone retention policy, with no replay or permission expansion. Maximum authenticated session lifetime is 30 s, capacity 64 sessions; request and response wire sizes are bounded. Existing owner transport and execution-grant expiry are not silently extended; renewed tunnel discovery is not authorization. Quick Tunnel availability remains best-effort and has no guaranteed SLA.

This is not an arbitrary remote shell and no new paid API/service is required. User and platform approval for an external action or network access remain independent of the bridge transport.

## Combined native evidence

Exact staged core `f963f3c5950b487620091a8d82bfd397af4555ea` is a descendant of the separately tested continuous lifecycle candidate `3a1eafe9d608d0d6db279e3b53c5fbd4a3672cfc`. [Combined native CI](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51719528813) passed on Linux x86-64 and native ARM64: 426 library tests, four ignored, plus all integration tests and binary builds. The actual five-action encrypted loopback TCP fixture passed on both architectures. The deliberately paced full library suite was 28.46 s on x86 and 27.71 s on ARM64. Initial combined rehearsal exposed an omitted animated-launcher call site and an oversized test request burst; both were fixed, with no weaker production authorization or traffic cap. The existing real TCP rate-limit test remains in the suite.

Independent stages:
- [Exact owner authorization adapter](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51718353883): current manual/standing/registry scope and lexical-only pre-approval validation.
- [Receipt-only Docs inventory](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51718318559): two targeted tests and worker compile on both architectures.
- [Encrypted wire and crypto](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51718347444): five crypto tests, seven TCP framing tests on each architecture.
- [Continuous lifecycle and shared OAuth](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51718742006): 415 library tests, four ignored, on both architectures.
- [Synthetic standalone capability probe](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51719292820): reviewed source is included verbatim. Actual owner PRoot probe remains a separate required activation gate.

No real encrypted public-network trial or tablet-native capability result has occurred at this checkpoint.
