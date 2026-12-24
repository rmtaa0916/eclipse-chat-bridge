# Stage 11 real isolated ordinary V1 trial

Exact tested source: 3fb62cc20f14f0b4f70730974cb4a8be5773eab5. Existing cached tablet Rust toolchain built the fixed native trial executable offline. No packages reinstalled.

Two new owner-private Docs were provisioned from the original V1 layouts, each containing exactly one benign locally pre-reviewed fixture. Native Rust observed and revalidated both exact normal-ID requests, used independently stored local + global grants, consumed one root-bound permit per request, executed the local fixture, and wrote the verified actual terminal receipt via the real Docs API. The user's production document IDs were denied in the trial configuration.

| Route | Actual action | Verified result |
| --- | --- | --- |
| ChatGPT | Local fixed synthetic file read | Expected single line, completed, 10 ms |
| Gemini | Local fixed harmless printf command | Expected stdout, exit 0, 25 ms |

Both original private fixture Docs had changed revisions, matching receipt IDs and exact output, and preserved the test history. Recovery was run separately: `executed=false`, `delivery=AlreadyVerified` for both. Private read-only SQLite verification showed exactly two COMPLETED requests, two claims, two one-use permits, two receipt digests, no active lease, and one CONFIRMED write with zero pending per provider. No repeat execution. Existing Python Bridge responded throughout, and its installed checkout was unchanged. This was real authenticated Docs transport and actual fixed local execution, not a simulated receipt, but not a general production dispatcher, continuous watcher, authenticated Codex/Gemini agent execution or actual cutover.

No private document IDs, credentials, real queue data, or raw logs are stored here. Existing live Python remains active until installed parity, managed runtime and separately authorized cutover are verified.
