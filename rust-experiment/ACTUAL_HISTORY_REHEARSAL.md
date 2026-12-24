# Private existing-history rehearsal

This opt-in CLI is a local, metadata-only migration rehearsal. It accepts
an explicitly identified existing Python queue and a new owner-private
destination root. It does not consume or modify a live queue, read payloads
or result bodies, access provider credentials, dispatch a request, send
anything over the network, change a document, or start or stop a service.

```sh
actual_history_rehearsal ABS_EXISTING_QUEUE_DB ABS_NEW_REHEARSAL_ROOT \
  --projection ABS_EXISTING_LEGACY_REQUESTS_JSON
```

The source must be a canonical, owner-owned regular SQLite file in an
owner-private directory, not writable by other users. The private output root
must not already exist and must have basename starting
`rust-stage-history-rehearsal-`. It must not be inside the source directory.
The queue schema must exactly match the reviewed public legacy v0/application
0 schema, including expected index and auth wait table. A normal SQLite
read-only transaction (query_only, trusted_schema off, short busy timeout)
reads one consistent committed snapshot and does not issue a checkpoint.
The legacy JSON projection, if provided, is separately parsed as a bounded,
streamed ID to SHA/status mapping; it is a cross-snapshot observation, not
authoritative delivery proof.

Only identity, original provider, fingerprint, status, claimed sync flag
and whether an auth attempt exists enter the output. Orphan auth and
projection-only identities are retained as HOLD. Inconsistent projections,
malformed or unknown identity metadata, interrupted work and ambiguous
delivery remain non-runnable. Unmatched or oversized metadata fails closed.
No private request IDs or other raw records are printed; the CLI prints
counts and dispositions only. The separate SQLite application identity
cannot be opened as a runnable queue. Every stored identity remains HOLD.
Use a new root for a new separately approved rehearsal; do not overwrite
historic evidence or restore a live queue from this rehearsal output.
Do not upload the local output.

The synthetic tests use 12,000 ordinary IDs and verify the source remains
unchanged; read-only active committed WAL is tested separately. A production
cutover still requires exact installed-source and schema reconciliation,
recovery receipt evidence, consistent backup and rollback, and final
authorization. The projection may change during live execution, so counts
are snapshot-specific. Do not stop production just to obtain this rehearsal.

Integrated all-targets locked offline suite: 277 tests passed.
