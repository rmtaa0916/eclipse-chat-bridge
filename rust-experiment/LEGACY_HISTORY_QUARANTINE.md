# Scalable synthetic legacy ID quarantine

Baseline 34f29f1162f7774e279b1daff2e93efc0a1e48b3. User wants Docs-only Rust production and preservation of installed dependencies. No production queue, Doc ID, payload, raw result, credential/config file, tablet or actual migration was accessed. An established history can exceed both the existing 2,000-row synthetic importer and 256-entry runnable pool cap. Historical identities must not be loaded into a runnable pool or dropped to fit the cap.

## Runtime separation

`legacy_history.rs` is a read-only historical ID index, not an execution queue, a receipt publisher, approval, or a live migration engine. Each historical ID becomes a global durable tombstone across ChatGPT/Gemini, regardless of terminal or interrupted outcome. Preserve *all* source observations separately, including repeating IDs. Cross-provider/different fingerprint for the same ID is AMBIGUOUS and refuses all future admission; identical historical record also refuses admission. Unknown provider or malformed/missing fingerprint records hold identity, never grant authority.

Future trusted intake must consult this index **before** the normal queue, local approval and Docs routing. Lookup returns HistoricalExact or HistoricalConflictOrAmbiguous (both deny execution, inspect existing evidence), or NotFound (not authority; normal exact grant and atomic queue dedupe still required). Consume new requests in a single globally scoped queue and route; never treat a distinct Docs/provider route as a new namespace for legacy ID. Production transition must make admission and historical index immutable/reconciled under shared exclusive lifecycle, not permit concurrent legacy writers. Existing staged driver intentionally does not wire this synthetic index to production; no actual document IDs or private data allowed.

## Synthetic format

Private canonical owner-mode 0700 directory named `rust-stage-history-*` with 0600 regular single-link `SYNTHETIC_ONLY` containing exactly `SYNTHETIC_HISTORY_METADATA_V1` followed by newline. Source fixed basename `synthetic-legacy-history.sqlite`, owner mode 0600, no symlink or WAL/SHM/journal; app ID LHM1 (0x4c484d31), version 1, only this exact metadata table:

```sql
CREATE TABLE legacy_metadata(
 seq INTEGER PRIMARY KEY,
 id TEXT NOT NULL,
 provider TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 original_status TEXT NOT NULL,
 doc_synced INTEGER NOT NULL,
 auth_attempted INTEGER NOT NULL
);
```

Every ID starts synthetic-, actual Doc IDs are never present. Provider/status are short safe tokens, fingerprint hex up to 64 chars (missing/invalid length is held), synced/auth flags 0/1 or -1 (unknown). No arbitrary metadata fields, private paths, payload, result or error strings. Independently generate fixtures; never rename or copy actual queue into this format.

`import_synthetic(&source,&destination)` opens source read-only/no-follow, query_only, trusted schema off, verifies exact app/schema/version and quick_check. Bounds: 100k observations, 256 MB source and destination; stream 64KiB file hashing and exactly one bounded row materialized at a time; reject oversized value before deserializing to Rust strings, fixed finite disposition counts, 2MiB SQLite page cache per connection, disk temp store, mmap disabled. This is structural bounded-memory design, not a hard RSS cap or measured tablet performance. Source SHA checked again before publication. Destination fixed nonexisting `legacy-history-index.sqlite` app RBHI (0x52424849), version 1, metadata, global unique history_identity, preserved history_observations all HOLD; built in private temporary file with SQLite FULL synchronous, no-overwrite atomic hard link and fsync. Queue::reopen must reject this app ID. Original files remain unchanged and no execution occurs. A failure after linking must be inspected rather than blindly overwritten.

`HistoryIndex::open(&destination)`/ `lookup(id,provider,fp)` read-only. Existing ID with matching known identity returns HistoricalExact even if observed twice; both duplicate and conflict deny. Same ID with conflicting provider/hash returns HistoricalConflictOrAmbiguous; never allow a fallback to fresh admission. Unknown/missing fingerprint marks ambiguous. Distinct statuses under same identity remain preserved in observations; outcome review remains held. New ID returns NotFound only.

## Dispositions

| Prior status | Review classification |
|---|---|
| COMPLETED / FAILED, doc_synced 1 | TERMINAL_CLAIMED_DELIVERED; flag is not remote evidence |
| COMPLETED / FAILED, doc_synced 0 | TERMINAL_RECEIPT_REVIEW; verify exact existing local artifact + remote receipt, no replay |
| DECLINED | TERMINAL_DECLINED; never rerun |
| ERROR (legacy imported status) | TERMINAL_ERROR_REVIEW; identity preserved, no replay |
| RUNNING / INTERRUPTED | INTERRUPTED_NEVER_REPLAY; uncertain side effects |
| WAITING_AUTH | WAITING_AUTH_REVIEW; prior attempt retained, same-user/manual review only |
| QUEUED | QUEUED_FRESH_ADMISSION_REVIEW; cannot be auto-queued from index |
| Unknown, missing/invalid fingerprint, unknown flags | UNKNOWN_HOLD |

No status grants permission or executes. Resolved actual pending jobs must later use reviewed migration and fresh exact authorization, with identity tombstones kept globally even after original Docs request frame is removed. For a full migration, reconcile exact installed-source differences, real schema, active SQLite/WAL snapshot, legacy projection, private artifacts, recovery receipt canonical hashes and terminal state. Actual queued/running/auth states must be explicitly resolved before cutover; source receipts and global ID set must match before and after rollback. Keep Python running until separately approved controlled transition and never blindly restore a stale queue over newer completed work. Telegram excluded.
