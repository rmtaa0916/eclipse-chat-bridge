# Streaming legacy queue snapshot (candidate)

The existing watcher invokes a full legacy snapshot at running and terminal transitions. This standalone candidate is **not installed** and does not change the watcher or queue.

Build on existing Rust toolchain with system SQLite: `rustc --edition=2021 -O main.rs -o bridge-snapshot-stream`. Synthetic benchmark creates generated fixture only, compares exact byte parity to the previous Python writer, reports separate process peak RSS and elapsed time, verifies oversized field refusal, symlink refusal, empty snapshot parity, and predecessor preservation. Native runtime memory impact is not established by this CI benchmark.

Read-only SQLite statement snapshot; one row at a time; private sibling paths; one nonblocking writer lock; bounded field size; strict UTF-8; temp file exclusive 0600; fsync, atomic rename, parent fsync; never delete history or replay operations. If parent fsync fails after rename, publication durability is unknown; reconcile. Future production wiring must replace the old writer atomically via existing mandatory owner release and not mix writers, preserve rollback, and measure actual on-device impact. This branch-only workflow is not a scheduled job and must not be merged as-is.
