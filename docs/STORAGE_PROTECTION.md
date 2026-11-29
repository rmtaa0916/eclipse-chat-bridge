# Storage protection and BRIDGE

The existing BRIDGE watcher and queue retain their normal ownership and ordering rules. Storage protection is separately supervised by Termux runit as `eclipse-storage-watchdog`; do not start another watcher to check it. Use `sv status /data/data/com.termux/files/usr/var/service/eclipse-storage-watchdog` and check the freshness of `/data/data/com.termux/files/usr/var/lib/eclipse-storage-watchdog/status.json`. The service records sampled BRIDGE results and backup sizes and flags rapid growth; incomplete scans are reported. It does not delete BRIDGE artifacts.

Existing archive housekeeping retains originals until archive consumers and pathname races are audited. The replacement option exercises an isolated restore and verifies its contents and checksum, but remains disabled in normal housekeeping. Historical archives may be unique recovery points. See the engine workspace `docs/STORAGE_PROTECTION_STATUS.md` for thresholds, diagnostics and rollback.
