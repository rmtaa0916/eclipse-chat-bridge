# Current installed BRIDGE source

This snapshot captures the complete installed BRIDGE source, the native managed launcher, and the Termux service entry points as of 2026-11-29.

Included capabilities:

- Unified control center and managed watcher/supervisor lifecycle.
- Persistent dual-document request queue, durable receipts, and independent status panel.
- ChatGPT continuation, device-readiness and screen-authentication integration.
- Telegram decisions, correction workers, checkpoint validation and session-rebinding safeguards.
- Gemini headless recovery with inference-free monitoring, persistent restart limits and foreground-browser isolation.
- Memory telemetry, bounded logging and guarded storage housekeeping.

The native launcher is versioned at bin/BRIDGE-managed; Termux service entries are in termux/. The two deployed engine-side recovery files are included in integrations/gemini-headless-recovery/ for installation in the existing ECLIPSE core directory. Preserve local profiles and authorization settings through the normal managed setup.

Validation of the installed recovery release: 342 BRIDGE tests passed, including 32 recovery tests. Live recovery, intentional shutdown, restart persistence, Telegram deduplication and foreground Chrome isolation were verified. Source publication validation is recorded in INSTALLED_SOURCE_SNAPSHOT_20261129.json.
