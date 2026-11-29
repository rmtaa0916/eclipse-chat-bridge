# Browser memory diagnostics

Open **BRIDGE → Storage & Maintenance** for live memory samples, saved diagnostics, a completed-session cleanup preview, and memory admission readiness.

## Standalone operation

Memory telemetry works with BRIDGE alone. It reads system/proportional process memory and does not import ECLIPSE, submit prompts, create browsers, or control the device display.

The existing watcher schedules at most one sampler thread every 300 seconds. History and interval state persist under `~/.local/state/eclipse-chat-bridge/memory/`. Two JSONL files are capped at 512 KiB each, plus small fixed-size lock, interval, and retirement checkpoints. Missing measurements are reported as unavailable. Summed RSS can count shared pages more than once; use PSS and proportional swap as distinct measurements.

## Optional ECLIPSE contracts

The companion installation is expected at `/root/projects/chat-run-docs`. These controls remain unavailable when their companion files or APIs are missing or broken:

| Control | Companion modules |
| --- | --- |
| Cleanup | `eclipse_browser_retention_policy`, `eclipse_device_lease`, `eclipse_collaboration_transport` |
| Admission readiness | `eclipse_memory_advisory` |

The cleanup contract requires `RetentionEvidence`, `eligible_for_review`, `device_lease`, `CDP`, `BrowserProviders`, and `http_json`. The admission contract requires `sample` and `advise`, returning `ALLOW_NEW_WORK`, `DEFER_NEW_WORK`, or `UNKNOWN`.

Unavailable cleanup fails closed before opening a browser connection or acquiring device ownership. Unavailable/broken admission reports `UNKNOWN` and authorizes no new work. There is no fallback that weakens the existing companion policy, no automatic browser recovery, and no automatic installation of companion code.

## Controlled retirement scope

The retirement control is a manually operated S3 benchmark pilot, tied to its existing binding, reply, and durable receipt. It is not a general automatic tab cleaner. The current pilot accepts only the known completed Gemini S3 session after the companion retention policy permits review.

Retirement verifies the existing page identity, marker, saved response, synchronized success receipt, retention age, standby page, headless browser, provider/device leases, queue state, and other task/recovery bindings. Active, uncertain, foreground/user-owned, and recovery-required sessions are protected. A durable exclusive close-intent checkpoint prevents replay after interruption. An ambiguous close is observed, never resent automatically; bounded observation allows asynchronous target removal to settle. Authentication, standby, saved replies, and binding files are preserved.

## Activation and verification

Use **Service controls → Restart** in the existing native BRIDGE console when idle to load a changed watcher. A busy managed owner must be allowed to finish; do not start another watcher or use an unmanaged restart path.

Successful periodic operation is indicated by new JSONL records labelled `watcher`, roughly 300 seconds apart. A stopped or inaccessible browser is reported as unavailable; telemetry does not relaunch it.

## Offline validation

From the BRIDGE repository:

```bash
python3 -m pytest -q -p offline_device_boundary
```

The opt-in pytest boundary blocks real device commands, browser launches, and production ADB/CDP ports. It isolates inherited production screen-auth opt-in in the pytest child, while preserving tests that supply explicit configuration fixtures or fake backends. Production telemetry files are read-only to the test process, so test pollers cannot write into live history. It does not replace the lifecycle implementation wholesale or edit production authentication settings. Never load this plugin into the production watcher.

A passing offline run establishes code/fixture behavior. It does not establish successful live Gemini execution or measure Gemini quota.
