# Optional native Android notifications

Existing Python Bridge calls the fixed Termux API helpers at /data/data/com.termux/files/usr/bin/termux-toast and /data/data/com.termux/files/usr/bin/termux-notification. The Rust adapter preserves short top-position toasts with generic status language and, if explicitly configured, a system notification fallback. A single stable status notification replaces the previous one rather than creating an entry per request. Android can suppress a toast or system notification, particularly in the background or without permission. Exit zero reports helper acceptance only, never visible display. No ADB, dashboard visibility, foreground launching, wake locks, dependency installation, or API permission changes.

Only explicit, exact existing paths are accepted, no caller command or payload. No request IDs, scripts, paths or results are sent. The worker asynchronously handles at most three queued events and drops excess outcomes; repeated same event within 15 seconds is coalesced. Each helper is bounded to three seconds. A failure is unrelated to job execution or durable receipt delivery. Use explicit shutdown() to drain the current and up to three queued events and join the worker; native helper total timeout budget is at most 24 seconds. Ordinary Drop cancels queued events, closes the channel, and joins the worker within the current helper budget; neither path detaches the worker. Linux/Android process group cleanup is limited to the helper group spawned by the notifier.

Integration: operator opt-in via NativeConfig::reviewed, construct Notifier::native, call submit(Event::Received) only after actual reviewed dispatch admission, Completed only after verified completion, Failed for terminal failed work. Use try_outcome for redacted diagnostics; don't wait for it or mark delivery from helper exit. Do not emit events on polling or historical replay.

Offline synthetic tests check exact path restriction, generic messages, duplicate throttling, nonblocking submission, missing helpers, shutdown draining, cancellation and synthetic process timeout. Actual Termux API environment and OS permission/display behavior remain unverified until a user-approved controlled Android test.

## Android runtime environment compatibility

A controlled trial found both installed helpers timed out with the initial
empty environment, while the same helpers accepted a call with Android
bootstrap runtime variables. The adapter still clears the environment; it reads
only eight fixed names for Android roots and runtime classpaths, accepting
only the known system directories and bounded absolute system/APEX JAR paths.
Unrecognized keys, invalid paths, empty components, parent-relative paths,
controls and non-system classpaths are not transferred. No credentials,
user configuration, LD_PRELOAD or arbitrary parent environment are inherited.
The fixed local smoke command is available solely with
`android_notice_smoke LOCAL_FIXED_NOTICE_TEST_ONLY`; it posts exactly one
generic completion notification event, drains the worker, and reports the two
helper exit outcomes separately without claiming actual screen visibility. The
isolated Android trial must be explicitly authorized before invoking this command.
