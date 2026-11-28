# BRIDGE device-aware dispatch (candidate)

The optional run-request field device_requirement accepts background
(default), awake, or authenticated. Background work does not inspect or
wake the tablet. Device-aware dispatch is disabled unless the local operator
sets ECLIPSE_BRIDGE_DEVICE_AWARE=1. An exclusive cooperative lease prevents
two participating workers from controlling the device simultaneously.

The production ADB adapter can observe power state and request wake only.
It does not enter credentials, change lock-screen settings, or infer that
an awake display is authenticated. Readiness is observed only from an explicit
current-user lock state; unknown or ambiguous signals fail closed.

Sleep restoration is an injectable policy contract and is tested with a
mock. Production restoration remains disabled until ECLIPSE adopts the
same lease and a safe user-activity and ownership check is implemented.
A worker must never sleep an initially awake device or interrupt another
owner. No existing service is activated by installing this candidate.

The Health view reports bounded, timestamped lifecycle samples, not live lock
ownership. A stale or unavailable sample is labeled as such. Rendering never
invokes ADB. Sleep restoration remains disabled.

Persistent local opt-in: a private 0600 regular file at ~/.config/eclipse-bridge/device-aware containing exactly enabled followed by a newline. An explicit ECLIPSE_BRIDGE_DEVICE_AWARE environment value overrides this setting. Sleep restoration stays disabled.

Guarded sleep restoration is separately opted in via a private 0600 sleep-restore file containing enabled followed by newline. It only restores an initially asleep device after an owned wake, matching unchanged wake/sleep/activity counters and no screen wake-lock or stay-on setting, under the shared lease. Unknown or changed observations skip restoration. This is best effort and cannot eliminate a race with human input. Authentication remains observational; no credentials are entered.
