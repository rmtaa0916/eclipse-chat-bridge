# Local screen authentication integration

This opt-in integration uses the existing device-bound ECLIPSE credential helper to enter the Android screen PIN. It does not weaken Android security settings or create another credential file. PIN entry through ADB is UI automation, not a credential-free Android authentication API.

Enablement is the private owner-only ~/.config/eclipse-bridge/screen-auth file containing enabled followed by a newline. ECLIPSE_BRIDGE_SCREEN_AUTH=0 disables the integration for a process.

Authenticated BRIDGE requests acquire the shared device lease, wake if necessary, authenticate locally, confirm both the current user's trust state and hidden keyguard, then execute exactly once. Authentication failures and timeouts preserve requests as WAITING_AUTH. The watcher observes readiness without repeatedly entering the PIN and resumes same-user waiting requests after verified unlock. Unknown-user requests remain waiting for inspection.

ECLIPSE provider exchange uses the same dispatcher and lease when the feature is enabled. Authentication errors become NeedsUser so pending turns remain unsent.

Sleep restoration retains the original wake ownership checks. A verified receipt captured immediately after automated PIN input identifies the automation's activity. Changes after that receipt, a different wake cycle, or missing receipt prevent restoration.

The existing local helper validates device identity and private credential permissions. It verifies the active user, unchanged activity, and visible keyguard before submitting a credential. Its existing cooldown and lock prevent conflicting or repeated PIN attempts.

Validation includes the full BRIDGE suite, provider-free ECLIPSE regression, and live cycles starting asleep and locked, executing once after automatic PIN entry, and restoring sleep. Exact test counts and installed-service evidence are recorded with the deployment.

Rollback files and the exact previous source/configuration are saved before installation. Run the generated RESTORE.sh from Termux/Debian to restore them and restart BRIDGE. Publication is authorized for the reconciled source release. This does not enable authentication or authorize changes to installed credentials or settings.
