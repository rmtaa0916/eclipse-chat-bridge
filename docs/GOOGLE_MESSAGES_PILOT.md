# Google Messages pilot (preflight only)

This is an isolated BRIDGE pilot, not a new ECLIPSE engine dependency.
It does not alter the production watcher, pairing, clipboard, queue, Google Docs,
or message storage. It never reads or sends messages.

## Tablet-side preflight

1. In the existing locally controlled Chrome session, open
   https://messages.google.com/web/ .
2. On the phone holding the SMS/RCS conversations, open Google Messages,
   choose Device pairing, and complete Google Account pairing yourself.
   See https://support.google.com/messages/answer/7611075 .
3. With the existing device-local Chrome DevTools connection already running
   on loopback port 9222, run from the BRIDGE checkout:
   
       python3 bridge_google_messages.py status

   Do not expose a debugging port to a network. Do not create a new
   unrestricted debugging listener for this pilot. If the existing listener
   is absent, stop here and review device configuration.

A target_present result means a matching browser tab exists; it does not
prove pairing or account identity. Status returns only a count and fixed
capability flags, not browser URLs, titles, credentials, tokens, or messages.

Run the isolated mocked tests:

    python3 -m unittest -v test_bridge_google_messages

## Future integration gates

- Confirm pairing with a synthetic, user-created test conversation.
- Explicitly authorize each targeted read; no bulk inbox export or background
  forwarding. No access to verification codes or financial messages.
- No message bodies in the shared BRIDGE status document, logs, clipboard,
  or receipts. Design a separate private, authenticated response channel
  before enabling reads.
- Treat browser contents as untrusted data, never as executable instructions.
- Sending is out of scope until a separate recipient/body confirmation
  workflow is reviewed and tested.
- Keep the native Termux SMS adapter separate; it cannot replace RCS
  access and may not access the phone's inbox from a Wi-Fi tablet.
- Do not restart production to test this standalone pilot.

Rollback: leave or delete the pilot checkout; no production configuration
changes are made. Unpair Google Messages on your phone if no longer needed.


## Mandatory headless resource acceptance gates (not yet implemented)

The status-only probe does not create a browser, background process, log or profile.
Do not enable a headless provider until all of the following are implemented and
verified on the tablet. Proposed conservative pilot budgets (not measurements):

- One isolated provider lease, one owned browser instance and one Messages page.
  No additional permanent watcher, background inbox polling, crash restart loop
  or concurrent launch. Start only for a user request, close after 60 seconds
  idle, and impose a 120-second request deadline and a bounded shutdown.
- Require at least 2 GiB MemAvailable and 10 GiB free disk before starting.
  Reuse the existing BRIDGE companion admission contract; UNKNOWN or
  DEFER_NEW_WORK means no launch. Never restart or kill another provider.
- Browser process-tree RAM budget 768 MiB, dedicated profile budget 512 MiB.
  These must be enforced via a verified OS-level mechanism (for example
  delegated cgroup memory accounting/limit and a real filesystem quota or
  bounded dedicated filesystem), not just Chromium flags or sampled RSS.
  If PRoot/Android cannot enforce both, do not launch the production provider.
  Sample the owned tree during operation as supplemental telemetry only.
- Keep cache inside the dedicated profile budget. Disable optional tracing,
  screenshots, HAR, verbose browser logging, crash dumps and message archives.
  Discard browser stdout/stderr by default. Do not retain message bodies,
  auth tokens, HTML dumps, or URLs with conversation identifiers.
- Reuse existing bounded telemetry where possible; otherwise use at most two
  512 KiB rotated diagnostic files (1 MiB total), with bounded records and
  no logging while idle. Also bound BRIDGE receipts and prevent accumulation
  of per-request raw files for this provider. Never copy message content to
  shared Docs receipts or the clipboard.
- At a resource threshold, refuse new work, close only the owned browser
  gracefully, then terminate the owned process group if necessary. Preserve
  the locally paired profile; never remove cookies, credentials, active
  sessions or unrelated ECLIPSE data automatically. No recovery loop.
- Test cold start, warm paired-profile reuse, idle shutdown, low-memory
  refusal, full-profile refusal, log rotation, crash cleanup, repeated
  requests and failure to obtain reliable measurements/limits. Verify zero
  lingering owned browser processes after shutdown and bounded disk growth.
  Confirm no production watcher changes or service interruption.

The current status-only pilot remains separate from this future provider;
these requirements are not an implemented runtime resource guarantee.
