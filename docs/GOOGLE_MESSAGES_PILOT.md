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
