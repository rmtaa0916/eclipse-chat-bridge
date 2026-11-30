# Live staging acceptance

A single, expiring, read-only Telegram acceptance route is integrated into the existing managed receiver. It is independent of ECLIPSE_AGENTIC_RUNTIME. It recognizes only the exact active stage decision, requires the owner's direct reply to the confirmed bot message, and uses a separate private database under agentic-staging. A generated fixture is the only executable task. The fixed menu is explicitly a staging fixture, not a live originating AI response.

Prerequisites: verified candidate, exclusive existing receiver, no outstanding conflicting requests, approved controlled watcher update and rollback receipt. Do not start another receiver. The current watcher must load the new route before prepare sends a message. Use the existing state directory, not a new bot receiver.

From the verified candidate checkout:
- python3 -B bridge_live_staging.py prepare --state-dir /root/.local/state/eclipse-chat-bridge
- Operator replies directly to the delivered Telegram message using the exact printed DECISION command.
- python3 -B bridge_live_staging.py status --state-dir /root/.local/state/eclipse-chat-bridge
- python3 -B bridge_live_staging.py finish --state-dir /root/.local/state/eclipse-chat-bridge

The fixture must become VERIFIED with exactly one attempt; cancellation must leave zero attempts. Duplicate replies must not re-execute. The activation expires in 30 minutes and refuses replacement; a later run requires explicit local archival/revocation of the previous activation after evidence is retained. Do not count a synthetic update as live evidence. This does not authorize automatic session transport, general execution, or full production activation before remaining release gates pass.
