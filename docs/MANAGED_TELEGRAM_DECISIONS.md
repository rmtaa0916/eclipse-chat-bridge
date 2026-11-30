# Managed Telegram decision transport

The existing managed Telegram configuration is the single source of bot, private-chat and user identity. The outbound adapter validates bot/chat identity and webhook absence, sends through the existing API, and persists the confirmed bot/chat/message identifiers in the decision outbox. Unknown delivery outcomes remain UNCERTAIN without automatic replay.

Only the existing receiver handles DECISION messages. A reply must come from the configured private chat and sender, reference a decision in the explicitly approved local manifest and have a matching confirmed delivery receipt. Direct replies must reference the original bot message. Manifest/task scope is rechecked inside the journal resolution transaction. Old boolean-only delivery records cannot authorize managed replies. Unknown or unauthorized decision messages are consumed without mutation; transient failures keep the poll cursor pending.

This implementation requires production acceptance before activation. The integration test uses synthetic Telegram updates with the real poller and journal path; this is not evidence of a real inbound Telegram round trip. Do not start a second receiver or enable production to manufacture a passing test.
