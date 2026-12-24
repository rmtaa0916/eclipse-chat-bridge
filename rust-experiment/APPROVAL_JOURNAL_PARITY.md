# Native local approval/correction journal (synthetic only)

Base 63a2012593cb9c9c2558e4b344b3dc61a6533631. New
src/approval_journal.rs adds a native owner-bound SQLite state machine. No
HTTP, Telegram credentials, bot connection, delivery, polling, user-facing
notification, actual decision application, production state or worker wiring.

Compared source modules escalation_handoff.py (recipient/source token,
single-use durable transitions), bridge_telegram_lane.py (strict numeric
actor/chat/message ID), bridge_telegram_poller.py (reply-to binding),
bridge_telegram_decision_gateway.py (allowed choice and origin checkpoint),
bridge_decision_journal.py (live checkpoint and atomic resolution).

## Local API
- Journal::create(path, owner_id, chat_id) creates a new 0700 marked state,
  0600 DB; existing state cannot be adopted. Journal::open checks canonical
  owner-only directory, marker, regular unique-link owner-only DB/sidecars
  and exact persisted owner/chat binding. SQLite NOFOLLOW, FULL sync,
  IMMEDIATE transactions and unique keys. State is local; protection against
  arbitrary code running as the same trusted OS user is outside scope.
- issue(&Scope, now) is trusted local input only: exact request ID, hex
  fingerprint/action/checkpoint, origin UUID, numeric actor/chat/source
  message, kind, issued/expires bound <=900 seconds; unique source message
  and decision IDs; random 128-bit nonce returned privately, only its SHA-256
  stored; immutable scope digest.
- resolve(&Scope, &Inbound, now) requires freshly verified local expected
  scope and normalized authenticated **transport** metadata. It does not
  establish authenticity by JSON parsing. Reject forwarded, anonymous,
  bot, wrong sender/chat/scope/nonce, stale, replayed, invalid reply IDs,
  incorrect callback origin, invalid choice or custom text. Atomic decision
  plus persisted unique update/reply IDs. Only approval kind accepts approve;
  deny terminal, correction choices held inert. Custom text only hash stored
  (no untrusted instructions persisted for execution).
- consume(&Scope, now) claims a local approved receipt once, before expiry;
  cannot execute or confer a worker grant. revoke() terminal for pending,
  approved/unconsumed or held correction. Expired resolutions fail closed.
  Caller must use trustworthy local time and current checkpoint, not
  document or remote text values.

## Deliberate gaps
Normalized synthetic inbound schema is not an actual Telegram Bot API JSON
decoder; needs trusted adapter with independent transport provenance, private
owner routing, forwarding metadata, update audit, handling/poll offsets,
send outbox, ambiguity/readback and delivery receipt bindings. No production
URL, IDs, token or secret committed. Local digest is typed Rust serialization,
not a claimed exact legacy checkpoint digest (checkpoint provided and bound).
Correction enrollment, event/phase receipts, live checkpoint read in same
goal-engine DB transaction, origin rebind, custom scoped instruction
interpretation, authorized application and provider/worker coordination are
not ported. This journal is independent and must not be used as an execution
grant or production migration without all those gates and end-to-end tests.
