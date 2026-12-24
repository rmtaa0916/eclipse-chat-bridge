# Native Telegram transport foundation for isolated staging

Base 70bb439b433ee990c1b356d994432c1e808bc075. No real Telegram requests,
tokens, production queues, user device or deployments used. All HTTP behavior
tests use a mock client and synthetic IDs. A real native TLS implementation
is compile-tested only; constructor does not perform network access.

## API and protections
- Adapter::new_mock is used with synthetic HttpTransport. The logical URL
  contains an intentionally invalid synthetic credential. new_native_staging
  explicitly requires staging and a locally supplied token whose numeric
  bot prefix and character set are validated. No token files or environment
  lookup. Private token is substituted only into the exact Bot API HTTPS path
  at api.telegram.org. Ureq uses verified TLS, HTTPS-only, no redirect, no
  proxy from environment, no pooled connections/retry, fresh single request,
  bounded timeout and bounded response reads. Output/errors expose only
  method and issue, never credential-bearing URL or body. Log dependency
  with compile-time max_level_info prevents ureq debug/trace logging URLs;
  constructor and transport enforce STATIC_MAX_LEVEL <= Info.
- send_and_issue: verify getMe bot identity, getChat exact private owner
  chat (owner equals chat), getWebhookInfo empty URL; persist a unique local
  exact draft scope digest and SENDING before fixed notice send. On timeout,
  parse/HTTP failure, incorrect token-independent logical URL, malformed
  acknowledgment or unexpected message identity/text, fail closed and never
  send again for same draft ID even after Journal reopen. Confirm exact source
  bot/chat/message ID then issue journal ticket with locally bound scope.
  No arbitrary document/user text included in notice.
- poll_and_route uses the same preflight and confirms locally journaled exact
  source/draft/bot match. getUpdates bounded to 32, validates numeric unique
  update IDs and rejects malformed response before handling; processes in
  order, no cursor advance over unrelated head or transient storage error.
  Journal stores durable monotonic cursor after handled candidate; its
  independent atomic replay check covers crash between resolution and cursor.
  Only owner/private chat, bot-authored confirmed source, exact reply-to or
  callback origin, non-forwarded/non-anonymous/non-bot replies accepted.
  Correct decision choice and scope/fingerprint/nonce are revalidated by the
  existing approval journal. Denial terminal; corrections only held.
- Bot API JSON decoder rejects duplicate keys recursively, oversized response,
  non-200/error envelope. 409/429 on read returned as typed diagnostic; never
  retries an ambiguous write. No credentials/IDs/text in diagnostic structs.

## Compared Python code
bridge_agentic_telegram_transport.py sender verifies bot/private chat/no
webhook and no retry on uncertain send; router requires confirmed choices
delivery, correct owner/source and locally authorized scope. bridge_telegram_lane.py
uses brc1 token callbacks, custom instruction reply; bridge_telegram_poller.py
protects shared receiver cursor and records replay. The native adapter uses
fixed staged choice order and agd:decision:id index, plus existing brc1 nonce
for locally known correction callbacks. It does not reproduce arbitrary Python
choice labels or live legacy handlers.

## Remaining production gaps
No actual Telegram endpoint response, token handling/refresh, rendering in
Telegram, webhook/poller ownership, competing shared receiver, callback
acknowledgment, reconciliation of unknown send, deferred legacy head scanning,
local ticket recovery across restart, or real owner approval verified.
The ticket is kept by the trusted local caller; the journal persists its
hash, not the secret. Decision delivery confirmed before journal issue; a crash
in that gap is fail-closed and requires explicit local reconciliation, not
resending. Approval is not a worker grant. Current local scope/checkpoint and
time must be verified by authorized caller, not derived from document or
untrusted text. No polling or worker wiring. Native adapter must not be
enabled alongside production Python service without the remaining gates.

## Tests
cargo test --locked telegram_http --lib: 10/10 pass. Mock send and routed
callback/reply, durable ambiguity across reopen, spoof/forward/recipient
rejection, denial and correction holding, shared cursor stop, duplicate and
scope checks, invalid origin/identity/no webhook/JSON rejection, rate/conflict
no retry. Native constructor validation tested with intentionally invalid
synthetic token; TLS request execution itself not exercised.
