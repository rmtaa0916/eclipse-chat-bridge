# Explicit existing production V1 documents: read-only foundation

Only the locally configured current ChatGPT/Gemini route pair from
ProductionRoutes or the distinct owner-local LocalReviewRoutes can be inspected.
The latter has no approval Doc, and its route digest is never interchangeable
with the separate approval-Doc configuration. Exact provider title, document identity,
and existing managed V1 structure are checked. The isolated test marker is
not required; this is not the LegacyTestGate and no staging write adapter is
used. The native wire exposes only GET metadata (including title) and body
against the existing fixed Google Docs API, without redirects, using the
existing timeout and bounded response parsing. The code has no mutation,
batch update, plan, execution or owner approval interface. Existing native
staging transport is unchanged. Credentials are explicit runtime inputs or
renewed by the existing staged AuthProvider; no credential discovery or
production auth installation is included. Existing AuthProvider still uses
its isolated staged credential storage and Docs scope; a least-privilege
production read-only credential profile has not been established.

Full inspected V1 content is consumed internally and discarded. The output
contains only aggregate request compatibility, history, recovery and status
counts, latest-slot state, and opaque revision/body hash evidence, with
redacted Debug. A foreign/malformed document, unsupported marker structure,
invalid UTF-16 ranges or wrong provider/title stops inspection. No request
code, raw query, receipt body, URL, token or identifier is included in logs.
A read proof is not an authorization or terminal receipt and cannot be used
to call the dispatcher.

ReadPoller is bound to exactly one route/provider, capped in elapsed duration,
cycle count, and consecutive errors; metadata-only unchanged checks skip full
reads only after the caller acknowledges the exact returned inspected body.
A body revision may be newer than initial metadata; acknowledgment binds the
actual body revision and SHA. Failed reads invalidate the prior cursor,
403 and unsafe layout stop; 429/network/5xx back off; 401 permits one explicit
token invalidation before stopping if repeated. Caller waits interruptibly.
The synchronous existing HTTP timeout can exceed a remaining loop budget by
one in-flight read; caller should size the supervision deadline accordingly.
No real Docs calls or production deployment are part of these synthetic tests.
