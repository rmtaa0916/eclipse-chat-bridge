# Integrated background worker candidate

24 December 2026, initial background-only candidate.

The local owner review queue, private working-root policy, production-only
global admission ledger, pinned dispatcher, native request observation and
receipt journal are now composed in one bounded worker cycle. The exact local
review must pre-exist; remote request text cannot authorize work. Historical
identities are held, and execution consumes a single durable permit. Receipts
are stored and verified before an exact revision-bound write is attempted.
A reserved job is never re-executed: recovery is from independent durable
receipt evidence only.

The initial implementation handles approved read-file, directory-listing and
bounded profiled scripts (up to 60 seconds). Unsupported context, foreground,
device and other actions are not silently admitted. The fixture-specific native
execution and receipt session reject both original live route IDs and both
prepared clean-release IDs, and require an independently verified private
marker. Actual production execution/publication instead requires the genuine
production lock interlock and exact reviewed routes. No arbitrary native
dispatch or generic document mutation entrypoint is exposed.

The command-line controller implements explicit private state initialization
and a bounded private fixture cycle. The actual production controller API
requires the genuine drained interlock; the CLI deliberately does not acquire
it or start/stop the live service yet. A local owner can review one or up to
eight exact requests in one terminal confirmation; local review does not
execute anything.

Integrated cloud validation: 388 Rust tests across 39 suites, 0 failures.
This includes synthetic real reads/list/script execution, wrong-root denial,
single-use permit, separate receipt proof, uncertain receipt recovery and
mocked native revision conflict/ambiguity paths. Prior Python rollback patch
passed 13 queue tests. The actual new clean-route GET-only preflight and
9,334 historical identities rehearsal are recorded separately.

Next: verify an actual private native request/receipt round trip using the
local owner approval CLI; validate the actual drain and restart-freeze
condition; seal a refreshed history snapshot; prepare the real production
launcher and guarded fallback. No production service switch has occurred.
