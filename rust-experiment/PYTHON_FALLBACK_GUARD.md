# Python fallback only: hold old identities

During an explicitly approved future rollback, the old Python watcher must
not repeat any Rust or earlier Python actions. This patch adds an opt-in local
sealed ledger guard to the Python queue. Its use does not make Python the Rust
runtime. The existing service behavior is unchanged without a marker.

The guard loads `rollback-guard.json` from the old queue directory. It must
be owner-only (0600) in a canonical owner-only (0700) directory. Its exact JSON
keys are `version` (1), `ledger` (absolute canonical path to
`rollback-tombstones.sqlite`), and `sha256` (verified lowercase SHA-256).
The ledger must be the drained Stage13 union, owner-private, sealed, with no
SQLite journal/WAL/SHM sidecars. The guard verifies its exact digest, schema,
application ID, all-hold state and original snapshot binding. It refuses
identity changes or disappearance, and never grants execution solely because
an ID is absent.

Any known ID, regardless of provider/fingerprint, is refused at fresh intake.
A historical ID already queued in Python is preserved as INTERRUPTED with a
reason, never claimed; legacy migration likewise cannot queue it. Unknown
new requests still pass the original Python checks. The existing unrelated
approval/device rules remain unchanged.

This code is an offline candidate. The active installed Python checkout
has local changes and must not be overwritten. Before a cutover: prove that
the old watcher and supervisor are drained and cannot restart while the Rust
worker owns their locks; install this guard on a verified fallback copy;
after a cutover, merge the exact post-run native and historical identities,
seal and pin the new ledger, place the marker under the cutover interlock,
and start only the guarded fallback. Never remove the marker or start an
unguarded old checkout to bypass a failure. No actual marker, queue change,
or service switch has been made.
