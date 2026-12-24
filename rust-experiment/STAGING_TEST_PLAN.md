# Isolated Rust Bridge acceptance

The experimental worker must not share the production document, state directory,
credentials, queue, watcher, or working directory. Use a new private Google Doc
with a single tab, the exact line RUST_BRIDGE_STAGING_FIXTURES_V1, and an empty
ChatGPT latest-diagnostic marker pair. Keep the document ID in runtime-only
private configuration. Do not publish IDs, tokens, callback URLs or receipts
containing user data.

## Acceptance order

1. Run the complete Rust test suite in an isolated checkout. The original 37
   offline tests are the baseline.
2. Verify the staging configuration and credential file permissions.
3. Independently authorize the staging OAuth client. Only the known test
   document is accepted by the transport; Google Docs OAuth scope itself is
   broader than this application-side check.
4. Run a single bounded fixture request and verify its actual receipt in the
   test document. Start without any production queue or state.
5. Run a bounded batch using independent synthetic requests, duplicate-ID
   replay, and conflict/timeout fixtures. Verify per-job receipts, execution
   count, genuine overlap, and serialized revision-guarded updates.
6. Stop the staging worker. Confirm that the production Python service,
   production Git branch, and document were not changed.

## Measurement

Record task submission/admission/start/finish/receipt times separately. Compare
like-for-like test fixtures with identical concurrency and durability settings
on the same hardware before claiming a speed improvement. Network and polling
time is not CPU time. Synthetic cloud stress tests do not establish Android
performance or production action parity.

## Implemented this milestone

- Native HTTPS adapter against Google's documented Docs API endpoints,
  exact staging ID checks, bounded reads, and revision-safe fixture receipt
  writes. Mock HTTP tests, not authenticated live validation.
- Native OAuth refresh using separately provisioned owner-only files; no
  production credential reuse.
- Stress tests: 32 synthetic dependent jobs, four concurrent worker threads,
  exact individually checked mock receipts, invalid input, duplicate identities,
  timeout and stale lease checks, plus an actual overlapping four-runner fixture
  test.
- The public branch contains no test document identifiers or credentials.

The installed Python Bridge is not modified. Full transition still requires
native action and permission parity, live Docs acceptance, durable recovery and
Android testing. No production cutover is included.

## First live test (owner's local terminal)

Use a separately configured Google OAuth **Desktop app** with Docs API enabled;
do not paste its client config or token into chat. Create a new private auth
directory named rust-stage-* and place the OAuth Desktop JSON there in a
file named oauth-desktop.json (mode 0600, directory mode 0700). On the same
device, in an interactive terminal:

```sh
cargo run --locked --bin stage_consent -- /absolute/path/rust-stage-auth
```

Open the displayed consent URL locally and finish consent. Keep the URL private
and do not run that command through a logged remote Bridge. The loopback
callback requires the browser and process to be on the same device.

In the private staging document, append a synthetic request (not to production):

```text
<<<ECLIPSE_BRIDGE_REQUEST_V1>>>
{"id":"rustfixture-smoke01","action":"read_file","path":"rust-fixture/success"}
<<<END_ECLIPSE_BRIDGE_REQUEST_V1>>>
```

Set ECLIPSE_RUST_TEST_DOC_ID independently to the private staging document ID.
Pass the same ID to the worker as an argument, not a production ID. The
worker state directory must be separate from the auth directory and must not
already exist on init:

```sh
cargo run --locked --bin staging_worker -- init /absolute/path/rust-stage-worker TEST_DOC_ID 2 --auth-dir /absolute/path/rust-stage-auth
cargo run --locked --bin staging_worker -- resume /absolute/path/rust-stage-worker TEST_DOC_ID 2 --auth-dir /absolute/path/rust-stage-auth
```

A second cycle must report zero fixture executions for the same request. Use
new unique IDs for further tests. This CLI runs one bounded cycle, not a daemon.
Maximum four fixtures concurrently, 4 executions/receipts per cycle, 32 requests
per intake, 256 jobs per state; default recommended workers 2. Fixed fixture
names are success, nonzero, timeout, output-flood, environment and cwd.
No real filesystem reads or arbitrary commands are executed by read_file in
this staging namespace. Receipts are serialized and reconciled against readback.
If a process crashes during multi-request admission, a valid prefix can have
been committed; subsequent cycles deduplicate. Interrupted runs never replay.
Ambiguous writes without exact matching readback block further work.
