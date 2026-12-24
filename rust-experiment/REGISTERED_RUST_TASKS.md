# Owner-configurable installed Rust recipes

## Verified facts

Actual Android host probe: native Android ARM64 PIE launched, and separately isolated POSIX no-follow traversal and complete descriptor identity passed. The app policy killed raw openat2 with signal 31, and denied executable chmod on memfd (errno 13). Sealed arbitrary ELF execution is not supported in this environment; do not weaken the sealed-artifact route or attempt to bypass Android policy. Current live Bridge remains unchanged.

## Staged alternative

Commit `ca86d48551c111a1e8bb0abb04bbc9237614357d` adds owner-local recipes configured with reviewed installed-tool alias, literal argv, working directory, timeout, and profile. The V1 registered selector contains a recipe ID and digest, unique request identity, and provider scope; no remote executable upload or arbitrary path/argv. Exact local approvals and receipts are domain separated. Physical-root and profile matching, replay and changed-recipe denial, bounded execution, terminal receipt recovery, and metadata-only receipt listing are validated in isolation. Real Git status runs in a synthetic repository, not production data. Test result: 377 library tests passed, four child helpers ignored; [all verification lanes and release gate passed](https://github.com/rmtaa0916/eclipse-chat-bridge/actions/runs/51617030986).

## Remaining integration

Existing production V1 Bridge still rejects the new selector. Connect the approved immutable recipe/selector/root/profile evidence to the existing global one-use gate and terminal receipt transport before any live change. Preserve recovery when an approved recipe expires or changes without replay. Do not infer Android compatibility from Linux CI. Native Android POSIX host or built-in compiled Rust task handlers are the relevant trust boundary. Existing Debian-installed tools are reused as trusted installed programs with explicit local enrollment, not treated as sealed arbitrary uploaded executables. Validate actual transport using isolated Docs and real terminal receipt before deployment. Owner controls resource enrollment; no Docs text can enlarge that authority.

Diagnostic publisher has passed actual Android synthetic tests; enrolled physical path resolution works in staging. Installation and real receipt retrieval from active Docs remain pending. Every dispatched job must be reconciled to its matching terminal receipt or explicitly reported as pending/failed.

## Candidate isolated worker entry point

The staging-only `registered_fixture_worker` consumes exactly one owner-reviewed registered selector via the existing authenticated private Docs session, global permit and receipt journal. It refuses production worker state, requires separately specified original and clean live route deny sets, and uses only owner-local recipe/profile paths. Existing `production_background_worker` and production dispatch explicitly refuse this action. Preparation is idempotent only for an identical, still-unconsumed local grant. If execution is uncertain before dispatcher terminal commit, hold without replay; after a dispatcher terminal commit, exact receipt reconciliation works without rereading a removed recipe file. Actual isolated Docs delivery and tablet compatibility remain pending. `ProfileRunner` registered recipe invocation does not seal a dynamic executable; it still uses the newer shared descriptor identity code, previously observed to fail on PRoot for direct-artifact tests. Do not weaken those checks; test installed recipe mode separately before activation.
