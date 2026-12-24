# Native context staging operations

Base 68747f38e55edec93b03084d42873244f6ad0f48. New
context_actions::execute(&ReadWorkspace, &ExtendedRequest) returns
ContextReport { report, serialized, sha256 }. Only context_snapshot,
context_overview and context_search are accepted. Revalidates the exact
typed request against its payload and fingerprint. No worker wiring,
execution, credential use, network, publication or production workspace reads.

ReadWorkspace must be explicitly provisioned locally. Two crate-private
accessors reuse pinned descriptor opens, NO_SYMLINKS, NO_MAGICLINKS and
BENEATH/NO_XDEV restrictions plus regular-file, link-count, owner, permission
and stable-read checks. Files pass existing content screening plus additional
conservative path/text screening, strict UTF-8 and control character rejection.
Rejected filenames and content are not emitted; only counts. Screening is
not a general secret detector; only approved synthetic fixtures belong here.

Bounded discovery: 64 directories, depth six, 300 listed entries per directory
(existing reader limit), 2,000 candidates, 96 attempts, 40 selected files,
32 KiB per source, 512,000 allocated/read bytes including conservative cost
of rejected reads, 200,000-byte snapshot report. File extensions explicitly
allowlisted; hidden, sensitive, backup/build/archive/dependency directories
excluded. Deterministic score from path/stem lexical hints, research/document
weight, source code, tests, README; sorted before source read. Every excerpt
uses only already-screened bytes. Snapshot contains source hashes, up to eight
routes, 12 matches, three excerpt panes, omissions and conservative partial
state. Search uses literal case-insensitive substring, never regex; overview
and search bound returned count and serialized bytes, fail if mandatory
metadata alone exceeds budget.

Graph approximates only top-level absolute Python import hints where exactly
one screened module matches. No source execution, no relative/multiline,
runtime, nested, JavaScript or AST graph interpretation. Graph explicitly
partial, never used for permission. No claim of exact priority_discovery
Revision 11 score/category/reservation/selection parity, external
context_reader.py AST or security equivalence. Snapshot report returned to
caller, not persisted as result_dir/id.raw; durable receipt/file integration
must preserve O_EXCL/NOFOLLOW semantics and authorization checks separately.

Device requirement syntax now matches legacy bridge_device_lifecycle.requirement:
background default; background/awake/authenticated for run only; explicit
background allowed for other extended requests; unknown values and any non-run
awake/authenticated refused. Enum is inert, source payload and canonical
fingerprint retained, original four-action parser unchanged. No wake, unlock,
credential, ADB or device-aware execution implemented.

Tests: cargo test --locked --lib => 102 passed, including five new context
tests (priority/graph/denial, literal bounded search, overview/scoping,
forged/unsupported execution, fail-closed missing path and too-small response)
and one new device requirement test. All baseline tests passed. Test files only
synthetic and ephemeral. No production changes. Corrections remain the prior
inert disposition mapping; authenticated actor enrollment, grants and durable
correction state transitions not ported in this module.
