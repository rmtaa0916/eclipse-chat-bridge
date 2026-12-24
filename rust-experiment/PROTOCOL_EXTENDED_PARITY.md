# Extended protocol compatibility (inert validation)

Baseline f24ab3a2d5b328e9e692b5da91ac553240ee6b85. New module
src/protocol/extended.rs shares strict V1 framing and request normalization
with src/protocol.rs. The original parse_request and parse_document still reject
run and all context actions. The existing staging worker gate and runner are
unchanged. No new execution or delivery code, credential, live ID or remote
document access.

## Schema coverage
- watch.py execute/run_script: all eight action schemas now recognized by
  parse_extended_request / parse_extended_document. run retains 24,000 UTF-8
  script bytes and integer 1–120 seconds; cwd is lexically scoped. The script
  is neither interpreted nor executed. NUL rejected, ambiguous/extra fields
  refused. The default cwd matches the source.
- context_snapshot.py: ASCII project name 1–64, nonblank goal <=400 Unicode
  characters. Graph/source discovery, FD screening and result-file creation
  not ported.
- gemini_protocol.py exec_context_reader: root/cwd alias; reject conflicting
  scope, unsafe paths, non-string query, bad integer limits. Context paths
  limited to projects root, unlike the Python helper's additional Termux root.
  External context_reader.py implementation is not part of this repository.
  Query <=4096 bytes, max_chars <=32000 and max_results <=1000 are conservative
  experimental caps, not claims of exact external reader parity. Trusted reader
  hash, subprocess and source screening not ported.
- bridge_managed_intake.py _validate: inert V1/V2 owner-manifest shape, 1–8
  objectives, 1–32 unique tasks each, lower-hex SHA256, canonical UUID shape,
  relative task paths, dependency uniqueness/known dependencies/no cycles,
  initial WAITING_APPROVAL only for dependency-free tasks, explicit V2 opt-in.
  Narrower projects-root and sensitive-path rules. No manifest file reading,
  installed SHA binding, ownership/permission checks, immutable planning
  digest, grants, expiry or goal admission. Valid syntax does not grant scope.
- bridge_receipt_recovery.py envelope/matches: inert V1 envelope schema,
  explicit expected document identifier, valid request ID, result shape,
  compact sorted UTF-8 integer/string/boolean/null domain SHA-256 verification,
  16,384-byte bound. Recursive duplicate-key rejection. Float values are
  intentionally unsupported; valid digest does not establish local provenance.
  No journal reading from Docs, append, revision retries, queue row marking,
  receipt recovery eligibility or local saved-result proof.
- bridge_correction_actions.py: pure mapping of four disposition strings to
  non-executing hold labels. No authorization or application: identity,
  enrollment, token/context binding, checkpoint digest, transaction state,
  expiry and correction journal must be ported separately. All other
  choices explicitly unsupported; never recognizes an approval action.

## Tests
Six new tests plus original 13 protocol tests. Synthetic Python stdlib
reference hashes:
- json.dumps(sort_keys=True) of synthetic run request:
  4dc72c5b0e4757dd250c06f36ce173d30ac30db7e6c9b953a06138e734b03655
- compact sorted UTF-8 canonical result with accented synthetic content:
  efdf81ed21d79fc4202d09d0489bae5c394a178028a900178755d38bd072b48e

No live Bridge calls are needed. Full feature parity and authority gates
remain incomplete; do not use this module to switch on a production worker.
