# Experimental V1 protocol boundary

Source reference: main commit 73072464087ae3fcb9c99c178a01aa18c643b8bc.
Offline syntax/validation experiment, not a replacement watcher, authorization
grant, or filesystem reader.

## Audited baseline
- watch.py:113–155, 201–269, 374–385: line-anchored V1 frames;
  optional fenced JSON; 32,000 UTF-8 bytes; request IDs 8–64 ASCII; actions
  and watcher fingerprint.
- gemini_protocol.py: Gemini alias request_id -> id; same frame size;
  sensitive basename/directory/glob rules and bounded response formatter.
- result_reader.py:156–245: byte offsets 0–1,048,576, max_bytes 1–1024;
  ASCII literal query exactly 2–64 characters; trusted receipt validation.
- bridge_queue.py: canonical storage JSON differs from watcher's fingerprint
  serialization; durable ID uniqueness enforced in Python queue; this parser
  is not a persistent duplicate ledger.
- latest_response_slot.py:57–130: compact slot result bounding and document
  patch. No document mutation implemented here.

## Supported validation only
read_file, list_files, read_result, find_result. All other actions, including
run, context readers/snapshot, managed objectives, device controls, and unknown
actions, are explicitly refused. No shell, network, filesystem read/write,
authentication, bridge enqueue, credential access or transport is installed.
A future executor must preserve original descriptor-based checks, anti-symlink
and anti-hardlink rules, verified receipt state, type/size limits and scope
authorization. Lexical path preflight is stricter than the original legacy
watcher, not proof a path is safe to open. Absolute/relative paths confined
lexically to the projects root, no expansion, traversal, credentials,
environment and sensitive path components denied. start_line capped at
2,000,001, conservative relative to Python's positive unbounded integer and
2 MB maximum file. Only known scalar fields accepted; booleans/floats refused.

Both protocol parsers canonicalize accepted scalar objects to Python watcher
fingerprint format (sorted keys, ASCII escapes with surrogate pairs,
default spaces). The Gemini alias remains in the JSON exactly like Python.
Fixture SHA-256 values were independently calculated using Python stdlib:
- sample-001 read_file demo/ñ-📁.txt line_count=10:
  9073134ccf7aed2fb439bcebe2e8d4d8265aebaf7bdc018e02876af75c65d595
- sample-002 Gemini request_id alias read_result source-001:
  e70bab61e52410259d1ee79d70ad21553bc993e304e4a86194061d390da65d40

## Deliberate fail-closed differences
Duplicate JSON keys and duplicate request IDs (even same fingerprint) within
the snapshot are refused, as are conflicting aliases, nested/mismatched
markers, unknown fields, invalid partial batches, unsupported actions.
Python regex skips malformed requests; experimental Rust aborts entire batch.
Document capped at 4 MiB and maximum 1024 requests. Requests support CRLF,
plain JSON and exact plain/json fences. Nonstandard fences rejected.
A future durable queue must check cross-document ID and fingerprint reuse
independently. The offline response formatter only frames already-synthetic
payloads, applying conservative byte ceilings (650/32768), and rejects
oversize rather than attempting the Python partial delivery process. It is
not a replacement for Python's dedicated response slot, delivery tokens,
UTF-16 indexing, receipt durability, or response publication logic.

The 13 unit tests cover Python-derived fingerprint fixtures, ID and aliases,
malformed/duplicate frames and JSON, unsupported operations, path preflight,
integer and string bounds, CRLF/fences/order, resource caps and bounded
offline response framing. Cargo dependencies: serde 1, serde_json 1, sha2 0.10.
