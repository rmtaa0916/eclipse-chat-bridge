# Native private-history and tool rehearsal — stage 9

Candidate: `25afd0da7897d5e7fdc3f09dbd04defe3f3a1cec`, 277 all-targets
offline tests passed. An explicitly authorized isolated tablet trial ran
on 24 December 2026 (Manila time). Production Python remained live.
No dependency was reinstalled, upgraded, removed or copied.

## Actual history

- Exact legacy-schema read-only SQLite snapshot and separately read
  historical ID/status/fingerprint projection passed.
- All historical identities in the tested snapshot and its projection
  matched, with zero missing, projection-only, fingerprint or status
  mismatches. The projection did not change during its read.
- Every identity was quarantined in a separate local owner-private
  non-runnable index. No history was executed, no payload/result bodies
  or document identities were selected, and no private history uploaded.
- Source was accessed read-only; the observed production service remained
  responsive. This is a snapshot-specific rehearsal, not a live migration
  or license to replace the production consumer.

## Existing tools

The native reviewed profile launched the existing Python, Git, Node, npm,
CLASP, GitHub CLI, FFmpeg, Blender and ADB executables with fixed version
or metadata-count arguments, isolated private configuration and no
authenticated operations. All nine reported successful version checks.
Python distribution visibility initially differed under isolated HOME;
an explicitly reviewed import directory restored the full existing
distribution count. The native exact grant subsequently rejected replay.

Additional Codex and Antigravity version-only checks passed on the same
installed tablet. The larger Antigravity binary needed a separately
bounded completion of its still-unused exact approved grant after the
initial verification time limit; no uncertain execution was retried.
No authenticated Codex, Antigravity, CLASP or other provider operation is
established by version checks.

## Remaining

Actual private history-index integration with final global admission,
exact installed-source drift reconciliation, all production Docs request
and recovery semantics, actual foreground/device behavior, managed service
and controlled rollback still need verification before replacing Python.
Telegram is excluded from the initial Docs-only scope.

## Expanded tooling check

The same native reviewed profile and fixed one-shot local grants verified
additional installed AI/development tools: Codex, Antigravity (agy),
Gemini CLI, n8n, npx, pip/pip3, common data/document/OCR tools, Chromium
version, build utilities, and the existing Render CLI via its explicit
non-PATH executable. The two project-local Sculta executable copies
matched by hash; one reviewed CLI help invocation passed. In total,
30 named version/help entry-point checks passed, with the existing
interpreter’s full distribution visibility recovered. Graphify was not
found as a standalone executable in the reviewed locations. No live
authenticated operations, 3D asset changes, browser session actions, model
generation or provider traffic were tested by these version/help probes.
