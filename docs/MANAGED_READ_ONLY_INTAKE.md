# Managed Phase 5 read-only intake (staging candidate)

The managed watcher requires both ECLIPSE_AGENTIC_RUNTIME=1 and a local operator-configured ECLIPSE_AGENTIC_MANIFEST pointing at an absolute owner-only regular JSON file (mode 0600). Do not enable production merely to test this candidate. No remote request or task payload can authorize a root.

Example manifest (placeholder hash; replace with an independently verified SHA-256):

```json
{"schema_version":1,"objectives":[{"id":"fixture-check","title":"Verify fixture","root":"/absolute/approved/project","tasks":[{"id":"hash","path":"fixture.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}]}
```

Only exact file-hash tasks are authorized. Use a new objective ID for a changed plan. Existing objective IDs, changed plans, and unexpected task rows cannot obtain scope from this file. The manifest is a local operator trust boundary, not a sandbox for local processes with the same account privileges. The watcher checks the approved task payload again at dispatch. General command execution and live originating-session authorization remain separate release blockers. Do not add credentials or private project data to GitHub.
