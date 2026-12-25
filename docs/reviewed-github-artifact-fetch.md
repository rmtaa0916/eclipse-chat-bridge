# Owner-reviewed GitHub workflow artifact fetch (candidate)

No active permissions or deployment. Fixed helper `trusted_rust_github_artifact_fetch` retrieves one exact GitHub Actions ZIP; no extraction, execution, arbitrary URL, shell or overwrite. Syntactically valid owner/repo combinations are not allowlisted. GitHub itself decides whether the existing owner account is entitled to private artifacts; no access escalation, account switching or bypass.

Use the existing TrustedRustArtifact capability with exact helper binary/source SHA, reviewed runtime profile digest and tool alias (e.g. trusted-rust-github-artifact-fetch), root alias and approved cwd. Owner-private config schema version 1 contains gh_executable, gh_executable_sha256, gh_config_dir, expected_login. Config is mode 0600 inside canonical owner-only 0700 parent. It holds no token. Pin existing installed gh and account. Never submit config or credentials as inline script text.

Exact argv bounds:
1. {"kind":"literal","choices":["<owner-approved-config-path>"]}
2. {"kind":"literal","choices":["<exact-config-sha256>"]}
3. {"kind":"git_hub_repository"} (serde snake_case of GitHubRepository; no repo allowlist)
4. {"kind":"integer","min":1,"max":9223372036854775807}
5. {"kind":"sha256"}
6. {"kind":"integer","min":1,"max":67108864}

The helper derives artifact-<id>-<sha>.zip within reviewed cwd; no user destination path. Bytes and exact digest are checked before create-new publication; sync and regular-file identity are checked before success. Interrupted or preexisting files are never overwritten; no automatic extraction/execution.

An anonymous API attempt is followed, only for auth/access/not-found, by internally obtaining the existing owner token from the pinned gh descriptor and verifying exact account through GitHub API. Token never goes to inline scripts/receipts. API requests disable redirects; one validated HTTPS GitHub Actions storage redirect uses a fresh unauthenticated agent with no Authorization header. Further redirects, other hosts, credentials in URLs, incorrect SHA or excess bytes fail closed. New GitHub storage hosts require review of the fixed helper, not per-repository permission changes.

This is a source-only capability candidate leveraging the existing one-use trusted artifact gate. Current script-only scope expansion cannot enroll a new trusted artifact/profile alias implicitly. A separate exact additive owner review with profile/tool enrollment is still required; preserve old grants and history. No live private credential retrieval in candidate tests. Actual device account, PRoot pinned gh launch and artifact delivery remain live checks after enrollment.

## Security boundary: not a same-UID credential sandbox

The one-use dispatch permit is enforced on the Bridge-mediated TrustedRustArtifact route, not by an OS-isolated identity inside this standalone executable. Trusted inline scripts already run under the same device UID with arbitrary filesystem/network access. They may be capable of invoking local tools directly or reading pre-existing account files. A fixed helper under that same UID cannot guarantee that such code cannot invoke it. Do not treat host/path pinning or argv validation as confidentiality against the same UID.

This candidate creates no new login, token, credential copy or broader GitHub account scope. It is a bounded, reviewable route to the existing owner account only; its config contains identity/path/hash metadata, not credential bytes. The same account's existing GitHub authorization is the ultimate private access limit. The owner must independently approve the reviewed helper capability and intended artifact access; do not route credentials or grants through generic inline scripts. If OS-level prevention of direct invocation or credential access by trusted inline scripts is desired, a genuinely separate UID/credential service or enforced filesystem/network sandbox is required before claiming that protection. None is introduced by this candidate.
