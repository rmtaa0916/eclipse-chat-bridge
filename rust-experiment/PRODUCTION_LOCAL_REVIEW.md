# Background-first owner-local review foundation (no execution)

This module is intentionally **not** a live dispatcher, service, or automatic approval layer. It keeps the Stage13 private test registry and Gate unchanged. It prepares one exact background request's local approval in a new private queue, for later integration with an independently reviewed production dispatch and historical duplicate gate. No remote Doc can grant authority; no token, network, command, device, provider, or live production operation exists in this code.

## Local operator flow

- Independently prepare a private existing route file for `LocalReviewRoutes::load_private` (explicit local-only mode; no approval Doc or fake ID is required), and a separate owner-only root policy file (both mode 0600, parent mode 0700, no symlinks or extra hardlinks). Never publish actual local config or request data. Example route file: `{"schema_version":1,"mode":"owner_local_only","chat_doc":"synthetic-chat-doc-placeholder","gemini_doc":"synthetic-gem-doc-placeholder"}`. Example root policy (placeholder local root must actually exist):

```json
{"schema_version":1,"roots":[{"alias":"project-example","path":"/root/projects/project-example","virtual_root":"/root/projects/project-example","profile_digests":[]}]}
```

Roots must be existing canonical directories owned by the operator, not group/world writable, and cannot overlap in physical or virtual scope. A root identity pins canonical path, device, inode, alias, virtual root, and reviewed profile digest list. Profile entries are owner-reviewed lowercase SHA-256 identities; the future execution gate must independently verify actual installed executable/profile identity. No implicit environment/config access, no credential inheritance. Replacing or moving a root causes refusal; changing the root policy or routes requires a separately reviewed new queue (old approval entries do not migrate automatically).

- Prepare an existing exact local owner-only request file. Example for a harmless read (illustrative IDs and timestamps only):

```json
{"schema_version":1,"provider":"chatgpt","doc_id":"synthetic-doc-placeholder","grant_id":"owner-local-grant-001","root_alias":"project-example","profile_digest":null,"issued_at":0,"expires_at":60,"request_json":"{\"id\":\"reviewed-request-001\",\"action\":\"read_file\",\"path\":\"demo.txt\"}"}
```

Use actual locally reviewed provider route and current timestamps, at most 300 seconds TTL. The original strict protocol parser validates raw request JSON, including duplicate field refusal. Supported schemas: bounded background run (up to 60 seconds), read/list/result/find and context actions. File/working paths are limited to the one selected approved root, sensitive segments and symlinks refused, requested path must exist. Result read/find binds exact source ID but the later production gate must verify the source receipt and allowed root independently. No foreground, awake, authenticated or unsupported action. Explicit profile digest only if owner previously allowed it for that root. Local exact shell script review is NOT a sandbox: a future actual runner still needs independently verified runtime confinement/approval, process limits, safe tool policy and historical deduplication.

- Once the user supplies exact private config and requests initialization, run the local CLI commands (placeholders only):

```text
production_owner_review init QUEUE_ROOT ROUTE_FILE ROOT_POLICY_FILE
production_owner_review review QUEUE_ROOT ROUTE_FILE ROOT_POLICY_FILE EXISTING_REQUEST_FILE
```

Queue root must be a new `rust-prod-review-*` directory under an owner-only 0700 parent. The second command requires real local stdin and stdout TTY. It shows exact canonical request JSON (including any script), provider/doc and grant IDs, root path and relative target, profile, expiry and fingerprint. It prompts for `APPROVE <full digest>`; there is no yes flag, stdin piping, remote autoapproval, or alternative non-test constructor of the opaque `OperatorConfirmation`. Use only in the operator's private local terminal. Re-reading file/root after confirmation rejects edit/substitution. The TTY mechanism depends on trusted operator control of device and owner-only files; it is not cryptographic proof of a human identity. Do not run automated PTY or input injection to pretend user approval. A digest binds identity and is not itself consent.

## Integration API

`production_review::RootPolicy::load_private`, `ApprovalQueue::create/open`, `review_file`, `confirm_local_tty`, `approve_local`, `lookup(provider,doc,id)`, `reserve_for_future_dispatch` (irreversible **non-executing** one-use reservation). The opaque `BackgroundProof` includes exact typed request plus doc/grant/expiry/profile/root/relative-target and proof/queue-root digests. It must be combined with a later independent production gate, not treated as dispatch authorization by itself. Queue keeps immutable IDs/grant IDs and random nonce with private durable state; duplicate and expired approvals deny, clock rollback denies. Reservation marks `RESERVED` durably before any eventual action; no reset/retry. No existing durable live queue is read or migrated; capacity is bounded to 512 entries. Pending proof cannot execute a command here.

Production integration requirements still outstanding: independently authenticated local approval policy and identity, actual verified route activation and credentials, review UI comfortable for operator, affirmative cutover permission, exact runtime profile checks and OS-level filesystem/device containment where needed, actual result-source receipt verification, global history duplicate and mixed provider lease fencing, rollback, and sustained native tablet test. This foundation is intentionally not a no-confirmation generic remote command runner.
