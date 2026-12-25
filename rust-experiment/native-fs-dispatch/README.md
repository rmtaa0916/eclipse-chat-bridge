# Native Android filesystem adapter (staged)

## Verified foundations

The existing `native-posix` fixture passed native Android ARM64 on the actual
tablet: 9 tests, 0 failures, including positive read/list and atomic
create-only publication. The Android kernel refused creation of a hardlink
(errno 13), so the adapter hardlink rejection branch was not exercised on
Android; the Linux ARM64 fixture exercised that branch. This is tested
behavior, not a formal proof. Root, symlink and parent-traversal refusals
passed on the native platform; PRoot execution remains disallowed.

## Intended shared gate integration

1. The normal transport-specific parser, owner-local approval, exact root
   policy mapping and authenticated provider observation establish the
   existing `BackgroundProof`. No remote request enrolls a root.
2. Existing global gate consumes its **one-use dispatch permit**, reserves the
   exact approval, and records its durable RUNNING row. Only then does the
   authorized issuer sign the exact `wire::SignedGrant`. Do not call this
   signer from ingress, approval, or a speculative preflight.
3. The issuer persists the exact signed envelope and pinned receipt key
   beside the existing durable grant binding before publishing local IPC.
4. The owner-local IPC filename is `request-<SHA256(exact signed JSON bytes)>.json`.
   The existing native Termux supervisor invokes the one-shot
   `native_fs_dispatch <owner-policy> <policy-sha256> <local-receipt-key> --drain-once`.
   No additional daemon, network listener, root privilege or shell action.
5. Native adapter validates issuer Ed25519 signature, exact current local
   policy digest, provider+route, existing bridge root-policy digest, action,
   approved root alias and expiry. Root physical path, device, inode and uid
   are resolved only from the owner-local policy. The native filesystem
   primitive revalidates native directory and file identities.
6. The adapter atomically claims both request and grant in its pinned private
   native journal. After the claim is durable, it executes at most one
   action and persists a domain-separated signed receipt. A crash or unknown
   result is held, never blindly replayed.
7. Native IPC response is `response-<same digest>.json`. Existing issuer
   verifies the signed receipt against the **exact original grant** and
   pinned local receipt public key before existing terminal receipt
   admission/publication. A native uncertain result is a global hold,
   never a successful terminal result.
8. Recovery reads the existing response, or the native adapter republishes a
   durable matching signed journal receipt, even after request expiry.
   Missing receipt after claim is never re-executed.

Outer existing Docs read/list operations can be mapped by the production
issuer to the distinct native operation IDs `native_read` and `native_list`
only after the exact shared approval. `native_create_new` additionally
requires an explicit typed outer request and owner enrollment. Current
registered-only HTTPS/V3 ingress does not accept native filesystem actions
until its explicit policy/protocol generation is upgraded and tested. The
staged native adapter is not by itself a live route.

## Owner setup (not activation)

Build the native package with the existing Android toolchain and exact locked
dependency closure. The `native_fs_enroll` binary requires a local native TTY
and prospective private owner plan JSON specifying schema_version=1,
issuer_public_key, route_digest, bridge_root_policy_digest, expires_at,
roots[] with alias, physical path, providers and operations. The owner
reviews exact native device/inode/uid and the proposed roots, providers,
operations and destination. One matching ENABLE digest creates a new private
destination with `owner-policy.json`, `receipt-key.pkcs8`, `journal/` and
`ipc/`. It prints only the policy hash, public receipt key and IPC path;
no key material is transmitted. It never replaces existing enrollment,
never executes a request, and does not activate production.

## Limits and remaining work

- Native text reads and directory listing use bounded results; create-new
  text only with exact content digest, no overwrite, arbitrary scripts,
  shell, secret files, deletion, raw physical paths from remote requests,
  or general process execution.
- Trusted owner-controlled same-UID filesystem topology is required.
  Descriptor traversal is not a general sandbox against hostile processes
  sharing the same OS UID or moving/mounting the filesystem.
- Owner-local IPC and journal roots are native identity pinned and mode0700;
  private keys/config are mode0600. All target roots must not overlap them.
- The pilot journal stops allowing new execution at 240 files (approximately
  80 requests); signed receipt recovery remains possible. Existing
  publisher authenticated acknowledgement and bounded retention/compaction
  must be integrated before high-volume continuous operation. Do not delete
  claims or receipts merely to make room, or silently recreate a journal.
- Linux ARM64 signed handoff, exact receipt, restart and negative tests
  validate the adapter; actual Android cross-ABI issuer/supervisor IPC,
  shared transport admission, and existing receipt publication must be
  verified on the real device before production enablement.
