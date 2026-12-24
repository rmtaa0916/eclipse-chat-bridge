# Production route and owner-only approval preflight (offline foundation)

This module does not open or mutate a live Google Doc, enable a production
transport, send credentials, dispatch commands, or change main. It admits
configuration for exactly one locally specified current ChatGPT V1 Doc and
one current Gemini V1 Doc, plus a distinct private approval Doc. Historical
IDs are not routing evidence. All identifiers are runtime inputs, not source.
The route digest binds provider labels, all three Docs, and an independently
configured owner permission ID. Additional active routes require explicit
review and a new implementation; they cannot be inferred.

A canonical owner-private directory (0700) can hold a single-link regular
JSON file (0600), schema version 1: keys version, chat_doc, gemini_doc,
approval_doc, owner_permission_id. No create/write function is exposed.
Parsing a file is not authorization.

Drive adapter contract is read-only metadata scope
https://www.googleapis.com/auth/drive.metadata.readonly. A future native
adapter must use fixed Google Drive v3 endpoints and bounded timeouts/response
sizes: about.get requesting user(permissionId); files.get requesting
id,mimeType,trashed,driveId,owners(permissionId),version,capabilities(canShare);
permissions.list requesting nextPageToken and
permissions(id,type,role,deleted,pendingOwner,expirationTime,permissionDetails(inherited)),
following all pages using returned opaque page tokens and no arbitrary URLs.
The reader must distinguish missing/invalid fields from known values; omission
of driveId means personal My Drive, and omitted permissionDetails is expected
on My Drive, while reported inheritance must explicitly be false. Require
the authenticated user and file's single owner to match the locally approved
permission ID. Only one owner-only user permission is allowed, no other
access, pending ownership transfer, inherited, domain, anyone, group,
expiry or shared drive. Missing lists, repeated page token, unknown roles,
unbounded pages, changing file metadata and wrong identity fail closed.
Scope/Drive API authorization has not been tested against real services.

The ACL proof is opaque, locally time-bounded to 60 seconds and exact route
identity; it does not prove the approval text or author of a Docs revision.
The caller must obtain and independently bind exact Docs snapshot/revision,
challenge nonce, locally reviewed approval/request digest, history migration
proof and a separately local operator-authorized cutover permit. Recheck
ACL immediately before consuming a reviewed nonce. API ACL checks cannot
atomically prove ACL and Docs text at the same instant, so hold on any
disagreement, expiry or revision change; never use this proof to bypass a
test marker or to enable a generic live mutation route. This module exposes
no execution or mutation interfaces.

Only synthetic adapter mocks are included. Native metadata transport and
production permit wiring remain intentionally absent pending review.
