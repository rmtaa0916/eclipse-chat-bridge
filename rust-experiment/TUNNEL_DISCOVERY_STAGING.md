# Temporary tunnel discovery staging

Quick Tunnel is a temporary random hostname with no production SLA; stable named tunnel is preferred if an existing owner domain can be reused at no added cost. Cloudflare primary docs: https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/ and https://developers.cloudflare.com/tunnel/concepts/. No named tunnel, domain, production route, or additional paid service is created.

The Rust supervisor starts only an explicitly pinned existing cloudflared binary, uses an isolated HOME and literal loopback origin http://127.0.0.1:8767. It controls only its own child, drains bounded log lines without retaining raw logs, does not stop or modify existing Docs Bridge processes, and stops after six attempts or a 30-minute trial. It rechecks a fresh Ed25519 challenge at the local server and public HTTPS origin, rejects redirects and strict-origin confusion, and only then publishes. On loss, it closes its own child and marks the discovery unavailable; retries use bounded backoff. Signed lease TTL 180 seconds with 60-second renewal; each recreated hostname gets a new random epoch and a monotonically increasing durable generation. No output or URL is authorization.

Discovery is signed using a distinct locally generated Ed25519 key; records bind the ingress server public key, exact origin, epoch, generation, issue and expiry. Keys are stored in private owner-only files. A verifier pins both owner discovery and server keys before use, checks signature, rejects unknown host/userinfo/path/query/port/redirects, rollback, same-generation tampering and expired/future-clock records, and persists generation/digest before handing an origin to callers. Unavailable and permanent revoke records have no origin. Revocation is sticky locally, not a transient failure. Independent network authorization and signed ingress request/receipt checks remain mandatory; do not follow a signed URL as an arbitrary authorization grant.

Actual discovery document must be a separate private isolated Google Doc, with exact full body (four lines):
```
ECLIPSE_TUNNEL_DISCOVERY_STAGING_V1
[ECLIPSE DISCOVERY START]
UNPUBLISHED
[ECLIPSE DISCOVERY END]
```
No existing active Docs Bridge document is acceptable. Publisher configuration requires exact two denied production Doc IDs, dedicated Doc ID and existing staging OAuth directory, pinned server key, canonical cloudflared binary path and SHA256, new private owner state directory under an existing 0700 parent. JSON config itself is private 0600. No actual document IDs, keys, tokens or hostnames are in repository. Publication uses Google Docs revision compare-and-swap for only the discovery line, exact signed readback, and a local published generation/digest floor. Refuse rollback/reset, duplicate markup, extra document text, uncertain conflict or public endpoint not holding the pinned ingress key.

CLI: tunnel_discovery_stage init CONFIG (local key only, no cloud start); serve CONFIG (explicit owner review, bounded staging); revoke CONFIG (stop current supervisor first, explicit owner review); verify-init PRIVATE_STATE OWNER_PIN SERVER_PIN (pin trust once); verify PRIVATE_STATE PRIVATE_RECORD_FILE (persist high-water before returning origin, no network action). The current implementation is a staging candidate, not activated or tested against actual tablet Cloudflare+Docs yet. Existing installed tools and locked dependencies reused. The real endpoint integration depends on the isolated HTTPS ingress branch and owner-approved staging config; no production change.
