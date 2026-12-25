# Gemini HTTPS client lane (candidate only)

The existing HTTPS protocol, Ed25519/encrypted transport, provider-authenticated
request parsing, global approval gate and signed receipt chain support both
`chatgpt` and `gemini`. The current activated registered HTTPS transport
enrollment is ChatGPT-only; Gemini's existing Google Docs profile does not
itself grant HTTPS client access. A Gemini web chat without an authorized HTTP
tool cannot sign or transmit this protocol. Do not mistake that client feature
limitation for an endpoint outage.

This branch stages a provider-bound local client for the already-installed
Gemini CLI in Debian/Termux. It does not start a service, invoke a model API,
use paid API access, alter Android permissions, or change production.

## Future owner-approved transport enrollment

1. Build the isolated exact `gemini_https_client_setup` Rust binary with the
   existing toolchain/dependencies. In the Gemini CLI's owner-controlled local
   environment, initialize a new private canonical client directory under an
   existing owner-private parent. The `init ROOT` command creates an independent
   Ed25519 key mode0600 and prints **only** its public key and provider. Re-running
   reads the same identity, not a new key. Never copy the ChatGPT signing key,
   disclose either key, or place this directory in a remotely readable project
   root. This is trusted same-UID owner execution, not a kernel sandbox.
2. The server must have an explicit future owner-reviewed **additive provider
   generation** binding the public Gemini pin and only selected provider-specific
   existing registered selectors or reusable typed capability classes/project
   roots. Existing ChatGPT pins, rules, receipts and retired identity fences
   must remain unchanged. Existing Gemini Docs authorization cannot be silently
   reused as HTTPS scope. Native filesystem capabilities additionally require
   the owner-enrolled native root/action/provider policy and its exact digest.
3. Current generation rebind intentionally rejects new providers/keys and
   current first capability preview intentionally requires an existing provider
   pin. Do not edit setup/policy JSON, weaken this check, create a replacement
   server identity/receipt history, or reuse another provider's key. A future
   dedicated signed additive-provider transition must validate exact existing
   bindings and owner approval, including prior/new transport scope, new
   provider public pin, capability policy, manifest, prior server pin,
   archive-chain retention and expiry. This branch does **not** implement or
   activate that server-side owner transaction. Complete first-generation
   core work independently.
4. From the reviewed owner-local generation, provide Gemini's local client
   directory with the exact public-only setup file and its trusted SHA-256,
   including both distinct provider pins and signed discovery metadata.
   Bind the exact verified existing HTTPS client executable (canonical path
   and SHA-256) with:

   ```
   gemini_https_client_setup bind ROOT OWNER_PUBLIC_SETUP SETUP_SHA256 EXACT_HTTPS_CLIENT CLIENT_SHA256
   ```

   This copies only public setup, verifies Gemini's local key pin differs from
   ChatGPT's pin, initializes the existing discovery trust journal and stores a
   local exact binary binding. No execution occurs. An existing differing
   binding refuses overwrite; replace it only through another owner-reviewed
   scope generation/rebind procedure.

## Gemini CLI integration (local stdio MCP)

Official Gemini CLI MCP configuration:
https://geminicli.com/docs/tools/mcp-server/

After the real enrolled setup is bound, the owner can configure an existing
Gemini CLI profile with e.g. the following **project-local** entry, substituting
the exact verified local binary/client root paths. Do not expose a public
generic command MCP endpoint or change unrelated Gemini CLI configuration.

```json
{
  "mcpServers": {
    "eclipse-gemini-https": {
      "command": "/owner/private/bin/gemini_https_client_setup",
      "args": ["mcp", "/owner/private/gemini-https-client"],
      "timeout": 90000,
      "trust": false,
      "includeTools": [
        "eclipse_https_submit",
        "eclipse_https_status",
        "eclipse_https_ack"
      ]
    }
  }
}
```

- `eclipse_https_submit`: accepts root alias, profile/registry digests and
  exact typed `run_registered` or `run_capability` background JSON with a
  stable auto-ID. It creates an immutable local request record, signs with
  Gemini's independent key, uses existing authenticated encrypted HTTPS and
  exact response verification, and returns a bounded verified receipt. It
  rejects raw `run`, raw `run_rust`, arbitrary command scripts and new
  submission of an ID already recorded.
- `eclipse_https_status`: uses the exact previously recorded logical request
  and same ID; no replacement ID or automatic resubmission.
- `eclipse_https_ack`: explicitly acknowledges a received verified terminal
  result through the existing signed ACK/status carrier. It does not silently
  ACK before the tool consumer receives a verified receipt.

The existing authorized signed discovery record retrieval must place the
current signed record in `ROOT/queue/signed-discovery-record.json` (mode0600).
The existing HTTPS client validates signature, exact discovery pins and
freshness. This client does not copy discovery publisher credentials or set up
another discovery service. Missing/invalid record refuses rather than guessing
an endpoint. The tool server is local stdio, spawned by Gemini CLI on demand,
not a separate daemon; only the existing HTTPS client is permitted and every
invocation rechecks its hash. The owner retains Gemini CLI trust/confirmation
settings; do not suppress them. The local queue is bounded, retaining exact
receipts and reserving recovery capacity rather than silently deleting records.

## Acceptance boundary

Focused synthetic tests validate independent key generation, no overwrite,
provider/pin mismatch refusal, fixed MCP tool list and typed request rejection.
They do not establish real Gemini CLI registration, transport enrollment,
network execution or live signed receipt. After first-generation core
activation and owner-approved provider addition, verify one harmless authorized
Gemini HTTPS registered tool action, exact signed receipt with Gemini route,
same-ID status and explicit ACK; then test selected reusable typed capabilities
and reject ChatGPT key/route cross-use. Compare equivalent workloads only.
