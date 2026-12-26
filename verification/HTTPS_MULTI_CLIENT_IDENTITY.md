# HTTPS multi-client identity experimental design

Base: dc3b80d807588aed57e67353aa39f4ed84ad3661 (V3 script-scope carrier client candidate; deployed version still requires owner-local verification).

This isolated model is not linked into the live Bridge. It validates additive enrollment as an exact transition: original identities and grants remain unchanged; a new independent public pin receives only an explicit subset of already authorized exact selectors. The owner, not an existing client, must authorize the transition. The eight-client limit is provisional. No production execution, key registration, endpoint changes, or rollout are implied.

## Integration gates

1. Replace provider-only lookup in https_ingress.rs (parity anchor, parity client pin, authenticate_parity and retained status) with a consistent identity selected by the authenticated public pin. Preserve existing v2 clients with exact legacy pin binding. Never try alternate identities after authentication fails.
2. Bind explicit key identity into a versioned ClientHello, authenticated session transcript, signed inner request, and encrypted session state. Enforce handshake/inner identity equality before authorization. Update https_ingress_crypto.rs, HTTPS client, and encrypted carrier. No key material crosses GitHub.
3. Require a separate owner-local reviewed additive transition, proof of possession of the new private key, explicit exact-scope subset, signed manifest and server-pin continuity. Recheck generation before committing atomically; no auto-enrollment, no silent replacement, no root/registry/standing approval expansion.
4. Bind request journals, nonce/replay barriers, status, ACK, archive lookup, idempotency and revocation to the same authenticated identity. Retain existing receipt identity and reconcile in-flight legacy IDs without replay. Unchanged prior identity must retain access and authority. New identity cannot read or acknowledge another identity's receipts.
5. Test old/new clients concurrently, ambiguous identity, cross-key signature, replay, revoked key, expiry, dual-write interruption, rollback, nonmatching scope, retained receipts, and route isolation. Build both x86 and ARM64; owner reviews an exact candidate; actual tablet smoke test and signed HTTPS blender version receipt required before production release.

The independent model tests structural policy only, not production cryptography, persistence, or network integration. No changes to current Bridge, Coldwatch or other applications.

## Durable ownership fence checkpoint

The production proposal table and worker already use globally unique request IDs. The candidate preserves that namespace: a second client with the same ID (even matching fingerprint) must receive a conflict, not a second execution. The separate SQLite module is compiled as part of the experimental crate; tests exercise transactional binding, rollback, exact terminal receipt and ACK, and competing connections. It has no active ingress call sites. Integrate only after the existing global admission gate, proposal persistence and retained/archive paths can atomically establish prior ownership. Legacy ID migration must verify the original signed envelope and historical enrolled pin; absence of evidence is not a fresh ID. The 4096-binding bound is provisional and deliberately refuses new records instead of evicting idempotency history. No production migration is enabled yet.
