# Registered pre-permit timing incident

Actual live observation: local approval and queue admission at 1798160430, lease claim and uncertainty at 1798160436. Dispatcher and profile grants remained APPROVED with no receipt; no start permit, publication receipt or intent existed for the incident. The operation did not start. Its original record is preserved; no replay or status substitution.

The registered dispatcher prepared_at clock previously started before gate admission and remote Docs read. The five-second freshness limit can therefore expire before a fresh observation is received. This is the strongest code-supported explanation for the observed six-second gap, but the exact old error was discarded, so the historical cause is not proven.

This staging change revalidates every registered local grant, binding, root, profile and registry after receiving the authenticated observation, then resets only that local preparation timestamp. The remote observation's own time remains unchanged, and the five-second bound, exact grant expiry, one-use permit and interlock remain mandatory. Ordinary V1 preflight is unchanged.

For explicit preparation/observation expiration errors the gate may commit NOT_EXECUTED_HOLD only with exact live lease and transactionally proven absence of any dispatch permit. No result is fabricated, no replay is allowed, and unrelated requests can continue. Post-permit or non-timing/integrity errors still fail closed with the existing uncertainty hold. Both hold states block a drained-release claim.

Tests simulate elapsed remote latency without sleeping and verify pre-permit refusal, no replay/receipt, unrelated execution, and post-permit refusal cannot be presented as not executed. This does not retroactively mutate the original incident. Existing unresolved hold must be reviewed before a future release.
