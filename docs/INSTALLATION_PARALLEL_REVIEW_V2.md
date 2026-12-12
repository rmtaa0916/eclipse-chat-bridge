# V2 parallel integration review

## Provider evidence
The GitHub normalizer consumes a trusted connector's pinned Git commit response
and verifies repository, commit and tree identity. Render's normalizer consumes
a trusted service response and deployment page and requires exactly one live
deployment in that evidence. A deployment page is not exhaustive proof of all
history. The Render projection deliberately excludes environment values and
does not assert complete configuration or service health. No network caller or
write adapter is registered by these modules.

## Scheduler
The pure scheduler plans small dependency-ready, resource-disjoint batches.
Resource keys must be canonical and locally bound by the trusted backend.
An uncertain target must stay held until independently reconciled. The existing
sequential broker is unchanged. The planner neither acquires durable leases nor
dispatches tasks; cross-process locks and authenticated runtime binding are
required before enabling parallel execution.

## Installed V1 authorization reconciliation
Q102/Q105/Q106/Q108/Q109 observed an installed entry point with owner ID,
receipt ID, local manifest path and operation list; both explicit enablement
and existing environment-level activation are necessary. The delegated module
is absent from this experimental branch. The installed entry point computes a
checkpoint and plan digest and invokes a candidate executor. This is not yet
proof of authentic receipt validation or reusable V2 grants.

The V1 interface is package-shaped while V2 presently advances one step per
tick. Do not reinterpret a package receipt as independent step grants, reuse
unrelated approvals, or change either activation condition. The reviewed
owner-side integration must establish a compatible receipt scope and
independent readback before registration. No operational backend binding,
Telegram decision, or production activation is supplied by this change.

## Tests
python3 -B -m unittest test_bridge_installation_parallel_review
