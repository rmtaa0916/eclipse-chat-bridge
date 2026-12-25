# Reusable owner-reviewed project tool capability adapters (staging)

## Legacy actual behavior

The Python V1 watcher accepted generic bounded shell runs plus scoped file read/list, context snapshots/overview/search and result read/search. Git, CLASP, package tools, project scripts and agent CLIs were invoked inside the generic shell action rather than independently typed. The historical cwd check was not full shell process confinement. Legacy automatic mode is not evidence of scoped destination authorization or exactly-once external execution.

Rust retains the existing profile/tool identity, project root, revocable owner capability policy, exact per-request fingerprint, global one-use permit and receipts. Reusable categories remove repetitive per-command enrollment without exposing arbitrary shell arguments, changing project identities or weakening receipt/unknown-outcome handling.

## This candidate

The pure planning module maps typed operations to fixed tool aliases, arguments, cwd, timeout, effect and mandatory witnesses. It launches nothing and is not an admission authority. Classes include Git metadata/history, fetch, bounded path staging, commit, non-force push to a locally reviewed HTTPS repository/branch; CLASP inspect, explicit whole-project content replacement, version, existing deployment update with exact version content; offline Cargo check/test/build and explicit npm build/test/lint. Local staged tree/source and remote expected states are exact request inputs, not per-command enrollment. Tool profile and destination are owner scope fields; caller cannot supply arbitrary argv, tools, cwd or destinations.

Required witnesses must all be implemented in the shared admission/dispatch path and revalidated immediately before execution. Ordinary Git configuration, safe paths, reviewed existing authentication, explicit local/remote target identity and relevant release gate are needed; no unsafe config/hooks or pathspec magic. Git push uses one exact source/ref, never force/delete/mirror. CLASP 2.x/3.x command dialect must match the reviewed installed version; whole-content push has no atomic compare-and-swap so an observed remote digest is not an atomic guarantee and no automatic force fallback is used. Existing deployment ID and requested version content must match. Source/build dependency checkpoints and project-code trust are checked; Cargo/npm build and test execute actual project code and require isolation, not read-only classification. Native Android/PRoot capability blockers remain; unimplemented check must refuse.

Explicitly not yet implemented: actual production dispatch integration, live Android tool/profile and credential checks, remote preflight/CAS-equivalent reconciliation, new branches/clones/root enrollment, destructive Git or CLASP deletion, arbitrary scripts, agent execution, and full legacy parity. Keep existing services and scopes unchanged until integrated, owner-reviewed and device-tested.

Primary CLI references: [Git push](https://git-scm.com/docs/git-push), [Google CLASP](https://github.com/google/clasp/blob/master/README.md), [npm config ignore-scripts](https://docs.npmjs.com/using-npm/config/).
