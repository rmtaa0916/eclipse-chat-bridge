# V2 operation preflight — review-only stage

The four target comparison contracts are GitHub (repository, pinned commit and
tree), CLASP (project identity and complete file hash map), Render (service,
commit and configuration digest), and dependency installation (environment,
manager, package, version and artifact digest). The module compares separately
obtained snapshots; it does not collect live evidence or establish authority.
A matching snapshot is not proof of a successful installation.

Transient read failures may receive bounded retry advice, respecting Retry-After
where it fits the 60-second local budget. Mutation failures always require
reconciliation, never blind retry. The module is not wired into the running
watcher and does not change V1 controls.

Run the fixture tests with:
python3 -B -m unittest test_bridge_installation_preflight

Remaining: reviewed local snapshot readers, authenticated grant/receipt binding,
actual operation adapters, independent post-operation verification, and approved
runtime activation. Do not treat this module or its tests as a live integration.
