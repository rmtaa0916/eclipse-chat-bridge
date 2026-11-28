# Reconciled source release, 2026-11-29

The control center, independent diagnostic panel, durable FIFO queue, receipt recovery and supervised lifecycle are published together from the reviewed release checkout. The native and Debian menu entries retain managed ownership checks and defer restart/stop while work is active.

Validation on the Android/PRoot host: 256 paired BRIDGE tests passed. Standalone BRIDGE: 254 passed, 2 companion-engine integration checks skipped; both passed in the paired run. Public CI runs standalone on Python 3.11 and 3.13. Tests mock provider/device operations; this publication does not run a new authentication cycle or change local credentials, authentication enablement, approvals or service privileges.

The source scan found no credential patterns or Python syntax errors in the release diff. Local deployment manifests, runtime state, browser profiles, credentials, rollback packages and test logs are excluded from publication. The control-center and diagnostic-lane production acceptance evidence remains in the operator's deployment record. Git publication does not reinstall the running service.
