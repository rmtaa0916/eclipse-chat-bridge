# Staged Apps Script evidence collector

The collector fingerprints a locally trusted isolated source staging tree without
executing or uploading its contents. It skips root .clasp.json without reading
it, rejects unexpected files and symlinks, checks file identity and change
metadata, and performs a second complete scan for drift. The source tree must be
quiescent and controlled by the trusted local caller; this is not a defense
against a hostile process that can modify the entire staging directory.

Project identity must be confirmed independently by the caller. A supplied
identity is not itself evidence of remote identity. The result is compatible
with the V2 preflight comparison schema but is not a live CLASP pull, an
authorization record, or a proof of installation. No watcher binding or
operational activation is introduced.

Run: python3 -B -m unittest test_bridge_installation_evidence
