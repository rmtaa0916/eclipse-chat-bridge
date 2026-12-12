# Candidate installation review — development stage 1

The experimental menu adds **Help & setup → Candidate installation review (no execution)**. It accepts bounded metadata and returns a review-only SHA-256 digest. No manifests, approval records, request queues, runtime flags, or files are changed. The result cannot be consumed as a grant or an approved engine plan.

The future owner-controlled dispatcher must reconcile the actual installed candidate-write implementation, then independently verify approved target paths, current baseline and candidate bytes, manifest, canonical engine plan digest, checkpoint, bounded test scope and fresh owner decision. The review digest is not the engine plan digest. Do not install this branch onto a running Bridge without the established review and approval process.

Run the isolated unit suite with `python3 -m unittest test_bridge_candidate_review`. The menu's current ordinary request actions remain unchanged.
