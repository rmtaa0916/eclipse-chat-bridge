# V2 durable resource holds (experimental)

Resource holds and package claims are stored in the same SQLite transaction.
The locally trusted backend must bind canonical resource keys for every target,
including aliases and shared dependencies. All workers must use the same state
database. Holds cover the entire package, persist across restarts and are only
released after final independent verification. Uncertain outcomes, revocation
after progress and incompatible legacy state retain or block claims. There is
deliberately no automatic release or replay after an uncertain write.

The existing sequential worker can revisit WAITING_RESOURCE after its bounded
poll interval. This is not a parallel runtime activation. The earlier DAG planner
remains a review-only tool; explicit DAG dispatch, target namespace validation,
reconciliation and owner-authorized backend integration are still required.
The real CLASP/Render adapters are not implemented by this change. Tests use
synthetic resources and grants, and no operation executes against a real target.
