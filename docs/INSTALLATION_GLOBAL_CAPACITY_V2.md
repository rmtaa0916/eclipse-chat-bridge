# Global V2 execution capacity

The durable broker admits at most two RUNNING package steps in the same
SQLite state database. The count and claim occur in one BEGIN IMMEDIATE
transaction, regardless of the number of local coordinator/worker instances.
A package waiting for capacity receives a bounded backoff. Capacity does not
replace package-wide resource holds or grant and dependency checks.

An interrupted RUNNING row consumes capacity until the trusted recovery
procedure confirms the old worker has stopped. A reconciled uncertain package
retains its resource holds. There is no time-based eviction or auto-replay.
The bound does not cover other databases, V1 execution, external provider
jobs, or unaffiliated processes. Runtime registration is still pending.

The canonical owner directive remains controlling. The documented candidate
installation entry point is unavailable; report that limitation rather than
reuse other approvals or change the existing guard. No CLASP/Render mutation,
activation, or H11 installation is authorized or performed by this change.
