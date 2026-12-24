//! Verus-only abstract specification for the production GlobalGate.
//! Mapped to global_admission.rs @ db74b26: 379-400 (single claim,
//! exact owner/token), 419-433 (one durable permit), 521-525 (expiry
//! goes to UNCERTAIN_HOLD, never replay). Uses mathematical integers.
//! A proof establishes only these abstract transition contracts. It assumes
//! atomic state transitions and correct exact identity, token and grant checks.
//! No equivalence proof to SQLite, no verification of I/O or external effects.
//! Run with an installed Verus release:
//!   verus verification/lease_permit_verus.rs
use vstd::prelude::*;
verus! {
    spec fn allowed(starts: int, running: bool, live_lease: bool,
                    live_grant: bool, exact_owner_and_token: bool) -> bool {
        starts == 0 && running && live_lease && live_grant && exact_owner_and_token
    }
    spec fn next_starts(starts: int, running: bool, live_lease: bool,
                        live_grant: bool, exact_owner_and_token: bool) -> int {
        if allowed(starts, running, live_lease, live_grant, exact_owner_and_token) {
            starts + 1
        } else { starts }
    }
    proof fn permit_preserves_bound(starts: int, running: bool,
                        live_lease: bool, live_grant: bool, exact: bool)
        requires 0 <= starts <= 1
        ensures
            0 <= next_starts(starts, running, live_lease, live_grant, exact) <= 1,
            starts <= next_starts(starts, running, live_lease, live_grant, exact),
            next_starts(starts, running, live_lease, live_grant, exact) > starts
                ==> running && live_lease && live_grant && exact,
            !exact ==> next_starts(starts, running, live_lease, live_grant, exact) == starts,
            starts == 1 ==> next_starts(starts, running, live_lease, live_grant, exact) == 1,
    {}
    proof fn copied_lease_cannot_consume_twice(first_exact: bool, second_exact: bool)
        ensures
            next_starts(next_starts(0, true, true, true, first_exact),
                true, true, true, second_exact) <= 1,
            first_exact ==> next_starts(next_starts(0, true, true, true, first_exact),
                true, true, true, second_exact) == 1,
    {}
    // State encoding: 0=queued, 1=running, 2=uncertain hold, 3=terminal.
    // Only running plus expired lease enters uncertainty.
    spec fn recover(phase: int, lease_live: bool) -> int {
        if phase == 1 && !lease_live { 2 } else { phase }
    }
    proof fn recovery_never_requeues(phase: int, lease_live: bool)
        requires 0 <= phase <= 3
        ensures
            0 <= recover(phase, lease_live) <= 3,
            phase != 0 ==> recover(phase, lease_live) != 0,
            phase == 1 && !lease_live ==> recover(phase, lease_live) == 2,
            phase == 2 ==> recover(phase, lease_live) == 2,
            phase == 3 ==> recover(phase, lease_live) == 3,
    {}
}
fn main() {}
