//! Pure readiness policy; no device mutation or authentication bypass.
#[derive(Debug, PartialEq, Eq)]
pub enum Requirement { Background, Awake, Authenticated }
#[derive(Debug, PartialEq, Eq)]
pub enum Decision { Proceed, Wake, OwnerUnlockRequired, ObservationUnavailable }
pub fn decide(need: Requirement, awake: Option<bool>, unlocked: Option<bool>) -> Decision {
    if need == Requirement::Background { return Decision::Proceed; }
    match awake {
        None => Decision::ObservationUnavailable,
        Some(false) => Decision::Wake,
        Some(true) if need == Requirement::Awake => Decision::Proceed,
        Some(true) => match unlocked {
            Some(true) => Decision::Proceed,
            Some(false) => Decision::OwnerUnlockRequired,
            None => Decision::ObservationUnavailable,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn background() { assert_eq!(decide(Requirement::Background,None,None),Decision::Proceed); }
    #[test] fn asleep() { assert_eq!(decide(Requirement::Awake,Some(false),None),Decision::Wake); }
    #[test] fn awake() { assert_eq!(decide(Requirement::Awake,Some(true),None),Decision::Proceed); }
    #[test] fn locked() { assert_eq!(decide(Requirement::Authenticated,Some(true),Some(false)),Decision::OwnerUnlockRequired); }
    #[test] fn unlocked() { assert_eq!(decide(Requirement::Authenticated,Some(true),Some(true)),Decision::Proceed); }
    #[test] fn unknown() { assert_eq!(decide(Requirement::Authenticated,Some(true),None),Decision::ObservationUnavailable); }
}
