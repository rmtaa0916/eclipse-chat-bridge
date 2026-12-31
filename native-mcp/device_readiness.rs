use std::process::{Command, Stdio};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Power { Awake, Asleep, Unknown }
pub fn parse_power(report: &str) -> Power {
    let mut values = report.lines().filter_map(|l| l.trim().strip_prefix("mWakefulness="));
    let first = values.next();
    if values.next().is_some() { return Power::Unknown; }
    match first {
        Some("Awake") => Power::Awake,
        Some("Asleep" | "Dozing" | "Dreaming") => Power::Asleep,
        _ => Power::Unknown,
    }
}
pub fn probe() -> Power {
    match Command::new("timeout").args(["5","adb","shell","dumpsys power | grep -E '^[[:space:]]*mWakefulness='"])
        .stderr(Stdio::null()).output() {
        Ok(o) if o.status.success() && o.stdout.len() <= 262144 =>
            std::str::from_utf8(&o.stdout).map(parse_power).unwrap_or(Power::Unknown),
        _ => Power::Unknown,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn awake() { assert_eq!(parse_power("  mWakefulness=Awake"), Power::Awake); }
    #[test] fn asleep() { assert_eq!(parse_power("mWakefulness=Dozing"), Power::Asleep); }
    #[test] fn missing() { assert_eq!(parse_power(""), Power::Unknown); }
    #[test] fn ambiguous() { assert_eq!(parse_power("mWakefulness=Awake\nmWakefulness=Asleep"), Power::Unknown); }
}

// Unknown or contradictory observations never authorize screen input.
pub fn parse_keyguard(report: &str) -> Option<bool> {
    let mut values = report.lines().filter_map(|line| {
        let line = line.trim();
        match line {
            "mShowingLockscreen=true" | "mKeyguardShowing=true" => Some(true),
            "mShowingLockscreen=false" | "mKeyguardShowing=false" => Some(false),
            _ => None,
        }
    });
    let first = values.next()?;
    if values.any(|v| v != first) { None } else { Some(first) }
}
#[cfg(test)]
mod keyguard_tests {
    use super::*;
    #[test] fn locked() { assert_eq!(parse_keyguard("mKeyguardShowing=true"), Some(true)); }
    #[test] fn unlocked_observation() { assert_eq!(parse_keyguard("mKeyguardShowing=false"), Some(false)); }
    #[test] fn conflicting() { assert_eq!(parse_keyguard("mKeyguardShowing=true\nmShowingLockscreen=false"), None); }
    #[test] fn unknown() { assert_eq!(parse_keyguard(""), None); }
}

pub fn observe_keyguard() -> Option<bool> {
    let o = Command::new("timeout").args(["8","python3","-c",
        "from bridge_device_lifecycle import AndroidReadiness; print(AndroidReadiness().screen_unlocked())"])
        .current_dir("/root/projects/eclipse-chat-bridge")
        .stderr(Stdio::null()).output().ok()?;
    if !o.status.success() { return None; }
    match std::str::from_utf8(&o.stdout).ok()?.trim() {
        "True" => Some(false), "False" => Some(true), _ => None
    }
}
