//! Centralized native screen-dependent operation policy.
//! Background observations never wake the display; unknown operations fail closed.
use std::{env,path::Path,io::Write};
use super::device_runtime::{Android,perform,ResultState};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Requirement { Background, Awake, Authenticated }
pub fn classify(action:&str)->Option<Requirement>{
    match action {
        "appium_status"|"appium_get_session_identity"|"appium_recovery_status"|
        "appium_set_control_mode"|"appium_acquire_control"|"appium_release_control"|
        "appium_recover"|
        "adb_status"|"cdp_stream_status"|"cdp_tab_status" =>Some(Requirement::Background),
        "appium_get_state"|"appium_refresh"|"appium_screenshot"|
        "adb_screenshot"|"adb_screencap"|"native_visual_capture"|
        "native_visual_observe" =>Some(Requirement::Awake),
        "appium_click"|"appium_type"|"appium_clear"|"appium_swipe"|
        "appium_press_back"|"cdp_dom_input"|"cdp_submit"|
        "native_visual_input" =>Some(Requirement::Authenticated),
        _=>None,
    }
}
pub fn cli(args:&[String])->Option<i32>{
    if args.len()!=4 || (args[1]!="--screen-preflight" && args[1]!="--screen-restore"){return None}
    let result=match classify(&args[2]){
        Some(Requirement::Background)=>ResultState::new("READY"),
        None=>ResultState::new("UNKNOWN_SCREEN_OPERATION"),
        Some(need)=>{
            let home=env::var("HOME").unwrap_or_else(|_|"/root".into());
            let root=Path::new(&home).join(".local/state/eclipse-device-lifecycle/rust-operations");
            let lease=Path::new(&home).join(".local/state/eclipse-device-lifecycle/device.lock");
            let device=Android;
            if args[1]=="--screen-restore" {
                perform(&device,&root,&lease,"device_restore",&args[3],"","")
            }else{
                let requirement=if need==Requirement::Authenticated{"authenticated"}else{"awake"};
                perform(&device,&root,&lease,"device_prepare",&args[3],requirement,
                    &format!("screen-operation-v1|{}|{}|{}",args[2],args[3],requirement))
            }
        }
    };
    let stdout=std::io::stdout();
    let mut out=stdout.lock();
    let _=writeln!(out,"{}",result.json());
    Some(if result.error {2}else{0})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn classified(){
        assert_eq!(classify("appium_status"),Some(Requirement::Background));
        assert_eq!(classify("appium_screenshot"),Some(Requirement::Awake));
        assert_eq!(classify("appium_click"),Some(Requirement::Authenticated));
        assert_eq!(classify("native_visual_input"),Some(Requirement::Authenticated));
        assert_eq!(classify("adb_screencap"),Some(Requirement::Awake));
        assert_eq!(classify("cdp_stream_status"),Some(Requirement::Background));
        assert_eq!(classify("cdp_submit"),Some(Requirement::Authenticated));
        assert_eq!(classify("unknown_tool"),None);
    }
    #[test]fn no_shell_on_unknown(){
        assert_eq!(cli(&["bin".into(),"--screen-preflight".into(),
            "unknown_tool".into(),"op-12345678".into()]),Some(2))
    }
}