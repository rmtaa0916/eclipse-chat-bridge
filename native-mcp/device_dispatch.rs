use std::{io::Write,net::TcpStream,process::{Command,Stdio}};
use super::device_policy::{decide,Decision,Requirement};
use super::device_readiness::{observe_keyguard,probe,Power};

pub fn enabled()->bool {
    std::env::var("ECLIPSE_DEVICE_READINESS_ENABLED").as_deref()==Ok("1")
}
pub fn is_tool(name:&str)->bool {
    matches!(name,"\"device_status\""|"\"device_wake\""|"\"device_prepare\""|"\"device_restore\"")
}
pub fn extend_list(original:&str)->String {
    if !enabled(){return original.to_owned()}
    let tools=[
        r#"{"name":"device_status","description":"Read device power, owner keyguard, and readiness state","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}"#,
        r#"{"name":"device_wake","description":"Idempotent conditional wake, owner-authenticated route","inputSchema":{"type":"object","properties":{"operation_id":{"type":"string"}},"required":["operation_id"],"additionalProperties":false}}"#,
        r#"{"name":"device_prepare","description":"Idempotent authorized screen readiness, no credential entry","inputSchema":{"type":"object","properties":{"operation_id":{"type":"string"},"requirement":{"type":"string","enum":["awake","authenticated"]}},"required":["operation_id","requirement"],"additionalProperties":false}}"#,
        r#"{"name":"device_restore","description":"Restore only a verified owned wake if user has not intervened","inputSchema":{"type":"object","properties":{"operation_id":{"type":"string"}},"required":["operation_id"],"additionalProperties":false}}"#,
    ];
    match original.strip_suffix("]}"){
        Some(prefix)=>format!("{},{}]}}",prefix,tools.join(",")),
        None=>original.to_owned()
    }
}
fn json_error(socket:&mut TcpStream,rid:&str,state:&str){
    super::reply(socket,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"{}"}}],"isError":true}}}}"#,rid,state))
}
pub fn dispatch(mut socket:TcpStream,rid:String,request:String){
    if request.len()>8192 {
        json_error(&mut socket,&rid,"REQUEST_TOO_LARGE");return
    }
    // Read-only policy gating is consistent with the existing lifecycle adapter.
    let power=probe();
    let awake=match power{Power::Awake=>Some(true),Power::Asleep=>Some(false),Power::Unknown=>None};
    let unlocked=observe_keyguard().map(|locked|!locked);
    let decision=decide(Requirement::Awake,awake,unlocked);
    if decision==Decision::ObservationUnavailable {
        json_error(&mut socket,&rid,"READINESS_UNAVAILABLE");return
    }
    let script=match std::env::var("ECLIPSE_DEVICE_ACTIONS_SCRIPT"){
        Ok(path) if path.starts_with("/root/projects/") && path.ends_with("/native-mcp/device_actions.py")
            =>path,
        _=>{json_error(&mut socket,&rid,"OWNER_APPROVED_ADAPTER_PATH_REQUIRED");return}
    };
    let mut child=match Command::new("timeout")
        .args(["25","python3",script.as_str()])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn(){
        Ok(c)=>c,Err(_)=>{json_error(&mut socket,&rid,"ADAPTER_UNAVAILABLE");return}
    };
    if let Some(mut stdin)=child.stdin.take(){
        if stdin.write_all(request.as_bytes()).is_err(){
            let _=child.kill();let _=child.wait();
            json_error(&mut socket,&rid,"ADAPTER_INPUT_FAILED");return
        }
    }
    match child.wait_with_output(){
        Ok(out) if out.status.success() && out.stdout.len()<=16384=>{
            if let Ok(value)=std::str::from_utf8(&out.stdout){
                let result=value.trim();
                if result.starts_with("{\"content\":") && result.ends_with('}'){
                    super::reply(&mut socket,"200 OK",
                        &format!(r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,rid,result));return
                }
            }
            json_error(&mut socket,&rid,"INVALID_ADAPTER_RESULT")
        }
        _=>json_error(&mut socket,&rid,"ADAPTER_TIMEOUT_OR_FAILURE")
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn names(){
        for name in ["\"device_status\"","\"device_wake\"","\"device_prepare\"","\"device_restore\""] {assert!(is_tool(name));}
        assert!(!is_tool("\"device_fake\""));
    }
    #[test] fn list(){
        std::env::set_var("ECLIPSE_DEVICE_READINESS_ENABLED","1");
        let r=extend_list(r#"{"tools":[{"name":"existing"}]}"#);
        for name in ["device_status","device_wake","device_prepare","device_restore"] { assert!(r.contains(name));}
        assert!(r.contains("\"existing\""));
        std::env::remove_var("ECLIPSE_DEVICE_READINESS_ENABLED");
    }
}
