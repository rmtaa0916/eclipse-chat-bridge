use std::net::TcpStream;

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
    let (name,id,requirement)=match super::device_runtime::decode_request(&request){
        Some(v)=>v,
        None=>{json_error(&mut socket,&rid,"INVALID_ARGUMENTS");return}
    };
    let home=std::env::var("HOME").unwrap_or_else(|_|"/root".to_owned());
    let root=std::path::Path::new(&home).join(".local/state/eclipse-device-lifecycle/rust-operations");
    let lease=std::path::Path::new(&home).join(".local/state/eclipse-device-lifecycle/device.lock");
    let result=super::device_runtime::perform(&super::device_runtime::Android,
        &root,&lease,&name,&id,&requirement,&request);
    let payload=format!(r#"{{"content":[{{"type":"text","text":{}}}],"isError":{}}}"#,
        super::json_string(&result.json()),result.error);
    super::reply(&mut socket,"200 OK",&format!(r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,rid,payload));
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
