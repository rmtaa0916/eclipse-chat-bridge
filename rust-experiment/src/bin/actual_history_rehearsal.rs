use eclipse_bridge_rust_experiment::actual_history;
use std::{env,path::Path};
fn main(){
let a:Vec<_>=env::args_os().skip(1).collect();
if !(a.len()==2||(a.len()==4&&a[2]=="--projection")){eprintln!("usage: actual_history_rehearsal SOURCE_DB NEW_PRIVATE_ROOT [--projection SOURCE_JSON]");std::process::exit(2)}
let projection=(a.len()==4).then(||Path::new(&a[3]));
match actual_history::rehearse(Path::new(&a[0]),Path::new(&a[1]),projection){
Ok(s)=>match serde_json::to_string_pretty(&s){Ok(v)=>println!("{v}"),Err(_)=>{eprintln!("REHEARSAL_REPORT_FAILED");std::process::exit(1)}},
Err(e)=>{eprintln!("{}",e.code());std::process::exit(1)}
}}
