//! Fixed, locally authorized installed-tool version/count rehearsal. No arbitrary
//! argv, discovery, installation, authentication, ADB device queries or Docs.
use crate::runtime_profile::{ProfileRunner,ReviewedPath,ReviewedTool,RuntimeProfile,Stop,ToolReceipt,ToolRequest,unix_now};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},fs,path::{Path,PathBuf},
    os::unix::fs::{DirBuilderExt,MetadataExt,PermissionsExt}};
const DOC:&str="local-existing-runtime-smoke-v1";
const TOOLS:[&str;9]=["python3","git","node","npm","clasp","gh","ffmpeg","blender","adb"];
const PY_COUNT:&str="import importlib.metadata as m; print(sum(1 for _ in m.distributions()))";
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathReview{pub path:PathBuf,pub canonical:PathBuf}
impl PathReview{fn reviewed(&self)->ReviewedPath{ReviewedPath{path:self.path.clone(),canonical:self.canonical.clone()}}}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolReview{pub name:String,pub path:PathBuf,pub canonical:PathBuf}
impl ToolReview{fn reviewed(&self)->ReviewedTool{ReviewedTool{alias:self.name.clone(),executable:ReviewedPath{path:self.path.clone(),canonical:self.canonical.clone()}}}}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmokeManifest{
    pub version:u32,pub path_dirs:Vec<PathReview>,pub tools:Vec<ToolReview>,
    #[serde(default)]pub clasp_node_fallback:bool,
}
#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
pub struct ToolResult{
    pub status:&'static str,
    #[serde(skip_serializing_if="Option::is_none")]pub version:Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]pub reason:Option<&'static str>,
    #[serde(skip_serializing_if="Option::is_none")]pub mode:Option<&'static str>,
}
#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
pub struct CountResult{
    pub status:&'static str,
    pub context:&'static str,
    #[serde(skip_serializing_if="Option::is_none")]pub count:Option<u64>,
    #[serde(skip_serializing_if="Option::is_none")]pub reason:Option<&'static str>,
}
#[derive(Clone,Debug,Serialize)]
pub struct SmokeReport{
    pub tools:BTreeMap<String,ToolResult>,pub python_distributions:CountResult,
    pub passed:usize,pub blocked:usize,
}
fn block(reason:&'static str)->ToolResult{ToolResult{status:"BLOCK",version:None,reason:Some(reason),mode:None}}
fn count_block(reason:&'static str)->CountResult{CountResult{status:"BLOCK",context:"approved_interpreter_isolated_home",count:None,reason:Some(reason)}}
fn pass(version:String,mode:&'static str)->ToolResult{ToolResult{status:"PASS",version:Some(version),reason:None,mode:Some(mode)}}
fn version_args(name:&str)->Option<Vec<String>>{
    let arg=match name{
        "python3"|"git"|"node"|"npm"|"clasp"|"gh"|"blender"=>"--version",
        "ffmpeg"=>"-version","adb"=>"version",_=>return None,
    };
    Some(vec![arg.into()])
}
fn approved_request(runner:&mut ProfileRunner,name:&str,probe:&str,argv:Vec<String>,timeout:u64,auxiliary:Option<&str>)->Result<ToolReceipt,&'static str>{
    let selector=ToolRequest{id:format!("runtime-smoke-{name}-{probe}"),profile_digest:runner.profile_digest().into(),
        tool:name.to_owned(),args:argv,cwd:".".into(),timeout_seconds:timeout};
    let now=unix_now().map_err(|_|"clock_unavailable")?;
    runner.approve_local(&format!("grant-smoke-{name}-{probe}"),&selector,now+300)
        .map_err(|_|"exact_grant_refused")?;
    if let Some(alias)=auxiliary{
        // Rehash exact auxiliary wrapper AFTER approval, immediately before
        // selecting its independently reviewed Node invocation.
        runner.verify_reviewed_tool_hash(alias).map_err(|_|"wrapper_identity_changed")?;
    }
    runner.execute(DOC,&selector).map_err(|_|"execution_refused")
}
fn receipt_ok(r:&ToolReceipt)->bool{
    r.stop==Stop::Completed&&r.exit_code==Some(0)&&!r.redacted&&!r.truncated&&!r.cleanup_incomplete
}
fn safe_version(token:&str)->Option<String>{
    if token.is_empty()||token.len()>72||!token.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'+')){return None}
    let no_v=token.strip_prefix('v').unwrap_or(token);
    let base=no_v.split(['-','+']).next()?;
    let pieces=base.split('.').collect::<Vec<_>>();
    if pieces.len()<2||pieces.len()>6||pieces.iter().any(|p|p.is_empty()||p.len()>8||!p.bytes().all(|b|b.is_ascii_digit())){return None}
    let lower=token.to_ascii_lowercase();
    if ["secret","token","password","credential","bearer","ghp","githubpat"].iter().any(|m|lower.contains(m)){return None}
    Some(token.to_owned())
}
fn parse_version(name:&str,r:&ToolReceipt)->Option<String>{
    if !receipt_ok(r){return None}
    let prefix=match name{
        "python3"=>"Python ","git"=>"git version ","gh"=>"gh version ","ffmpeg"=>"ffmpeg version ",
        "blender"=>"Blender ","adb"=>"Android Debug Bridge version ",
        "node"|"npm"|"clasp"=>"",_=>return None
    };
    let lines=r.stdout.lines().chain(r.stderr.lines()).filter_map(|l|{
        let line=l.trim();
        if prefix.is_empty(){if line.split_whitespace().count()!=1{return None}safe_version(line)}
        else{safe_version(line.strip_prefix(prefix)?.split_whitespace().next()?)}
    }).collect::<Vec<_>>();
    if lines.len()==1{Some(lines[0].clone())}else{None}
}
fn parse_count(r:&ToolReceipt)->Option<u64>{
    if !receipt_ok(r)||!r.stderr.trim().is_empty(){return None}
    let s=r.stdout.trim();if s.is_empty()||s.len()>7||!s.bytes().all(|b|b.is_ascii_digit()){return None}
    let n=s.parse::<u64>().ok()?;(n<=1_000_000).then_some(n)
}
fn smoke_one(root:&Path,manifest:&SmokeManifest,paths:&[ReviewedPath],name:&str)->(ToolResult,Option<CountResult>){
    let blocked=|reason|(block(reason),(name=="python3").then(||count_block(reason)));
    let Some(tool)=manifest.tools.iter().find(|t|t.name==name)else{return blocked("not_reviewed")};
    let mut tools=vec![tool.reviewed()];
    if name=="clasp"&&manifest.clasp_node_fallback{
        if let Some(node)=manifest.tools.iter().find(|t|t.name=="node"){tools.push(node.reviewed());}
    }
    let profile=match RuntimeProfile::review_local(&format!("profile-smoke-{name}"),paths,&[],None,&tools){
        Ok(p)=>p,Err(_)=>return blocked("profile_refused")
    };
    // Fresh private HOME and XDG_CONFIG_HOME for version-only probes; tools
    // that discover config via HOME never inherit the user's real config path.
    let home=root.join(format!("isolated-home-{name}"));
    let config=root.join(format!("isolated-config-{name}"));
    if fs::DirBuilder::new().mode(0o700).create(&home).is_err()||
        fs::DirBuilder::new().mode(0o700).create(&config).is_err(){return blocked("isolated_home_refused")}
    let profile=match profile.with_isolated_home(&home,&config){
        Ok(p)=>p,Err(_)=>return blocked("isolated_home_refused")
    };
    let mut runner=match ProfileRunner::create(&root.join(format!("rust-runtime-{name}")),DOC,profile){
        Ok(r)=>r,Err(_)=>return blocked("staging_state_refused")
    };
    let direct=approved_request(&mut runner,name,"version",version_args(name).expect("fixed tool"),10,None);
    let mut result=match &direct{
        Ok(r)=>match parse_version(name,r){Some(v)=>pass(v,"direct"),None=>block(if r.redacted{"output_redacted"}else{"version_unverified"})},
        Err(reason)=>block(reason),
    };
    // Explicit, fixed Node version fallback only for a reviewed executable JS
    // wrapper whose hash is part of this same profile. No arbitrary argv.
    if name=="clasp"&&result.status=="BLOCK"&&manifest.clasp_node_fallback
        &&manifest.tools.iter().any(|t|t.name=="node")
        &&tool.canonical.extension().and_then(|x|x.to_str())==Some("js")
        &&direct.as_ref().is_ok_and(|r|!r.redacted)
    {
        if let Some(script)=tool.canonical.to_str(){
            if let Ok(r)=approved_request(&mut runner,"node","clasp-version",vec![script.into(),"--version".into()],10,Some("clasp")){
                if let Some(v)=parse_version("clasp",&r){result=pass(v,"reviewed-node-wrapper")}
            }
        }
    }
    let count=if name=="python3"{
        Some(match approved_request(&mut runner,"python3","distribution-count",vec!["-c".into(),PY_COUNT.into()],15,None){
            Ok(r)=>match parse_count(&r){Some(count)=>CountResult{status:"PASS",context:"approved_interpreter_isolated_home",count:Some(count),reason:None},None=>count_block("count_unverified")},
            Err(reason)=>count_block(reason)
        })
    }else{None};
    (result,count)
}
/// Fresh locally authorized root, fixed known tool names, no remote input.
pub fn run(root:&Path,manifest:&SmokeManifest)->Result<SmokeReport,&'static str>{
    if manifest.version!=1||manifest.path_dirs.is_empty()||manifest.path_dirs.len()>32||manifest.tools.len()>TOOLS.len(){return Err("invalid_manifest")}
    let mut seen=BTreeSet::new();
    if manifest.tools.iter().any(|t|!TOOLS.contains(&t.name.as_str())||!seen.insert(t.name.as_str())){return Err("invalid_tool_manifest")}
    if !root.is_absolute()||!root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("rust-runtime-smoke-"))
        ||root.parent().and_then(|p|p.canonicalize().ok()).as_deref()!=root.parent(){return Err("unsafe_stage")}
    fs::DirBuilder::new().mode(0o700).create(root).map_err(|_|"stage_must_be_fresh")?;
    let md=fs::symlink_metadata(root).map_err(|_|"unsafe_stage")?;
    if !md.is_dir()||md.uid()!=unsafe{libc::geteuid()}||md.permissions().mode()&0o777!=0o700{return Err("unsafe_stage")}
    let paths=manifest.path_dirs.iter().map(PathReview::reviewed).collect::<Vec<_>>();
    let mut tools=BTreeMap::new();let mut python_distributions=count_block("not_reviewed");
    for name in TOOLS{
        let (result,count)=smoke_one(root,manifest,&paths,name);
        if let Some(value)=count{python_distributions=value;}
        tools.insert(name.to_owned(),result);
    }
    let passed=tools.values().filter(|r|r.status=="PASS").count();
    Ok(SmokeReport{blocked:TOOLS.len()-passed,passed,tools,python_distributions})
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static NEXT:AtomicUsize=AtomicUsize::new(0);
    struct Temp(PathBuf);
    impl Temp{
        fn new()->Self{
            let n=NEXT.fetch_add(1,Ordering::Relaxed);
            let root=std::env::temp_dir().canonicalize().unwrap().join(format!("rust-tool-smoke-{}-{n}",std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            fs::DirBuilder::new().mode(0o700).create(root.join("bin")).unwrap();Self(root)
        }
        fn tool(&self,name:&str,filename:&str,body:&str)->ToolReview{
            let path=self.0.join("bin").join(filename);
            fs::write(&path,format!("#!/bin/sh\n[ -n \"$HOME\" ] && [ -n \"$XDG_CONFIG_HOME\" ] && [ \"$HOME\" != \"$XDG_CONFIG_HOME\" ] && [ -d \"$HOME\" ] && [ -d \"$XDG_CONFIG_HOME\" ] || exit 11\n{body}\n")).unwrap();
            fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
            ToolReview{name:name.into(),path:path.clone(),canonical:path.canonicalize().unwrap()}
        }
        fn manifest(&self,tools:Vec<ToolReview>,fallback:bool)->SmokeManifest{
            let path=self.0.join("bin");
            SmokeManifest{version:1,path_dirs:vec![PathReview{path:path.clone(),canonical:path}],tools,clasp_node_fallback:fallback}
        }
        fn stage(&self)->PathBuf{self.0.join("rust-runtime-smoke-trial")}
    }
    impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    #[test]
    fn exact_safe_version_probes_and_python_count_aggregate_only(){
        let tmp=Temp::new();
        let tools=vec![
            tmp.tool("python3","python3","if [ \"$1\" = --version ] && [ \"$#\" = 1 ]; then printf 'Python 3.11.8\\n'; elif [ \"$1\" = -c ] && [ \"$2\" = 'import importlib.metadata as m; print(sum(1 for _ in m.distributions()))' ] && [ \"$#\" = 2 ]; then printf '332\\n'; else exit 10; fi"),
            tmp.tool("git","git","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf 'git version 2.45.1\\n'"),
            tmp.tool("node","node","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf 'v20.10.0\\n'"),
            tmp.tool("npm","npm","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf '10.2.3\\n'"),
            tmp.tool("clasp","clasp","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf '3.4.1\\n'"),
            tmp.tool("gh","gh","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf 'gh version 2.50.1 (2026-01-01)\\n'"),
            tmp.tool("ffmpeg","ffmpeg","[ \"$#\" = 1 ] && [ \"$1\" = -version ] || exit 10; printf 'ffmpeg version 7.1.2 Copyright\\nconfiguration: /synthetic/private/path\\n'"),
            tmp.tool("blender","blender","[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 10; printf 'Blender 4.2.1\\n'"),
            tmp.tool("adb","adb","[ \"$#\" = 1 ] && [ \"$1\" = version ] || exit 10; printf 'Android Debug Bridge version 1.0.41\\nInstalled as /synthetic/private/path\\n'"),
        ];
        let manifest=tmp.manifest(tools,false);
        let result=run(&tmp.stage(),&manifest).unwrap();
        assert_eq!((result.passed,result.blocked),(9,0));assert_eq!(result.python_distributions.count,Some(332));
        assert_eq!(result.tools["clasp"].version.as_deref(),Some("3.4.1"));
        assert!(!serde_json::to_string(&result).unwrap().contains("/synthetic/private/path"));
        assert!(matches!(run(&tmp.stage(),&manifest),Err("stage_must_be_fresh")));
    }
    #[test]
    fn clasp_node_fallback_fixed_hash_bound_and_explicit(){
        let tmp=Temp::new();
        let wrapper=tmp.tool("clasp","clasp.js","exit 7");
        let node=tmp.tool("node","node",&format!(
            "if [ \"$#\" = 1 ] && [ \"$1\" = --version ]; then printf 'v20.10.0\\n'; elif [ \"$#\" = 2 ] && [ \"$1\" = '{}' ] && [ \"$2\" = --version ]; then printf '3.4.1\\n'; else exit 10; fi",
            wrapper.canonical.display()));
        let manifest=tmp.manifest(vec![wrapper,node],true);
        let result=run(&tmp.stage(),&manifest).unwrap();
        assert_eq!(result.tools["clasp"].mode,Some("reviewed-node-wrapper"));assert_eq!(result.tools["clasp"].version.as_deref(),Some("3.4.1"));
        let mut disabled=manifest.clone();disabled.clasp_node_fallback=false;
        let result=run(&tmp.0.join("rust-runtime-smoke-no-fallback"),&disabled).unwrap();
        assert_eq!(result.tools["clasp"].status,"BLOCK");
    }
    #[test]
    fn missing_wrong_review_blocks_and_unlisted_names_denied(){
        let tmp=Temp::new();let mut tool=tmp.tool("git","git","printf 'git version 2.5.1\\n'");
        tool.canonical=tmp.0.join("not-reviewed");
        let report=run(&tmp.stage(),&tmp.manifest(vec![tool.clone()],false)).unwrap();
        assert_eq!((report.passed,report.blocked),(0,9));
        assert_eq!(report.tools["git"].reason,Some("profile_refused"));
        assert_eq!(report.tools["clasp"].reason,Some("not_reviewed"));
        tool.name="sh".into();
        assert!(matches!(run(&tmp.0.join("rust-runtime-smoke-invalid"),&tmp.manifest(vec![tool],false)),Err("invalid_tool_manifest")));
        for invalid in ["/home/private/3.4.1","3.4.1-token-secret","version","1.2.3@home","3.4.1\\password","1.2..3"]{assert!(safe_version(invalid).is_none());}
    }
}
