//! Read-only Linux host resource sampling. No process enumeration, network,
//! device commands, privileged reads or changes to limits.
use crate::scheduler::ResourceSample;
use std::{fs::File, io::{self, Read}, path::{Path, PathBuf}, time::Instant};

const LIMIT: u64 = 64 * 1024;
const MIN_RESERVE_KIB: i64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleError { Unavailable, Malformed, Stale }
#[derive(Debug)]
pub struct MeasuredResources {
    sample: ResourceSample,
    captured: Instant,
    pub memory_limit_observed: bool,
    pub effective_cpus: usize,
}
impl MeasuredResources {
    /// No stale/optimistic resource value may admit new work.
    pub fn fresh(&self, max_age: std::time::Duration) -> Result<ResourceSample, SampleError> {
        if max_age.is_zero() || self.captured.elapsed() > max_age { return Err(SampleError::Stale); }
        Ok(self.sample)
    }
}
fn read_bounded(path: &Path) -> Result<String, SampleError> {
    let mut buf = String::new();
    File::open(path).map_err(|_|SampleError::Unavailable)?
        .take(LIMIT+1).read_to_string(&mut buf).map_err(|_|SampleError::Malformed)?;
    if buf.len() as u64 > LIMIT { return Err(SampleError::Malformed); }
    Ok(buf)
}
fn parse_memory(text: &str) -> Result<i64, SampleError> {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if found.is_some() { return Err(SampleError::Malformed); }
            let mut parts = rest.split_whitespace();
            let n = parts.next().and_then(|p|p.parse::<i64>().ok()).ok_or(SampleError::Malformed)?;
            if n < 0 || parts.next() != Some("kB") || parts.next().is_some() { return Err(SampleError::Malformed); }
            found = Some(n);
        }
    }
    found.ok_or(SampleError::Unavailable)
}
fn parse_load(text: &str, cpus: usize) -> Result<i64, SampleError> {
    if cpus == 0 { return Err(SampleError::Malformed); }
    let load = text.split_whitespace().next().and_then(|s|s.parse::<f64>().ok()).ok_or(SampleError::Malformed)?;
    let normalized = load * 1000.0 / cpus as f64;
    if !normalized.is_finite() || normalized < 0.0 || normalized >= i64::MAX as f64 { return Err(SampleError::Malformed); }
    Ok(normalized.ceil() as i64)
}
fn headroom(limit: &str, current: &str) -> Result<Option<i64>, SampleError> {
    let cur = current.trim().parse::<u64>().map_err(|_|SampleError::Malformed)?;
    if limit.trim() == "max" { return Ok(None); }
    let cap = limit.trim().parse::<u64>().map_err(|_|SampleError::Malformed)?;
    Ok(Some(i64::try_from(cap.saturating_sub(cur)/1024).map_err(|_|SampleError::Malformed)?))
}
fn sample_from(mem: &str, load: &str, cpus: usize, limits: &[i64], reserve_kib: i64) -> Result<ResourceSample, SampleError> {
    if reserve_kib < MIN_RESERVE_KIB || limits.iter().any(|n|*n<0) { return Err(SampleError::Malformed); }
    let available = limits.iter().copied().fold(parse_memory(mem)?,i64::min);
    Ok(ResourceSample {available_kib:available.saturating_sub(reserve_kib).max(0),cpu_load_per_cpu_milli:parse_load(load,cpus)?})
}
fn local_cgroup_path(text: &str) -> Result<Option<PathBuf>,SampleError> {
    let mut result = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            if result.is_some() || !path.starts_with('/') || path.len() > 4096 || path.contains("//") || path.chars().any(char::is_control) { return Err(SampleError::Malformed); }
            let p = Path::new(path);
            if p.components().any(|c| !matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_))) { return Err(SampleError::Malformed); }
            result = Some(Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')));
        }
    }
    Ok(result)
}
fn exists_file(path: &Path) -> Result<bool,SampleError> {
    match path.metadata() {
        Ok(m) if m.is_file()=>Ok(true),
        Ok(_)=>Err(SampleError::Malformed),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>Err(SampleError::Unavailable),
    }
}
/// Host-wide 1-minute load is deliberately conservative and not CPU percentage.
/// On cgroup-v2, check all available memory ancestors and fail closed if a
/// limit/current pair is partial. On hosts without v2, no cgroup headroom is
/// claimed; reserve at least 256 MiB from kernel MemAvailable. This cannot
/// certify Termux/proot-specific process limits (separate test gate).
pub fn measure_linux(reserve_kib:i64) -> Result<MeasuredResources,SampleError> {
    let captured=Instant::now();
    let cpus=std::thread::available_parallelism().map_err(|_|SampleError::Unavailable)?.get();
    let mut limits=Vec::new();
    let mut observed=false;
    let cgroups=read_bounded(Path::new("/proc/self/cgroup"))?;
    if let Some(path)=local_cgroup_path(&cgroups)? {
        let root=Path::new("/sys/fs/cgroup");
        // Namespaced cgroups can report a path that isn't exposed in this
        // mount. Refuse to assume unlimited memory for a declared v2 group.
        if !path.is_dir() {return Err(SampleError::Unavailable);}
        let mut current=Some(path.as_path());
        while let Some(dir)=current{
            if !dir.starts_with(root){break;}
            let max=dir.join("memory.max");
            let used=dir.join("memory.current");
            match (exists_file(&max)?,exists_file(&used)?) {
                (true,true)=>{
                    observed=true;
                    if let Some(n)=headroom(&read_bounded(&max)?,&read_bounded(&used)?)?{limits.push(n);}
                },
                (false,false)=>{},
                _=>return Err(SampleError::Unavailable),
            }
            if dir==root{break}
            current=dir.parent();
        }
    }
    let sample=sample_from(&read_bounded(Path::new("/proc/meminfo"))?,
                       &read_bounded(Path::new("/proc/loadavg"))?,cpus,&limits,reserve_kib)?;
    Ok(MeasuredResources{sample,captured,memory_limit_observed:observed,effective_cpus:cpus})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn cap_and_reserve(){
        let s=sample_from("MemTotal: 9000000 kB\nMemAvailable: 800000 kB\n","2.01 0.20 0.10 1/2 3",4,&[500000,700000],262144).unwrap();
        assert_eq!(s.available_kib,237856);assert_eq!(s.cpu_load_per_cpu_milli,503);
    }
    #[test]fn memory_pressure_is_zero_not_negative(){
        assert_eq!(sample_from("MemAvailable: 1000 kB","0",1,&[],262144).unwrap().available_kib,0);
    }
    #[test]fn malformed_missing_and_duplicate(){
        for bad in ["MemFree: 20 kB","MemAvailable: -1 kB","MemAvailable: 1 MB","MemAvailable: 1 kB x","MemAvailable: 1 kB\nMemAvailable: 2 kB"]{assert!(parse_memory(bad).is_err());}
        for bad in ["NaN","inf","-1","1e400",""]{assert!(parse_load(bad,4).is_err());}
        assert!(parse_load("1",0).is_err());assert!(sample_from("MemAvailable: 1000 kB","0",1,&[],1).is_err());
    }
    #[test]fn limit_parsing(){
        assert_eq!(headroom("max","1200").unwrap(),None);assert_eq!(headroom("4096","1024").unwrap(),Some(3));
        assert_eq!(headroom("1","2").unwrap(),Some(0));assert!(headroom("max","oops").is_err());
    }
    #[test]fn cgroups_path_is_bounded(){
        assert_eq!(local_cgroup_path("0::/group/sub\n").unwrap(),Some(PathBuf::from("/sys/fs/cgroup/group/sub")));
        for bad in ["0::/../../etc","0:://tmp","0::relative","0::/a\n0::/b"]{assert!(local_cgroup_path(bad).is_err())}
        assert_eq!(local_cgroup_path("1:name=systemd:/foo\n").unwrap(),None);
    }
    #[test]fn old_sample_never_admits(){
        let m=MeasuredResources{sample:ResourceSample{available_kib:1,cpu_load_per_cpu_milli:0},captured:Instant::now()-std::time::Duration::from_secs(30),memory_limit_observed:false,effective_cpus:1};
        assert!(matches!(m.fresh(std::time::Duration::from_secs(2)),Err(SampleError::Stale)));
    }
}
