#[cfg(target_os="linux")]
fn main() {
    use eclipse_bridge_rust_experiment::resource_metrics::measure_linux;
    use std::time::Duration;
    let Ok(measured)=measure_linux(262144) else {
        eprintln!("RESOURCE_CAPACITY_NOT_VERIFIED"); std::process::exit(1)
    };
    let Ok(sample)=measured.fresh(Duration::from_secs(2)) else {
        eprintln!("RESOURCE_SAMPLE_EXPIRED"); std::process::exit(1)
    };
    println!("RESOURCE_SAMPLE_OK available_kib={} cpu_load_per_cpu_milli={} effective_cpus={} cgroup_v2_memory_observed={}",
        sample.available_kib,sample.cpu_load_per_cpu_milli,measured.effective_cpus,measured.memory_limit_observed);
}
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("RESOURCE_PLATFORM_UNSUPPORTED");std::process::exit(1)}
