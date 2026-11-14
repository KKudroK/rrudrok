pub mod dcache;
pub mod network;
pub mod page_cache;
pub mod printk;
pub mod processes;
pub mod slab;

use anyhow::Result;
use rrudrok_core::capture::DumpCase;
use rrudrok_core::isf::Isf;
use rrudrok_core::linux::LinuxKernel;
use std::collections::HashSet;
use std::sync::Arc;

pub struct KernelAnalysisReport {
    pub kernel: Arc<LinuxKernel>,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub root_pgt_physical: u64,
    pub kaslr_slide: u64,
    pub processes: Vec<processes::ProcessRecord>,
    pub fds: Vec<processes::KernelFdRecord>,
    pub threads: Vec<processes::KernelThreadRecord>,
    pub thread_activities: Vec<processes::KernelThreadActivityRecord>,
    pub syscall_buffers: Vec<processes::KernelSyscallBufferRecord>,
    pub dcache_files: Vec<dcache::DcacheFileRecord>,
    pub network: network::NetworkScanResult,
    pub printk_events: Vec<printk::PrintkEventRecord>,
    pub slab: slab::SlabScanResult,
}

pub fn analyze_kernel(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
) -> Result<KernelAnalysisReport> {
    #[allow(clippy::arc_with_non_send_sync)]
    let kernel = Arc::new(LinuxKernel::initialize(
        Arc::clone(&case),
        Arc::clone(&isf),
    )?);

    let banner = case.kernel_banner().unwrap_or("");
    let parts: Vec<&str> = banner.split_whitespace().collect();
    let kernel_release = if parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("linux")
        && parts[1].eq_ignore_ascii_case("version")
    {
        parts[2].to_string()
    } else {
        banner.chars().take(48).collect()
    };

    let proc_res = processes::scan_processes(&kernel, target_pids)?;
    let network_res = network::scan_network(&kernel, &proc_res.fds)?;
    let dcache_res = dcache::scan_dcache_files(&kernel).unwrap_or(dcache::DcacheScanResult {
        files: Vec::new(),
        residuals: Vec::new(),
    });
    let printk_events = printk::scan_printk(&kernel).unwrap_or_default();
    let mut slab_res = slab::scan_slab(
        &kernel,
        &proc_res.live_task_addrs,
        &proc_res.live_nsproxy_addrs,
    )
    .unwrap_or(slab::SlabScanResult {
        dead_tasks: Vec::new(),
        namespaces: Vec::new(),
        vfs_residuals: Vec::new(),
        pod_hints: Vec::new(),
    });

    // Merge dcache superblock residuals + extract any /var/log/pods hints from dcache paths too
    let mut seen_res: HashSet<String> = slab_res
        .vfs_residuals
        .iter()
        .map(|r| r.inode_address.clone())
        .collect();
    let mut seen_hints: HashSet<(String, Option<String>)> = slab_res
        .pod_hints
        .iter()
        .map(|h| (h.pod_uid.clone(), h.pod_name.clone()))
        .collect();
    for f in &dcache_res.files {
        if let Some((ns, pod, uid, container)) = slab::parse_var_log_pods_path(&f.path) {
            if seen_hints.insert((uid.clone(), Some(pod.clone()))) {
                slab_res.pod_hints.push(slab::PodPathHint {
                    pod_uid: uid,
                    pod_namespace: Some(ns),
                    pod_name: Some(pod),
                    container_name: container,
                    source: "dcache_var_log_pods".to_string(),
                    path: f.path.clone(),
                });
            }
        }
    }
    for res in dcache_res.residuals {
        if seen_res.insert(res.inode_address.clone()) {
            slab_res.vfs_residuals.push(res);
        }
    }

    Ok(KernelAnalysisReport {
        kernel: Arc::clone(&kernel),
        node_name: case.source_node_name().to_string(),
        boot_id: case.source_boot_id().to_string(),
        kernel_release,
        capture_policy: case.capture_policy().to_string(),
        root_pgt_physical: kernel.root_pgt_physical,
        kaslr_slide: kernel.relocation,
        processes: proc_res.processes,
        fds: proc_res.fds,
        threads: proc_res.threads,
        thread_activities: proc_res.thread_activities,
        syscall_buffers: proc_res.syscall_buffers,
        dcache_files: dcache_res.files,
        network: network_res,
        printk_events,
        slab: slab_res,
    })
}
