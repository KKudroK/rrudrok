use crate::vma::{
    inspect_exec_vmas, vma_containing, walk_mm_vmas, KernelCodeAnomalyRecord, KernelVmaEntry,
};
use anyhow::Result;
use rrudrok_core::elf_core::extract_pod_uid_from_cgroup;
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::paging::PageTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostMountExposure {
    pub mountpoint: String,
    pub source_path: String,
    pub devname: Option<String>,
    pub exposure_kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub process_key: String,
    pub task_address: String,
    pub host_pid: i64,
    pub host_tgid: i64,
    pub ppid: i64,
    pub comm: String,
    pub starttime_ticks: i64,
    pub cgroup_path: Option<String>,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    pub mm_address: u64,
    pub mm_pgd_phys: Option<u64>,
    pub exe_path: Option<String>,
    pub exe_inode_addr: Option<String>,
    pub exe_unlinked: bool,
    pub spoofed_comm: bool,
    pub argv: Vec<String>,
    pub environ: Vec<String>,
    pub uts_nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub parent_comm: Option<String>,
    pub is_shim_exec_child: bool,
    pub delta_ticks_after_sandbox: Option<i64>,
    pub host_mounts: Vec<HostMountExposure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelThreadActivityRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: Option<i64>,
    pub syscall_name: Option<String>,
    pub wait_channel: Option<String>,
    pub fd_hint: Option<i64>,
    pub vma_path: Option<String>,
    pub vma_perms: Option<String>,
    pub is_anonymous_exec: bool,
    pub target_fd: Option<i64>,
    pub target_file_address: Option<String>,
    pub target_path: Option<String>,
    pub kernel_frames: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelSyscallBufferRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: i64,
    pub direction: String,
    pub fd: Option<i64>,
    pub requested_bytes: i64,
    pub preview_text: String,
    pub data_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelFdRecord {
    pub process_key: String,
    pub host_pid: i64,
    pub fd: i64,
    pub file_address: String,
    pub kind: String,
    pub path: String,
    pub inode_address: Option<String>,
    pub inode_number: Option<String>,
    pub sk_address: Option<String>,
    pub filesystem_magic: Option<u64>,
    pub unlinked: Option<i64>,
    pub superblock_address: Option<String>,
    pub mapping_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelThreadRecord {
    pub process_key: String,
    pub tid: i64,
    pub task_address: String,
    pub comm: String,
    pub rip: Option<String>,
    pub rsp: Option<String>,
    pub rbp: Option<String>,
}

pub struct ProcessScanResult {
    pub processes: Vec<ProcessRecord>,
    pub fds: Vec<KernelFdRecord>,
    pub(crate) workload_socket_fds: Vec<KernelFdRecord>,
    pub threads: Vec<KernelThreadRecord>,
    pub thread_activities: Vec<KernelThreadActivityRecord>,
    pub syscall_buffers: Vec<KernelSyscallBufferRecord>,
    pub vmas: Vec<KernelVmaEntry>,
    pub code_anomalies: Vec<KernelCodeAnomalyRecord>,
    pub live_task_addrs: HashSet<u64>,
    pub live_nsproxy_addrs: HashSet<u64>,
}

pub fn scan_processes(
    kernel: &LinuxKernel,
    target_pids: &HashSet<i64>,
) -> Result<ProcessScanResult> {
    let init_va = kernel.init_task_va()?;
    let tasks_off = kernel.field_off("task_struct", "tasks")?;
    let pid_off = kernel.field_off("task_struct", "pid")?;
    let tgid_off = kernel.field_off("task_struct", "tgid")?;
    let comm_off = kernel.field_off("task_struct", "comm")?;
    let real_parent_off = kernel.field_off("task_struct", "real_parent").ok();
    let start_boot_off = kernel
        .field_off("task_struct", "start_boottime")
        .or_else(|_| kernel.field_off("task_struct", "real_start_time"))
        .ok();
    let mm_off = kernel.field_off("task_struct", "mm").ok();
    let files_off = kernel.field_off("task_struct", "files").ok();
    let cgroups_off = kernel.field_off("task_struct", "cgroups").ok();
    let nsproxy_off = kernel.field_off("task_struct", "nsproxy").ok();
    let signal_off = kernel.field_off("task_struct", "signal").ok();
    let sig_thread_head_off = kernel.isf.field_offset("signal_struct", "thread_head");
    let thread_group_off = kernel
        .field_off("task_struct", "thread_node")
        .or_else(|_| kernel.field_off("task_struct", "thread_group"))
        .ok();
    let stack_off = kernel.field_off("task_struct", "stack").ok();

    let uts_off = kernel.isf.field_offset("nsproxy", "uts_ns");
    let uts_nodename_off = kernel.isf.nested_offset("uts_namespace", "name.nodename");
    let ns_net_off = kernel.isf.field_offset("nsproxy", "net_ns");
    let ns_mnt_off = kernel.isf.field_offset("nsproxy", "mnt_ns");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let mnt_inum_off = kernel.isf.nested_offset("mnt_namespace", "ns.inum");

    let mm_pgd_off = kernel.isf.field_offset("mm_struct", "pgd");
    let mm_arg_start_off = kernel.isf.field_offset("mm_struct", "arg_start");
    let mm_arg_end_off = kernel.isf.field_offset("mm_struct", "arg_end");
    let mm_env_start_off = kernel.isf.field_offset("mm_struct", "env_start");
    let mm_env_end_off = kernel.isf.field_offset("mm_struct", "env_end");
    let mm_exe_file_off = kernel.isf.field_offset("mm_struct", "exe_file");
    let f_path_off = kernel.isf.field_offset("file", "f_path");
    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let i_nlink_off = kernel.isf.field_offset("inode", "i_nlink");

    let mut processes = Vec::new();
    let mut fds = Vec::new();
    let mut workload_socket_fds = Vec::new();
    let mut threads = Vec::new();
    let mut thread_activities = Vec::new();
    let mut syscall_buffers = Vec::new();
    let mut all_vmas = Vec::new();
    let mut code_anomalies = Vec::new();
    let mut live_task_addrs = HashSet::new();
    let mut live_nsproxy_addrs = HashSet::new();
    let mut pod_mount_cache: HashMap<i64, Vec<HostMountExposure>> = HashMap::new();

    let mut seen = HashSet::new();
    let mut cur = init_va;
    let max_tasks = 16384usize;

    for _ in 0..max_tasks {
        if !seen.insert(cur) {
            break;
        }
        live_task_addrs.insert(cur);

        let pid = kernel.layer.read_i32(cur + pid_off).unwrap_or(-1) as i64;
        let tgid = kernel.layer.read_i32(cur + tgid_off).unwrap_or(-1) as i64;
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_default();

        let ns_va = nsproxy_off
            .and_then(|o| kernel.layer.read_u64(cur + o).ok())
            .filter(|&v| is_kvaddr(v));
        if let Some(nv) = ns_va {
            live_nsproxy_addrs.insert(nv);
        }

        if pid > 0 && pid == tgid {
            collect_live_thread_addrs(
                kernel,
                cur,
                signal_off,
                sig_thread_head_off,
                thread_group_off,
                &mut live_task_addrs,
            );
            let ppid = real_parent_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|p| kernel.layer.read_i32(p + tgid_off).ok())
                .unwrap_or(0) as i64;

            let starttime_ns = start_boot_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);
            let starttime_ticks = (starttime_ns / 10_000_000) as i64;

            let mm_address = mm_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);

            let cgroup_path = cgroups_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|css_set| read_cgroup_path(kernel, css_set));

            let pod_uid = cgroup_path.as_deref().and_then(extract_pod_uid_from_cgroup);
            let container_id = cgroup_path
                .as_deref()
                .and_then(extract_container_id_from_cgroup);

            let uts_nodename = ns_va
                .and_then(|nv| uts_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&uv| is_kvaddr(uv))
                .and_then(|uv| {
                    uts_nodename_off.and_then(|o| kernel.layer.read_cstring(uv + o, 65).ok())
                })
                .filter(|s| !s.is_empty());
            let netns_inum = ns_va
                .and_then(|nv| ns_net_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| net_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);
            let mnt_ns_va = ns_va
                .and_then(|nv| ns_mnt_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v));
            let mntns_inum = mnt_ns_va
                .and_then(|v| mnt_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);

            let mut mm_pgd_phys = None;
            let mut exe_path = None;
            let mut exe_inode_addr = None;
            let mut exe_unlinked = false;
            let mut argv = Vec::new();
            let mut environ = Vec::new();

            if is_kvaddr(mm_address) {
                if let Some(exe_off) = mm_exe_file_off {
                    if let Ok(exe_file_va) = kernel.layer.read_u64(mm_address + exe_off) {
                        if is_kvaddr(exe_file_va) {
                            let (dentry_va, mnt_va) = resolve_file_dentry_and_mnt(
                                kernel,
                                exe_file_va,
                                f_path_off,
                                f_path_dentry_off,
                                f_path_mnt_off,
                            );
                            if let Some(dv) = dentry_va {
                                let p = resolve_dentry_path(kernel, dv, mnt_va);
                                if !p.is_empty() {
                                    exe_path = Some(p);
                                }
                            }
                            if let Some(ino_va) = f_inode_off
                                .and_then(|o| kernel.layer.read_u64(exe_file_va + o).ok())
                                .filter(|&v| is_kvaddr(v))
                            {
                                exe_inode_addr = Some(format!("{ino_va:#x}"));
                                if let Some(nl) =
                                    i_nlink_off.and_then(|o| kernel.layer.read_u32(ino_va + o).ok())
                                {
                                    if nl == 0 {
                                        exe_unlinked = true;
                                    }
                                }
                            }
                            if let Some(ref ep) = exe_path {
                                if ep.contains("memfd:") || ep.contains("(deleted)") {
                                    exe_unlinked = true;
                                }
                            }
                        }
                    }
                }
                if let Some(pgd_off) = mm_pgd_off {
                    if let Ok(pgd_va) = kernel.layer.read_u64(mm_address + pgd_off) {
                        if is_kvaddr(pgd_va) {
                            if let Ok(phys) = kernel.layer.translate(pgd_va) {
                                mm_pgd_phys = Some(phys);
                                let pt = PageTable::new(Arc::clone(&kernel.case), phys);
                                if let (Some(as_off), Some(ae_off)) =
                                    (mm_arg_start_off, mm_arg_end_off)
                                {
                                    let a0 =
                                        kernel.layer.read_u64(mm_address + as_off).unwrap_or(0);
                                    let a1 =
                                        kernel.layer.read_u64(mm_address + ae_off).unwrap_or(0);
                                    argv = read_nul_strings(&pt, a0, a1, 32768);
                                }
                                if let (Some(es_off), Some(ee_off)) =
                                    (mm_env_start_off, mm_env_end_off)
                                {
                                    let e0 =
                                        kernel.layer.read_u64(mm_address + es_off).unwrap_or(0);
                                    let e1 =
                                        kernel.layer.read_u64(mm_address + ee_off).unwrap_or(0);
                                    environ = read_nul_strings(&pt, e0, e1, 65536);
                                }
                            }
                        }
                    }
                }
            }

            let process_key = format!("{pid}:{starttime_ticks}");
            let is_target = target_pids.is_empty() || target_pids.contains(&pid);
            let is_daemon =
                is_host_cri_daemon_candidate(pod_uid.as_deref(), &comm, exe_path.as_deref());
            let spoofed_comm = is_comm_spoofed(&comm, exe_path.as_deref(), &argv, mm_address);
            let mut host_mounts = if pod_uid.is_some() && comm != "pause" {
                if let (Some(inum), Some(mns_va)) = (mntns_inum, mnt_ns_va) {
                    pod_mount_cache
                        .entry(inum)
                        .or_insert_with(|| inspect_pod_mount_namespace(kernel, mns_va))
                        .clone()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            if is_target || is_daemon {
                let mut proc_fds = Vec::new();
                if let Some(f_off) = files_off {
                    if let Ok(files_va) = kernel.layer.read_u64(cur + f_off) {
                        if is_kvaddr(files_va) {
                            collect_process_fds(kernel, &process_key, pid, files_va, &mut proc_fds);
                        }
                    }
                }
                if is_target {
                    collect_pipe_buffers(
                        kernel,
                        &process_key,
                        pid,
                        &proc_fds,
                        &mut syscall_buffers,
                    );
                }

                let proc_vmas = if is_kvaddr(mm_address) {
                    let vmas = walk_mm_vmas(kernel, &process_key, pid, mm_address);
                    if is_target {
                        let mut anomalies =
                            inspect_exec_vmas(kernel, &process_key, pid, &comm, mm_pgd_phys, &vmas);
                        if exe_unlinked
                            && !anomalies
                                .iter()
                                .any(|a| a.anomaly_kind == "UNLINKED_EXEC_ACTIVE")
                        {
                            anomalies.push(KernelCodeAnomalyRecord {
                                process_key: process_key.clone(),
                                host_pid: pid,
                                comm: comm.clone(),
                                anomaly_kind: "UNLINKED_EXEC_ACTIVE".to_string(),
                                vm_start: 0,
                                vm_end: 0,
                                perms: "r-xp".to_string(),
                                path: exe_path.clone().unwrap_or_default(),
                                page_va: None,
                                page_sha256: None,
                                preview_hex: None,
                                note: "Process mm_exe_file refers to an unlinked/memfd inode"
                                    .to_string(),
                            });
                        }
                        code_anomalies.extend(anomalies);
                    }
                    vmas
                } else {
                    Vec::new()
                };

                if let Some(tg_off) = thread_group_off {
                    let sig_head = signal_off.zip(sig_thread_head_off).and_then(|(so, tho)| {
                        kernel
                            .layer
                            .read_u64(cur + so)
                            .ok()
                            .filter(|&sv| is_kvaddr(sv))
                            .map(|sv| sv + tho)
                    });
                    collect_process_threads(
                        kernel,
                        &process_key,
                        cur,
                        pid,
                        &comm,
                        sig_head,
                        tg_off,
                        pid_off,
                        tgid_off,
                        comm_off,
                        stack_off,
                        mm_pgd_phys,
                        &proc_fds,
                        &proc_vmas,
                        &mut threads,
                        &mut thread_activities,
                        &mut syscall_buffers,
                    );
                }

                if is_target && pod_uid.is_some() {
                    for fd_rec in &proc_fds {
                        if crate::cri_wire::is_cri_socket_path(Some(&fd_rec.path))
                            && !host_mounts.iter().any(|hm| hm.mountpoint == fd_rec.path)
                        {
                            host_mounts.push(HostMountExposure {
                                mountpoint: fd_rec.path.clone(),
                                source_path: fd_rec.path.clone(),
                                devname: None,
                                exposure_kind: "runtime_socket".to_string(),
                            });
                        }
                    }
                }
                fds.extend(proc_fds);
                all_vmas.extend(proc_vmas);
            } else if pod_uid.is_some() && container_id.is_some() {
                if let Some(files_va) = files_off
                    .and_then(|off| kernel.layer.read_u64(cur + off).ok())
                    .filter(|&addr| is_kvaddr(addr))
                {
                    collect_process_fds_with_scope(
                        kernel,
                        &process_key,
                        pid,
                        files_va,
                        PROCESS_FD_LIMIT,
                        FdScanScope::Sockets,
                        &mut workload_socket_fds,
                    );
                }
            } else if is_kvaddr(mm_address) && pod_uid.is_none() {
                let cmd_path = exe_path
                    .as_deref()
                    .or_else(|| argv.first().map(String::as_str));
                let is_cron = matches!(comm.as_str(), "cron" | "crond" | "hsflowd");
                let is_non_distro_bin = crate::is_non_distro_exec_path(cmd_path);
                let is_non_distro_service = cgroup_path
                    .as_deref()
                    .is_some_and(|cg| cg.contains("/system.slice/"))
                    && !crate::is_standard_distro_service_bin(
                        cmd_path,
                        &comm,
                        cgroup_path.as_deref(),
                    );
                let log_writer = is_journal_executable(exe_path.as_deref())
                    || matches!(
                        exe_path.as_deref(),
                        Some("/usr/sbin/auditd" | "/sbin/auditd")
                    );
                if log_writer || is_cron || is_non_distro_bin || is_non_distro_service {
                    if let Some(f_off) = files_off {
                        if let Ok(files_va) = kernel.layer.read_u64(cur + f_off) {
                            if is_kvaddr(files_va) {
                                collect_process_fds_capped(
                                    kernel,
                                    &process_key,
                                    pid,
                                    files_va,
                                    if log_writer { 4096 } else { 64 },
                                    &mut fds,
                                );
                            }
                        }
                    }
                }
            }

            processes.push(ProcessRecord {
                process_key,
                task_address: format!("{cur:#x}"),
                host_pid: pid,
                host_tgid: tgid,
                ppid,
                comm,
                starttime_ticks,
                cgroup_path,
                pod_uid,
                container_id,
                mm_address,
                mm_pgd_phys,
                exe_path,
                exe_inode_addr,
                exe_unlinked,
                spoofed_comm,
                argv,
                environ,
                uts_nodename,
                netns_inum,
                mntns_inum,
                parent_comm: None,
                is_shim_exec_child: false,
                delta_ticks_after_sandbox: None,
                host_mounts,
            });
        }

        let next_list = match kernel.layer.read_u64(cur + tasks_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        let next_task = next_list.wrapping_sub(tasks_off);
        if next_task == init_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }

    finalize_process_lineage(&mut processes);

    Ok(ProcessScanResult {
        processes,
        fds,
        workload_socket_fds,
        threads,
        thread_activities,
        syscall_buffers,
        vmas: all_vmas,
        code_anomalies,
        live_task_addrs,
        live_nsproxy_addrs,
    })
}

pub fn is_journal_executable(path: Option<&str>) -> bool {
    matches!(
        path,
        Some("/usr/lib/systemd/systemd-journald" | "/lib/systemd/systemd-journald")
    )
}

fn is_host_cri_daemon_candidate(pod_uid: Option<&str>, comm: &str, exe_path: Option<&str>) -> bool {
    if pod_uid.is_some() {
        return false;
    }
    let comm_base = comm.rsplit('/').next().unwrap_or(comm).to_ascii_lowercase();
    let exe_base = exe_path
        .and_then(|p| p.rsplit('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    if comm_base.contains("shim") || exe_base.contains("shim") {
        return false;
    }
    let is_name = |n: &str| {
        matches!(
            n,
            "containerd"
                | "k3s"
                | "k3s-server"
                | "k3s-agent"
                | "kubelet"
                | "kube-apiserver"
                | "crio"
                | "cri-o"
                | "dockerd"
        )
    };
    is_name(&comm_base) || (!exe_base.is_empty() && is_name(&exe_base))
}

fn read_nul_strings(pt: &PageTable, start: u64, end: u64, cap: usize) -> Vec<String> {
    if start == 0 || end <= start {
        return Vec::new();
    }
    let len = (end - start).min(cap as u64) as usize;
    let Ok(bytes) = pt.read(start, len) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn syscall_name_x64(nr: i64) -> Option<&'static str> {
    Some(match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        7 => "poll",
        16 => "ioctl",
        17 => "pread64",
        18 => "pwrite64",
        19 => "readv",
        20 => "writev",
        23 => "select",
        35 => "nanosleep",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        59 => "execve",
        61 => "wait4",
        202 => "futex",
        230 => "clock_nanosleep",
        232 => "epoll_wait",
        257 => "openat",
        281 => "epoll_pwait",
        288 => "accept4",
        _ => return None,
    })
}

pub fn read_cgroup_path(kernel: &LinuxKernel, css_set_va: u64) -> Option<String> {
    let dfl_off = kernel.isf.field_offset("css_set", "dfl_cgrp")?;
    let cgrp_va = kernel.layer.read_u64(css_set_va + dfl_off).ok()?;
    if !is_kvaddr(cgrp_va) {
        return None;
    }
    let kn_off = kernel.isf.field_offset("cgroup", "kn")?;
    let kn_va = kernel.layer.read_u64(cgrp_va + kn_off).ok()?;
    if !is_kvaddr(kn_va) {
        return None;
    }
    read_kernfs_path(kernel, kn_va)
}

pub fn read_kernfs_path(kernel: &LinuxKernel, mut kn_va: u64) -> Option<String> {
    let name_off = kernel.isf.field_offset("kernfs_node", "name")?;
    let parent_off = kernel
        .isf
        .field_offset("kernfs_node", "parent")
        .or_else(|| kernel.isf.field_offset("kernfs_node", "__parent"))?;
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..32 {
        if !is_kvaddr(kn_va) || !seen.insert(kn_va) {
            break;
        }
        let name_ptr = kernel.layer.read_u64(kn_va + name_off).unwrap_or(0);
        if is_kvaddr(name_ptr) {
            if let Ok(name) = kernel.layer.read_cstring(name_ptr, 256) {
                if !name.is_empty() && name != "/" {
                    parts.push(name);
                }
            }
        }
        let parent = kernel.layer.read_u64(kn_va + parent_off).unwrap_or(0) & !3u64;
        if !is_kvaddr(parent) || parent == kn_va {
            break;
        }
        kn_va = parent;
    }
    if parts.is_empty() {
        return Some("/".to_string());
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}

fn resolve_file_dentry_and_mnt(
    kernel: &LinuxKernel,
    file_va: u64,
    f_path_off: Option<u64>,
    f_path_dentry_off: Option<u64>,
    f_path_mnt_off: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let base = crate::file_path::mapped_path_address(kernel, file_va)
        .map(|(pa, _)| pa)
        .ok();
    let (dentry_off, mnt_off) = match (base, f_path_off, f_path_dentry_off, f_path_mnt_off) {
        (Some(path_va), Some(po), Some(doff), Some(moff)) if doff >= po && moff >= po => {
            return (
                kernel
                    .layer
                    .read_u64(path_va + (doff - po))
                    .ok()
                    .filter(|&v| is_kvaddr(v)),
                kernel
                    .layer
                    .read_u64(path_va + (moff - po))
                    .ok()
                    .filter(|&v| is_kvaddr(v)),
            );
        }
        _ => (f_path_dentry_off, f_path_mnt_off),
    };
    (
        dentry_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v)),
        mnt_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v)),
    )
}

fn collect_live_thread_addrs(
    kernel: &LinuxKernel,
    leader_va: u64,
    signal_off: Option<u64>,
    sig_thread_head_off: Option<u64>,
    thread_group_off: Option<u64>,
    live_task_addrs: &mut HashSet<u64>,
) {
    let (Some(so), Some(tho), Some(tg_off)) = (signal_off, sig_thread_head_off, thread_group_off)
    else {
        return;
    };
    let Ok(sig_va) = kernel.layer.read_u64(leader_va + so) else {
        return;
    };
    if !is_kvaddr(sig_va) {
        return;
    }
    let sig_head = sig_va + tho;
    let mut cur = leader_va;
    for _ in 0..1024 {
        let Ok(next_tg) = kernel.layer.read_u64(cur + tg_off) else {
            break;
        };
        if !is_kvaddr(next_tg) || next_tg == sig_head {
            break;
        }
        let next_task = next_tg.wrapping_sub(tg_off);
        if !is_kvaddr(next_task) || !live_task_addrs.insert(next_task) {
            break;
        }
        cur = next_task;
    }
}

const PROCESS_FD_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FdScanScope {
    All,
    Sockets,
}

pub(crate) fn collect_process_fds(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    files_va: u64,
    out: &mut Vec<KernelFdRecord>,
) {
    collect_process_fds_capped(
        kernel,
        process_key,
        host_pid,
        files_va,
        PROCESS_FD_LIMIT,
        out,
    );
}

pub(crate) fn collect_process_fds_capped(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    files_va: u64,
    max_fds_cap: usize,
    out: &mut Vec<KernelFdRecord>,
) {
    collect_process_fds_with_scope(
        kernel,
        process_key,
        host_pid,
        files_va,
        max_fds_cap,
        FdScanScope::All,
        out,
    );
}

fn collect_process_fds_with_scope(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    files_va: u64,
    max_fds_cap: usize,
    scope: FdScanScope,
    out: &mut Vec<KernelFdRecord>,
) {
    let fdt_off = match kernel.isf.field_offset("files_struct", "fdt") {
        Some(o) => o,
        None => return,
    };
    let fdt_va = match kernel.layer.read_u64(files_va + fdt_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return,
    };
    let max_fds_off = kernel.isf.field_offset("fdtable", "max_fds").unwrap_or(0);
    let fd_arr_off = kernel.isf.field_offset("fdtable", "fd").unwrap_or(8);
    let max_fds =
        (kernel.layer.read_u32(fdt_va + max_fds_off).unwrap_or(0) as usize).min(max_fds_cap.max(1));
    let fd_arr_va = match kernel.layer.read_u64(fdt_va + fd_arr_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return,
    };
    let ptrs_bytes = match kernel.layer.read(fd_arr_va, max_fds * 8) {
        Ok(b) => b,
        Err(_) => return,
    };
    let open_fds = if scope == FdScanScope::Sockets {
        kernel
            .isf
            .field_offset("fdtable", "open_fds")
            .and_then(|off| kernel.layer.read_u64(fdt_va + off).ok())
            .filter(|&addr| is_kvaddr(addr))
            .and_then(|addr| kernel.layer.read(addr, max_fds.div_ceil(8)).ok())
    } else {
        None
    };

    let f_path_off = kernel.isf.field_offset("file", "f_path");
    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let inode_mode_off = kernel.isf.field_offset("inode", "i_mode");
    let f_mapping_off = kernel.isf.field_offset("file", "f_mapping");
    let f_priv_off = kernel.isf.field_offset("file", "private_data");

    let mut dentry_cache: HashMap<u64, String> = HashMap::new();

    for (fd, chunk) in ptrs_bytes.chunks_exact(8).enumerate() {
        if open_fds
            .as_ref()
            .and_then(|bits| bits.get(fd / 8))
            .is_some_and(|&bits| bits & (1 << (fd % 8)) == 0)
        {
            continue;
        }
        let file_va = u64::from_le_bytes(chunk.try_into().unwrap());
        if !is_kvaddr(file_va) {
            continue;
        }
        let inode_va = f_inode_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));
        let socket_inode = inode_va
            .zip(inode_mode_off)
            .and_then(|(inode, off)| kernel.layer.read_u16(inode + off).ok())
            .map(|mode| (mode & 0o170000) == 0o140000);
        if scope == FdScanScope::Sockets && socket_inode == Some(false) {
            continue;
        }
        let (dentry_va, mnt_va) = resolve_file_dentry_and_mnt(
            kernel,
            file_va,
            f_path_off,
            f_path_dentry_off,
            f_path_mnt_off,
        );

        let path = if let Some(d_va) = dentry_va {
            if let Some(cached) = dentry_cache.get(&d_va) {
                cached.clone()
            } else {
                let p = resolve_dentry_path(kernel, d_va, mnt_va);
                dentry_cache.insert(d_va, p.clone());
                p
            }
        } else {
            String::new()
        };

        let is_sock = socket_inode.unwrap_or(false) || path.starts_with("socket:[");
        let sk_address = if is_sock {
            f_priv_off
                .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
                .filter(|&sock_va| is_kvaddr(sock_va))
                .and_then(|sock_va| {
                    let sk_off = kernel.isf.field_offset("socket", "sk")?;
                    kernel
                        .layer
                        .read_u64(sock_va + sk_off)
                        .ok()
                        .filter(|&sk| is_kvaddr(sk))
                        .map(|sk| format!("{sk:#x}"))
                })
        } else {
            None
        };
        if scope == FdScanScope::Sockets && sk_address.is_none() {
            continue;
        }

        let (inode_number, i_nlink, sb_va, s_magic) = if let Some(ino_va) = inode_va {
            let ino = kernel
                .isf
                .field_offset("inode", "i_ino")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok());
            let nlink = kernel
                .isf
                .field_offset("inode", "i_nlink")
                .and_then(|o| kernel.layer.read_u32(ino_va + o).ok());
            let sb = kernel
                .isf
                .field_offset("inode", "i_sb")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok())
                .filter(|&v| is_kvaddr(v));
            let magic = sb.and_then(|s| {
                kernel
                    .isf
                    .field_offset("super_block", "s_magic")
                    .and_then(|o| kernel.layer.read_u64(s + o).ok())
            });
            (ino, nlink, sb, magic)
        } else {
            (None, None, None, None)
        };

        let kind = if is_sock {
            "socket"
        } else if path.starts_with("pipe:[") {
            "pipe"
        } else if path.starts_with("anon_inode:") {
            "anon_inode"
        } else {
            "file"
        }
        .to_string();

        let mapping_va = f_mapping_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));

        out.push(KernelFdRecord {
            process_key: process_key.to_string(),
            host_pid,
            fd: fd as i64,
            file_address: format!("{file_va:#x}"),
            kind,
            path,
            inode_address: inode_va.map(|v| format!("{v:#x}")),
            inode_number: inode_number.map(|v| v.to_string()),
            sk_address,
            filesystem_magic: s_magic,
            unlinked: i_nlink.map(|n| if n == 0 { 1 } else { 0 }),
            superblock_address: sb_va.map(|v| format!("{v:#x}")),
            mapping_address: mapping_va.map(|v| format!("{v:#x}")),
        });
    }
}

pub fn resolve_dentry_path(
    kernel: &LinuxKernel,
    mut dentry_va: u64,
    mnt_va: Option<u64>,
) -> String {
    if let Some(special) = crate::file_path::special_dentry(kernel, dentry_va, mnt_va) {
        return special.unwrap_or_else(|e| format!("[special_path_unrendered: {e}]"));
    }
    let d_parent_off = match kernel.isf.field_offset("dentry", "d_parent") {
        Some(o) => o,
        None => return String::new(),
    };
    let d_name_name_off = match kernel.isf.nested_offset("dentry", "d_name.name") {
        Some(o) => o,
        None => return String::new(),
    };

    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if !is_kvaddr(dentry_va) || !seen.insert(dentry_va) {
            break;
        }
        let parent = kernel.layer.read_u64(dentry_va + d_parent_off).unwrap_or(0);
        let name_ptr = kernel
            .layer
            .read_u64(dentry_va + d_name_name_off)
            .unwrap_or(0);
        let name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 256).unwrap_or_default()
        } else {
            String::new()
        };
        if parent == dentry_va || !is_kvaddr(parent) {
            if !name.is_empty() && name != "/" {
                parts.push(name);
            }
            break;
        }
        if !name.is_empty() && name != "/" {
            parts.push(name);
        }
        dentry_va = parent;
    }
    let _ = mnt_va;
    if parts.is_empty() {
        return "/".to_string();
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

fn is_comm_spoofed(comm: &str, exe_path: Option<&str>, argv: &[String], mm_address: u64) -> bool {
    if comm.starts_with('[') && comm.ends_with(']') && is_kvaddr(mm_address) {
        return true;
    }
    let Some(exe) = exe_path else {
        return false;
    };
    let exe_base = exe
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or("");
    if exe_base.is_empty() {
        return false;
    }
    let exe_prefix: String = exe_base.chars().take(15).collect();
    if comm == exe_prefix || exe_base.starts_with(comm) {
        return false;
    }
    // Interpreters / multicall ELF binaries legitimately overwrite comm via argv[0] or prctl
    if matches!(
        exe_base,
        "busybox" | "toybox" | "python3" | "python" | "bash" | "sh" | "dash" | "node" | "java"
    ) {
        return false;
    }
    if let Some(arg0) = argv.first() {
        let arg0_base = arg0.rsplit('/').next().unwrap_or(arg0.as_str());
        let arg0_pref: String = arg0_base.chars().take(15).collect();
        if comm == arg0_pref || arg0_base.starts_with(comm) {
            return false;
        }
    }
    true
}

fn unwind_kernel_frames(
    kernel: &LinuxKernel,
    stack_va: u64,
    regs_va: u64,
    text_bounds: Option<(u64, u64)>,
) -> Vec<String> {
    let Some((stext, etext)) = text_bounds else {
        return Vec::new();
    };
    let span = regs_va.saturating_sub(stack_va).min(16384) as usize;
    let Ok(stack_bytes) = kernel.layer.read(stack_va, span) else {
        return Vec::new();
    };
    let mut frames = Vec::new();
    let mut seen = HashSet::new();
    // Scan downward from top of stack just below pt_regs for kernel text return addresses
    for chunk in stack_bytes.chunks_exact(8).rev() {
        let addr = u64::from_le_bytes(chunk.try_into().unwrap());
        if addr >= stext && addr < etext {
            if let Some(sym) = kernel.resolve_symbol(addr) {
                let fn_base = sym.split('+').next().unwrap_or(&sym).to_string();
                if matches!(
                    fn_base.as_str(),
                    "__schedule"
                        | "schedule"
                        | "schedule_timeout"
                        | "schedule_hrtimeout_range"
                        | "do_syscall_64"
                        | "entry_SYSCALL_64_after_hwframe"
                ) {
                    continue;
                }
                if seen.insert(fn_base) {
                    frames.push(sym);
                    if frames.len() >= 10 {
                        break;
                    }
                }
            }
        }
    }
    frames
}

#[allow(clippy::too_many_arguments)]
fn collect_process_threads(
    kernel: &LinuxKernel,
    process_key: &str,
    leader_va: u64,
    leader_pid: i64,
    leader_comm: &str,
    sig_head: Option<u64>,
    tg_off: u64,
    pid_off: u64,
    tgid_off: u64,
    comm_off: u64,
    stack_off: Option<u64>,
    mm_pgd_phys: Option<u64>,
    proc_fds: &[KernelFdRecord],
    proc_vmas: &[KernelVmaEntry],
    out: &mut Vec<KernelThreadRecord>,
    activities: &mut Vec<KernelThreadActivityRecord>,
    syscall_buffers: &mut Vec<KernelSyscallBufferRecord>,
) {
    let regs_off = kernel.task_regs_offset();
    let rip_off = kernel.isf.field_offset("pt_regs", "ip").unwrap_or(128);
    let rsp_off = kernel.isf.field_offset("pt_regs", "sp").unwrap_or(152);
    let rbp_off = kernel.isf.field_offset("pt_regs", "bp").unwrap_or(32);
    let orig_ax_off = kernel.isf.field_offset("pt_regs", "orig_ax").unwrap_or(120);
    let di_off = kernel.isf.field_offset("pt_regs", "di").unwrap_or(112);
    let si_off = kernel.isf.field_offset("pt_regs", "si").unwrap_or(104);
    let dx_off = kernel.isf.field_offset("pt_regs", "dx").unwrap_or(96);
    let cs_off = kernel.isf.field_offset("pt_regs", "cs").unwrap_or(136);
    let text_bounds = kernel.text_bounds();

    let pt_opt = mm_pgd_phys.map(|pgd| PageTable::new(Arc::clone(&kernel.case), pgd));
    let fd_map: HashMap<i64, &KernelFdRecord> = proc_fds.iter().map(|f| (f.fd, f)).collect();

    let mut seen = HashSet::new();
    let mut cur = leader_va;
    for _ in 0..512 {
        if !seen.insert(cur) {
            break;
        }
        let tid = kernel.layer.read_i32(cur + pid_off).unwrap_or(0) as i64;
        let tgid = kernel.layer.read_i32(cur + tgid_off).unwrap_or(0) as i64;
        if tid <= 0 || tid > 4_194_304 || tgid != leader_pid {
            break;
        }
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_else(|_| leader_comm.to_string());

        let (rip, rsp, rbp) = if let Some(s_off) = stack_off {
            if let Ok(stack_va) = kernel.layer.read_u64(cur + s_off) {
                if is_kvaddr(stack_va) {
                    let regs_va = stack_va + regs_off;
                    let rip_u = kernel.layer.read_u64(regs_va + rip_off).ok();
                    let rsp_u = kernel.layer.read_u64(regs_va + rsp_off).ok();
                    let rbp_u = kernel.layer.read_u64(regs_va + rbp_off).ok();
                    let cs = kernel.layer.read_u64(regs_va + cs_off).unwrap_or(0);
                    let orig_ax = kernel
                        .layer
                        .read_u64(regs_va + orig_ax_off)
                        .ok()
                        .map(|v| v as i64);

                    let (vma_path, vma_perms, is_anonymous_exec) = rip_u
                        .and_then(|r| vma_containing(proc_vmas, r))
                        .map(|v| {
                            let vp = if v.file_path.is_empty() {
                                "[anon]".to_string()
                            } else {
                                v.file_path.clone()
                            };
                            (
                                Some(vp),
                                Some(v.perms.clone()),
                                v.is_anonymous_exec || v.is_unlinked_exec,
                            )
                        })
                        .unwrap_or((None, None, false));

                    let kernel_frames =
                        unwind_kernel_frames(kernel, stack_va, regs_va, text_bounds);
                    let wait_channel = kernel_frames.first().cloned();

                    let is_user_regs = (cs & 0xffff) == 0x33
                        && rip_u.is_some_and(|v| v > 0x1000 && v < 0x8000_0000_0000);
                    if is_user_regs {
                        if let Some(nr) = orig_ax.filter(|&n| (0..=512).contains(&n)) {
                            let di = kernel.layer.read_u64(regs_va + di_off).unwrap_or(0);
                            let si = kernel.layer.read_u64(regs_va + si_off).unwrap_or(0);
                            let dx = kernel.layer.read_u64(regs_va + dx_off).unwrap_or(0);
                            let sc_name = syscall_name_x64(nr).map(str::to_string);
                            let fd_hint = match nr {
                                0 | 1 | 3 | 16 | 17 | 18 | 19 | 20 | 42..=47 | 288 | 295 | 296
                                    if (di as i64) >= 0 && di < 65536 =>
                                {
                                    Some(di as i64)
                                }
                                _ => None,
                            };
                            let target_fd_rec = fd_hint.and_then(|fd| fd_map.get(&fd).copied());
                            activities.push(KernelThreadActivityRecord {
                                process_key: process_key.to_string(),
                                tid,
                                syscall_nr: Some(nr),
                                syscall_name: sc_name,
                                wait_channel,
                                fd_hint,
                                vma_path,
                                vma_perms,
                                is_anonymous_exec,
                                target_fd: fd_hint,
                                target_file_address: target_fd_rec.map(|f| f.file_address.clone()),
                                target_path: target_fd_rec.map(|f| f.path.clone()),
                                kernel_frames,
                            });

                            if let Some(ref pt) = pt_opt {
                                if matches!(nr, 0 | 1 | 17 | 18 | 44 | 45)
                                    && si > 0x1000
                                    && dx > 0
                                    && dx <= 16 * 1024 * 1024
                                {
                                    if let Ok(bytes) = pt.read(si, (dx as usize).min(4096)) {
                                        push_syscall_buf(
                                            syscall_buffers,
                                            process_key,
                                            tid,
                                            nr,
                                            if matches!(nr, 1 | 18 | 44) {
                                                "write"
                                            } else {
                                                "read"
                                            },
                                            fd_hint,
                                            dx as i64,
                                            &bytes,
                                        );
                                    }
                                } else if matches!(nr, 19 | 20 | 295 | 296)
                                    && si > 0x1000
                                    && (1..=64).contains(&dx)
                                {
                                    let dir = if matches!(nr, 20 | 296) {
                                        "write"
                                    } else {
                                        "read"
                                    };
                                    capture_iovec_buffers(
                                        pt,
                                        process_key,
                                        tid,
                                        nr,
                                        dir,
                                        fd_hint,
                                        si,
                                        dx as usize,
                                        syscall_buffers,
                                    );
                                } else if matches!(nr, 46 | 47) && si > 0x1000 {
                                    let dir = if nr == 46 { "write" } else { "read" };
                                    capture_msghdr_buffers(
                                        pt,
                                        process_key,
                                        tid,
                                        nr,
                                        dir,
                                        fd_hint,
                                        si,
                                        syscall_buffers,
                                    );
                                }
                            }
                        }
                    }
                    (
                        rip_u.map(|v| format!("{v:#x}")),
                        rsp_u.map(|v| format!("{v:#x}")),
                        rbp_u.map(|v| format!("{v:#x}")),
                    )
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        out.push(KernelThreadRecord {
            process_key: process_key.to_string(),
            tid,
            task_address: format!("{cur:#x}"),
            comm,
            rip,
            rsp,
            rbp,
        });

        let next_tg = match kernel.layer.read_u64(cur + tg_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        if let Some(sh) = sig_head {
            if next_tg == sh {
                break;
            }
        }
        let next_task = next_tg.wrapping_sub(tg_off);
        if next_task == leader_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }
}

#[allow(clippy::too_many_arguments)]
fn push_syscall_buf(
    out: &mut Vec<KernelSyscallBufferRecord>,
    process_key: &str,
    tid: i64,
    syscall_nr: i64,
    direction: &str,
    fd: Option<i64>,
    requested_bytes: i64,
    bytes: &[u8],
) {
    if bytes.is_empty() {
        return;
    }
    let preview: String = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).into_owned();
    let digest = hex::encode(Sha256::digest(bytes));
    let raw_hex = Some(hex::encode(&bytes[..bytes.len().min(4096)]));
    out.push(KernelSyscallBufferRecord {
        process_key: process_key.to_string(),
        tid,
        syscall_nr,
        direction: direction.to_string(),
        fd,
        requested_bytes,
        preview_text: preview,
        data_sha256: digest,
        raw_hex,
    });
}

#[allow(clippy::too_many_arguments)]
fn capture_iovec_buffers(
    pt: &PageTable,
    process_key: &str,
    tid: i64,
    nr: i64,
    dir: &str,
    fd: Option<i64>,
    iov_va: u64,
    iovcnt: usize,
    out: &mut Vec<KernelSyscallBufferRecord>,
) {
    let take = iovcnt.min(16);
    let Ok(raw) = pt.read(iov_va, take * 16) else {
        return;
    };
    let mut combined = Vec::new();
    let mut total_req = 0i64;
    for pair in raw.chunks_exact(16) {
        let base = u64::from_le_bytes(pair[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(pair[8..16].try_into().unwrap());
        if base <= 0x1000 || len == 0 || len > 1024 * 1024 {
            continue;
        }
        total_req = total_req.saturating_add(len as i64);
        let need = (4096usize.saturating_sub(combined.len())).min(len as usize);
        if need == 0 {
            break;
        }
        if let Ok(chunk) = pt.read(base, need) {
            combined.extend_from_slice(&chunk);
        }
    }
    if !combined.is_empty() {
        push_syscall_buf(out, process_key, tid, nr, dir, fd, total_req, &combined);
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_msghdr_buffers(
    pt: &PageTable,
    process_key: &str,
    tid: i64,
    nr: i64,
    dir: &str,
    fd: Option<i64>,
    msg_va: u64,
    out: &mut Vec<KernelSyscallBufferRecord>,
) {
    // x86-64 struct user_msghdr: msg_name(+0), msg_namelen(+8), msg_iov(+16), msg_iovlen(+24)
    let Ok(hdr) = pt.read(msg_va, 32) else {
        return;
    };
    let iov_va = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let iovcnt = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    if iov_va > 0x1000 && (1..=64).contains(&iovcnt) {
        capture_iovec_buffers(
            pt,
            process_key,
            tid,
            nr,
            dir,
            fd,
            iov_va,
            iovcnt as usize,
            out,
        );
    }
}

fn collect_pipe_buffers(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    proc_fds: &[KernelFdRecord],
    out: &mut Vec<KernelSyscallBufferRecord>,
) {
    let f_priv_off = match kernel.isf.field_offset("file", "private_data") {
        Some(o) => o,
        None => return,
    };
    let head_off = match kernel.isf.field_offset("pipe_inode_info", "head") {
        Some(o) => o,
        None => return,
    };
    let tail_off = kernel
        .isf
        .field_offset("pipe_inode_info", "tail")
        .unwrap_or(head_off + 4);
    let rsz_off = kernel
        .isf
        .field_offset("pipe_inode_info", "ring_size")
        .unwrap_or(tail_off + 8);
    let bufs_off = match kernel.isf.field_offset("pipe_inode_info", "bufs") {
        Some(o) => o,
        None => return,
    };
    let pbuf_size = kernel.isf.type_size("pipe_buffer").unwrap_or(40);
    let pb_page_off = kernel.isf.field_offset("pipe_buffer", "page").unwrap_or(0);
    let pb_off_off = kernel
        .isf
        .field_offset("pipe_buffer", "offset")
        .unwrap_or(8);
    let pb_len_off = kernel.isf.field_offset("pipe_buffer", "len").unwrap_or(12);
    let page_struct_size = kernel.isf.type_size("page").unwrap_or(64).max(64);
    let mask = (1u64 << 57) - 1;

    let mut pipe_cache: HashMap<u64, (Vec<u8>, Vec<u8>)> = HashMap::new();
    for fd_rec in proc_fds {
        if fd_rec.kind != "pipe" {
            continue;
        }
        let Ok(file_va) = u64::from_str_radix(fd_rec.file_address.trim_start_matches("0x"), 16)
        else {
            continue;
        };
        let Ok(pipe_va) = kernel.layer.read_u64(file_va + f_priv_off) else {
            continue;
        };
        if !is_kvaddr(pipe_va) {
            continue;
        }
        let (unread, residual) = if let Some(cached) = pipe_cache.get(&pipe_va) {
            cached.clone()
        } else {
            let head = kernel.layer.read_u32(pipe_va + head_off).unwrap_or(0);
            let tail = kernel.layer.read_u32(pipe_va + tail_off).unwrap_or(0);
            let ring_size = kernel.layer.read_u32(pipe_va + rsz_off).unwrap_or(0);
            let bufs_va = kernel.layer.read_u64(pipe_va + bufs_off).unwrap_or(0);
            if ring_size == 0
                || !ring_size.is_power_of_two()
                || ring_size > 256
                || !is_kvaddr(bufs_va)
            {
                pipe_cache.insert(pipe_va, (Vec::new(), Vec::new()));
                continue;
            }

            let mut unread = Vec::new();
            let mut residual = Vec::new();
            let used_slots = head.wrapping_sub(tail).min(ring_size);

            for step in 0..ring_size {
                let slot = tail.wrapping_add(step) & (ring_size - 1);
                let pb_va = bufs_va + (slot as u64) * pbuf_size;
                let page_va = kernel.layer.read_u64(pb_va + pb_page_off).unwrap_or(0);
                let off = kernel.layer.read_u32(pb_va + pb_off_off).unwrap_or(0);
                let len = kernel.layer.read_u32(pb_va + pb_len_off).unwrap_or(0);
                if !is_kvaddr(page_va) || len == 0 || off.saturating_add(len) > 4096 {
                    continue;
                }
                let Some(delta) = (page_va & mask).checked_sub(kernel.vmemmap_base & mask) else {
                    continue;
                };
                if delta % page_struct_size != 0 {
                    continue;
                }
                let phys = (delta / page_struct_size) * 4096 + off as u64;
                let Some(slice) = kernel.case.slice_physical(phys, len as usize) else {
                    continue;
                };
                if step < used_slots {
                    if unread.len() < 4096 {
                        let take = slice.len().min(4096 - unread.len());
                        unread.extend_from_slice(&slice[..take]);
                    }
                } else if residual.len() < 4096 {
                    let take = slice.len().min(4096 - residual.len());
                    residual.extend_from_slice(&slice[..take]);
                }
            }
            pipe_cache.insert(pipe_va, (unread.clone(), residual.clone()));
            (unread, residual)
        };

        if !unread.is_empty() {
            push_syscall_buf(
                out,
                process_key,
                host_pid,
                -1,
                "pipe_unread",
                Some(fd_rec.fd),
                unread.len() as i64,
                &unread,
            );
        }
        if !residual.is_empty() {
            push_syscall_buf(
                out,
                process_key,
                host_pid,
                -1,
                "pipe_residual",
                Some(fd_rec.fd),
                residual.len() as i64,
                &residual,
            );
        }
    }
}

pub fn extract_container_id_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        if let Some(rest) = part.strip_prefix("cri-containerd-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
        if let Some(rest) = part.strip_prefix("docker-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
        if let Some(rest) = part.strip_prefix("libpod-") {
            if !rest.starts_with("conmon-") {
                let cid = rest
                    .strip_prefix("payload-")
                    .unwrap_or(rest)
                    .trim_end_matches(".scope");
                if cid.len() >= 12 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(cid.to_string());
                }
            }
        }
    }
    None
}

#[inline]
pub fn is_kvaddr(addr: u64) -> bool {
    addr >= 0xFFFF_0000_0000_0000 && addr != u64::MAX
}

fn is_shim_comm(comm: &str) -> bool {
    let lower = comm.to_ascii_lowercase();
    lower.contains("containerd-shim")
        || lower.contains("conmon")
        || lower.contains("docker-containerd")
}

pub fn finalize_process_lineage(processes: &mut [ProcessRecord]) {
    let pid_to_comm: HashMap<i64, String> = processes
        .iter()
        .map(|p| (p.host_pid, p.comm.clone()))
        .collect();
    for p in processes.iter_mut() {
        p.parent_comm = pid_to_comm.get(&p.ppid).cloned();
    }

    let mut pod_pause_start: HashMap<String, i64> = HashMap::new();
    let mut pod_any_start: HashMap<String, i64> = HashMap::new();
    let mut container_shim_earliest: HashMap<(String, String), (i64, i64)> = HashMap::new();

    for p in processes.iter() {
        let Some(ref uid) = p.pod_uid else {
            continue;
        };
        if p.starttime_ticks > 0 {
            if p.comm == "pause" {
                pod_pause_start
                    .entry(uid.clone())
                    .and_modify(|s| *s = (*s).min(p.starttime_ticks))
                    .or_insert(p.starttime_ticks);
            }
            pod_any_start
                .entry(uid.clone())
                .and_modify(|s| *s = (*s).min(p.starttime_ticks))
                .or_insert(p.starttime_ticks);
        }
        if p.comm != "pause" && p.parent_comm.as_deref().is_some_and(is_shim_comm) {
            if let Some(ref cid) = p.container_id {
                let cand = (p.starttime_ticks, p.host_pid);
                container_shim_earliest
                    .entry((uid.clone(), cid.clone()))
                    .and_modify(|cur| {
                        if cand < *cur {
                            *cur = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
    }

    for p in processes.iter_mut() {
        let Some(ref uid) = p.pod_uid else {
            continue;
        };
        let base_tick = pod_pause_start
            .get(uid)
            .or_else(|| pod_any_start.get(uid))
            .copied();
        if let Some(base) = base_tick {
            if p.starttime_ticks >= base {
                p.delta_ticks_after_sandbox = Some(p.starttime_ticks - base);
            }
        }
        if p.comm != "pause" && p.parent_comm.as_deref().is_some_and(is_shim_comm) {
            p.is_shim_exec_child = if let Some(ref cid) = p.container_id {
                container_shim_earliest
                    .get(&(uid.clone(), cid.clone()))
                    .is_some_and(|&(first_tick, first_pid)| {
                        (p.starttime_ticks, p.host_pid) != (first_tick, first_pid)
                    })
            } else {
                p.delta_ticks_after_sandbox.is_some_and(|d| d >= 100)
            };
        }
    }
}

fn inspect_pod_mount_namespace(kernel: &LinuxKernel, mnt_ns_va: u64) -> Vec<HostMountExposure> {
    let Some(ns_root_off) = kernel.isf.field_offset("mnt_namespace", "root") else {
        return Vec::new();
    };
    let Some(mnt_mountpoint_off) = kernel.isf.field_offset("mount", "mnt_mountpoint") else {
        return Vec::new();
    };
    let Some(mnt_off) = kernel.isf.field_offset("mount", "mnt") else {
        return Vec::new();
    };
    let Some(mnt_mounts_off) = kernel.isf.field_offset("mount", "mnt_mounts") else {
        return Vec::new();
    };
    let Some(mnt_child_off) = kernel.isf.field_offset("mount", "mnt_child") else {
        return Vec::new();
    };
    let Some(vfsmount_root_off) = kernel.isf.field_offset("vfsmount", "mnt_root") else {
        return Vec::new();
    };
    let mnt_devname_off = kernel.isf.field_offset("mount", "mnt_devname");

    let Ok(root_mnt_va) = kernel.layer.read_u64(mnt_ns_va + ns_root_off) else {
        return Vec::new();
    };
    if !is_kvaddr(root_mnt_va) {
        return Vec::new();
    }

    let mut exposures = Vec::new();
    let mut seen_mounts = HashSet::new();
    let mut seen_exposures = HashSet::new();
    let mut queue = VecDeque::new();
    seen_mounts.insert(root_mnt_va);
    queue.push_back((root_mnt_va, "/".to_string()));

    while let Some((mnt_va, mnt_path)) = queue.pop_front() {
        if seen_mounts.len() >= 256 {
            break;
        }
        let parent_root_dentry = kernel
            .layer
            .read_u64(mnt_va + mnt_off + vfsmount_root_off)
            .ok()
            .filter(|&d| is_kvaddr(d));

        let head = mnt_va + mnt_mounts_off;
        let Ok(mut cur_list) = kernel.layer.read_u64(head) else {
            continue;
        };
        let mut seen_list = HashSet::new();
        for _ in 0..256 {
            if !is_kvaddr(cur_list) || cur_list == head || !seen_list.insert(cur_list) {
                break;
            }
            let child_mnt = cur_list.wrapping_sub(mnt_child_off);
            let next_list = kernel.layer.read_u64(cur_list).unwrap_or(head);
            cur_list = next_list;

            if !is_kvaddr(child_mnt) || !seen_mounts.insert(child_mnt) {
                continue;
            }

            let mp_dentry = kernel
                .layer
                .read_u64(child_mnt + mnt_mountpoint_off)
                .ok()
                .filter(|&d| is_kvaddr(d));
            let rel_mp = mp_dentry
                .map(|d| resolve_mount_dentry_relative(kernel, d, parent_root_dentry))
                .unwrap_or_default();
            let child_mountpoint = join_mount_paths(&mnt_path, &rel_mp);

            let child_root_dentry = kernel
                .layer
                .read_u64(child_mnt + mnt_off + vfsmount_root_off)
                .ok()
                .filter(|&d| is_kvaddr(d));
            let source_path = child_root_dentry
                .map(|d| resolve_dentry_path(kernel, d, None))
                .unwrap_or_default();
            let devname = mnt_devname_off
                .and_then(|o| kernel.layer.read_u64(child_mnt + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|p| kernel.layer.read_cstring(p, 128).ok());

            if let Some(exposure_kind) =
                classify_host_mount_exposure(&child_mountpoint, &source_path, devname.as_deref())
            {
                let key = (
                    child_mountpoint.clone(),
                    source_path.clone(),
                    exposure_kind.clone(),
                );
                if seen_exposures.insert(key) {
                    exposures.push(HostMountExposure {
                        mountpoint: child_mountpoint.clone(),
                        source_path,
                        devname,
                        exposure_kind,
                    });
                }
            }

            queue.push_back((child_mnt, child_mountpoint));
        }
    }

    exposures
}

fn resolve_mount_dentry_relative(
    kernel: &LinuxKernel,
    mut dentry_va: u64,
    stop_dentry: Option<u64>,
) -> String {
    let Some(d_parent_off) = kernel.isf.field_offset("dentry", "d_parent") else {
        return String::new();
    };
    let Some(d_name_name_off) = kernel.isf.nested_offset("dentry", "d_name.name") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if !is_kvaddr(dentry_va) || !seen.insert(dentry_va) || Some(dentry_va) == stop_dentry {
            break;
        }
        let parent = kernel.layer.read_u64(dentry_va + d_parent_off).unwrap_or(0);
        let name_ptr = kernel
            .layer
            .read_u64(dentry_va + d_name_name_off)
            .unwrap_or(0);
        let name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 256).unwrap_or_default()
        } else {
            String::new()
        };
        if parent == dentry_va || !is_kvaddr(parent) {
            if !name.is_empty() && name != "/" && stop_dentry.is_none() {
                parts.push(name);
            }
            break;
        }
        if !name.is_empty() && name != "/" {
            parts.push(name);
        }
        dentry_va = parent;
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

fn join_mount_paths(parent: &str, rel: &str) -> String {
    let p = parent.trim_end_matches('/');
    let r = rel.trim_start_matches('/');
    if r.is_empty() {
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    } else if p.is_empty() {
        format!("/{r}")
    } else {
        format!("{p}/{r}")
    }
}

pub fn classify_host_mount_exposure(
    mountpoint: &str,
    source_path: &str,
    devname: Option<&str>,
) -> Option<String> {
    let mp = mountpoint.to_ascii_lowercase();
    let sp = source_path.to_ascii_lowercase();
    if crate::cri_wire::is_cri_socket_path(Some(&mp))
        || crate::cri_wire::is_cri_socket_path(Some(&sp))
        || mp.contains("/run/containerd")
        || sp.contains("/run/containerd")
        || mp.contains("/run/k3s/containerd")
        || sp.contains("/run/k3s/containerd")
        || mp == "/containerd"
        || mp.ends_with("/containerd")
        || mp.ends_with("/crio")
        || sp == "/containerd"
        || sp == "/containerd/containerd.sock"
        || sp == "/k3s/containerd"
        || sp == "/k3s/containerd/containerd.sock"
        || sp == "/crio"
        || sp == "/crio/crio.sock"
    {
        return Some("runtime_socket".to_string());
    }
    if mp.contains("/var/lib/kubelet")
        || sp.contains("/var/lib/kubelet")
        || mp.contains("/etc/kubernetes")
        || sp.contains("/etc/kubernetes")
        || mp.contains("/etc/rancher/k3s")
        || sp.contains("/etc/rancher/k3s")
    {
        return Some("kubelet_dir".to_string());
    }
    if mp != "/" && sp == "/" {
        if let Some(dev) = devname {
            let dl = dev.to_ascii_lowercase();
            let is_block_dev = dl.starts_with("/dev/")
                && !dl.starts_with("/dev/pts")
                && !dl.starts_with("/dev/shm")
                && !dl.starts_with("/dev/mqueue");
            let is_pod_injected_single = mp.starts_with("/var/run/secrets/")
                || mp.starts_with("/proc")
                || mp.starts_with("/sys")
                || mp.starts_with("/dev");
            if is_block_dev && !is_pod_injected_single {
                return Some("host_root".to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalize_lineage_flags_only_subsequent_shim_children_in_container() {
        let uid = "11111111-1111-1111-1111-111111111111".to_string();
        let cid = "abcdef0123456789".to_string();
        let mut procs = vec![
            ProcessRecord {
                process_key: "100:10".to_string(),
                host_pid: 100,
                host_tgid: 100,
                ppid: 1,
                comm: "containerd-shim".to_string(),
                starttime_ticks: 10,
                ..Default::default()
            },
            ProcessRecord {
                process_key: "101:20".to_string(),
                host_pid: 101,
                host_tgid: 101,
                ppid: 100,
                comm: "pause".to_string(),
                starttime_ticks: 20,
                pod_uid: Some(uid.clone()),
                ..Default::default()
            },
            ProcessRecord {
                process_key: "102:30".to_string(),
                host_pid: 102,
                host_tgid: 102,
                ppid: 100,
                comm: "report-api".to_string(),
                starttime_ticks: 30,
                pod_uid: Some(uid.clone()),
                container_id: Some(cid.clone()),
                ..Default::default()
            },
            ProcessRecord {
                process_key: "150:450".to_string(),
                host_pid: 150,
                host_tgid: 150,
                ppid: 100,
                comm: "sh".to_string(),
                starttime_ticks: 450,
                pod_uid: Some(uid.clone()),
                container_id: Some(cid.clone()),
                ..Default::default()
            },
        ];
        finalize_process_lineage(&mut procs);
        assert_eq!(procs[2].parent_comm.as_deref(), Some("containerd-shim"));
        assert!(!procs[2].is_shim_exec_child);
        assert_eq!(procs[2].delta_ticks_after_sandbox, Some(10));

        assert_eq!(procs[3].parent_comm.as_deref(), Some("containerd-shim"));
        assert!(procs[3].is_shim_exec_child);
        assert_eq!(procs[3].delta_ticks_after_sandbox, Some(430));
    }

    #[test]
    fn classifies_host_mounts_without_flagging_normal_pod_paths() {
        assert_eq!(
            classify_host_mount_exposure(
                "/host/run/containerd/containerd.sock",
                "/containerd/containerd.sock",
                Some("tmpfs")
            )
            .as_deref(),
            Some("runtime_socket")
        );
        assert_eq!(
            classify_host_mount_exposure("/host-run/containerd", "/k3s/containerd", Some("tmpfs"))
                .as_deref(),
            Some("runtime_socket")
        );
        assert_eq!(
            classify_host_mount_exposure("/hostfs", "/", Some("/dev/vda1")).as_deref(),
            Some("host_root")
        );
        assert_eq!(
            classify_host_mount_exposure("/", "/", Some("overlay")),
            None
        );
        assert_eq!(
            classify_host_mount_exposure(
                "/var/run/secrets/kubernetes.io/serviceaccount",
                "/",
                Some("tmpfs")
            ),
            None
        );
    }
}
